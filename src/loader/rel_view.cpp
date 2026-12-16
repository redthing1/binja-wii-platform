#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "loader/common.hpp"
#include "platform/gcwii_platform.hpp"
#include "util.hpp"

namespace wii::loader {

using namespace BinaryNinja;

namespace {

constexpr uint32_t kStandaloneRelBase = 0x80400000u;
constexpr uint32_t kRelExternBase = 0x80F00000u;

// Read either raw REL bytes or transparently decompress Yaz0-wrapped REL bytes.
bool load_rel_bytes(BinaryView* parent, std::vector<uint8_t>& out, RelHeader& hdr) {
  if (!parent) return false;
  const size_t fsize = parent->GetLength();
  if (fsize < 0x20) return false;
  DataBuffer raw = parent->ReadBuffer(0, fsize);
  if (raw.GetLength() != fsize) return false;
  const auto* p = static_cast<const uint8_t*>(raw.GetData());

  if (fsize >= 16 && std::memcmp(p, "Yaz0", 4) == 0) {
    auto dec = decompress_yaz0(p, fsize);
    if (!dec) return false;
    if (!parse_rel_header(dec->data(), dec->size(), hdr)) return false;
    out = std::move(*dec);
    return true;
  }
  if (!parse_rel_header(p, fsize, hdr)) return false;
  out.assign(p, p + fsize);
  return true;
}

bool classify_wii_from_rel(const RelHeader& hdr, const std::vector<uint8_t>& bytes) {
  int wii_score = 0;
  for (uint32_t i = 1; i < hdr.num_sections; ++i) {
    const auto& s = hdr.sections[i];
    if (s.is_bss || s.size == 0 || static_cast<uint64_t>(s.file_offset) + s.size > bytes.size()) continue;
    const uint8_t* p = bytes.data() + s.file_offset;
    if (s.executable) {
      for (uint32_t off = 0; off + 4 <= s.size; off += 4) {
        const uint32_t w = rd_u32_be(p + off);
        if ((w >> 26) == 31u) {
          const uint32_t xo = (w >> 1) & 0x3FFu;
          if (xo == 339u || xo == 467u) {
            const uint32_t spr = ((w >> 16) & 0x1Fu) | (((w >> 11) & 0x1Fu) << 5);
            if (spr == 1011u || (spr >= 560u && spr <= 575u)) return true;
          }
        } else if ((w >> 26) == 15u && (((w >> 16) & 31u) == 0)) {
          const uint16_t imm = static_cast<uint16_t>(w & 0xFFFFu);
          if (imm == 0xCD00u || imm == 0xCD80u || imm == 0xCD8Bu) wii_score += 2;
        }
      }
    } else {
      std::string_view sv(reinterpret_cast<const char*>(p), s.size);
      if (sv.find("<< RVL_SDK") != std::string_view::npos || sv.find("/dev/es") != std::string_view::npos ||
          sv.find("/dev/fs") != std::string_view::npos || sv.find("/dev/di") != std::string_view::npos ||
          sv.find("/dev/stm") != std::string_view::npos) {
        return true;
      }
    }
  }
  return wii_score >= 4;
}

class RelBinaryView final : public BinaryView {
 public:
  explicit RelBinaryView(BinaryView* parent) : BinaryView("GC/Wii REL", parent->GetFile(), parent) {}

  bool Init() override {
    auto parent = GetParentView();
    if (!parent) return false;

    std::vector<uint8_t> bytes;
    RelHeader hdr;
    if (!load_rel_bytes(parent, bytes, hdr)) {
      return false;
    }

    const bool is_reopen = GetFile() && GetFile()->IsBackedByDatabase(GetTypeName());
    bool is_wii = classify_wii_from_rel(hdr, bytes);
    if (is_reopen) {
      if (auto saved = query_string_metadata(this, "wii.platform")) {
        is_wii = (*saved == platform::kWiiPlatformName);
      }
    }
    auto plat = Platform::GetByName(is_wii ? platform::kWiiPlatformName : platform::kGameCubePlatformName);
    if (!plat) return false;
    SetDefaultArchitecture(plat->GetArchitecture());
    SetDefaultPlatform(plat);

    // Assign virtual addresses with 64-bit overflow protection against malformed multi-BSS REL headers.
    constexpr uint64_t kMaxRelVa = 0x83F00000ull;
    std::vector<uint32_t> sec_va(hdr.num_sections, 0);
    uint64_t cursor = kStandaloneRelBase;
    uint32_t bss_sec_idx = 0;

    // Backed image buffer in memory if Yaz0-compressed (or writable patched copy).
    std::vector<std::vector<uint8_t>> patched_secs(hdr.num_sections);

    for (uint32_t i = 1; i < hdr.num_sections; ++i) {
      const auto& s = hdr.sections[i];
      if (s.size == 0) continue;
      if (s.is_bss) {
        bss_sec_idx = i;
        cursor = align_up64(cursor, std::max<uint32_t>(hdr.bss_align, 32));
        if (cursor + s.size > kMaxRelVa) return false;
        sec_va[i] = static_cast<uint32_t>(cursor);
        cursor += s.size;
      } else {
        cursor = align_up64(cursor, std::max<uint32_t>(hdr.align, 32));
        if (cursor + s.size > kMaxRelVa) return false;
        sec_va[i] = static_cast<uint32_t>(cursor);
        patched_secs[i].assign(bytes.begin() + s.file_offset, bytes.begin() + s.file_offset + s.size);
        cursor += s.size;
      }
    }
    if (bss_sec_idx == 0 && hdr.bss_size > 0) {
      cursor = align_up64(cursor, std::max<uint32_t>(hdr.bss_align, 32));
      if (cursor + hdr.bss_size > kMaxRelVa) return false;
      const uint32_t bss_va = static_cast<uint32_t>(cursor);
      if (hdr.bss_section != 0 && hdr.bss_section < hdr.num_sections) {
        sec_va[hdr.bss_section] = bss_va;
      }
      AddAutoSegment(bss_va, hdr.bss_size, 0, 0, SegmentReadable | SegmentWritable);
      AddAutoSection(".bss", bss_va, hdr.bss_size, ReadWriteDataSectionSemantics);
      cursor += hdr.bss_size;
    }

    // Apply self-relocations and collect external import targets (DOL mod 0 or other RELs).
    struct ExternKey {
      uint32_t mod_id;
      uint32_t sec;
      uint32_t addend;
      bool operator==(const ExternKey& o) const { return mod_id == o.mod_id && sec == o.sec && addend == o.addend; }
    };
    struct ExternHash {
      size_t operator()(const ExternKey& k) const {
        return (static_cast<size_t>(k.mod_id) << 32) ^ (static_cast<size_t>(k.sec) << 24) ^ k.addend;
      }
    };
    std::unordered_map<ExternKey, uint32_t, ExternHash> extern_map;
    std::vector<std::pair<uint32_t, std::string>> extern_syms;
    const uint64_t ext_base64 = align_up64(std::max<uint64_t>(cursor + 0x10000ull, kRelExternBase), 0x1000ull);
    if (ext_base64 > kMaxRelVa) return false;
    const uint32_t ext_base = static_cast<uint32_t>(ext_base64);
    uint64_t next_ext = ext_base64;

    // Guard against quadratic DoS / unbounded stub allocation on malformed REL import tables.
    constexpr size_t kMaxRelocRecords = 2000000u;
    constexpr size_t kMaxExternSyms = 65536u;
    size_t total_relocs = 0;
    std::unordered_set<uint32_t> seen_rel_offs;

    const size_t imp_count = hdr.imp_size / 8u;
    for (size_t k = 0; k < imp_count && total_relocs < kMaxRelocRecords; ++k) {
      const uint32_t target_mod = rd_u32_be(bytes.data() + hdr.imp_offset + k * 8u);
      const uint32_t rel_start = rd_u32_be(bytes.data() + hdr.imp_offset + k * 8u + 4u);
      if (!seen_rel_offs.insert(rel_start).second) {
        continue;  // Skip duplicate import stream pointer (prevents quadratic rescan DoS).
      }
      uint64_t rel_off = rel_start;
      uint32_t cur_sec = 0;
      uint64_t write_off = 0;

      while (rel_off + 8ull <= bytes.size() && total_relocs < kMaxRelocRecords) {
        ++total_relocs;
        const uint16_t delta = rd_u16_be(bytes.data() + rel_off);
        const uint8_t rtype = bytes[rel_off + 2];
        const uint8_t target_sec = bytes[rel_off + 3];
        const uint32_t addend = rd_u32_be(bytes.data() + rel_off + 4);
        rel_off += 8ull;

        if (rtype == 203u) {  // R_DOLPHIN_END
          break;
        }
        if (rtype == 202u) {  // R_DOLPHIN_SECTION
          cur_sec = target_sec;
          write_off = 0;
          continue;
        }
        // CRITICAL: R_DOLPHIN_NOP (201) MUST advance write_off += delta (bridges >64 KiB gaps)!
        write_off += delta;
        if (rtype == 201u || rtype == 204u) {  // R_DOLPHIN_NOP / R_DOLPHIN_MRKREF
          continue;
        }

        if (cur_sec == 0 || cur_sec >= hdr.num_sections || patched_secs[cur_sec].empty()) {
          continue;
        }
        if (write_off + 2ull > patched_secs[cur_sec].size()) {
          continue;
        }

        uint32_t target_va = 0;
        if (target_mod != 0 && target_mod == hdr.id) {
          if (target_sec < hdr.num_sections && sec_va[target_sec] != 0) {
            target_va = sec_va[target_sec] + addend;
          } else {
            continue;
          }
        } else {
          // External module (0 = main.dol, else other REL): synthesize stub address in .extern.
          ExternKey key{target_mod, target_sec, addend};
          auto it = extern_map.find(key);
          if (it == extern_map.end()) {
            if (extern_syms.size() >= kMaxExternSyms || next_ext + 4ull > 0x84000000ull) {
              continue;
            }
            target_va = static_cast<uint32_t>(next_ext);
            next_ext += 4ull;
            extern_map.emplace(key, target_va);
            std::string sym_name =
                (target_mod == 0)
                    ? ("dol_" + hex_u32(addend))
                    : ("rel" + std::to_string(target_mod) + "_s" + std::to_string(target_sec) + "_" + hex_u32(addend));
            extern_syms.emplace_back(target_va, std::move(sym_name));
          } else {
            target_va = it->second;
          }
        }

        const size_t avail = patched_secs[cur_sec].size() - static_cast<size_t>(write_off);
        apply_ppc_reloc_bytes(patched_secs[cur_sec].data() + write_off, avail,
                              sec_va[cur_sec] + static_cast<uint32_t>(write_off), target_va, rtype);
      }
    }

    // Map all REL sections into BinaryView.
    uint32_t bss_count = 0;
    for (uint32_t i = 1; i < hdr.num_sections; ++i) {
      const auto& s = hdr.sections[i];
      if (s.size == 0) continue;
      if (s.is_bss) {
        AddAutoSegment(sec_va[i], s.size, 0, 0, SegmentReadable | SegmentWritable);
        const std::string bname = (bss_count++ == 0) ? ".bss" : (".bss_" + std::to_string(i));
        AddAutoSection(bname, sec_va[i], s.size, ReadWriteDataSectionSemantics);
      } else {
        const uint32_t flags =
            s.executable ? (SegmentReadable | SegmentExecutable) : (SegmentReadable | SegmentWritable);
        const auto sem = s.executable ? ReadOnlyCodeSectionSemantics : ReadWriteDataSectionSemantics;
        const std::string name = s.executable ? (".text_" + std::to_string(i)) : (".data_" + std::to_string(i));
        map_data_region(this, "rel_sec_" + std::to_string(i), sec_va[i], patched_secs[i].data(), patched_secs[i].size(),
                        flags);
        AddAutoSection(name, sec_va[i], s.size, sem);
      }
    }

    // Map synthetic .extern segment for unresolved DOL / cross-REL targets.
    if (!extern_syms.empty()) {
      const uint32_t ext_len = static_cast<uint32_t>(next_ext - ext_base);
      // Fill stubs with `blr` (0x4E800020) so calls into extern stubs return cleanly.
      std::vector<uint8_t> blrs(ext_len);
      for (uint32_t off = 0; off + 4 <= ext_len; off += 4) {
        wr_u32_be(blrs.data() + off, 0x4E800020u);
      }
      map_data_region(this, "rel_extern", ext_base, blrs.data(), blrs.size(), SegmentReadable | SegmentExecutable);
      AddAutoSection(".extern", ext_base, ext_len, ExternalSectionSemantics);
      if (!is_reopen) {
        for (const auto& [addr, name] : extern_syms) {
          DefineAutoSymbol(new Symbol(ImportedFunctionSymbol, name, addr));
        }
      }
    }

    uint32_t entry = 0;
    if (hdr.prolog_section != 0 && hdr.prolog_section < hdr.num_sections && sec_va[hdr.prolog_section] != 0) {
      entry = sec_va[hdr.prolog_section] + hdr.prolog;
    }

    platform::apply_hardware_layout(this, is_wii, kStandaloneRelBase, is_reopen);

    if (!is_reopen) {
      store_gcwii_metadata(this, is_wii, entry, 0, 0);

      auto add_entry_fn = [&](uint8_t sec, uint32_t off, const char* name) {
        if (sec != 0 && sec < hdr.num_sections && sec_va[sec] != 0) {
          const uint32_t va = sec_va[sec] + off;
          DefineAutoSymbol(new Symbol(FunctionSymbol, name, va));
          AddEntryPointForAnalysis(plat, va);
        }
      };
      add_entry_fn(hdr.prolog_section, hdr.prolog, "_prolog");
      add_entry_fn(hdr.epilog_section, hdr.epilog, "_epilog");
      add_entry_fn(hdr.unresolved_section, hdr.unresolved, "_unresolved");
    }
    return true;
  }

  bool PerformIsExecutable() const override { return true; }
  uint64_t PerformGetEntryPoint() const override {
    return query_u64_metadata(const_cast<RelBinaryView*>(this), "wii.entry").value_or(0);
  }
  BNEndianness PerformGetDefaultEndianness() const override { return BigEndian; }
  size_t PerformGetAddressSize() const override { return 4; }
};

class RelBinaryViewType final : public BinaryViewType {
 public:
  RelBinaryViewType() : BinaryViewType("GC/Wii REL", "GC/Wii REL") {}

  Ref<BinaryView> Create(BinaryView* data) override { return new RelBinaryView(data); }

  bool IsTypeValidForData(BinaryView* data) override {
    if (!data) return false;
    const size_t fsize = data->GetLength();
    if (fsize < 0x20) return false;
    // Fast prefix probe: read enough compressed bytes (6 KiB) to cover worst-case Yaz0 12.5%
    // literal expansion for 4 KiB uncompressed output (16 + 4096 + 512 = 4624 bytes).
    constexpr size_t kProbeUncomp = 0x1000u;
    constexpr size_t kProbeComp = 0x1800u;
    DataBuffer head = data->ReadBuffer(0, std::min<size_t>(fsize, kProbeComp));
    if (head.GetLength() < 0x20) return false;
    const auto* p = static_cast<const uint8_t*>(head.GetData());
    RelHeader hdr;
    if (std::memcmp(p, "Yaz0", 4) == 0) {
      uint32_t uncomp_size = 0;
      auto dec = decompress_yaz0(p, head.GetLength(), kProbeUncomp, &uncomp_size);
      if (!dec) return false;
      if (parse_rel_header(dec->data(), uncomp_size, hdr, dec->size())) return true;
      if (dec->size() >= 0x40) {
        const uint32_t num_sec = rd_u32_be(dec->data() + 0x0C);
        const uint32_t sec_off = rd_u32_be(dec->data() + 0x10);
        const uint32_t ver = rd_u32_be(dec->data() + 0x1C);
        const uint64_t need = static_cast<uint64_t>(sec_off) + static_cast<uint64_t>(num_sec) * 8ull;
        if (rd_u32_be(dec->data() + 0x04) == 0 && rd_u32_be(dec->data() + 0x08) == 0 && ver >= 1 && ver <= 3 &&
            num_sec >= 2 && num_sec <= 256 && sec_off >= 0x40 && need <= uncomp_size && need > dec->size() &&
            need <= 0x100000u) {
          const size_t comp_need = std::min<size_t>(fsize, static_cast<size_t>(need + (need >> 3) + 64));
          DataBuffer ext_comp = data->ReadBuffer(0, comp_need);
          auto ext_dec = decompress_yaz0(static_cast<const uint8_t*>(ext_comp.GetData()), ext_comp.GetLength(),
                                         static_cast<size_t>(need), &uncomp_size);
          return ext_dec && parse_rel_header(ext_dec->data(), uncomp_size, hdr, ext_dec->size());
        }
      }
      return false;
    }
    if (fsize < 0x40 || head.GetLength() < 0x40) return false;
    if (parse_rel_header(p, fsize, hdr, head.GetLength())) return true;
    // Rare REL where section_info_offset lies beyond 0x1000: read just the needed table slice.
    const uint32_t num_sec = rd_u32_be(p + 0x0C);
    const uint32_t sec_off = rd_u32_be(p + 0x10);
    const uint32_t ver = rd_u32_be(p + 0x1C);
    if (rd_u32_be(p + 0x04) == 0 && rd_u32_be(p + 0x08) == 0 && ver >= 1 && ver <= 3 && num_sec >= 2 &&
        num_sec <= 256 && sec_off >= 0x40 && static_cast<uint64_t>(sec_off) + num_sec * 8ull <= fsize &&
        static_cast<uint64_t>(sec_off) + num_sec * 8ull > head.GetLength() &&
        static_cast<uint64_t>(sec_off) + num_sec * 8ull <= 0x100000u) {
      DataBuffer ext = data->ReadBuffer(0, sec_off + num_sec * 8u);
      return parse_rel_header(static_cast<const uint8_t*>(ext.GetData()), fsize, hdr, ext.GetLength());
    }
    return false;
  }
};

}  // namespace

void register_rel_view() { BinaryViewType::Register(new RelBinaryViewType()); }

}  // namespace wii::loader
