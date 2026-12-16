#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "loader/common.hpp"
#include "platform/gcwii_platform.hpp"
#include "util.hpp"

namespace wii::loader {

using namespace BinaryNinja;

namespace {

constexpr uint32_t kStandaloneRsoBase = 0x80400000u;
constexpr uint32_t kRsoExternBase = 0x80F00000u;

std::string read_cstr(const uint8_t* data, size_t size, uint32_t off) {
  if (off >= size) return {};
  size_t end = off;
  while (end < size && data[end] != 0) ++end;
  return std::string(reinterpret_cast<const char*>(data + off), end - off);
}

class RsoBinaryView final : public BinaryView {
 public:
  explicit RsoBinaryView(BinaryView* parent) : BinaryView("Wii RSO", parent->GetFile(), parent) {}

  bool Init() override {
    auto parent = GetParentView();
    if (!parent) return false;
    const size_t fsize = parent->GetLength();
    if (fsize < 0x58) return false;
    DataBuffer full = parent->ReadBuffer(0, fsize);
    if (full.GetLength() != fsize) return false;
    const auto* bytes = static_cast<const uint8_t*>(full.GetData());

    RsoHeader hdr;
    if (!parse_rso_header(bytes, fsize, hdr, /*allow_sel=*/false)) {
      return false;
    }
    infer_rso_executable_sections(bytes, fsize, hdr);

    auto plat = Platform::GetByName(platform::kWiiPlatformName);
    if (!plat) return false;
    SetDefaultArchitecture(plat->GetArchitecture());
    SetDefaultPlatform(plat);

    const bool is_reopen = GetFile() && GetFile()->IsBackedByDatabase(GetTypeName());

    constexpr uint64_t kMaxRsoVa = 0x83F00000ull;
    std::vector<uint32_t> sec_va(hdr.num_sections, 0);
    std::vector<std::vector<uint8_t>> patched_secs(hdr.num_sections);
    uint64_t cursor = kStandaloneRsoBase;

    for (uint32_t i = 1; i < hdr.num_sections; ++i) {
      const auto& s = hdr.sections[i];
      if (s.size == 0) continue;
      cursor = align_up64(cursor, 32);
      if (cursor + s.size > kMaxRsoVa) return false;
      sec_va[i] = static_cast<uint32_t>(cursor);
      if (!s.is_bss) {
        patched_secs[i].assign(bytes + s.file_offset, bytes + s.file_offset + s.size);
      }
      cursor += s.size;
    }

    // Helper: locate (section, offset) owning a file offset inside RSO.
    auto file_off_to_sec = [&](uint32_t foff, uint32_t& out_sec, uint32_t& out_off) -> bool {
      for (uint32_t i = 1; i < hdr.num_sections; ++i) {
        const auto& s = hdr.sections[i];
        if (!s.is_bss && s.size > 0 && foff >= s.file_offset && foff < s.file_offset + s.size) {
          out_sec = i;
          out_off = foff - s.file_offset;
          return true;
        }
      }
      return false;
    };

    // Apply internal relocations (12 bytes each: u32 offset, u32 info=(sec<<8)|type, u32 addend).
    const size_t int_count = hdr.internal_rel_size / 12u;
    for (size_t k = 0; k < int_count; ++k) {
      const uint8_t* e = bytes + hdr.internal_rel_offset + k * 12u;
      const uint32_t foff = rd_u32_be(e);
      const uint32_t info = rd_u32_be(e + 4);
      const uint32_t addend = rd_u32_be(e + 8);
      const uint32_t target_sec = info >> 8;
      const uint8_t rtype = static_cast<uint8_t>(info & 0xFFu);

      uint32_t place_sec = 0, place_off = 0;
      if (!file_off_to_sec(foff, place_sec, place_off)) continue;
      if (target_sec >= hdr.num_sections || sec_va[target_sec] == 0) continue;
      if (place_off + 2u > patched_secs[place_sec].size()) continue;

      apply_ppc_reloc_bytes(patched_secs[place_sec].data() + place_off, patched_secs[place_sec].size() - place_off,
                            sec_va[place_sec] + place_off, sec_va[target_sec] + addend, rtype);
    }

    // Build synthetic .extern stubs for all RSO imports (12 bytes each: name_off, value, rel_off).
    // Pre-scan external relocations to reserve per-import slot span >= max_addend + 4 so non-zero
    // addends (`g_Obj + 4`) never alias onto neighboring import symbols!
    const size_t imp_count = std::min<size_t>(hdr.import_table_size / 12u, 65536u);
    const size_t ext_count = hdr.external_rel_size / 12u;
    std::vector<uint32_t> imp_max_addend(imp_count, 0);
    for (size_t k = 0; k < ext_count; ++k) {
      const uint8_t* e = bytes + hdr.external_rel_offset + k * 12u;
      const uint32_t imp_idx = rd_u32_be(e + 4) >> 8;
      const uint32_t addend = rd_u32_be(e + 8);
      if (imp_idx < imp_count && addend <= 0x10000u && addend > imp_max_addend[imp_idx]) {
        imp_max_addend[imp_idx] = addend;
      }
    }
    const uint64_t ext_base64 = align_up64(std::max<uint64_t>(cursor + 0x10000ull, kRsoExternBase), 0x1000ull);
    uint64_t ext_cur = ext_base64;
    std::vector<uint32_t> imp_va(imp_count, 0);
    std::vector<std::string> imp_names(imp_count);
    for (size_t k = 0; k < imp_count; ++k) {
      const uint8_t* e = bytes + hdr.import_table_offset + k * 12u;
      const uint32_t name_off = rd_u32_be(e);
      imp_names[k] = read_cstr(bytes + hdr.import_str_offset, fsize - hdr.import_str_offset, name_off);
      if (imp_names[k].empty()) {
        imp_names[k] = "rso_import_" + std::to_string(k);
      }
      const uint64_t stride = align_up64(static_cast<uint64_t>(imp_max_addend[k]) + 4ull, 4ull);
      if (ext_cur + stride > 0x84000000ull) return false;
      imp_va[k] = static_cast<uint32_t>(ext_cur);
      ext_cur += stride;
    }
    const uint32_t ext_base = static_cast<uint32_t>(ext_base64);
    const uint32_t ext_len = static_cast<uint32_t>(ext_cur - ext_base64);

    // Apply external relocations (12 bytes each: u32 offset, u32 info=(imp_idx<<8)|type, u32 addend).
    for (size_t k = 0; k < ext_count; ++k) {
      const uint8_t* e = bytes + hdr.external_rel_offset + k * 12u;
      const uint32_t foff = rd_u32_be(e);
      const uint32_t info = rd_u32_be(e + 4);
      const uint32_t addend = rd_u32_be(e + 8);
      const uint32_t imp_idx = info >> 8;
      const uint8_t rtype = static_cast<uint8_t>(info & 0xFFu);

      uint32_t place_sec = 0, place_off = 0;
      if (!file_off_to_sec(foff, place_sec, place_off)) continue;
      if (imp_idx >= imp_count) continue;
      if (place_off + 2u > patched_secs[place_sec].size()) continue;

      apply_ppc_reloc_bytes(patched_secs[place_sec].data() + place_off, patched_secs[place_sec].size() - place_off,
                            sec_va[place_sec] + place_off, imp_va[imp_idx] + addend, rtype);
    }

    // Map RSO sections.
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
        map_data_region(this, "rso_sec_" + std::to_string(i), sec_va[i], patched_secs[i].data(), patched_secs[i].size(),
                        flags);
        AddAutoSection(name, sec_va[i], s.size, sem);
      }
    }

    // Map synthetic .extern segment for imports.
    if (ext_len > 0) {
      std::vector<uint8_t> blrs(ext_len);
      for (uint32_t off = 0; off + 4 <= ext_len; off += 4) {
        wr_u32_be(blrs.data() + off, 0x4E800020u);
      }
      map_data_region(this, "rso_extern", ext_base, blrs.data(), blrs.size(), SegmentReadable | SegmentExecutable);
      AddAutoSection(".extern", ext_base, ext_len, ExternalSectionSemantics);
      if (!is_reopen) {
        for (size_t k = 0; k < imp_count; ++k) {
          define_maybe_demangled_symbol(this, ImportedFunctionSymbol, imp_names[k], imp_va[k]);
        }
      }
    }

    uint32_t entry = 0;
    if (hdr.prolog_section != 0 && hdr.prolog_section < hdr.num_sections && sec_va[hdr.prolog_section] != 0) {
      entry = sec_va[hdr.prolog_section] + hdr.prolog;
    }

    platform::apply_hardware_layout(this, true, kStandaloneRsoBase, is_reopen);

    if (!is_reopen) {
      store_gcwii_metadata(this, true, entry, 0, 0);

      // Define all exported symbols (16 bytes each: name_off, offset, sec_idx, elf_hash).
      const size_t exp_count = hdr.export_table_size / 16u;
      for (size_t k = 0; k < exp_count; ++k) {
        const uint8_t* e = bytes + hdr.export_table_offset + k * 16u;
        const uint32_t name_off = rd_u32_be(e);
        const uint32_t sym_off = rd_u32_be(e + 4);
        const uint32_t sec_idx = rd_u32_be(e + 8);
        if (sec_idx == 0 || sec_idx >= hdr.num_sections || sec_va[sec_idx] == 0) continue;
        if (sym_off >= hdr.sections[sec_idx].size) continue;
        const uint32_t va = sec_va[sec_idx] + sym_off;
        const std::string name = read_cstr(bytes + hdr.export_str_offset, fsize - hdr.export_str_offset, name_off);
        if (name.empty()) continue;
        const bool is_code = hdr.sections[sec_idx].executable;
        define_maybe_demangled_symbol(this, is_code ? FunctionSymbol : DataSymbol, name, va);
        if (is_code) {
          AddEntryPointForAnalysis(plat, va);
        }
      }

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
    return query_u64_metadata(const_cast<RsoBinaryView*>(this), "wii.entry").value_or(0);
  }
  BNEndianness PerformGetDefaultEndianness() const override { return BigEndian; }
  size_t PerformGetAddressSize() const override { return 4; }
};

class RsoBinaryViewType final : public BinaryViewType {
 public:
  RsoBinaryViewType() : BinaryViewType("Wii RSO", "Wii RSO") {}

  Ref<BinaryView> Create(BinaryView* data) override { return new RsoBinaryView(data); }

  bool IsTypeValidForData(BinaryView* data) override {
    if (!data) return false;
    const size_t fsize = data->GetLength();
    if (fsize < 0x58) return false;
    // Fast probe: RSO section table starts at 0x58 with at most 256*8 bytes (<= 0x858).
    DataBuffer head = data->ReadBuffer(0, std::min<size_t>(fsize, 0x1000u));
    RsoHeader hdr;
    return parse_rso_header(static_cast<const uint8_t*>(head.GetData()), fsize, hdr,
                            /*allow_sel=*/false, head.GetLength());
  }
};

}  // namespace

void register_rso_view() { BinaryViewType::Register(new RsoBinaryViewType()); }

}  // namespace wii::loader
