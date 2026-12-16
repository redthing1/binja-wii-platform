#include <algorithm>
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

// GCWIIEXE native multi-module bundle wire format (Big-Endian):
//   Header (32 bytes):
//     0x00 char[8]  "GCWIIEXE"
//     0x08 u32      version (1)
//     0x0C u32      flags   (bit 0: 1=Wii, 0=GameCube)
//     0x10 u32      num_modules
//     0x14 u32      num_symbols
//     0x18 u32      strtab_off
//     0x1C u32      strtab_size
//   Module entry (24 bytes each at 0x20):
//     0x00 u32      kind (1=DOL, 2=REL, 3=RSO, 4=SEL, 5=APPLOADER)
//     0x04 u32      name_off (offset in strtab)
//     0x08 u32      payload_off (file offset in GCWIIEXE)
//     0x0C u32      payload_size
//     0x10 u32      base_addr (0 = auto-place within ±32 MiB of main.dol!)
//     0x14 u32      module_id (REL ID override; 0 = from REL header)
//   Symbol entry (16 bytes each right after modules):
//     0x00 u32      addr
//     0x04 u32      size
//     0x08 u32      name_off (offset in strtab)
//     0x0C u32      kind (0=function, 1=data, 2=abs/label)

constexpr uint32_t kModDol = 1;
constexpr uint32_t kModRel = 2;
constexpr uint32_t kModRso = 3;
constexpr uint32_t kModSel = 4;
constexpr uint32_t kModApploader = 5;

struct BundleModule {
  uint32_t kind;
  std::string name;
  uint32_t payload_off;
  uint32_t payload_size;
  uint32_t base_addr;
  uint32_t module_id;
};

struct BundleSymbol {
  uint32_t addr;
  uint32_t size;
  std::string name;
  uint32_t kind;
};

std::string read_strtab(const uint8_t* base, size_t strtab_size, uint32_t off) {
  if (off >= strtab_size) return {};
  size_t end = off;
  while (end < strtab_size && base[end] != 0) ++end;
  return std::string(reinterpret_cast<const char*>(base + off), end - off);
}

bool parse_gcwiiexe(const uint8_t* data, size_t fsize, bool& out_is_wii, std::vector<BundleModule>& out_mods,
                    std::vector<BundleSymbol>& out_syms) {
  if (!data || fsize < 32 || std::memcmp(data, "GCWIIEXE", 8) != 0) {
    return false;
  }
  const uint32_t ver = rd_u32_be(data + 0x08);
  if (ver != 1) return false;
  const uint32_t flags = rd_u32_be(data + 0x0C);
  const uint32_t num_mods = rd_u32_be(data + 0x10);
  const uint32_t num_syms = rd_u32_be(data + 0x14);
  const uint32_t str_off = rd_u32_be(data + 0x18);
  const uint32_t str_sz = rd_u32_be(data + 0x1C);

  if (num_mods == 0 || num_mods > 4096 || num_syms > 1000000) return false;
  const uint64_t mod_table_end = 32ull + static_cast<uint64_t>(num_mods) * 24ull;
  const uint64_t sym_table_end = mod_table_end + static_cast<uint64_t>(num_syms) * 16ull;
  if (sym_table_end > fsize) return false;
  if (static_cast<uint64_t>(str_off) + str_sz > fsize) return false;

  out_is_wii = (flags & 1u) != 0;
  const uint8_t* strtab = data + str_off;

  out_mods.clear();
  out_mods.reserve(num_mods);
  for (uint32_t i = 0; i < num_mods; ++i) {
    const uint8_t* m = data + 32u + i * 24u;
    BundleModule bm;
    bm.kind = rd_u32_be(m + 0);
    bm.name = read_strtab(strtab, str_sz, rd_u32_be(m + 4));
    bm.payload_off = rd_u32_be(m + 8);
    bm.payload_size = rd_u32_be(m + 12);
    bm.base_addr = rd_u32_be(m + 16);
    bm.module_id = rd_u32_be(m + 20);
    if (static_cast<uint64_t>(bm.payload_off) + bm.payload_size > fsize) {
      return false;
    }
    out_mods.push_back(std::move(bm));
  }

  out_syms.clear();
  out_syms.reserve(num_syms);
  for (uint32_t i = 0; i < num_syms; ++i) {
    const uint8_t* s = data + mod_table_end + i * 16u;
    BundleSymbol bs;
    bs.addr = rd_u32_be(s + 0);
    bs.size = rd_u32_be(s + 4);
    bs.name = read_strtab(strtab, str_sz, rd_u32_be(s + 8));
    bs.kind = rd_u32_be(s + 12);
    if (!bs.name.empty()) {
      out_syms.push_back(std::move(bs));
    }
  }
  return true;
}

class GcWiiExeBinaryView final : public BinaryView {
 public:
  explicit GcWiiExeBinaryView(BinaryView* parent) : BinaryView("GC/Wii Bundle", parent->GetFile(), parent) {}

  bool Init() override {
    auto parent = GetParentView();
    if (!parent) return false;
    const size_t fsize = parent->GetLength();
    if (fsize < 32) return false;
    DataBuffer full = parent->ReadBuffer(0, fsize);
    if (full.GetLength() != fsize) return false;
    const auto* bytes = static_cast<const uint8_t*>(full.GetData());

    bool is_wii = false;
    std::vector<BundleModule> mods;
    std::vector<BundleSymbol> syms;
    if (!parse_gcwiiexe(bytes, fsize, is_wii, mods, syms)) {
      return false;
    }

    auto plat = Platform::GetByName(is_wii ? platform::kWiiPlatformName : platform::kGameCubePlatformName);
    if (!plat) return false;
    SetDefaultArchitecture(plat->GetArchitecture());
    SetDefaultPlatform(plat);

    const bool is_reopen = GetFile() && GetFile()->IsBackedByDatabase(GetTypeName());

    uint32_t entry_point = 0;
    uint32_t min_ram = 0xFFFFFFFFu;
    uint32_t max_dol_end = 0x80400000u;
    uint32_t app_start = 0;
    uint32_t app_end = 0;
    uint32_t dol_text_va[7]{};
    uint32_t dol_data_va[11]{};
    uint32_t dol_bss_va = 0;

    // 1. Load main DOL first (with exact BSS interval carving!).
    for (const auto& m : mods) {
      if (m.kind != kModDol) continue;
      DolImage dol;
      if (!parse_dol_header(bytes + m.payload_off, m.payload_size, dol)) {
        return false;
      }
      entry_point = dol.entry_point;
      if (dol.bss_size > 0) dol_bss_va = dol.bss_addr;
      std::vector<AddrRange> occupied;
      for (const auto& s : dol.sections) {
        if (s.is_text && s.index < 7) {
          dol_text_va[s.index] = s.vaddr;
        } else if (!s.is_text && s.index < 11) {
          dol_data_va[s.index] = s.vaddr;
        }
        if (s.vaddr >= 0x80000000u && s.vaddr < 0x84000000u) {
          min_ram = std::min(min_ram, s.vaddr);
          max_dol_end = std::max(max_dol_end, s.vaddr + s.size);
        }
        occupied.push_back(AddrRange{s.vaddr, s.vaddr + s.size});
        const uint32_t flags = s.is_text ? (SegmentReadable | SegmentExecutable) : (SegmentReadable | SegmentWritable);
        AddAutoSegment(s.vaddr, s.size, m.payload_off + s.file_offset, s.size, flags);
        const std::string name =
            s.is_text ? (s.index == 0 ? ".init" : ".text" + (s.index == 1 ? std::string() : std::to_string(s.index)))
                      : (".data" + std::to_string(s.index));
        AddAutoSection(name, s.vaddr, s.size, s.is_text ? ReadOnlyCodeSectionSemantics : ReadWriteDataSectionSemantics);
      }
      const auto bss_ranges = carve_bss_intervals(dol.bss_addr, dol.bss_size, occupied);
      for (size_t i = 0; i < bss_ranges.size(); ++i) {
        const auto& r = bss_ranges[i];
        if (r.start >= 0x80000000u && r.start < 0x84000000u) {
          min_ram = std::min(min_ram, r.start);
          max_dol_end = std::max(max_dol_end, r.end);
        }
        AddAutoSegment(r.start, r.end - r.start, 0, 0, SegmentReadable | SegmentWritable);
        const std::string bname = (i == 0) ? ".bss" : (".bss" + std::to_string(i));
        AddAutoSection(bname, r.start, r.end - r.start, ReadWriteDataSectionSemantics);
      }
      break;
    }

    // 2. Load Apploader if present (validate size, full range overlap, and optional trailer).
    auto range_overlaps_existing = [&](uint64_t start, uint64_t len) {
      const uint64_t end = start + len;
      for (const auto& seg : GetSegments()) {
        if (seg && seg->GetStart() < end && seg->GetEnd() > start) return true;
      }
      return false;
    };
    for (const auto& m : mods) {
      if (m.kind != kModApploader || m.payload_size < 0x40) continue;
      const uint32_t app_entry = rd_u32_be(bytes + m.payload_off + 0x10);
      const uint32_t body_sz = rd_u32_be(bytes + m.payload_off + 0x14);
      const uint32_t trailer_sz = rd_u32_be(bytes + m.payload_off + 0x18);
      if (body_sz < 0x20 || body_sz > 0x00400000u || trailer_sz > 0x00400000u) continue;
      if (0x20ull + body_sz + trailer_sz > m.payload_size) continue;
      if (!range_overlaps_existing(0x81200000ull, static_cast<uint64_t>(body_sz) + trailer_sz)) {
        AddAutoSegment(0x81200000u, body_sz, m.payload_off + 0x20u, body_sz,
                       SegmentReadable | SegmentWritable | SegmentExecutable);
        AddAutoSection(".apploader", 0x81200000u, body_sz, ReadOnlyCodeSectionSemantics);
        if (trailer_sz > 0) {
          AddAutoSegment(0x81200000u + body_sz, trailer_sz, m.payload_off + 0x20u + body_sz, trailer_sz,
                         SegmentReadable | SegmentWritable);
          AddAutoSection(".trailer", 0x81200000u + body_sz, trailer_sz, ReadWriteDataSectionSemantics);
        }
        app_start = 0x81200000u;
        app_end = 0x81200000u + body_sz + trailer_sz;
        if (!is_reopen && (app_entry & 3u) == 0 && app_entry >= 0x81200000u && app_entry < 0x81200000u + body_sz) {
          DefineAutoSymbol(new Symbol(FunctionSymbol, "apploader_entry", app_entry));
          AddEntryPointForAnalysis(plat, app_entry);
        }
      }
    }

    // 3. Place all RELs within ±32 MiB of main.dol (CRITICAL for R_PPC_REL24 reach!),
    //    using 64-bit checked cursor arithmetic and exact alignment span to avoid .apploader/overflow.
    constexpr uint64_t kMaxBundleVa = 0x83F00000ull;
    uint64_t mod_cursor =
        align_up64(std::max<uint64_t>(static_cast<uint64_t>(max_dol_end) + 0x10000ull, 0x80800000ull), 0x1000ull);
    auto avoid_apploader = [&](uint64_t cur, uint64_t span) -> uint64_t {
      if (app_start != 0 && cur < app_end && cur + span > app_start) {
        return align_up64(static_cast<uint64_t>(app_end) + 0x1000ull, 0x1000ull);
      }
      return cur;
    };

    struct LoadedRel {
      std::string name;
      uint32_t mod_id;
      RelHeader hdr;
      std::vector<uint8_t> raw;
      std::vector<uint32_t> sec_va;
      std::vector<std::vector<uint8_t>> patched_secs;
    };
    std::vector<LoadedRel> rels;
    std::unordered_map<uint32_t, size_t> rel_by_id;

    for (const auto& m : mods) {
      if (m.kind != kModRel) continue;
      LoadedRel lr;
      lr.name = m.name.empty() ? ("rel_" + std::to_string(rels.size())) : m.name;
      const uint8_t* mp = bytes + m.payload_off;
      if (m.payload_size >= 16 && std::memcmp(mp, "Yaz0", 4) == 0) {
        auto dec = decompress_yaz0(mp, m.payload_size);
        if (!dec) continue;
        lr.raw = std::move(*dec);
      } else {
        lr.raw.assign(mp, mp + m.payload_size);
      }
      if (!parse_rel_header(lr.raw.data(), lr.raw.size(), lr.hdr)) continue;
      lr.mod_id = (m.module_id != 0) ? m.module_id : lr.hdr.id;
      lr.sec_va.assign(lr.hdr.num_sections, 0);
      lr.patched_secs.resize(lr.hdr.num_sections);

      const uint64_t sec_align = std::max<uint32_t>(lr.hdr.align, 32);
      const uint64_t bss_align = std::max<uint32_t>(lr.hdr.bss_align, 32);
      uint64_t rel_span = lr.hdr.bss_size + bss_align;
      for (uint32_t i = 1; i < lr.hdr.num_sections; ++i) {
        const auto& s = lr.hdr.sections[i];
        if (s.size == 0) continue;
        const uint64_t a = s.is_bss ? bss_align : sec_align;
        rel_span += align_up64(s.size, a) + a;
      }
      uint64_t cur = (m.base_addr != 0) ? static_cast<uint64_t>(m.base_addr) : avoid_apploader(mod_cursor, rel_span);
      if (cur + rel_span > kMaxBundleVa) continue;
      if (cur >= 0x80000000ull && cur < 0x84000000ull) {
        min_ram = std::min<uint32_t>(min_ram, static_cast<uint32_t>(cur));
      }
      bool has_bss_sec = false;
      bool overflow = false;
      for (uint32_t i = 1; i < lr.hdr.num_sections; ++i) {
        const auto& s = lr.hdr.sections[i];
        if (s.size == 0) continue;
        if (s.is_bss) has_bss_sec = true;
        cur = align_up64(cur, s.is_bss ? bss_align : sec_align);
        if (cur + s.size > kMaxBundleVa) {
          overflow = true;
          break;
        }
        lr.sec_va[i] = static_cast<uint32_t>(cur);
        if (!s.is_bss) {
          lr.patched_secs[i].assign(lr.raw.begin() + s.file_offset, lr.raw.begin() + s.file_offset + s.size);
        }
        cur += s.size;
      }
      if (overflow) continue;
      if (!has_bss_sec && lr.hdr.bss_size > 0) {
        cur = align_up64(cur, bss_align);
        if (cur + lr.hdr.bss_size <= kMaxBundleVa) {
          const uint32_t bva = static_cast<uint32_t>(cur);
          if (lr.hdr.bss_section != 0 && lr.hdr.bss_section < lr.hdr.num_sections) {
            lr.sec_va[lr.hdr.bss_section] = bva;
          }
          AddAutoSegment(bva, lr.hdr.bss_size, 0, 0, SegmentReadable | SegmentWritable);
          AddAutoSection(lr.name + ".bss", bva, lr.hdr.bss_size, ReadWriteDataSectionSemantics);
          cur += lr.hdr.bss_size;
        }
      }
      if (m.base_addr == 0) {
        mod_cursor = align_up64(cur + 0x1000ull, 0x1000ull);
      }
      rel_by_id[lr.mod_id] = rels.size();
      rels.push_back(std::move(lr));
    }

    // 4. Parse SEL exports (DOL symbol export table) + RSO headers & virtual address layout
    //    BEFORE relocating RELs/RSOs so synthetic .extern stubs can serve BOTH unresolved
    //    cross-REL imports and unresolved RSO imports without colliding with .apploader!
    //    Per Wii RSO/SEL format (DOL_SECTION_NAMES / DOL_SECTION_ETI=241 / DOL_SECTION_ABS=65521):
    //    only section == 65521 carries an absolute VA; sections 1..13 & 241 are DOL section-relative.
    auto resolve_sel_section_va = [&](uint32_t sec_idx) -> uint32_t {
      switch (sec_idx) {
        case 1:
          return dol_text_va[0];  // .init
        case 2:
          return dol_text_va[1] ? dol_text_va[1] : dol_text_va[0];  // .text
        case 3:
          return dol_data_va[2];  // .ctors
        case 4:
          return dol_data_va[3];  // .dtors
        case 5:
          return dol_data_va[4];  // .rodata
        case 6:
          return dol_data_va[5];  // .data
        case 7:
          return dol_bss_va;  // .bss
        case 8:
          return dol_data_va[6];  // .sdata
        case 9:
          return dol_data_va[7];  // .sdata2
        case 241:
          return dol_data_va[1];  // extabindex
        default:
          return 0;
      }
    };
    std::unordered_map<std::string, uint32_t> global_exports;
    for (const auto& s : syms) {
      global_exports[s.name] = s.addr;
    }
    for (const auto& m : mods) {
      if (m.kind != kModSel) continue;
      RsoHeader sel;
      const uint8_t* sp = bytes + m.payload_off;
      if (!parse_rso_header(sp, m.payload_size, sel, /*allow_sel=*/true)) continue;
      const size_t exp_cnt = sel.export_table_size / 16u;
      for (size_t k = 0; k < exp_cnt; ++k) {
        const uint8_t* e = sp + sel.export_table_offset + k * 16u;
        const uint32_t name_off = rd_u32_be(e);
        const uint32_t val = rd_u32_be(e + 4);
        const uint32_t sec_idx = rd_u32_be(e + 8);
        const std::string name =
            read_strtab(sp + sel.export_str_offset, m.payload_size - sel.export_str_offset, name_off);
        if (name.empty()) continue;
        uint32_t resolved_va = 0;
        if (sec_idx == 65521u) {  // DOL_SECTION_ABS
          resolved_va = val;
        } else if (sec_idx == 0u && val >= 0x80000000u) {
          resolved_va = val;
        } else if (const uint32_t base = resolve_sel_section_va(sec_idx); base != 0) {
          resolved_va = base + val;
        }
        if (resolved_va != 0) {
          global_exports[name] = resolved_va;
          if (!is_reopen && GetSegmentAt(resolved_va) && !GetSymbolByAddress(resolved_va)) {
            const bool is_code = (sec_idx == 1u || sec_idx == 2u) || IsOffsetExecutable(resolved_va);
            define_maybe_demangled_symbol(this, is_code ? FunctionSymbol : DataSymbol, name, resolved_va,
                                          /*is_user=*/false);
          }
        }
      }
    }

    // Reserve RSO module virtual addresses & collect RSO exports.
    struct LoadedRso {
      std::string name;
      RsoHeader hdr;
      std::vector<uint8_t> raw;
      std::vector<uint32_t> sec_va;
      std::vector<std::vector<uint8_t>> patched_secs;
    };
    std::vector<LoadedRso> rsos;
    for (const auto& m : mods) {
      if (m.kind != kModRso) continue;
      LoadedRso lr;
      lr.name = m.name.empty() ? ("rso_" + std::to_string(rsos.size())) : m.name;
      const uint8_t* mp = bytes + m.payload_off;
      lr.raw.assign(mp, mp + m.payload_size);
      if (!parse_rso_header(lr.raw.data(), lr.raw.size(), lr.hdr, /*allow_sel=*/false)) continue;
      infer_rso_executable_sections(lr.raw.data(), lr.raw.size(), lr.hdr);
      lr.sec_va.assign(lr.hdr.num_sections, 0);
      lr.patched_secs.resize(lr.hdr.num_sections);

      uint64_t rso_span = 0;
      for (uint32_t i = 1; i < lr.hdr.num_sections; ++i) {
        if (lr.hdr.sections[i].size == 0) continue;
        rso_span += align_up64(lr.hdr.sections[i].size, 32) + 32;
      }
      uint64_t cur = (m.base_addr != 0) ? static_cast<uint64_t>(m.base_addr) : avoid_apploader(mod_cursor, rso_span);
      if (cur + rso_span > kMaxBundleVa) continue;
      if (cur >= 0x80000000ull && cur < 0x84000000ull) {
        min_ram = std::min<uint32_t>(min_ram, static_cast<uint32_t>(cur));
      }
      bool overflow = false;
      for (uint32_t i = 1; i < lr.hdr.num_sections; ++i) {
        const auto& s = lr.hdr.sections[i];
        if (s.size == 0) continue;
        cur = align_up64(cur, 32);
        if (cur + s.size > kMaxBundleVa) {
          overflow = true;
          break;
        }
        lr.sec_va[i] = static_cast<uint32_t>(cur);
        if (!s.is_bss) {
          lr.patched_secs[i].assign(lr.raw.begin() + s.file_offset, lr.raw.begin() + s.file_offset + s.size);
        }
        cur += s.size;
      }
      if (overflow) continue;
      if (m.base_addr == 0) {
        mod_cursor = align_up64(cur + 0x1000ull, 0x1000ull);
      }

      // Register exports in global map for cross-RSO linking.
      const size_t exp_cnt = lr.hdr.export_table_size / 16u;
      for (size_t k = 0; k < exp_cnt; ++k) {
        const uint8_t* e = lr.raw.data() + lr.hdr.export_table_offset + k * 16u;
        const uint32_t name_off = rd_u32_be(e);
        const uint32_t sym_off = rd_u32_be(e + 4);
        const uint32_t sec_idx = rd_u32_be(e + 8);
        if (sec_idx == 0 || sec_idx >= lr.hdr.num_sections || lr.sec_va[sec_idx] == 0) continue;
        if (sym_off >= lr.hdr.sections[sec_idx].size) continue;
        const std::string ename =
            read_strtab(lr.raw.data() + lr.hdr.export_str_offset, lr.raw.size() - lr.hdr.export_str_offset, name_off);
        if (!ename.empty()) {
          global_exports[ename] = lr.sec_va[sec_idx] + sym_off;
        }
      }
      rsos.push_back(std::move(lr));
    }

    // Pre-scan unresolved REL & RSO imports (including max RSO addend per import) so `.extern`
    // avoids `.apploader` at 0x81200000 and gives every import a non-overlapping slot span!
    constexpr size_t kMaxBundleRelocs = 2000000u;
    std::vector<std::string> ext_order;
    std::unordered_map<std::string, uint32_t> ext_max_addend;
    auto register_ext_stub = [&](const std::string& name, uint32_t addend) {
      if (name.empty()) return;
      auto it = ext_max_addend.find(name);
      if (it == ext_max_addend.end()) {
        if (ext_order.size() >= 65536u) return;
        ext_order.push_back(name);
        ext_max_addend.emplace(name, addend <= 0x10000u ? addend : 0u);
      } else if (addend <= 0x10000u && addend > it->second) {
        it->second = addend;
      }
    };

    for (const auto& lr : rels) {
      size_t mod_relocs = 0;
      std::unordered_set<uint32_t> seen_rel_offs;
      const size_t imp_count = lr.hdr.imp_size / 8u;
      for (size_t k = 0; k < imp_count && mod_relocs < kMaxBundleRelocs; ++k) {
        const uint32_t target_mod = rd_u32_be(lr.raw.data() + lr.hdr.imp_offset + k * 8u);
        const uint32_t rel_start = rd_u32_be(lr.raw.data() + lr.hdr.imp_offset + k * 8u + 4u);
        if (!seen_rel_offs.insert(rel_start).second) continue;
        if (target_mod == 0 || rel_by_id.count(target_mod)) continue;
        uint64_t rel_off = rel_start;
        while (rel_off + 8ull <= lr.raw.size() && mod_relocs < kMaxBundleRelocs) {
          ++mod_relocs;
          const uint8_t rtype = lr.raw[rel_off + 2];
          const uint8_t target_sec = lr.raw[rel_off + 3];
          const uint32_t addend = rd_u32_be(lr.raw.data() + rel_off + 4);
          rel_off += 8ull;
          if (rtype == 203u) break;
          if (rtype == 201u || rtype == 202u || rtype == 204u) continue;
          register_ext_stub(
              "rel" + std::to_string(target_mod) + "_s" + std::to_string(target_sec) + "_" + hex_u32(addend), 0u);
        }
      }
    }
    for (const auto& lr : rsos) {
      const size_t imp_cnt = lr.hdr.import_table_size / 12u;
      std::vector<std::string> inames(imp_cnt);
      for (size_t k = 0; k < imp_cnt; ++k) {
        const uint8_t* e = lr.raw.data() + lr.hdr.import_table_offset + k * 12u;
        inames[k] = read_strtab(lr.raw.data() + lr.hdr.import_str_offset, lr.raw.size() - lr.hdr.import_str_offset,
                                rd_u32_be(e));
        if (!inames[k].empty() && !global_exports.count(inames[k])) {
          register_ext_stub(inames[k], 0u);
        }
      }
      for (size_t k = 0; k < lr.hdr.external_rel_size / 12u; ++k) {
        const uint8_t* e = lr.raw.data() + lr.hdr.external_rel_offset + k * 12u;
        const uint32_t imp_idx = rd_u32_be(e + 4) >> 8;
        const uint32_t addend = rd_u32_be(e + 8);
        if (imp_idx < imp_cnt && !inames[imp_idx].empty() && !global_exports.count(inames[imp_idx])) {
          register_ext_stub(inames[imp_idx], addend);
        }
      }
    }

    uint64_t total_ext_span = 0;
    for (const auto& name : ext_order) {
      total_ext_span += align_up64(static_cast<uint64_t>(ext_max_addend[name]) + 4ull, 4ull);
    }
    std::unordered_map<std::string, uint32_t> bundle_ext_map;
    std::vector<std::pair<uint32_t, std::string>> bundle_ext_syms;
    const uint64_t bundle_ext_base64 =
        avoid_apploader(align_up64(mod_cursor + 0x4000ull, 0x1000ull), std::max<uint64_t>(total_ext_span, 4ull));
    uint64_t bundle_ext_next = bundle_ext_base64;
    if (total_ext_span > 0 && bundle_ext_base64 + total_ext_span <= kMaxBundleVa) {
      for (const auto& name : ext_order) {
        const uint64_t stride = align_up64(static_cast<uint64_t>(ext_max_addend[name]) + 4ull, 4ull);
        const uint32_t sva = static_cast<uint32_t>(bundle_ext_next);
        bundle_ext_next += stride;
        bundle_ext_map.emplace(name, sva);
        bundle_ext_syms.emplace_back(sva, name);
      }
    }

    // Relocate & map all RELs (resolving DOL mod 0, bundled cross-REL targets, AND .extern stubs).
    for (size_t ridx = 0; ridx < rels.size(); ++ridx) {
      auto& lr = rels[ridx];
      size_t mod_relocs = 0;
      std::unordered_set<uint32_t> seen_rel_offs;
      const size_t imp_count = lr.hdr.imp_size / 8u;
      for (size_t k = 0; k < imp_count && mod_relocs < kMaxBundleRelocs; ++k) {
        const uint32_t target_mod = rd_u32_be(lr.raw.data() + lr.hdr.imp_offset + k * 8u);
        const uint32_t rel_start = rd_u32_be(lr.raw.data() + lr.hdr.imp_offset + k * 8u + 4u);
        if (!seen_rel_offs.insert(rel_start).second) continue;
        uint64_t rel_off = rel_start;
        uint32_t cur_sec = 0;
        uint64_t write_off = 0;
        while (rel_off + 8ull <= lr.raw.size() && mod_relocs < kMaxBundleRelocs) {
          ++mod_relocs;
          const uint16_t delta = rd_u16_be(lr.raw.data() + rel_off);
          const uint8_t rtype = lr.raw[rel_off + 2];
          const uint8_t target_sec = lr.raw[rel_off + 3];
          const uint32_t addend = rd_u32_be(lr.raw.data() + rel_off + 4);
          rel_off += 8ull;
          if (rtype == 203u) break;
          if (rtype == 202u) {
            cur_sec = target_sec;
            write_off = 0;
            continue;
          }
          write_off += delta;
          if (rtype == 201u || rtype == 204u) continue;
          if (cur_sec == 0 || cur_sec >= lr.hdr.num_sections || lr.patched_secs[cur_sec].empty()) {
            continue;
          }
          if (write_off + 2ull > lr.patched_secs[cur_sec].size()) continue;

          uint32_t target_va = 0;
          if (target_mod == 0) {
            target_va = addend;  // Main DOL absolute virtual address!
          } else if (auto it = rel_by_id.find(target_mod); it != rel_by_id.end()) {
            const auto& tgt_rel = rels[it->second];
            if (target_sec < tgt_rel.hdr.num_sections && tgt_rel.sec_va[target_sec] != 0) {
              target_va = tgt_rel.sec_va[target_sec] + addend;
            } else {
              continue;
            }
          } else {
            const std::string skey =
                "rel" + std::to_string(target_mod) + "_s" + std::to_string(target_sec) + "_" + hex_u32(addend);
            auto eit = bundle_ext_map.find(skey);
            if (eit == bundle_ext_map.end()) continue;
            target_va = eit->second;
          }

          apply_ppc_reloc_bytes(lr.patched_secs[cur_sec].data() + write_off,
                                lr.patched_secs[cur_sec].size() - static_cast<size_t>(write_off),
                                lr.sec_va[cur_sec] + static_cast<uint32_t>(write_off), target_va, rtype);
        }
      }

      // Map relocated REL sections into view via MemoryMap (unique region key per module+section!).
      for (uint32_t i = 1; i < lr.hdr.num_sections; ++i) {
        const auto& s = lr.hdr.sections[i];
        if (s.size == 0) continue;
        const uint32_t flags =
            s.executable ? (SegmentReadable | SegmentExecutable) : (SegmentReadable | SegmentWritable);
        const std::string sname = lr.name + (s.is_bss ? (".bss_" + std::to_string(i))
                                                      : ((s.executable ? ".text_" : ".data_") + std::to_string(i)));
        if (s.is_bss) {
          AddAutoSegment(lr.sec_va[i], s.size, 0, 0, SegmentReadable | SegmentWritable);
        } else {
          map_data_region(this, "rel_" + std::to_string(ridx) + "_s" + std::to_string(i), lr.sec_va[i],
                          lr.patched_secs[i].data(), lr.patched_secs[i].size(), flags);
        }
        AddAutoSection(sname, lr.sec_va[i], s.size,
                       s.executable ? ReadOnlyCodeSectionSemantics : ReadWriteDataSectionSemantics);
      }
      if (!is_reopen) {
        auto add_rel_fn = [&](uint8_t sec, uint32_t off, const char* suffix) {
          if (sec != 0 && sec < lr.hdr.num_sections && lr.sec_va[sec] != 0) {
            const uint32_t va = lr.sec_va[sec] + off;
            DefineAutoSymbol(new Symbol(FunctionSymbol, lr.name + "_" + suffix, va));
            AddEntryPointForAnalysis(plat, va);
          }
        };
        add_rel_fn(lr.hdr.prolog_section, lr.hdr.prolog, "prolog");
        add_rel_fn(lr.hdr.epilog_section, lr.hdr.epilog, "epilog");
        add_rel_fn(lr.hdr.unresolved_section, lr.hdr.unresolved, "unresolved");
      }
    }

    // Relocate & map all RSOs.
    for (size_t ridx = 0; ridx < rsos.size(); ++ridx) {
      auto& lr = rsos[ridx];
      auto file_off_to_sec = [&](uint32_t foff, uint32_t& out_sec, uint32_t& out_off) -> bool {
        for (uint32_t i = 1; i < lr.hdr.num_sections; ++i) {
          const auto& s = lr.hdr.sections[i];
          if (!s.is_bss && s.size > 0 && foff >= s.file_offset && foff < s.file_offset + s.size) {
            out_sec = i;
            out_off = foff - s.file_offset;
            return true;
          }
        }
        return false;
      };
      // Internal relocs
      for (size_t k = 0; k < lr.hdr.internal_rel_size / 12u; ++k) {
        const uint8_t* e = lr.raw.data() + lr.hdr.internal_rel_offset + k * 12u;
        const uint32_t foff = rd_u32_be(e);
        const uint32_t info = rd_u32_be(e + 4);
        const uint32_t addend = rd_u32_be(e + 8);
        const uint32_t tsec = info >> 8;
        uint32_t psec = 0, poff = 0;
        if (!file_off_to_sec(foff, psec, poff) || tsec >= lr.hdr.num_sections || lr.sec_va[tsec] == 0 ||
            poff + 2u > lr.patched_secs[psec].size()) {
          continue;
        }
        apply_ppc_reloc_bytes(lr.patched_secs[psec].data() + poff, lr.patched_secs[psec].size() - poff,
                              lr.sec_va[psec] + poff, lr.sec_va[tsec] + addend, static_cast<uint8_t>(info & 0xFFu));
      }
      // External relocs resolved against SEL + RSO global_exports (or synthetic .extern stub).
      const size_t imp_cnt = lr.hdr.import_table_size / 12u;
      std::vector<uint32_t> imp_va(imp_cnt, 0);
      for (size_t k = 0; k < imp_cnt; ++k) {
        const uint8_t* e = lr.raw.data() + lr.hdr.import_table_offset + k * 12u;
        const std::string iname = read_strtab(lr.raw.data() + lr.hdr.import_str_offset,
                                              lr.raw.size() - lr.hdr.import_str_offset, rd_u32_be(e));
        if (auto it = global_exports.find(iname); it != global_exports.end()) {
          imp_va[k] = it->second;
        } else if (auto eit = bundle_ext_map.find(iname); eit != bundle_ext_map.end()) {
          imp_va[k] = eit->second;
        }
      }
      for (size_t k = 0; k < lr.hdr.external_rel_size / 12u; ++k) {
        const uint8_t* e = lr.raw.data() + lr.hdr.external_rel_offset + k * 12u;
        const uint32_t foff = rd_u32_be(e);
        const uint32_t info = rd_u32_be(e + 4);
        const uint32_t addend = rd_u32_be(e + 8);
        const uint32_t imp_idx = info >> 8;
        uint32_t psec = 0, poff = 0;
        if (!file_off_to_sec(foff, psec, poff) || imp_idx >= imp_cnt || imp_va[imp_idx] == 0 ||
            poff + 2u > lr.patched_secs[psec].size()) {
          continue;
        }
        apply_ppc_reloc_bytes(lr.patched_secs[psec].data() + poff, lr.patched_secs[psec].size() - poff,
                              lr.sec_va[psec] + poff, imp_va[imp_idx] + addend, static_cast<uint8_t>(info & 0xFFu));
      }

      for (uint32_t i = 1; i < lr.hdr.num_sections; ++i) {
        const auto& s = lr.hdr.sections[i];
        if (s.size == 0) continue;
        const uint32_t flags =
            s.executable ? (SegmentReadable | SegmentExecutable) : (SegmentReadable | SegmentWritable);
        const std::string sname = lr.name + (s.is_bss ? (".bss_" + std::to_string(i))
                                                      : ((s.executable ? ".text_" : ".data_") + std::to_string(i)));
        if (s.is_bss) {
          AddAutoSegment(lr.sec_va[i], s.size, 0, 0, SegmentReadable | SegmentWritable);
        } else {
          map_data_region(this, "rso_" + std::to_string(ridx) + "_s" + std::to_string(i), lr.sec_va[i],
                          lr.patched_secs[i].data(), lr.patched_secs[i].size(), flags);
        }
        AddAutoSection(sname, lr.sec_va[i], s.size,
                       s.executable ? ReadOnlyCodeSectionSemantics : ReadWriteDataSectionSemantics);
      }
      if (!is_reopen) {
        for (size_t k = 0; k < lr.hdr.export_table_size / 16u; ++k) {
          const uint8_t* e = lr.raw.data() + lr.hdr.export_table_offset + k * 16u;
          const uint32_t name_off = rd_u32_be(e);
          const uint32_t sym_off = rd_u32_be(e + 4);
          const uint32_t sec_idx = rd_u32_be(e + 8);
          if (sec_idx == 0 || sec_idx >= lr.hdr.num_sections || lr.sec_va[sec_idx] == 0) continue;
          if (sym_off >= lr.hdr.sections[sec_idx].size) continue;
          const std::string ename =
              read_strtab(lr.raw.data() + lr.hdr.export_str_offset, lr.raw.size() - lr.hdr.export_str_offset, name_off);
          if (ename.empty()) continue;
          const uint32_t va = lr.sec_va[sec_idx] + sym_off;
          const bool is_code = lr.hdr.sections[sec_idx].executable;
          define_maybe_demangled_symbol(this, is_code ? FunctionSymbol : DataSymbol, ename, va);
          if (is_code) {
            AddEntryPointForAnalysis(plat, va);
          }
        }
        auto add_rso_fn = [&](uint8_t sec, uint32_t off, const char* suffix) {
          if (sec != 0 && sec < lr.hdr.num_sections && lr.sec_va[sec] != 0) {
            const uint32_t va = lr.sec_va[sec] + off;
            DefineAutoSymbol(new Symbol(FunctionSymbol, lr.name + "_" + suffix, va));
            AddEntryPointForAnalysis(plat, va);
          }
        };
        add_rso_fn(lr.hdr.prolog_section, lr.hdr.prolog, "prolog");
        add_rso_fn(lr.hdr.epilog_section, lr.hdr.epilog, "epilog");
        add_rso_fn(lr.hdr.unresolved_section, lr.hdr.unresolved, "unresolved");
      }
    }

    if (!bundle_ext_syms.empty()) {
      const uint32_t ext_len = static_cast<uint32_t>(bundle_ext_next - bundle_ext_base64);
      std::vector<uint8_t> blrs(ext_len);
      for (uint32_t off = 0; off + 4 <= ext_len; off += 4) {
        wr_u32_be(blrs.data() + off, 0x4E800020u);
      }
      map_data_region(this, "bundle_extern", static_cast<uint32_t>(bundle_ext_base64), blrs.data(), blrs.size(),
                      SegmentReadable | SegmentExecutable);
      AddAutoSection(".extern", static_cast<uint32_t>(bundle_ext_base64), ext_len, ExternalSectionSemantics);
      if (!is_reopen) {
        for (const auto& [addr, name] : bundle_ext_syms) {
          define_maybe_demangled_symbol(this, ImportedFunctionSymbol, name, addr);
        }
      }
    }

    platform::apply_hardware_layout(this, is_wii, min_ram, is_reopen);

    if (!is_reopen) {
      for (const auto& s : syms) {
        if (!GetSegmentAt(s.addr)) continue;
        const BNSymbolType st = (s.kind == 0) ? FunctionSymbol : DataSymbol;
        if (!GetSymbolByAddress(s.addr)) {
          define_maybe_demangled_symbol(this, st, s.name, s.addr);
        }
        if (s.kind == 0) {
          AddFunctionForAnalysis(plat, s.addr, /*autoDiscovered=*/true);
        }
      }

      // Discover r2/r13 from DOL entry (and check bundled symbols for _SDA_BASE_/_SDA2_BASE_).
      auto sda = discover_sda_bases(this, entry_point);
      if (auto it = global_exports.find("_SDA2_BASE_"); it != global_exports.end() && it->second) {
        sda.sda2_base = it->second;
      }
      if (auto it = global_exports.find("_SDA_BASE_"); it != global_exports.end() && it->second) {
        sda.sda_base = it->second;
      }
      store_gcwii_metadata(this, is_wii, entry_point, sda.sda2_base, sda.sda_base);

      if (entry_point != 0) {
        DefineAutoSymbol(new Symbol(FunctionSymbol, "__start", entry_point));
        AddEntryPointForAnalysis(plat, entry_point);
      }
    }
    return true;
  }

  bool PerformIsExecutable() const override { return true; }
  uint64_t PerformGetEntryPoint() const override {
    return query_u64_metadata(const_cast<GcWiiExeBinaryView*>(this), "wii.entry").value_or(0);
  }
  BNEndianness PerformGetDefaultEndianness() const override { return BigEndian; }
  size_t PerformGetAddressSize() const override { return 4; }
};

class GcWiiExeBinaryViewType final : public BinaryViewType {
 public:
  GcWiiExeBinaryViewType() : BinaryViewType("GC/Wii Bundle", "GC/Wii Bundle") {}

  Ref<BinaryView> Create(BinaryView* data) override { return new GcWiiExeBinaryView(data); }

  bool IsTypeValidForData(BinaryView* data) override {
    if (!data || data->GetLength() < 32) return false;
    DataBuffer hdr = data->ReadBuffer(0, 12);
    if (hdr.GetLength() < 12) return false;
    const auto* p = static_cast<const uint8_t*>(hdr.GetData());
    return std::memcmp(p, "GCWIIEXE", 8) == 0 && rd_u32_be(p + 8) == 1;
  }
};

}  // namespace

void register_gcwiiexe_view() { BinaryViewType::Register(new GcWiiExeBinaryViewType()); }

}  // namespace wii::loader
