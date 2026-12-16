#include "loader/common.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <unordered_set>

#include "demangle/cw_demangler.hpp"
#include "ppc/registers.hpp"
#include "util.hpp"

namespace wii::loader {

using namespace BinaryNinja;

bool is_gcwii_ram_addr(uint32_t addr) {
  // MEM1 cached (0x80000000..0x817FFFFF, devkit up to 0x83FFFFFF) / uncached (0xC0..0xC3)
  // MEM2 cached (0x90000000..0x93FFFFFF, devkit up to 0x97FFFFFF) / uncached (0xD0..0xD7)
  // Physical MEM1/MEM2 (rare early DOLs / IPL): 0x00003000..0x017FFFFF, 0x10000000..0x13FFFFFF
  if (addr >= 0x80000000u && addr < 0x84000000u) return true;
  if (addr >= 0x90000000u && addr < 0x98000000u) return true;
  if (addr >= 0xC0000000u && addr < 0xC4000000u) return true;
  if (addr >= 0xD0000000u && addr < 0xD8000000u) return true;
  if (addr >= 0x00003000u && addr < 0x01800000u) return true;
  if (addr >= 0x10000000u && addr < 0x14000000u) return true;
  return false;
}

namespace {

bool is_gcwii_ram_span(uint32_t addr, uint32_t size) {
  if (size == 0) return false;
  const uint64_t start = addr;
  const uint64_t end = start + size;
  auto in_range = [&](uint64_t lo, uint64_t hi) { return start >= lo && end <= hi; };
  return in_range(0x80000000ull, 0x84000000ull) || in_range(0x90000000ull, 0x98000000ull) ||
         in_range(0xC0000000ull, 0xC4000000ull) || in_range(0xD0000000ull, 0xD8000000ull) ||
         in_range(0x00003000ull, 0x01800000ull) || in_range(0x10000000ull, 0x14000000ull);
}

bool is_mem2_addr(uint32_t addr) {
  const uint32_t hi = addr & 0xF0000000u;
  return hi == 0x90000000u || hi == 0xD0000000u || hi == 0x10000000u;
}

}  // namespace

std::optional<std::vector<uint8_t>> decompress_yaz0(const uint8_t* data, size_t size, size_t max_out,
                                                    uint32_t* out_uncomp_size) {
  if (!data || size < 16 || std::memcmp(data, "Yaz0", 4) != 0) {
    return std::nullopt;
  }
  const uint32_t uncomp_size = rd_u32_be(data + 4);
  // Sanity cap: 64 MiB (MEM2 size) prevents malformed headers from OOMing.
  if (uncomp_size == 0 || uncomp_size > 64u * 1024u * 1024u) {
    return std::nullopt;
  }
  if (out_uncomp_size) {
    *out_uncomp_size = uncomp_size;
  }
  const size_t target_size = (max_out > 0 && max_out < uncomp_size) ? max_out : static_cast<size_t>(uncomp_size);
  std::vector<uint8_t> out;
  // Cap initial reservation proportionally to compressed input to prevent upfront 64 MiB alloc DoS on tiny corrupt
  // payloads.
  const size_t safe_reserve = std::min<size_t>(target_size, std::min<size_t>(size, 4u * 1024u * 1024u) * 16u + 4096u);
  out.reserve(safe_reserve);
  size_t src = 16;
  uint8_t group_hdr = 0;
  int group_bits = 0;

  while (out.size() < target_size) {
    if (group_bits == 0) {
      if (src >= size) return std::nullopt;
      group_hdr = data[src++];
      group_bits = 8;
    }
    if (group_hdr & 0x80u) {
      if (src >= size) return std::nullopt;
      out.push_back(data[src++]);
    } else {
      if (src + 2 > size) return std::nullopt;
      const uint8_t b1 = data[src++];
      const uint8_t b2 = data[src++];
      const size_t dist = ((static_cast<size_t>(b1 & 0x0Fu) << 8) | b2) + 1u;
      size_t count = static_cast<size_t>(b1 >> 4);
      if (count == 0) {
        if (src >= size) return std::nullopt;
        count = static_cast<size_t>(data[src++]) + 0x12u;
      } else {
        count += 2u;
      }
      if (dist > out.size()) return std::nullopt;
      for (size_t i = 0; i < count && out.size() < target_size; ++i) {
        const uint8_t byte = out[out.size() - dist];
        out.push_back(byte);
      }
    }
    group_hdr = static_cast<uint8_t>(group_hdr << 1);
    --group_bits;
  }
  return out;
}

bool parse_dol_header(const uint8_t* data, size_t file_size, DolImage& out) {
  if (!data || file_size < 0x100) {
    return false;
  }
  // Reject well-known magic headers so DOL never hijacks ELF/PE/Mach-O/RSO/Yaz0/etc.
  if (std::memcmp(data,
                  "\x7F"
                  "ELF",
                  4) == 0 ||
      std::memcmp(data, "Yaz0", 4) == 0 || std::memcmp(data, "GCWIIEXE", 8) == 0 ||
      std::memcmp(data, "GCDSP\0", 6) == 0 || std::memcmp(data, "MZ", 2) == 0 ||
      std::memcmp(data,
                  "U\xAA"
                  "8-",
                  4) == 0) {
    return false;
  }
  // Reserved padding 0xE4..0x100 MUST be all zero on valid DOL files.
  for (size_t i = 0xE4; i < 0x100; ++i) {
    if (data[i] != 0) {
      return false;
    }
  }

  out = DolImage{};
  out.bss_addr = rd_u32_be(data + 0xD8);
  out.bss_size = rd_u32_be(data + 0xDC);
  out.entry_point = rd_u32_be(data + 0xE0);

  if ((out.entry_point & 3u) != 0 || !is_gcwii_ram_addr(out.entry_point)) {
    return false;
  }
  if (out.bss_size > 0) {
    if (!is_gcwii_ram_span(out.bss_addr, out.bss_size) || out.bss_size > 0x04000000u) {
      return false;
    }
  }

  bool entry_in_text = false;
  size_t text_count = 0;

  for (uint8_t i = 0; i < 18; ++i) {
    const uint32_t off = rd_u32_be(data + i * 4u);
    const uint32_t addr = rd_u32_be(data + 0x48u + i * 4u);
    const uint32_t sz = rd_u32_be(data + 0x90u + i * 4u);
    if (sz == 0) {
      if (off != 0 && off >= file_size) {
        return false;
      }
      continue;
    }
    if (off < 0x100u || static_cast<uint64_t>(off) + sz > file_size) {
      return false;
    }
    if (!is_gcwii_ram_span(addr, sz)) {
      return false;
    }
    const bool is_text = (i < 7);
    if (is_text) {
      ++text_count;
      if (out.entry_point >= addr && out.entry_point < addr + sz) {
        entry_in_text = true;
      }
    }
    out.sections.push_back(DolSection{off, addr, sz, is_text, is_text ? i : static_cast<uint8_t>(i - 7)});
  }

  return text_count > 0 && entry_in_text;
}

bool parse_rel_header(const uint8_t* data, size_t file_size, RelHeader& out, size_t avail_bytes) {
  if (avail_bytes == 0) {
    avail_bytes = file_size;
  }
  if (!data || file_size < 0x40 || avail_bytes < 0x40) {
    return false;
  }
  out = RelHeader{};
  out.id = rd_u32_be(data + 0x00);
  const uint32_t next_ptr = rd_u32_be(data + 0x04);
  const uint32_t prev_ptr = rd_u32_be(data + 0x08);
  out.num_sections = rd_u32_be(data + 0x0C);
  out.section_info_offset = rd_u32_be(data + 0x10);
  out.name_offset = rd_u32_be(data + 0x14);
  out.name_size = rd_u32_be(data + 0x18);
  out.version = rd_u32_be(data + 0x1C);

  // On-disk REL files always have next==0, prev==0, version in {1,2,3}, reasonable section count.
  if (next_ptr != 0 || prev_ptr != 0 || out.version < 1 || out.version > 3) {
    return false;
  }
  if (out.num_sections < 2 || out.num_sections > 256) {
    return false;
  }
  const size_t hdr_size = (out.version == 1) ? 0x40u : (out.version == 2 ? 0x48u : 0x4Cu);
  if (file_size < hdr_size || avail_bytes < hdr_size) {
    return false;
  }
  if (out.section_info_offset < hdr_size ||
      static_cast<uint64_t>(out.section_info_offset) + out.num_sections * 8ull > file_size ||
      static_cast<uint64_t>(out.section_info_offset) + out.num_sections * 8ull > avail_bytes) {
    return false;
  }

  out.bss_size = rd_u32_be(data + 0x20);
  out.rel_offset = rd_u32_be(data + 0x24);
  out.imp_offset = rd_u32_be(data + 0x28);
  out.imp_size = rd_u32_be(data + 0x2C);
  out.prolog_section = data[0x30];
  out.epilog_section = data[0x31];
  out.unresolved_section = data[0x32];
  out.bss_section = data[0x33];
  out.prolog = rd_u32_be(data + 0x34);
  out.epilog = rd_u32_be(data + 0x38);
  out.unresolved = rd_u32_be(data + 0x3C);
  if (out.version >= 2) {
    out.align = rd_u32_be(data + 0x40);
    out.bss_align = rd_u32_be(data + 0x44);
    auto valid_align = [](uint32_t a) { return a == 0 || (a <= 0x10000u && (a & (a - 1u)) == 0); };
    if (!valid_align(out.align) || !valid_align(out.bss_align)) {
      return false;
    }
  }
  if (out.version >= 3) {
    out.fix_size = rd_u32_be(data + 0x48);
  }
  if (out.bss_size > 0x04000000u) {
    return false;
  }

  if (out.imp_size > 0) {
    if ((out.imp_size & 7u) != 0 || static_cast<uint64_t>(out.imp_offset) + out.imp_size > file_size) {
      return false;
    }
  }
  if (out.rel_offset >= file_size && out.imp_size > 0) {
    return false;
  }
  if (out.prolog_section >= out.num_sections || out.epilog_section >= out.num_sections ||
      out.unresolved_section >= out.num_sections) {
    return false;
  }

  // Validate section table (section 0 is always empty null section).
  out.sections.resize(out.num_sections);
  size_t non_empty = 0;
  for (uint32_t i = 0; i < out.num_sections; ++i) {
    const uint32_t raw_off = rd_u32_be(data + out.section_info_offset + i * 8u);
    const uint32_t sz = rd_u32_be(data + out.section_info_offset + i * 8u + 4u);
    const bool exec = (raw_off & 1u) != 0;
    const uint32_t off = raw_off & ~1u;
    if (i == 0 && (raw_off != 0 || sz != 0)) {
      return false;
    }
    const bool is_bss = (off == 0 && sz != 0);
    if (is_bss && sz > 0x04000000u) {
      return false;
    }
    if (off != 0 && static_cast<uint64_t>(off) + sz > file_size) {
      return false;
    }
    if (sz != 0) ++non_empty;
    out.sections[i] = RelSectionInfo{off, sz, exec && !is_bss, is_bss};
  }
  if (out.bss_section != 0 && out.bss_section < out.num_sections && out.sections[out.bss_section].size == 0 &&
      out.bss_size > 0) {
    out.sections[out.bss_section] = RelSectionInfo{0, out.bss_size, false, true};
    ++non_empty;
  }
  if (non_empty == 0) {
    return false;
  }
  // Check prolog/epilog/unresolved offsets fit in their declared non-BSS sections and are 4-byte aligned.
  auto valid_rel_entry = [&](uint8_t sec, uint32_t off) {
    if (sec == 0) return true;
    return sec < out.num_sections && !out.sections[sec].is_bss && (off & 3u) == 0 && off < out.sections[sec].size;
  };
  if (!valid_rel_entry(out.prolog_section, out.prolog) || !valid_rel_entry(out.epilog_section, out.epilog) ||
      !valid_rel_entry(out.unresolved_section, out.unresolved)) {
    return false;
  }
  return true;
}

bool parse_rso_header(const uint8_t* data, size_t file_size, RsoHeader& out, bool allow_sel, size_t avail_bytes) {
  if (avail_bytes == 0) {
    avail_bytes = file_size;
  }
  if (!data || file_size < 0x58 || avail_bytes < 0x58) {
    return false;
  }
  // RSO begins with OSModuleLink (next=0, prev=0) on disk.
  if (rd_u32_be(data + 0x00) != 0 || rd_u32_be(data + 0x04) != 0) {
    return false;
  }
  out = RsoHeader{};
  out.num_sections = rd_u32_be(data + 0x08);
  out.section_info_offset = rd_u32_be(data + 0x0C);
  out.name_offset = rd_u32_be(data + 0x10);
  out.name_size = rd_u32_be(data + 0x14);
  out.version = rd_u32_be(data + 0x18);
  out.bss_size = rd_u32_be(data + 0x1C);
  out.prolog_section = data[0x20];
  out.epilog_section = data[0x21];
  out.unresolved_section = data[0x22];
  out.bss_section = data[0x23];
  out.prolog = rd_u32_be(data + 0x24);
  out.epilog = rd_u32_be(data + 0x28);
  out.unresolved = rd_u32_be(data + 0x2C);
  out.internal_rel_offset = rd_u32_be(data + 0x30);
  out.internal_rel_size = rd_u32_be(data + 0x34);
  out.external_rel_offset = rd_u32_be(data + 0x38);
  out.external_rel_size = rd_u32_be(data + 0x3C);
  out.export_table_offset = rd_u32_be(data + 0x40);
  out.export_table_size = rd_u32_be(data + 0x44);
  out.export_str_offset = rd_u32_be(data + 0x48);
  out.import_table_offset = rd_u32_be(data + 0x4C);
  out.import_table_size = rd_u32_be(data + 0x50);
  out.import_str_offset = rd_u32_be(data + 0x54);

  if (out.version != 1 || out.bss_size > 0x04000000u) {
    return false;
  }
  if (out.num_sections > 256 || (!allow_sel && out.num_sections == 0)) {
    return false;
  }
  if (out.num_sections > 0) {
    if (out.section_info_offset != 0x58u) {
      return false;
    }
    if (static_cast<uint64_t>(out.section_info_offset) + out.num_sections * 8ull > file_size ||
        static_cast<uint64_t>(out.section_info_offset) + out.num_sections * 8ull > avail_bytes) {
      return false;
    }
  } else if (out.export_table_size == 0 && out.import_table_size == 0) {
    return false;
  }
  auto check_tbl = [&](uint32_t off, uint32_t sz, uint32_t stride) {
    if (sz == 0) return true;
    return (sz % stride) == 0 && static_cast<uint64_t>(off) + sz <= file_size;
  };
  if (!check_tbl(out.internal_rel_offset, out.internal_rel_size, 12) ||
      !check_tbl(out.external_rel_offset, out.external_rel_size, 12) ||
      !check_tbl(out.export_table_offset, out.export_table_size, 16) ||
      !check_tbl(out.import_table_offset, out.import_table_size, 12)) {
    return false;
  }
  if (out.export_table_size > 0 && out.export_str_offset >= file_size) return false;
  if (out.import_table_size > 0 && out.import_str_offset >= file_size) return false;

  out.sections.resize(out.num_sections);
  size_t non_empty = 0;
  for (uint32_t i = 0; i < out.num_sections; ++i) {
    const uint32_t raw_off = rd_u32_be(data + out.section_info_offset + i * 8u);
    const uint32_t sz = rd_u32_be(data + out.section_info_offset + i * 8u + 4u);
    const bool exec_bit = (raw_off & 1u) != 0;
    const uint32_t off = raw_off & ~1u;
    const bool is_bss = (off == 0 && sz != 0);
    if (is_bss && sz > 0x04000000u) {
      return false;
    }
    if (off != 0 && static_cast<uint64_t>(off) + sz > file_size) {
      return false;
    }
    if (sz != 0) ++non_empty;
    // RSO exec bit 0 is not always set on disk; also treat prolog/epilog/unresolved sections as code!
    const bool is_code_entry_sec =
        (i != 0) && (i == out.prolog_section || i == out.epilog_section || i == out.unresolved_section);
    out.sections[i] = RsoSectionInfo{off, sz, (exec_bit || is_code_entry_sec) && !is_bss, is_bss};
  }
  if (out.num_sections > 0) {
    if (out.bss_section != 0 && out.bss_section < out.num_sections && out.sections[out.bss_section].size == 0 &&
        out.bss_size > 0) {
      out.sections[out.bss_section] = RsoSectionInfo{0, out.bss_size, false, true};
      ++non_empty;
    }
    if (out.prolog_section >= out.num_sections || out.epilog_section >= out.num_sections ||
        out.unresolved_section >= out.num_sections) {
      return false;
    }
    auto valid_rso_entry = [&](uint8_t sec, uint32_t off) {
      if (sec == 0) return true;
      return !out.sections[sec].is_bss && (off & 3u) == 0 && off < out.sections[sec].size;
    };
    if (!valid_rso_entry(out.prolog_section, out.prolog) || !valid_rso_entry(out.epilog_section, out.epilog) ||
        !valid_rso_entry(out.unresolved_section, out.unresolved)) {
      return false;
    }
  }
  if (!allow_sel && non_empty == 0) {
    return false;  // Reject .sel (Static Export List) from opening as executable RSO.
  }
  return true;
}

void infer_rso_executable_sections(const uint8_t* bytes, size_t file_size, RsoHeader& hdr) {
  if (!bytes || hdr.num_sections <= 1) return;

  auto file_off_to_sec = [&](uint32_t foff) -> uint32_t {
    for (uint32_t i = 1; i < hdr.num_sections; ++i) {
      const auto& s = hdr.sections[i];
      if (!s.is_bss && s.size > 0 && foff >= s.file_offset && foff < s.file_offset + s.size) {
        return i;
      }
    }
    return 0;
  };
  auto is_branch_reloc = [](uint8_t rtype) {
    return rtype == 10u || rtype == 11u || rtype == 12u || rtype == 13u || rtype == 23u;
  };

  // 1. Any non-BSS section containing or targeted by a PPC branch relocation is executable code.
  const size_t int_count = hdr.internal_rel_size / 12u;
  for (size_t k = 0; k < int_count; ++k) {
    const uint8_t* e = bytes + hdr.internal_rel_offset + k * 12u;
    const uint32_t foff = rd_u32_be(e);
    const uint32_t info = rd_u32_be(e + 4);
    const uint32_t tsec = info >> 8;
    const uint8_t rtype = static_cast<uint8_t>(info & 0xFFu);
    if (!is_branch_reloc(rtype)) continue;
    const uint32_t psec = file_off_to_sec(foff);
    if (psec != 0) hdr.sections[psec].executable = true;
    if (tsec > 0 && tsec < hdr.num_sections && !hdr.sections[tsec].is_bss && hdr.sections[tsec].size > 0) {
      hdr.sections[tsec].executable = true;
    }
  }
  const size_t ext_count = hdr.external_rel_size / 12u;
  for (size_t k = 0; k < ext_count; ++k) {
    const uint8_t* e = bytes + hdr.external_rel_offset + k * 12u;
    const uint32_t foff = rd_u32_be(e);
    const uint8_t rtype = static_cast<uint8_t>(rd_u32_be(e + 4) & 0xFFu);
    if (!is_branch_reloc(rtype)) continue;
    const uint32_t psec = file_off_to_sec(foff);
    if (psec != 0) hdr.sections[psec].executable = true;
  }

  // 2. Any non-BSS section exporting a CW-mangled function or strong PPC prologue/blr entry is code.
  const size_t exp_count = hdr.export_table_size / 16u;
  for (size_t k = 0; k < exp_count; ++k) {
    const uint8_t* e = bytes + hdr.export_table_offset + k * 16u;
    const uint32_t name_off = rd_u32_be(e);
    const uint32_t sym_off = rd_u32_be(e + 4);
    const uint32_t sec_idx = rd_u32_be(e + 8);
    if (sec_idx == 0 || sec_idx >= hdr.num_sections) continue;
    auto& sec = hdr.sections[sec_idx];
    if (sec.executable || sec.is_bss || sec.size < 4 || sym_off >= sec.size) continue;

    if (hdr.export_str_offset + name_off < file_size) {
      const char* np = reinterpret_cast<const char*>(bytes + hdr.export_str_offset + name_off);
      const size_t max_len = file_size - (hdr.export_str_offset + name_off);
      std::string ename(np, strnlen(np, max_len));
      if (auto dem = demangle::demangle_cw_string(ename)) {
        if (dem->find('(') != std::string::npos && dem->find("::__vtable") == std::string::npos &&
            dem->find("::__RTTI") == std::string::npos) {
          sec.executable = true;
          continue;
        }
      }
    }
    if ((sym_off & 3u) == 0 && sym_off + 4u <= sec.size &&
        static_cast<uint64_t>(sec.file_offset) + sym_off + 4u <= file_size) {
      const uint32_t w0 = rd_u32_be(bytes + sec.file_offset + sym_off);
      const bool is_stwu_sp = (w0 & 0xFFFF8000u) == 0x94218000u;  // stwu r1, -N(r1)
      const bool is_mflr = (w0 == 0x7C0802A6u);
      const bool is_blr_stub = (w0 == 0x4E800020u && (sym_off + 4u == sec.size || (sec.size & 3u) == 0));
      if (is_stwu_sp || is_mflr || is_blr_stub) {
        sec.executable = true;
      }
    }
  }
}

std::vector<AddrRange> carve_bss_intervals(uint32_t bss_addr, uint32_t bss_size,
                                           const std::vector<AddrRange>& occupied) {
  if (bss_size == 0) {
    return {};
  }
  const uint64_t bss_start = bss_addr;
  const uint64_t bss_end = static_cast<uint64_t>(bss_addr) + bss_size;
  std::vector<AddrRange> sorted = occupied;
  std::sort(sorted.begin(), sorted.end(), [](const AddrRange& a, const AddrRange& b) { return a.start < b.start; });

  std::vector<AddrRange> out;
  uint64_t cur = bss_start;
  for (const auto& r : sorted) {
    if (r.end <= cur) continue;
    if (r.start >= bss_end) break;
    if (r.start > cur) {
      out.push_back(AddrRange{static_cast<uint32_t>(cur), static_cast<uint32_t>(r.start)});
    }
    cur = std::max<uint64_t>(cur, r.end);
    if (cur >= bss_end) break;
  }
  if (cur < bss_end) {
    out.push_back(AddrRange{static_cast<uint32_t>(cur), static_cast<uint32_t>(bss_end)});
  }
  return out;
}

bool classify_wii_from_dol(const DolImage& dol, const uint8_t* file_data, size_t file_size) {
  // Tier 1 definitive Wii signals:
  // 1. Any section, non-empty BSS, or entry in MEM2 (0x90xxxxxx / 0xD0xxxxxx / 0x10xxxxxx)
  if (is_mem2_addr(dol.entry_point) || (dol.bss_size > 0 && is_mem2_addr(dol.bss_addr))) {
    return true;
  }
  for (const auto& s : dol.sections) {
    if (is_mem2_addr(s.vaddr)) {
      return true;
    }
  }

  // 2. Scan text sections for Broadway-only SPR instructions:
  //    mtspr HID4 (SPR 1011) or mfspr HID4, or IBAT4..7 / DBAT4..7 (SPR 560..575)
  int wii_score = 0;
  for (const auto& s : dol.sections) {
    if (!s.is_text || static_cast<uint64_t>(s.file_offset) + s.size > file_size) continue;
    const uint8_t* p = file_data + s.file_offset;
    for (uint32_t off = 0; off + 4 <= s.size; off += 4) {
      const uint32_t w = rd_u32_be(p + off);
      if ((w >> 26) == 31u) {
        const uint32_t xo = (w >> 1) & 0x3FFu;
        if (xo == 339u || xo == 467u) {
          const uint32_t spr = ((w >> 16) & 0x1Fu) | (((w >> 11) & 0x1Fu) << 5);
          if (spr == 1011u || (spr >= 560u && spr <= 575u)) {
            return true;  // Definitive Broadway 750CL hardware instruction!
          }
        }
      } else if ((w >> 26) == 15u && (((w >> 16) & 31u) == 0)) {
        // lis rD, 0xCD00 / 0xCD80 / 0xCD8B (Hollywood MMIO, strictly rA == 0)
        const uint16_t imm = static_cast<uint16_t>(w & 0xFFFFu);
        if (imm == 0xCD00u || imm == 0xCD80u || imm == 0xCD8Bu) {
          wii_score += 2;
        }
      }
    }
  }

  // 3. Scan all data sections for definitive Wii SDK / IOS strings before concluding GameCube.
  auto has_needle = [&](const uint8_t* hay, size_t len, const char* needle) {
    const size_t nlen = std::strlen(needle);
    if (len < nlen) return false;
    for (size_t i = 0; i + nlen <= len; ++i) {
      if (hay[i] == static_cast<uint8_t>(needle[0]) && std::memcmp(hay + i, needle, nlen) == 0) {
        return true;
      }
    }
    return false;
  };
  bool saw_dolphin_sdk = false;
  for (const auto& s : dol.sections) {
    if (s.is_text || static_cast<uint64_t>(s.file_offset) + s.size > file_size) continue;
    const uint8_t* p = file_data + s.file_offset;
    if (has_needle(p, s.size, "<< RVL_SDK") || has_needle(p, s.size, "/dev/es") || has_needle(p, s.size, "/dev/fs") ||
        has_needle(p, s.size, "/dev/di")) {
      return true;
    }
    if (has_needle(p, s.size, "<< Dolphin SDK")) {
      saw_dolphin_sdk = true;
    }
  }
  if (saw_dolphin_sdk) {
    return false;
  }
  return wii_score >= 4;
}

SdaDiscovery discover_sda_bases(BinaryView* view, uint32_t entry_point) {
  SdaDiscovery res{};
  if (!view || !is_gcwii_ram_addr(entry_point)) {
    return res;
  }

  struct RegState {
    bool known = false;
    uint32_t val = 0;
  };
  std::array<RegState, 32> regs{};
  std::vector<uint32_t> call_stack;
  std::unordered_set<uint64_t> visited;

  uint32_t pc = entry_point;
  for (int steps = 0; steps < 512; ++steps) {
    if (res.sda2_base != 0 && res.sda_base != 0) {
      break;
    }
    const uint64_t visit_key =
        (static_cast<uint64_t>(pc) << 32) | (call_stack.empty() ? 0ull : static_cast<uint64_t>(call_stack.back()));
    if (!visited.insert(visit_key).second) {
      break;
    }
    uint8_t buf[4];
    if (view->Read(buf, pc, 4) != 4) {
      break;
    }
    const uint32_t w = rd_u32_be(buf);
    const uint32_t op = w >> 26;

    if (op == 18u) {
      // b / bl
      int32_t li = static_cast<int32_t>(w & 0x03FFFFFCu);
      if (li & 0x02000000) li |= static_cast<int32_t>(0xFC000000u);
      const bool aa = (w & 2u) != 0;
      const bool lk = (w & 1u) != 0;
      const uint32_t target = aa ? static_cast<uint32_t>(li) : (pc + static_cast<uint32_t>(li));
      if (lk) {
        if (target == pc + 4) {
          pc += 4;
          continue;
        }
        if (call_stack.size() >= 4) {
          // Max call depth reached: skip stepping into callee instead of corrupting call_stack!
          pc += 4;
          continue;
        }
        call_stack.push_back(pc + 4);
      }
      pc = target;
      continue;
    }
    if (w == 0x4E800020u) {
      // blr
      if (call_stack.empty()) break;
      pc = call_stack.back();
      call_stack.pop_back();
      continue;
    }
    if (op == 15u) {
      // addis / lis
      const uint32_t rd = (w >> 21) & 31u;
      const uint32_t ra = (w >> 16) & 31u;
      const uint32_t imm = (w & 0xFFFFu) << 16;
      if (ra == 0) {
        regs[rd] = {true, imm};
      } else if (regs[ra].known) {
        regs[rd] = {true, regs[ra].val + imm};
      } else {
        regs[rd] = {false, 0};
      }
    } else if (op == 14u) {
      // addi / li
      const uint32_t rd = (w >> 21) & 31u;
      const uint32_t ra = (w >> 16) & 31u;
      const uint32_t imm = static_cast<uint32_t>(sext16(w));
      if (ra == 0) {
        regs[rd] = {true, imm};
      } else if (regs[ra].known) {
        regs[rd] = {true, regs[ra].val + imm};
      } else {
        regs[rd] = {false, 0};
      }
    } else if (op == 24u || op == 25u) {
      // ori / oris
      const uint32_t rs = (w >> 21) & 31u;
      const uint32_t ra = (w >> 16) & 31u;
      const uint32_t imm = (op == 25u) ? ((w & 0xFFFFu) << 16) : (w & 0xFFFFu);
      if (regs[rs].known) {
        regs[ra] = {true, regs[rs].val | imm};
      } else {
        regs[ra] = {false, 0};
      }
    } else if (op == 31u && ((w >> 1) & 0x3FFu) == 444u) {
      // or / mr
      const uint32_t rs = (w >> 21) & 31u;
      const uint32_t ra = (w >> 16) & 31u;
      const uint32_t rb = (w >> 11) & 31u;
      if (regs[rs].known && regs[rb].known) {
        regs[ra] = {true, regs[rs].val | regs[rb].val};
      } else {
        regs[ra] = {false, 0};
      }
    } else if (op >= 20u && op <= 29u) {
      regs[(w >> 16) & 31u] = {false, 0};
    } else if (op == 7u || op == 8u || op == 12u || op == 13u || op == 32u || op == 33u || op == 34u || op == 35u ||
               op == 40u || op == 41u || op == 42u || op == 43u || op == 46u) {
      regs[(w >> 21) & 31u] = {false, 0};
      if (op == 33u || op == 35u || op == 41u || op == 43u) regs[(w >> 16) & 31u] = {false, 0};
    } else if (op == 37u || op == 39u || op == 45u || op == 49u || op == 51u || op == 53u || op == 55u) {
      regs[(w >> 16) & 31u] = {false, 0};  // update-form stores write rA
    } else if (op == 31u) {
      const uint32_t xo = (w >> 1) & 0x3FFu;
      const uint32_t rd = (w >> 21) & 31u;
      const uint32_t ra = (w >> 16) & 31u;
      if (xo == 24u || xo == 26u || xo == 28u || xo == 60u || xo == 124u || xo == 284u || xo == 316u || xo == 412u ||
          xo == 476u || xo == 536u || xo == 792u || xo == 824u || xo == 922u || xo == 954u) {
        regs[ra] = {false, 0};
      } else if (xo == 55u || xo == 119u || xo == 311u || xo == 375u) {
        regs[rd] = {false, 0};
        regs[ra] = {false, 0};
      } else if (xo == 183u || xo == 247u || xo == 439u || xo == 695u || xo == 759u) {
        regs[ra] = {false, 0};
      } else if (xo != 0u && xo != 32u && xo != 151u && xo != 215u && xo != 407u && xo != 467u && xo != 663u &&
                 xo != 727u && xo != 983u) {
        regs[rd] = {false, 0};
      }
    }

    if (regs[2].known && is_gcwii_ram_addr(regs[2].val) && (regs[2].val & 0xFFFFu) != 0) {
      res.sda2_base = regs[2].val;
    }
    if (regs[13].known && is_gcwii_ram_addr(regs[13].val) && (regs[13].val & 0xFFFFu) != 0) {
      res.sda_base = regs[13].val;
    }
    pc += 4;
  }
  // Accept page-aligned SDA bases too if the VM finished with valid RAM addresses.
  if (res.sda2_base == 0 && regs[2].known && is_gcwii_ram_addr(regs[2].val)) {
    res.sda2_base = regs[2].val;
  }
  if (res.sda_base == 0 && regs[13].known && is_gcwii_ram_addr(regs[13].val)) {
    res.sda_base = regs[13].val;
  }
  return res;
}

bool apply_ppc_reloc_bytes(uint8_t* dest, size_t dest_len, uint32_t place_va, uint32_t target_va, uint8_t reloc_type) {
  switch (reloc_type) {
    case 0:  // R_PPC_NONE
      return true;
    case 1:   // R_PPC_ADDR32
    case 24:  // R_PPC_UADDR32
      if (dest_len < 4) return false;
      wr_u32_be(dest, target_va);
      return true;
    case 2:  // R_PPC_ADDR24
      if (dest_len < 4) return false;
      wr_u32_be(dest, (rd_u32_be(dest) & ~0x03FFFFFCu) | (target_va & 0x03FFFFFCu));
      return true;
    case 3:   // R_PPC_ADDR16
    case 4:   // R_PPC_ADDR16_LO
    case 25:  // R_PPC_UADDR16
      if (dest_len < 2) return false;
      wr_u16_be(dest, static_cast<uint16_t>(target_va & 0xFFFFu));
      return true;
    case 5:  // R_PPC_ADDR16_HI
      if (dest_len < 2) return false;
      wr_u16_be(dest, static_cast<uint16_t>((target_va >> 16) & 0xFFFFu));
      return true;
    case 6:  // R_PPC_ADDR16_HA
      if (dest_len < 2) return false;
      wr_u16_be(dest, static_cast<uint16_t>(((target_va + 0x8000u) >> 16) & 0xFFFFu));
      return true;
    case 7:    // R_PPC_ADDR14
    case 8:    // R_PPC_ADDR14_BRTAKEN
    case 9: {  // R_PPC_ADDR14_BRNTAKEN
      if (dest_len < 4) return false;
      uint32_t insn = (rd_u32_be(dest) & ~0x0000FFFCu) | (target_va & 0x0000FFFCu);
      if (reloc_type == 8 || reloc_type == 9) {
        const bool neg = (static_cast<int16_t>(target_va & 0xFFFCu) < 0);
        const bool want_taken = (reloc_type == 8);
        if (want_taken != neg) {
          insn |= 0x00200000u;
        } else {
          insn &= ~0x00200000u;
        }
      }
      wr_u32_be(dest, insn);
      return true;
    }
    case 10:    // R_PPC_REL24
    case 23: {  // R_PPC_LOCAL24PC (identical 24-bit PC-relative branch encoding)
      if (dest_len < 4) return false;
      const int64_t delta = static_cast<int64_t>(target_va) - static_cast<int64_t>(place_va);
      if (delta < -0x02000000LL || delta > 0x01FFFFFCLL) return false;
      wr_u32_be(dest, (rd_u32_be(dest) & ~0x03FFFFFCu) | (static_cast<uint32_t>(delta) & 0x03FFFFFCu));
      return true;
    }
    case 11:    // R_PPC_REL14
    case 12:    // R_PPC_REL14_BRTAKEN
    case 13: {  // R_PPC_REL14_BRNTAKEN
      if (dest_len < 4) return false;
      const int64_t delta = static_cast<int64_t>(target_va) - static_cast<int64_t>(place_va);
      if (delta < -0x8000LL || delta > 0x7FFCLL) return false;
      uint32_t insn = (rd_u32_be(dest) & ~0x0000FFFCu) | (static_cast<uint32_t>(delta) & 0x0000FFFCu);
      if (reloc_type == 12 || reloc_type == 13) {
        const bool neg = (delta < 0);
        const bool want_taken = (reloc_type == 12);
        if (want_taken != neg) {
          insn |= 0x00200000u;
        } else {
          insn &= ~0x00200000u;
        }
      }
      wr_u32_be(dest, insn);
      return true;
    }
    case 26:  // R_PPC_REL32
      if (dest_len < 4) return false;
      wr_u32_be(dest, target_va - place_va);
      return true;
    case 249:  // R_PPC_REL16
    case 250:  // R_PPC_REL16_LO
      if (dest_len < 2) return false;
      wr_u16_be(dest, static_cast<uint16_t>((target_va - place_va) & 0xFFFFu));
      return true;
    case 251:  // R_PPC_REL16_HI
      if (dest_len < 2) return false;
      wr_u16_be(dest, static_cast<uint16_t>(((target_va - place_va) >> 16) & 0xFFFFu));
      return true;
    case 252:  // R_PPC_REL16_HA
      if (dest_len < 2) return false;
      wr_u16_be(dest, static_cast<uint16_t>((((target_va - place_va) + 0x8000u) >> 16) & 0xFFFFu));
      return true;
    default:
      return false;
  }
}

uint32_t rso_symbol_hash(const std::string& name) {
  uint32_t h = 0;
  for (unsigned char c : name) {
    h = (h << 4) + c;
    const uint32_t g = h & 0xF0000000u;
    if (g != 0) {
      h ^= g >> 24;
    }
    h &= ~g;
  }
  return h;
}

void map_data_region(BinaryView* view, const std::string& region_name, uint64_t va, const uint8_t* data, size_t len,
                     uint32_t flags) {
  if (!view || !data || len == 0) return;
  // Data memory regions added via MemoryMap are persisted in .bndb snapshots.
  // Calling AddDataMemoryRegion again during .bndb reopen collides with the restored
  // region and causes Binary Ninja to relocate it.
  if (view->GetFile() && view->GetFile()->IsBackedByDatabase(view->GetTypeName())) {
    return;
  }
  auto mm = view->GetMemoryMap();
  if (!mm) return;
  if (mm->GetMemoryRegionInfo(region_name).has_value()) {
    return;
  }
  DataBuffer db(data, len);
  mm->AddDataMemoryRegion(region_name, va, db, flags);
}

void store_gcwii_metadata(BinaryView* view, bool is_wii, uint32_t entry, uint32_t sda2_base, uint32_t sda_base) {
  if (!view) return;
  view->StoreMetadata("wii.platform", new Metadata(std::string(is_wii ? "wii" : "gamecube")));
  if (entry != 0) {
    view->StoreMetadata("wii.entry", new Metadata(static_cast<uint64_t>(entry)));
  }
  if (sda2_base != 0) {
    view->StoreMetadata("wii.sda2_base", new Metadata(static_cast<uint64_t>(sda2_base)));
  }
  if (sda_base != 0) {
    view->StoreMetadata("wii.sda_base", new Metadata(static_cast<uint64_t>(sda_base)));
  }
}

void define_maybe_demangled_symbol(BinaryView* view, BNSymbolType sym_type, const std::string& raw_name, uint64_t addr,
                                   bool is_user) {
  if (!view || raw_name.empty()) return;
  std::string short_name = raw_name;
  std::string full_name = raw_name;
  Ref<Type> dem_type;

  auto config = DemanglerConfig::ForBinaryView(view);
  if (auto res = Demangler::DemangleAny(raw_name, config)) {
    full_name = res->name.GetString();
    short_name = res->name.size() > 0 ? res->name.back() : full_name;
    if (auto pretty = demangle::demangle_cw_string(raw_name)) {
      full_name = *pretty;
    }
    dem_type = res->type;
  }

  Ref<Symbol> sym = new Symbol(sym_type, short_name, full_name, raw_name, addr);
  if (is_user) {
    view->DefineUserSymbol(sym);
  } else {
    view->DefineAutoSymbol(sym);
  }

  if (sym_type == FunctionSymbol && dem_type && dem_type->GetClass() == FunctionTypeClass && view->GetSegmentAt(addr)) {
    if (auto plat = view->GetDefaultPlatform()) {
      auto fn = view->GetAnalysisFunction(plat, addr);
      if (!fn) {
        fn = is_user ? view->CreateUserFunction(plat, addr)
                     : view->AddFunctionForAnalysis(plat, addr, /*autoDiscovered=*/true);
      }
      if (fn && !fn->HasUserType()) {
        fn->SetAutoType(dem_type);
      }
    }
  }
}

}  // namespace wii::loader
