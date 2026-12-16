#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "binaryninjaapi.h"

namespace wii::loader {

struct AddrRange {
  uint32_t start;
  uint32_t end;  // exclusive
};

struct DolSection {
  uint32_t file_offset;
  uint32_t vaddr;
  uint32_t size;
  bool is_text;
  uint8_t index;  // 0..6 for text, 0..10 for data
};

struct DolImage {
  std::vector<DolSection> sections;
  uint32_t bss_addr = 0;
  uint32_t bss_size = 0;
  uint32_t entry_point = 0;
};

struct SdaDiscovery {
  uint32_t sda2_base = 0;  // r2 (_SDA2_BASE_)
  uint32_t sda_base = 0;   // r13 (_SDA_BASE_)
};

struct RelSectionInfo {
  uint32_t file_offset;  // bit 0 stripped
  uint32_t size;
  bool executable;
  bool is_bss;
};

struct RelHeader {
  uint32_t id = 0;
  uint32_t num_sections = 0;
  uint32_t section_info_offset = 0;
  uint32_t name_offset = 0;
  uint32_t name_size = 0;
  uint32_t version = 0;
  uint32_t bss_size = 0;
  uint32_t rel_offset = 0;
  uint32_t imp_offset = 0;
  uint32_t imp_size = 0;
  uint8_t prolog_section = 0;
  uint8_t epilog_section = 0;
  uint8_t unresolved_section = 0;
  uint8_t bss_section = 0;
  uint32_t prolog = 0;
  uint32_t epilog = 0;
  uint32_t unresolved = 0;
  uint32_t align = 32;
  uint32_t bss_align = 32;
  uint32_t fix_size = 0;
  std::vector<RelSectionInfo> sections;
};

struct RsoSectionInfo {
  uint32_t file_offset;  // bit 0 stripped
  uint32_t size;
  bool executable;
  bool is_bss;
};

struct RsoHeader {
  uint32_t num_sections = 0;
  uint32_t section_info_offset = 0;
  uint32_t name_offset = 0;
  uint32_t name_size = 0;
  uint32_t version = 0;
  uint32_t bss_size = 0;
  uint8_t prolog_section = 0;
  uint8_t epilog_section = 0;
  uint8_t unresolved_section = 0;
  uint8_t bss_section = 0;
  uint32_t prolog = 0;
  uint32_t epilog = 0;
  uint32_t unresolved = 0;
  uint32_t internal_rel_offset = 0;
  uint32_t internal_rel_size = 0;
  uint32_t external_rel_offset = 0;
  uint32_t external_rel_size = 0;
  uint32_t export_table_offset = 0;
  uint32_t export_table_size = 0;
  uint32_t export_str_offset = 0;
  uint32_t import_table_offset = 0;
  uint32_t import_table_size = 0;
  uint32_t import_str_offset = 0;
  std::vector<RsoSectionInfo> sections;
};

// Decompress a Yaz0-compressed buffer ("Yaz0" magic). Returns nullopt on invalid/truncated data.
// When max_out > 0, stops once min(uncomp_size, max_out) bytes have been decompressed.
std::optional<std::vector<uint8_t>> decompress_yaz0(const uint8_t* data, size_t size, size_t max_out = 0,
                                                    uint32_t* out_uncomp_size = nullptr);

// Strict DOL header validation & parsing (zero false positives despite no magic).
bool parse_dol_header(const uint8_t* data, size_t file_size, DolImage& out);

// Strict REL v1/v2/v3 header validation & parsing.
// When avail_bytes > 0 and < file_size, validates header + section table from prefix buffer only.
bool parse_rel_header(const uint8_t* data, size_t file_size, RelHeader& out, size_t avail_bytes = 0);

// Strict RSO (or SEL if allow_sel==true) header validation & parsing.
bool parse_rso_header(const uint8_t* data, size_t file_size, RsoHeader& out, bool allow_sel = false,
                      size_t avail_bytes = 0);

// Infer additional executable RSO code sections (beyond prolog/epilog/unresolved) from
// PPC branch relocations and function exports (Wii RSO omits REL's section exec bit).
void infer_rso_executable_sections(const uint8_t* bytes, size_t file_size, RsoHeader& hdr);

// Subtract initialized [start, end) intervals from [bss_addr, bss_addr + bss_size).
std::vector<AddrRange> carve_bss_intervals(uint32_t bss_addr, uint32_t bss_size,
                                           const std::vector<AddrRange>& occupied);

// Classify whether a GC/Wii executable targets Wii (true) vs GameCube (false).
bool classify_wii_from_dol(const DolImage& dol, const uint8_t* file_data, size_t file_size);

// Lightweight constant-tracking VM from entry_point following direct bl/b to discover r2/r13.
SdaDiscovery discover_sda_bases(BinaryNinja::BinaryView* view, uint32_t entry_point);

// Apply a single PPC32/REL/RSO relocation in-place onto a 4-byte or 2-byte big-endian buffer.
bool apply_ppc_reloc_bytes(uint8_t* dest, size_t dest_len, uint32_t place_va, uint32_t target_va, uint8_t reloc_type);

// Standard SysV ELF hash used by Wii RSO/SEL export tables.
uint32_t rso_symbol_hash(const std::string& name);

// Canonical GC/Wii RAM virtual address validation.
bool is_gcwii_ram_addr(uint32_t addr);

// Map an in-memory byte buffer at `va` via BN 6.0 MemoryMap (zero mutation of parent Raw view;
// preserves existing region/user patches across .bndb save & reopen).
void map_data_region(BinaryNinja::BinaryView* view, const std::string& region_name, uint64_t va, const uint8_t* data,
                     size_t len, uint32_t flags);

// Persist GC/Wii loader metadata keys on a BinaryView.
void store_gcwii_metadata(BinaryNinja::BinaryView* view, bool is_wii, uint32_t entry, uint32_t sda2_base,
                          uint32_t sda_base);

// Apply CodeWarrior-demangled symbol name if applicable, else raw name.
void define_maybe_demangled_symbol(BinaryNinja::BinaryView* view, BNSymbolType sym_type, const std::string& raw_name,
                                   uint64_t addr, bool is_user = false);

// Register all native C++ PPC loaders & ELF recognizer.
void register_ppc_loaders();

}  // namespace wii::loader
