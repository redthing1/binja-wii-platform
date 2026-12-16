#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "loader/common.hpp"
#include "test_harness.hpp"
#include "util.hpp"

using namespace BinaryNinja;

namespace {

// Build a synthetic valid DOL with:
//   text0 (.init) at 0x80003100 containing __start -> bl __init_registers -> sets r2 & r13
//   data0 (.sdata) at 0x80006000 (INSIDE BSS range 0x80005000..0x80009000 to verify BSS carving!)
//   data1 (.rodata) at 0x80004000 with optional Wii SDK string
std::vector<uint8_t> build_test_dol(bool is_wii) {
  std::vector<uint8_t> buf(0x300, 0);
  auto put32 = [&](size_t off, uint32_t v) { wii::wr_u32_be(buf.data() + off, v); };

  // Text 0 (.init): GC at 0x80003100, Wii at 0x80004000 (below 0x800031A0 are Wii OS globals!).
  const uint32_t text_va = is_wii ? 0x80004000u : 0x80003100u;
  put32(0x00, 0x100);
  put32(0x48, text_va);
  put32(0x90, 0x40);
  // Text 1 (.text): realistic second code section (also avoids BN's LZMA container transform mistaking
  // 00 00 01 00 + 8 zero bytes for a 0-byte LZMA header).
  put32(0x04, 0x1C0);
  put32(0x4C, text_va + 0x100u);
  put32(0x94, 0x20);
  put32(0x1C0, 0x4E800020u);  // blr
  // Data 0 (.rodata): off=0x140, va=0x80004800, sz=0x40
  put32(0x1C, 0x140);
  put32(0x64, 0x80004800);
  put32(0xAC, 0x40);
  // Data 1 (.sdata INSIDE BSS!): off=0x180, va=0x80006000, sz=0x40
  put32(0x20, 0x180);
  put32(0x68, 0x80006000);
  put32(0xB0, 0x40);

  // BSS spans 0x80005000..0x80009000 (overlaps Data 1 at 0x80006000..0x80006040!)
  put32(0xD8, 0x80005000);
  put32(0xDC, 0x4000);
  put32(0xE0, text_va);  // entry_point

  // __start @ 0x80003100: bl +0x10 (__init_registers @ 0x80003110); blr
  put32(0x100, 0x48000011u);  // bl +0x10
  put32(0x104, 0x4E800020u);  // blr
  // __init_registers @ 0x80003110:
  //   lis r2, 0x8001; ori r2, r2, 0x2000   (r2 = 0x80012000)
  //   lis r13, 0x8001; ori r13, r13, 0x8000 (r13 = 0x80018000)
  //   blr
  put32(0x110, 0x3C408001u);
  put32(0x114, 0x60422000u);
  put32(0x118, 0x3DA08001u);
  put32(0x11C, 0x61AD8000u);
  put32(0x120, 0x4E800020u);

  // SDK marker in .rodata
  const char* sdk = is_wii ? "<< RVL_SDK - OS >>" : "<< Dolphin SDK - OS >>";
  std::memcpy(buf.data() + 0x140, sdk, std::strlen(sdk));

  // Magic sentinel bytes in .sdata (0x80006000) — MUST survive BSS carving!
  put32(0x180, 0xCAFEBABEu);
  put32(0x184, 0x12345678u);
  return buf;
}

// Build a valid REL v3 with:
//   sec 1 (.text, exec): 0x20 bytes containing `bl 0` (to be relocated via R_DOLPHIN_NOP + R_PPC_REL24!)
//   sec 2 (.bss): offset=0, size=0x100 (header.bssSection == 0 on disk!)
std::vector<uint8_t> build_test_rel(uint32_t mod_id, uint32_t dol_target_va) {
  std::vector<uint8_t> buf(0x140, 0);
  auto put32 = [&](size_t off, uint32_t v) { wii::wr_u32_be(buf.data() + off, v); };
  auto put16 = [&](size_t off, uint16_t v) { wii::wr_u16_be(buf.data() + off, v); };

  // REL v3 header (0x4C bytes)
  put32(0x00, mod_id);
  put32(0x0C, 3);      // numSections = 3 (0=null, 1=.text, 2=.bss)
  put32(0x10, 0x4C);   // sectionInfoOffset
  put32(0x1C, 3);      // version = 3
  put32(0x20, 0x100);  // bssSize
  put32(0x24, 0xA0);   // relOffset
  put32(0x28, 0x90);   // impOffset
  put32(0x2C, 0x10);   // impSize = 2 entries (self + DOL)
  buf[0x30] = 1;       // prologSection = 1
  buf[0x33] = 0;       // bssSection = 0 on disk (tests offset==0 && size!=0 discovery!)
  put32(0x34, 0);      // prolog = 0
  put32(0x40, 32);     // align
  put32(0x44, 32);     // bssAlign

  // Section table @ 0x4C (3 × 8 = 0x18 -> ends 0x64)
  // sec 0: 0, 0
  // sec 1 (.text): offset=0x70 | 1 (exec), size=0x20
  put32(0x4C + 8, 0x71);
  put32(0x4C + 12, 0x20);
  // sec 2 (.bss): offset=0, size=0x100
  put32(0x4C + 16, 0);
  put32(0x4C + 20, 0x100);

  // .text @ 0x70:
  //   +0x00: nop
  //   +0x04: nop
  //   +0x08: bl 0  (relocated via R_DOLPHIN_NOP(4) + R_PPC_REL24(4) to DOL!)
  //   +0x0C: blr
  put32(0x70, 0x60000000u);
  put32(0x74, 0x60000000u);
  put32(0x78, 0x48000001u);  // bl 0
  put32(0x7C, 0x4E800020u);  // blr

  // Import table @ 0x90 (2 entries × 8B):
  //   entry 0: mod=0 (DOL), rel_off=0xA0
  //   entry 1: mod=mod_id (self), rel_off=0xC0
  put32(0x90, 0);
  put32(0x94, 0xA0);
  put32(0x98, mod_id);
  put32(0x9C, 0xC0);

  // Reloc stream 0 (DOL) @ 0xA0:
  //   R_DOLPHIN_SECTION(202), sec=1
  put16(0xA0, 0);
  buf[0xA2] = 202;
  buf[0xA3] = 1;
  //   R_DOLPHIN_NOP(201), delta=4 (advances write_off 0 -> 4!)
  put16(0xA8, 4);
  buf[0xAA] = 201;
  //   R_PPC_REL24(10), delta=4 (advances write_off 4 -> 8!), addend=dol_target_va
  put16(0xB0, 4);
  buf[0xB2] = 10;
  put32(0xB4, dol_target_va);
  //   R_DOLPHIN_END(203)
  buf[0xBA] = 203;

  // Reloc stream 1 (self) @ 0xC0:
  buf[0xC2] = 203;  // R_DOLPHIN_END
  return buf;
}

}  // namespace

TEST_CASE("DOL loader: strict validation, BSS interval carving, GC/Wii detection, and SDA discovery") {
  // GameCube DOL
  auto gc_dol = build_test_dol(false);
  Ref<BinaryData> raw = new BinaryData(new FileMetadata(), DataBuffer(gc_dol.data(), gc_dol.size()));
  auto dol_vt = BinaryViewType::GetByName("GC/Wii DOL");
  REQUIRE(dol_vt != nullptr);
  CHECK(dol_vt->IsTypeValidForData(raw));

  Ref<BinaryView> bv = dol_vt->Create(raw);
  REQUIRE(bv != nullptr);
  REQUIRE(bv->Init());
  CHECK(bv->GetDefaultPlatform()->GetName() == "gamecube");
  CHECK(bv->GetEntryPoint() == 0x80003100u);

  // CRITICAL: Verify .sdata at 0x80006000 survived BSS carving (0x80005000..0x80009000)!
  uint8_t sdata_probe[8]{};
  REQUIRE(bv->Read(sdata_probe, 0x80006000, 8) == 8);
  CHECK(wii::rd_u32_be(sdata_probe) == 0xCAFEBABEu);
  CHECK(wii::rd_u32_be(sdata_probe + 4) == 0x12345678u);
  // BSS before and after .sdata must be mapped.
  CHECK(bv->GetSegmentAt(0x80005000) != nullptr);
  CHECK(bv->GetSegmentAt(0x80006040) != nullptr);

  // Verify SDA discovery from __start -> __init_registers
  CHECK(wii::query_u64_metadata(bv, "wii.sda2_base").value_or(0) == 0x80012000u);
  CHECK(wii::query_u64_metadata(bv, "wii.sda_base").value_or(0) == 0x80018000u);

  // Wii DOL classification + .bndb save & reopen verification (hardware layout & metadata survive!)
  auto wii_dol = build_test_dol(true);
  DataBuffer wdb(wii_dol.data(), wii_dol.size());
  Ref<BinaryView> bv_wii = Load(wdb, true);
  REQUIRE(bv_wii != nullptr);
  CHECK_MSG(bv_wii->GetTypeName() == "GC/Wii DOL", "Load picked view=" << bv_wii->GetTypeName());
  REQUIRE(bv_wii->GetDefaultPlatform() != nullptr);
  CHECK(bv_wii->GetDefaultPlatform()->GetName() == "wii");
  CHECK(bv_wii->GetSegmentAt(0xCD8B4000) != nullptr);
  CHECK(bv_wii->GetSymbolByAddress(0x80003140) != nullptr);

  const auto dol_bndb = std::filesystem::temp_directory_path() / "wii_platform_test_dol.bndb";
  std::filesystem::remove(dol_bndb);
  REQUIRE(bv_wii->CreateDatabase(dol_bndb.string()));
  bv_wii->GetFile()->Close();
  bv_wii = nullptr;

  Ref<BinaryView> rbv_wii = Load(dol_bndb.string(), true);
  REQUIRE(rbv_wii != nullptr);
  CHECK(rbv_wii->GetDefaultPlatform()->GetName() == "wii");
  CHECK(rbv_wii->GetSegmentAt(0xCD8B4000) != nullptr);
  CHECK(rbv_wii->GetSegmentAt(0xCC008000) != nullptr);
  CHECK(wii::query_u64_metadata(rbv_wii, "wii.sda_base").value_or(0) == 0x80018000u);
  rbv_wii->GetFile()->Close();
  std::filesystem::remove(dol_bndb);
}

TEST_CASE("REL v3 loader: R_DOLPHIN_NOP gap accumulation, BSS discovery, and Yaz0 decompression") {
  auto rel = build_test_rel(7, 0x80003100);
  Ref<BinaryData> raw = new BinaryData(new FileMetadata(), DataBuffer(rel.data(), rel.size()));
  auto rel_vt = BinaryViewType::GetByName("GC/Wii REL");
  REQUIRE(rel_vt != nullptr);
  CHECK(rel_vt->IsTypeValidForData(raw));

  Ref<BinaryView> bv = rel_vt->Create(raw);
  REQUIRE(bv != nullptr && bv->Init());

  // Verify R_DOLPHIN_NOP(4) + R_PPC_REL24(4) patched instruction at +0x08 (0x80400008), NOT +0x04!
  uint8_t insn4[4]{}, insn8[4]{};
  REQUIRE(bv->Read(insn4, 0x80400004, 4) == 4);
  REQUIRE(bv->Read(insn8, 0x80400008, 4) == 4);
  CHECK(wii::rd_u32_be(insn4) == 0x60000000u);  // untouched nop
  const uint32_t patched_bl = wii::rd_u32_be(insn8);
  CHECK_MSG(patched_bl != 0x48000001u, "R_PPC_REL24 did not patch +0x08!");
  // Verify BSS segment was discovered despite header.bssSection == 0!
  CHECK(bv->GetSectionByName(".bss") != nullptr);
  // Verify _prolog entry symbol created.
  CHECK(bv->GetSymbolByAddress(0x80400000) != nullptr);

  // Test Yaz0 decompressor round-trip (all literal blocks: 0xFF group headers)
  std::vector<uint8_t> yaz0;
  yaz0.insert(yaz0.end(), {'Y', 'a', 'z', '0'});
  uint8_t sz_be[4];
  wii::wr_u32_be(sz_be, static_cast<uint32_t>(rel.size()));
  yaz0.insert(yaz0.end(), sz_be, sz_be + 4);
  yaz0.insert(yaz0.end(), 8, 0);
  for (size_t i = 0; i < rel.size(); i += 8) {
    yaz0.push_back(0xFF);
    for (size_t j = 0; j < 8 && i + j < rel.size(); ++j) {
      yaz0.push_back(rel[i + j]);
    }
  }
  auto dec = wii::loader::decompress_yaz0(yaz0.data(), yaz0.size());
  REQUIRE(dec.has_value());
  CHECK(*dec == rel);

  // Transparent Yaz0-REL recognition AND full open/read of relocated code!
  Ref<BinaryData> raw_yaz = new BinaryData(new FileMetadata(), DataBuffer(yaz0.data(), yaz0.size()));
  CHECK(rel_vt->IsTypeValidForData(raw_yaz));
  Ref<BinaryView> bv_yaz = rel_vt->Create(raw_yaz);
  REQUIRE(bv_yaz != nullptr && bv_yaz->Init());
  uint8_t yaz_insn8[4]{};
  REQUIRE(bv_yaz->Read(yaz_insn8, 0x80400008, 4) == 4);
  CHECK(wii::rd_u32_be(yaz_insn8) == patched_bl);
}

TEST_CASE("Apploader loader maps payload at 0x81200000 without mapping the 0x20 header") {
  std::vector<uint8_t> app(0x80, 0);
  std::memcpy(app.data(), "2008/08/21", 10);
  wii::wr_u32_be(app.data() + 0x10, 0x81200000u);  // entry
  wii::wr_u32_be(app.data() + 0x14, 0x40u);        // body_size
  wii::wr_u32_be(app.data() + 0x18, 0x20u);        // trailer_size
  wii::wr_u32_be(app.data() + 0x20, 0x4E800020u);  // blr at payload byte 0!

  Ref<BinaryData> raw = new BinaryData(new FileMetadata(), DataBuffer(app.data(), app.size()));
  auto app_vt = BinaryViewType::GetByName("GC/Wii Apploader");
  REQUIRE(app_vt != nullptr);
  CHECK(app_vt->IsTypeValidForData(raw));

  Ref<BinaryView> bv = app_vt->Create(raw);
  REQUIRE(bv != nullptr && bv->Init());
  CHECK(bv->GetDefaultPlatform()->GetName() == "wii");
  uint8_t first[4]{};
  REQUIRE(bv->Read(first, 0x81200000u, 4) == 4);
  CHECK(wii::rd_u32_be(first) == 0x4E800020u);
}

TEST_CASE("GCWIIEXE multi-module bundle links DOL + REL within REL24 reach and applies symbols") {
  auto dol = build_test_dol(true);
  auto rel = build_test_rel(2, 0x80004000);  // calls Wii DOL __start at 0x80004000!

  // Build GCWIIEXE v1 container: 2 modules (DOL + REL) + 1 CodeWarrior mangled symbol
  std::string strtab;
  auto add_str = [&](const std::string& s) -> uint32_t {
    const uint32_t off = static_cast<uint32_t>(strtab.size());
    strtab += s;
    strtab.push_back('\0');
    return off;
  };
  const uint32_t s_dol = add_str("main.dol");
  const uint32_t s_rel = add_str("stage01");
  const uint32_t s_sym = add_str("Init__7CPlayerFv");

  const uint32_t hdr_size = 32;
  const uint32_t mod_size = 2 * 24;
  const uint32_t sym_size = 1 * 16;
  const uint32_t str_off = hdr_size + mod_size + sym_size;
  const uint32_t dol_off = (str_off + static_cast<uint32_t>(strtab.size()) + 15u) & ~15u;
  const uint32_t rel_off = dol_off + static_cast<uint32_t>(dol.size());
  const uint32_t total_sz = rel_off + static_cast<uint32_t>(rel.size());

  std::vector<uint8_t> bundle(total_sz, 0);
  auto put32 = [&](size_t off, uint32_t v) { wii::wr_u32_be(bundle.data() + off, v); };
  std::memcpy(bundle.data(), "GCWIIEXE", 8);
  put32(0x08, 1);  // version
  put32(0x0C, 1);  // Wii flag
  put32(0x10, 2);  // num_modules
  put32(0x14, 1);  // num_symbols
  put32(0x18, str_off);
  put32(0x1C, static_cast<uint32_t>(strtab.size()));

  // Module 0: DOL
  put32(32 + 0, 1);
  put32(32 + 4, s_dol);
  put32(32 + 8, dol_off);
  put32(32 + 12, static_cast<uint32_t>(dol.size()));
  // Module 1: REL (auto-placed within ±32 MiB of DOL!)
  put32(32 + 24 + 0, 2);
  put32(32 + 24 + 4, s_rel);
  put32(32 + 24 + 8, rel_off);
  put32(32 + 24 + 12, static_cast<uint32_t>(rel.size()));

  // Symbol 0: Init__7CPlayerFv @ 0x80004010
  put32(32 + 48 + 0, 0x80004010u);
  put32(32 + 48 + 4, 0x14u);
  put32(32 + 48 + 8, s_sym);
  put32(32 + 48 + 12, 0);  // Function

  std::memcpy(bundle.data() + str_off, strtab.data(), strtab.size());
  std::memcpy(bundle.data() + dol_off, dol.data(), dol.size());
  std::memcpy(bundle.data() + rel_off, rel.data(), rel.size());

  DataBuffer bdb(bundle.data(), bundle.size());
  Ref<BinaryView> bv = Load(bdb, true);
  REQUIRE(bv != nullptr);
  CHECK(bv->GetTypeName() == "GC/Wii Bundle");

  // Verify REL was mapped within ±32 MiB of DOL and its `bl` at +0x08 points straight to 0x80003100!
  auto rel_sec = bv->GetSectionByName("stage01.text_1");
  REQUIRE(rel_sec != nullptr);
  const uint64_t rel_va = rel_sec->GetStart();
  CHECK(rel_va >= 0x80000000u && rel_va < 0x82000000u);
  uint8_t bl_bytes[4]{};
  REQUIRE(bv->Read(bl_bytes, rel_va + 8, 4) == 4);
  const uint32_t bl_word = wii::rd_u32_be(bl_bytes);
  int32_t li = static_cast<int32_t>(bl_word & 0x03FFFFFCu);
  if (li & 0x02000000) li |= static_cast<int32_t>(0xFC000000u);
  CHECK_MSG(static_cast<uint32_t>(rel_va + 8 + li) == 0x80004000u,
            "REL24 target=" << wii::hex_u32(static_cast<uint32_t>(rel_va + 8 + li)));

  // Verify CodeWarrior symbol was demangled & applied!
  auto sym = bv->GetSymbolByAddress(0x80004010u);
  REQUIRE(sym != nullptr);
  CHECK_MSG(sym->GetFullName().find("CPlayer::Init") != std::string::npos, "got sym=" << sym->GetFullName());

  // Verify .bndb save & reopen preserves relocated REL MemoryMap bytes and symbols!
  const auto bndb_path = std::filesystem::temp_directory_path() / "wii_platform_test_gcwii.bndb";
  std::filesystem::remove(bndb_path);
  REQUIRE(bv->CreateDatabase(bndb_path.string()));
  bv->GetFile()->Close();
  bv = nullptr;

  Ref<BinaryView> rbv = Load(bndb_path.string(), true);
  REQUIRE(rbv != nullptr);
  uint8_t bl2[4]{};
  const size_t rcnt = rbv->Read(bl2, rel_va + 8, 4);
  std::string seg_dump;
  for (const auto& s : rbv->GetSegments()) {
    seg_dump += wii::hex_u32(static_cast<uint32_t>(s->GetStart())) + "(" + std::to_string(s->GetLength()) + "),";
  }
  std::string sec_dump;
  for (const auto& s : rbv->GetSections()) {
    sec_dump += s->GetName() + "@" + wii::hex_u32(static_cast<uint32_t>(s->GetStart())) + ",";
  }
  CHECK_MSG(rcnt == 4, "type=" << rbv->GetTypeName() << " rel_va=" << wii::hex_u32(static_cast<uint32_t>(rel_va))
                               << " segs=" << seg_dump << " secs=" << sec_dump);
  CHECK(wii::rd_u32_be(bl2) == bl_word);
  CHECK(rbv->GetSymbolByAddress(0x80004010u) != nullptr);
  rbv->GetFile()->Close();
  std::filesystem::remove(bndb_path);
}

TEST_CASE("Zero-hijack ELF recognizer: rejects Linux PPC32 ELF, accepts devkitPPC GC/Wii ELF") {
  // Build minimal Linux PPC32 ELF with PT_INTERP -> MUST NOT be claimed by gamecube/wii!
  std::vector<uint8_t> linux_elf(0x100, 0);
  std::memcpy(linux_elf.data(),
              "\x7F"
              "ELF",
              4);
  linux_elf[4] = 1;  // ELFCLASS32
  linux_elf[5] = 2;  // ELFDATA2MSB
  linux_elf[6] = 1;
  wii::wr_u16_be(linux_elf.data() + 16, 2);   // ET_EXEC
  wii::wr_u16_be(linux_elf.data() + 18, 20);  // EM_PPC
  wii::wr_u32_be(linux_elf.data() + 20, 1);
  wii::wr_u32_be(linux_elf.data() + 24, 0x10000000);
  wii::wr_u32_be(linux_elf.data() + 28, 0x34);  // e_phoff
  wii::wr_u16_be(linux_elf.data() + 40, 52);    // e_ehsize
  wii::wr_u16_be(linux_elf.data() + 42, 32);    // e_phentsize
  wii::wr_u16_be(linux_elf.data() + 44, 1);     // e_phnum
  wii::wr_u32_be(linux_elf.data() + 0x34, 3);   // PT_INTERP

  Ref<BinaryData> raw_lin = new BinaryData(new FileMetadata(), DataBuffer(linux_elf.data(), linux_elf.size()));
  // DOL/REL/RSO must also reject ELF!
  CHECK(!BinaryViewType::GetByName("GC/Wii DOL")->IsTypeValidForData(raw_lin));
  CHECK(!BinaryViewType::GetByName("GC/Wii REL")->IsTypeValidForData(raw_lin));
  CHECK(!BinaryViewType::GetByName("Wii RSO")->IsTypeValidForData(raw_lin));

  auto elf_vt = BinaryViewType::GetByName("ELF");
  REQUIRE(elf_vt != nullptr);
  Ref<BinaryView> lin_bv = elf_vt->Create(raw_lin);
  if (lin_bv && lin_bv->Init() && lin_bv->GetDefaultPlatform()) {
    const std::string pname = lin_bv->GetDefaultPlatform()->GetName();
    CHECK_MSG(pname != "gamecube" && pname != "wii", "hijacked Linux ELF as " << pname);
  }

  // PS3 PPU64 ELF (ELFCLASS64, ELFDATA2MSB, EM_PPC64=21) and random binary data MUST NEVER be claimed!
  std::vector<uint8_t> ps3_elf(0x100, 0);
  std::memcpy(ps3_elf.data(),
              "\x7F"
              "ELF",
              4);
  ps3_elf[4] = 2;  // ELFCLASS64
  ps3_elf[5] = 2;  // ELFDATA2MSB
  ps3_elf[6] = 1;
  wii::wr_u16_be(ps3_elf.data() + 16, 2);   // ET_EXEC
  wii::wr_u16_be(ps3_elf.data() + 18, 21);  // EM_PPC64
  Ref<BinaryData> raw_ps3 = new BinaryData(new FileMetadata(), DataBuffer(ps3_elf.data(), ps3_elf.size()));
  if (Ref<BinaryView> ps3_bv = elf_vt->Create(raw_ps3); ps3_bv && ps3_bv->Init() && ps3_bv->GetDefaultPlatform()) {
    const std::string pname = ps3_bv->GetDefaultPlatform()->GetName();
    CHECK_MSG(pname != "gamecube" && pname != "wii", "hijacked PS3 PPU64 ELF as " << pname);
  }
  std::vector<uint8_t> rand_blob(512);
  for (size_t i = 0; i < rand_blob.size(); ++i) rand_blob[i] = static_cast<uint8_t>((i * 73u + 19u) & 0xFFu);
  Ref<BinaryData> raw_rand = new BinaryData(new FileMetadata(), DataBuffer(rand_blob.data(), rand_blob.size()));
  for (const char* vname :
       {"GC/Wii DOL", "GC/Wii REL", "Wii RSO", "GC/Wii Apploader", "GC/Wii Bundle", "GC/Wii DSP Microcode"}) {
    auto vt = BinaryViewType::GetByName(vname);
    REQUIRE(vt != nullptr);
    CHECK_MSG(!vt->IsTypeValidForData(raw_rand), "false positive on random bytes in " << vname);
  }

  // Positive devkitPPC Wii ELF (ET_EXEC, EM_PPC, PT_LOAD @ 0x80004000, entry 0x80004000, no PT_INTERP).
  std::vector<uint8_t> wii_elf(0x140, 0);
  std::memcpy(wii_elf.data(),
              "\x7F"
              "ELF",
              4);
  wii_elf[4] = 1;  // ELFCLASS32
  wii_elf[5] = 2;  // ELFDATA2MSB
  wii_elf[6] = 1;
  wii::wr_u16_be(wii_elf.data() + 16, 2);   // ET_EXEC
  wii::wr_u16_be(wii_elf.data() + 18, 20);  // EM_PPC
  wii::wr_u32_be(wii_elf.data() + 20, 1);
  wii::wr_u32_be(wii_elf.data() + 24, 0x80004000u);  // e_entry
  wii::wr_u32_be(wii_elf.data() + 28, 0x34);         // e_phoff
  wii::wr_u16_be(wii_elf.data() + 40, 52);
  wii::wr_u16_be(wii_elf.data() + 42, 32);
  wii::wr_u16_be(wii_elf.data() + 44, 1);
  // PT_LOAD: p_type=1, p_offset=0x100, p_vaddr=0x80004000, p_paddr=0x80004000, filesz=0x40, memsz=0x40, PF_RX=5
  wii::wr_u32_be(wii_elf.data() + 0x34 + 0, 1);
  wii::wr_u32_be(wii_elf.data() + 0x34 + 4, 0x100);
  wii::wr_u32_be(wii_elf.data() + 0x34 + 8, 0x80004000u);
  wii::wr_u32_be(wii_elf.data() + 0x34 + 12, 0x80004000u);
  wii::wr_u32_be(wii_elf.data() + 0x34 + 16, 0x40);
  wii::wr_u32_be(wii_elf.data() + 0x34 + 20, 0x40);
  wii::wr_u32_be(wii_elf.data() + 0x34 + 24, 5);
  wii::wr_u32_be(wii_elf.data() + 0x34 + 28, 4);
  // Positive devkitPPC/Broadway Wii ELF (GC/Wii RAM + Gekko/Broadway GQR/MMIO opcodes).
  wii::wr_u32_be(wii_elf.data() + 0x100, 0x7C70E3A6u);  // mtspr GQR0, r3
  wii::wr_u32_be(wii_elf.data() + 0x104, 0x3C80CD00u);  // lis r4, 0xCD00 (Hollywood MMIO)
  wii::wr_u32_be(wii_elf.data() + 0x108, 0x3CA0CD80u);  // lis r5, 0xCD80 (Hollywood ACR)
  wii::wr_u32_be(wii_elf.data() + 0x10C, 0x4E800020u);  // blr

  Ref<BinaryData> raw_wii_elf = new BinaryData(new FileMetadata(), DataBuffer(wii_elf.data(), wii_elf.size()));
  Ref<BinaryView> wii_elf_bv = elf_vt->Create(raw_wii_elf);
  REQUIRE(wii_elf_bv != nullptr && wii_elf_bv->Init());
  REQUIRE(wii_elf_bv->GetDefaultPlatform() != nullptr);
  CHECK(wii_elf_bv->GetDefaultPlatform()->GetName() == "wii");
}

TEST_CASE("Wii RSO loader: exports, imports, external REL24 stubbing, and SEL rejection") {
  // Build a valid RSO with 1 .text section (sec 1), 1 export ("Run__4CModFv"), 1 import ("OSReport"),
  // and 1 external R_PPC_REL24 relocation at text+4 targeting OSReport.
  std::vector<uint8_t> rso(0x160, 0);
  auto put32 = [&](size_t off, uint32_t v) { wii::wr_u32_be(rso.data() + off, v); };
  // 0x58-byte RSO header
  put32(0x08, 2);      // numSections = 2 (0=null, 1=.text)
  put32(0x0C, 0x58);   // sectionInfoOffset
  put32(0x10, 0x100);  // nameOffset
  put32(0x14, 8);      // nameSize
  put32(0x18, 1);      // version = 1
  rso[0x20] = 1;       // prologSection
  put32(0x24, 0);      // prolog
  put32(0x30, 0x90);   // internalRelOffset
  put32(0x34, 0);      // internalRelSize
  put32(0x38, 0x90);   // externalRelOffset
  put32(0x3C, 12);     // externalRelSize (1 entry)
  put32(0x40, 0xA0);   // exportTableOffset
  put32(0x44, 16);     // exportTableSize (1 entry)
  put32(0x48, 0x110);  // exportStrOffset
  put32(0x4C, 0xB0);   // importTableOffset
  put32(0x50, 12);     // importTableSize (1 entry)
  put32(0x54, 0x128);  // importStrOffset

  // Section table @ 0x58 (2 * 8B): sec 0 null, sec 1 @ 0x70 size 0x10
  put32(0x60, 0x70);
  put32(0x64, 0x10);
  // .text @ 0x70: nop; bl 0; blr
  put32(0x70, 0x60000000u);
  put32(0x74, 0x48000001u);  // relocated to OSReport!
  put32(0x78, 0x4E800020u);

  // External reloc @ 0x90 (12B): foff=0x74, info=(0<<8)|10 (R_PPC_REL24), addend=0
  put32(0x90, 0x74);
  put32(0x94, 10u);
  put32(0x98, 0);

  // Export table @ 0xA0 (16B): name_off=0, sym_off=0, sec=1, hash
  put32(0xA0, 0);
  put32(0xA4, 0);
  put32(0xA8, 1);
  put32(0xAC, wii::loader::rso_symbol_hash("Run__4CModFv"));

  // Import table @ 0xB0 (12B): name_off=0, value=0, rel_off=0
  put32(0xB0, 0);
  put32(0xB4, 0);
  put32(0xB8, 0);

  // Strings
  std::memcpy(rso.data() + 0x100, "mod.rso\0", 8);
  std::memcpy(rso.data() + 0x110, "Run__4CModFv\0", 13);
  std::memcpy(rso.data() + 0x128, "OSReport\0", 9);

  auto rso_vt = BinaryViewType::GetByName("Wii RSO");
  REQUIRE(rso_vt != nullptr);
  Ref<BinaryData> raw_rso = new BinaryData(new FileMetadata(), DataBuffer(rso.data(), rso.size()));
  CHECK(rso_vt->IsTypeValidForData(raw_rso));

  Ref<BinaryView> bv = rso_vt->Create(raw_rso);
  REQUIRE(bv != nullptr && bv->Init());
  // Verify export symbol was CodeWarrior-demangled & applied at 0x80400000
  auto exp_sym = bv->GetSymbolByAddress(0x80400000u);
  REQUIRE(exp_sym != nullptr);
  CHECK(exp_sym->GetFullName().find("CMod::Run") != std::string::npos);
  // Verify import stub OSReport exists at 0x80F00000 and is `blr`, and bl @ 0x80400004 targets it!
  auto imp_sym = bv->GetSymbolByAddress(0x80F00000u);
  REQUIRE(imp_sym != nullptr);
  CHECK(imp_sym->GetShortName() == "OSReport");
  uint8_t stub[4]{}, call_w[4]{};
  REQUIRE(bv->Read(stub, 0x80F00000u, 4) == 4);
  CHECK(wii::rd_u32_be(stub) == 0x4E800020u);
  REQUIRE(bv->Read(call_w, 0x80400004u, 4) == 4);
  int32_t li = static_cast<int32_t>(wii::rd_u32_be(call_w) & 0x03FFFFFCu);
  if (li & 0x02000000) li |= static_cast<int32_t>(0xFC000000u);
  CHECK(static_cast<uint32_t>(0x80400004u + li) == 0x80F00000u);

  // Verify standalone .sel (numSections == 0, exportTableSize > 0) is REJECTED by Wii RSO view!
  std::vector<uint8_t> sel = rso;
  wii::wr_u32_be(sel.data() + 0x08, 0);  // numSections = 0 (.sel)
  wii::wr_u32_be(sel.data() + 0x3C, 0);  // externalRelSize = 0
  wii::wr_u32_be(sel.data() + 0x50, 0);  // importTableSize = 0
  Ref<BinaryData> raw_sel = new BinaryData(new FileMetadata(), DataBuffer(sel.data(), sel.size()));
  CHECK(!rso_vt->IsTypeValidForData(raw_sel));
}

TEST_CASE("Loader edge cases: R_PPC_LOCAL24PC, GC REL, large Yaz0 probe, SEL exports, RSO/ELF/GCWIIEXE") {
  // 1. Standalone GameCube REL classifies as "gamecube" AND R_PPC_LOCAL24PC (type 23) patches PC-relative!
  std::vector<uint8_t> rel(0x140, 0);
  auto put32 = [&](size_t off, uint32_t v) { wii::wr_u32_be(rel.data() + off, v); };
  auto put16 = [&](size_t off, uint16_t v) { wii::wr_u16_be(rel.data() + off, v); };
  put32(0x00, 1);     // id = 1
  put32(0x0C, 3);     // numSections = 3 (0=null, 1=.text, 2=.data)
  put32(0x10, 0x4C);  // sectionInfoOffset
  put32(0x1C, 3);     // version = 3
  put32(0x24, 0xD0);  // relOffset
  put32(0x28, 0xC0);  // impOffset
  put32(0x2C, 8);     // impSize (1 entry: self id=1)
  rel[0x30] = 1;      // prologSection = 1
  put32(0x34, 0);     // prolog = 0
  put32(0x40, 32);    // align
  put32(0x44, 32);    // bssAlign
  // Section table @ 0x4C: sec 0 null, sec 1 @ 0x70 exec sz=0x20, sec 2 @ 0x90 data sz=0x20
  put32(0x54, 0x70u | 1u);
  put32(0x58, 0x20u);
  put32(0x5C, 0x90u);
  put32(0x60, 0x20u);
  // .text @ 0x70: +0x00 `bl 0` (patched via R_PPC_LOCAL24PC to +0x10), +0x04 `lis r4, 0xCC00`, +0x08 `blr`, +0x10 `blr`
  put32(0x70, 0x48000001u);
  put32(0x74, 0x3C80CC00u);
  put32(0x78, 0x4E800020u);
  put32(0x80, 0x4E800020u);
  std::memcpy(rel.data() + 0x90, "<< Dolphin SDK >>\0", 18);
  // Import table @ 0xC0: {id=1, rel_off=0xD0}
  put32(0xC0, 1u);
  put32(0xC4, 0xD0u);
  // Relocs @ 0xD0: R_DOLPHIN_SECTION(sec=1), R_PPC_LOCAL24PC(23, off=0, sec=1, addend=0x10), R_DOLPHIN_END
  put16(0xD0, 0);
  rel[0xD2] = 202;  // R_DOLPHIN_SECTION
  rel[0xD3] = 1;
  put32(0xD4, 0);
  put16(0xD8, 0);
  rel[0xDA] = 23;  // R_PPC_LOCAL24PC!
  rel[0xDB] = 1;
  put32(0xDC, 0x10);
  put16(0xE0, 0);
  rel[0xE2] = 203;  // R_DOLPHIN_END

  auto rel_vt = BinaryViewType::GetByName("GC/Wii REL");
  REQUIRE(rel_vt != nullptr);
  Ref<BinaryData> raw_gc_rel = new BinaryData(new FileMetadata(), DataBuffer(rel.data(), rel.size()));
  REQUIRE(rel_vt->IsTypeValidForData(raw_gc_rel));
  Ref<BinaryView> gc_rel_bv = rel_vt->Create(raw_gc_rel);
  REQUIRE(gc_rel_bv != nullptr && gc_rel_bv->Init());
  REQUIRE(gc_rel_bv->GetDefaultPlatform() != nullptr);
  CHECK(gc_rel_bv->GetDefaultPlatform()->GetName() == "gamecube");
  // Verify R_PPC_LOCAL24PC patched `bl +0x10` (0x48000011) at text base 0x80400000!
  uint8_t patched[4]{};
  REQUIRE(gc_rel_bv->Read(patched, 0x80400000u, 4) == 4);
  CHECK(wii::rd_u32_be(patched) == 0x48000011u);

  // 2. Yaz0-compressed REL with incompressible literal prefix > 0x1000 bytes (section_info_offset == 0xF00,
  //    compressed literal prefix ~0x1200 bytes) passes IsTypeValidForData!
  std::vector<uint8_t> big_rel(0x1000, 0);
  wii::wr_u32_be(big_rel.data() + 0x00, 2);      // id
  wii::wr_u32_be(big_rel.data() + 0x0C, 2);      // numSections = 2
  wii::wr_u32_be(big_rel.data() + 0x10, 0xF00);  // sectionInfoOffset near 0x1000!
  wii::wr_u32_be(big_rel.data() + 0x1C, 3);      // version = 3
  wii::wr_u32_be(big_rel.data() + 0xF08, 0xF40u | 1u);
  wii::wr_u32_be(big_rel.data() + 0xF0C, 0x10u);
  wii::wr_u32_be(big_rel.data() + 0xF40, 0x4E800020u);
  std::vector<uint8_t> big_yaz0 = {'Y', 'a', 'z', '0', 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0};
  for (size_t i = 0; i < big_rel.size(); i += 8) {
    big_yaz0.push_back(0xFFu);
    for (size_t k = 0; k < 8 && i + k < big_rel.size(); ++k) big_yaz0.push_back(big_rel[i + k]);
  }
  Ref<BinaryData> raw_big_yaz0 = new BinaryData(new FileMetadata(), DataBuffer(big_yaz0.data(), big_yaz0.size()));
  CHECK(rel_vt->IsTypeValidForData(raw_big_yaz0));

  // 3. GCWIIEXE bundle with .sel resolves BOTH DOL section-relative (sec=2 `.text`) and ABS (65521) exports!
  std::vector<uint8_t> dol(0x140, 0);
  wii::wr_u32_be(dol.data() + 0x00, 0x100);  // text0 (.init) @ 0x80003100, sz=0x20
  wii::wr_u32_be(dol.data() + 0x04, 0x120);  // text1 (.text) @ 0x80004000, sz=0x20
  wii::wr_u32_be(dol.data() + 0x48, 0x80003100);
  wii::wr_u32_be(dol.data() + 0x4C, 0x80004000);
  wii::wr_u32_be(dol.data() + 0x90, 0x20);
  wii::wr_u32_be(dol.data() + 0x94, 0x20);
  wii::wr_u32_be(dol.data() + 0xE0, 0x80003100);
  wii::wr_u32_be(dol.data() + 0x100, 0x4E800020u);
  wii::wr_u32_be(dol.data() + 0x120, 0x4E800020u);
  wii::wr_u32_be(dol.data() + 0x128, 0x4E800020u);

  std::vector<uint8_t> sel(0x100, 0);
  wii::wr_u32_be(sel.data() + 0x08, 0);     // numSections = 0 (.sel)
  wii::wr_u32_be(sel.data() + 0x18, 1);     // version = 1
  wii::wr_u32_be(sel.data() + 0x40, 0x60);  // exportTableOffset
  wii::wr_u32_be(sel.data() + 0x44, 32);    // 2 exports (2 * 16B)
  wii::wr_u32_be(sel.data() + 0x48, 0x90);  // exportStrOffset
  // Export 0: sec=2 (.text -> 0x80004000), sym_off=0x08 -> 0x80004008
  wii::wr_u32_be(sel.data() + 0x60, 0);
  wii::wr_u32_be(sel.data() + 0x64, 0x08);
  wii::wr_u32_be(sel.data() + 0x68, 2);
  wii::wr_u32_be(sel.data() + 0x6C, wii::loader::rso_symbol_hash("SelTextFn"));
  // Export 1: sec=65521 (DOL_SECTION_ABS), sym_off=0x80003100 -> 0x80003100
  wii::wr_u32_be(sel.data() + 0x70, 10);
  wii::wr_u32_be(sel.data() + 0x74, 0x80003100u);
  wii::wr_u32_be(sel.data() + 0x78, 65521u);
  wii::wr_u32_be(sel.data() + 0x7C, wii::loader::rso_symbol_hash("SelAbsFn"));
  std::memcpy(sel.data() + 0x90, "SelTextFn\0SelAbsFn\0", 19);

  // Build minimal GCWIIEXE v1 with DOL (kModDol=1) + SEL (kModSel=4)
  std::vector<uint8_t> bundle;
  auto push_u32 = [&](uint32_t v) {
    uint8_t b[4];
    wii::wr_u32_be(b, v);
    bundle.insert(bundle.end(), b, b + 4);
  };
  const uint32_t str_off = 32u + 2u * 24u;
  const uint32_t str_sz = 20u;
  const uint32_t dol_off = str_off + str_sz;
  const uint32_t sel_off = dol_off + static_cast<uint32_t>(dol.size());
  bundle.insert(bundle.end(), {'G', 'C', 'W', 'I', 'I', 'E', 'X', 'E'});
  push_u32(1);        // version
  push_u32(1);        // flags: Wii
  push_u32(2);        // num_mods
  push_u32(0);        // num_syms
  push_u32(str_off);  // strtab_off
  push_u32(str_sz);   // strtab_size
  // Mod 0 (DOL): kind=1, name_off=0, payload_off, payload_size, base_addr=0, module_id=0
  push_u32(1);
  push_u32(0);
  push_u32(dol_off);
  push_u32(static_cast<uint32_t>(dol.size()));
  push_u32(0);
  push_u32(0);
  // Mod 1 (SEL): kind=4, name_off=10, payload_off, payload_size, base_addr=0, module_id=0
  push_u32(4);
  push_u32(10);
  push_u32(sel_off);
  push_u32(static_cast<uint32_t>(sel.size()));
  push_u32(0);
  push_u32(0);
  const char names[20] = "main.dol\0\0main.sel\0";
  bundle.insert(bundle.end(), names, names + 20);
  bundle.insert(bundle.end(), dol.begin(), dol.end());
  bundle.insert(bundle.end(), sel.begin(), sel.end());

  auto bvt = BinaryViewType::GetByName("GC/Wii Bundle");
  REQUIRE(bvt != nullptr);
  Ref<BinaryData> raw_b = new BinaryData(new FileMetadata(), DataBuffer(bundle.data(), bundle.size()));
  REQUIRE(bvt->IsTypeValidForData(raw_b));
  Ref<BinaryView> bbv = bvt->Create(raw_b);
  REQUIRE(bbv != nullptr && bbv->Init());
  auto s_text = bbv->GetSymbolByAddress(0x80004008u);
  auto s_abs = bbv->GetSymbolByAddress(0x80003100u);
  REQUIRE(s_text != nullptr && s_abs != nullptr);
  CHECK(s_text->GetShortName() == "SelTextFn");
  CHECK(s_abs->GetShortName() == "SelAbsFn");

  // 4. devkitPPC ELF with Broadway HID4 SPR in .text classifies as "wii"!
  std::vector<uint8_t> ta_elf(0x240, 0);
  std::memcpy(ta_elf.data(),
              "\x7F"
              "ELF",
              4);
  ta_elf[4] = 1;
  ta_elf[5] = 2;
  ta_elf[6] = 1;
  wii::wr_u16_be(ta_elf.data() + 16, 2);
  wii::wr_u16_be(ta_elf.data() + 18, 20);
  wii::wr_u32_be(ta_elf.data() + 20, 1);
  wii::wr_u32_be(ta_elf.data() + 24, 0x80004000u);
  wii::wr_u32_be(ta_elf.data() + 28, 0x34);   // e_phoff
  wii::wr_u32_be(ta_elf.data() + 32, 0x180);  // e_shoff (3 shdrs * 40 = 0x78)
  wii::wr_u16_be(ta_elf.data() + 40, 52);
  wii::wr_u16_be(ta_elf.data() + 42, 32);
  wii::wr_u16_be(ta_elf.data() + 44, 1);
  wii::wr_u16_be(ta_elf.data() + 46, 40);
  wii::wr_u16_be(ta_elf.data() + 48, 3);
  wii::wr_u16_be(ta_elf.data() + 50, 1);  // e_shstrndx = 1
  // PT_LOAD @ 0x100 -> 0x80004000, PF_RX
  wii::wr_u32_be(ta_elf.data() + 0x34 + 0, 1);
  wii::wr_u32_be(ta_elf.data() + 0x34 + 4, 0x100);
  wii::wr_u32_be(ta_elf.data() + 0x34 + 8, 0x80004000u);
  wii::wr_u32_be(ta_elf.data() + 0x34 + 12, 0x80004000u);
  wii::wr_u32_be(ta_elf.data() + 0x34 + 16, 0x20);
  wii::wr_u32_be(ta_elf.data() + 0x34 + 20, 0x20);
  wii::wr_u32_be(ta_elf.data() + 0x34 + 24, 5);
  wii::wr_u32_be(ta_elf.data() + 0x34 + 28, 4);
  // .text @ 0x100: mtspr HID4 (1011 = (19<<16)|(31<<11)), r3; blr
  wii::wr_u32_be(ta_elf.data() + 0x100, 0x7C6003A6u | ((1011u & 31u) << 16) | (((1011u >> 5) & 31u) << 11));
  wii::wr_u32_be(ta_elf.data() + 0x104, 0x4E800020u);
  // .shstrtab @ 0x120: "\0.shstrtab\0.comment\0"
  std::memcpy(ta_elf.data() + 0x120, "\0.shstrtab\0.comment\0", 20);
  // .comment @ 0x140: "devkitPPC release 42\0"
  std::memcpy(ta_elf.data() + 0x140, "devkitPPC release 42\0", 21);
  // shdr 1 (.shstrtab) @ 0x180 + 40
  wii::wr_u32_be(ta_elf.data() + 0x1A8 + 0, 1);
  wii::wr_u32_be(ta_elf.data() + 0x1A8 + 4, 3);  // SHT_STRTAB
  wii::wr_u32_be(ta_elf.data() + 0x1A8 + 16, 0x120);
  wii::wr_u32_be(ta_elf.data() + 0x1A8 + 20, 20);
  // shdr 2 (.comment) @ 0x180 + 80
  wii::wr_u32_be(ta_elf.data() + 0x1D0 + 0, 11);
  wii::wr_u32_be(ta_elf.data() + 0x1D0 + 4, 1);  // SHT_PROGBITS
  wii::wr_u32_be(ta_elf.data() + 0x1D0 + 16, 0x140);
  wii::wr_u32_be(ta_elf.data() + 0x1D0 + 20, 21);

  auto elf_vt = BinaryViewType::GetByName("ELF");
  REQUIRE(elf_vt != nullptr);
  Ref<BinaryData> raw_ta = new BinaryData(new FileMetadata(), DataBuffer(ta_elf.data(), ta_elf.size()));
  Ref<BinaryView> ta_bv = elf_vt->Create(raw_ta);
  REQUIRE(ta_bv != nullptr && ta_bv->Init());
  REQUIRE(ta_bv->GetDefaultPlatform() != nullptr);
  CHECK(ta_bv->GetDefaultPlatform()->GetName() == "wii");

  // 5. devkitPPC ELF carrying `.note.gnu.build-id` (NT_GNU_BUILD_ID = 3) MUST still be accepted (not rejected as
  // Linux!).
  std::vector<uint8_t> bid_elf = ta_elf;
  bid_elf.resize(0x280, 0);
  wii::wr_u16_be(bid_elf.data() + 44, 2);  // e_phnum = 2 (PT_LOAD + PT_NOTE)
  // PT_NOTE @ 0x34 + 32 = 0x54, pointing to 0x240, size 36 (12B hdr + "GNU\0" + 20B build-id)
  wii::wr_u32_be(bid_elf.data() + 0x54 + 0, 4);      // PT_NOTE
  wii::wr_u32_be(bid_elf.data() + 0x54 + 4, 0x240);  // p_offset
  wii::wr_u32_be(bid_elf.data() + 0x54 + 16, 36);    // p_filesz
  wii::wr_u32_be(bid_elf.data() + 0x240 + 0, 4);     // n_namesz
  wii::wr_u32_be(bid_elf.data() + 0x240 + 4, 20);    // n_descsz
  wii::wr_u32_be(bid_elf.data() + 0x240 + 8, 3);     // NT_GNU_BUILD_ID
  std::memcpy(bid_elf.data() + 0x240 + 12, "GNU\0", 4);
  Ref<BinaryData> raw_bid = new BinaryData(new FileMetadata(), DataBuffer(bid_elf.data(), bid_elf.size()));
  Ref<BinaryView> bid_bv = elf_vt->Create(raw_bid);
  REQUIRE(bid_bv != nullptr && bid_bv->Init());
  REQUIRE(bid_bv->GetDefaultPlatform() != nullptr);
  CHECK(bid_bv->GetDefaultPlatform()->GetName() == "wii");

  // 6. RSO with explicit bssSection maps .bss at expected non-overlapping VA!
  std::vector<uint8_t> rso_bss(0x100, 0);
  wii::wr_u32_be(rso_bss.data() + 0x08, 3);      // numSections = 3 (0=null, 1=.text, 2=.bss)
  wii::wr_u32_be(rso_bss.data() + 0x0C, 0x58);   // sectionInfoOffset
  wii::wr_u32_be(rso_bss.data() + 0x18, 1);      // version = 1
  wii::wr_u32_be(rso_bss.data() + 0x1C, 0x200);  // bssSize = 0x200
  rso_bss[0x20] = 1;                             // prologSection
  rso_bss[0x23] = 2;                             // bssSection = 2
  wii::wr_u32_be(rso_bss.data() + 0x60, 0x80);   // sec 1 off=0x80
  wii::wr_u32_be(rso_bss.data() + 0x64, 0x10);   // sec 1 sz=0x10
  wii::wr_u32_be(rso_bss.data() + 0x68, 0);      // sec 2 off=0 (BSS)
  wii::wr_u32_be(rso_bss.data() + 0x6C, 0);      // sec 2 sz=0 (filled from bssSize!)
  wii::wr_u32_be(rso_bss.data() + 0x80, 0x4E800020u);
  auto rso_vt = BinaryViewType::GetByName("Wii RSO");
  REQUIRE(rso_vt != nullptr);
  Ref<BinaryData> raw_rb = new BinaryData(new FileMetadata(), DataBuffer(rso_bss.data(), rso_bss.size()));
  REQUIRE(rso_vt->IsTypeValidForData(raw_rb));
  Ref<BinaryView> rb_bv = rso_vt->Create(raw_rb);
  REQUIRE(rb_bv != nullptr && rb_bv->Init());
  auto bss_sec = rb_bv->GetSectionByName(".bss");
  REQUIRE(bss_sec != nullptr);
  CHECK(bss_sec->GetLength() == 0x200u);

  // 7. DOL .bndb save/reopen persists `wii.platform` metadata!
  auto dol_vt = BinaryViewType::GetByName("GC/Wii DOL");
  REQUIRE(dol_vt != nullptr);
  Ref<BinaryData> raw_dol_p = new BinaryData(new FileMetadata(), DataBuffer(dol.data(), dol.size()));
  Ref<BinaryView> dol_bv = dol_vt->Create(raw_dol_p);
  REQUIRE(dol_bv != nullptr && dol_bv->Init());
  dol_bv->UpdateAnalysisAndWait();
  const std::string orig_plat = dol_bv->GetDefaultPlatform()->GetName();
  const auto bndb_p = std::filesystem::temp_directory_path() / "wii_platform_test_dol.bndb";
  std::filesystem::remove(bndb_p);
  REQUIRE(dol_bv->CreateDatabase(bndb_p.string()));
  dol_bv->GetFile()->Close();
  dol_bv = nullptr;
  Ref<BinaryView> dol_reopen = Load(bndb_p.string(), true);
  REQUIRE(dol_reopen != nullptr && dol_reopen->GetDefaultPlatform() != nullptr);
  CHECK(dol_reopen->GetDefaultPlatform()->GetName() == orig_plat);
  dol_reopen->GetFile()->Close();
  std::filesystem::remove(bndb_p);

  // 8. Wii RSO: separate code section marked executable + function export, and non-zero import addend
  //    allocates disjoint .extern slots without aliasing the next import!
  {
    std::vector<uint8_t> rso2(0x1E0, 0);
    auto rp32 = [&](size_t off, uint32_t v) { wii::wr_u32_be(rso2.data() + off, v); };
    rp32(0x08, 3);      // numSections = 3 (0=null, 1=prolog, 2=separate code)
    rp32(0x0C, 0x58);   // sectionInfoOffset
    rp32(0x10, 0x160);  // nameOffset
    rp32(0x14, 9);      // nameSize
    rp32(0x18, 1);      // version = 1
    rso2[0x20] = 1;     // prologSection = 1
    rp32(0x24, 0);      // prolog
    rp32(0x30, 0xB0);   // internalRelOffset
    rp32(0x34, 0);      // internalRelSize
    rp32(0x38, 0xB0);   // externalRelOffset
    rp32(0x3C, 24);     // externalRelSize (2 entries)
    rp32(0x40, 0xD0);   // exportTableOffset
    rp32(0x44, 16);     // exportTableSize (1 entry -> sec 2)
    rp32(0x48, 0x170);  // exportStrOffset
    rp32(0x4C, 0xE0);   // importTableOffset
    rp32(0x50, 24);     // importTableSize (2 imports)
    rp32(0x54, 0x190);  // importStrOffset

    // Section table @ 0x58 (3 * 8B): sec 1 @ 0x70 sz 0x10, sec 2 @ 0x80 sz 0x10
    rp32(0x60, 0x70);
    rp32(0x64, 0x10);
    rp32(0x68, 0x80);
    rp32(0x6C, 0x10);
    // sec 1: blr
    rp32(0x70, 0x4E800020u);
    // sec 2: stwu r1, -0x10(r1); mflr r0; addi r1, r1, 0x10; blr (CW function export!)
    rp32(0x80, 0x9421FFF0u);
    rp32(0x84, 0x7C0802A6u);
    rp32(0x88, 0x38210010u);
    rp32(0x8C, 0x4E800020u);

    // External relocs @ 0xB0 (2 * 12B):
    //   rel 0: foff=0x74, sym 0, R_PPC_ADDR32 (1), addend=0x10 -> needs >= 0x14 slot stride!
    //   rel 1: foff=0x78, sym 1, R_PPC_ADDR32 (1), addend=0
    rp32(0xB0, 0x74);
    rp32(0xB4, (0u << 8) | 1u);
    rp32(0xB8, 0x10);
    rp32(0xBC, 0x78);
    rp32(0xC0, (1u << 8) | 1u);
    rp32(0xC4, 0);

    // Export @ 0xD0: Work__4CModFv in sec 2 @ off 0
    rp32(0xD0, 0);
    rp32(0xD4, 0);
    rp32(0xD8, 2);
    rp32(0xDC, wii::loader::rso_symbol_hash("Work__4CModFv"));

    // Imports @ 0xE0: sym 0 = "ImpA", sym 1 = "ImpB"
    rp32(0xE0, 0);
    rp32(0xE4, 0);
    rp32(0xE8, 0);
    rp32(0xEC, 5);
    rp32(0xF0, 0);
    rp32(0xF4, 0);

    std::memcpy(rso2.data() + 0x160, "mod2.rso\0", 9);
    std::memcpy(rso2.data() + 0x170, "Work__4CModFv\0", 14);
    std::memcpy(rso2.data() + 0x190, "ImpA\0ImpB\0", 10);

    Ref<BinaryData> raw_r2 = new BinaryData(new FileMetadata(), DataBuffer(rso2.data(), rso2.size()));
    REQUIRE(rso_vt->IsTypeValidForData(raw_r2));
    Ref<BinaryView> r2_bv = rso_vt->Create(raw_r2);
    REQUIRE(r2_bv != nullptr && r2_bv->Init());

    // Section 2 (aligned to 32 bytes at 0x80400020) must be executable AND have an auto function for Work__4CModFv.
    auto seg2 = r2_bv->GetSegmentAt(0x80400020u);
    REQUIRE(seg2 != nullptr);
    CHECK((seg2->GetFlags() & SegmentExecutable) != 0);
    CHECK(r2_bv->GetAnalysisFunction(r2_bv->GetDefaultPlatform(), 0x80400020u) != nullptr);

    // ImpA + 0x10 must NOT alias ImpB!
    auto imp_a = r2_bv->GetSymbolByRawName("ImpA");
    auto imp_b = r2_bv->GetSymbolByRawName("ImpB");
    REQUIRE(imp_a != nullptr && imp_b != nullptr);
    CHECK_MSG(imp_b->GetAddress() >= imp_a->GetAddress() + 0x14u,
              "ImpA=" << wii::hex_u32(static_cast<uint32_t>(imp_a->GetAddress()))
                      << " ImpB=" << wii::hex_u32(static_cast<uint32_t>(imp_b->GetAddress())));
  }

  // 9. GCWIIEXE bundle: `.extern` avoids `.apploader` at 0x81200000 and stubs unresolved cross-REL imports!
  {
    // Build minimal Apploader (0x20 header + 0x40 body -> mapped at 0x81200000)
    std::vector<uint8_t> app(0x60, 0);
    std::memcpy(app.data(), "2007/01/01", 10);
    wii::wr_u32_be(app.data() + 0x10, 0x81200020u);  // entry
    wii::wr_u32_be(app.data() + 0x14, 0x40u);        // size
    wii::wr_u32_be(app.data() + 0x18, 0);            // trailer
    wii::wr_u32_be(app.data() + 0x20, 0x4E800020u);  // blr

    // Build minimal REL (id=2) with an unresolved cross-module import from module_id=99 (R_PPC_REL24 @ sec1+4)
    std::vector<uint8_t> xrel(0x100, 0);
    auto xp32 = [&](size_t off, uint32_t v) { wii::wr_u32_be(xrel.data() + off, v); };
    auto xp16 = [&](size_t off, uint16_t v) { wii::wr_u16_be(xrel.data() + off, v); };
    xp32(0x00, 2);           // id = 2
    xp32(0x0C, 2);           // numSections = 2 (0=null, 1=.text)
    xp32(0x10, 0x4C);        // sectionInfoOffset
    xp32(0x1C, 3);           // version = 3
    xp32(0x24, 0xB0);        // relOffset
    xp32(0x28, 0xA0);        // impOffset
    xp32(0x2C, 8);           // impSize (1 imp: module 99)
    xrel[0x30] = 1;          // prologSection
    xp32(0x54, 0x70u | 1u);  // sec 1 exec @ 0x70
    xp32(0x58, 0x10u);
    xp32(0x70, 0x60000000u);  // nop
    xp32(0x74, 0x48000001u);  // bl <unresolved mod 99 sec 1 + 0>
    xp32(0x78, 0x4E800020u);  // blr
    xp32(0xA0, 99);           // imp module_id = 99 (not in bundle!)
    xp32(0xA4, 0xB0);         // rel stream @ 0xB0
    // Rel stream: R_RVL_SECT (202, sec=1), R_PPC_REL24 (10, off=4, sec=1, addend=0), R_RVL_STOP (203)
    xp16(0xB0, 0);
    xrel[0xB2] = 202;
    xrel[0xB3] = 1;
    xp32(0xB4, 0);
    xp16(0xB8, 4);
    xrel[0xBA] = 10;
    xrel[0xBB] = 1;
    xp32(0xBC, 0);
    xp16(0xC0, 0);
    xrel[0xC2] = 203;

    // Bundle: 3 modules (DOL, APPLOADER, REL with base_addr=0x811F0000 so auto extern would otherwise collide!)
    std::vector<uint8_t> b2;
    auto p32 = [&](uint32_t v) {
      uint8_t t[4];
      wii::wr_u32_be(t, v);
      b2.insert(b2.end(), t, t + 4);
    };
    const char s2[32] = "main.dol\0app.img\0\0xmod.rel\0\0\0\0\0";
    const uint32_t str_off = 32 + 3 * 24;
    const uint32_t dol_off = str_off + 32;
    const uint32_t app_off = dol_off + static_cast<uint32_t>(dol.size());
    const uint32_t rel_off = app_off + static_cast<uint32_t>(app.size());
    b2.insert(b2.end(), {'G', 'C', 'W', 'I', 'I', 'E', 'X', 'E'});
    p32(1);
    p32(1);  // Wii
    p32(3);  // 3 modules
    p32(0);
    p32(str_off);
    p32(32);
    // Mod 0: DOL
    p32(1);
    p32(0);
    p32(dol_off);
    p32(static_cast<uint32_t>(dol.size()));
    p32(0);
    p32(0);
    // Mod 1: APPLOADER
    p32(5);
    p32(9);
    p32(app_off);
    p32(static_cast<uint32_t>(app.size()));
    p32(0);
    p32(0);
    // Mod 2: REL placed right before apploader at 0x811F0000
    p32(2);
    p32(18);
    p32(rel_off);
    p32(static_cast<uint32_t>(xrel.size()));
    p32(0x811F0000u);
    p32(2);
    b2.insert(b2.end(), s2, s2 + 32);
    b2.insert(b2.end(), dol.begin(), dol.end());
    b2.insert(b2.end(), app.begin(), app.end());
    b2.insert(b2.end(), xrel.begin(), xrel.end());

    Ref<BinaryData> raw_b2 = new BinaryData(new FileMetadata(), DataBuffer(b2.data(), b2.size()));
    REQUIRE(bvt->IsTypeValidForData(raw_b2));
    Ref<BinaryView> b2_bv = bvt->Create(raw_b2);
    REQUIRE(b2_bv != nullptr && b2_bv->Init());

    auto app_sec = b2_bv->GetSectionByName(".apploader");
    auto ext_sec = b2_bv->GetSectionByName(".extern");
    REQUIRE(app_sec != nullptr && ext_sec != nullptr);
    const bool overlaps = ext_sec->GetStart() < app_sec->GetEnd() && app_sec->GetStart() < ext_sec->GetEnd();
    CHECK(!overlaps);

    // Check that the REL's `bl` at 0x811F0004 was patched to a `blr` stub inside `.extern`!
    uint8_t call_w[4]{}, stub_w[4]{};
    REQUIRE(b2_bv->Read(call_w, 0x811F0004u, 4) == 4);
    int32_t li = static_cast<int32_t>(wii::rd_u32_be(call_w) & 0x03FFFFFCu);
    if (li & 0x02000000) li |= static_cast<int32_t>(0xFC000000u);
    const uint32_t target = static_cast<uint32_t>(0x811F0004u + li);
    CHECK(target >= ext_sec->GetStart() && target < ext_sec->GetEnd());
    REQUIRE(b2_bv->Read(stub_w, target, 4) == 4);
    CHECK(wii::rd_u32_be(stub_w) == 0x4E800020u);
  }
}
