#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "highlevelilinstruction.h"
#include "starlet/starlet.hpp"
#include "test_harness.hpp"
#include "util.hpp"

using namespace BinaryNinja;
using namespace wii::starlet;

TEST_CASE("wii-starlet ARM926EJ-S: IOS 0xE6000010 syscalls, ARM/Thumb interworking, zero-hijack ELF") {
  auto arm_arch = Architecture::GetByName(kStarletArmArchName);
  auto thumb_arch = Architecture::GetByName(kStarletThumbArchName);
  auto arm_plat = Platform::GetByName(kStarletPlatformName);
  auto thumb_plat = Platform::GetByName(kStarletThumbPlatformName);
  REQUIRE(arm_arch != nullptr && thumb_arch != nullptr);
  REQUIRE(arm_plat != nullptr && thumb_plat != nullptr);
  CHECK(arm_arch->GetEndianness() == BigEndian);

  // Verify ARM<->Thumb address-bit switching!
  uint64_t addr_odd = 0x20001001u;
  CHECK(arm_arch->GetAssociatedArchitectureByAddress(addr_odd)->GetName() == kStarletThumbArchName);
  CHECK(addr_odd == 0x20001000u);
  uint64_t addr_even = 0x20001000u;
  CHECK(thumb_arch->GetAssociatedArchitectureByAddress(addr_even)->GetName() == kStarletArmArchName);

  // Verify Wii IOS syscall encoding `0xE6000010 | (0x2A << 5)` = IOS_ResourceReply!
  uint8_t sc_bytes[4];
  wii::wr_u32_be(sc_bytes, 0xE6000010u | (0x2Au << 5));
  InstructionInfo ii;
  CHECK(arm_arch->GetInstructionInfo(sc_bytes, 0x20000000u, 4, ii));
  CHECK(ii.length == 4);
  size_t len = 4;
  std::vector<InstructionTextToken> toks;
  CHECK(arm_arch->GetInstructionText(sc_bytes, 0x20000000u, len, toks));
  std::string disasm;
  for (const auto& t : toks) disasm += t.text;
  CHECK_MSG(
      disasm.find("ios_syscall 0x2a") != std::string::npos && disasm.find("IOS_ResourceReply") != std::string::npos,
      "got disasm: " << disasm);

  // Verify stock armv7eb was NOT mutated!
  auto stock = Architecture::GetByName("armv7eb");
  REQUIRE(stock != nullptr);
  size_t slen = 4;
  std::vector<InstructionTextToken> stoks;
  if (stock->GetInstructionText(sc_bytes, 0x20000000u, slen, stoks)) {
    std::string sdis;
    for (const auto& t : stoks) sdis += t.text;
    CHECK(sdis.find("ios_syscall") == std::string::npos);
  }

  // Zero-hijack test: Linux big-endian ARM ELF with PT_INTERP MUST NOT become wii-starlet!
  std::vector<uint8_t> linux_arm(0x100, 0);
  std::memcpy(linux_arm.data(),
              "\x7F"
              "ELF",
              4);
  linux_arm[4] = 1;  // ELF32
  linux_arm[5] = 2;  // MSB
  linux_arm[6] = 1;
  wii::wr_u16_be(linux_arm.data() + 16, 2);   // ET_EXEC
  wii::wr_u16_be(linux_arm.data() + 18, 40);  // EM_ARM
  wii::wr_u32_be(linux_arm.data() + 20, 1);
  wii::wr_u32_be(linux_arm.data() + 24, 0x20000000u);
  wii::wr_u32_be(linux_arm.data() + 28, 0x34);
  wii::wr_u16_be(linux_arm.data() + 40, 52);
  wii::wr_u16_be(linux_arm.data() + 42, 32);
  wii::wr_u16_be(linux_arm.data() + 44, 1);
  wii::wr_u32_be(linux_arm.data() + 0x34, 3);  // PT_INTERP

  auto elf_vt = BinaryViewType::GetByName("ELF");
  REQUIRE(elf_vt != nullptr);
  Ref<BinaryData> raw_lin = new BinaryData(new FileMetadata(), DataBuffer(linux_arm.data(), linux_arm.size()));
  Ref<BinaryView> lin_bv = elf_vt->Create(raw_lin);
  if (lin_bv && lin_bv->Init() && lin_bv->GetDefaultPlatform()) {
    CHECK(lin_bv->GetDefaultPlatform()->GetName() != kStarletPlatformName);
  }

  // Positive Starlet IOS ELF test (ET_EXEC, EM_ARM, BE, VA 0x20000000, contains IOS_CreateThread + IOS_ResourceReply)!
  std::vector<uint8_t> ios_elf(0x140, 0);
  std::memcpy(ios_elf.data(),
              "\x7F"
              "ELF",
              4);
  ios_elf[4] = 1;
  ios_elf[5] = 2;
  ios_elf[6] = 1;
  wii::wr_u16_be(ios_elf.data() + 16, 2);
  wii::wr_u16_be(ios_elf.data() + 18, 40);
  wii::wr_u32_be(ios_elf.data() + 20, 1);
  wii::wr_u32_be(ios_elf.data() + 24, 0x20000000u);
  wii::wr_u32_be(ios_elf.data() + 28, 0x34);
  wii::wr_u16_be(ios_elf.data() + 40, 52);
  wii::wr_u16_be(ios_elf.data() + 42, 32);
  wii::wr_u16_be(ios_elf.data() + 44, 1);
  // PT_LOAD: off=0x100, va=0x20000000, pa=0x20000000, filesz=0x20, memsz=0x20, PF_RX=5
  wii::wr_u32_be(ios_elf.data() + 0x34 + 0, 1);
  wii::wr_u32_be(ios_elf.data() + 0x34 + 4, 0x100);
  wii::wr_u32_be(ios_elf.data() + 0x34 + 8, 0x20000000u);
  wii::wr_u32_be(ios_elf.data() + 0x34 + 12, 0x20000000u);
  wii::wr_u32_be(ios_elf.data() + 0x34 + 16, 0x20);
  wii::wr_u32_be(ios_elf.data() + 0x34 + 20, 0x20);
  wii::wr_u32_be(ios_elf.data() + 0x34 + 24, 5);
  wii::wr_u32_be(ios_elf.data() + 0x34 + 28, 4);
  // Code: ios_syscall 0x2A; bx lr
  wii::wr_u32_be(ios_elf.data() + 0x100, 0xE6000010u | (0x2Au << 5));
  wii::wr_u32_be(ios_elf.data() + 0x104, 0xE12FFF1Eu);  // bx lr

  Ref<BinaryData> raw_ios = new BinaryData(new FileMetadata(), DataBuffer(ios_elf.data(), ios_elf.size()));
  Ref<BinaryView> ios_bv = elf_vt->Create(raw_ios);
  REQUIRE(ios_bv != nullptr && ios_bv->Init());
  REQUIRE(ios_bv->GetDefaultPlatform() != nullptr);
  CHECK(ios_bv->GetDefaultPlatform()->GetName() == kStarletPlatformName);
  // Verify Starlet Hollywood physical MMIO was applied by finalization event (exact trusted ACR 0x0D800000 offsets)!
  CHECK(ios_bv->GetSymbolByAddress(0x0D020000u) != nullptr);  // AES_CTRL
  auto srn = ios_bv->GetSymbolByAddress(0x0D800060u);
  auto ahb = ios_bv->GetSymbolByAddress(0x0D800064u);
  auto aip = ios_bv->GetSymbolByAddress(0x0D800070u);
  REQUIRE(srn != nullptr && ahb != nullptr && aip != nullptr);
  CHECK(srn->GetShortName() == "HW_SRNPROT");
  CHECK(ahb->GetShortName() == "HW_AHBPROT");
  CHECK(aip->GetShortName() == "HW_AIPPROT");
  CHECK(ios_bv->GetSegmentAt(0x0D800000u) != nullptr);
  CHECK(ios_bv->GetSegmentAt(0xFFFF0000u) != nullptr);

  // Direct conditional branches in wii-starlet-arm must resolve to LLIL Goto
  // (not jump(0x...) + bogus switch) and ios_syscall must appear cleanly in HLIL.
  std::vector<uint8_t> br_elf(0x140, 0);
  std::memcpy(br_elf.data(), ios_elf.data(), 0x100);
  // 0x20000000: cmp r0, r1 (0xE1500001)
  // 0x20000004: bhi 0x20000010 (0x8A000001)
  // 0x20000008: ios_syscall 0x2A (0xE6000550)
  // 0x2000000C: bx lr (0xE12FFF1E)
  // 0x20000010: mov r0, #0 (0xE3A00000)
  // 0x20000014: bx lr (0xE12FFF1E)
  wii::wr_u32_be(br_elf.data() + 0x100, 0xE1500001u);
  wii::wr_u32_be(br_elf.data() + 0x104, 0x8A000001u);
  wii::wr_u32_be(br_elf.data() + 0x108, 0xE6000010u | (0x2Au << 5));
  wii::wr_u32_be(br_elf.data() + 0x10C, 0xE12FFF1Eu);
  wii::wr_u32_be(br_elf.data() + 0x110, 0xE3A00000u);
  wii::wr_u32_be(br_elf.data() + 0x114, 0xE12FFF1Eu);

  Ref<BinaryData> raw_br = new BinaryData(new FileMetadata(), DataBuffer(br_elf.data(), br_elf.size()));
  Ref<BinaryView> br_bv = elf_vt->Create(raw_br);
  REQUIRE(br_bv != nullptr && br_bv->Init());
  br_bv->UpdateAnalysisAndWait();
  auto fn = br_bv->GetAnalysisFunction(arm_plat, 0x20000000u);
  REQUIRE(fn != nullptr);
  auto hlil = fn->GetHighLevelIL();
  REQUIRE(hlil != nullptr);
  std::string htext;
  for (const auto& line : hlil->GetExprText(hlil->GetRootExpr().exprIndex)) {
    for (const auto& tok : line.tokens) htext += tok.text;
    htext.push_back('\n');
  }
  CHECK_MSG(htext.find("jump(") == std::string::npos && htext.find("switch") == std::string::npos,
            "Starlet direct branch failed to resolve Goto:\n"
                << htext);
  // SYSCALLS TypeLibrary resolves 0x2A to IOS_ResourceReply by name & prototype in HLIL!
  CHECK_MSG(htext.find("IOS_ResourceReply") != std::string::npos,
            "Starlet SYSCALLS TypeLibrary did not resolve IOS_ResourceReply in HLIL:\n"
                << htext);
  CHECK(br_bv->GetSystemCallName(arm_plat, 0x2Au) == "IOS_ResourceReply");
  CHECK(br_bv->GetSystemCallName(arm_plat, 0x5Au) == "IOS_LaunchRM");
  CHECK(br_bv->GetSystemCallName(arm_plat, 0x5Bu) == "IOSC_CreateObject");
  CHECK(br_bv->GetSystemCallName(arm_plat, 0x6Bu) == "IOSC_Decrypt");

  // Additional Starlet architecture & recognizer checks:
  // 1. Both ARM and Thumb Starlet architectures include all stock system registers plus PSR/VFP (and M-profile on Thumb).
  auto stock_thumb = Architecture::GetByName("thumb2eb");
  REQUIRE(stock_thumb != nullptr);
  const auto arm_sys_regs = arm_arch->GetSystemRegisters();
  for (uint32_t r : stock->GetSystemRegisters()) {
    CHECK(std::find(arm_sys_regs.begin(), arm_sys_regs.end(), r) != arm_sys_regs.end());
  }
  const auto thumb_sys_regs = thumb_arch->GetSystemRegisters();
  for (uint32_t r : stock_thumb->GetSystemRegisters()) {
    CHECK(std::find(thumb_sys_regs.begin(), thumb_sys_regs.end(), r) != thumb_sys_regs.end());
  }

  // 2. EI_OSABI == 0x61 (ELFOSABI_ARM) + MEM2 0x13600000 + PT_LOAD inside SRAM0 (0xFFFF1000)
  //    must recognize as wii-starlet AND not clobber the SRAM0 PT_LOAD segment.
  std::vector<uint8_t> mem2_elf(0x160, 0);
  std::memcpy(mem2_elf.data(),
              "\x7F"
              "ELF",
              4);
  mem2_elf[4] = 1;
  mem2_elf[5] = 2;
  mem2_elf[6] = 1;
  mem2_elf[7] = 0x61;  // ELFOSABI_ARM
  wii::wr_u16_be(mem2_elf.data() + 16, 2);
  wii::wr_u16_be(mem2_elf.data() + 18, 40);
  wii::wr_u32_be(mem2_elf.data() + 20, 1);
  wii::wr_u32_be(mem2_elf.data() + 24, 0x13600000u);
  wii::wr_u32_be(mem2_elf.data() + 28, 0x34);
  wii::wr_u16_be(mem2_elf.data() + 40, 52);
  wii::wr_u16_be(mem2_elf.data() + 42, 32);
  wii::wr_u16_be(mem2_elf.data() + 44, 2);
  // PT_LOAD 0: MEM2 0x13600000
  wii::wr_u32_be(mem2_elf.data() + 0x34 + 0, 1);
  wii::wr_u32_be(mem2_elf.data() + 0x34 + 4, 0x100);
  wii::wr_u32_be(mem2_elf.data() + 0x34 + 8, 0x13600000u);
  wii::wr_u32_be(mem2_elf.data() + 0x34 + 12, 0x13600000u);
  wii::wr_u32_be(mem2_elf.data() + 0x34 + 16, 0x20);
  wii::wr_u32_be(mem2_elf.data() + 0x34 + 20, 0x20);
  wii::wr_u32_be(mem2_elf.data() + 0x34 + 24, 5);
  wii::wr_u32_be(mem2_elf.data() + 0x34 + 28, 4);
  // PT_LOAD 1: SRAM0 0xFFFF1000 (must survive apply_starlet_hardware_layout overlap check!)
  wii::wr_u32_be(mem2_elf.data() + 0x54 + 0, 1);
  wii::wr_u32_be(mem2_elf.data() + 0x54 + 4, 0x120);
  wii::wr_u32_be(mem2_elf.data() + 0x54 + 8, 0xFFFF1000u);
  wii::wr_u32_be(mem2_elf.data() + 0x54 + 12, 0xFFFF1000u);
  wii::wr_u32_be(mem2_elf.data() + 0x54 + 16, 0x20);
  wii::wr_u32_be(mem2_elf.data() + 0x54 + 20, 0x20);
  wii::wr_u32_be(mem2_elf.data() + 0x54 + 24, 5);
  wii::wr_u32_be(mem2_elf.data() + 0x54 + 28, 4);
  // ARM code @ 0x13600000: ios_syscall 0x5B (IOSC_CreateObject); bx lr
  wii::wr_u32_be(mem2_elf.data() + 0x100, 0xE6000010u | (0x5Bu << 5));
  wii::wr_u32_be(mem2_elf.data() + 0x104, 0xE12FFF1Eu);
  // Thumb code @ 0xFFFF1000: cmp r0, r1; bhi +4 (-> 0xFFFF100A); movs r0, #1; bx lr; nop; movs r0, #0; bx lr
  wii::wr_u16_be(mem2_elf.data() + 0x120, 0x4288u);
  wii::wr_u16_be(mem2_elf.data() + 0x122, 0xD802u);
  wii::wr_u16_be(mem2_elf.data() + 0x124, 0x2001u);
  wii::wr_u16_be(mem2_elf.data() + 0x126, 0x4770u);
  wii::wr_u16_be(mem2_elf.data() + 0x128, 0x46C0u);
  wii::wr_u16_be(mem2_elf.data() + 0x12A, 0x2000u);
  wii::wr_u16_be(mem2_elf.data() + 0x12C, 0x4770u);

  Ref<BinaryData> raw_mem2 = new BinaryData(new FileMetadata(), DataBuffer(mem2_elf.data(), mem2_elf.size()));
  Ref<BinaryView> mem2_bv = elf_vt->Create(raw_mem2);
  REQUIRE(mem2_bv != nullptr && mem2_bv->Init());
  REQUIRE(mem2_bv->GetDefaultPlatform() != nullptr);
  CHECK(mem2_bv->GetDefaultPlatform()->GetName() == kStarletPlatformName);
  auto sram_seg = mem2_bv->GetSegmentAt(0xFFFF1000u);
  REQUIRE(sram_seg != nullptr);
  CHECK(sram_seg->GetStart() == 0xFFFF1000u);

  // 3. Thumb-mode conditional branch lifts cleanly without jump()/switch!
  mem2_bv->AddFunctionForAnalysis(thumb_plat, 0xFFFF1000u);
  mem2_bv->UpdateAnalysisAndWait();
  auto tfn = mem2_bv->GetAnalysisFunction(thumb_plat, 0xFFFF1000u);
  REQUIRE(tfn != nullptr);
  auto thlil = tfn->GetHighLevelIL();
  REQUIRE(thlil != nullptr);
  std::string thtext;
  for (const auto& line : thlil->GetExprText(thlil->GetRootExpr().exprIndex)) {
    for (const auto& tok : line.tokens) thtext += tok.text;
    thtext.push_back('\n');
  }
  CHECK_MSG(thtext.find("jump(") == std::string::npos && thtext.find("switch") == std::string::npos,
            "Starlet Thumb direct branch failed to resolve Goto:\n"
                << thtext);

  // Syscall library, instruction info, and Starlet memory-map checks:
  // 4. wii-starlet-thumb ALSO resolves SYSCALLS TypeLibrary + multi-arg IOSC stack prototypes + noreturn!
  CHECK(br_bv->GetSystemCallName(thumb_plat, 0x2Au) == "IOS_ResourceReply");
  CHECK(br_bv->GetSystemCallName(thumb_plat, 0x6Au) == "IOSC_DecryptAsync");
  CHECK(br_bv->GetSystemCallName(thumb_plat, 0x77u) == "IOSC_CheckDiHashes");
  auto dec_async_ty = br_bv->GetSystemCallType(arm_plat, 0x6Au);
  REQUIRE(dec_async_ty != nullptr);
  CHECK(dec_async_ty->GetParameters().size() == 7);
  auto boot_new_ty = br_bv->GetSystemCallType(arm_plat, 0x43u);
  REQUIRE(boot_new_ty != nullptr);
  CHECK(!boot_new_ty->CanReturn().GetValue());
  auto spinup_ty = br_bv->GetSystemCallType(arm_plat, 0x4Eu);
  REQUIRE(spinup_ty != nullptr);
  CHECK(spinup_ty->CanReturn().GetValue());

  // 5. StarletArmArchitecture::GetInstructionInfo emits SystemCall branch on ios_syscall!
  uint8_t sc_word[4];
  wii::wr_u32_be(sc_word, 0xE6000010u | (0x2Au << 5));
  InstructionInfo sc_ii;
  REQUIRE(arm_arch->GetInstructionInfo(sc_word, 0x20000000u, 4, sc_ii));
  CHECK(sc_ii.branchCount == 1 && sc_ii.branchType[0] == SystemCall);

  // 6. STARLET_SRAM1 (0xFFF00000), carved SRAM0 vector table (0xFFFF0000 around PT_LOAD @ 0xFFFF1000),
  //    and Starlet HW_GPIO_OUT (0x0D8000E0) are all mapped!
  CHECK(mem2_bv->GetSegmentAt(0xFFF00000u) != nullptr);
  CHECK(mem2_bv->GetSegmentAt(0xFFFF0000u) != nullptr);
  auto gpio_out = mem2_bv->GetSymbolByAddress(0x0D8000E0u);
  REQUIRE(gpio_out != nullptr);
  CHECK(gpio_out->GetShortName() == "HW_GPIO_OUT");

  // 7. Lower MEM2 kernel address (0x10100000) is recognized as wii-starlet!
  std::vector<uint8_t> kern_elf = mem2_elf;
  wii::wr_u32_be(kern_elf.data() + 24, 0x10100000u);
  wii::wr_u32_be(kern_elf.data() + 0x34 + 8, 0x10100000u);
  wii::wr_u32_be(kern_elf.data() + 0x34 + 12, 0x10100000u);
  Ref<BinaryData> raw_kern = new BinaryData(new FileMetadata(), DataBuffer(kern_elf.data(), kern_elf.size()));
  Ref<BinaryView> kern_bv = elf_vt->Create(raw_kern);
  REQUIRE(kern_bv != nullptr && kern_bv->Init());
  REQUIRE(kern_bv->GetDefaultPlatform() != nullptr);
  CHECK(kern_bv->GetDefaultPlatform()->GetName() == kStarletPlatformName);

  // 8. Raw BinaryView (0 segments) ARM & Thumb direct branches resolve cleanly without jump()/switch!
  {
    std::vector<uint8_t> raw_arm_code(24, 0);
    wii::wr_u32_be(raw_arm_code.data() + 0x00, 0xE1500001u);  // cmp r0, r1
    wii::wr_u32_be(raw_arm_code.data() + 0x04, 0x8A000001u);  // bhi +12 -> 0x10
    wii::wr_u32_be(raw_arm_code.data() + 0x08, 0xE3A00001u);  // mov r0, #1
    wii::wr_u32_be(raw_arm_code.data() + 0x0C, 0xE12FFF1Eu);  // bx lr
    wii::wr_u32_be(raw_arm_code.data() + 0x10, 0xE3A00000u);  // mov r0, #0
    wii::wr_u32_be(raw_arm_code.data() + 0x14, 0xE12FFF1Eu);  // bx lr
    Ref<BinaryView> raw_arm_bv =
        new BinaryData(new FileMetadata(), DataBuffer(raw_arm_code.data(), raw_arm_code.size()));
    raw_arm_bv->SetDefaultPlatform(arm_plat);
    raw_arm_bv->AddFunctionForAnalysis(arm_plat, 0);
    raw_arm_bv->UpdateAnalysisAndWait();
    auto rfn = raw_arm_bv->GetAnalysisFunction(arm_plat, 0);
    REQUIRE(rfn != nullptr);
    auto rhlil = rfn->GetHighLevelIL();
    REQUIRE(rhlil != nullptr);
    std::string rtext;
    for (const auto& line : rhlil->GetExprText(rhlil->GetRootExpr().exprIndex)) {
      for (const auto& tok : line.tokens) rtext += tok.text;
      rtext.push_back('\n');
    }
    CHECK_MSG(rtext.find("jump(") == std::string::npos && rtext.find("switch") == std::string::npos,
              "Raw Starlet ARM direct branch failed:\n"
                  << rtext);

    std::vector<uint8_t> raw_thumb_code(12, 0);
    wii::wr_u16_be(raw_thumb_code.data() + 0x00, 0x4288u);  // cmp r0, r1
    wii::wr_u16_be(raw_thumb_code.data() + 0x02, 0xD801u);  // bhi +6 -> 0x08
    wii::wr_u16_be(raw_thumb_code.data() + 0x04, 0x2001u);  // movs r0, #1
    wii::wr_u16_be(raw_thumb_code.data() + 0x06, 0x4770u);  // bx lr
    wii::wr_u16_be(raw_thumb_code.data() + 0x08, 0x2000u);  // movs r0, #0
    wii::wr_u16_be(raw_thumb_code.data() + 0x0A, 0x4770u);  // bx lr
    Ref<BinaryView> raw_th_bv =
        new BinaryData(new FileMetadata(), DataBuffer(raw_thumb_code.data(), raw_thumb_code.size()));
    raw_th_bv->SetDefaultPlatform(thumb_plat);
    raw_th_bv->AddFunctionForAnalysis(thumb_plat, 0);
    raw_th_bv->UpdateAnalysisAndWait();
    auto rtfn = raw_th_bv->GetAnalysisFunction(thumb_plat, 0);
    REQUIRE(rtfn != nullptr);
    auto rthlil = rtfn->GetHighLevelIL();
    REQUIRE(rthlil != nullptr);
    std::string rttext;
    for (const auto& line : rthlil->GetExprText(rthlil->GetRootExpr().exprIndex)) {
      for (const auto& tok : line.tokens) rttext += tok.text;
      rttext.push_back('\n');
    }
    CHECK_MSG(rttext.find("jump(") == std::string::npos && rttext.find("switch") == std::string::npos,
              "Raw Starlet Thumb direct branch failed:\n"
                  << rttext);
  }

  // 9. Multi-arg IOS_Ioctl (0x21, 6 params) has intact ABI locations (r0..r3 + 2 stack args) & renders all 6 args!
  {
    auto ioctl_ty = br_bv->GetSystemCallType(arm_plat, 0x21u);
    REQUIRE(ioctl_ty != nullptr);
    CHECK(ioctl_ty->GetParameters().size() == 6);
    CHECK(ioctl_ty->GetCallingConvention().GetValue() == nullptr);
    auto sc_cc = arm_plat->GetSystemCallConvention();
    REQUIRE(sc_cc != nullptr);
    const auto sc_regs = sc_cc->GetIntegerArgumentRegisters();
    REQUIRE(sc_regs.size() == 5);
    CHECK(sc_regs[0] == kStarletSyscallReg);
    CHECK(sc_regs[1] == arm_arch->GetRegisterByName("r0"));

    // Caller setting [sp+0] and [sp+4] before `ios_syscall 0x21` (0x20000000) resolves all 6 args (r0..r3 + 2 stack),
    // and applying GetSystemCallType(0x21) (cc==nullptr) onto the AAPCS wrapper stub (0x20000018) maps fd..out_len!
    std::vector<uint8_t> call_elf = ios_elf;
    wii::wr_u32_be(call_elf.data() + 0x100, 0xE24DD008u);                 // sub sp, sp, #8
    wii::wr_u32_be(call_elf.data() + 0x104, 0xE58D4000u);                 // str r4, [sp]
    wii::wr_u32_be(call_elf.data() + 0x108, 0xE58D5004u);                 // str r5, [sp, #4]
    wii::wr_u32_be(call_elf.data() + 0x10C, 0xE6000010u | (0x21u << 5));  // ios_syscall 0x21
    wii::wr_u32_be(call_elf.data() + 0x110, 0xE28DD008u);                 // add sp, sp, #8
    wii::wr_u32_be(call_elf.data() + 0x114, 0xE12FFF1Eu);                 // bx lr
    wii::wr_u32_be(call_elf.data() + 0x118, 0xE6000010u | (0x21u << 5));  // wrapper @ 0x20000018: ios_syscall 0x21
    wii::wr_u32_be(call_elf.data() + 0x11C, 0xE12FFF1Eu);                 // bx lr
    Ref<BinaryView> call_bv =
        elf_vt->Create(new BinaryData(new FileMetadata(), DataBuffer(call_elf.data(), call_elf.size())));
    REQUIRE(call_bv != nullptr && call_bv->Init());
    call_bv->AddFunctionForAnalysis(arm_plat, 0x20000018u);
    call_bv->UpdateAnalysisAndWait();
    auto cfn = call_bv->GetAnalysisFunction(arm_plat, 0x20000000u);
    REQUIRE(cfn != nullptr);
    auto chlil = cfn->GetHighLevelIL();
    REQUIRE(chlil != nullptr);
    std::string chtext;
    for (const auto& line : chlil->GetExprText(chlil->GetRootExpr().exprIndex)) {
      for (const auto& tok : line.tokens) chtext += tok.text;
      chtext.push_back('\n');
    }
    CHECK_MSG(chtext.find("IOS_Ioctl {0x21}, arg1, arg2, arg3, arg4, arg5, arg6") != std::string::npos,
              "IOS_Ioctl 6-arg stack call HLIL:\n"
                  << chtext);

    auto sfn = call_bv->GetAnalysisFunction(arm_plat, 0x20000018u);
    REQUIRE(sfn != nullptr);
    sfn->SetUserType(ioctl_ty);
    call_bv->UpdateAnalysisAndWait();
    auto shlil = sfn->GetHighLevelIL();
    REQUIRE(shlil != nullptr);
    std::string shtext;
    for (const auto& line : shlil->GetExprText(shlil->GetRootExpr().exprIndex)) {
      for (const auto& tok : line.tokens) shtext += tok.text;
      shtext.push_back('\n');
    }
    CHECK_MSG(shtext.find("IOS_Ioctl {0x21}, fd, cmd, in_buf, in_len, out_buf, out_len") != std::string::npos,
              "IOS_Ioctl wrapper HLIL:\n"
                  << shtext);
  }

  // 10. Starlet ELF PT_NOTE: `.note.gnu.build-id` (NT_GNU_BUILD_ID = 3) accepted; NT_GNU_ABI_TAG / OpenBSD rejected!
  {
    auto make_noted_elf = [&](const char* name, uint32_t namesz, uint32_t type) {
      std::vector<uint8_t> e = ios_elf;
      e.resize(0x180, 0);
      wii::wr_u16_be(e.data() + 44, 2);  // e_phnum = 2 (PT_LOAD + PT_NOTE)
      // PT_NOTE @ 0x34 + 32 = 0x54, p_offset = 0x140, p_filesz = 36
      wii::wr_u32_be(e.data() + 0x54 + 0, 4);      // PT_NOTE
      wii::wr_u32_be(e.data() + 0x54 + 4, 0x140);  // p_offset
      wii::wr_u32_be(e.data() + 0x54 + 16, 36);    // p_filesz
      wii::wr_u32_be(e.data() + 0x140 + 0, namesz);
      wii::wr_u32_be(e.data() + 0x140 + 4, 16);
      wii::wr_u32_be(e.data() + 0x140 + 8, type);
      std::memcpy(e.data() + 0x140 + 12, name, namesz);
      return e;
    };
    auto bid_e = make_noted_elf("GNU\0", 4, 3);
    Ref<BinaryView> bid_bv = elf_vt->Create(new BinaryData(new FileMetadata(), DataBuffer(bid_e.data(), bid_e.size())));
    REQUIRE(bid_bv != nullptr && bid_bv->Init());
    CHECK(bid_bv->GetDefaultPlatform()->GetName() == kStarletPlatformName);

    auto abi_e = make_noted_elf("GNU\0", 4, 1);
    Ref<BinaryView> abi_bv = elf_vt->Create(new BinaryData(new FileMetadata(), DataBuffer(abi_e.data(), abi_e.size())));
    REQUIRE(abi_bv != nullptr && abi_bv->Init());
    CHECK(abi_bv->GetDefaultPlatform()->GetName() != kStarletPlatformName);

    auto obsd_e = make_noted_elf("OpenBSD\0", 8, 1);
    Ref<BinaryView> obsd_bv =
        elf_vt->Create(new BinaryData(new FileMetadata(), DataBuffer(obsd_e.data(), obsd_e.size())));
    REQUIRE(obsd_bv != nullptr && obsd_bv->Init());
    CHECK(obsd_bv->GetDefaultPlatform()->GetName() != kStarletPlatformName);
  }

  // 11. Register-table & system-register completeness across wii-starlet-arm, wii-starlet-thumb, and ppc-gekko.
  {
    auto check_reg_invariants = [](Architecture* a) {
      REQUIRE(a != nullptr);
      const auto all = a->GetAllRegisters();
      const auto fw = a->GetFullWidthRegisters();
      const auto sys = a->GetSystemRegisters();
      std::set<uint32_t> all_set(all.begin(), all.end());
      std::set<uint32_t> fw_set(fw.begin(), fw.end());
      std::set<uint32_t> sys_set(sys.begin(), sys.end());
      CHECK(all_set.size() == all.size());
      CHECK(fw_set.size() == fw.size());
      CHECK(sys_set.size() == sys.size());
      for (uint32_t r : all) {
        const auto info = a->GetRegisterInfo(r);
        CHECK(info.size > 0);
        CHECK(fw_set.count(info.fullWidthRegister) == 1);
        CHECK(!a->GetRegisterName(r).empty());
      }
      for (uint32_t r : sys) {
        CHECK(all_set.count(r) == 1);
      }
    };
    check_reg_invariants(arm_arch);
    check_reg_invariants(thumb_arch);
    CHECK(arm_arch->GetRegisterByName("apsr_g") != BN_INVALID_REGISTER);
    CHECK(thumb_arch->GetRegisterByName("apsr_g") != BN_INVALID_REGISTER);
    CHECK(thumb_arch->GetRegisterByName("msp") != BN_INVALID_REGISTER);
    const auto arm_sys = arm_arch->GetSystemRegisters();
    CHECK(std::find(arm_sys.begin(), arm_sys.end(), arm_arch->GetRegisterByName("apsr_g")) != arm_sys.end());
    CHECK(std::find(arm_sys.begin(), arm_sys.end(), arm_arch->GetRegisterByName("fpscr")) != arm_sys.end());

    auto gekko = Architecture::GetByName("ppc-gekko");
    check_reg_invariants(gekko);
    const auto gsys = gekko->GetSystemRegisters();
    CHECK(std::find(gsys.begin(), gsys.end(), gekko->GetRegisterByName("msr")) != gsys.end());
    CHECK(std::find(gsys.begin(), gsys.end(), gekko->GetRegisterByName("hid0")) != gsys.end());
    CHECK(std::find(gsys.begin(), gsys.end(), gekko->GetRegisterByName("srr0")) != gsys.end());
  }

  // 12. Starlet BNDB save & reopen translates apsr_g (uadd8 + sel) without arch-id errors.
  {
    struct TransErrCapture final : public LogListener {
      std::mutex mu;
      std::vector<std::string> errors;
      void LogMessage(size_t, BNLogLevel level, const std::string& msg, const std::string&, size_t) override {
        if (level >= ErrorLog &&
            (msg.find("Failed to translate saved") != std::string::npos ||
             msg.find("Unable to restore arch id mappings") != std::string::npos)) {
          std::lock_guard<std::mutex> lk(mu);
          errors.push_back(msg);
        }
      }
      BNLogLevel GetLogLevel() override { return ErrorLog; }
    };

    std::vector<uint8_t> ge_elf = ios_elf;
    // 0x20000000: uadd8 r0, r0, r1 (0xE6500F91) -> writes apsr_g (GE bits)
    // 0x20000004: sel   r0, r0, r1 (0xE6800FB1) -> reads apsr_g
    // 0x20000008: ios_syscall 0x2A (keeps Starlet IOS ELF signature intact)
    // 0x2000000C: bx lr            (0xE12FFF1E)
    wii::wr_u32_be(ge_elf.data() + 0x100, 0xE6500F91u);
    wii::wr_u32_be(ge_elf.data() + 0x104, 0xE6800FB1u);
    wii::wr_u32_be(ge_elf.data() + 0x108, 0xE6000010u | (0x2Au << 5));
    wii::wr_u32_be(ge_elf.data() + 0x10C, 0xE12FFF1Eu);

    struct ScopedListener {
      LogListener* l;
      explicit ScopedListener(LogListener* listener) : l(listener) { LogListener::RegisterLogListener(l); }
      ~ScopedListener() { LogListener::UnregisterLogListener(l); }
    };
    struct ScopedTempFile {
      std::filesystem::path p;
      explicit ScopedTempFile(std::filesystem::path path) : p(std::move(path)) {
        std::error_code ec;
        std::filesystem::remove(p, ec);
      }
      ~ScopedTempFile() {
        std::error_code ec;
        std::filesystem::remove(p, ec);
      }
    };
    auto dump_fn_hlil = [](const Ref<Function>& f) {
      std::string out;
      if (auto h = f ? f->GetHighLevelIL() : nullptr) {
        for (const auto& line : h->GetExprText(h->GetRootExpr().exprIndex)) {
          for (const auto& tok : line.tokens) out += tok.text;
          out.push_back('\n');
        }
      }
      return out;
    };

    struct ScopedViewClose {
      Ref<BinaryView> bv;
      explicit ScopedViewClose(Ref<BinaryView> v) : bv(std::move(v)) {}
      ~ScopedViewClose() {
        if (bv && bv->GetFile()) bv->GetFile()->Close();
      }
    };

    ScopedTempFile tmp(std::filesystem::temp_directory_path() / "wii_starlet_apsrg_reopen.bndb");

    {
      ScopedViewClose closer(
          elf_vt->Create(new BinaryData(new FileMetadata(), DataBuffer(ge_elf.data(), ge_elf.size()))));
      auto& bv = closer.bv;
      REQUIRE(bv != nullptr && bv->Init());
      bv->UpdateAnalysisAndWait();
      auto fn1 = bv->GetAnalysisFunction(arm_plat, 0x20000000u);
      REQUIRE(fn1 != nullptr);
      const std::string h1 = dump_fn_hlil(fn1);
      CHECK_MSG(h1.find("__sel") != std::string::npos, "expected __sel in Starlet HLIL before save:\n" << h1);
      REQUIRE(bv->CreateDatabase(tmp.p.string()));
    }

    TransErrCapture cap;
    {
      ScopedListener guard(&cap);
      ScopedViewClose closer(Load(tmp.p.string(), true));
      auto& bv2 = closer.bv;
      REQUIRE(bv2 != nullptr);
      bv2->UpdateAnalysisAndWait();
      auto fn2 = bv2->GetAnalysisFunction(arm_plat, 0x20000000u);
      REQUIRE(fn2 != nullptr);
      const std::string h2 = dump_fn_hlil(fn2);
      CHECK_MSG(h2.find("__sel") != std::string::npos, "expected __sel in Starlet HLIL after reopen:\n" << h2);
    }

    CHECK_MSG(cap.errors.empty(),
              "Starlet apsr_g BNDB reopen produced translation errors: "
                  << (cap.errors.empty() ? "" : cap.errors[0]));
  }
}
