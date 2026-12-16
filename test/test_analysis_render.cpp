#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "highlevelilinstruction.h"
#include "test_harness.hpp"
#include "util.hpp"

using namespace BinaryNinja;

namespace {

std::string render_hlil_text(Function* fn) {
  if (!fn) return {};
  auto hlil = fn->GetHighLevelIL();
  if (!hlil) return {};
  std::string out;
  for (const auto& line : fn->GetHighLevelIL()->GetExprText(hlil->GetRootExpr().exprIndex)) {
    for (const auto& tok : line.tokens) {
      out += tok.text;
    }
    out.push_back('\n');
  }
  return out;
}

// Build a synthetic Wii DOL exercising workflows & renderers:
//   0x80004000: __start (calls OSInitFastCast, fn_savegpr, fn_u8tof32, fn_switch, fn_gx_ios, fn_ios_cfg)
//   0x80004040: OSInitFastCast (sets GQR2=0x00040004..GQR5=0x00070007)
//   0x80004080: _savegpr_29 (`stw r29,-12(r11); stw r30,-8(r11); stw r31,-4(r11); blr`)
//   0x80004090: _restgpr_29 (`lwz r29,-12(r11); lwz r30,-8(r11); lwz r31,-4(r11); blr`)
//   0x800040A0: fn_savegpr (prolog calls _savegpr_29, epilog calls _restgpr_29, returns r3+1)
//   0x800040E0: fn_u8tof32 (`psq_l f1, 0(r3), 1, 2; blr` -> specialized to u8 load + int2float!)
//   0x80004100: fn_switch (cmplwi r3, 3; bgt def; rlwinm r0,r3,2,0,29; lis/addi r4,tbl; lwzx r0,r4,r0; mtctr r0; bctr)
//   0x80004160: fn_gx_ios (writes GX BP 0x61 + 0xC0123456 to 0xCC008000; calls IOS_Open("/dev/es") -> IOS_Ioctl(fd,
//   0x08)) 0x80004220: hidden_extab_fn (ONLY referenced by extabindex table in .rodata!) 0x80004240: IOS_Open stub (`li
//   r3, 1; blr`) 0x80004248: IOS_Ioctl stub (`li r3, -1017; blr`)
//   0x80004380: fn_ios_cfg (opens "/dev/es", checks if (fd >= 0) before storing global fd @ 0x80006020,
//               then loops calling IOS_Ioctl(global_fd, 0x08) and an unknown call that kills r3!)
//   .rodata @ 0x80005000:
//     +0x00: "<< RVL_SDK - OS >>\0"
//     +0x20: "/dev/es\0"
//     +0x40: switch jump table (4 case targets @ 0x80004124, 412C, 4134, 413C)
//     +0x60: extabindex (3 sorted records including hidden_extab_fn @ 0x80004220)
//     +0x100: embedded DSP ucode blob (valid 8-vector table + mailbox/IROM fingerprint)
//   .bss @ 0x80006000 (size 0x100)
std::vector<uint8_t> build_wii_workflow_dol() {
  std::vector<uint8_t> buf(0xA00, 0);
  auto put32 = [&](size_t off, uint32_t v) { wii::wr_u32_be(buf.data() + off, v); };
  auto put16 = [&](size_t off, uint16_t v) { wii::wr_u16_be(buf.data() + off, v); };
  auto emit_code = [&](uint32_t va, const std::vector<uint32_t>& words) {
    const size_t base = (va >= 0x80004300u) ? (0x600u + (va - 0x80004300u)) : (0x100u + (va - 0x80004000u));
    for (size_t i = 0; i < words.size(); ++i) {
      put32(base + i * 4u, words[i]);
    }
  };

  // Text 0: file off 0x100, VA 0x80004000, size 0x300
  put32(0x00, 0x100);
  put32(0x48, 0x80004000);
  put32(0x90, 0x300);
  // Text 1: file off 0x600, VA 0x80004300, size 0x400 (scratch space for workflow/renderer tests)
  put32(0x04, 0x600);
  put32(0x4C, 0x80004300);
  put32(0x94, 0x400);
  // Data 0 (.rodata): file off 0x400, VA 0x80005000, size 0x200
  put32(0x1C, 0x400);
  put32(0x64, 0x80005000);
  put32(0xAC, 0x200);
  // BSS: VA 0x80006000, size 0x100
  put32(0xD8, 0x80006000);
  put32(0xDC, 0x100);
  // Entry point
  put32(0xE0, 0x80004000);

  auto bl_word = [](uint32_t from, uint32_t to) -> uint32_t {
    const int32_t rel = static_cast<int32_t>(to - from);
    return 0x48000001u | (static_cast<uint32_t>(rel) & 0x03FFFFFCu);
  };

  // __start @ 0x80004000
  emit_code(0x80004000u, {
                             0x9421FFE0u,                        // stwu r1, -0x20(r1)
                             0x7C0802A6u,                        // mflr r0
                             0x90010024u,                        // stw r0, 0x24(r1)
                             bl_word(0x8000400Cu, 0x80004040u),  // bl OSInitFastCast
                             bl_word(0x80004010u, 0x800040A0u),  // bl fn_savegpr
                             bl_word(0x80004014u, 0x800040E0u),  // bl fn_u8tof32
                             bl_word(0x80004018u, 0x80004100u),  // bl fn_switch
                             bl_word(0x8000401Cu, 0x80004160u),  // bl fn_gx_ios
                             bl_word(0x80004020u, 0x80004380u),  // bl fn_ios_cfg
                             0x80010024u,                        // lwz r0, 0x24(r1)
                             0x7C0803A6u,                        // mtlr r0
                             0x38210020u,                        // addi r1, r1, 0x20
                             0x4E800020u,                        // blr
                         });

  // OSInitFastCast @ 0x80004040:
  //   li r3, 4; oris r3, r3, 4; mtspr GQR2, r3
  //   li r3, 5; oris r3, r3, 5; mtspr GQR3, r3
  //   li r3, 6; oris r3, r3, 6; mtspr GQR4, r3
  //   li r3, 7; oris r3, r3, 7; mtspr GQR5, r3
  //   blr
  auto mtspr_r3 = [](uint32_t spr) -> uint32_t {
    return 0x7C6003A6u | ((spr & 31u) << 16) | (((spr >> 5) & 31u) << 11);
  };
  emit_code(0x80004040u, {
                             0x38600004u,
                             0x64630004u,
                             mtspr_r3(914),
                             0x38600005u,
                             0x64630005u,
                             mtspr_r3(915),
                             0x38600006u,
                             0x64630006u,
                             mtspr_r3(916),
                             0x38600007u,
                             0x64630007u,
                             mtspr_r3(917),
                             0x4E800020u,
                         });

  // _savegpr_29 @ 0x80004080 & _restgpr_29 @ 0x80004090
  emit_code(0x80004080u, {0x93ABFFF4u, 0x93CBFFF8u, 0x93EBFFFCu, 0x4E800020u});
  emit_code(0x80004090u, {0x83ABFFF4u, 0x83CBFFF8u, 0x83EBFFFCu, 0x4E800020u});

  // fn_savegpr @ 0x800040A0:
  //   stwu r1, -0x20(r1); mflr r0; stw r0, 0x24(r1); addi r11, r1, 0x20; bl _savegpr_29
  //   mr r31, r3; addi r3, r31, 1
  //   addi r11, r1, 0x20; bl _restgpr_29; lwz r0, 0x24(r1); mtlr r0; addi r1, r1, 0x20; blr
  emit_code(0x800040A0u, {
                             0x9421FFE0u,                        // stwu r1, -0x20(r1)
                             0x7C0802A6u,                        // mflr r0
                             0x90010024u,                        // stw r0, 0x24(r1)
                             0x39610020u,                        // addi r11, r1, 0x20
                             bl_word(0x800040B0u, 0x80004080u),  // bl _savegpr_29
                             0x7C7F1B78u,                        // mr r31, r3
                             0x387F0001u,                        // addi r3, r31, 1
                             0x39610020u,                        // addi r11, r1, 0x20
                             bl_word(0x800040C0u, 0x80004090u),  // bl _restgpr_29
                             0x80010024u,                        // lwz r0, 0x24(r1)
                             0x7C0803A6u,                        // mtlr r0
                             0x38210020u,                        // addi r1, r1, 0x20
                             0x4E800020u,                        // blr
                         });

  // fn_u8tof32 @ 0x800040E0: `psq_l f1, 0(r3), 1, 2; blr`
  // op=56 (0xE0000000), frD=1 (<<21), rA=3 (<<16), W=1 (<<15), I=2 (<<12), d=0 -> 0xE023A000
  emit_code(0x800040E0u, {0xE023A000u, 0x4E800020u});

  // fn_switch @ 0x80004100:
  //   0x4100: cmplwi r3, 3        (0x28030003)
  //   0x4104: bgt +0x40 (0x4144)  (0x41810040)
  //   0x4108: rlwinm r0, r3, 2, 0, 29  (0x5460103A)
  //   0x410C: lis r4, 0x8000      (0x3C808000)
  //   0x4110: addi r4, r4, 0x5040 (0x38845040)
  //   0x4114: lwzx r0, r4, r0     (0x7C04002E)
  //   0x4118: mtctr r0            (0x7C0903A6)
  //   0x411C: bctr                (0x4E800420)
  //   0x4120: nop
  //   0x4124: li r3, 10; blr
  //   0x412C: li r3, 20; blr
  //   0x4134: li r3, 30; blr
  //   0x413C: li r3, 40; blr
  //   0x4144: li r3, 99; blr (default)
  emit_code(0x80004100u, {
                             0x28030003u, 0x41810040u, 0x5460103Au, 0x3C808000u, 0x38845040u, 0x7C04002Eu, 0x7C0903A6u,
                             0x4E800420u, 0x60000000u, 0x3860000Au, 0x4E800020u, 0x38600014u, 0x4E800020u, 0x3860001Eu,
                             0x4E800020u, 0x38600028u, 0x4E800020u, 0x38600063u, 0x4E800020u,
                         });

  // fn_gx_ios @ 0x80004160:
  //   Write GX_LOAD_BP_REG (0x61) + 0xC0123456 to 0xCC008000:
  //     lis r5, 0xCC00; ori r5, r5, 0x8000
  //     li r6, 0x61; stb r6, 0(r5)
  //     lis r6, 0xC012; ori r6, r6, 0x3456; stw r6, 0(r5)
  //   Call IOS_Open("/dev/es", 0) -> IOS_Ioctl(fd, 0x08, 0, 0, 0, 0):
  //     lis r3, 0x8000; ori r3, r3, 0x5020; li r4, 0; bl IOS_Open (0x80004240)
  //     li r4, 8; li r5, 0; li r6, 0; li r7, 0; li r8, 0; bl IOS_Ioctl (0x80004248)
  emit_code(0x80004160u, {
                             0x9421FFE0u,                        // stwu r1, -0x20(r1)
                             0x7C0802A6u,                        // mflr r0
                             0x90010024u,                        // stw r0, 0x24(r1)
                             0x3CA0CC00u,                        // lis r5, 0xCC00
                             0x60A58000u,                        // ori r5, r5, 0x8000
                             0x38C00061u,                        // li r6, 0x61
                             0x98C50000u,                        // stb r6, 0(r5)   @ 0x80004178
                             0x3CC0C012u,                        // lis r6, 0xC012
                             0x60C63456u,                        // ori r6, r6, 0x3456
                             0x90C50000u,                        // stw r6, 0(r5)
                             0x3C608000u,                        // lis r3, 0x8000
                             0x60635020u,                        // ori r3, r3, 0x5020 ("/dev/es")
                             0x38800000u,                        // li r4, 0
                             bl_word(0x80004194u, 0x80004240u),  // bl IOS_Open
                             0x38800008u,                        // li r4, 0x08 (ES_LaunchTitle!)
                             0x38A00000u,                        // li r5, 0
                             0x38C00000u,                        // li r6, 0
                             0x38E00000u,                        // li r7, 0
                             0x39000000u,                        // li r8, 0
                             bl_word(0x800041ACu, 0x80004248u),  // bl IOS_Ioctl    @ 0x800041AC
                             0x80010024u,                        // lwz r0, 0x24(r1)
                             0x7C0803A6u,                        // mtlr r0
                             0x38210020u,                        // addi r1, r1, 0x20
                             0x4E800020u,                        // blr
                         });

  // hidden_extab_fn @ 0x80004220 (never directly called; discovered solely via extabindex!)
  emit_code(0x80004220u, {0x3860002Au, 0x4E800020u});

  // IOS_Open @ 0x80004240 (non-constant return so BN preserves fd SSA var) & IOS_Ioctl @ 0x80004248
  emit_code(0x80004240u, {0x80630000u, 0x4E800020u});
  emit_code(0x80004248u, {0x3860FC07u, 0x4E800020u});  // li r3, -1017 (ES_EINVAL)

  // fn_ios_cfg @ 0x80004380: tests CFG-aware global fd collection across `if (fd < 0)` branch,
  // loop back-edge propagation, and call-output kill on non-IOS_Open helper!
  //   0x4380: stwu r1, -0x20(r1); mflr r0; stw r0, 0x24(r1)
  //   0x438C: lis r3, 0x8000; ori r3, r3, 0x5020 ("/dev/es"); li r4, 0; bl IOS_Open (0x4240)
  //   0x439C: cmpwi r3, 0; blt 0x43C4 (skip store)
  //   0x43A4: lis r5, 0x8000; stw r3, 0x6020(r5)   -> global_fd @ 0x80006020 = "/dev/es"!
  //   0x43AC: lwz r3, 0x6020(r5); li r4, 0x08; bl IOS_Ioctl (0x4248) @ 0x43B4 (loop body -> ES_Launch!)
  //   0x43B8: cmpwi r3, 0; bne 0x43AC (loop back-edge!)
  //   0x43C0: bl 0x80004220 (non-IOS_Open helper kills r3!)
  //   0x43C4: li r4, 0x08; bl IOS_Ioctl (0x4248) @ 0x43C8 (r3 is killed/unknown -> must NOT annotate "/dev/es"!)
  //   0x43CC: lwz r0, 0x24(r1); mtlr r0; addi r1, r1, 0x20; blr
  emit_code(0x80004380u, {
                             0x9421FFE0u,                        // 4380: stwu r1, -0x20(r1)
                             0x7C0802A6u,                        // 4384: mflr r0
                             0x90010024u,                        // 4388: stw r0, 0x24(r1)
                             0x3C608000u,                        // 438C: lis r3, 0x8000
                             0x60635020u,                        // 4390: ori r3, r3, 0x5020
                             0x38800000u,                        // 4394: li r4, 0
                             bl_word(0x80004398u, 0x80004240u),  // 4398: bl IOS_Open
                             0x2C030000u,                        // 439C: cmpwi r3, 0
                             0x41800024u,                        // 43A0: blt +0x24 -> 0x43C4
                             0x3CA08000u,                        // 43A4: lis r5, 0x8000
                             0x90656020u,                        // 43A8: stw r3, 0x6020(r5)
                             0x80656020u,                        // 43AC: lwz r3, 0x6020(r5)
                             0x38800008u,                        // 43B0: li r4, 8
                             bl_word(0x800043B4u, 0x80004248u),  // 43B4: bl IOS_Ioctl (annotated!)
                             0x2C030000u,                        // 43B8: cmpwi r3, 0
                             0x4082FFF0u,                        // 43BC: bne -0x10 -> 0x43AC
                             bl_word(0x800043C0u, 0x80004220u),  // 43C0: bl hidden_extab_fn (kills r3!)
                             0x38800008u,                        // 43C4: li r4, 8
                             bl_word(0x800043C8u, 0x80004248u),  // 43C8: bl IOS_Ioctl (must NOT annotate!)
                             0x80010024u,                        // 43CC: lwz r0, 0x24(r1)
                             0x7C0803A6u,                        // 43D0: mtlr r0
                             0x38210020u,                        // 43D4: addi r1, r1, 0x20
                             0x4E800020u,                        // 43D8: blr
                         });

  // .rodata @ 0x400 -> VA 0x80005000
  const char* sdk = "<< RVL_SDK - OS >>";
  std::memcpy(buf.data() + 0x400, sdk, std::strlen(sdk));
  std::memcpy(buf.data() + 0x420, "/dev/es", 8);

  // Switch jump table @ 0x80005040 (file off 0x440)
  put32(0x440, 0x80004124u);
  put32(0x444, 0x8000412Cu);
  put32(0x448, 0x80004134u);
  put32(0x44C, 0x8000413Cu);

  // extabindex @ 0x80005060 (file off 0x460): 3 monotonic records + zero sentinel
  put32(0x460, 0x800040A0u);
  put32(0x464, 0x34u);
  put32(0x468, 0);
  put32(0x46C, 0x80004160u);
  put32(0x470, 0x60u);
  put32(0x474, 0);
  put32(0x478, 0x80004220u);
  put32(0x47C, 0x08u);
  put32(0x480, 0);  // hidden_extab_fn!
  put32(0x484, 0);
  put32(0x488, 0);
  put32(0x48C, 0);

  // Embedded DSP microcode blob @ 0x80005100 (file off 0x500, 32B aligned, 0x100 bytes)
  put16(0x500, 0x029Fu);
  put16(0x502, 0x0020u);  // vec 0: jmp 0x0020
  put16(0x504, 0x02FFu);
  put16(0x506, 0x0000u);  // vec 1: rti; nop
  put16(0x508, 0x02FFu);
  put16(0x50A, 0x0000u);  // vec 2: rti; nop
  put16(0x50C, 0x02FFu);
  put16(0x50E, 0x0000u);  // vec 3: rti; nop
  put16(0x510, 0x02FFu);
  put16(0x512, 0x0000u);  // vec 4: rti; nop
  put16(0x514, 0x029Fu);
  put16(0x516, 0x0030u);  // vec 5: jmp 0x0030
  put16(0x518, 0x02FFu);
  put16(0x51A, 0x0000u);  // vec 6: rti; nop
  put16(0x51C, 0x02FFu);
  put16(0x51E, 0x0000u);  // vec 7: rti; nop
  // Code @ word 0x20 (byte 0x40): call IROM wait_for_cpu_mbox (0x8078) + mailbox constant 0xFFFC
  put16(0x540, 0x02BFu);
  put16(0x542, 0x8078u);  // call 0x8078
  put16(0x544, 0x0080u);
  put16(0x546, 0xFFFCu);  // lri $ar0, 0xFFFC

  return buf;
}

}  // namespace

TEST_CASE("Workflows & renderers: savegpr inline, GQR FastCast, rlwinm switch, extabindex, GX/IOS") {
  auto dol = build_wii_workflow_dol();
  Ref<BinaryData> raw = new BinaryData(new FileMetadata(), DataBuffer(dol.data(), dol.size()));
  auto dol_vt = BinaryViewType::GetByName("GC/Wii DOL");
  REQUIRE(dol_vt != nullptr);
  Ref<BinaryView> bv = dol_vt->Create(raw);
  REQUIRE(bv != nullptr && bv->Init());

  // Name IOS_Open & IOS_Ioctl so IOS IPC annotator activates.
  bv->DefineAutoSymbol(new Symbol(FunctionSymbol, "IOS_Open", 0x80004240u));
  bv->DefineAutoSymbol(new Symbol(FunctionSymbol, "IOS_Ioctl", 0x80004248u));

  bv->UpdateAnalysisAndWait();

  auto plat = bv->GetDefaultPlatform();
  REQUIRE(plat != nullptr && plat->GetName() == "wii");

  // 1. OSInitFastCast auto-discovered GQR2..5 AND GqrConstantRenderer formats GQR constants in HLIL!
  CHECK(wii::query_u64_metadata(bv, "wii.gqr.2").value_or(0) == 0x00040004u);
  CHECK(wii::query_u64_metadata(bv, "wii.gqr.5").value_or(0) == 0x00070007u);
  if (auto fc_fn = bv->GetAnalysisFunction(plat, 0x80004040u)) {
    const std::string fc_hlil = render_hlil_text(fc_fn);
    CHECK_MSG(fc_hlil.find("GQR(ld=u8, st=u8)") != std::string::npos, "OSInitFastCast HLIL:\n" << fc_hlil);
  }

  // 2. _savegpr_29 / _restgpr_29 inlined cleanly in fn_savegpr (no calls to 0x80004080/4090 in HLIL!)
  auto sg_fn = bv->GetAnalysisFunction(plat, 0x800040A0u);
  REQUIRE(sg_fn != nullptr);
  const std::string sg_hlil = render_hlil_text(sg_fn);
  CHECK_MSG(sg_hlil.find("4080") == std::string::npos && sg_hlil.find("4090") == std::string::npos,
            "fn_savegpr HLIL still references save/restore sled:\n"
                << sg_hlil);

  // 3. GQR2 specialization turns `psq_l f1, 0(r3), 1, 2` into native 1-byte load + float conversion!
  auto u8_fn = bv->GetAnalysisFunction(plat, 0x800040E0u);
  REQUIRE(u8_fn != nullptr);
  const std::string u8_hlil = render_hlil_text(u8_fn);
  CHECK_MSG(u8_hlil.find("psq_load") == std::string::npos, "fn_u8tof32 did not specialize GQR2:\n" << u8_hlil);

  // 4. MWCC rlwinm-masked bctr switch recovery discovers all 4 case targets!
  auto sw_fn = bv->GetAnalysisFunction(plat, 0x80004100u);
  REQUIRE(sw_fn != nullptr);
  const auto branches = sw_fn->GetIndirectBranchesAt(plat->GetArchitecture(), 0x8000411Cu);
  CHECK_MSG(branches.size() == 4, "expected 4 switch targets, got " << branches.size());

  // 5. extabindex discovered hidden C++ function @ 0x80004220!
  CHECK(bv->GetAnalysisFunction(plat, 0x80004220u) != nullptr);

  // 6. Embedded DSP microcode blob discovered @ 0x80005100!
  auto dsp_sym = bv->GetSymbolByAddress(0x80005100u);
  CHECK(dsp_sym != nullptr);

  // 7. GX WGPipe (0xCC008000) BP comment & Wii IOS_Open("/dev/es") -> IOS_Ioctl(0x08) comment!
  auto gx_fn = bv->GetAnalysisFunction(plat, 0x80004160u);
  REQUIRE(gx_fn != nullptr);
  const std::string bp_cmt = gx_fn->GetCommentForAddress(0x80004178u);
  CHECK_MSG(bp_cmt.find("GX BP:") != std::string::npos && bp_cmt.find("BPMEM_TEV_COLOR_ENV") != std::string::npos,
            "bp_cmt=" << bp_cmt);
  const std::string ios_cmt = gx_fn->GetCommentForAddress(0x800041ACu);
  CHECK_MSG(ios_cmt.find("/dev/es") != std::string::npos && ios_cmt.find("ES_Launch") != std::string::npos,
            "ios_cmt=" << ios_cmt);

  // 8. DataRenderers for GXTexObj, DSPTaskInfo, and OSModuleHeader render accurate inline summaries!
  auto check_data_renderer = [&](uint64_t va, const char* type_name, const char* expected_substr) {
    auto ntr = NamedTypeReference::GenerateAutoDemangledTypeReference(StructNamedTypeClass,
                                                                      QualifiedName(std::string(type_name)));
    Ref<Type> ty = Type::NamedType(ntr, 0x50);
    std::vector<std::pair<Type*, size_t>> ctx;
    std::vector<InstructionTextToken> prefix;
    auto lines = DataRendererContainer::RenderLinesForData(bv, va, ty, prefix, 80, ctx);
    std::string rendered;
    for (const auto& l : lines) {
      for (const auto& t : l.tokens) rendered += t.text;
    }
    CHECK_MSG(rendered.find(expected_substr) != std::string::npos,
              "DataRenderer for " << type_name << " got: " << rendered);
  };
  // Write a GXTexObj (64x32 CMPR = fmt 14 -> img0 = (14<<20)|(31<<10)|63 = 0x00E07C3F) at 0x80005140
  uint8_t tex[32]{};
  wii::wr_u32_be(tex + 8, (14u << 20) | (31u << 10) | 63u);
  wii::wr_u32_be(tex + 12, 0x00010000u);  // img_addr = 0x80200000
  REQUIRE(bv->Write(0x80005140u, tex, sizeof(tex)) == sizeof(tex));
  check_data_renderer(0x80005140u, "GXTexObj", "GXTexObj(GX_TF_CMPR, 64x32");

  // Write a DSPTaskInfo (iram_mmem @ 0x0C, iram_len @ 0x10, iram_addr @ 0x14, init_vec @ 0x24) at 0x80005160
  uint8_t task[0x50]{};
  wii::wr_u32_be(task + 0x0C, 0x80394A40u);
  wii::wr_u32_be(task + 0x10, 0x1000u);
  wii::wr_u32_be(task + 0x14, 0x0000u);
  wii::wr_u16_be(task + 0x24, 0x0010u);
  REQUIRE(bv->Write(0x80005160u, task, sizeof(task)) == sizeof(task));
  check_data_renderer(0x80005160u, "DSPTaskInfo", "DSPTaskInfo(iram=0x80394A40[4096B->0x0]");

  // Write an OSModuleHeader (id=7, numSections=4, version=3, bssSize=0x200) at 0x800051B0
  uint8_t modh[0x40]{};
  wii::wr_u32_be(modh + 0x00, 7u);
  wii::wr_u32_be(modh + 0x0C, 4u);
  wii::wr_u32_be(modh + 0x1C, 3u);
  wii::wr_u32_be(modh + 0x20, 0x200u);
  REQUIRE(bv->Write(0x800051B0u, modh, sizeof(modh)) == sizeof(modh));
  check_data_renderer(0x800051B0u, "OSModuleHeader", "OSModuleHeader(id=7, v3, secs=4, bss=0x200");

  // 9. IosResultConstantRenderer renders `IPC_EINVAL (-4)` in HLIL when comparing IOS_Close result!
  uint8_t ios_close_stub[8]{};
  wii::wr_u32_be(ios_close_stub + 0, 0x80630000u);  // lwz r3, 0(r3)
  wii::wr_u32_be(ios_close_stub + 4, 0x4E800020u);  // blr
  REQUIRE(bv->Write(0x80004250u, ios_close_stub, sizeof(ios_close_stub)) == sizeof(ios_close_stub));
  bv->DefineAutoSymbol(new Symbol(FunctionSymbol, "IOS_Close", 0x80004250u));
  bv->AddFunctionForAnalysis(plat, 0x80004250u);

  uint8_t ios_cmp[28]{};
  auto put32_buf = [](uint8_t* p, size_t o, uint32_t v) { wii::wr_u32_be(p + o, v); };
  put32_buf(ios_cmp, 0x00, 0x7C0802A6u);                                                // mflr r0
  put32_buf(ios_cmp, 0x04, 0x90010004u);                                                // stw r0, 4(r1)
  put32_buf(ios_cmp, 0x08, 0x48000001u | ((0x80004250u - 0x80004268u) & 0x03FFFFFCu));  // bl IOS_Close
  put32_buf(ios_cmp, 0x0C, 0x2C03FFFCu);                                                // cmpwi r3, -4
  put32_buf(ios_cmp, 0x10, 0x40820008u);                                                // bne +8
  put32_buf(ios_cmp, 0x14, 0x38600001u);                                                // li r3, 1
  put32_buf(ios_cmp, 0x18, 0x4E800020u);                                                // blr
  REQUIRE(bv->Write(0x80004260u, ios_cmp, sizeof(ios_cmp)) == sizeof(ios_cmp));
  bv->AddFunctionForAnalysis(plat, 0x80004260u);
  bv->UpdateAnalysisAndWait();
  auto cmp_fn = bv->GetAnalysisFunction(plat, 0x80004260u);
  REQUIRE(cmp_fn != nullptr);
  const std::string cmp_hlil = render_hlil_text(cmp_fn);
  CHECK_MSG(cmp_hlil.find("IPC_EINVAL (-4)") != std::string::npos,
            "IosResultConstantRenderer did not render IPC_EINVAL (-4):\n"
                << cmp_hlil);

  // 10. GQR0 specialization, dynamic GQR2 non-fallback, and IOSResult return rendering:
  //   a) 0x80004280: default unmodified gqr0 -> specializes `psq_l f1, 0(r3), 1, 0` to float32 load!
  uint8_t fn_gqr0_def[8]{};
  put32_buf(fn_gqr0_def, 0x00, 0xE0238000u);  // psq_l f1, 0(r3), 1, 0
  put32_buf(fn_gqr0_def, 0x04, 0x4E800020u);  // blr
  REQUIRE(bv->Write(0x80004280u, fn_gqr0_def, sizeof(fn_gqr0_def)) == sizeof(fn_gqr0_def));
  bv->AddFunctionForAnalysis(plat, 0x80004280u);

  //   b) 0x80004290: local non-zero `mtspr gqr0, 0x00070007` -> specializes `psq_l f1, 0(r4), 1, 0` to int16_t!
  uint8_t fn_gqr0_s16[20]{};
  put32_buf(fn_gqr0_s16, 0x00, 0x38600007u);  // li r3, 7
  put32_buf(fn_gqr0_s16, 0x04, 0x64630007u);  // oris r3, r3, 7
  put32_buf(fn_gqr0_s16, 0x08, 0x7C70E3A6u);  // mtspr gqr0, r3
  put32_buf(fn_gqr0_s16, 0x0C, 0xE0248000u);  // psq_l f1, 0(r4), 1, 0
  put32_buf(fn_gqr0_s16, 0x10, 0x4E800020u);  // blr
  REQUIRE(bv->Write(0x80004290u, fn_gqr0_s16, sizeof(fn_gqr0_s16)) == sizeof(fn_gqr0_s16));
  bv->AddFunctionForAnalysis(plat, 0x80004290u);

  //   c) 0x800042B0: dynamic `mtspr gqr2, r3` -> MUST NOT unsafely specialize using global wii.gqr.2!
  uint8_t fn_gqr2_dyn[12]{};
  put32_buf(fn_gqr2_dyn, 0x00, 0x7C72E3A6u);  // mtspr gqr2, r3
  put32_buf(fn_gqr2_dyn, 0x04, 0xE024A000u);  // psq_l f1, 0(r4), 1, 2
  put32_buf(fn_gqr2_dyn, 0x08, 0x4E800020u);  // blr
  REQUIRE(bv->Write(0x800042B0u, fn_gqr2_dyn, sizeof(fn_gqr2_dyn)) == sizeof(fn_gqr2_dyn));
  bv->AddFunctionForAnalysis(plat, 0x800042B0u);

  //   d) 0x800042C0: function typed returning `IOSResult` returning -6 -> renders `IPC_ENOENT (-6)` on HLIL_RET!
  uint8_t fn_ios_ret[8]{};
  put32_buf(fn_ios_ret, 0x00, 0x3860FFFAu);  // li r3, -6
  put32_buf(fn_ios_ret, 0x04, 0x4E800020u);  // blr
  REQUIRE(bv->Write(0x800042C0u, fn_ios_ret, sizeof(fn_ios_ret)) == sizeof(fn_ios_ret));
  bv->AddFunctionForAnalysis(plat, 0x800042C0u);
  bv->UpdateAnalysisAndWait();

  auto f_gqr0_def = bv->GetAnalysisFunction(plat, 0x80004280u);
  REQUIRE(f_gqr0_def != nullptr);
  const std::string h_gqr0_def = render_hlil_text(f_gqr0_def);
  CHECK_MSG(h_gqr0_def.find("psq_load") == std::string::npos, "default gqr0 did not specialize:\n" << h_gqr0_def);

  auto f_gqr0_s16 = bv->GetAnalysisFunction(plat, 0x80004290u);
  REQUIRE(f_gqr0_s16 != nullptr);
  const std::string h_gqr0_s16 = render_hlil_text(f_gqr0_s16);
  CHECK_MSG(h_gqr0_s16.find("psq_load") == std::string::npos && h_gqr0_s16.find("sx.") != std::string::npos,
            "local mtspr gqr0=s16 did not specialize to signed 16-bit load:\n"
                << h_gqr0_s16);

  auto f_gqr2_dyn = bv->GetAnalysisFunction(plat, 0x800042B0u);
  REQUIRE(f_gqr2_dyn != nullptr);
  const std::string h_gqr2_dyn = render_hlil_text(f_gqr2_dyn);
  CHECK_MSG(h_gqr2_dyn.find("psq_load") != std::string::npos,
            "dynamic mtspr gqr2, r3 unsoundly fell back to global wii.gqr.2:\n"
                << h_gqr2_dyn);

  auto f_ios_ret = bv->GetAnalysisFunction(plat, 0x800042C0u);
  REQUIRE(f_ios_ret != nullptr);
  auto ios_res_ntr =
      NamedTypeReference::GenerateAutoDemangledTypeReference(TypedefNamedTypeClass, QualifiedName("IOSResult"));
  auto ios_ret_ty = Type::FunctionType(Type::NamedType(ios_res_ntr, 4), plat->GetDefaultCallingConvention(), {});
  f_ios_ret->SetUserType(ios_ret_ty);
  bv->UpdateAnalysisAndWait();
  const std::string h_ios_ret = render_hlil_text(f_ios_ret);
  CHECK_MSG(h_ios_ret.find("IPC_ENOENT (-6)") != std::string::npos,
            "IosResultConstantRenderer did not render IPC_ENOENT (-6) on HLIL_RET:\n"
                << h_ios_ret);

  //   e) Re-type 0x800042C0 as returning `NANDResult` -> -6 MUST render `NAND_RESULT_EXISTS (-6)` (NOT IPC_ENOENT!)
  auto nand_res_ntr =
      NamedTypeReference::GenerateAutoDemangledTypeReference(TypedefNamedTypeClass, QualifiedName("NANDResult"));
  auto nand_ret_ty = Type::FunctionType(Type::NamedType(nand_res_ntr, 4), plat->GetDefaultCallingConvention(), {});
  f_ios_ret->SetUserType(nand_ret_ty);
  bv->UpdateAnalysisAndWait();
  const std::string h_nand_ret = render_hlil_text(f_ios_ret);
  CHECK_MSG(h_nand_ret.find("NAND_RESULT_EXISTS (-6)") != std::string::npos &&
                h_nand_ret.find("IPC_ENOENT") == std::string::npos,
            "NANDResult rendered wrong error domain:\n"
                << h_nand_ret);

  //   f) `bgtlr` early-return guard switch recovery (0x80004300)!
  //      0x80004300: cmplwi r3, 3        (0x28030003)
  //      0x80004304: bgtlr               (0x4CC10020 -> BO=12, BI=1 GT, LK=0 -> bcrl!)
  //      0x80004308: slwi r0, r3, 2      (0x5460103A)
  //      0x8000430C: lis r4, 0x8000      (0x3C808000)
  //      0x80004310: addi r4, r4, 0x5040 (0x38845040 -> reuses 4-entry jump table @ 0x80005040!)
  //      0x80004314: lwzx r0, r4, r0     (0x7C04002E)
  //      0x80004318: mtctr r0            (0x7C0903A6)
  //      0x8000431C: bctr                (0x4E800420)
  uint8_t fn_bgtlr_sw[32]{};
  put32_buf(fn_bgtlr_sw, 0x00, 0x28030003u);
  put32_buf(fn_bgtlr_sw, 0x04, 0x4D810020u);  // bgtlr (BO=12, BI=1)
  put32_buf(fn_bgtlr_sw, 0x08, 0x5460103Au);
  put32_buf(fn_bgtlr_sw, 0x0C, 0x3C808000u);
  put32_buf(fn_bgtlr_sw, 0x10, 0x38845040u);
  put32_buf(fn_bgtlr_sw, 0x14, 0x7C04002Eu);
  put32_buf(fn_bgtlr_sw, 0x18, 0x7C0903A6u);
  put32_buf(fn_bgtlr_sw, 0x1C, 0x4E800420u);
  REQUIRE(bv->Write(0x80004300u, fn_bgtlr_sw, sizeof(fn_bgtlr_sw)) == sizeof(fn_bgtlr_sw));
  bv->AddFunctionForAnalysis(plat, 0x80004300u);

  //   g) GCC crtsavres interleaved `_restgpr_30_x` (`lwz r0, 4(r11)` before `lwz r31, -4(r11)`)
  //      0x80004340: _restgpr_30_x (lwz r30, -8(r11); lwz r0, 4(r11); lwz r31, -4(r11); mtlr r0; mr r1, r11; blr)
  //      0x80004360: caller doing `addi r11, r1, 0x10; b 0x80004340` -> MUST inline sled cleanly!
  uint8_t rest30x[24]{};
  put32_buf(rest30x, 0x00, 0x83CBFFF8u);  // lwz r30, -8(r11)
  put32_buf(rest30x, 0x04, 0x800B0004u);  // lwz r0, 4(r11) (interleaved before r31!)
  put32_buf(rest30x, 0x08, 0x83EBFFFCu);  // lwz r31, -4(r11)
  put32_buf(rest30x, 0x0C, 0x7C0803A6u);  // mtlr r0
  put32_buf(rest30x, 0x10, 0x7D615B78u);  // mr r1, r11
  put32_buf(rest30x, 0x14, 0x4E800020u);  // blr
  REQUIRE(bv->Write(0x80004340u, rest30x, sizeof(rest30x)) == sizeof(rest30x));
  uint8_t call_rest30x[16]{};
  put32_buf(call_rest30x, 0x00, 0x9421FFF0u);  // stwu r1, -0x10(r1)
  put32_buf(call_rest30x, 0x04, 0x38600007u);  // li r3, 7
  put32_buf(call_rest30x, 0x08, 0x39610010u);  // addi r11, r1, 0x10
  put32_buf(call_rest30x, 0x0C, 0x4BFFFFD4u);  // b 0x80004340
  REQUIRE(bv->Write(0x80004360u, call_rest30x, sizeof(call_rest30x)) == sizeof(call_rest30x));
  bv->AddFunctionForAnalysis(plat, 0x80004360u);
  bv->UpdateAnalysisAndWait();

  auto f_bgtlr = bv->GetAnalysisFunction(plat, 0x80004300u);
  REQUIRE(f_bgtlr != nullptr);
  const auto bgtlr_br = f_bgtlr->GetIndirectBranchesAt(plat->GetArchitecture(), 0x8000431Cu);
  CHECK_MSG(bgtlr_br.size() == 4, "bgtlr switch expected 4 targets, got " << bgtlr_br.size());

  auto f_rest = bv->GetAnalysisFunction(plat, 0x80004360u);
  REQUIRE(f_rest != nullptr);
  const std::string rest_hlil = render_hlil_text(f_rest);
  CHECK_MSG(rest_hlil.find("4340") == std::string::npos, "interleaved GCC _restgpr_30_x was not inlined:\n"
                                                             << rest_hlil);

  // 11. CFG-aware IOS IPC propagation: global fd stored after `if (fd < 0)` branch + loop back-edge annotates
  //     IOS_Ioctl @ 0x43B4, while call-killed r3 at 0x43C8 is NOT falsely annotated!
  auto ios_cfg_fn = bv->GetAnalysisFunction(plat, 0x80004380u);
  REQUIRE(ios_cfg_fn != nullptr);
  const std::string loop_ios_cmt = ios_cfg_fn->GetCommentForAddress(0x800043B4u);
  const std::string killed_ios_cmt = ios_cfg_fn->GetCommentForAddress(0x800043C8u);
  CHECK_MSG(loop_ios_cmt.find("/dev/es") != std::string::npos && loop_ios_cmt.find("ES_Launch") != std::string::npos,
            "loop_ios_cmt=" << loop_ios_cmt);
  CHECK_MSG(killed_ios_cmt.empty(), "killed_ios_cmt unexpectedly populated: " << killed_ios_cmt);

  // 12. DataRenderers return false on unbacked `.bss` addresses (no bogus zero-field summaries!).
  {
    auto ntr = NamedTypeReference::GenerateAutoDemangledTypeReference(StructNamedTypeClass, QualifiedName("GXTexObj"));
    Ref<Type> ty = Type::NamedType(ntr, 32);
    std::vector<std::pair<Type*, size_t>> ctx;
    std::vector<InstructionTextToken> prefix;
    auto lines = DataRendererContainer::RenderLinesForData(bv, 0x80006040u, ty, prefix, 80, ctx);
    std::string rendered;
    for (const auto& l : lines) {
      for (const auto& t : l.tokens) rendered += t.text;
    }
    CHECK_MSG(rendered.find("GXTexObj(") == std::string::npos, "unbacked .bss rendered GXTexObj: " << rendered);
  }

  // 13. SignBitConstantRenderer (`^ 0x80000000` vs real `&__OSBootInfo`), C++ non-SDK IosResult guard,
  //     GCC r1-based `_restgpr0_30`, and switch workflow (lower-bound guard, hoisted `lis`, folded `disp`).
  //   a) 0x80004400: `xoris r3, r3, 0x8000; blr` -> `^ 0x80000000` (NOT `__OSBootInfo`!)
  uint8_t fn_xor_sign[8]{};
  put32_buf(fn_xor_sign, 0x00, 0x6C638000u);  // xoris r3, r3, 0x8000
  put32_buf(fn_xor_sign, 0x04, 0x4E800020u);  // blr
  REQUIRE(bv->Write(0x80004400u, fn_xor_sign, sizeof(fn_xor_sign)) == sizeof(fn_xor_sign));
  bv->AddFunctionForAnalysis(plat, 0x80004400u);

  //   b) 0x80004410: `lis r3, 0x8000; blr` -> genuine `&__OSBootInfo` pointer untouched!
  uint8_t fn_boot_ptr[8]{};
  put32_buf(fn_boot_ptr, 0x00, 0x3C608000u);  // lis r3, 0x8000
  put32_buf(fn_boot_ptr, 0x04, 0x4E800020u);  // blr
  REQUIRE(bv->Write(0x80004410u, fn_boot_ptr, sizeof(fn_boot_ptr)) == sizeof(fn_boot_ptr));
  bv->AddFunctionForAnalysis(plat, 0x80004410u);

  //   c) 0x80004420: C++ `NANDSaveManager::GetSlotCount` returning -6 -> must NOT render NAND_RESULT_EXISTS!
  uint8_t fn_cpp_nand[8]{};
  put32_buf(fn_cpp_nand, 0x00, 0x3860FFFAu);  // li r3, -6
  put32_buf(fn_cpp_nand, 0x04, 0x4E800020u);  // blr
  REQUIRE(bv->Write(0x80004420u, fn_cpp_nand, sizeof(fn_cpp_nand)) == sizeof(fn_cpp_nand));
  bv->DefineAutoSymbol(new Symbol(FunctionSymbol, "NANDSaveManager::GetSlotCount", 0x80004420u));
  bv->AddFunctionForAnalysis(plat, 0x80004420u);

  //   d) 0x80004440: GCC r1-based `_restgpr0_30` + caller at 0x80004460
  uint8_t rest0_30[24]{};
  put32_buf(rest0_30, 0x00, 0x80010014u);  // lwz r0, 0x14(r1)
  put32_buf(rest0_30, 0x04, 0x83C10008u);  // lwz r30, 0x08(r1)
  put32_buf(rest0_30, 0x08, 0x83E1000Cu);  // lwz r31, 0x0C(r1)
  put32_buf(rest0_30, 0x0C, 0x7C0803A6u);  // mtlr r0
  put32_buf(rest0_30, 0x10, 0x38210010u);  // addi r1, r1, 0x10
  put32_buf(rest0_30, 0x14, 0x4E800020u);  // blr
  REQUIRE(bv->Write(0x80004440u, rest0_30, sizeof(rest0_30)) == sizeof(rest0_30));
  uint8_t call_rest0[12]{};
  put32_buf(call_rest0, 0x00, 0x9421FFF0u);  // stwu r1, -0x10(r1)
  put32_buf(call_rest0, 0x04, 0x38600009u);  // li r3, 9
  put32_buf(call_rest0, 0x08, 0x4BFFFFD8u);  // b 0x80004440
  REQUIRE(bv->Write(0x80004460u, call_rest0, sizeof(call_rest0)) == sizeof(call_rest0));
  bv->AddFunctionForAnalysis(plat, 0x80004460u);

  //   e) 0x80004480: Switch with unsigned lower-bound guard (`cmplwi 1; blt def` after `cmplwi 3; bgt def`),
  //      hoisted `lis r4, 0x8000` in predecessor block, AND folded `disp` (`add r4, r4, r0; lwz r0, 0x5040(r4)`)!
  //      0x4480: lis r4, 0x8000          (0x3C808000)  <- hoisted in pred block!
  //      0x4484: cmplwi r3, 3            (0x28030003)  <- upper bound (4 entries)
  //      0x4488: bgt 0x44A8 (def)        (0x41810020)
  //      0x448C: cmplwi r3, 1            (0x28030001)  <- lower-bound guard (must NOT override upper bound to 1!)
  //      0x4490: blt 0x44A8 (def)        (0x41800018)
  //      0x4494: slwi r0, r3, 2          (0x5460103A)
  //      0x4498: add r4, r4, r0          (0x7C840214)
  //      0x449C: lwz r0, 0x5040(r4)      (0x80045040)  <- folded disp = 0x5040!
  //      0x44A0: mtctr r0                (0x7C0903A6)
  //      0x44A4: bctr                    (0x4E800420)
  //      0x44A8: li r3, 0; blr
  uint8_t fn_sw_adv[48]{};
  put32_buf(fn_sw_adv, 0x00, 0x3C808000u);
  put32_buf(fn_sw_adv, 0x04, 0x28030003u);
  put32_buf(fn_sw_adv, 0x08, 0x41810020u);
  put32_buf(fn_sw_adv, 0x0C, 0x28030001u);
  put32_buf(fn_sw_adv, 0x10, 0x41800018u);
  put32_buf(fn_sw_adv, 0x14, 0x5460103Au);
  put32_buf(fn_sw_adv, 0x18, 0x7C840214u);
  put32_buf(fn_sw_adv, 0x1C, 0x80045040u);
  put32_buf(fn_sw_adv, 0x20, 0x7C0903A6u);
  put32_buf(fn_sw_adv, 0x24, 0x4E800420u);
  put32_buf(fn_sw_adv, 0x28, 0x38600000u);
  put32_buf(fn_sw_adv, 0x2C, 0x4E800020u);
  REQUIRE(bv->Write(0x80004480u, fn_sw_adv, sizeof(fn_sw_adv)) == sizeof(fn_sw_adv));
  bv->AddFunctionForAnalysis(plat, 0x80004480u);

  //   f) 0x800044C0: Reassigned local IOSResult variable still renders `IPC_EINVAL (-4)`!
  //      stwu r1, -0x10(r1); mflr r0; stw r0, 0x14(r1); mr r31, r3; cmpwi r31, 0; beq +0x0C
  //      bl IOS_Close; mr r31, r3; cmpwi r31, -4; bne +0x0C; li r3, 1; b +8; li r3, 0; epilog
  uint8_t fn_ios_phi[64]{};
  put32_buf(fn_ios_phi, 0x00, 0x9421FFF0u);
  put32_buf(fn_ios_phi, 0x04, 0x7C0802A6u);
  put32_buf(fn_ios_phi, 0x08, 0x90010014u);
  put32_buf(fn_ios_phi, 0x0C, 0x7C7F1B78u);                                                // mr r31, r3
  put32_buf(fn_ios_phi, 0x10, 0x2C1F0000u);                                                // cmpwi r31, 0
  put32_buf(fn_ios_phi, 0x14, 0x4182000Cu);                                                // beq +0x0C -> 0x44E0
  put32_buf(fn_ios_phi, 0x18, 0x48000001u | ((0x80004250u - 0x800044D8u) & 0x03FFFFFCu));  // bl IOS_Close
  put32_buf(fn_ios_phi, 0x1C, 0x7C7F1B78u);                                                // mr r31, r3
  put32_buf(fn_ios_phi, 0x20, 0x2C1FFFFCu);                                                // cmpwi r31, -4
  put32_buf(fn_ios_phi, 0x24, 0x4082000Cu);                                                // bne +0x0C -> 0x44F0
  put32_buf(fn_ios_phi, 0x28, 0x38600001u);                                                // li r3, 1
  put32_buf(fn_ios_phi, 0x2C, 0x48000008u);                                                // b +8 -> 0x44F4
  put32_buf(fn_ios_phi, 0x30, 0x38600000u);                                                // li r3, 0
  put32_buf(fn_ios_phi, 0x34, 0x80010014u);
  put32_buf(fn_ios_phi, 0x38, 0x7C0803A6u);
  put32_buf(fn_ios_phi, 0x3C, 0x4E800020u);
  REQUIRE(bv->Write(0x800044C0u, fn_ios_phi, sizeof(fn_ios_phi)) == sizeof(fn_ios_phi));
  bv->AddFunctionForAnalysis(plat, 0x800044C0u);

  //   g) 0x80004500: Loop-hoisted callee-saved r31 jump table across loop header + intervening bl call!
  //      0x4500: stwu r1, -0x20(r1); mflr r0; stw r0, 0x24(r1)
  //      0x450C: lis r31, 0x8000; addi r31, r31, 0x5040; b 0x4534 (loop_cond)
  //      0x4518: bl hidden_extab_fn (0x4220 — preserves callee-saved r31!)
  //      0x451C: cmplwi r3, 3; bgt 0x4534; slwi r0, r3, 2; lwzx r0, r31, r0; mtctr r0; bctr (0x4530)
  //      0x4534: cmpwi r3, 0; bne 0x4518; lwz r0, 0x24(r1); mtlr r0; addi r1, r1, 0x20; blr
  uint8_t fn_sw_hoist[76]{};
  put32_buf(fn_sw_hoist, 0x00, 0x9421FFE0u);
  put32_buf(fn_sw_hoist, 0x04, 0x7C0802A6u);
  put32_buf(fn_sw_hoist, 0x08, 0x90010024u);
  put32_buf(fn_sw_hoist, 0x0C, 0x3FE08000u);                                                // lis r31, 0x8000
  put32_buf(fn_sw_hoist, 0x10, 0x3BFF5040u);                                                // addi r31, r31, 0x5040
  put32_buf(fn_sw_hoist, 0x14, 0x48000020u);                                                // b +0x20 -> 0x4534
  put32_buf(fn_sw_hoist, 0x18, 0x48000001u | ((0x80004220u - 0x80004518u) & 0x03FFFFFCu));  // bl 0x4220
  put32_buf(fn_sw_hoist, 0x1C, 0x28030003u);                                                // cmplwi r3, 3
  put32_buf(fn_sw_hoist, 0x20, 0x41810014u);                                                // bgt +0x14 -> 0x4534
  put32_buf(fn_sw_hoist, 0x24, 0x5460103Au);                                                // slwi r0, r3, 2
  put32_buf(fn_sw_hoist, 0x28, 0x7C1F002Eu);                                                // lwzx r0, r31, r0
  put32_buf(fn_sw_hoist, 0x2C, 0x7C0903A6u);                                                // mtctr r0
  put32_buf(fn_sw_hoist, 0x30, 0x4E800420u);                                                // bctr @ 0x80004530
  put32_buf(fn_sw_hoist, 0x34, 0x2C030000u);                                                // cmpwi r3, 0
  put32_buf(fn_sw_hoist, 0x38, 0x4082FFE0u);                                                // bne -0x20 -> 0x4518
  put32_buf(fn_sw_hoist, 0x3C, 0x80010024u);
  put32_buf(fn_sw_hoist, 0x40, 0x7C0803A6u);
  put32_buf(fn_sw_hoist, 0x44, 0x38210020u);
  put32_buf(fn_sw_hoist, 0x48, 0x4E800020u);
  REQUIRE(bv->Write(0x80004500u, fn_sw_hoist, sizeof(fn_sw_hoist)) == sizeof(fn_sw_hoist));
  bv->AddFunctionForAnalysis(plat, 0x80004500u);

  //   h) 0x80004560: Stack-spilled jump-table base (`stw r4, 0x10(r1)` in prologue, reloaded `lwz r4, 0x10(r1)` in
  //      loop)!
  uint8_t fn_sw_spill[84]{};
  put32_buf(fn_sw_spill, 0x00, 0x9421FFE0u);
  put32_buf(fn_sw_spill, 0x04, 0x7C0802A6u);
  put32_buf(fn_sw_spill, 0x08, 0x90010024u);
  put32_buf(fn_sw_spill, 0x0C, 0x3C808000u);                                                // lis r4, 0x8000
  put32_buf(fn_sw_spill, 0x10, 0x38845040u);                                                // addi r4, r4, 0x5040
  put32_buf(fn_sw_spill, 0x14, 0x90810010u);                                                // stw r4, 0x10(r1)
  put32_buf(fn_sw_spill, 0x18, 0x48000024u);                                                // b +0x24 -> 0x459C
  put32_buf(fn_sw_spill, 0x1C, 0x48000001u | ((0x80004220u - 0x8000457Cu) & 0x03FFFFFCu));  // bl 0x4220
  put32_buf(fn_sw_spill, 0x20, 0x28030003u);                                                // cmplwi r3, 3
  put32_buf(fn_sw_spill, 0x24, 0x41810018u);                                                // bgt +0x18 -> 0x459C
  put32_buf(fn_sw_spill, 0x28, 0x80810010u);                                                // lwz r4, 0x10(r1)
  put32_buf(fn_sw_spill, 0x2C, 0x5460103Au);                                                // slwi r0, r3, 2
  put32_buf(fn_sw_spill, 0x30, 0x7C04002Eu);                                                // lwzx r0, r4, r0
  put32_buf(fn_sw_spill, 0x34, 0x7C0903A6u);                                                // mtctr r0
  put32_buf(fn_sw_spill, 0x38, 0x4E800420u);                                                // bctr @ 0x80004598
  put32_buf(fn_sw_spill, 0x3C, 0x2C030000u);                                                // cmpwi r3, 0
  put32_buf(fn_sw_spill, 0x40, 0x4082FFDCu);                                                // bne -0x24 -> 0x457C
  put32_buf(fn_sw_spill, 0x44, 0x80010024u);
  put32_buf(fn_sw_spill, 0x48, 0x7C0803A6u);
  put32_buf(fn_sw_spill, 0x4C, 0x38210020u);
  put32_buf(fn_sw_spill, 0x50, 0x4E800020u);
  REQUIRE(bv->Write(0x80004560u, fn_sw_spill, sizeof(fn_sw_spill)) == sizeof(fn_sw_spill));
  bv->AddFunctionForAnalysis(plat, 0x80004560u);

  //   i) 0x800045C0: Negative safety check — caller-saved r4 clobbered by `bl` before `lwzx` MUST NOT resolve!
  uint8_t fn_sw_clob[76]{};
  put32_buf(fn_sw_clob, 0x00, 0x9421FFE0u);
  put32_buf(fn_sw_clob, 0x04, 0x7C0802A6u);
  put32_buf(fn_sw_clob, 0x08, 0x90010024u);
  put32_buf(fn_sw_clob, 0x0C, 0x3C808000u);  // lis r4, 0x8000 (caller-saved!)
  put32_buf(fn_sw_clob, 0x10, 0x38845040u);  // addi r4, r4, 0x5040
  put32_buf(fn_sw_clob, 0x14, 0x48000020u);  // b +0x20 -> 0x45F4
  put32_buf(fn_sw_clob, 0x18, 0x48000001u | ((0x80004220u - 0x800045D8u) & 0x03FFFFFCu));  // bl clobbers r4!
  put32_buf(fn_sw_clob, 0x1C, 0x28030003u);
  put32_buf(fn_sw_clob, 0x20, 0x41810014u);
  put32_buf(fn_sw_clob, 0x24, 0x5460103Au);
  put32_buf(fn_sw_clob, 0x28, 0x7C04002Eu);  // lwzx r0, r4, r0 (r4 was clobbered!)
  put32_buf(fn_sw_clob, 0x2C, 0x7C0903A6u);
  put32_buf(fn_sw_clob, 0x30, 0x4E800420u);  // bctr @ 0x800045F0
  put32_buf(fn_sw_clob, 0x34, 0x2C030000u);
  put32_buf(fn_sw_clob, 0x38, 0x4082FFE0u);
  put32_buf(fn_sw_clob, 0x3C, 0x80010024u);
  put32_buf(fn_sw_clob, 0x40, 0x7C0803A6u);
  put32_buf(fn_sw_clob, 0x44, 0x38210020u);
  put32_buf(fn_sw_clob, 0x48, 0x4E800020u);
  REQUIRE(bv->Write(0x800045C0u, fn_sw_clob, sizeof(fn_sw_clob)) == sizeof(fn_sw_clob));
  bv->AddFunctionForAnalysis(plat, 0x800045C0u);

  bv->UpdateAnalysisAndWait();

  auto f_xor_sign = bv->GetAnalysisFunction(plat, 0x80004400u);
  REQUIRE(f_xor_sign != nullptr);
  const std::string h_xor = render_hlil_text(f_xor_sign);
  CHECK_MSG(h_xor.find("0x80000000") != std::string::npos && h_xor.find("__OSBootInfo") == std::string::npos,
            "SignBitConstantRenderer failed on xoris 0x8000:\n"
                << h_xor);

  auto f_boot_ptr = bv->GetAnalysisFunction(plat, 0x80004410u);
  REQUIRE(f_boot_ptr != nullptr);
  const std::string h_boot = render_hlil_text(f_boot_ptr);
  CHECK_MSG(h_boot.find("__OSBootInfo") != std::string::npos,
            "Genuine &__OSBootInfo pointer was erroneously suppressed:\n"
                << h_boot);

  auto f_cpp_nand = bv->GetAnalysisFunction(plat, 0x80004420u);
  REQUIRE(f_cpp_nand != nullptr);
  const std::string h_cpp_nand = render_hlil_text(f_cpp_nand);
  CHECK_MSG(h_cpp_nand.find("NAND_RESULT_EXISTS") == std::string::npos,
            "Non-SDK C++ method falsely rendered NAND_RESULT_EXISTS:\n"
                << h_cpp_nand);

  auto f_rest0 = bv->GetAnalysisFunction(plat, 0x80004460u);
  REQUIRE(f_rest0 != nullptr);
  const std::string h_rest0 = render_hlil_text(f_rest0);
  CHECK_MSG(h_rest0.find("4440") == std::string::npos, "GCC r1-based _restgpr0_30 was not inlined:\n" << h_rest0);

  auto f_sw_adv = bv->GetAnalysisFunction(plat, 0x80004480u);
  REQUIRE(f_sw_adv != nullptr);
  const auto adv_br = f_sw_adv->GetIndirectBranchesAt(plat->GetArchitecture(), 0x800044A4u);
  CHECK_MSG(adv_br.size() == 4, "advanced switch expected 4 targets, got " << adv_br.size());

  auto f_ios_phi = bv->GetAnalysisFunction(plat, 0x800044C0u);
  REQUIRE(f_ios_phi != nullptr);
  const std::string h_ios_phi = render_hlil_text(f_ios_phi);
  CHECK_MSG(h_ios_phi.find("IPC_EINVAL (-4)") != std::string::npos,
            "IosResultConstantRenderer failed through reassigned/phi local:\n"
                << h_ios_phi);

  auto f_sw_hoist = bv->GetAnalysisFunction(plat, 0x80004500u);
  REQUIRE(f_sw_hoist != nullptr);
  const auto hoist_br = f_sw_hoist->GetIndirectBranchesAt(plat->GetArchitecture(), 0x80004530u);
  CHECK_MSG(hoist_br.size() == 4, "loop-hoisted r31 switch expected 4 targets, got " << hoist_br.size());

  auto f_sw_spill = bv->GetAnalysisFunction(plat, 0x80004560u);
  REQUIRE(f_sw_spill != nullptr);
  const auto spill_br = f_sw_spill->GetIndirectBranchesAt(plat->GetArchitecture(), 0x80004598u);
  CHECK_MSG(spill_br.size() == 4, "stack-spilled switch expected 4 targets, got " << spill_br.size());

  auto f_sw_clob = bv->GetAnalysisFunction(plat, 0x800045C0u);
  REQUIRE(f_sw_clob != nullptr);
  const auto clob_br = f_sw_clob->GetIndirectBranchesAt(plat->GetArchitecture(), 0x800045F0u);
  CHECK_MSG(clob_br.empty(), "call-clobbered caller-saved r4 switch falsely resolved " << clob_br.size() << " targets");
}
