#include <cstdint>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "ppc/architecture.hpp"
#include "ppc/registers.hpp"
#include "test_harness.hpp"
#include "util.hpp"

using namespace BinaryNinja;

namespace {

std::string disasm_one(Architecture* arch, uint32_t word, uint64_t addr = 0x80004000) {
  uint8_t buf[4];
  wii::wr_u32_be(buf, word);
  size_t len = 4;
  std::vector<InstructionTextToken> toks;
  if (!arch->GetInstructionText(buf, addr, len, toks)) {
    return "<INVALID>";
  }
  std::string out;
  for (const auto& t : toks) {
    out += t.text;
  }
  return out;
}

bool lifts_without_unimpl(Architecture* arch, uint32_t word, uint64_t addr = 0x80004000) {
  uint8_t buf[4];
  wii::wr_u32_be(buf, word);
  Ref<LowLevelILFunction> il = new LowLevelILFunction(arch, nullptr);
  il->SetCurrentAddress(arch, addr);
  size_t len = 4;
  if (!arch->GetInstructionLowLevelIL(buf, addr, len, *il) || len != 4) {
    return false;
  }
  if (il->GetInstructionCount() == 0) {
    return false;
  }
  for (size_t i = 0; i < il->GetInstructionCount(); ++i) {
    if (il->GetInstruction(i).operation == LLIL_UNIMPL) {
      return false;
    }
  }
  return true;
}

std::string llil_text_one(Architecture* arch, uint32_t word, uint64_t addr = 0x80004000) {
  uint8_t buf[4];
  wii::wr_u32_be(buf, word);
  Ref<LowLevelILFunction> il = new LowLevelILFunction(arch, nullptr);
  il->SetCurrentAddress(arch, addr);
  size_t len = 4;
  if (!arch->GetInstructionLowLevelIL(buf, addr, len, *il)) {
    return "<FAIL>";
  }
  std::string out;
  for (size_t i = 0; i < il->GetInstructionCount(); ++i) {
    std::vector<InstructionTextToken> toks;
    il->GetInstructionText(nullptr, arch, i, toks);
    for (const auto& t : toks) {
      out += t.text;
    }
    out += "; ";
  }
  return out;
}

constexpr uint32_t enc_a(uint32_t op, uint32_t d, uint32_t a, uint32_t b, uint32_t c, uint32_t xo, uint32_t rc = 0) {
  return (op << 26) | (d << 21) | (a << 16) | (b << 11) | (c << 6) | (xo << 1) | rc;
}

constexpr uint32_t enc_x(uint32_t op, uint32_t d, uint32_t a, uint32_t b, uint32_t xo, uint32_t rc = 0) {
  return (op << 26) | (d << 21) | (a << 16) | (b << 11) | (xo << 1) | rc;
}

constexpr uint32_t enc_psq_d(uint32_t op, uint32_t fr, uint32_t ra, uint32_t w, uint32_t i, int32_t d) {
  return (op << 26) | (fr << 21) | (ra << 16) | ((w & 1u) << 15) | ((i & 7u) << 12) |
         (static_cast<uint32_t>(d) & 0xFFFu);
}

constexpr uint32_t enc_psq_x(uint32_t fr, uint32_t ra, uint32_t rb, uint32_t w, uint32_t i, uint32_t xo6) {
  return (4u << 26) | (fr << 21) | (ra << 16) | (rb << 11) | ((w & 1u) << 10) | ((i & 7u) << 7) | ((xo6 & 0x3Fu) << 1);
}

constexpr uint32_t enc_spr(uint32_t xo, uint32_t reg, uint32_t spr) {
  const uint32_t lo = spr & 0x1Fu;
  const uint32_t hi = (spr >> 5) & 0x1Fu;
  return (31u << 26) | (reg << 21) | (lo << 16) | (hi << 11) | (xo << 1);
}

}  // namespace

TEST_CASE("all 39 Gekko/Broadway Paired Singles and dcbz_l instructions decode and lift") {
  auto arch = Architecture::GetByName("ppc-gekko");
  REQUIRE(arch != nullptr);

  struct Case {
    const char* name;
    uint32_t word;
  };
  const std::vector<Case> cases = {
      // 8 quantized loads/stores (GQR0 fast-path & GQR2 intrinsic path)
      {"psq_l gqr0", enc_psq_d(56, 1, 3, 0, 0, 8)},
      {"psq_l w1 gqr2", enc_psq_d(56, 1, 3, 1, 2, 0)},
      {"psq_lu", enc_psq_d(57, 2, 4, 0, 0, 16)},
      {"psq_st gqr0", enc_psq_d(60, 1, 3, 0, 0, 0)},
      {"psq_st w1 gqr5", enc_psq_d(60, 1, 3, 1, 5, 4)},
      {"psq_stu", enc_psq_d(61, 2, 4, 0, 3, -8)},
      {"psq_lx r0", enc_psq_x(1, 0, 3, 0, 0, 6)},
      {"psq_lux", enc_psq_x(1, 4, 3, 1, 4, 38)},
      {"psq_stx r0", enc_psq_x(1, 0, 3, 0, 0, 7)},
      {"psq_stux", enc_psq_x(1, 4, 3, 1, 7, 39)},
      // 17 A-form ps_*
      {"ps_sum0", enc_a(4, 1, 2, 4, 3, 10)},
      {"ps_sum1", enc_a(4, 1, 2, 4, 3, 11)},
      {"ps_muls0", enc_a(4, 1, 2, 0, 3, 12)},
      {"ps_muls1", enc_a(4, 1, 2, 0, 3, 13)},
      {"ps_madds0", enc_a(4, 1, 2, 4, 3, 14)},
      {"ps_madds1", enc_a(4, 1, 2, 4, 3, 15)},
      {"ps_div", enc_a(4, 1, 2, 3, 0, 18)},
      {"ps_sub", enc_a(4, 1, 2, 3, 0, 20)},
      {"ps_add", enc_a(4, 1, 2, 3, 0, 21)},
      {"ps_add.", enc_a(4, 1, 2, 3, 0, 21, 1)},
      {"ps_sel", enc_a(4, 1, 2, 4, 3, 23)},
      {"ps_res", enc_a(4, 1, 0, 2, 0, 24)},
      {"ps_mul", enc_a(4, 1, 2, 0, 3, 25)},
      {"ps_rsqrte", enc_a(4, 1, 0, 2, 0, 26)},
      {"ps_msub", enc_a(4, 1, 2, 4, 3, 28)},
      {"ps_madd", enc_a(4, 1, 2, 4, 3, 29)},
      {"ps_nmsub", enc_a(4, 1, 2, 4, 3, 30)},
      {"ps_nmadd", enc_a(4, 1, 2, 4, 3, 31)},
      // 13 X-form ps_* + dcbz_l
      {"ps_cmpu0", enc_x(4, 0, 1, 2, 0)},
      {"ps_cmpo0", enc_x(4, 4, 1, 2, 32)},
      {"ps_cmpu1", enc_x(4, 8, 1, 2, 64)},
      {"ps_cmpo1", enc_x(4, 12, 1, 2, 96)},
      {"ps_neg", enc_x(4, 1, 0, 2, 40)},
      {"ps_mr", enc_x(4, 1, 0, 2, 72)},
      {"ps_nabs", enc_x(4, 1, 0, 2, 136)},
      {"ps_abs", enc_x(4, 1, 0, 2, 264)},
      {"ps_merge00", enc_x(4, 1, 2, 3, 528)},
      {"ps_merge01", enc_x(4, 1, 2, 3, 560)},
      {"ps_merge10", enc_x(4, 1, 2, 3, 592)},
      {"ps_merge11", enc_x(4, 1, 2, 3, 624)},
      {"dcbz_l", enc_x(4, 0, 3, 4, 1014)},
  };

  for (const auto& c : cases) {
    CHECK_MSG(disasm_one(arch, c.word) != "<INVALID>", c.name << " failed disasm");
    CHECK_MSG(lifts_without_unimpl(arch, c.word), c.name << " failed lift: " << llil_text_one(arch, c.word));
  }

  // Verify operands.c fixes: psq_lx r0 prints `0`, ps_cmpu0 prints `cr0`.
  const std::string psq_lx_txt = disasm_one(arch, enc_psq_x(1, 0, 3, 0, 0, 6));
  CHECK_MSG(psq_lx_txt.find(", 0, r3") != std::string::npos, "got: " << psq_lx_txt);
  const std::string ps_cmp_txt = disasm_one(arch, enc_x(4, 0, 1, 2, 0));
  CHECK_MSG(ps_cmp_txt.find("cr0") != std::string::npos, "got: " << ps_cmp_txt);
}

TEST_CASE("Gekko/Broadway SPR disassembly, lifting, and 750CL strict rejection") {
  auto arch = Architecture::GetByName("ppc-gekko");
  REQUIRE(arch != nullptr);

  // mfspr r3, gqr2 / mtspr hid2, r4 / mtspr hid4, r5 / mftbl r3
  CHECK_MSG(disasm_one(arch, enc_spr(339, 3, 914)).find("gqr2") != std::string::npos,
            disasm_one(arch, enc_spr(339, 3, 914)));
  CHECK_MSG(disasm_one(arch, enc_spr(467, 4, 920)).find("hid2") != std::string::npos,
            disasm_one(arch, enc_spr(467, 4, 920)));
  CHECK_MSG(disasm_one(arch, enc_spr(467, 5, 1011)).find("hid4") != std::string::npos,
            disasm_one(arch, enc_spr(467, 5, 1011)));
  CHECK_MSG(disasm_one(arch, enc_spr(371, 3, 268)).find("mftbl") != std::string::npos,
            disasm_one(arch, enc_spr(371, 3, 268)));

  CHECK(lifts_without_unimpl(arch, enc_spr(339, 3, 914)));
  CHECK(lifts_without_unimpl(arch, enc_spr(467, 4, 920)));
  CHECK(lifts_without_unimpl(arch, enc_spr(467, 5, 1011)));
  CHECK(lifts_without_unimpl(arch, enc_spr(371, 3, 268)));

  // Reject non-750CL instructions: dcba (op 31 xo 758), fsqrt (op 63 xo 22), ld (op 58), isel (op 31 xo 15)
  CHECK(disasm_one(arch, enc_x(31, 0, 3, 4, 758)) == "<INVALID>");
  CHECK(disasm_one(arch, enc_a(63, 1, 0, 2, 0, 22)) == "<INVALID>");
  CHECK(disasm_one(arch, (58u << 26) | (3u << 21) | (1u << 16)) == "<INVALID>");
  CHECK(disasm_one(arch, enc_a(31, 3, 4, 5, 0, 15)) == "<INVALID>");
}

TEST_CASE("stock BN PPC32 bugs are fixed: fmul/fdiv/fctiwz/stfiwx/cntlzw/lwzux/subfze/LE-GE flags") {
  auto arch = Architecture::GetByName("ppc-gekko");
  REQUIRE(arch != nullptr);

  // fmul f1, f2, f3 -> native float multiply (NOT integer mul!)
  const std::string fmul_il = llil_text_one(arch, enc_a(63, 1, 2, 0, 3, 25));
  CHECK_MSG(fmul_il.find("f*") != std::string::npos, "fmul IL: " << fmul_il);

  // fdiv f1, f2, f3 -> native float divide
  const std::string fdiv_il = llil_text_one(arch, enc_a(63, 1, 2, 3, 0, 18));
  CHECK_MSG(fdiv_il.find("f/") != std::string::npos, "fdiv IL: " << fdiv_il);

  // fctiwz f0, f1 -> low 32 bits, NO << 32 shift
  const std::string fctiwz_il = llil_text_one(arch, enc_x(63, 0, 0, 1, 15));
  CHECK_MSG(fctiwz_il.find("<<") == std::string::npos && fctiwz_il.find("int") != std::string::npos,
            "fctiwz IL: " << fctiwz_il);

  // stfiwx f0, 0, r3 -> lifts cleanly
  CHECK(lifts_without_unimpl(arch, enc_x(31, 0, 0, 3, 983)));

  // fsel f1, f2, f3, f4 -> lifts cleanly
  CHECK(lifts_without_unimpl(arch, enc_a(63, 1, 2, 4, 3, 23)));

  // cntlzw r3, r4 -> writes r3, reads r4 (stock BN had them swapped!)
  const std::string cntlzw_il = llil_text_one(arch, enc_x(31, 4, 3, 0, 26));
  CHECK_MSG(cntlzw_il.find("r3 = __cntlzw(r4)") != std::string::npos, "cntlzw IL: " << cntlzw_il);

  // lwzux r5, r3, r4 -> updates r3 = r3 + r4
  const std::string lwzux_il = llil_text_one(arch, enc_x(31, 5, 3, 4, 55));
  CHECK_MSG(lwzux_il.find("r3 + r4") != std::string::npos && lwzux_il.find("r3 =") != std::string::npos,
            "lwzux IL: " << lwzux_il);

  // subfze r3, r4 -> uses not.d(r4)
  const std::string subfze_il = llil_text_one(arch, enc_x(31, 3, 4, 0, 200));
  CHECK_MSG(subfze_il.find("not.d(r4)") != std::string::npos, "subfze IL: " << subfze_il);

  // Semantic flag group LE depends on CR.GT (bit 1), GE depends on CR.LT (bit 0).
  const auto le_flags = arch->GetFlagsRequiredForSemanticFlagGroup(wii::ppc::sem_flag_group(0, wii::ppc::COND_LE));
  const auto ge_flags = arch->GetFlagsRequiredForSemanticFlagGroup(wii::ppc::sem_flag_group(0, wii::ppc::COND_GE));
  REQUIRE(le_flags.size() == 1 && ge_flags.size() == 1);
  CHECK(le_flags[0] == wii::ppc::cr_bit(0, 1));
  CHECK(ge_flags[0] == wii::ppc::cr_bit(0, 0));

  // rlwinm r0, r8, 12, 27, 29 -> clean logical right shift + mask (no rol)
  const uint32_t rlwinm_word = (21u << 26) | (8u << 21) | (0u << 16) | (12u << 11) | (27u << 6) | (29u << 1);
  const std::string rlw_il = llil_text_one(arch, rlwinm_word);
  CHECK_MSG(rlw_il.find("u>> 0x14") != std::string::npos && rlw_il.find("0x1c") != std::string::npos,
            "rlwinm IL: " << rlw_il);

  // Instruction lifting & edge-case checks:
  // 1. clrrwi r3, r4, 2 (`rlwinm r3, r4, 0, 0, 29`) lifts cleanly without Unimplemented()!
  const uint32_t clrrwi_word = (21u << 26) | (4u << 21) | (3u << 16) | (0u << 11) | (0u << 6) | (29u << 1);
  CHECK(lifts_without_unimpl(arch, clrrwi_word));

  // 2. subf. r3, r4, r5 compares the wrapping 32-bit result r3 against 0 (not cmpw(r5, r4))!
  const uint32_t subf_dot = enc_x(31, 3, 4, 5, 40, /*rc=*/true);
  const std::string subf_il = llil_text_one(arch, subf_dot);
  CHECK_MSG(subf_il.find("sub.d{cr0_s}(r3, 0)") != std::string::npos, "subf. IL: " << subf_il);

  // 3. lwzux r5, 0, r4 (rA == 0) must NEVER emit `r0 =` writeback!
  const std::string lwzux_r0 = llil_text_one(arch, enc_x(31, 5, 0, 4, 55));
  CHECK_MSG(lwzux_r0.find("r0 =") == std::string::npos, "lwzux rA=0 IL: " << lwzux_r0);

  // 4. Absolute branch `ba 0xfff00100` stays 32-bit unsigned (no 64-bit sign-extension!).
  const uint32_t ba_high = 0x4BFF0102u | (0x00F00000u & 0x03FFFFFCu);  // ba 0xfff00100
  InstructionInfo ba_ii;
  uint8_t ba_bytes[4];
  wii::wr_u32_be(ba_bytes, ba_high);
  REQUIRE(arch->GetInstructionInfo(ba_bytes, 0x80003100u, 4, ba_ii));
  REQUIRE(ba_ii.branchCount == 1);
  CHECK((ba_ii.branchTarget[0] >> 32) == 0);

  // 5. Strict 750CL allowlist rejects 64-bit `tdeq` (op 31, xo 68, to=4) and SPE opcodes!
  uint8_t td_bytes[4];
  wii::wr_u32_be(td_bytes, (31u << 26) | (4u << 21) | (3u << 16) | (4u << 11) | (68u << 1));
  InstructionInfo td_ii;
  CHECK(!arch->GetInstructionInfo(td_bytes, 0x80003100u, 4, td_ii));

  // 6. Additional 750CL instructions: lswx, stswx, eciwx, ecowx decode & lift cleanly.
  for (const uint32_t w :
       {enc_x(31, 3, 4, 5, 533), enc_x(31, 3, 4, 5, 661), enc_x(31, 3, 4, 5, 310), enc_x(31, 3, 4, 5, 438)}) {
    CHECK_MSG(disasm_one(arch, w) != "<INVALID>", "750CL insn failed disasm: " << wii::hex_u32(w));
    CHECK_MSG(lifts_without_unimpl(arch, w), "750CL insn failed lift: " << llil_text_one(arch, w));
  }

  // 7. tlbie r3 disassembles with 1 operand (not `tlbie r3, r0`).
  const std::string tlbie_txt = disasm_one(arch, enc_x(31, 0, 0, 3, 306));
  CHECK_MSG(tlbie_txt.find("tlbie") != std::string::npos && tlbie_txt.find("r3") != std::string::npos &&
                tlbie_txt.find(",") == std::string::npos,
            "tlbie disasm: " << tlbie_txt);

  // 8. bcctr with BO bit 2 clear (BO=0) is reserved on 750CL (rejected); valid bcctr (BO=4) never writes CTR.
  const uint32_t bcctr_bo0 = (19u << 26) | (0u << 21) | (2u << 16) | (528u << 1);
  CHECK_MSG(disasm_one(arch, bcctr_bo0) == "<INVALID>",
            "reserved bcctr BO[2]=0 accepted: " << disasm_one(arch, bcctr_bo0));
  const uint32_t bcctr_bo4 = (19u << 26) | (4u << 21) | (2u << 16) | (528u << 1);
  const std::string bcctr_il = llil_text_one(arch, bcctr_bo4);
  CHECK_MSG(bcctr_il.find("ctr =") == std::string::npos, "bcctr unexpectedly wrote CTR: " << bcctr_il);

  // 9. Overflow-flag forms mullwo., divwo., divwuo. lift with zero LLIL_UNIMPL!
  CHECK_MSG(lifts_without_unimpl(arch, enc_x(31, 3, 4, 5, 747, true)),
            "mullwo. IL: " << llil_text_one(arch, enc_x(31, 3, 4, 5, 747, true)));
  CHECK_MSG(lifts_without_unimpl(arch, enc_x(31, 3, 4, 5, 1003, true)),
            "divwo. IL: " << llil_text_one(arch, enc_x(31, 3, 4, 5, 1003, true)));
  CHECK_MSG(lifts_without_unimpl(arch, enc_x(31, 3, 4, 5, 971, true)),
            "divwuo. IL: " << llil_text_one(arch, enc_x(31, 3, 4, 5, 971, true)));

  // 10. mcrfs with unmodeled crfS != 0 emits undefined cleanly (not Const(0, 0)).
  const uint32_t mcrfs_c2 = (63u << 26) | (1u << 23) | (2u << 18) | (64u << 1);
  CHECK(lifts_without_unimpl(arch, mcrfs_c2));
  CHECK_MSG(llil_text_one(arch, mcrfs_c2).find("undefined") != std::string::npos,
            "mcrfs cr1, cr2 IL: " << llil_text_one(arch, mcrfs_c2));

  // Additional decoder & lifting checks:
  // 11. eciwx / ecowx preserve exact rD/rS, rA, rB operand order (not swapped!).
  const std::string eciwx_txt = disasm_one(arch, enc_x(31, 3, 4, 5, 310));
  const std::string ecowx_txt = disasm_one(arch, enc_x(31, 3, 4, 5, 438));
  CHECK_MSG(eciwx_txt.find("r3, r4, r5") != std::string::npos, "eciwx disasm: " << eciwx_txt);
  CHECK_MSG(ecowx_txt.find("r3, r4, r5") != std::string::npos, "ecowx disasm: " << ecowx_txt);

  // 12. Unconditional bc (`bcl 20, 31, $+4` = 0x429F0005) must NOT mis-disassemble as bdnz!
  const std::string bcl_txt = disasm_one(arch, 0x429F0005u);
  CHECK_MSG(bcl_txt.find("bcl") != std::string::npos && bcl_txt.find("bdnz") == std::string::npos,
            "bcl 20, 31 disasm: " << bcl_txt);

  // 13. lswi r3, 0, 32 (rA==0, NB==0 -> 32 bytes) disassembles accurately!
  const std::string lswi_txt = disasm_one(arch, enc_x(31, 3, 0, 0, 597));
  CHECK_MSG(lswi_txt.find("r3, 0, 0x20") != std::string::npos || lswi_txt.find("r3, 0, 32") != std::string::npos,
            "lswi disasm: " << lswi_txt);

  // 14. extsb. / extsh. (Rc=1) emit cr0_s flag write on SetRegister!
  CHECK_MSG(llil_text_one(arch, enc_x(31, 4, 3, 0, 954, true)).find("cr0_s") != std::string::npos,
            "extsb. IL: " << llil_text_one(arch, enc_x(31, 4, 3, 0, 954, true)));
  CHECK_MSG(llil_text_one(arch, enc_x(31, 4, 3, 0, 922, true)).find("cr0_s") != std::string::npos,
            "extsh. IL: " << llil_text_one(arch, enc_x(31, 4, 3, 0, 922, true)));

  // 15. nego. / addeo. / subfzeo. emit overflow flag-write types and lift FLAG_XER_OV without LLIL_UNIMPL!
  for (const uint32_t w :
       {enc_x(31, 3, 4, 0, 616, true), enc_x(31, 3, 4, 5, 650, true), enc_x(31, 3, 4, 0, 712, true)}) {
    const std::string il = llil_text_one(arch, w);
    CHECK_MSG(il.find("unimplemented") == std::string::npos && il.find("_ov") != std::string::npos,
              "overflow op IL: " << il);
  }
  {
    Ref<LowLevelILFunction> fil = new LowLevelILFunction(arch);
    BNRegisterOrConstant neg_ops[1]{};
    neg_ops[0].constant = false;
    neg_ops[0].reg = wii::ppc::REG_R4;
    const ExprId neg_ov =
        arch->GetFlagWriteLowLevelIL(LLIL_NEG, 4, wii::ppc::FW_CR0_S_OV, wii::ppc::FLAG_XER_OV, neg_ops, 1, *fil);
    CHECK(fil->GetExpr(neg_ov).operation != LLIL_UNIMPL);
    BNRegisterOrConstant adc_ops[3]{};
    adc_ops[0].reg = wii::ppc::REG_R4;
    adc_ops[1].reg = wii::ppc::REG_R5;
    adc_ops[2].reg = wii::ppc::FLAG_XER_CA;
    const ExprId adc_ov =
        arch->GetFlagWriteLowLevelIL(LLIL_ADC, 4, wii::ppc::FW_CR0_S_OV_CA, wii::ppc::FLAG_XER_OV, adc_ops, 3, *fil);
    CHECK(fil->GetExpr(adc_ov).operation != LLIL_UNIMPL);
  }

  // 16. Strict 750CL rejects POWER4+ lwsync (0x7C2004AC) & mfocrf (0x7C700026) and reserved lwarx EH=1 / mftb bad TBR!
  for (const uint32_t bad_w :
       {0x7C2004ACu, 0x7C700026u, enc_x(31, 3, 4, 5, 20, true), (31u << 26) | (3u << 21) | (1u << 16) | (371u << 1)}) {
    CHECK_MSG(disasm_one(arch, bad_w) == "<INVALID>", "non-750CL word accepted: " << wii::hex_u32(bad_w));
  }

  // 17. ELF relocation handler uses exact SVR4 IDs (R_PPC_REL16=249, LO=250, HI=251, HA=252, EMB_SDA2REL=108; NOT 102)!
  auto rh = arch->GetRelocationHandler("ELF");
  REQUIRE(rh != nullptr);
  Ref<BinaryView> dummy_bv = new BinaryData(new FileMetadata(), DataBuffer(16));
  std::vector<BNRelocationInfo> rinfos(6);
  const uint64_t rtypes[6] = {249, 250, 251, 252, 108, 102};
  for (size_t i = 0; i < 6; ++i) {
    rinfos[i] = BNRelocationInfo{};
    rinfos[i].nativeType = rtypes[i];
  }
  REQUIRE(rh->GetRelocationInfo(dummy_bv, arch, rinfos));
  for (size_t i = 0; i < 5; ++i) {
    CHECK_MSG(rinfos[i].type != UnhandledRelocation && rinfos[i].size == 2,
              "reloc " << rtypes[i] << " type=" << rinfos[i].type << " size=" << rinfos[i].size);
  }
  CHECK(rinfos[5].type == UnhandledRelocation);  // 102 is R_PPC_EMB_NADDR16, not SDA2REL!

  // 18. Non-linking conditional branch to addr+4 stays in-block (no mid-block jump).
  const uint32_t bne_next = (16u << 26) | (4u << 21) | (2u << 16) | 4u;  // bne $+4
  const std::string bne_next_il = llil_text_one(arch, bne_next);
  CHECK_MSG(bne_next_il.find("jump(") == std::string::npos && bne_next_il.find("nop") != std::string::npos,
            "bne $+4 IL: " << bne_next_il);
  const uint32_t bdnz_next = (16u << 26) | (16u << 21) | (0u << 16) | 4u;  // bdnz $+4
  const std::string bdnz_next_il = llil_text_one(arch, bdnz_next);
  CHECK_MSG(bdnz_next_il.find("jump(") == std::string::npos && bdnz_next_il.find("ctr =") != std::string::npos,
            "bdnz $+4 IL: " << bdnz_next_il);

  // 19. Strict 750CL reserved-field rejections: mtfsfi W=1, sync L=3, dcbf L=2, dcbt TH=1, sc LEV=1, bcctr/bclr BH!=0.
  for (const uint32_t bad_w : {
           (63u << 26) | (1u << 16) | (134u << 1),                            // mtfsfi W=1
           (31u << 26) | (3u << 21) | (598u << 1),                            // sync L=3
           (31u << 26) | (2u << 21) | (3u << 16) | (4u << 11) | (86u << 1),   // dcbf L=2
           (31u << 26) | (1u << 21) | (3u << 16) | (4u << 11) | (278u << 1),  // dcbt TH=1
           (17u << 26) | (1u << 5) | 2u,                                      // sc LEV=1
           (19u << 26) | (20u << 21) | (1u << 11) | (528u << 1),              // bcctr BH=1
           (19u << 26) | (20u << 21) | (1u << 11) | (16u << 1),               // bclr BH=1
       }) {
    CHECK_MSG(disasm_one(arch, bad_w) == "<INVALID>", "reserved 750CL word accepted: " << wii::hex_u32(bad_w));
  }

  // 20. 750CL PEM32 `y`-bit branch prediction hints (bo & 1: forward '+', backward '-' for BCx; '+' for BCLRx/BCCTRx).
  const std::string fwd_y = disasm_one(arch, (16u << 26) | (5u << 21) | (2u << 16) | 8u);
  const std::string bwd_y = disasm_one(arch, (16u << 26) | (5u << 21) | (2u << 16) | 0xFFF8u);
  const std::string lr_y = disasm_one(arch, (19u << 26) | (5u << 21) | (2u << 16) | (16u << 1));
  const std::string ctr_y = disasm_one(arch, (19u << 26) | (5u << 21) | (2u << 16) | (528u << 1));
  CHECK_MSG(fwd_y.find("bne+") != std::string::npos, "forward y=1 disasm: " << fwd_y);
  CHECK_MSG(bwd_y.find("bne-") != std::string::npos, "backward y=1 disasm: " << bwd_y);
  CHECK_MSG(lr_y.find("bnelr+") != std::string::npos, "bclr y=1 disasm: " << lr_y);
  CHECK_MSG(ctr_y.find("bnectr+") != std::string::npos, "bcctr y=1 disasm: " << ctr_y);
}
