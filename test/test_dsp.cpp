#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "dsp/architecture.hpp"
#include "dsp/decode.hpp"
#include "dsp/platform.hpp"
#include "dsp/registers.hpp"
#include "highlevelilinstruction.h"
#include "test_harness.hpp"
#include "util.hpp"

using namespace BinaryNinja;
using namespace wii::dsp;

namespace {

DspInsn dec1(uint16_t w0, uint16_t w1 = 0x1234) {
  uint8_t b[4];
  wii::wr_u16_be(b, w0);
  wii::wr_u16_be(b + 2, w1);
  DspInsn out;
  decode_dsp(b, 4, out);
  return out;
}

std::string render_hlil(Function* fn) {
  if (!fn) return {};
  auto hlil = fn->GetHighLevelIL();
  if (!hlil) return {};
  std::string out;
  for (const auto& line : hlil->GetExprText(hlil->GetRootExpr().exprIndex)) {
    for (const auto& tok : line.tokens) out += tok.text;
    out.push_back('\n');
  }
  return out;
}

}  // namespace

TEST_CASE("gc-dsp decoder: exhaustive 65536-opcode sweep & Dolphin/Ghidra silicon bug fixes") {
  // Sweep ALL 65,536 possible 16-bit opcode words to verify zero crashes & valid formatting.
  uint32_t valid_count = 0;
  for (uint32_t w = 0; w <= 0xFFFFu; ++w) {
    const DspInsn insn = dec1(static_cast<uint16_t>(w), 0x8078);
    if (insn.valid) {
      ++valid_count;
      CHECK(!format_dsp_insn(insn).empty());
    }
  }
  CHECK_MSG(valid_count > 55000u, "expected >55000 valid 16-bit DSP opcodes, got " << valid_count);

  // Fix 1: CLRL uses bit 8 (0x0100) for $ac0.l vs $ac1.l (Dolphin DSPTables had buggy 0x0800!).
  const auto clrl0 = dec1(0xFC00u);
  const auto clrl1 = dec1(0xFD00u);
  CHECK(clrl0.main_op == DspMainOp::CLRL && clrl0.dst_reg == DSP_REG_AC0_L);
  CHECK(clrl1.main_op == DspMainOp::CLRL && clrl1.dst_reg == DSP_REG_AC1_L);

  // Fix 2: MADDC/MSUBC use $ax0.h / $ax1.h (0x1A + bit8), NOT $ax1.l!
  const auto maddc0 = dec1(0xE800u);
  const auto maddc1 = dec1(0xE900u);
  const auto msubc1 = dec1(0xEF00u);
  CHECK(maddc0.main_op == DspMainOp::MADDC && maddc0.dst_reg == DSP_REG_AC0_M && maddc0.src_reg == DSP_REG_AX0_H);
  CHECK(maddc1.main_op == DspMainOp::MADDC && maddc1.dst_reg == DSP_REG_AC0_M && maddc1.src_reg == DSP_REG_AX1_H);
  CHECK(msubc1.main_op == DspMainOp::MSUBC && msubc1.dst_reg == DSP_REG_AC1_M && msubc1.src_reg == DSP_REG_AX1_H);

  // Fix 3: ADDPAXZ has $acD = bit 8 (0x0100), $axS = bit 9 (0x0200)!
  const auto addpaxz_10 = dec1(0xF900u);  // ac1, ax0
  const auto addpaxz_01 = dec1(0xFA00u);  // ac0, ax1
  CHECK(addpaxz_10.main_op == DspMainOp::ADDPAXZ && addpaxz_10.dst_reg == DSP_REG_AC1 &&
        addpaxz_10.src_reg == DSP_REG_AX0);
  CHECK(addpaxz_01.main_op == DspMainOp::ADDPAXZ && addpaxz_01.dst_reg == DSP_REG_AC0 &&
        addpaxz_01.src_reg == DSP_REG_AX1);

  // Fix 4: 'LDAX* ((ext & 0xC3) == 0xC3) MUST match before 'LD* ((ext & 0xC0) == 0xC0)!
  const auto ldax = dec1(0x80C3u);  // nx : 'ldax $ax0, @$ar0
  const auto ld = dec1(0x80C0u);    // nx : 'ld $ax0.l, $ax1.l, @$ar0
  CHECK(ldax.has_ext && ldax.ext_op == DspExtOp::LDAX && ldax.ext_r0 == DSP_REG_AX0);
  CHECK(ld.has_ext && ld.ext_op == DspExtOp::LD && ld.ext_r0 == DSP_REG_AX0_L && ld.ext_r1 == DSP_REG_AX1_L);

  // Fix 5: Parallel swap `0x6013`: movr $ac0, $ax0.l : 'mv $ax0.l, $ac0.m
  const auto swap = dec1(0x6013u);
  CHECK(swap.main_op == DspMainOp::MOVR && swap.dst_reg == DSP_REG_AC0 && swap.src_reg == DSP_REG_AX0_L);
  CHECK(swap.has_ext && swap.ext_op == DspExtOp::MV && swap.ext_r0 == DSP_REG_AX0_L && swap.ext_r1 == DSP_REG_AC1_M);
  // Check exact `movr $ac0, $ax0.l : 'mv $ax0.l, $ac0.m` = 0x6012!
  const auto swap_ac0 = dec1(0x6012u);
  CHECK(swap_ac0.has_ext && swap_ac0.ext_op == DspExtOp::MV && swap_ac0.ext_r0 == DSP_REG_AX0_L &&
        swap_ac0.ext_r1 == DSP_REG_AC0_M);

  // Fix 6: 0x3xxx uses 7-bit ext mask (bit 7 is main op selector, NOT 'ls/'sl!)
  const auto not_op = dec1(0x3284u);  // not $ac0.m : 'dr $ar0 (ext = 0x04, NOT 0x84!)
  CHECK(not_op.main_op == DspMainOp::NOT && not_op.has_ext && not_op.ext_op == DspExtOp::DR);

  // Fix 7: LSR/ASR shift right by `64 - imm6`
  const auto lsr4 = dec1(0x1440u | 60u);  // 64 - 60 = 4 -> lsr $ac0, #-4
  CHECK(format_dsp_insn(lsr4).find("#-4") != std::string::npos);

  // Fix 8: SI sign-extends 8-bit address ignoring $CR (0xFC -> 0xFFFC = DMBH!)
  const auto si_mbox = dec1(0x16FCu, 0xCAFEu);
  CHECK(format_dsp_insn(si_mbox).find("@0xfffc") != std::string::npos);
}

TEST_CASE("gc-dsp circular addressing matches Dolphin hardware silicon formulas") {
  // Power-of-two ring buffer (wr = 3 -> 4-word ring)
  CHECK(dsp_circ_inc(0x0100, 3) == 0x0101);
  CHECK(dsp_circ_inc(0x0103, 3) == 0x0100);
  CHECK(dsp_circ_dec(0x0100, 3) == 0x0103);
  CHECK(dsp_circ_dec(0x0102, 3) == 0x0101);

  // Non-power-of-two ring buffer (wr = 5 -> Macronix hardware wraps at 8-word boundary 0x107 -> 0x102!)
  CHECK(dsp_circ_inc(0x0105, 5) == 0x0106);
  CHECK(dsp_circ_inc(0x0107, 5) == 0x0102);
  CHECK(dsp_circ_dec(0x0100, 5) == 0x0105);

  // Linear pointer (wr = 0xFFFF -> ordinary 16-bit wrap)
  CHECK(dsp_circ_inc(0xFFFF, 0xFFFF) == 0x0000);
  CHECK(dsp_circ_dec(0x0000, 0xFFFF) == 0xFFFF);
  CHECK(dsp_circ_add(0x0100, 0xFFFF, -1) == 0x00FF);
  CHECK(dsp_circ_sub(0x0100, 0xFFFF, -0x8000) == 0x8100);

  // Edge case wr = 0 (stays in 2-word / 1-word wrap)
  CHECK(dsp_circ_inc(0x0000, 0) == 0x0001);
  CHECK(dsp_circ_add(0x0100, 3, 2) == 0x0102);
  CHECK(dsp_circ_add(0x0102, 3, 3) == 0x0101);
  CHECK(dsp_circ_add(0x0101, 3, -2) == 0x0103);
}

TEST_CASE("GCDSP container loader & gc-dsp end-to-end lifting: BLOOPI loop, IFcc, parallel swap, IFX/IROM") {
  // Build a GCDSP v1 container with:
  //   word 0x0000..0x000F: 8-vector table (vec 0 -> jmp 0x0010, rest rti; nop)
  //   word 0x0010: set40; m2
  //   word 0x0012: lri $ar0, 0x0000; lri $wr0, 0xFFFF
  //   word 0x0016: clr $ac0
  //   word 0x0017: bloopi #8, 0x001A  (body = 0x0019..0x001A!)
  //   word 0x0019: lrri $ax0.l, @$ar0
  //   word 0x001A: addr $ac0, $ax0.l
  //   word 0x001B: movr $ac1, $ax0.l : 'mv $ax0.l, $ac0.m  (parallel swap!)
  //   word 0x001C: sr @0xFFFC, $ac0.m  (write DMBH!)
  //   word 0x001E: call 0x8078         (call irom_wait_for_cpu_mbox!)
  //   word 0x0020: tst $ac0; ifnz; inc $ac0; ret
  std::vector<uint16_t> words(0x40, 0);
  // Vector table
  words[0] = 0x029Fu;
  words[1] = 0x0010u;  // jmp 0x0010
  for (size_t v = 1; v < 8; ++v) {
    words[v * 2] = 0x02FFu;  // rti
    words[v * 2 + 1] = 0x0000u;
  }
  size_t p = 0x10;
  words[p++] = 0x8F00u;  // set40
  words[p++] = 0x8A00u;  // m2
  words[p++] = 0x0080u;
  words[p++] = 0x0000u;  // lri $ar0, 0x0000
  words[p++] = 0x0088u;
  words[p++] = 0xFFFFu;  // lri $wr0, 0xFFFF
  words[p++] = 0x8100u;  // clr $ac0
  words[p++] = 0x1108u;
  words[p++] = 0x001Au;  // bloopi #8, 0x001A
  words[p++] = 0x1918u;  // lrri $ax0.l, @$ar0
  words[p++] = 0x4000u;  // addr $ac0, $ax0.l
  words[p++] = 0x6112u;  // movr $ac1, $ax0.l : 'mv $ax0.l, $ac0.m
  words[p++] = 0x00FEu;
  words[p++] = 0xFFFCu;  // sr @0xFFFC, $ac0.m (DMBH)
  words[p++] = 0x02BFu;
  words[p++] = 0x8078u;  // call 0x8078 (irom_wait_for_cpu_mbox)
  words[p++] = 0xB100u;  // tst $ac0
  words[p++] = 0x0274u;  // ifnz
  words[p++] = 0x7600u;  // inc $ac0
  words[p++] = 0x02DFu;  // ret

  const uint32_t iram_bytes = static_cast<uint32_t>(words.size() * 2);
  std::vector<uint8_t> container(32 + iram_bytes, 0);
  std::memcpy(container.data(), "GCDSP\0\0\0", 8);
  wii::wr_u32_be(container.data() + 0x08, 1);
  wii::wr_u32_be(container.data() + 0x10, iram_bytes);
  wii::wr_u32_be(container.data() + 0x14, 0);
  wii::wr_u32_be(container.data() + 0x18, 0);
  wii::wr_u32_be(container.data() + 0x1C, 0x0010u);  // entry_word = 0x0010
  for (size_t i = 0; i < words.size(); ++i) {
    wii::wr_u16_be(container.data() + 32 + i * 2, words[i]);
  }

  Ref<BinaryData> raw = new BinaryData(new FileMetadata(), DataBuffer(container.data(), container.size()));
  auto vt = BinaryViewType::GetByName("GC/Wii DSP Microcode");
  REQUIRE(vt != nullptr);
  CHECK(vt->IsTypeValidForData(raw));

  Ref<BinaryView> bv = vt->Create(raw);
  REQUIRE(bv != nullptr && bv->Init());
  bv->UpdateAnalysisAndWait();

  auto plat = bv->GetDefaultPlatform();
  REQUIRE(plat != nullptr && plat->GetName() == "gc-dsp");
  CHECK(bv->GetEntryPoint() == imem_word_to_va(0x0010u));

  // Verify IFX DMBH, ACIN (0xFFDF), AMDM (0xFFEF) & IROM wait_for_cpu_mbox symbols exist!
  auto dmbh = bv->GetSymbolByAddress(dmem_word_to_va(0xFFFCu));
  REQUIRE(dmbh != nullptr);
  CHECK(dmbh->GetShortName() == "DMBH");
  auto acin = bv->GetSymbolByAddress(dmem_word_to_va(0xFFDFu));
  REQUIRE(acin != nullptr);
  CHECK(acin->GetShortName() == "ACIN");
  auto amdm = bv->GetSymbolByAddress(dmem_word_to_va(0xFFEFu));
  REQUIRE(amdm != nullptr);
  CHECK(amdm->GetShortName() == "AMDM");
  auto irom = bv->GetSymbolByAddress(imem_word_to_va(0x8078u));
  REQUIRE(irom != nullptr);
  CHECK(irom->GetShortName() == "irom_wait_for_cpu_mbox");

  // IFcc followed by a 2-word (4-byte) instruction must set FalseBranch to addr+6
  // even when GetInstructionInfo is called with maxLen == 4.
  auto dsp_arch = Architecture::GetByName(kDspArchName);
  REQUIRE(dsp_arch != nullptr);
  uint8_t if_lri[4];
  wii::wr_u16_be(if_lri + 0, 0x0274u);  // ifnz (2 bytes)
  wii::wr_u16_be(if_lri + 2, 0x0080u);  // lri $ar0, <imm16> (4 bytes — word0 only!)
  InstructionInfo if_ii;
  REQUIRE(dsp_arch->GetInstructionInfo(if_lri, 0x0040u, 4, if_ii));
  REQUIRE(if_ii.branchCount == 2);
  CHECK(if_ii.branchTarget[0] == 0x0042u);
  CHECK(if_ii.branchTarget[1] == 0x0046u);

  // DSP_FLAG_LZ is bit 6.
  CHECK(DSP_FLAG_LZ == 6u);

  // Verify entry function decompiled cleanly with hardware loop (`while`/`do`), DMBH write, and IROM call!
  auto fn = bv->GetAnalysisFunction(plat, imem_word_to_va(0x0010u));
  REQUIRE(fn != nullptr);
  const std::string hlil = render_hlil(fn);
  CHECK_MSG(hlil.find("DMBH") != std::string::npos, "DSP HLIL missing DMBH:\n" << hlil);
  CHECK_MSG(hlil.find("irom_wait_for_cpu_mbox") != std::string::npos, "DSP HLIL missing irom_wait_for_cpu_mbox:\n"
                                                                          << hlil);
  CHECK_MSG(hlil.find("while") != std::string::npos || hlil.find("do") != std::string::npos ||
                hlil.find("for") != std::string::npos,
            "DSP HLIL did not recover BLOOPI hardware loop:\n"
                << hlil);

  // Verify .bndb save & reopen resilience (FunctionArchContext is NOT persisted in .bndb ->
  // DspArchitecture::LiftFunction MUST lazily rebuild DspFnCtx on reopen!).
  const auto bndb_path = std::filesystem::temp_directory_path() / "wii_platform_test_dsp.bndb";
  std::filesystem::remove(bndb_path);
  REQUIRE(bv->CreateDatabase(bndb_path.string()));
  bv->GetFile()->Close();
  bv = nullptr;

  Ref<BinaryView> reopened = Load(bndb_path.string(), true);
  REQUIRE(reopened != nullptr);
  auto fn2 = reopened->GetAnalysisFunction(reopened->GetDefaultPlatform(), imem_word_to_va(0x0010u));
  REQUIRE(fn2 != nullptr);
  const std::string hlil2 = render_hlil(fn2);
  CHECK_MSG(hlil2.find("DMBH") != std::string::npos &&
                (hlil2.find("while") != std::string::npos || hlil2.find("do") != std::string::npos ||
                 hlil2.find("for") != std::string::npos),
            "Reopened .bndb DSP HLIL degraded:\n"
                << hlil2);
  reopened->GetFile()->Close();
  std::filesystem::remove(bndb_path);
}

TEST_CASE("gc-dsp semantics: nested loops, CLRP tuple, ALU flags, 'ls order, modal dataflow, partial DRAM") {
  auto dsp_arch = Architecture::GetByName(kDspArchName);
  REQUIRE(dsp_arch != nullptr);

  auto llil_one = [&](uint16_t w0, uint16_t w1 = 0) -> std::string {
    uint8_t b[4];
    wii::wr_u16_be(b, w0);
    wii::wr_u16_be(b + 2, w1);
    Ref<LowLevelILFunction> il = new LowLevelILFunction(dsp_arch);
    size_t len = 4;
    if (!dsp_arch->GetInstructionLowLevelIL(b, 0x0020u, len, *il)) return "<FAIL>";
    il->Finalize();
    std::string out;
    for (size_t i = 0; i < il->GetInstructionCount(); ++i) {
      std::vector<InstructionTextToken> toks;
      il->GetInstructionText(nullptr, dsp_arch, i, toks);
      for (const auto& t : toks) out += t.text;
      out.push_back('\n');
    }
    return out;
  };

  // 1. JRcc disassembly distinguishes unconditional `jmpr` (cond=0xF) from conditional `jrnz` (0x4) & `jrz` (0x5).
  CHECK(format_dsp_insn(dec1(0x170Fu)) == "jmpr $ar0");
  CHECK(format_dsp_insn(dec1(0x1704u)) == "jrnz $ar0");
  CHECK(format_dsp_insn(dec1(0x1705u)) == "jrz $ar0");

  // 2. CLRP writes hardware magic tuple (0x0000, 0xFFF0, 0xFF, 0x0010) as full 8-byte $prod + $prod.m2!
  const std::string clrp_il = llil_one(0x8400u);
  CHECK_MSG(clrp_il.find("0xfffff00000") != std::string::npos && clrp_il.find("0x10") != std::string::npos,
            "CLRP IL missing hardware magic tuple:\n"
                << clrp_il);

  // 3. MULAC, MOVNP, ADDPAXZ all emit SR flag writes (carry/overflow/zero/sign modeled)!
  CHECK_MSG(llil_one(0x9400u).find("flag:c") != std::string::npos, "MULAC missing flag:c:\n" << llil_one(0x9400u));
  CHECK_MSG(llil_one(0x7E00u).find("flag:o") != std::string::npos, "MOVNP missing flag:o:\n" << llil_one(0x7E00u));
  CHECK_MSG(llil_one(0xF800u).find("flag:c") != std::string::npos, "ADDPAXZ missing flag:c:\n" << llil_one(0xF800u));

  // 4. Parallel `'ls` stores MEM[$ar3] BEFORE loading MEM[$ar0] (when $ar0 == $ar3, load sees stored value)!
  const std::string ls_il = llil_one(0x8080u);  // nx : 'ls $ax0.l, $ac0.m
  const size_t pos_store = ls_il.find("].w = ");
  const size_t pos_load = ls_il.find("$ax0.l = [");
  CHECK_MSG(pos_store != std::string::npos && pos_load != std::string::npos && pos_store < pos_load,
            "'ls must store to $ar3 before loading from $ar0:\n"
                << ls_il);

  // 5. Nested hardware loops sharing the same body_last_va + partial DRAM (0x100 -> full 0x2000 mapped) +
  //    IFcc-guarded `$wr0` invalidation (modal dataflow must NOT assume linear `$wr0 == 0xFFFF`)!
  std::vector<uint16_t> words(0x40, 0);
  words[0] = 0x029Fu;
  words[1] = 0x0010u;  // jmp 0x0010
  for (size_t v = 1; v < 8; ++v) {
    words[v * 2] = 0x02FFu;
    words[v * 2 + 1] = 0x0000u;
  }
  size_t p = 0x10;
  words[p++] = 0x0088u;
  words[p++] = 0xFFFFu;  // lri $wr0, 0xFFFF
  words[p++] = 0xB100u;  // tst $ac0
  words[p++] = 0x0274u;  // ifnz
  words[p++] = 0x0088u;
  words[p++] = 0x0007u;  // lri $wr0, 0x0007 (conditional!)
  // Now $wr0 is unknown (join of 0xFFFF and 0x0007) -> lrri $ax0.l, @$ar0 MUST emit __dsp_circ_inc!
  words[p++] = 0x1918u;  // lrri $ax0.l, @$ar0
  // Nested BLOOPI loops BOTH ending at body_last = p + 4!
  const uint16_t end_word = static_cast<uint16_t>(p + 4);
  words[p++] = 0x1102u;
  words[p++] = end_word;  // outer bloopi #2, end_word
  words[p++] = 0x1103u;
  words[p++] = end_word;  // inner bloopi #3, end_word
  words[p++] = 0x7600u;   // body @ end_word: inc $ac0
  words[p++] = 0x02DFu;   // ret

  const uint32_t iram_bytes = static_cast<uint32_t>(words.size() * 2);
  const uint32_t partial_dram = 0x100u;
  std::vector<uint8_t> container(32 + iram_bytes + partial_dram, 0);
  std::memcpy(container.data(), "GCDSP\0\0\0", 8);
  wii::wr_u32_be(container.data() + 0x08, 1);
  wii::wr_u32_be(container.data() + 0x10, iram_bytes);
  wii::wr_u32_be(container.data() + 0x14, partial_dram);
  wii::wr_u32_be(container.data() + 0x1C, 0x0010u);
  for (size_t i = 0; i < words.size(); ++i) {
    wii::wr_u16_be(container.data() + 32 + i * 2, words[i]);
  }

  Ref<BinaryData> raw = new BinaryData(new FileMetadata(), DataBuffer(container.data(), container.size()));
  auto vt = BinaryViewType::GetByName("GC/Wii DSP Microcode");
  REQUIRE(vt != nullptr);
  Ref<BinaryView> bv = vt->Create(raw);
  REQUIRE(bv != nullptr && bv->Init());
  bv->UpdateAnalysisAndWait();

  // Partial DRAM (0x100 file bytes) MUST still map the full 0x2000-byte hardware DRAM window
  // (BN splits partially file-backed segments into file-backed head + zero-filled tail).
  auto dram_seg = bv->GetSegmentAt(dmem_word_to_va(0x0000u));
  auto dram_tail_seg = bv->GetSegmentAt(dmem_word_to_va(0x0FFFu));
  REQUIRE(dram_seg != nullptr && dram_tail_seg != nullptr);
  CHECK_MSG(dram_tail_seg->GetEnd() - dram_seg->GetStart() == 0x2000u,
            "DRAM span=" << (dram_tail_seg->GetEnd() - dram_seg->GetStart()));
  // COEF (0x1000..0x1FFF words -> 0x2000 bytes split into COEF + COEF_MIRROR)
  auto coef_sec = bv->GetSectionByName("COEF");
  auto coef_mir = bv->GetSectionByName("COEF_MIRROR");
  REQUIRE(coef_sec != nullptr && coef_mir != nullptr);
  CHECK(coef_sec->GetLength() == 0x1000u);
  CHECK(coef_mir->GetLength() == 0x1000u);

  auto fn = bv->GetAnalysisFunction(bv->GetDefaultPlatform(), imem_word_to_va(0x0010u));
  REQUIRE(fn != nullptr);
  const std::string hlil = render_hlil(fn);
  CHECK_MSG(hlil.find("__dsp_circ_inc") != std::string::npos,
            "IFcc-guarded $wr0 failed to invalidate modal linear assumption:\n"
                << hlil);
  CHECK_MSG(hlil.find("while") != std::string::npos || hlil.find("do") != std::string::npos ||
                hlil.find("for") != std::string::npos,
            "Nested BLOOPI sharing body_last_va failed to recover loop:\n"
                << hlil);

  // Additional DSP semantics & container checks:
  // 6. Parallel `'sl` stores MEM[$ar0] BEFORE loading MEM[$ar3] (matches Dolphin DSPIntExtOps)!
  const std::string sl_il = llil_one(0x8082u);  // nx : 'sl $ac0.m, $ax0.l
  const size_t sl_store = sl_il.find("].w = ");
  const size_t sl_load = sl_il.find("$ax0.l = [");
  CHECK_MSG(sl_store != std::string::npos && sl_load != std::string::npos && sl_store < sl_load,
            "'sl must store to $ar0 before loading from $ar3:\n"
                << sl_il);

  // 7. write_reg16($sr, ...) masks bit 8 (& 0xfeff) and syncs ALL condition flags (c/o/z/s/as/tt/lz)!
  const std::string sr_il = llil_one(0x0093u, 0xFFFFu);  // lri $sr, #0xFFFF
  CHECK_MSG(sr_il.find("0xfeff") != std::string::npos && sr_il.find("flag:c") != std::string::npos &&
                sr_il.find("flag:o") != std::string::npos && sr_il.find("flag:z") != std::string::npos &&
                sr_il.find("flag:s") != std::string::npos,
            "lri $sr missing bit-8 mask or condition flag sync:\n"
                << sr_il);

  // 8. Link register == DSP_REG_ST0; DSP_REG_PROD_M2 caller-saved; DSP_REG_ST0 implicitly defined!
  CHECK(dsp_arch->GetLinkRegister() == DSP_REG_ST0);
  auto dsp_cc = dsp_arch->GetDefaultCallingConvention();
  REQUIRE(dsp_cc != nullptr);
  const auto cs = dsp_cc->GetCallerSavedRegisters();
  const auto imp = dsp_cc->GetImplicitlyDefinedRegisters();
  CHECK(std::find(cs.begin(), cs.end(), DSP_REG_PROD_M2) != cs.end());
  CHECK(std::find(imp.begin(), imp.end(), DSP_REG_ST0) != imp.end());

  // 9. Dynamic LOOP $ar0 emits TrueBranch(body) + FalseBranch(after) for zero-count skip!
  uint8_t loop_dyn[4];
  wii::wr_u16_be(loop_dyn + 0, 0x0040u);  // loop $ar0
  wii::wr_u16_be(loop_dyn + 2, 0x7600u);  // inc $ac0 (2 bytes)
  InstructionInfo ld_ii;
  REQUIRE(dsp_arch->GetInstructionInfo(loop_dyn, 0x0020u, 4, ld_ii));
  REQUIRE(ld_ii.branchCount == 2);
  CHECK(ld_ii.branchType[0] == TrueBranch && ld_ii.branchTarget[0] == 0x0022u);
  CHECK(ld_ii.branchType[1] == FalseBranch && ld_ii.branchTarget[1] == 0x0024u);

  // 10. GCDSP loader handles small (<32B) IRAM safely without OOB and rejects out-of-range entry_word!
  std::vector<uint8_t> tiny_dsp(32 + 4, 0);
  std::memcpy(tiny_dsp.data(), "GCDSP\0\0\0", 8);
  wii::wr_u32_be(tiny_dsp.data() + 0x08, 1);
  wii::wr_u32_be(tiny_dsp.data() + 0x10, 4);  // 4-byte IRAM (< 32B!)
  wii::wr_u16_be(tiny_dsp.data() + 32, 0x02DFu);
  Ref<BinaryData> raw_tiny = new BinaryData(new FileMetadata(), DataBuffer(tiny_dsp.data(), tiny_dsp.size()));
  CHECK(vt->IsTypeValidForData(raw_tiny));
  Ref<BinaryView> tiny_bv = vt->Create(raw_tiny);
  REQUIRE(tiny_bv != nullptr && tiny_bv->Init());

  wii::wr_u32_be(tiny_dsp.data() + 0x1C, 0x0010u);  // entry_word outside 2-word IRAM!
  Ref<BinaryData> raw_bad_entry = new BinaryData(new FileMetadata(), DataBuffer(tiny_dsp.data(), tiny_dsp.size()));
  CHECK(!vt->IsTypeValidForData(raw_bad_entry));

  // 11. Inter-procedural modal workflow (`analysis.wii.dspModal`): two-phase optimistic solving,
  //     out-of-order callees, multi-entry fallthrough chains, IRQ non-pollution, IROM helper modal
  //     preservation, instruction-level CFG dataflow, conditional Jcc at loop tail, LOOPI #0 skip,
  //     sext40/sat16 cleanup, and .bndb persistence!
  {
    std::vector<uint16_t> mw(0xA0, 0);
    // Vector table: vec 0 -> jmp 0x0010, vec 1..7 -> rti (must NOT pollute indirect_exit!)
    mw[0] = 0x029Fu;
    mw[1] = 0x0010u;
    for (size_t v = 1; v < 8; ++v) {
      mw[v * 2] = 0x02FFu;
      mw[v * 2 + 1] = 0x0000u;
    }

    // Reset entry @ word 0x10: sets SET16, M0, CLR15, $wr0..3 = 0xFFFF, $cr = 0xFF, calls helper_fallthru (0x60)
    // and irom_card_unlock (0x8644) BEFORE calling helper_clean (0x30), helper_cr04 (0x40), helper_loop_tail (0x50).
    size_t q = 0x10;
    mw[q++] = 0x8E00u;  // set16
    mw[q++] = 0x8B00u;  // m0
    mw[q++] = 0x8C00u;  // clr15
    mw[q++] = 0x0088u;
    mw[q++] = 0xFFFFu;  // lri $wr0, 0xFFFF
    mw[q++] = 0x0089u;
    mw[q++] = 0xFFFFu;  // lri $wr1, 0xFFFF
    mw[q++] = 0x008Au;
    mw[q++] = 0xFFFFu;  // lri $wr2, 0xFFFF
    mw[q++] = 0x008Bu;
    mw[q++] = 0xFFFFu;  // lri $wr3, 0xFFFF
    mw[q++] = 0x0092u;
    mw[q++] = 0x00FFu;  // lri $cr, 0x00FF
    mw[q++] = 0x02BFu;
    mw[q++] = 0x0060u;  // call helper_fallthru (0x60 -> falls through into 0x62!)
    mw[q++] = 0x02BFu;
    mw[q++] = 0x8644u;  // call irom_card_unlock (preserves SR/$cr/$wr!)
    mw[q++] = 0x02BFu;
    mw[q++] = 0x0030u;  // call helper_clean (0x30)
    mw[q++] = 0x0092u;
    mw[q++] = 0x0004u;  // lri $cr, 0x0004
    mw[q++] = 0x02BFu;
    mw[q++] = 0x0040u;  // call helper_cr04 (0x40)
    mw[q++] = 0x0092u;
    mw[q++] = 0x00FFu;  // lri $cr, 0x00FF
    mw[q++] = 0x02BFu;
    mw[q++] = 0x0050u;  // call helper_loop_tail (0x50)
    mw[q++] = 0x02DFu;  // ret

    // helper_clean @ word 0x30: inherits SET16 + M0 + $wr0=0xFFFF + $cr=0xFF from caller!
    // Uses linear lrri, lrs @0xFC (resolved to 0xFFFC = DMBH!), mul + addp (no redundant sext40 / sat16!), ret.
    q = 0x30;
    mw[q++] = 0x1918u;  // lrri $ax0.l, @$ar0 (linear: no __dsp_circ_inc!)
    mw[q++] = 0x26FCu;  // lrs $ac0.m, @0xFC (CR=0xFF -> DMBH @ 0xFFFC!)
    mw[q++] = 0x9000u;  // mul $ax0.l, $ax0.h (M0 + prod_m2_zero!)
    mw[q++] = 0x4C00u;  // addp $ac0
    mw[q++] = 0x02DFu;  // ret

    // helper_cr04 @ word 0x40: inherits $cr = 0x04!
    // Also tests LOOPI #0 skip soundness: `loopi #0; lri $wr0, 0xFFFF` must NOT claim $wr0=0xFFFF if $wr0=7 before!
    q = 0x40;
    mw[q++] = 0x2610u;  // lrs $ac0.m, @0x10 (CR=0x04 -> DMEM 0x0410 -> VA 0x100820!)
    mw[q++] = 0x0088u;
    mw[q++] = 0x0007u;  // lri $wr0, 0x0007
    mw[q++] = 0x1000u;  // loopi #0 (0 iterations -> body skipped!)
    mw[q++] = 0x0088u;
    mw[q++] = 0xFFFFu;  // lri $wr0, 0xFFFF (inside skipped loopi #0)
    mw[q++] = 0x1918u;  // lrri $ax0.l, @$ar0 (must keep __dsp_circ_inc since $wr0 is still 7!)
    mw[q++] = 0x0088u;
    mw[q++] = 0xFFFFu;  // restore $wr0 = 0xFFFF before return
    mw[q++] = 0x02DFu;  // ret

    // helper_loop_tail @ word 0x50: BLOOPI whose body_last_va is conditional `jnz` (early exit from loop!)
    // AND intra-block mode flip inside a BLOOPI loop (set40 at loop tail -> back-edge joins to unknown!).
    q = 0x50;
    mw[q++] = 0x8E00u;  // set16
    mw[q++] = 0x1104u;
    mw[q++] = 0x0055u;  // bloopi #4, 0x0055
    mw[q++] = 0x7600u;  // 0x53: inc $ac0
    mw[q++] = 0x8F00u;  // 0x54: set40 (flips mode inside loop!)
    mw[q++] = 0x0294u;
    mw[q++] = 0x0058u;  // 0x55..0x56: jnz 0x0058 (conditional Jcc at body_last_va!)
    mw[q++] = 0x02DFu;  // 0x57: ret (loop fallthrough)
    mw[q++] = 0x02DFu;  // 0x58: ret (early exit target!)

    // Multi-entry fallthrough chain @ word 0x60 -> falls into separate function @ word 0x62!
    q = 0x60;
    mw[q++] = 0x1918u;  // 0x60: lrri $ax0.l, @$ar0
    mw[q++] = 0x1919u;  // 0x61: lrri $ax1.l, @$ar0 (falls through into 0x62!)
    mw[q++] = 0x02DFu;  // 0x62: ret

    // Indirectly dispatched target @ word 0x70 (no direct caller -> receives M_boot without IRQ pollution!)
    q = 0x70;
    mw[q++] = 0x1918u;  // lrri $ax0.l, @$ar0 (linear $wr0=0xFFFF!)
    mw[q++] = 0x26FCu;  // lrs $ac0.m, @0xFC ($cr=0xFF -> DMBH!)
    mw[q++] = 0x02DFu;  // ret

    const uint32_t m_iram = static_cast<uint32_t>(mw.size() * 2);
    std::vector<uint8_t> m_cont(32 + m_iram, 0);
    std::memcpy(m_cont.data(), "GCDSP\0\0\0", 8);
    wii::wr_u32_be(m_cont.data() + 0x08, 1);
    wii::wr_u32_be(m_cont.data() + 0x10, m_iram);
    wii::wr_u32_be(m_cont.data() + 0x1C, 0x0010u);
    for (size_t i = 0; i < mw.size(); ++i) {
      wii::wr_u16_be(m_cont.data() + 32 + i * 2, mw[i]);
    }

    Ref<BinaryData> raw_m = new BinaryData(new FileMetadata(), DataBuffer(m_cont.data(), m_cont.size()));
    Ref<BinaryView> mbv = vt->Create(raw_m);
    REQUIRE(mbv != nullptr && mbv->Init());
    mbv->AddFunctionForAnalysis(mbv->GetDefaultPlatform(), imem_word_to_va(0x0062u));
    mbv->AddFunctionForAnalysis(mbv->GetDefaultPlatform(), imem_word_to_va(0x0070u));
    mbv->UpdateAnalysisAndWait();

    auto dplat = mbv->GetDefaultPlatform();
    REQUIRE(mbv->QueryMetadata("wii.dsp_modal") != nullptr);

    auto f_clean = mbv->GetAnalysisFunction(dplat, imem_word_to_va(0x0030u));
    REQUIRE(f_clean != nullptr);
    const std::string h_clean = render_hlil(f_clean);
    CHECK_MSG(h_clean.find("__dsp_circ_inc") == std::string::npos,
              "Inter-procedural $wr0=0xFFFF failed to eliminate __dsp_circ_inc:\n"
                  << h_clean);
    CHECK_MSG(h_clean.find("DMBH") != std::string::npos, "Inter-procedural $cr=0xFF failed to resolve DMBH:\n"
                                                             << h_clean);
    CHECK_MSG(h_clean.find("__dsp_sat16(0)") == std::string::npos,
              "Redundant __dsp_sat16(0) remained in helper_clean:\n"
                  << h_clean);

    auto f_cr04 = mbv->GetAnalysisFunction(dplat, imem_word_to_va(0x0040u));
    REQUIRE(f_cr04 != nullptr);
    const std::string h_cr04 = render_hlil(f_cr04);
    CHECK_MSG(h_cr04.find("100820") != std::string::npos,
              "Inter-procedural $cr=0x04 failed to resolve DMEM 0x0410 (0x100820):\n"
                  << h_cr04);
    CHECK_MSG(h_cr04.find("__dsp_circ_inc") != std::string::npos,
              "LOOPI #0 skip unsafely treated body's lri $wr0, 0xFFFF as executed:\n"
                  << h_cr04);

    auto f_ltail = mbv->GetAnalysisFunction(dplat, imem_word_to_va(0x0050u));
    REQUIRE(f_ltail != nullptr);
    const std::string h_ltail = render_hlil(f_ltail);
    CHECK_MSG(h_ltail.find("unimplemented") == std::string::npos && h_ltail.find("undefined") == std::string::npos,
              "Conditional Jcc at loop body_last_va lifted uncleanly:\n"
                  << h_ltail);

    auto f_ind = mbv->GetAnalysisFunction(dplat, imem_word_to_va(0x0070u));
    REQUIRE(f_ind != nullptr);
    const std::string h_ind = render_hlil(f_ind);
    CHECK_MSG(h_ind.find("__dsp_circ_inc") == std::string::npos && h_ind.find("DMBH") != std::string::npos &&
                  h_ind.find("if (sxm)") == std::string::npos,
              "Indirect root failed to inherit clean M_boot without IRQ/IROM poisoning:\n"
                  << h_ind);

    // Verify `wii.dsp_modal` persists identically across `.bndb` save/reopen!
    const auto dsp_bndb = std::filesystem::temp_directory_path() / "wii_platform_test_dsp_modal.bndb";
    std::filesystem::remove(dsp_bndb);
    REQUIRE(mbv->CreateDatabase(dsp_bndb.string()));
    mbv->GetFile()->Close();
    mbv = nullptr;
    Ref<BinaryView> reopen = Load(dsp_bndb.string(), true);
    REQUIRE(reopen != nullptr);
    REQUIRE(reopen->QueryMetadata("wii.dsp_modal") != nullptr);
    auto f_clean2 = reopen->GetAnalysisFunction(reopen->GetDefaultPlatform(), imem_word_to_va(0x0030u));
    REQUIRE(f_clean2 != nullptr);
    CHECK(render_hlil(f_clean2) == h_clean);
    reopen->GetFile()->Close();
    std::filesystem::remove(dsp_bndb);
  }
}
