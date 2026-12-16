#include "dsp/architecture.hpp"

#include <cstdio>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "dsp/registers.hpp"
#include "util.hpp"

namespace wii::dsp {

using namespace BinaryNinja;

DspArchitecture::DspArchitecture() : Architecture(kDspArchName) {}

bool DspArchitecture::GetInstructionInfo(const uint8_t* data, uint64_t addr, size_t maxLen, InstructionInfo& result) {
  DspInsn insn;
  if (!decode_dsp(data, maxLen, insn)) {
    return false;
  }
  result.length = insn.byte_len;

  switch (insn.main_op) {
    case DspMainOp::HALT:
      result.AddBranch(ExceptionBranch);
      break;
    case DspMainOp::Jcc: {
      const uint64_t tgt = imem_word_to_va(insn.imm);
      if (insn.cond == 0xFu) {
        result.AddBranch(UnconditionalBranch, tgt);
      } else {
        result.AddBranch(TrueBranch, tgt);
        result.AddBranch(FalseBranch, addr + insn.byte_len);
      }
      break;
    }
    case DspMainOp::CALLcc: {
      const uint64_t tgt = imem_word_to_va(insn.imm);
      result.AddBranch(CallDestination, tgt);
      break;
    }
    case DspMainOp::RETcc:
    case DspMainOp::RTIcc:
      if (insn.cond == 0xFu) {
        result.AddBranch(FunctionReturn);
      }
      break;
    case DspMainOp::JRcc:
      if (insn.cond == 0xFu) {
        result.AddBranch(IndirectBranch);
      }
      break;
    case DspMainOp::IFcc: {
      if (insn.cond != 0xFu) {
        // IFcc executes the immediately following instruction if cond is true, else skips it!
        // Use dsp_word0_byte_len so 2-word instructions (4 bytes) are sized accurately even when
        // maxLen == 4 (only 2 bytes remain after the 2-byte IFcc prefix).
        uint8_t next_len = 2;
        if (maxLen >= static_cast<size_t>(insn.byte_len) + 2u) {
          next_len = dsp_word0_byte_len(rd_u16_be(data + insn.byte_len));
        }
        result.AddBranch(TrueBranch, addr + insn.byte_len);
        result.AddBranch(FalseBranch, addr + insn.byte_len + next_len);
      }
      break;
    }
    case DspMainOp::LOOP: {
      // Dynamic-count LOOP can execute 0 times; expose both body and skip edges to CFG recovery.
      // (Avoid emitting UnconditionalBranch for LOOPI #0 = 0x1000, a common coefficient constant
      // in IRAM data tables that would otherwise trick linear sweep into creating bogus functions;
      // LOOPI #0 / BLOOPI #0 zero-skip is handled cleanly inside LiftFunction, and BLOOP after_va
      // discovery is handled in analysis.wii.dspModal where full IRAM bytes are readable.)
      if (maxLen >= static_cast<size_t>(insn.byte_len) + 2u) {
        const uint8_t body_len = dsp_word0_byte_len(rd_u16_be(data + insn.byte_len));
        const uint64_t body_va = addr + insn.byte_len;
        const uint64_t after_va = body_va + body_len;
        result.AddBranch(TrueBranch, body_va);
        result.AddBranch(FalseBranch, after_va);
      }
      break;
    }
    default:
      break;
  }
  return true;
}

bool DspArchitecture::GetInstructionText(const uint8_t* data, uint64_t addr, size_t& len,
                                         std::vector<InstructionTextToken>& result) {
  DspInsn insn;
  if (!decode_dsp(data, len, insn)) {
    return false;
  }
  len = insn.byte_len;

  const std::string text = format_dsp_insn(insn);
  const size_t sp = text.find(' ');
  if (sp == std::string::npos) {
    result.emplace_back(InstructionToken, text);
    return true;
  }

  result.emplace_back(InstructionToken, text.substr(0, sp));
  result.emplace_back(TextToken, " ");

  // Tokenize operand part cleanly with address highlighting on jump/call/mem immediates.
  const std::string ops = text.substr(sp + 1);
  if ((insn.main_op == DspMainOp::Jcc || insn.main_op == DspMainOp::CALLcc) && !insn.has_ext) {
    const uint64_t tgt = imem_word_to_va(insn.imm);
    char abuf[24];
    std::snprintf(abuf, sizeof(abuf), "0x%04x", insn.imm);
    result.emplace_back(PossibleAddressToken, abuf, tgt);
    return true;
  }
  if (insn.main_op == DspMainOp::BLOOP && !insn.has_ext) {
    result.emplace_back(RegisterToken, dsp_reg_name(insn.src_reg));
    result.emplace_back(OperandSeparatorToken, ", ");
    char abuf[24];
    std::snprintf(abuf, sizeof(abuf), "0x%04x", insn.imm);
    result.emplace_back(PossibleAddressToken, abuf, imem_word_to_va(insn.imm));
    return true;
  }
  if (insn.main_op == DspMainOp::BLOOPI && !insn.has_ext) {
    char cbuf[16];
    std::snprintf(cbuf, sizeof(cbuf), "#0x%02x", insn.dst_reg);
    result.emplace_back(IntegerToken, cbuf, insn.dst_reg, 1);
    result.emplace_back(OperandSeparatorToken, ", ");
    char abuf[24];
    std::snprintf(abuf, sizeof(abuf), "0x%04x", insn.imm);
    result.emplace_back(PossibleAddressToken, abuf, imem_word_to_va(insn.imm));
    return true;
  }
  if (insn.main_op == DspMainOp::LR && !insn.has_ext) {
    result.emplace_back(RegisterToken, dsp_reg_name(insn.dst_reg));
    result.emplace_back(OperandSeparatorToken, ", ");
    char abuf[24];
    std::snprintf(abuf, sizeof(abuf), "@0x%04x", insn.imm);
    result.emplace_back(PossibleAddressToken, abuf, dmem_word_to_va(insn.imm));
    return true;
  }
  if (insn.main_op == DspMainOp::SR && !insn.has_ext) {
    char abuf[24];
    std::snprintf(abuf, sizeof(abuf), "@0x%04x", insn.imm);
    result.emplace_back(PossibleAddressToken, abuf, dmem_word_to_va(insn.imm));
    result.emplace_back(OperandSeparatorToken, ", ");
    result.emplace_back(RegisterToken, dsp_reg_name(insn.src_reg));
    return true;
  }
  if (insn.main_op == DspMainOp::SI && !insn.has_ext) {
    const uint16_t dmem_word = static_cast<uint16_t>(static_cast<int8_t>(insn.dst_reg));
    char abuf[24];
    std::snprintf(abuf, sizeof(abuf), "@0x%04x", dmem_word);
    result.emplace_back(PossibleAddressToken, abuf, dmem_word_to_va(dmem_word));
    result.emplace_back(OperandSeparatorToken, ", ");
    char vbuf[16];
    std::snprintf(vbuf, sizeof(vbuf), "#0x%04x", insn.imm);
    result.emplace_back(IntegerToken, vbuf, insn.imm, 2);
    return true;
  }

  (void) addr;
  result.emplace_back(TextToken, ops);
  return true;
}

bool DspArchitecture::GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len,
                                               LowLevelILFunction& il) {
  const size_t avail = len;
  DspInsn insn;
  if (!decode_dsp(data, avail, insn)) {
    return false;
  }
  len = insn.byte_len;
  uint64_t if_skip_va = addr + insn.byte_len + 2;
  if (insn.main_op == DspMainOp::IFcc && avail >= static_cast<size_t>(insn.byte_len) + 2u) {
    if_skip_va = addr + insn.byte_len + dsp_word0_byte_len(rd_u16_be(data + insn.byte_len));
  }
  DspModalState default_modal;
  lift_dsp_instruction(this, insn, addr, default_modal, if_skip_va, il);
  return true;
}

bool DspArchitecture::LiftFunction(LowLevelILFunction* function, FunctionLifterContext& context) {
  if (!function) return false;
  Ref<BinaryView> data = context.GetView();
  if (!data) return false;

  const auto& blocks = context.GetBasicBlocks();
  const uint64_t fn_entry_va =
      function->GetFunction() ? function->GetFunction()->GetStart() : (blocks.empty() ? 0 : blocks.front()->GetStart());
  // Analyze directly from context.GetBasicBlocks() (seeded with persisted inter-procedural
  // `wii.dsp_modal` state when available, so .bndb reopen produces identical IL!).
  DspFnCtx temp_ctx;
  DspModalState entry_modal;
  DspCallSummaries call_sums;
  const bool has_interproc = query_dsp_fn_modal(data, fn_entry_va, entry_modal, call_sums);
  analyze_dsp_function_context(data, fn_entry_va, blocks, temp_ctx, has_interproc ? &entry_modal : nullptr,
                               has_interproc ? &call_sums : nullptr);
  DspFnCtx* fn_ctx = &temp_ctx;

  // Only create interior LowLevelILLabels for decoded instruction boundaries strictly inside
  // `blocks` (prevents mid-instruction targets from leaving labels unmarked on Finalize).
  std::unordered_set<uint64_t> block_starts;
  for (const auto& bb : blocks) {
    block_starts.insert(bb->GetStart());
  }
  auto is_valid_interior_insn = [&](uint64_t va) {
    return !block_starts.count(va) && fn_ctx->valid_insn_vas.count(va) != 0;
  };
  std::unordered_map<uint64_t, LowLevelILLabel> interior_labels;
  for (const auto& ld : fn_ctx->loops) {
    if (ld.guarded) continue;
    if (is_valid_interior_insn(ld.body_start_va)) {
      interior_labels.try_emplace(ld.body_start_va);
    }
    if (is_valid_interior_insn(ld.after_va)) {
      interior_labels.try_emplace(ld.after_va);
    }
  }

  auto get_label_if_present = [&](uint64_t va) -> BNLowLevelILLabel* {
    if (auto it = interior_labels.find(va); it != interior_labels.end()) {
      return &it->second;
    }
    return function->GetLabelForAddress(this, va);
  };

  auto emit_cond_branch = [&](ExprId cond, uint64_t true_va, uint64_t false_va) {
    BNLowLevelILLabel* t_lbl = get_label_if_present(true_va);
    BNLowLevelILLabel* f_lbl = get_label_if_present(false_va);
    LowLevelILLabel t_thunk, f_thunk;
    function->AddInstruction(function->If(cond, t_lbl ? *t_lbl : t_thunk, f_lbl ? *f_lbl : f_thunk));
    if (!t_lbl) {
      function->MarkLabel(t_thunk);
      function->AddInstruction(function->Jump(function->ConstPointer(4, true_va)));
    }
    if (!f_lbl) {
      function->MarkLabel(f_thunk);
      function->AddInstruction(function->Jump(function->ConstPointer(4, false_va)));
    }
  };

  for (const auto& bb : blocks) {
    function->SetCurrentSourceBlock(bb);
    context.PrepareBlockTranslation(function, bb->GetArchitecture(), bb->GetStart());
    if (BNLowLevelILLabel* blbl = function->GetLabelForAddress(bb->GetArchitecture(), bb->GetStart())) {
      function->MarkLabel(*blbl);
    }

    DataBuffer buf = data->ReadBuffer(bb->GetStart(), static_cast<size_t>(bb->GetLength()));
    const auto* p = static_cast<const uint8_t*>(buf.GetData());
    const size_t blen = buf.GetLength();

    bool ended_with_terminator = false;
    for (uint64_t addr = bb->GetStart(); addr < bb->GetEnd();) {
      if (data->AnalysisIsAborted()) return false;

      if (auto it = interior_labels.find(addr); it != interior_labels.end()) {
        function->MarkLabel(it->second);
      }

      function->SetCurrentAddress(bb->GetArchitecture(), addr);
      const size_t off = static_cast<size_t>(addr - bb->GetStart());
      if (off + 2 > blen) {
        function->AddInstruction(function->Undefined());
        break;
      }

      DspInsn insn;
      if (!decode_dsp(p + off, blen - off, insn)) {
        function->AddInstruction(function->Undefined());
        addr += 2;
        continue;
      }

      const DspModalState modal = fn_ctx->modal_at.count(addr) ? fn_ctx->modal_at.at(addr) : DspModalState{};

      // Hardware loop header (`LOOP`/`LOOPI`/`BLOOP`/`BLOOPI`) -> initialize synthetic counter + zero-check!
      if (auto hit = fn_ctx->loop_by_header.find(addr);
          hit != fn_ctx->loop_by_header.end() && !fn_ctx->loops[hit->second].guarded) {
        const auto& ld = fn_ctx->loops[hit->second];
        if (ld.zero_count) {
          // Hardware LOOPI #0 / BLOOPI #0 immediately skips the loop body without pushing $st2/$st3.
          if (BNLowLevelILLabel* albl = get_label_if_present(ld.after_va)) {
            function->AddInstruction(function->Goto(*albl));
          } else {
            function->AddInstruction(function->Jump(function->ConstPointer(4, ld.after_va)));
          }
          ended_with_terminator = true;
        } else {
          const uint32_t lc_reg = DSP_REG_LC0 + ld.depth;
          ExprId init_cnt =
              ld.count_is_imm ? function->Const(2, ld.count_imm) : read_dsp_reg16(*function, ld.count_reg, modal);
          function->AddInstruction(function->SetRegister(2, lc_reg, init_cnt));
          emit_cond_branch(function->CompareNotEqual(2, function->Register(2, lc_reg), function->Const(2, 0)),
                           ld.body_start_va, ld.after_va);
          ended_with_terminator = true;
        }
      } else {
        // Compute exact IFcc skip target by inspecting word0 of the immediately following instruction.
        uint64_t if_skip_va = addr + insn.byte_len + 2;
        if (insn.main_op == DspMainOp::IFcc) {
          uint8_t nb[2]{};
          const uint8_t nlen = (data->Read(nb, addr + insn.byte_len, 2) == 2) ? dsp_word0_byte_len(rd_u16_be(nb)) : 2;
          if_skip_va = addr + insn.byte_len + nlen;
        }
        const bool has_loop_tail = (fn_ctx->loops_ending_at.find(addr) != fn_ctx->loops_ending_at.end());
        ended_with_terminator = lift_dsp_instruction(this, insn, addr, modal, if_skip_va, *function, has_loop_tail);
      }

      // Hardware loop tail back-edge(s) (only when body_last_va itself did not terminate the block;
      // emit inner-to-outer so nested loops sharing an end address chain cleanly!).
      if (!ended_with_terminator) {
        if (auto eit = fn_ctx->loops_ending_at.find(addr); eit != fn_ctx->loops_ending_at.end()) {
          const auto& indices = eit->second;
          for (size_t pos = indices.size(); pos-- > 0;) {
            const auto& ld = fn_ctx->loops[indices[pos]];
            const uint32_t lc_reg = DSP_REG_LC0 + ld.depth;
            function->AddInstruction(function->SetRegister(
                2, lc_reg, function->Sub(2, function->Register(2, lc_reg), function->Const(2, 1))));
            ExprId cond = function->CompareNotEqual(2, function->Register(2, lc_reg), function->Const(2, 0));
            if (pos > 0) {
              LowLevelILLabel outer_check;
              BNLowLevelILLabel* t_lbl = get_label_if_present(ld.body_start_va);
              LowLevelILLabel t_thunk;
              function->AddInstruction(function->If(cond, t_lbl ? *t_lbl : t_thunk, outer_check));
              if (!t_lbl) {
                function->MarkLabel(t_thunk);
                function->AddInstruction(function->Jump(function->ConstPointer(4, ld.body_start_va)));
              }
              function->MarkLabel(outer_check);
            } else {
              emit_cond_branch(cond, ld.body_start_va, ld.after_va);
              ended_with_terminator = true;
            }
          }
        }
      }

      addr += insn.byte_len;
    }

    // Match DefaultLiftFunction block-end termination: emit Goto or Jump to fallthrough block.
    if (bb->GetOutgoingEdges().empty() && !bb->CanExit() && !bb->IsFallThroughToFunction()) {
      function->AddInstruction(function->NoReturn());
    } else if (!ended_with_terminator) {
      if (BNLowLevelILLabel* exit_lbl = function->GetLabelForAddress(bb->GetArchitecture(), bb->GetEnd())) {
        function->AddInstruction(function->Goto(*exit_lbl));
      } else {
        function->AddInstruction(function->Jump(function->ConstPointer(4, bb->GetEnd())));
      }
    }
  }

  // Guarantee no pre-created interior label is ever left unresolved (e.g., on truncated read).
  for (auto& [va, lbl] : interior_labels) {
    if (!lbl.resolved) {
      function->SetCurrentAddress(this, va);
      function->MarkLabel(lbl);
      function->AddInstruction(function->Undefined());
    }
  }

  if (function->GetInstructionCount() == 0) {
    function->AddInstruction(function->Undefined());
  }
  function->Finalize();
  return true;
}

std::string DspArchitecture::GetRegisterName(uint32_t reg) { return dsp_reg_name(reg); }

std::vector<uint32_t> DspArchitecture::GetAllRegisters() {
  std::vector<uint32_t> regs;
  regs.reserve(DSP_REG_COUNT);
  for (uint32_t r = 0; r < DSP_REG_COUNT; ++r) {
    regs.push_back(r);
  }
  return regs;
}

std::vector<uint32_t> DspArchitecture::GetFullWidthRegisters() {
  return {
      DSP_REG_AR0, DSP_REG_AR1, DSP_REG_AR2, DSP_REG_AR3, DSP_REG_IX0, DSP_REG_IX1, DSP_REG_IX2,  DSP_REG_IX3,
      DSP_REG_WR0, DSP_REG_WR1, DSP_REG_WR2, DSP_REG_WR3, DSP_REG_ST0, DSP_REG_ST1, DSP_REG_ST2,  DSP_REG_ST3,
      DSP_REG_CR,  DSP_REG_SR,  DSP_REG_AC0, DSP_REG_AC1, DSP_REG_AX0, DSP_REG_AX1, DSP_REG_PROD, DSP_REG_PROD_M2,
      DSP_REG_SP,  DSP_REG_LC0, DSP_REG_LC1, DSP_REG_LC2, DSP_REG_LC3,
  };
}

BNRegisterInfo DspArchitecture::GetRegisterInfo(uint32_t reg) {
  switch (reg) {
    case DSP_REG_AC0:
    case DSP_REG_AC1:
    case DSP_REG_PROD:
      return {reg, 0, 8, NoExtend};
    case DSP_REG_AX0:
    case DSP_REG_AX1:
    case DSP_REG_SP:
      return {reg, 0, 4, NoExtend};
    case DSP_REG_AC0_L:
      return {DSP_REG_AC0, 0, 2, NoExtend};
    case DSP_REG_AC0_M:
      return {DSP_REG_AC0, 2, 2, NoExtend};
    case DSP_REG_AC0_H:
      return {DSP_REG_AC0, 4, 1, NoExtend};
    case DSP_REG_AC1_L:
      return {DSP_REG_AC1, 0, 2, NoExtend};
    case DSP_REG_AC1_M:
      return {DSP_REG_AC1, 2, 2, NoExtend};
    case DSP_REG_AC1_H:
      return {DSP_REG_AC1, 4, 1, NoExtend};
    case DSP_REG_AX0_L:
      return {DSP_REG_AX0, 0, 2, NoExtend};
    case DSP_REG_AX0_H:
      return {DSP_REG_AX0, 2, 2, NoExtend};
    case DSP_REG_AX1_L:
      return {DSP_REG_AX1, 0, 2, NoExtend};
    case DSP_REG_AX1_H:
      return {DSP_REG_AX1, 2, 2, NoExtend};
    case DSP_REG_PROD_L:
      return {DSP_REG_PROD, 0, 2, NoExtend};
    case DSP_REG_PROD_M1:
      return {DSP_REG_PROD, 2, 2, NoExtend};
    case DSP_REG_PROD_H:
      return {DSP_REG_PROD, 4, 1, NoExtend};
    case DSP_REG_PROD_M2:
      return {DSP_REG_PROD_M2, 0, 2, NoExtend};
    default:
      return {reg, 0, 2, NoExtend};
  }
}

uint32_t DspArchitecture::GetStackPointerRegister() { return DSP_REG_SP; }

uint32_t DspArchitecture::GetLinkRegister() { return DSP_REG_ST0; }

std::string DspArchitecture::GetFlagName(uint32_t flag) {
  switch (flag) {
    case DSP_FLAG_C:
      return "c";
    case DSP_FLAG_O:
      return "o";
    case DSP_FLAG_Z:
      return "z";
    case DSP_FLAG_S:
      return "s";
    case DSP_FLAG_AS:
      return "as";
    case DSP_FLAG_TT:
      return "tt";
    case DSP_FLAG_LZ:
      return "lz";
    case DSP_FLAG_AM:
      return "am";
    case DSP_FLAG_SXM:
      return "sxm";
    case DSP_FLAG_SU:
      return "su";
    default:
      return "f" + std::to_string(flag);
  }
}

std::vector<uint32_t> DspArchitecture::GetAllFlags() {
  return {DSP_FLAG_C,  DSP_FLAG_O,  DSP_FLAG_Z,  DSP_FLAG_S,   DSP_FLAG_AS,
          DSP_FLAG_TT, DSP_FLAG_LZ, DSP_FLAG_AM, DSP_FLAG_SXM, DSP_FLAG_SU};
}

BNFlagRole DspArchitecture::GetFlagRole(uint32_t flag, uint32_t /*semClass*/) {
  switch (flag) {
    case DSP_FLAG_C:
      return CarryFlagRole;
    case DSP_FLAG_O:
      return OverflowFlagRole;
    case DSP_FLAG_Z:
      return ZeroFlagRole;
    case DSP_FLAG_S:
      return NegativeSignFlagRole;
    default:
      return SpecialFlagRole;
  }
}

std::vector<uint32_t> DspArchitecture::GetAllIntrinsics() {
  std::vector<uint32_t> ids;
  for (uint32_t i = DSP_INTRIN_HALT; i < DSP_INTRIN_COUNT; ++i) {
    ids.push_back(i);
  }
  return ids;
}

std::string DspArchitecture::GetIntrinsicName(uint32_t intrinsic) {
  switch (intrinsic) {
    case DSP_INTRIN_HALT:
      return "__dsp_halt";
    case DSP_INTRIN_RTI:
      return "__dsp_rti";
    case DSP_INTRIN_SAT16:
      return "__dsp_sat16";
    case DSP_INTRIN_CIRC_INC:
      return "__dsp_circ_inc";
    case DSP_INTRIN_CIRC_DEC:
      return "__dsp_circ_dec";
    case DSP_INTRIN_CIRC_ADD:
      return "__dsp_circ_add";
    case DSP_INTRIN_CIRC_SUB:
      return "__dsp_circ_sub";
    case DSP_INTRIN_PUSH_ST0:
      return "__dsp_push_st0";
    case DSP_INTRIN_PUSH_ST1:
      return "__dsp_push_st1";
    case DSP_INTRIN_PUSH_ST2:
      return "__dsp_push_st2";
    case DSP_INTRIN_PUSH_ST3:
      return "__dsp_push_st3";
    case DSP_INTRIN_POP_ST0:
      return "__dsp_pop_st0";
    case DSP_INTRIN_POP_ST1:
      return "__dsp_pop_st1";
    case DSP_INTRIN_POP_ST2:
      return "__dsp_pop_st2";
    case DSP_INTRIN_POP_ST3:
      return "__dsp_pop_st3";
    case DSP_INTRIN_SR_SET_BIT:
      return "__dsp_sr_set";
    case DSP_INTRIN_SR_CLR_BIT:
      return "__dsp_sr_clr";
    default:
      return {};
  }
}

std::vector<NameAndType> DspArchitecture::GetIntrinsicInputs(uint32_t intrinsic) {
  auto u16 = Type::IntegerType(2, false);
  auto s16 = Type::IntegerType(2, true);
  auto s64 = Type::IntegerType(8, true);
  switch (intrinsic) {
    case DSP_INTRIN_SAT16:
      return {{"acc40", s64}};
    case DSP_INTRIN_CIRC_INC:
    case DSP_INTRIN_CIRC_DEC:
      return {{"ar", u16}, {"wr", u16}};
    case DSP_INTRIN_CIRC_ADD:
    case DSP_INTRIN_CIRC_SUB:
      return {{"ar", u16}, {"wr", u16}, {"ix", s16}};
    case DSP_INTRIN_PUSH_ST0:
    case DSP_INTRIN_PUSH_ST1:
    case DSP_INTRIN_PUSH_ST2:
    case DSP_INTRIN_PUSH_ST3:
      return {{"val", u16}};
    case DSP_INTRIN_SR_SET_BIT:
    case DSP_INTRIN_SR_CLR_BIT:
      return {{"bit", u16}};
    default:
      return {};
  }
}

std::vector<Confidence<Ref<Type>>> DspArchitecture::GetIntrinsicOutputs(uint32_t intrinsic) {
  auto u16 = Type::IntegerType(2, false);
  auto s16 = Type::IntegerType(2, true);
  switch (intrinsic) {
    case DSP_INTRIN_SAT16:
      return {s16};
    case DSP_INTRIN_CIRC_INC:
    case DSP_INTRIN_CIRC_DEC:
    case DSP_INTRIN_CIRC_ADD:
    case DSP_INTRIN_CIRC_SUB:
    case DSP_INTRIN_POP_ST0:
    case DSP_INTRIN_POP_ST1:
    case DSP_INTRIN_POP_ST2:
    case DSP_INTRIN_POP_ST3:
      return {u16};
    default:
      return {};
  }
}

}  // namespace wii::dsp
