#include <cstdint>

#include "dsp/architecture.hpp"
#include "dsp/registers.hpp"
#include "lowlevelilinstruction.h"

namespace wii::dsp {

using namespace BinaryNinja;

namespace {

// Sign-extend a 40-bit value in an 8-byte expression: (x << 24) s>> 24.
ExprId sext40(LowLevelILFunction& il, ExprId e) {
  return il.ArithShiftRight(8, il.ShiftLeft(8, e, il.Const(1, 24)), il.Const(1, 24));
}

// Compute byte-scaled DMEM address `0x100000 | (word_addr << 1)`.
ExprId dmem_ea_from_word_expr(LowLevelILFunction& il, ExprId word16) {
  ExprId shifted = il.ShiftLeft(4, il.ZeroExtend(4, word16), il.Const(1, 1));
  return il.Or(4, il.Const(4, kDmemBase), shifted);
}

ExprId imem_ea_from_word_expr(LowLevelILFunction& il, ExprId word16) {
  return il.ShiftLeft(4, il.ZeroExtend(4, word16), il.Const(1, 1));
}

// Emit exact Macronix DSP 4-bit condition code test (0..15).
ExprId lift_cond(LowLevelILFunction& il, uint8_t cc) {
  auto f = [&](uint32_t id) { return il.Flag(id); };
  switch (cc & 15u) {
    case 0x0u:
      return il.CompareEqual(0, f(DSP_FLAG_S), f(DSP_FLAG_O));  // GE: S == O
    case 0x1u:
      return il.CompareNotEqual(0, f(DSP_FLAG_S), f(DSP_FLAG_O));  // L:  S != O
    case 0x2u:
      return il.And(0, il.CompareEqual(0, f(DSP_FLAG_S), f(DSP_FLAG_O)), il.Not(0, f(DSP_FLAG_Z)));  // G: (S==O) && !Z
    case 0x3u:
      return il.Or(0, il.CompareNotEqual(0, f(DSP_FLAG_S), f(DSP_FLAG_O)), f(DSP_FLAG_Z));  // LE: (S!=O) || Z
    case 0x4u:
      return il.Not(0, f(DSP_FLAG_Z));  // NZ
    case 0x5u:
      return f(DSP_FLAG_Z);  // Z
    case 0x6u:
      return il.Not(0, f(DSP_FLAG_C));  // NC
    case 0x7u:
      return f(DSP_FLAG_C);  // C
    case 0x8u:
      return il.Not(0, f(DSP_FLAG_AS));  // X8: !AS
    case 0x9u:
      return f(DSP_FLAG_AS);  // X9: AS
    case 0xAu:
      return il.And(0, il.Or(0, f(DSP_FLAG_AS), f(DSP_FLAG_TT)), il.Not(0, f(DSP_FLAG_Z)));  // XA: (AS || TT) && !Z
    case 0xBu:
      return il.Or(0, il.Not(0, il.Or(0, f(DSP_FLAG_AS), f(DSP_FLAG_TT))), f(DSP_FLAG_Z));  // XB: !(AS || TT) || Z
    case 0xCu:
      return il.Not(0, f(DSP_FLAG_LZ));  // LNZ
    case 0xDu:
      return f(DSP_FLAG_LZ);  // LZ
    case 0xEu:
      return f(DSP_FLAG_O);  // O
    default:
      return il.Const(0, 1);  // ALWAYS
  }
}

// Update arithmetic flags from a 40-bit result expression (stored in temp reg `res_tmp`).
void update_flags_from_acc40(LowLevelILFunction& il, uint32_t res_tmp, bool clear_co = true) {
  ExprId r = il.Register(8, res_tmp);
  if (clear_co) {
    il.AddInstruction(il.SetFlag(DSP_FLAG_C, il.Const(0, 0)));
    il.AddInstruction(il.SetFlag(DSP_FLAG_O, il.Const(0, 0)));
  }
  il.AddInstruction(il.SetFlag(DSP_FLAG_Z, il.CompareEqual(8, r, il.Const(8, 0))));
  il.AddInstruction(il.SetFlag(DSP_FLAG_S, il.CompareSignedLessThan(8, r, il.Const(8, 0))));
  // AS: 1 if acc40 != SignExtend(32->64, LowPart(32, acc40))
  ExprId s32_ext = il.SignExtend(8, il.LowPart(4, r));
  il.AddInstruction(il.SetFlag(DSP_FLAG_AS, il.CompareNotEqual(8, r, s32_ext)));
  // TT: bits 31 and 30 equal
  ExprId b31 = il.And(8, il.LogicalShiftRight(8, r, il.Const(1, 31)), il.Const(8, 1));
  ExprId b30 = il.And(8, il.LogicalShiftRight(8, r, il.Const(1, 30)), il.Const(8, 1));
  il.AddInstruction(il.SetFlag(DSP_FLAG_TT, il.CompareEqual(8, b31, b30)));
}

void update_flags_from_u16(LowLevelILFunction& il, uint32_t res_tmp, uint32_t parent_acc = 0) {
  ExprId r = il.Register(2, res_tmp);
  il.AddInstruction(il.SetFlag(DSP_FLAG_C, il.Const(0, 0)));
  il.AddInstruction(il.SetFlag(DSP_FLAG_O, il.Const(0, 0)));
  il.AddInstruction(il.SetFlag(DSP_FLAG_Z, il.CompareEqual(2, r, il.Const(2, 0))));
  il.AddInstruction(il.SetFlag(DSP_FLAG_S, il.CompareSignedLessThan(2, r, il.Const(2, 0))));
  if (parent_acc != 0) {
    ExprId full = il.Register(8, parent_acc);
    il.AddInstruction(il.SetFlag(DSP_FLAG_AS, il.CompareNotEqual(8, full, il.SignExtend(8, il.LowPart(4, full)))));
  } else {
    il.AddInstruction(il.SetFlag(DSP_FLAG_AS, il.Const(0, 0)));
  }
  // TT: bits 15 and 14 equal
  ExprId b15 = il.And(2, il.LogicalShiftRight(2, r, il.Const(1, 15)), il.Const(2, 1));
  ExprId b14 = il.And(2, il.LogicalShiftRight(2, r, il.Const(1, 14)), il.Const(2, 1));
  il.AddInstruction(il.SetFlag(DSP_FLAG_TT, il.CompareEqual(2, b15, b14)));
}

// Read full 40-bit signed product, omitting $prod.m2 carry lane & sext40 when $prod.m2 is proven 0.
ExprId read_prod40(LowLevelILFunction& il, const DspModalState& modal) {
  if (modal.prod_m2_zero) {
    return il.Register(8, DSP_REG_PROD);
  }
  ExprId m2 = il.ShiftLeft(8, il.ZeroExtend(8, il.Register(2, DSP_REG_PROD_M2)), il.Const(1, 16));
  return sext40(il, il.Add(8, il.Register(8, DSP_REG_PROD), m2));
}

void write_prod40(LowLevelILFunction& il, ExprId val, bool needs_sext40 = true) {
  il.AddInstruction(il.SetRegister(8, DSP_REG_PROD, needs_sext40 ? sext40(il, val) : val));
  il.AddInstruction(il.SetRegister(2, DSP_REG_PROD_M2, il.Const(2, 0)));
}

// Hardware Banker's rounding (round-half-to-even) of 40-bit value in src_tmp to bits [39:16]:
//   bias = ((v & 0x10000) != 0) ? 0x8000 : 0x7FFF; res = sext40((v + bias) & ~0xFFFF).
ExprId round_acc_bankers(LowLevelILFunction& il, uint32_t src_tmp) {
  ExprId v = il.Register(8, src_tmp);
  ExprId bit16 = il.And(8, il.LogicalShiftRight(8, v, il.Const(1, 16)), il.Const(8, 1));
  ExprId bias = il.Add(8, il.Const(8, 0x7FFFULL), bit16);
  return sext40(il, il.And(8, il.Add(8, v, bias), il.Const(8, ~0xFFFFULL)));
}

// Architectural OpWriteRegister (used by LR/LRI/LRR/MRR/LRS/LRIS and extension loads/moves):
// In SET40 mode, writing $acX.m sign-extends .h and zeroes .l; writing $acX.h sign-extends bit 7
// into bits [63:39] of the full 8-byte accumulator.
void write_reg16(LowLevelILFunction& il, uint8_t reg, ExprId val16, const DspModalState& modal) {
  if (reg >= DSP_REG_ST0 && reg <= DSP_REG_ST3) {
    il.AddInstruction(il.Intrinsic({}, DSP_INTRIN_PUSH_ST0 + (reg - DSP_REG_ST0), {val16}));
    return;
  }
  if (reg == DSP_REG_CR) {
    // Hardware $cr is 8-bit (bits 8..15 hardwired to 0).
    il.AddInstruction(il.SetRegister(2, DSP_REG_CR, il.And(2, val16, il.Const(2, 0xFF))));
    return;
  }
  if (reg == DSP_REG_SR) {
    // Hardware $sr hardwires bit 8 (0x0100) to 0; sync all condition & mode flags from the written value.
    il.AddInstruction(il.SetRegister(2, DSP_REG_SR, il.And(2, val16, il.Const(2, 0xFEFFu))));
    auto sync_bit = [&](uint32_t flag_id, uint32_t bit) {
      il.AddInstruction(il.SetFlag(
          flag_id,
          il.CompareNotEqual(2, il.And(2, il.Register(2, DSP_REG_SR), il.Const(2, 1u << bit)), il.Const(2, 0))));
    };
    sync_bit(DSP_FLAG_C, 0);
    sync_bit(DSP_FLAG_O, 1);
    sync_bit(DSP_FLAG_Z, 2);
    sync_bit(DSP_FLAG_S, 3);
    sync_bit(DSP_FLAG_AS, 4);
    sync_bit(DSP_FLAG_TT, 5);
    sync_bit(DSP_FLAG_LZ, 6);
    sync_bit(DSP_FLAG_AM, 13);
    sync_bit(DSP_FLAG_SXM, 14);
    sync_bit(DSP_FLAG_SU, 15);
    return;
  }
  if (reg == DSP_REG_AC0_M || reg == DSP_REG_AC1_M) {
    const uint32_t full_acc = (reg == DSP_REG_AC0_M) ? DSP_REG_AC0 : DSP_REG_AC1;
    if (modal.sxm_40 == DspTriState::True) {
      // SignExtend(s16) << 16 is strictly in [-2^31, 2^31-65536], already 40-bit sign-extended!
      ExprId shifted = il.ShiftLeft(8, il.SignExtend(8, val16), il.Const(1, 16));
      il.AddInstruction(il.SetRegister(8, full_acc, shifted));
      return;
    }
    if (modal.sxm_40 == DspTriState::Unknown) {
      il.AddInstruction(il.SetRegister(2, LLIL_TEMP(7), val16));
      LowLevelILLabel s40_lbl, s16_lbl, done_lbl;
      il.AddInstruction(il.If(il.Flag(DSP_FLAG_SXM), s40_lbl, s16_lbl));
      il.MarkLabel(s40_lbl);
      ExprId shifted = il.ShiftLeft(8, il.SignExtend(8, il.Register(2, LLIL_TEMP(7))), il.Const(1, 16));
      il.AddInstruction(il.SetRegister(8, full_acc, shifted));
      il.AddInstruction(il.Goto(done_lbl));
      il.MarkLabel(s16_lbl);
      il.AddInstruction(il.SetRegister(2, reg, il.Register(2, LLIL_TEMP(7))));
      il.MarkLabel(done_lbl);
      return;
    }
  }
  if (reg == DSP_REG_AC0_H || reg == DSP_REG_AC1_H) {
    const uint32_t full_acc = (reg == DSP_REG_AC0_H) ? DSP_REG_AC0 : DSP_REG_AC1;
    ExprId lo32 = il.And(8, il.Register(8, full_acc), il.Const(8, 0xFFFFFFFFULL));
    ExprId hi = il.ShiftLeft(8, il.SignExtend(8, il.LowPart(1, val16)), il.Const(1, 32));
    il.AddInstruction(il.SetRegister(8, full_acc, il.Or(8, lo32, hi)));
    return;
  }
  if (reg == DSP_REG_PROD_H) {
    il.AddInstruction(il.SetRegister(1, reg, il.LowPart(1, val16)));
    return;
  }
  il.AddInstruction(il.SetRegister(2, reg, val16));
}

// Circular address register update (uses clean +/- when $wrN known linear 0xFFFF, else hardware intrinsic!).
void update_ar_inc(LowLevelILFunction& il, uint8_t ar, const DspModalState& modal) {
  const uint8_t idx = ar & 3u;
  if (modal.wr_linear[idx]) {
    il.AddInstruction(
        il.SetRegister(2, DSP_REG_AR0 + idx, il.Add(2, il.Register(2, DSP_REG_AR0 + idx), il.Const(2, 1))));
  } else {
    il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(DSP_REG_AR0 + idx)}, DSP_INTRIN_CIRC_INC,
                                   {il.Register(2, DSP_REG_AR0 + idx), il.Register(2, DSP_REG_WR0 + idx)}));
  }
}

void update_ar_dec(LowLevelILFunction& il, uint8_t ar, const DspModalState& modal) {
  const uint8_t idx = ar & 3u;
  if (modal.wr_linear[idx]) {
    il.AddInstruction(
        il.SetRegister(2, DSP_REG_AR0 + idx, il.Sub(2, il.Register(2, DSP_REG_AR0 + idx), il.Const(2, 1))));
  } else {
    il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(DSP_REG_AR0 + idx)}, DSP_INTRIN_CIRC_DEC,
                                   {il.Register(2, DSP_REG_AR0 + idx), il.Register(2, DSP_REG_WR0 + idx)}));
  }
}

void update_ar_add_ix(LowLevelILFunction& il, uint8_t ar, uint8_t ix_reg, const DspModalState& modal) {
  const uint8_t idx = ar & 3u;
  if (modal.wr_linear[idx]) {
    il.AddInstruction(
        il.SetRegister(2, DSP_REG_AR0 + idx, il.Add(2, il.Register(2, DSP_REG_AR0 + idx), il.Register(2, ix_reg))));
  } else {
    il.AddInstruction(
        il.Intrinsic({RegisterOrFlag::Register(DSP_REG_AR0 + idx)}, DSP_INTRIN_CIRC_ADD,
                     {il.Register(2, DSP_REG_AR0 + idx), il.Register(2, DSP_REG_WR0 + idx), il.Register(2, ix_reg)}));
  }
}

void update_ar_sub_ix(LowLevelILFunction& il, uint8_t ar, uint8_t ix_reg, const DspModalState& modal) {
  const uint8_t idx = ar & 3u;
  if (modal.wr_linear[idx]) {
    il.AddInstruction(
        il.SetRegister(2, DSP_REG_AR0 + idx, il.Sub(2, il.Register(2, DSP_REG_AR0 + idx), il.Register(2, ix_reg))));
  } else {
    il.AddInstruction(
        il.Intrinsic({RegisterOrFlag::Register(DSP_REG_AR0 + idx)}, DSP_INTRIN_CIRC_SUB,
                     {il.Register(2, DSP_REG_AR0 + idx), il.Register(2, DSP_REG_WR0 + idx), il.Register(2, ix_reg)}));
  }
}

// Compute signed/unsigned 16x16 -> 40-bit product with optional M2 (x2) shift.
// Every 16x16 product (signed or unsigned, x1 or x2) lies strictly in [-2^32, +2^33] < [-2^39, 2^39-1],
// so the 64-bit result is already 40-bit sign-extended without needing sext40!
ExprId lift_mul_prod(LowLevelILFunction& il, ExprId a16, ExprId b16, bool a_unsigned, bool b_unsigned,
                     const DspModalState& modal) {
  ExprId ae = a_unsigned ? il.ZeroExtend(8, a16) : il.SignExtend(8, a16);
  ExprId be = b_unsigned ? il.ZeroExtend(8, b16) : il.SignExtend(8, b16);
  ExprId p = il.Mult(8, ae, be);
  if (modal.am_m0 == DspTriState::False) {  // M2 mode: product *= 2
    return il.ShiftLeft(8, p, il.Const(1, 1));
  }
  if (modal.am_m0 == DspTriState::True) {  // M0 mode: product *= 1
    return p;
  }
  // Unknown AM mode: evaluate SR.AM flag dynamically!
  il.AddInstruction(il.SetRegister(8, LLIL_TEMP(6), p));
  LowLevelILLabel m0_lbl, m2_lbl, done_lbl;
  il.AddInstruction(il.If(il.Flag(DSP_FLAG_AM), m0_lbl, m2_lbl));
  il.MarkLabel(m0_lbl);
  il.AddInstruction(il.Goto(done_lbl));
  il.MarkLabel(m2_lbl);
  il.AddInstruction(il.SetRegister(8, LLIL_TEMP(6), il.ShiftLeft(8, il.Register(8, LLIL_TEMP(6)), il.Const(1, 1))));
  il.MarkLabel(done_lbl);
  return il.Register(8, LLIL_TEMP(6));
}

// Evaluate MULX product supporting static CLR15/SET15 as well as Unknown SR.SU!
ExprId lift_mulx_prod(LowLevelILFunction& il, uint8_t reg_a, uint8_t reg_b, const DspModalState& modal) {
  const bool a_can_u = (reg_a == DSP_REG_AX0_L);
  const bool b_can_u = (reg_b == DSP_REG_AX1_L);
  if (modal.su_15 == DspTriState::False || (!a_can_u && !b_can_u)) {
    return lift_mul_prod(il, il.Register(2, reg_a), il.Register(2, reg_b), false, false, modal);
  }
  if (modal.su_15 == DspTriState::True) {
    return lift_mul_prod(il, il.Register(2, reg_a), il.Register(2, reg_b), a_can_u, b_can_u, modal);
  }
  LowLevelILLabel su_lbl, sgn_lbl, done_lbl;
  il.AddInstruction(il.If(il.Flag(DSP_FLAG_SU), su_lbl, sgn_lbl));
  il.MarkLabel(su_lbl);
  ExprId pu = lift_mul_prod(il, il.Register(2, reg_a), il.Register(2, reg_b), a_can_u, b_can_u, modal);
  il.AddInstruction(il.SetRegister(8, LLIL_TEMP(5), pu));
  il.AddInstruction(il.Goto(done_lbl));
  il.MarkLabel(sgn_lbl);
  ExprId ps = lift_mul_prod(il, il.Register(2, reg_a), il.Register(2, reg_b), false, false, modal);
  il.AddInstruction(il.SetRegister(8, LLIL_TEMP(5), ps));
  il.MarkLabel(done_lbl);
  return il.Register(8, LLIL_TEMP(5));
}

// Read pre-instruction inputs for parallel extension ops into LLIL_TEMP(10..13)
// so simultaneous main+ext ops (like swap `movr $ac0, $ax0.l : 'mv $ax0.l, $ac0.m`) are 100% exact!
void snapshot_ext_inputs(const DspInsn& insn, const DspModalState& modal, LowLevelILFunction& il) {
  if (!insn.has_ext) return;
  switch (insn.ext_op) {
    case DspExtOp::MV:
      il.AddInstruction(il.SetRegister(2, LLIL_TEMP(10), read_dsp_reg16(il, insn.ext_r1, modal)));
      break;
    case DspExtOp::S:
    case DspExtOp::SN:
      il.AddInstruction(il.SetRegister(2, LLIL_TEMP(10), read_dsp_reg16(il, insn.ext_r0, modal)));
      il.AddInstruction(il.SetRegister(2, LLIL_TEMP(11), il.Register(2, DSP_REG_AR0 + insn.ext_ar)));
      break;
    case DspExtOp::L:
    case DspExtOp::LN:
      il.AddInstruction(il.SetRegister(2, LLIL_TEMP(11), il.Register(2, DSP_REG_AR0 + insn.ext_ar)));
      break;
    case DspExtOp::LS:
    case DspExtOp::LSN:
    case DspExtOp::LSM:
    case DspExtOp::LSNM:
    case DspExtOp::SL:
    case DspExtOp::SLN:
    case DspExtOp::SLM:
    case DspExtOp::SLNM:
      il.AddInstruction(il.SetRegister(2, LLIL_TEMP(10), read_dsp_reg16(il, insn.ext_r1, modal)));
      il.AddInstruction(il.SetRegister(2, LLIL_TEMP(11), il.Register(2, DSP_REG_AR0)));
      il.AddInstruction(il.SetRegister(2, LLIL_TEMP(12), il.Register(2, DSP_REG_AR3)));
      break;
    case DspExtOp::LDAX:
    case DspExtOp::LDAXN:
    case DspExtOp::LDAXM:
    case DspExtOp::LDAXNM:
    case DspExtOp::LD:
    case DspExtOp::LDN:
    case DspExtOp::LDM:
    case DspExtOp::LDNM:
      il.AddInstruction(il.SetRegister(2, LLIL_TEMP(11), il.Register(2, DSP_REG_AR0 + insn.ext_ar)));
      il.AddInstruction(il.SetRegister(2, LLIL_TEMP(12), il.Register(2, DSP_REG_AR3)));
      break;
    default:
      break;
  }
}

void commit_ext_op(const DspInsn& insn, const DspModalState& modal, LowLevelILFunction& il) {
  if (!insn.has_ext) return;
  switch (insn.ext_op) {
    case DspExtOp::NONE:
      break;
    case DspExtOp::DR:
      update_ar_dec(il, insn.ext_ar, modal);
      break;
    case DspExtOp::IR:
      update_ar_inc(il, insn.ext_ar, modal);
      break;
    case DspExtOp::NR:
      update_ar_add_ix(il, insn.ext_ar, DSP_REG_IX0 + insn.ext_ar, modal);
      break;
    case DspExtOp::MV:
      write_reg16(il, insn.ext_r0, il.Register(2, LLIL_TEMP(10)), modal);
      break;
    case DspExtOp::S:
    case DspExtOp::SN:
      il.AddInstruction(
          il.Store(2, dmem_ea_from_word_expr(il, il.Register(2, LLIL_TEMP(11))), il.Register(2, LLIL_TEMP(10))));
      if (insn.ext_op == DspExtOp::S)
        update_ar_inc(il, insn.ext_ar, modal);
      else
        update_ar_add_ix(il, insn.ext_ar, DSP_REG_IX0 + insn.ext_ar, modal);
      break;
    case DspExtOp::L:
    case DspExtOp::LN:
      write_reg16(il, insn.ext_r0, il.Load(2, dmem_ea_from_word_expr(il, il.Register(2, LLIL_TEMP(11)))), modal);
      if (insn.ext_op == DspExtOp::L)
        update_ar_inc(il, insn.ext_ar, modal);
      else
        update_ar_add_ix(il, insn.ext_ar, DSP_REG_IX0 + insn.ext_ar, modal);
      break;
    case DspExtOp::LS:
    case DspExtOp::LSN:
    case DspExtOp::LSM:
    case DspExtOp::LSNM: {
      // Hardware order (Dolphin DSPIntExtOps): store MEM[$ar3] = $acS.m BEFORE loading MEM[$ar0]!
      il.AddInstruction(
          il.Store(2, dmem_ea_from_word_expr(il, il.Register(2, LLIL_TEMP(12))), il.Register(2, LLIL_TEMP(10))));
      write_reg16(il, insn.ext_r0, il.Load(2, dmem_ea_from_word_expr(il, il.Register(2, LLIL_TEMP(11)))), modal);
      const bool n = (insn.ext_op == DspExtOp::LSN || insn.ext_op == DspExtOp::LSNM);
      const bool m = (insn.ext_op == DspExtOp::LSM || insn.ext_op == DspExtOp::LSNM);
      if (n)
        update_ar_add_ix(il, 0, DSP_REG_IX0, modal);
      else
        update_ar_inc(il, 0, modal);
      if (m)
        update_ar_add_ix(il, 3, DSP_REG_IX3, modal);
      else
        update_ar_inc(il, 3, modal);
      break;
    }
    case DspExtOp::SL:
    case DspExtOp::SLN:
    case DspExtOp::SLM:
    case DspExtOp::SLNM: {
      // Hardware order (Dolphin DSPIntExtOps): store MEM[$ar0] = $acS.m BEFORE loading MEM[$ar3]!
      il.AddInstruction(
          il.Store(2, dmem_ea_from_word_expr(il, il.Register(2, LLIL_TEMP(11))), il.Register(2, LLIL_TEMP(10))));
      write_reg16(il, insn.ext_r0, il.Load(2, dmem_ea_from_word_expr(il, il.Register(2, LLIL_TEMP(12)))), modal);
      const bool n = (insn.ext_op == DspExtOp::SLN || insn.ext_op == DspExtOp::SLNM);
      const bool m = (insn.ext_op == DspExtOp::SLM || insn.ext_op == DspExtOp::SLNM);
      if (n)
        update_ar_add_ix(il, 0, DSP_REG_IX0, modal);
      else
        update_ar_inc(il, 0, modal);
      if (m)
        update_ar_add_ix(il, 3, DSP_REG_IX3, modal);
      else
        update_ar_inc(il, 3, modal);
      break;
    }
    case DspExtOp::LDAX:
    case DspExtOp::LDAXN:
    case DspExtOp::LDAXM:
    case DspExtOp::LDAXNM: {
      const uint8_t ax_idx = static_cast<uint8_t>(insn.ext_r0 - DSP_REG_AX0);
      write_reg16(il, DSP_REG_AX0_H + ax_idx, il.Load(2, dmem_ea_from_word_expr(il, il.Register(2, LLIL_TEMP(11)))),
                  modal);
      write_reg16(il, DSP_REG_AX0_L + ax_idx, il.Load(2, dmem_ea_from_word_expr(il, il.Register(2, LLIL_TEMP(12)))),
                  modal);
      const bool n = (insn.ext_op == DspExtOp::LDAXN || insn.ext_op == DspExtOp::LDAXNM);
      const bool m = (insn.ext_op == DspExtOp::LDAXM || insn.ext_op == DspExtOp::LDAXNM);
      if (n)
        update_ar_add_ix(il, insn.ext_ar, DSP_REG_IX0 + insn.ext_ar, modal);
      else
        update_ar_inc(il, insn.ext_ar, modal);
      if (m)
        update_ar_add_ix(il, 3, DSP_REG_IX3, modal);
      else
        update_ar_inc(il, 3, modal);
      break;
    }
    case DspExtOp::LD:
    case DspExtOp::LDN:
    case DspExtOp::LDM:
    case DspExtOp::LDNM: {
      write_reg16(il, insn.ext_r0, il.Load(2, dmem_ea_from_word_expr(il, il.Register(2, LLIL_TEMP(11)))), modal);
      write_reg16(il, insn.ext_r1, il.Load(2, dmem_ea_from_word_expr(il, il.Register(2, LLIL_TEMP(12)))), modal);
      const bool n = (insn.ext_op == DspExtOp::LDN || insn.ext_op == DspExtOp::LDNM);
      const bool m = (insn.ext_op == DspExtOp::LDM || insn.ext_op == DspExtOp::LDNM);
      if (n)
        update_ar_add_ix(il, insn.ext_ar, DSP_REG_IX0 + insn.ext_ar, modal);
      else
        update_ar_inc(il, insn.ext_ar, modal);
      if (m)
        update_ar_add_ix(il, 3, DSP_REG_IX3, modal);
      else
        update_ar_inc(il, 3, modal);
      break;
    }
  }
}

ExprId load_dmem_paged(LowLevelILFunction& il, uint16_t imm8, const DspModalState& modal) {
  if (modal.cr_known) {
    const uint16_t word_addr = static_cast<uint16_t>((static_cast<uint16_t>(modal.cr_page) << 8) | (imm8 & 0xFFu));
    return il.ConstPointer(4, dmem_word_to_va(word_addr));
  }
  ExprId page = il.ShiftLeft(2, il.And(2, il.Register(2, DSP_REG_CR), il.Const(2, 0xFFu)), il.Const(1, 8));
  return dmem_ea_from_word_expr(il, il.Or(2, page, il.Const(2, imm8 & 0xFFu)));
}

}  // namespace

// Architectural OpReadRegister (used by SR/SRR/MRR/SRS, LOOP/BLOOP, and extension stores/moves):
// Applies SET40 saturation for $acX.m, pop intrinsic for $st1, and sign-extension for $acX.h.
ExprId read_dsp_reg16(LowLevelILFunction& il, uint8_t reg, const DspModalState& modal) {
  if (reg >= DSP_REG_ST0 && reg <= DSP_REG_ST3) {
    il.AddInstruction(
        il.Intrinsic({RegisterOrFlag::Register(LLIL_TEMP(8))}, DSP_INTRIN_POP_ST0 + (reg - DSP_REG_ST0), {}));
    return il.Register(2, LLIL_TEMP(8));
  }
  if (reg == DSP_REG_AC0_M || reg == DSP_REG_AC1_M) {
    const uint32_t full_acc = (reg == DSP_REG_AC0_M) ? DSP_REG_AC0 : DSP_REG_AC1;
    const uint8_t acc_idx = (reg == DSP_REG_AC0_M) ? 0u : 1u;
    // When $acX is proven within signed 32-bit range (e.g. CLR, MOVR, MOVAX, SET40 LRI/LR to .m),
    // hardware SET40 saturation cannot clamp — return raw .m directly so constants & copies fold cleanly!
    if (modal.sxm_40 == DspTriState::False || modal.ac_fits_s32[acc_idx]) {
      return il.Register(2, reg);
    }
    if (modal.sxm_40 == DspTriState::True) {
      il.AddInstruction(
          il.Intrinsic({RegisterOrFlag::Register(LLIL_TEMP(8))}, DSP_INTRIN_SAT16, {il.Register(8, full_acc)}));
      return il.Register(2, LLIL_TEMP(8));
    }
    if (modal.sxm_40 == DspTriState::Unknown) {
      LowLevelILLabel s40_lbl, s16_lbl, done_lbl;
      il.AddInstruction(il.If(il.Flag(DSP_FLAG_SXM), s40_lbl, s16_lbl));
      il.MarkLabel(s40_lbl);
      il.AddInstruction(
          il.Intrinsic({RegisterOrFlag::Register(LLIL_TEMP(8))}, DSP_INTRIN_SAT16, {il.Register(8, full_acc)}));
      il.AddInstruction(il.Goto(done_lbl));
      il.MarkLabel(s16_lbl);
      il.AddInstruction(il.SetRegister(2, LLIL_TEMP(8), il.Register(2, reg)));
      il.MarkLabel(done_lbl);
      return il.Register(2, LLIL_TEMP(8));
    }
  }
  if (reg == DSP_REG_AC0_H || reg == DSP_REG_AC1_H) {
    return il.SignExtend(2, il.Register(1, reg));
  }
  if (reg == DSP_REG_PROD_H) {
    return il.ZeroExtend(2, il.Register(1, reg));
  }
  return il.Register(2, reg);
}

bool lift_dsp_instruction(Architecture* arch, const DspInsn& insn, uint64_t addr, const DspModalState& modal,
                          uint64_t if_skip_va, LowLevelILFunction& il, bool has_loop_tail) {
  if (!insn.valid) {
    il.AddInstruction(il.Undefined());
    return false;
  }
  bool terminated = false;

  // Snapshot pre-instruction inputs for parallel extension ops BEFORE main op mutates registers!
  snapshot_ext_inputs(insn, modal, il);

  auto commit_acc = [&](uint8_t acc_reg, ExprId val_expr, bool needs_sext40 = true) {
    il.AddInstruction(il.SetRegister(8, LLIL_TEMP(0), needs_sext40 ? sext40(il, val_expr) : val_expr));
    il.AddInstruction(il.SetRegister(8, acc_reg, il.Register(8, LLIL_TEMP(0))));
    update_flags_from_acc40(il, LLIL_TEMP(0), true);
  };

  // All callers pass already-40-bit-sign-extended inputs (`$ac*`, `s16 << 16`, `s32`, `u16`, `read_prod40`);
  // wrap only the 40-bit sum/difference output in sext40 to keep exact wraparound + clean HLIL!
  auto commit_add_acc = [&](uint8_t acc_reg, ExprId a_expr, ExprId b_expr) {
    il.AddInstruction(il.SetRegister(8, LLIL_TEMP(3), a_expr));
    il.AddInstruction(il.SetRegister(8, LLIL_TEMP(4), b_expr));
    il.AddInstruction(il.SetRegister(
        8, LLIL_TEMP(0), sext40(il, il.Add(8, il.Register(8, LLIL_TEMP(3)), il.Register(8, LLIL_TEMP(4))))));
    ExprId a40 = il.And(8, il.Register(8, LLIL_TEMP(3)), il.Const(8, 0xFFFFFFFFFFULL));
    ExprId r40 = il.And(8, il.Register(8, LLIL_TEMP(0)), il.Const(8, 0xFFFFFFFFFFULL));
    il.AddInstruction(il.SetFlag(DSP_FLAG_C, il.CompareUnsignedLessThan(8, r40, a40)));
    ExprId ov =
        il.CompareSignedLessThan(8,
                                 il.And(8, il.Xor(8, il.Register(8, LLIL_TEMP(3)), il.Register(8, LLIL_TEMP(0))),
                                        il.Xor(8, il.Register(8, LLIL_TEMP(4)), il.Register(8, LLIL_TEMP(0)))),
                                 il.Const(8, 0));
    il.AddInstruction(il.SetFlag(DSP_FLAG_O, ov));
    il.AddInstruction(il.SetRegister(8, acc_reg, il.Register(8, LLIL_TEMP(0))));
    update_flags_from_acc40(il, LLIL_TEMP(0), false);
  };

  auto commit_sub_acc = [&](uint8_t acc_reg, ExprId a_expr, ExprId b_expr, bool write_back) {
    il.AddInstruction(il.SetRegister(8, LLIL_TEMP(3), a_expr));
    il.AddInstruction(il.SetRegister(8, LLIL_TEMP(4), b_expr));
    il.AddInstruction(il.SetRegister(
        8, LLIL_TEMP(0), sext40(il, il.Sub(8, il.Register(8, LLIL_TEMP(3)), il.Register(8, LLIL_TEMP(4))))));
    ExprId a40 = il.And(8, il.Register(8, LLIL_TEMP(3)), il.Const(8, 0xFFFFFFFFFFULL));
    ExprId b40 = il.And(8, il.Register(8, LLIL_TEMP(4)), il.Const(8, 0xFFFFFFFFFFULL));
    il.AddInstruction(il.SetFlag(DSP_FLAG_C, il.CompareUnsignedGreaterEqual(8, a40, b40)));
    ExprId ov =
        il.CompareSignedLessThan(8,
                                 il.And(8, il.Xor(8, il.Register(8, LLIL_TEMP(3)), il.Register(8, LLIL_TEMP(4))),
                                        il.Xor(8, il.Register(8, LLIL_TEMP(3)), il.Register(8, LLIL_TEMP(0)))),
                                 il.Const(8, 0));
    il.AddInstruction(il.SetFlag(DSP_FLAG_O, ov));
    if (write_back) {
      il.AddInstruction(il.SetRegister(8, acc_reg, il.Register(8, LLIL_TEMP(0))));
    }
    update_flags_from_acc40(il, LLIL_TEMP(0), false);
  };

  auto jump_or_branch_to_va = [&](uint64_t tgt_va) {
    BNLowLevelILLabel* lbl = arch ? il.GetLabelForAddress(arch, tgt_va) : nullptr;
    if (lbl) {
      il.AddInstruction(il.Goto(*lbl));
    } else {
      il.AddInstruction(il.Jump(il.ConstPointer(4, tgt_va)));
    }
  };

  switch (insn.main_op) {
    case DspMainOp::NOP:
    case DspMainOp::NX:
      il.AddInstruction(il.Nop());
      break;

    case DspMainOp::HALT:
      il.AddInstruction(il.Intrinsic({}, DSP_INTRIN_HALT, {}));
      il.AddInstruction(il.NoReturn());
      terminated = true;
      break;

    case DspMainOp::DAR:
      update_ar_dec(il, insn.dst_reg, modal);
      break;
    case DspMainOp::IAR:
      update_ar_inc(il, insn.dst_reg, modal);
      break;
    case DspMainOp::SUBARN:
      update_ar_sub_ix(il, insn.dst_reg, DSP_REG_IX0 + (insn.dst_reg & 3u), modal);
      break;
    case DspMainOp::ADDARN:
      update_ar_add_ix(il, insn.dst_reg, insn.src_reg, modal);
      break;

    // Branches / Calls / Returns / IFcc
    case DspMainOp::Jcc: {
      const uint64_t tgt_va = imem_word_to_va(insn.imm);
      if (insn.cond == 0xFu) {
        jump_or_branch_to_va(tgt_va);
        terminated = true;
      } else {
        LowLevelILLabel t_lbl, f_lbl;
        BNLowLevelILLabel* existing_t = arch ? il.GetLabelForAddress(arch, tgt_va) : nullptr;
        // If this conditional Jcc is the last instruction of a hardware loop body, fallthrough
        // MUST execute the loop counter decrement & back-edge instead of jumping directly past it!
        BNLowLevelILLabel* existing_f =
            (!has_loop_tail && arch) ? il.GetLabelForAddress(arch, addr + insn.byte_len) : nullptr;
        il.AddInstruction(
            il.If(lift_cond(il, insn.cond), existing_t ? *existing_t : t_lbl, existing_f ? *existing_f : f_lbl));
        if (!existing_t) {
          il.MarkLabel(t_lbl);
          il.AddInstruction(il.Jump(il.ConstPointer(4, tgt_va)));
        }
        if (!existing_f) {
          il.MarkLabel(f_lbl);
        } else {
          terminated = true;
        }
      }
      break;
    }
    case DspMainOp::JRcc: {
      ExprId tgt = imem_ea_from_word_expr(il, il.Register(2, insn.src_reg));
      if (insn.cond == 0xFu) {
        il.AddInstruction(il.Jump(tgt));
        terminated = true;
      } else {
        LowLevelILLabel t_lbl, f_lbl;
        il.AddInstruction(il.If(lift_cond(il, insn.cond), t_lbl, f_lbl));
        il.MarkLabel(t_lbl);
        il.AddInstruction(il.Jump(tgt));
        il.MarkLabel(f_lbl);
      }
      break;
    }
    case DspMainOp::CALLcc: {
      const uint64_t tgt_va = imem_word_to_va(insn.imm);
      if (insn.cond == 0xFu) {
        il.AddInstruction(il.Call(il.ConstPointer(4, tgt_va)));
      } else {
        LowLevelILLabel t_lbl, f_lbl;
        il.AddInstruction(il.If(lift_cond(il, insn.cond), t_lbl, f_lbl));
        il.MarkLabel(t_lbl);
        il.AddInstruction(il.Call(il.ConstPointer(4, tgt_va)));
        il.MarkLabel(f_lbl);
      }
      break;
    }
    case DspMainOp::CALLRcc: {
      ExprId tgt = imem_ea_from_word_expr(il, il.Register(2, insn.src_reg));
      if (insn.cond == 0xFu) {
        il.AddInstruction(il.Call(tgt));
      } else {
        LowLevelILLabel t_lbl, f_lbl;
        il.AddInstruction(il.If(lift_cond(il, insn.cond), t_lbl, f_lbl));
        il.MarkLabel(t_lbl);
        il.AddInstruction(il.Call(tgt));
        il.MarkLabel(f_lbl);
      }
      break;
    }
    case DspMainOp::RETcc: {
      if (insn.cond == 0xFu) {
        il.AddInstruction(il.Return(imem_ea_from_word_expr(il, il.Register(2, DSP_REG_ST0))));
        terminated = true;
      } else {
        LowLevelILLabel t_lbl, f_lbl;
        il.AddInstruction(il.If(lift_cond(il, insn.cond), t_lbl, f_lbl));
        il.MarkLabel(t_lbl);
        il.AddInstruction(il.Return(imem_ea_from_word_expr(il, il.Register(2, DSP_REG_ST0))));
        il.MarkLabel(f_lbl);
      }
      break;
    }
    case DspMainOp::RTIcc: {
      if (insn.cond == 0xFu) {
        il.AddInstruction(il.Intrinsic({}, DSP_INTRIN_RTI, {}));
        il.AddInstruction(il.Return(imem_ea_from_word_expr(il, il.Register(2, DSP_REG_ST0))));
        terminated = true;
      } else {
        LowLevelILLabel t_lbl, f_lbl;
        il.AddInstruction(il.If(lift_cond(il, insn.cond), t_lbl, f_lbl));
        il.MarkLabel(t_lbl);
        il.AddInstruction(il.Intrinsic({}, DSP_INTRIN_RTI, {}));
        il.AddInstruction(il.Return(imem_ea_from_word_expr(il, il.Register(2, DSP_REG_ST0))));
        il.MarkLabel(f_lbl);
      }
      break;
    }
    case DspMainOp::IFcc: {
      if (insn.cond != 0xFu) {
        LowLevelILLabel t_lbl, f_lbl;
        BNLowLevelILLabel* existing_t = arch ? il.GetLabelForAddress(arch, addr + insn.byte_len) : nullptr;
        BNLowLevelILLabel* existing_f = arch ? il.GetLabelForAddress(arch, if_skip_va) : nullptr;
        il.AddInstruction(
            il.If(lift_cond(il, insn.cond), existing_t ? *existing_t : t_lbl, existing_f ? *existing_f : f_lbl));
        if (!existing_f) {
          il.MarkLabel(f_lbl);
          il.AddInstruction(il.Jump(il.ConstPointer(4, if_skip_va)));
        }
        if (!existing_t) {
          il.MarkLabel(t_lbl);
        } else {
          terminated = true;
        }
      }
      break;
    }

    // Status bit ops (SBCLR/SBSET touch bit (i & 7) + 6; bit 6 = LZ, bit 13 = AM)
    case DspMainOp::SBCLR: {
      const uint16_t bit = static_cast<uint16_t>((insn.imm & 7u) + 6u);
      il.AddInstruction(il.Intrinsic({}, DSP_INTRIN_SR_CLR_BIT, {il.Const(2, bit)}));
      if (bit == 6u) il.AddInstruction(il.SetFlag(DSP_FLAG_LZ, il.Const(0, 0)));
      if (bit == 13u) il.AddInstruction(il.SetFlag(DSP_FLAG_AM, il.Const(0, 0)));
      break;
    }
    case DspMainOp::SBSET: {
      const uint16_t bit = static_cast<uint16_t>((insn.imm & 7u) + 6u);
      il.AddInstruction(il.Intrinsic({}, DSP_INTRIN_SR_SET_BIT, {il.Const(2, bit)}));
      if (bit == 6u) il.AddInstruction(il.SetFlag(DSP_FLAG_LZ, il.Const(0, 1)));
      if (bit == 13u) il.AddInstruction(il.SetFlag(DSP_FLAG_AM, il.Const(0, 1)));
      break;
    }

    // Mode ops
    case DspMainOp::M2:
      il.AddInstruction(il.SetFlag(DSP_FLAG_AM, il.Const(0, 0)));
      break;
    case DspMainOp::M0:
      il.AddInstruction(il.SetFlag(DSP_FLAG_AM, il.Const(0, 1)));
      break;
    case DspMainOp::CLR15:
      il.AddInstruction(il.SetFlag(DSP_FLAG_SU, il.Const(0, 0)));
      break;
    case DspMainOp::SET15:
      il.AddInstruction(il.SetFlag(DSP_FLAG_SU, il.Const(0, 1)));
      break;
    case DspMainOp::SET16:
      il.AddInstruction(il.SetFlag(DSP_FLAG_SXM, il.Const(0, 0)));
      break;
    case DspMainOp::SET40:
      il.AddInstruction(il.SetFlag(DSP_FLAG_SXM, il.Const(0, 1)));
      break;

    // Shifts (exact LSR/ASR 64-imm6 and LSRN vs LSRNR direction!)
    case DspMainOp::LSL:
    case DspMainOp::ASL:
      commit_acc(insn.dst_reg, il.ShiftLeft(8, il.Register(8, insn.dst_reg), il.Const(1, insn.imm)));
      break;
    case DspMainOp::LSR: {
      const uint8_t sh = (insn.imm == 0) ? 0u : static_cast<uint8_t>(64u - insn.imm);
      if (sh == 0u) {
        commit_acc(insn.dst_reg, il.Register(8, insn.dst_reg), /*needs_sext40=*/false);
      } else {
        ExprId masked = il.And(8, il.Register(8, insn.dst_reg), il.Const(8, 0xFFFFFFFFFFULL));
        commit_acc(insn.dst_reg, il.LogicalShiftRight(8, masked, il.Const(1, sh)), /*needs_sext40=*/false);
      }
      break;
    }
    case DspMainOp::ASR: {
      const uint8_t sh = (insn.imm == 0) ? 0u : static_cast<uint8_t>(64u - insn.imm);
      commit_acc(insn.dst_reg, il.ArithShiftRight(8, il.Register(8, insn.dst_reg), il.Const(1, sh)),
                 /*needs_sext40=*/false);
      break;
    }
    case DspMainOp::LSL16:
      commit_acc(insn.dst_reg, il.ShiftLeft(8, il.Register(8, insn.dst_reg), il.Const(1, 16)), /*needs_sext40=*/true);
      break;
    case DspMainOp::LSR16:
      commit_acc(insn.dst_reg,
                 il.LogicalShiftRight(8, il.And(8, il.Register(8, insn.dst_reg), il.Const(8, 0xFFFFFFFFFFULL)),
                                      il.Const(1, 16)),
                 /*needs_sext40=*/false);
      break;
    case DspMainOp::ASR16:
      commit_acc(insn.dst_reg, il.ArithShiftRight(8, il.Register(8, insn.dst_reg), il.Const(1, 16)),
                 /*needs_sext40=*/false);
      break;
    case DspMainOp::LSRN:
    case DspMainOp::ASRN: {
      // LSRN/ASRN: shift $ac0 by signed 7-bit $ac1.m[0..6] (positive = RIGHT, negative = LEFT;
      // (val & 0x3F) == 0 including 0x40 => shift by 0).
      const bool arith = (insn.main_op == DspMainOp::ASRN);
      ExprId raw = il.LowPart(1, il.Register(2, DSP_REG_AC1_M));
      il.AddInstruction(il.SetRegister(1, LLIL_TEMP(5), raw));
      ExprId sh = il.ArithShiftRight(1, il.ShiftLeft(1, il.Register(1, LLIL_TEMP(5)), il.Const(1, 1)), il.Const(1, 1));
      il.AddInstruction(il.SetRegister(1, LLIL_TEMP(1), sh));
      LowLevelILLabel zero_lbl, nz_lbl, r_lbl, l_lbl, done_lbl;
      il.AddInstruction(
          il.If(il.CompareEqual(1, il.And(1, il.Register(1, LLIL_TEMP(5)), il.Const(1, 0x3Fu)), il.Const(1, 0)),
                zero_lbl, nz_lbl));
      il.MarkLabel(zero_lbl);
      il.AddInstruction(il.SetRegister(8, LLIL_TEMP(0), il.Register(8, DSP_REG_AC0)));
      il.AddInstruction(il.Goto(done_lbl));
      il.MarkLabel(nz_lbl);
      il.AddInstruction(
          il.If(il.CompareSignedGreaterEqual(1, il.Register(1, LLIL_TEMP(1)), il.Const(1, 0)), r_lbl, l_lbl));
      il.MarkLabel(r_lbl);
      ExprId rsrc =
          arith ? il.Register(8, DSP_REG_AC0) : il.And(8, il.Register(8, DSP_REG_AC0), il.Const(8, 0xFFFFFFFFFFULL));
      il.AddInstruction(il.SetRegister(8, LLIL_TEMP(0),
                                       arith ? il.ArithShiftRight(8, rsrc, il.Register(1, LLIL_TEMP(1)))
                                             : il.LogicalShiftRight(8, rsrc, il.Register(1, LLIL_TEMP(1)))));
      il.AddInstruction(il.Goto(done_lbl));
      il.MarkLabel(l_lbl);
      il.AddInstruction(il.SetRegister(
          8, LLIL_TEMP(0),
          sext40(il, il.ShiftLeft(8, il.Register(8, DSP_REG_AC0), il.Neg(1, il.Register(1, LLIL_TEMP(1)))))));
      il.MarkLabel(done_lbl);
      il.AddInstruction(il.SetRegister(8, DSP_REG_AC0, il.Register(8, LLIL_TEMP(0))));
      update_flags_from_acc40(il, LLIL_TEMP(0));
      break;
    }
    case DspMainOp::LSRNR:
    case DspMainOp::LSRNRX:
    case DspMainOp::ASRNR:
    case DspMainOp::ASRNRX: {
      // LSRNR*/ASRNR*: shift $acD by signed 7-bit src[0..6] (positive = LEFT, negative = RIGHT;
      // (val & 0x3F) == 0 including 0x40 => shift by 0).
      const bool arith = (insn.main_op == DspMainOp::ASRNR || insn.main_op == DspMainOp::ASRNRX);
      ExprId raw = il.LowPart(1, il.Register(2, insn.src_reg));
      il.AddInstruction(il.SetRegister(1, LLIL_TEMP(5), raw));
      ExprId sh = il.ArithShiftRight(1, il.ShiftLeft(1, il.Register(1, LLIL_TEMP(5)), il.Const(1, 1)), il.Const(1, 1));
      il.AddInstruction(il.SetRegister(1, LLIL_TEMP(1), sh));
      LowLevelILLabel zero_lbl, nz_lbl, l_lbl, r_lbl, done_lbl;
      il.AddInstruction(
          il.If(il.CompareEqual(1, il.And(1, il.Register(1, LLIL_TEMP(5)), il.Const(1, 0x3Fu)), il.Const(1, 0)),
                zero_lbl, nz_lbl));
      il.MarkLabel(zero_lbl);
      il.AddInstruction(il.SetRegister(8, LLIL_TEMP(0), il.Register(8, insn.dst_reg)));
      il.AddInstruction(il.Goto(done_lbl));
      il.MarkLabel(nz_lbl);
      il.AddInstruction(
          il.If(il.CompareSignedGreaterEqual(1, il.Register(1, LLIL_TEMP(1)), il.Const(1, 0)), l_lbl, r_lbl));
      il.MarkLabel(l_lbl);
      il.AddInstruction(il.SetRegister(
          8, LLIL_TEMP(0), sext40(il, il.ShiftLeft(8, il.Register(8, insn.dst_reg), il.Register(1, LLIL_TEMP(1))))));
      il.AddInstruction(il.Goto(done_lbl));
      il.MarkLabel(r_lbl);
      ExprId rsrc =
          arith ? il.Register(8, insn.dst_reg) : il.And(8, il.Register(8, insn.dst_reg), il.Const(8, 0xFFFFFFFFFFULL));
      il.AddInstruction(il.SetRegister(8, LLIL_TEMP(0),
                                       arith ? il.ArithShiftRight(8, rsrc, il.Neg(1, il.Register(1, LLIL_TEMP(1))))
                                             : il.LogicalShiftRight(8, rsrc, il.Neg(1, il.Register(1, LLIL_TEMP(1))))));
      il.MarkLabel(done_lbl);
      il.AddInstruction(il.SetRegister(8, insn.dst_reg, il.Register(8, LLIL_TEMP(0))));
      update_flags_from_acc40(il, LLIL_TEMP(0));
      break;
    }

    // Loads / Stores / Moves
    case DspMainOp::LRI:
      write_reg16(il, insn.dst_reg, il.Const(2, insn.imm), modal);
      break;
    case DspMainOp::LR:
      write_reg16(il, insn.dst_reg, il.Load(2, il.ConstPointer(4, dmem_word_to_va(insn.imm))), modal);
      break;
    case DspMainOp::SR:
      il.AddInstruction(
          il.Store(2, il.ConstPointer(4, dmem_word_to_va(insn.imm)), read_dsp_reg16(il, insn.src_reg, modal)));
      break;
    case DspMainOp::MRR:
      write_reg16(il, insn.dst_reg, read_dsp_reg16(il, insn.src_reg, modal), modal);
      break;
    case DspMainOp::SI: {
      // SI uses sign-extended 8-bit address (0x0000..0x007F or 0xFF80..0xFFFF), ignoring $CR!
      const uint16_t dmem_w = static_cast<uint16_t>(static_cast<int8_t>(insn.dst_reg));
      il.AddInstruction(il.Store(2, il.ConstPointer(4, dmem_word_to_va(dmem_w)), il.Const(2, insn.imm)));
      break;
    }
    case DspMainOp::LRIS: {
      const uint16_t v = static_cast<uint16_t>(static_cast<int16_t>(static_cast<int8_t>(insn.imm)));
      write_reg16(il, insn.dst_reg, il.Const(2, v), modal);
      break;
    }
    case DspMainOp::LRS:
      write_reg16(il, insn.dst_reg, il.Load(2, load_dmem_paged(il, insn.imm, modal)), modal);
      break;
    case DspMainOp::SRS:
    case DspMainOp::SRSH:
      il.AddInstruction(il.Store(2, load_dmem_paged(il, insn.imm, modal), read_dsp_reg16(il, insn.src_reg, modal)));
      break;

    case DspMainOp::LRR:
    case DspMainOp::LRRD:
    case DspMainOp::LRRI:
    case DspMainOp::LRRN:
      write_reg16(il, insn.dst_reg, il.Load(2, dmem_ea_from_word_expr(il, il.Register(2, DSP_REG_AR0 + insn.src_reg))),
                  modal);
      if (insn.main_op == DspMainOp::LRRD)
        update_ar_dec(il, insn.src_reg, modal);
      else if (insn.main_op == DspMainOp::LRRI)
        update_ar_inc(il, insn.src_reg, modal);
      else if (insn.main_op == DspMainOp::LRRN)
        update_ar_add_ix(il, insn.src_reg, DSP_REG_IX0 + insn.src_reg, modal);
      break;

    case DspMainOp::SRR:
    case DspMainOp::SRRD:
    case DspMainOp::SRRI:
    case DspMainOp::SRRN:
      il.AddInstruction(il.Store(2, dmem_ea_from_word_expr(il, il.Register(2, DSP_REG_AR0 + insn.dst_reg)),
                                 read_dsp_reg16(il, insn.src_reg, modal)));
      if (insn.main_op == DspMainOp::SRRD)
        update_ar_dec(il, insn.dst_reg, modal);
      else if (insn.main_op == DspMainOp::SRRI)
        update_ar_inc(il, insn.dst_reg, modal);
      else if (insn.main_op == DspMainOp::SRRN)
        update_ar_add_ix(il, insn.dst_reg, DSP_REG_IX0 + insn.dst_reg, modal);
      break;

    case DspMainOp::ILRR:
    case DspMainOp::ILRRD:
    case DspMainOp::ILRRI:
    case DspMainOp::ILRRN:
      write_reg16(il, insn.dst_reg, il.Load(2, imem_ea_from_word_expr(il, il.Register(2, DSP_REG_AR0 + insn.src_reg))),
                  modal);
      if (insn.main_op == DspMainOp::ILRRD)
        update_ar_dec(il, insn.src_reg, modal);
      else if (insn.main_op == DspMainOp::ILRRI)
        update_ar_inc(il, insn.src_reg, modal);
      else if (insn.main_op == DspMainOp::ILRRN)
        update_ar_add_ix(il, insn.src_reg, DSP_REG_IX0 + insn.src_reg, modal);
      break;

    // Immediate ALU & Logic
    case DspMainOp::ADDI:
      commit_add_acc(insn.dst_reg, il.Register(8, insn.dst_reg),
                     il.Const(8, static_cast<uint64_t>(static_cast<int64_t>(static_cast<int16_t>(insn.imm)) << 16)));
      break;
    case DspMainOp::ADDIS:
      commit_add_acc(insn.dst_reg, il.Register(8, insn.dst_reg),
                     il.Const(8, static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(insn.imm)) << 16)));
      break;
    case DspMainOp::CMPI: {
      const int64_t iv = static_cast<int64_t>(static_cast<int16_t>(insn.imm)) << 16;
      commit_sub_acc(insn.dst_reg, il.Register(8, insn.dst_reg), il.Const(8, static_cast<uint64_t>(iv)), false);
      break;
    }
    case DspMainOp::CMPIS: {
      const int64_t iv = static_cast<int64_t>(static_cast<int8_t>(insn.imm)) << 16;
      commit_sub_acc(insn.dst_reg, il.Register(8, insn.dst_reg), il.Const(8, static_cast<uint64_t>(iv)), false);
      break;
    }
    case DspMainOp::XORI: {
      const uint32_t parent_acc = (insn.dst_reg == DSP_REG_AC0_M) ? DSP_REG_AC0 : DSP_REG_AC1;
      il.AddInstruction(
          il.SetRegister(2, LLIL_TEMP(0), il.Xor(2, il.Register(2, insn.dst_reg), il.Const(2, insn.imm))));
      il.AddInstruction(il.SetRegister(2, insn.dst_reg, il.Register(2, LLIL_TEMP(0))));
      update_flags_from_u16(il, LLIL_TEMP(0), parent_acc);
      break;
    }
    case DspMainOp::ANDI: {
      const uint32_t parent_acc = (insn.dst_reg == DSP_REG_AC0_M) ? DSP_REG_AC0 : DSP_REG_AC1;
      il.AddInstruction(
          il.SetRegister(2, LLIL_TEMP(0), il.And(2, il.Register(2, insn.dst_reg), il.Const(2, insn.imm))));
      il.AddInstruction(il.SetRegister(2, insn.dst_reg, il.Register(2, LLIL_TEMP(0))));
      update_flags_from_u16(il, LLIL_TEMP(0), parent_acc);
      break;
    }
    case DspMainOp::ORI: {
      const uint32_t parent_acc = (insn.dst_reg == DSP_REG_AC0_M) ? DSP_REG_AC0 : DSP_REG_AC1;
      il.AddInstruction(il.SetRegister(2, LLIL_TEMP(0), il.Or(2, il.Register(2, insn.dst_reg), il.Const(2, insn.imm))));
      il.AddInstruction(il.SetRegister(2, insn.dst_reg, il.Register(2, LLIL_TEMP(0))));
      update_flags_from_u16(il, LLIL_TEMP(0), parent_acc);
      break;
    }
    case DspMainOp::ANDF:
      il.AddInstruction(il.SetFlag(
          DSP_FLAG_LZ,
          il.CompareEqual(2, il.And(2, il.Register(2, insn.dst_reg), il.Const(2, insn.imm)), il.Const(2, 0))));
      break;
    case DspMainOp::ANDCF:
      il.AddInstruction(il.SetFlag(
          DSP_FLAG_LZ,
          il.CompareEqual(2, il.And(2, il.Register(2, insn.dst_reg), il.Const(2, insn.imm)), il.Const(2, insn.imm))));
      break;

    // Bitwise reg ops
    case DspMainOp::XORR:
    case DspMainOp::XORC: {
      const uint32_t parent_acc = (insn.dst_reg == DSP_REG_AC0_M) ? DSP_REG_AC0 : DSP_REG_AC1;
      il.AddInstruction(
          il.SetRegister(2, LLIL_TEMP(0), il.Xor(2, il.Register(2, insn.dst_reg), il.Register(2, insn.src_reg))));
      il.AddInstruction(il.SetRegister(2, insn.dst_reg, il.Register(2, LLIL_TEMP(0))));
      update_flags_from_u16(il, LLIL_TEMP(0), parent_acc);
      break;
    }
    case DspMainOp::ANDR:
    case DspMainOp::ANDC: {
      const uint32_t parent_acc = (insn.dst_reg == DSP_REG_AC0_M) ? DSP_REG_AC0 : DSP_REG_AC1;
      il.AddInstruction(
          il.SetRegister(2, LLIL_TEMP(0), il.And(2, il.Register(2, insn.dst_reg), il.Register(2, insn.src_reg))));
      il.AddInstruction(il.SetRegister(2, insn.dst_reg, il.Register(2, LLIL_TEMP(0))));
      update_flags_from_u16(il, LLIL_TEMP(0), parent_acc);
      break;
    }
    case DspMainOp::ORR:
    case DspMainOp::ORC: {
      const uint32_t parent_acc = (insn.dst_reg == DSP_REG_AC0_M) ? DSP_REG_AC0 : DSP_REG_AC1;
      il.AddInstruction(
          il.SetRegister(2, LLIL_TEMP(0), il.Or(2, il.Register(2, insn.dst_reg), il.Register(2, insn.src_reg))));
      il.AddInstruction(il.SetRegister(2, insn.dst_reg, il.Register(2, LLIL_TEMP(0))));
      update_flags_from_u16(il, LLIL_TEMP(0), parent_acc);
      break;
    }
    case DspMainOp::NOT: {
      const uint32_t parent_acc = (insn.dst_reg == DSP_REG_AC0_M) ? DSP_REG_AC0 : DSP_REG_AC1;
      il.AddInstruction(il.SetRegister(2, LLIL_TEMP(0), il.Not(2, il.Register(2, insn.dst_reg))));
      il.AddInstruction(il.SetRegister(2, insn.dst_reg, il.Register(2, LLIL_TEMP(0))));
      update_flags_from_u16(il, LLIL_TEMP(0), parent_acc);
      break;
    }

    // 40-bit Accumulator ALU
    case DspMainOp::ADDR:
      commit_add_acc(insn.dst_reg, il.Register(8, insn.dst_reg),
                     il.ShiftLeft(8, il.SignExtend(8, il.Register(2, insn.src_reg)), il.Const(1, 16)));
      break;
    case DspMainOp::ADDAX:
      commit_add_acc(insn.dst_reg, il.Register(8, insn.dst_reg), il.SignExtend(8, il.Register(4, insn.src_reg)));
      break;
    case DspMainOp::ADDAXL:
      commit_add_acc(insn.dst_reg, il.Register(8, insn.dst_reg), il.ZeroExtend(8, il.Register(2, insn.src_reg)));
      break;
    case DspMainOp::ADD:
      commit_add_acc(insn.dst_reg, il.Register(8, insn.dst_reg), il.Register(8, insn.src_reg));
      break;
    case DspMainOp::ADDP:
      commit_add_acc(insn.dst_reg, il.Register(8, insn.dst_reg), read_prod40(il, modal));
      break;
    case DspMainOp::ADDPAXZ: {
      // $acD = RoundBankers($prod) + (SignExtend($axS) & ~0xFFFF); per Dolphin DSPIntMultiplier:
      // clears O = 0 and sets C = isCarryAdd(oldprod, res) against the pre-rounded oldprod!
      il.AddInstruction(il.SetRegister(8, LLIL_TEMP(2), read_prod40(il, modal)));
      ExprId rounded = round_acc_bankers(il, LLIL_TEMP(2));
      ExprId ax_hi = il.And(8, il.SignExtend(8, il.Register(4, insn.src_reg)), il.Const(8, ~0xFFFFULL));
      il.AddInstruction(il.SetRegister(8, LLIL_TEMP(0), sext40(il, il.Add(8, rounded, ax_hi))));
      ExprId old40 = il.And(8, il.Register(8, LLIL_TEMP(2)), il.Const(8, 0xFFFFFFFFFFULL));
      ExprId res40 = il.And(8, il.Register(8, LLIL_TEMP(0)), il.Const(8, 0xFFFFFFFFFFULL));
      il.AddInstruction(il.SetFlag(DSP_FLAG_C, il.CompareUnsignedLessThan(8, res40, old40)));
      il.AddInstruction(il.SetFlag(DSP_FLAG_O, il.Const(0, 0)));
      il.AddInstruction(il.SetRegister(8, insn.dst_reg, il.Register(8, LLIL_TEMP(0))));
      update_flags_from_acc40(il, LLIL_TEMP(0), false);
      break;
    }
    case DspMainOp::SUBR:
      commit_sub_acc(insn.dst_reg, il.Register(8, insn.dst_reg),
                     il.ShiftLeft(8, il.SignExtend(8, il.Register(2, insn.src_reg)), il.Const(1, 16)), true);
      break;
    case DspMainOp::SUBAX:
      commit_sub_acc(insn.dst_reg, il.Register(8, insn.dst_reg), il.SignExtend(8, il.Register(4, insn.src_reg)), true);
      break;
    case DspMainOp::SUB:
      commit_sub_acc(insn.dst_reg, il.Register(8, insn.dst_reg), il.Register(8, insn.src_reg), true);
      break;
    case DspMainOp::SUBP:
      commit_sub_acc(insn.dst_reg, il.Register(8, insn.dst_reg), read_prod40(il, modal), true);
      break;
    case DspMainOp::MOVR:
      commit_acc(insn.dst_reg, il.ShiftLeft(8, il.SignExtend(8, il.Register(2, insn.src_reg)), il.Const(1, 16)),
                 /*needs_sext40=*/false);
      break;
    case DspMainOp::MOVAX:
      commit_acc(insn.dst_reg, il.SignExtend(8, il.Register(4, insn.src_reg)), /*needs_sext40=*/false);
      break;
    case DspMainOp::MOV:
      commit_acc(insn.dst_reg, il.Register(8, insn.src_reg), /*needs_sext40=*/false);
      break;
    case DspMainOp::MOVP:
      commit_acc(insn.dst_reg, read_prod40(il, modal), /*needs_sext40=*/false);
      break;
    case DspMainOp::MOVPZ:
      il.AddInstruction(il.SetRegister(8, LLIL_TEMP(2), read_prod40(il, modal)));
      commit_acc(insn.dst_reg, round_acc_bankers(il, LLIL_TEMP(2)), /*needs_sext40=*/false);
      break;
    case DspMainOp::MOVNP:
      // Per Dolphin DSPIntMultiplier: UpdateSR64(acc) clears C=0, O=0.
      commit_acc(insn.dst_reg, il.Neg(8, read_prod40(il, modal)), /*needs_sext40=*/true);
      break;
    case DspMainOp::INCM:
      commit_add_acc(insn.dst_reg, il.Register(8, insn.dst_reg), il.Const(8, 0x10000ULL));
      break;
    case DspMainOp::INC:
      commit_add_acc(insn.dst_reg, il.Register(8, insn.dst_reg), il.Const(8, 1ULL));
      break;
    case DspMainOp::DECM:
      commit_sub_acc(insn.dst_reg, il.Register(8, insn.dst_reg), il.Const(8, 0x10000ULL), true);
      break;
    case DspMainOp::DEC:
      commit_sub_acc(insn.dst_reg, il.Register(8, insn.dst_reg), il.Const(8, 1ULL), true);
      break;
    case DspMainOp::NEG:
      commit_sub_acc(insn.dst_reg, il.Const(8, 0), il.Register(8, insn.dst_reg), true);
      break;
    case DspMainOp::ABS: {
      LowLevelILLabel neg_lbl, done_lbl;
      il.AddInstruction(il.SetRegister(8, LLIL_TEMP(0), il.Register(8, insn.dst_reg)));
      il.AddInstruction(
          il.If(il.CompareSignedLessThan(8, il.Register(8, LLIL_TEMP(0)), il.Const(8, 0)), neg_lbl, done_lbl));
      il.MarkLabel(neg_lbl);
      il.AddInstruction(il.SetRegister(8, LLIL_TEMP(0), sext40(il, il.Neg(8, il.Register(8, LLIL_TEMP(0))))));
      il.MarkLabel(done_lbl);
      il.AddInstruction(il.SetRegister(8, insn.dst_reg, il.Register(8, LLIL_TEMP(0))));
      update_flags_from_acc40(il, LLIL_TEMP(0));
      break;
    }
    case DspMainOp::CLR:
      commit_acc(insn.dst_reg, il.Const(8, 0), /*needs_sext40=*/false);
      break;
    case DspMainOp::CLRL: {
      // CLRL rounds full 40-bit accumulator half-to-even (zeroing .l) and updates SR!
      const uint8_t full_acc = static_cast<uint8_t>(DSP_REG_AC0 + (insn.dst_reg - DSP_REG_AC0_L));
      il.AddInstruction(il.SetRegister(8, LLIL_TEMP(2), il.Register(8, full_acc)));
      commit_acc(full_acc, round_acc_bankers(il, LLIL_TEMP(2)), /*needs_sext40=*/false);
      break;
    }
    case DspMainOp::CLRP:
      // Hardware CLRP writes magic tuple ($prod.l=0x0000, .m1=0xFFF0, .h=0x00FF, .m2=0x0010);
      // write full 8-byte DSP_REG_PROD so BN SSA sees a full definition with zero stale upper bytes.
      il.AddInstruction(il.SetRegister(8, DSP_REG_PROD, il.Const(8, 0x000000FFFFF00000ULL)));
      il.AddInstruction(il.SetRegister(2, DSP_REG_PROD_M2, il.Const(2, 0x0010)));
      break;
    case DspMainOp::CMP:
      commit_sub_acc(DSP_REG_AC0, il.Register(8, DSP_REG_AC0), il.Register(8, DSP_REG_AC1), false);
      break;
    case DspMainOp::CMPAXH:
      commit_sub_acc(insn.dst_reg, il.Register(8, insn.dst_reg),
                     il.ShiftLeft(8, il.SignExtend(8, il.Register(2, insn.src_reg)), il.Const(1, 16)), false);
      break;
    case DspMainOp::TST:
      il.AddInstruction(il.SetRegister(8, LLIL_TEMP(0), il.Register(8, insn.dst_reg)));
      update_flags_from_acc40(il, LLIL_TEMP(0));
      break;
    case DspMainOp::TSTPROD:
      il.AddInstruction(il.SetRegister(8, LLIL_TEMP(0), read_prod40(il, modal)));
      update_flags_from_acc40(il, LLIL_TEMP(0));
      break;
    case DspMainOp::TSTAXH:
      il.AddInstruction(il.SetRegister(2, LLIL_TEMP(0), il.Register(2, insn.src_reg)));
      update_flags_from_u16(il, LLIL_TEMP(0), 0);
      break;

    // Multipliers (SET15 affects ONLY MULX*, making .l operands unsigned and .h operands signed!)
    case DspMainOp::MULAXH:
      write_prod40(il,
                   lift_mul_prod(il, il.Register(2, DSP_REG_AX0_H), il.Register(2, DSP_REG_AX0_H), false, false, modal),
                   /*needs_sext40=*/false);
      break;
    case DspMainOp::MUL:
    case DspMainOp::MULC:
      write_prod40(il,
                   lift_mul_prod(il, il.Register(2, insn.dst_reg), il.Register(2, insn.src_reg), false, false, modal),
                   /*needs_sext40=*/false);
      break;
    case DspMainOp::MULX:
      write_prod40(il, lift_mulx_prod(il, insn.dst_reg, insn.src_reg, modal), /*needs_sext40=*/false);
      break;
    case DspMainOp::MADD:
    case DspMainOp::MADDC:
    case DspMainOp::MADDX: {
      // MADD/MADDC/MADDX are always signed (ignore SR.SU / SET15).
      ExprId p = lift_mul_prod(il, il.Register(2, insn.dst_reg), il.Register(2, insn.src_reg), false, false, modal);
      write_prod40(il, il.Add(8, read_prod40(il, modal), p), /*needs_sext40=*/true);
      break;
    }
    case DspMainOp::MSUB:
    case DspMainOp::MSUBC:
    case DspMainOp::MSUBX: {
      // MSUB/MSUBC/MSUBX are always signed (ignore SR.SU / SET15).
      ExprId p = lift_mul_prod(il, il.Register(2, insn.dst_reg), il.Register(2, insn.src_reg), false, false, modal);
      write_prod40(il, il.Sub(8, read_prod40(il, modal), p), /*needs_sext40=*/true);
      break;
    }
    case DspMainOp::MULMV:
    case DspMainOp::MULMVZ:
    case DspMainOp::MULAC:
    case DspMainOp::MULXMV:
    case DspMainOp::MULXMVZ:
    case DspMainOp::MULXAC:
    case DspMainOp::MULCMV:
    case DspMainOp::MULCMVZ:
    case DspMainOp::MULCAC: {
      // Save old $prod before overwriting, compute new $prod, then commit $acR!
      const bool is_x = (insn.main_op == DspMainOp::MULXMV || insn.main_op == DspMainOp::MULXMVZ ||
                         insn.main_op == DspMainOp::MULXAC);
      const bool is_ac =
          (insn.main_op == DspMainOp::MULAC || insn.main_op == DspMainOp::MULXAC || insn.main_op == DspMainOp::MULCAC);
      const bool is_mvz = (insn.main_op == DspMainOp::MULMVZ || insn.main_op == DspMainOp::MULXMVZ ||
                           insn.main_op == DspMainOp::MULCMVZ);
      il.AddInstruction(il.SetRegister(8, LLIL_TEMP(2), read_prod40(il, modal)));
      if (is_x) {
        write_prod40(il, lift_mulx_prod(il, insn.dst_reg, insn.src_reg, modal), /*needs_sext40=*/false);
      } else {
        write_prod40(il,
                     lift_mul_prod(il, il.Register(2, insn.dst_reg), il.Register(2, insn.src_reg), false, false, modal),
                     /*needs_sext40=*/false);
      }
      if (is_ac) {
        // Per Dolphin DSPIntMultiplier: MULAC/MULXAC/MULCAC use UpdateSR64(acc) (clear C=0, O=0).
        commit_acc(insn.dst2_reg, il.Add(8, il.Register(8, insn.dst2_reg), il.Register(8, LLIL_TEMP(2))),
                   /*needs_sext40=*/true);
      } else if (is_mvz) {
        commit_acc(insn.dst2_reg, round_acc_bankers(il, LLIL_TEMP(2)), /*needs_sext40=*/false);
      } else {
        commit_acc(insn.dst2_reg, il.Register(8, LLIL_TEMP(2)), /*needs_sext40=*/false);
      }
      break;
    }

    // Hardware loops are lowered by DspArchitecture::LiftFunction; standalone fallback emits Nop.
    case DspMainOp::LOOP:
    case DspMainOp::LOOPI:
    case DspMainOp::BLOOP:
    case DspMainOp::BLOOPI:
      il.AddInstruction(il.Nop());
      break;

    case DspMainOp::INVALID:
      il.AddInstruction(il.Undefined());
      break;
  }

  // Commit parallel extension writes & circular address updates using pre-instruction snapshots!
  commit_ext_op(insn, modal, il);
  return terminated;
}

}  // namespace wii::dsp
