#include <cstdint>

#include "ppc/architecture.hpp"
#include "ppc/registers.hpp"

namespace wii::ppc {

using namespace BinaryNinja;

namespace {

void maybe_record_cr1(LowLevelILFunction& il, const Instruction& insn) {
  if (!insn.flags.rc) {
    return;
  }
  // On PowerPC, Rc=1 on FP / Paired Singles copies FPSCR[FX,FEX,VX,OX] -> CR1.
  il.AddInstruction(il.SetFlag(cr_bit(1, 0), il.Flag(FLAG_FPSCR_FX)));
  il.AddInstruction(il.SetFlag(cr_bit(1, 1), il.Flag(FLAG_FPSCR_FEX)));
  il.AddInstruction(il.SetFlag(cr_bit(1, 2), il.Flag(FLAG_FPSCR_VX)));
  il.AddInstruction(il.SetFlag(cr_bit(1, 3), il.Flag(FLAG_FPSCR_OX)));
}

// Commit two independently computed lanes safely even when frD aliases frA/frB/frC.
void commit_ps_pair(LowLevelILFunction& il, Register frD, ExprId v0, ExprId v1, const Instruction& insn) {
  il.AddInstruction(il.SetRegister(8, LLIL_TEMP(0), v0));
  il.AddInstruction(il.SetRegister(8, LLIL_TEMP(1), v1));
  il.AddInstruction(il.SetRegister(8, map_fpr(frD), il.Register(8, LLIL_TEMP(0))));
  il.AddInstruction(il.SetRegister(8, map_fpr_ps1(frD), il.Register(8, LLIL_TEMP(1))));
  maybe_record_cr1(il, insn);
}

// Scalar single-precision broadcast: Fill(res) sets BOTH fD (ps0) and fD_ps1 (ps1).
void commit_scalar_single(LowLevelILFunction& il, Register frD, ExprId res, const Instruction& insn) {
  const uint32_t d0 = map_fpr(frD);
  const uint32_t d1 = map_fpr_ps1(frD);
  il.AddInstruction(il.SetRegister(8, d0, res));
  il.AddInstruction(il.SetRegister(8, d1, il.Register(8, d0)));
  maybe_record_cr1(il, insn);
}

// Scalar double-precision: SetPS0(res) modifies ONLY fD, leaving fD_ps1 untouched.
void commit_scalar_double(LowLevelILFunction& il, Register frD, ExprId res, const Instruction& insn) {
  il.AddInstruction(il.SetRegister(8, map_fpr(frD), res));
  maybe_record_cr1(il, insn);
}

void lift_psq_load(LowLevelILFunction& il, Register frD, ExprId ea_expr, bool update, uint32_t update_ra, uint32_t w,
                   uint32_t gqr_idx) {
  il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_expr));
  const uint32_t d0 = map_fpr(frD);
  const uint32_t d1 = map_fpr_ps1(frD);

  // Emit typed PSQ intrinsics for GQR0..7 so gqr_workflow specializes both the default
  // GQR0 == 0 float32 fast-path and any local/global non-zero GQR0..7 quantization formats.
  ExprId gqr_reg = il.Register(4, gqr(gqr_idx));
  if (w == 0) {
    il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(d0), RegisterOrFlag::Register(d1)}, INTRIN_PSQ_LOAD_PAIR,
                                   {il.Register(4, LLIL_TEMP(0)), gqr_reg}));
  } else {
    il.AddInstruction(
        il.Intrinsic({RegisterOrFlag::Register(d0)}, INTRIN_PSQ_LOAD_SINGLE, {il.Register(4, LLIL_TEMP(0)), gqr_reg}));
    il.AddInstruction(il.SetRegister(8, d1, il.FloatConstDouble(1.0)));
  }

  if (update && update_ra != REG_R0) {
    il.AddInstruction(il.SetRegister(4, update_ra, il.Register(4, LLIL_TEMP(0))));
  }
}

void lift_psq_store(LowLevelILFunction& il, Register frS, ExprId ea_expr, bool update, uint32_t update_ra, uint32_t w,
                    uint32_t gqr_idx) {
  il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_expr));
  const uint32_t s0 = map_fpr(frS);
  const uint32_t s1 = map_fpr_ps1(frS);

  ExprId gqr_reg = il.Register(4, gqr(gqr_idx));
  if (w == 0) {
    il.AddInstruction(il.Intrinsic({}, INTRIN_PSQ_STORE_PAIR,
                                   {il.Register(4, LLIL_TEMP(0)), il.Register(8, s0), il.Register(8, s1), gqr_reg}));
  } else {
    il.AddInstruction(
        il.Intrinsic({}, INTRIN_PSQ_STORE_SINGLE, {il.Register(4, LLIL_TEMP(0)), il.Register(8, s0), gqr_reg}));
  }

  if (update && update_ra != REG_R0) {
    il.AddInstruction(il.SetRegister(4, update_ra, il.Register(4, LLIL_TEMP(0))));
  }
}

void lift_select_lane(LowLevelILFunction& il, uint32_t dst_reg, ExprId a, ExprId c, ExprId b) {
  LowLevelILLabel t_lbl;
  LowLevelILLabel f_lbl;
  LowLevelILLabel done_lbl;
  il.AddInstruction(il.If(il.FloatCompareGreaterEqual(8, a, il.FloatConstDouble(0.0)), t_lbl, f_lbl));
  il.MarkLabel(t_lbl);
  il.AddInstruction(il.SetRegister(8, dst_reg, c));
  il.AddInstruction(il.Goto(done_lbl));
  il.MarkLabel(f_lbl);
  il.AddInstruction(il.SetRegister(8, dst_reg, b));
  il.MarkLabel(done_lbl);
}

}  // namespace

bool lift_fp(const Instruction& insn, uint32_t word, uint64_t /*addr*/, LowLevelILFunction& il) {
  const auto& ops = insn.operands;
  auto r0 = [&](Register fr) { return il.Register(8, map_fpr(fr)); };
  auto r1 = [&](Register fr) { return il.Register(8, map_fpr_ps1(fr)); };

  switch (insn.id) {
    // -------------------------------------------------------------------------
    // Scalar Floating-Point Loads & Stores
    // -------------------------------------------------------------------------
    case PPC_ID_LFS:
    case PPC_ID_LFSU: {
      const bool upd = (insn.id == PPC_ID_LFSU);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_dform(il, ops[1], !upd)));
      ExprId val = il.FloatConvert(8, il.Load(4, il.Register(4, LLIL_TEMP(0))));
      commit_scalar_single(il, ops[0].reg, val, insn);
      if (upd && ops[1].mem.reg != PPC_REG_GPR0) {
        il.AddInstruction(il.SetRegister(4, map_gpr(ops[1].mem.reg), il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_LFSX:
    case PPC_ID_LFSUX: {
      const bool upd = (insn.id == PPC_ID_LFSUX);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_xform(il, ops[1], ops[2], !upd)));
      ExprId val = il.FloatConvert(8, il.Load(4, il.Register(4, LLIL_TEMP(0))));
      commit_scalar_single(il, ops[0].reg, val, insn);
      const uint32_t ra_reg = xform_ra_reg(ops[1]);
      if (upd && ra_reg != REG_R0) {
        il.AddInstruction(il.SetRegister(4, ra_reg, il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_LFD:
    case PPC_ID_LFDU: {
      const bool upd = (insn.id == PPC_ID_LFDU);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_dform(il, ops[1], !upd)));
      commit_scalar_double(il, ops[0].reg, il.Load(8, il.Register(4, LLIL_TEMP(0))), insn);
      if (upd && ops[1].mem.reg != PPC_REG_GPR0) {
        il.AddInstruction(il.SetRegister(4, map_gpr(ops[1].mem.reg), il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_LFDX:
    case PPC_ID_LFDUX: {
      const bool upd = (insn.id == PPC_ID_LFDUX);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_xform(il, ops[1], ops[2], !upd)));
      commit_scalar_double(il, ops[0].reg, il.Load(8, il.Register(4, LLIL_TEMP(0))), insn);
      const uint32_t ra_reg = xform_ra_reg(ops[1]);
      if (upd && ra_reg != REG_R0) {
        il.AddInstruction(il.SetRegister(4, ra_reg, il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_STFS:
    case PPC_ID_STFSU: {
      const bool upd = (insn.id == PPC_ID_STFSU);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_dform(il, ops[1], !upd)));
      il.AddInstruction(il.Store(4, il.Register(4, LLIL_TEMP(0)), il.FloatConvert(4, r0(ops[0].reg))));
      if (upd && ops[1].mem.reg != PPC_REG_GPR0) {
        il.AddInstruction(il.SetRegister(4, map_gpr(ops[1].mem.reg), il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_STFSX:
    case PPC_ID_STFSUX: {
      const bool upd = (insn.id == PPC_ID_STFSUX);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_xform(il, ops[1], ops[2], !upd)));
      il.AddInstruction(il.Store(4, il.Register(4, LLIL_TEMP(0)), il.FloatConvert(4, r0(ops[0].reg))));
      const uint32_t ra_reg = xform_ra_reg(ops[1]);
      if (upd && ra_reg != REG_R0) {
        il.AddInstruction(il.SetRegister(4, ra_reg, il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_STFD:
    case PPC_ID_STFDU: {
      const bool upd = (insn.id == PPC_ID_STFDU);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_dform(il, ops[1], !upd)));
      il.AddInstruction(il.Store(8, il.Register(4, LLIL_TEMP(0)), r0(ops[0].reg)));
      if (upd && ops[1].mem.reg != PPC_REG_GPR0) {
        il.AddInstruction(il.SetRegister(4, map_gpr(ops[1].mem.reg), il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_STFDX:
    case PPC_ID_STFDUX: {
      const bool upd = (insn.id == PPC_ID_STFDUX);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_xform(il, ops[1], ops[2], !upd)));
      il.AddInstruction(il.Store(8, il.Register(4, LLIL_TEMP(0)), r0(ops[0].reg)));
      const uint32_t ra_reg = xform_ra_reg(ops[1]);
      if (upd && ra_reg != REG_R0) {
        il.AddInstruction(il.SetRegister(4, ra_reg, il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_STFIWX: {
      ExprId ea = ea_xform(il, ops[1], ops[2], true);
      il.AddInstruction(il.Store(4, ea, il.LowPart(4, r0(ops[0].reg))));
      return true;
    }

    // -------------------------------------------------------------------------
    // Scalar Floating-Point Arithmetic (Single -> Fill; Double -> SetPS0)
    // -------------------------------------------------------------------------
    case PPC_ID_FADDSx:
      commit_scalar_single(il, ops[0].reg, il.FloatAdd(8, r0(ops[1].reg), r0(ops[2].reg)), insn);
      return true;
    case PPC_ID_FSUBSx:
      commit_scalar_single(il, ops[0].reg, il.FloatSub(8, r0(ops[1].reg), r0(ops[2].reg)), insn);
      return true;
    case PPC_ID_FMULSx:
      commit_scalar_single(il, ops[0].reg, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), insn);
      return true;
    case PPC_ID_FDIVSx:
      commit_scalar_single(il, ops[0].reg, il.FloatDiv(8, r0(ops[1].reg), r0(ops[2].reg)), insn);
      return true;
    case PPC_ID_FMADDSx:
      commit_scalar_single(il, ops[0].reg,
                           il.FloatAdd(8, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), r0(ops[3].reg)), insn);
      return true;
    case PPC_ID_FMSUBSx:
      commit_scalar_single(il, ops[0].reg,
                           il.FloatSub(8, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), r0(ops[3].reg)), insn);
      return true;
    case PPC_ID_FNMADDSx:
      commit_scalar_single(
          il, ops[0].reg,
          il.FloatNeg(8, il.FloatAdd(8, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), r0(ops[3].reg))), insn);
      return true;
    case PPC_ID_FNMSUBSx:
      commit_scalar_single(
          il, ops[0].reg,
          il.FloatNeg(8, il.FloatSub(8, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), r0(ops[3].reg))), insn);
      return true;
    case PPC_ID_FRESx:
      commit_scalar_single(il, ops[0].reg, il.FloatDiv(8, il.FloatConstDouble(1.0), r0(ops[1].reg)), insn);
      return true;
    case PPC_ID_FRSPx:
      commit_scalar_single(il, ops[0].reg, il.FloatConvert(8, il.FloatConvert(4, r0(ops[1].reg))), insn);
      return true;

    case PPC_ID_FADDx:
      commit_scalar_double(il, ops[0].reg, il.FloatAdd(8, r0(ops[1].reg), r0(ops[2].reg)), insn);
      return true;
    case PPC_ID_FSUBx:
      commit_scalar_double(il, ops[0].reg, il.FloatSub(8, r0(ops[1].reg), r0(ops[2].reg)), insn);
      return true;
    case PPC_ID_FMULx:
      commit_scalar_double(il, ops[0].reg, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), insn);
      return true;
    case PPC_ID_FDIVx:
      commit_scalar_double(il, ops[0].reg, il.FloatDiv(8, r0(ops[1].reg), r0(ops[2].reg)), insn);
      return true;
    case PPC_ID_FMADDx:
      commit_scalar_double(il, ops[0].reg,
                           il.FloatAdd(8, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), r0(ops[3].reg)), insn);
      return true;
    case PPC_ID_FMSUBx:
      commit_scalar_double(il, ops[0].reg,
                           il.FloatSub(8, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), r0(ops[3].reg)), insn);
      return true;
    case PPC_ID_FNMADDx:
      commit_scalar_double(
          il, ops[0].reg,
          il.FloatNeg(8, il.FloatAdd(8, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), r0(ops[3].reg))), insn);
      return true;
    case PPC_ID_FNMSUBx:
      commit_scalar_double(
          il, ops[0].reg,
          il.FloatNeg(8, il.FloatSub(8, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), r0(ops[3].reg))), insn);
      return true;
    case PPC_ID_FRSQRTEx:
      commit_scalar_double(il, ops[0].reg, il.FloatDiv(8, il.FloatConstDouble(1.0), il.FloatSqrt(8, r0(ops[1].reg))),
                           insn);
      return true;

    case PPC_ID_FMRx:
      commit_scalar_double(il, ops[0].reg, r0(ops[1].reg), insn);
      return true;
    case PPC_ID_FNEGx:
      commit_scalar_double(il, ops[0].reg, il.FloatNeg(8, r0(ops[1].reg)), insn);
      return true;
    case PPC_ID_FABSx:
      commit_scalar_double(il, ops[0].reg, il.FloatAbs(8, r0(ops[1].reg)), insn);
      return true;
    case PPC_ID_FNABSx:
      commit_scalar_double(il, ops[0].reg, il.FloatNeg(8, il.FloatAbs(8, r0(ops[1].reg))), insn);
      return true;

    case PPC_ID_FSELx: {
      // fsel fD, fA, fC, fB -> fD = (fA >= 0.0) ? fC : fB
      lift_select_lane(il, LLIL_TEMP(0), r0(ops[1].reg), r0(ops[2].reg), r0(ops[3].reg));
      commit_scalar_double(il, ops[0].reg, il.Register(8, LLIL_TEMP(0)), insn);
      return true;
    }

    case PPC_ID_FCTIWx:
      commit_scalar_double(il, ops[0].reg, il.ZeroExtend(8, il.FloatToInt(4, il.RoundToInt(8, r0(ops[1].reg)))), insn);
      return true;

    case PPC_ID_FCTIWZx:
      commit_scalar_double(il, ops[0].reg, il.ZeroExtend(8, il.FloatToInt(4, il.FloatTrunc(8, r0(ops[1].reg)))), insn);
      return true;

    case PPC_ID_FCMPU:
    case PPC_ID_FCMPO: {
      const uint32_t crf = map_crf_index(ops[0].reg);
      il.AddInstruction(il.FloatSub(8, r0(ops[1].reg), r0(ops[2].reg), fw_cr(crf, SUF_F)));
      return true;
    }

    // -------------------------------------------------------------------------
    // FPSCR Management
    // -------------------------------------------------------------------------
    case PPC_ID_MFFSx:
      il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(map_fpr(ops[0].reg))}, INTRIN_MFFS, {}));
      maybe_record_cr1(il, insn);
      return true;
    case PPC_ID_MTFSFx: {
      const uint32_t fm = (word >> 17) & 0xFFu;
      il.AddInstruction(il.Intrinsic({}, INTRIN_MTFSF, {il.Const(4, fm), r0(ops[1].reg)}));
      maybe_record_cr1(il, insn);
      return true;
    }
    case PPC_ID_MTFSFIx: {
      const uint32_t crf = (word >> 23) & 0x7u;
      const uint32_t imm = (word >> 12) & 0xFu;
      il.AddInstruction(il.Intrinsic({}, INTRIN_MTFSFI, {il.Const(4, crf), il.Const(4, imm)}));
      maybe_record_cr1(il, insn);
      return true;
    }
    case PPC_ID_MTFSB0x: {
      const uint32_t bit = (word >> 21) & 0x1Fu;
      il.AddInstruction(il.Intrinsic({}, INTRIN_MTFSB0, {il.Const(4, bit)}));
      maybe_record_cr1(il, insn);
      return true;
    }
    case PPC_ID_MTFSB1x: {
      const uint32_t bit = (word >> 21) & 0x1Fu;
      il.AddInstruction(il.Intrinsic({}, INTRIN_MTFSB1, {il.Const(4, bit)}));
      maybe_record_cr1(il, insn);
      return true;
    }
    case PPC_ID_MCRFS: {
      const uint32_t crfD = (word >> 23) & 0x7u;
      const uint32_t crfS = (word >> 18) & 0x7u;
      if (crfS == 0) {
        for (uint32_t b = 0; b < 4; ++b) {
          il.AddInstruction(il.SetFlag(cr_bit(crfD, b), il.Flag(FLAG_FPSCR_FX + b)));
        }
        // Per PEM32 / 750CL: mcrfs clears copied sticky exception bits (FX and OX in field 0).
        il.AddInstruction(il.SetFlag(FLAG_FPSCR_FX, il.Const(0, 0)));
        il.AddInstruction(il.SetFlag(FLAG_FPSCR_OX, il.Const(0, 0)));
      } else {
        for (uint32_t b = 0; b < 4; ++b) {
          il.AddInstruction(il.SetFlag(cr_bit(crfD, b), il.Undefined()));
        }
      }
      return true;
    }

    // -------------------------------------------------------------------------
    // Gekko / Broadway Paired Singles: All 8 Quantized Load/Store Ops + dcbz_l
    // -------------------------------------------------------------------------
    case PPC_ID_PAIREDSINGLE_PSQ_L:
    case PPC_ID_PAIREDSINGLE_PSQ_LU: {
      const bool upd = (insn.id == PPC_ID_PAIREDSINGLE_PSQ_LU);
      const uint32_t w = static_cast<uint32_t>(ops[2].uimm) & 1u;
      const uint32_t i = static_cast<uint32_t>(ops[3].uimm) & 7u;
      lift_psq_load(il, ops[0].reg, ea_dform(il, ops[1], !upd), upd, map_gpr(ops[1].mem.reg), w, i);
      return true;
    }

    case PPC_ID_PAIREDSINGLE_PSQ_LX:
    case PPC_ID_PAIREDSINGLE_PSQ_LUX: {
      const bool upd = (insn.id == PPC_ID_PAIREDSINGLE_PSQ_LUX);
      const uint32_t w = static_cast<uint32_t>(ops[3].uimm) & 1u;
      const uint32_t i = static_cast<uint32_t>(ops[4].uimm) & 7u;
      lift_psq_load(il, ops[0].reg, ea_xform(il, ops[1], ops[2], !upd), upd, xform_ra_reg(ops[1]), w, i);
      return true;
    }

    case PPC_ID_PAIREDSINGLE_PSQ_ST:
    case PPC_ID_PAIREDSINGLE_PSQ_STU: {
      const bool upd = (insn.id == PPC_ID_PAIREDSINGLE_PSQ_STU);
      const uint32_t w = static_cast<uint32_t>(ops[2].uimm) & 1u;
      const uint32_t i = static_cast<uint32_t>(ops[3].uimm) & 7u;
      lift_psq_store(il, ops[0].reg, ea_dform(il, ops[1], !upd), upd, map_gpr(ops[1].mem.reg), w, i);
      return true;
    }

    case PPC_ID_PAIREDSINGLE_PSQ_STX:
    case PPC_ID_PAIREDSINGLE_PSQ_STUX: {
      const bool upd = (insn.id == PPC_ID_PAIREDSINGLE_PSQ_STUX);
      const uint32_t w = static_cast<uint32_t>(ops[3].uimm) & 1u;
      const uint32_t i = static_cast<uint32_t>(ops[4].uimm) & 7u;
      lift_psq_store(il, ops[0].reg, ea_xform(il, ops[1], ops[2], !upd), upd, xform_ra_reg(ops[1]), w, i);
      return true;
    }

    case PPC_ID_PAIREDSINGLE_DCBZ_L: {
      ExprId ea = ea_xform(il, ops[0], ops[1], true);
      il.AddInstruction(il.Intrinsic({}, INTRIN_DCBZ_L, {ea}));
      return true;
    }

    // -------------------------------------------------------------------------
    // Gekko / Broadway Paired Singles: All 29 ps_* Instructions
    // -------------------------------------------------------------------------
    case PPC_ID_PAIREDSINGLE_PS_ADDx:
      commit_ps_pair(il, ops[0].reg, il.FloatAdd(8, r0(ops[1].reg), r0(ops[2].reg)),
                     il.FloatAdd(8, r1(ops[1].reg), r1(ops[2].reg)), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_SUBx:
      commit_ps_pair(il, ops[0].reg, il.FloatSub(8, r0(ops[1].reg), r0(ops[2].reg)),
                     il.FloatSub(8, r1(ops[1].reg), r1(ops[2].reg)), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_MULx:
      commit_ps_pair(il, ops[0].reg, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)),
                     il.FloatMult(8, r1(ops[1].reg), r1(ops[2].reg)), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_DIVx:
      commit_ps_pair(il, ops[0].reg, il.FloatDiv(8, r0(ops[1].reg), r0(ops[2].reg)),
                     il.FloatDiv(8, r1(ops[1].reg), r1(ops[2].reg)), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_MULS0x:
      commit_ps_pair(il, ops[0].reg, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)),
                     il.FloatMult(8, r1(ops[1].reg), r0(ops[2].reg)), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_MULS1x:
      commit_ps_pair(il, ops[0].reg, il.FloatMult(8, r0(ops[1].reg), r1(ops[2].reg)),
                     il.FloatMult(8, r1(ops[1].reg), r1(ops[2].reg)), insn);
      return true;

    // A-form 4-operand: ops[0]=frD, ops[1]=frA, ops[2]=frC, ops[3]=frB
    case PPC_ID_PAIREDSINGLE_PS_MADDx:
      commit_ps_pair(il, ops[0].reg, il.FloatAdd(8, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), r0(ops[3].reg)),
                     il.FloatAdd(8, il.FloatMult(8, r1(ops[1].reg), r1(ops[2].reg)), r1(ops[3].reg)), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_MSUBx:
      commit_ps_pair(il, ops[0].reg, il.FloatSub(8, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), r0(ops[3].reg)),
                     il.FloatSub(8, il.FloatMult(8, r1(ops[1].reg), r1(ops[2].reg)), r1(ops[3].reg)), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_NMADDx:
      commit_ps_pair(il, ops[0].reg,
                     il.FloatNeg(8, il.FloatAdd(8, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), r0(ops[3].reg))),
                     il.FloatNeg(8, il.FloatAdd(8, il.FloatMult(8, r1(ops[1].reg), r1(ops[2].reg)), r1(ops[3].reg))),
                     insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_NMSUBx:
      commit_ps_pair(il, ops[0].reg,
                     il.FloatNeg(8, il.FloatSub(8, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), r0(ops[3].reg))),
                     il.FloatNeg(8, il.FloatSub(8, il.FloatMult(8, r1(ops[1].reg), r1(ops[2].reg)), r1(ops[3].reg))),
                     insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_MADDS0x:
      commit_ps_pair(il, ops[0].reg, il.FloatAdd(8, il.FloatMult(8, r0(ops[1].reg), r0(ops[2].reg)), r0(ops[3].reg)),
                     il.FloatAdd(8, il.FloatMult(8, r1(ops[1].reg), r0(ops[2].reg)), r1(ops[3].reg)), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_MADDS1x:
      commit_ps_pair(il, ops[0].reg, il.FloatAdd(8, il.FloatMult(8, r0(ops[1].reg), r1(ops[2].reg)), r0(ops[3].reg)),
                     il.FloatAdd(8, il.FloatMult(8, r1(ops[1].reg), r1(ops[2].reg)), r1(ops[3].reg)), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_SUM0x:
      // ps0 = frA.ps0 + frB.ps1, ps1 = frC.ps1
      commit_ps_pair(il, ops[0].reg, il.FloatAdd(8, r0(ops[1].reg), r1(ops[3].reg)), r1(ops[2].reg), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_SUM1x:
      // ps0 = frC.ps0, ps1 = frA.ps0 + frB.ps1
      commit_ps_pair(il, ops[0].reg, r0(ops[2].reg), il.FloatAdd(8, r0(ops[1].reg), r1(ops[3].reg)), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_SELx:
      lift_select_lane(il, LLIL_TEMP(0), r0(ops[1].reg), r0(ops[2].reg), r0(ops[3].reg));
      lift_select_lane(il, LLIL_TEMP(1), r1(ops[1].reg), r1(ops[2].reg), r1(ops[3].reg));
      il.AddInstruction(il.SetRegister(8, map_fpr(ops[0].reg), il.Register(8, LLIL_TEMP(0))));
      il.AddInstruction(il.SetRegister(8, map_fpr_ps1(ops[0].reg), il.Register(8, LLIL_TEMP(1))));
      maybe_record_cr1(il, insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_RESx:
      commit_ps_pair(il, ops[0].reg, il.FloatDiv(8, il.FloatConstDouble(1.0), r0(ops[1].reg)),
                     il.FloatDiv(8, il.FloatConstDouble(1.0), r1(ops[1].reg)), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_RSQRTEx:
      commit_ps_pair(il, ops[0].reg, il.FloatDiv(8, il.FloatConstDouble(1.0), il.FloatSqrt(8, r0(ops[1].reg))),
                     il.FloatDiv(8, il.FloatConstDouble(1.0), il.FloatSqrt(8, r1(ops[1].reg))), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_MRx:
      commit_ps_pair(il, ops[0].reg, r0(ops[1].reg), r1(ops[1].reg), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_NEGx:
      commit_ps_pair(il, ops[0].reg, il.FloatNeg(8, r0(ops[1].reg)), il.FloatNeg(8, r1(ops[1].reg)), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_ABSx:
      commit_ps_pair(il, ops[0].reg, il.FloatAbs(8, r0(ops[1].reg)), il.FloatAbs(8, r1(ops[1].reg)), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_NABSx:
      commit_ps_pair(il, ops[0].reg, il.FloatNeg(8, il.FloatAbs(8, r0(ops[1].reg))),
                     il.FloatNeg(8, il.FloatAbs(8, r1(ops[1].reg))), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_MERGE00x:
      commit_ps_pair(il, ops[0].reg, r0(ops[1].reg), r0(ops[2].reg), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_MERGE01x:
      commit_ps_pair(il, ops[0].reg, r0(ops[1].reg), r1(ops[2].reg), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_MERGE10x:
      commit_ps_pair(il, ops[0].reg, r1(ops[1].reg), r0(ops[2].reg), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_MERGE11x:
      commit_ps_pair(il, ops[0].reg, r1(ops[1].reg), r1(ops[2].reg), insn);
      return true;

    case PPC_ID_PAIREDSINGLE_PS_CMPU0:
    case PPC_ID_PAIREDSINGLE_PS_CMPO0: {
      const uint32_t crf = map_crf_index(ops[0].reg);
      il.AddInstruction(il.FloatSub(8, r0(ops[1].reg), r0(ops[2].reg), fw_cr(crf, SUF_F)));
      return true;
    }

    case PPC_ID_PAIREDSINGLE_PS_CMPU1:
    case PPC_ID_PAIREDSINGLE_PS_CMPO1: {
      const uint32_t crf = map_crf_index(ops[0].reg);
      il.AddInstruction(il.FloatSub(8, r1(ops[1].reg), r1(ops[2].reg), fw_cr(crf, SUF_F)));
      return true;
    }

    default:
      return false;
  }
}

}  // namespace wii::ppc
