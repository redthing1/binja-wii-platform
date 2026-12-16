#include <cstdint>

#include "ppc/architecture.hpp"
#include "ppc/registers.hpp"
#include "ppc/spr_table.hpp"
#include "util.hpp"

namespace wii::ppc {

using namespace BinaryNinja;

ExprId ea_dform(LowLevelILFunction& il, const Operand& mem_op, bool ra_or_zero) {
  const int32_t disp = mem_op.mem.offset;
  if (ra_or_zero && mem_op.mem.reg == PPC_REG_GPR0) {
    return il.ConstPointer(4, static_cast<uint32_t>(disp));
  }
  const uint32_t ra = map_gpr(mem_op.mem.reg);
  if (disp == 0) {
    return il.Register(4, ra);
  }
  return il.Add(4, il.Register(4, ra), il.Const(4, static_cast<uint32_t>(disp)));
}

ExprId ea_xform(LowLevelILFunction& il, const Operand& ra_op, const Operand& rb_op, bool ra_or_zero) {
  const uint32_t rb = map_gpr(rb_op.reg);
  const bool is_r0 = (ra_op.cls == PPC_OP_UIMM || ra_op.reg == PPC_REG_GPR0);
  if (ra_or_zero && is_r0) {
    return il.Register(4, rb);
  }
  const uint32_t ra = is_r0 ? REG_R0 : map_gpr(ra_op.reg);
  return il.Add(4, il.Register(4, ra), il.Register(4, rb));
}

uint32_t xform_ra_reg(const Operand& ra_op) {
  return (ra_op.cls == PPC_OP_UIMM || ra_op.reg == PPC_REG_GPR0) ? REG_R0 : map_gpr(ra_op.reg);
}

namespace {

uint32_t ppc_mask32(uint32_t mb, uint32_t me) {
  const uint32_t m_begin = 0xFFFFFFFFu >> (mb & 31u);
  const uint32_t m_end = 0xFFFFFFFFu << (31u - (me & 31u));
  return (mb <= me) ? (m_begin & m_end) : (m_begin | m_end);
}

ExprId reg_or_zero(LowLevelILFunction& il, const Operand& op) {
  if (op.cls == PPC_OP_UIMM || op.reg == PPC_REG_GPR0) {
    return il.Const(4, 0);
  }
  return il.Register(4, map_gpr(op.reg));
}

uint32_t alu_fw(bool rc, bool oe, bool ca) {
  if (rc && oe && ca) return FW_CR0_S_OV_CA;
  if (rc && oe) return FW_CR0_S_OV;
  if (rc && ca) return FW_CR0_S_CA;
  if (rc) return FW_CR0_S;
  if (oe && ca) return FW_XER_OV_CA;
  if (oe) return FW_XER_OV;
  if (ca) return FW_XER_CA;
  return FW_NONE;
}

// Bit-exact simplified (rotl32(src, sh) & mask) expression for rlwinm/rlwimi.
ExprId lift_rotl_masked(LowLevelILFunction& il, ExprId src, uint32_t sh, uint32_t mb, uint32_t me) {
  const uint32_t mask = ppc_mask32(mb, me);
  sh &= 31u;
  mb &= 31u;
  me &= 31u;

  if (sh == 0) {
    return mask == 0xFFFFFFFFu ? src : il.And(4, src, il.Const(4, mask));
  }
  if (mb <= me) {
    if (me + sh <= 31u) {
      // Pure left shift (no bits wrap around bit 31->0).
      ExprId shifted = il.ShiftLeft(4, src, il.Const(4, sh));
      const uint32_t full_lshift_mask = 0xFFFFFFFFu << sh;
      if (mask == full_lshift_mask) {
        return shifted;
      }
      return il.And(4, shifted, il.Const(4, mask));
    }
    if (mb + sh >= 32u) {
      // Pure logical right shift (every selected bit wraps around).
      const uint32_t rsh = 32u - sh;
      ExprId shifted = il.LogicalShiftRight(4, src, il.Const(4, rsh));
      const uint32_t full_rshift_mask = 0xFFFFFFFFu >> rsh;
      if (mask == full_rshift_mask) {
        return shifted;
      }
      return il.And(4, shifted, il.Const(4, mask));
    }
  }
  ExprId rot = il.RotateLeft(4, src, il.Const(4, sh));
  return mask == 0xFFFFFFFFu ? rot : il.And(4, rot, il.Const(4, mask));
}

ExprId build_bo_bi_cond(LowLevelILFunction& il, uint32_t bo, uint32_t bi) {
  // PPC BO bits (MSB-0 of 5-bit BO, i.e., bit 4 = 0x10 down to bit 0 = 0x01):
  //   bit 4 (0x10): 1 = ignore CR, 0 = test CR[bi]
  //   bit 3 (0x08): expected CR[bi] value (1 = true, 0 = false)
  //   bit 2 (0x04): 1 = ignore CTR, 0 = decrement CTR and test
  //   bit 1 (0x02): 1 = branch if CTR == 0, 0 = branch if CTR != 0
  const bool check_cr = ((bo & 0x10u) == 0);
  const bool cr_true = ((bo & 0x08u) != 0);
  const bool check_ctr = ((bo & 0x04u) == 0);
  const bool ctr_zero = ((bo & 0x02u) != 0);

  ExprId ctr_cond = 0;
  if (check_ctr) {
    il.AddInstruction(il.SetRegister(4, REG_CTR, il.Sub(4, il.Register(4, REG_CTR), il.Const(4, 1))));
    ctr_cond = ctr_zero ? il.CompareEqual(4, il.Register(4, REG_CTR), il.Const(4, 0))
                        : il.CompareNotEqual(4, il.Register(4, REG_CTR), il.Const(4, 0));
  }

  ExprId cr_cond = 0;
  if (check_cr) {
    const uint32_t cr = (bi >> 2) & 7u;
    const uint32_t bit = bi & 3u;
    if (bit == 0) {
      cr_cond = il.FlagGroup(sem_flag_group(cr, cr_true ? COND_LT : COND_GE));
    } else if (bit == 1) {
      cr_cond = il.FlagGroup(sem_flag_group(cr, cr_true ? COND_GT : COND_LE));
    } else if (bit == 2) {
      cr_cond = il.FlagGroup(sem_flag_group(cr, cr_true ? COND_EQ : COND_NE));
    } else {
      cr_cond = cr_true ? il.Flag(bi & 31u) : il.Not(0, il.Flag(bi & 31u));
    }
  }

  if (check_ctr && check_cr) {
    return il.And(0, ctr_cond, cr_cond);
  }
  if (check_ctr) {
    return ctr_cond;
  }
  if (check_cr) {
    return cr_cond;
  }
  return 0;  // Unconditional
}

void lift_byte_swap_load(LowLevelILFunction& il, uint32_t dst, ExprId ea, size_t width) {
  il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea));
  ExprId b0 = il.ZeroExtend(4, il.Load(1, il.Register(4, LLIL_TEMP(0))));
  ExprId b1 = il.ShiftLeft(4, il.ZeroExtend(4, il.Load(1, il.Add(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, 1)))),
                           il.Const(4, 8));
  if (width == 2) {
    il.AddInstruction(il.SetRegister(4, dst, il.Or(4, b0, b1)));
    return;
  }
  ExprId b2 = il.ShiftLeft(4, il.ZeroExtend(4, il.Load(1, il.Add(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, 2)))),
                           il.Const(4, 16));
  ExprId b3 = il.ShiftLeft(4, il.ZeroExtend(4, il.Load(1, il.Add(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, 3)))),
                           il.Const(4, 24));
  il.AddInstruction(il.SetRegister(4, dst, il.Or(4, il.Or(4, b0, b1), il.Or(4, b2, b3))));
}

void lift_byte_swap_store(LowLevelILFunction& il, uint32_t src, ExprId ea, size_t width) {
  il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea));
  il.AddInstruction(il.Store(1, il.Register(4, LLIL_TEMP(0)), il.LowPart(1, il.Register(4, src))));
  il.AddInstruction(il.Store(1, il.Add(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, 1)),
                             il.LowPart(1, il.LogicalShiftRight(4, il.Register(4, src), il.Const(4, 8)))));
  if (width == 4) {
    il.AddInstruction(il.Store(1, il.Add(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, 2)),
                               il.LowPart(1, il.LogicalShiftRight(4, il.Register(4, src), il.Const(4, 16)))));
    il.AddInstruction(il.Store(1, il.Add(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, 3)),
                               il.LowPart(1, il.LogicalShiftRight(4, il.Register(4, src), il.Const(4, 24)))));
  }
}

void lift_trap_cond(LowLevelILFunction& il, uint32_t to, ExprId a, ExprId b) {
  if (to == 0) {
    il.AddInstruction(il.Nop());
    return;
  }
  if (to == 31) {
    il.AddInstruction(il.Trap(0));
    return;
  }
  ExprId cond = 0;
  auto add_cond = [&](ExprId c) { cond = (cond == 0) ? c : il.Or(0, cond, c); };
  if (to & 0x10u) add_cond(il.CompareSignedLessThan(4, a, b));
  if (to & 0x08u) add_cond(il.CompareSignedGreaterThan(4, a, b));
  if (to & 0x04u) add_cond(il.CompareEqual(4, a, b));
  if (to & 0x02u) add_cond(il.CompareUnsignedLessThan(4, a, b));
  if (to & 0x01u) add_cond(il.CompareUnsignedGreaterThan(4, a, b));

  LowLevelILLabel trap_lbl;
  LowLevelILLabel ok_lbl;
  il.AddInstruction(il.If(cond, trap_lbl, ok_lbl));
  il.MarkLabel(trap_lbl);
  il.AddInstruction(il.Trap(0));
  il.MarkLabel(ok_lbl);
}

}  // namespace

bool lift_core(const Instruction& insn, uint32_t word, uint64_t addr, LowLevelILFunction& il) {
  const auto& ops = insn.operands;
  const bool rc = insn.flags.rc != 0;
  const bool oe = insn.flags.oe != 0;
  auto g = [&](Register r) { return il.Register(4, map_gpr(r)); };

  switch (insn.id) {
    case PPC_ID_NOP:
    case PPC_ID_XNOP:
      il.AddInstruction(il.Nop());
      return true;

    // -------------------------------------------------------------------------
    // Branches & Calls
    // -------------------------------------------------------------------------
    case PPC_ID_Bx: {
      const uint64_t target = ops[0].label & 0xFFFFFFFFULL;
      if (insn.flags.lk) {
        if (target == ((addr + 4) & 0xFFFFFFFFULL)) {
          // PIC idiom: bl $+4 sets LR = next PC without a call.
          il.AddInstruction(il.SetRegister(4, REG_LR, il.ConstPointer(4, (addr + 4) & 0xFFFFFFFFULL)));
        } else {
          il.AddInstruction(il.Call(il.ConstPointer(4, target)));
        }
      } else {
        emit_jump_to_target(il, target);
      }
      return true;
    }

    case PPC_ID_BCx: {
      const uint32_t bo = static_cast<uint32_t>(ops[0].uimm);
      const uint32_t bi = static_cast<uint32_t>(ops[1].uimm);
      const uint64_t target = ops[2].label & 0xFFFFFFFFULL;
      const uint64_t next_pc = (addr + 4) & 0xFFFFFFFFULL;
      // When target == next_pc and !lk, GetInstructionInfo intentionally omits branch edges so
      // next_pc remains in the same basic block; avoid emitting an out-of-block LLIL_JUMP here!
      if (!insn.flags.lk && target == next_pc) {
        if ((bo & 0x04u) == 0) {
          il.AddInstruction(il.SetRegister(4, REG_CTR, il.Sub(4, il.Register(4, REG_CTR), il.Const(4, 1))));
        } else {
          il.AddInstruction(il.Nop());
        }
        return true;
      }
      ExprId cond = build_bo_bi_cond(il, bo, bi);
      if (cond == 0) {
        if (insn.flags.lk) {
          if (target == next_pc) {
            il.AddInstruction(il.SetRegister(4, REG_LR, il.ConstPointer(4, next_pc)));
          } else {
            il.AddInstruction(il.Call(il.ConstPointer(4, target)));
          }
        } else {
          emit_jump_to_target(il, target);
        }
      } else {
        LowLevelILLabel t_lbl;
        LowLevelILLabel f_lbl;
        BNLowLevelILLabel* existing_t = !insn.flags.lk ? safe_label_for_addr(il, target) : nullptr;
        BNLowLevelILLabel* existing_f = safe_label_for_addr(il, next_pc);
        il.AddInstruction(il.If(cond, existing_t ? *existing_t : t_lbl, existing_f ? *existing_f : f_lbl));
        if (!existing_t) {
          il.MarkLabel(t_lbl);
          if (insn.flags.lk) {
            if (target == next_pc) {
              il.AddInstruction(il.SetRegister(4, REG_LR, il.ConstPointer(4, next_pc)));
            } else {
              il.AddInstruction(il.Call(il.ConstPointer(4, target)));
            }
            if (existing_f) {
              il.AddInstruction(il.Goto(*existing_f));
            } else {
              il.AddInstruction(il.Goto(f_lbl));
            }
          } else {
            il.AddInstruction(il.Jump(il.ConstPointer(4, target)));
          }
        }
        if (!existing_f) {
          il.MarkLabel(f_lbl);
        }
      }
      return true;
    }

    case PPC_ID_BCLRx: {
      const uint32_t bo = static_cast<uint32_t>(ops[0].uimm);
      const uint32_t bi = static_cast<uint32_t>(ops[1].uimm);
      ExprId cond = build_bo_bi_cond(il, bo, bi);
      auto emit_lr_action = [&]() {
        if (insn.flags.lk) {
          il.AddInstruction(il.Call(il.Register(4, REG_LR)));
        } else {
          il.AddInstruction(il.Return(il.Register(4, REG_LR)));
        }
      };
      if (cond == 0) {
        emit_lr_action();
      } else {
        LowLevelILLabel t_lbl;
        LowLevelILLabel f_lbl;
        il.AddInstruction(il.If(cond, t_lbl, f_lbl));
        il.MarkLabel(t_lbl);
        emit_lr_action();
        if (insn.flags.lk) {
          il.AddInstruction(il.Goto(f_lbl));
        }
        il.MarkLabel(f_lbl);
      }
      return true;
    }

    case PPC_ID_BCCTRx: {
      const uint32_t bo = static_cast<uint32_t>(ops[0].uimm);
      const uint32_t bi = static_cast<uint32_t>(ops[1].uimm);
      // Per PowerPC Book I, bcctr never decrements CTR (BO[2] == 0 is reserved).
      ExprId cond = build_bo_bi_cond(il, bo | 4u, bi);
      auto emit_ctr_action = [&]() {
        if (insn.flags.lk) {
          il.AddInstruction(il.Call(il.Register(4, REG_CTR)));
        } else {
          il.AddInstruction(il.Jump(il.Register(4, REG_CTR)));
        }
      };
      if (cond == 0) {
        emit_ctr_action();
      } else {
        LowLevelILLabel t_lbl;
        LowLevelILLabel f_lbl;
        il.AddInstruction(il.If(cond, t_lbl, f_lbl));
        il.MarkLabel(t_lbl);
        emit_ctr_action();
        if (insn.flags.lk) {
          il.AddInstruction(il.Goto(f_lbl));
        }
        il.MarkLabel(f_lbl);
      }
      return true;
    }

    case PPC_ID_SC:
      il.AddInstruction(il.SystemCall());
      return true;

    case PPC_ID_RFI:
      il.AddInstruction(il.Intrinsic({}, INTRIN_RFI, {}));
      il.AddInstruction(il.Return(il.Register(4, REG_SRR0)));
      return true;

    // -------------------------------------------------------------------------
    // Integer Loads & Stores (all update forms safely compute EA before rA update)
    // -------------------------------------------------------------------------
    case PPC_ID_LBZ:
    case PPC_ID_LBZU: {
      const bool upd = (insn.id == PPC_ID_LBZU);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_dform(il, ops[1], !upd)));
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.ZeroExtend(4, il.Load(1, il.Register(4, LLIL_TEMP(0))))));
      if (upd && ops[1].mem.reg != PPC_REG_GPR0) {
        il.AddInstruction(il.SetRegister(4, map_gpr(ops[1].mem.reg), il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_LBZX:
    case PPC_ID_LBZUX: {
      const bool upd = (insn.id == PPC_ID_LBZUX);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_xform(il, ops[1], ops[2], !upd)));
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.ZeroExtend(4, il.Load(1, il.Register(4, LLIL_TEMP(0))))));
      const uint32_t ra_reg = xform_ra_reg(ops[1]);
      if (upd && ra_reg != REG_R0) {
        il.AddInstruction(il.SetRegister(4, ra_reg, il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_LHZ:
    case PPC_ID_LHZU: {
      const bool upd = (insn.id == PPC_ID_LHZU);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_dform(il, ops[1], !upd)));
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.ZeroExtend(4, il.Load(2, il.Register(4, LLIL_TEMP(0))))));
      if (upd && ops[1].mem.reg != PPC_REG_GPR0) {
        il.AddInstruction(il.SetRegister(4, map_gpr(ops[1].mem.reg), il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_LHZX:
    case PPC_ID_LHZUX: {
      const bool upd = (insn.id == PPC_ID_LHZUX);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_xform(il, ops[1], ops[2], !upd)));
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.ZeroExtend(4, il.Load(2, il.Register(4, LLIL_TEMP(0))))));
      const uint32_t ra_reg = xform_ra_reg(ops[1]);
      if (upd && ra_reg != REG_R0) {
        il.AddInstruction(il.SetRegister(4, ra_reg, il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_LHA:
    case PPC_ID_LHAU: {
      const bool upd = (insn.id == PPC_ID_LHAU);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_dform(il, ops[1], !upd)));
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.SignExtend(4, il.Load(2, il.Register(4, LLIL_TEMP(0))))));
      if (upd && ops[1].mem.reg != PPC_REG_GPR0) {
        il.AddInstruction(il.SetRegister(4, map_gpr(ops[1].mem.reg), il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_LHAX:
    case PPC_ID_LHAUX: {
      const bool upd = (insn.id == PPC_ID_LHAUX);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_xform(il, ops[1], ops[2], !upd)));
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.SignExtend(4, il.Load(2, il.Register(4, LLIL_TEMP(0))))));
      const uint32_t ra_reg = xform_ra_reg(ops[1]);
      if (upd && ra_reg != REG_R0) {
        il.AddInstruction(il.SetRegister(4, ra_reg, il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_LWZ:
    case PPC_ID_LWZU: {
      const bool upd = (insn.id == PPC_ID_LWZU);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_dform(il, ops[1], !upd)));
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg), il.Load(4, il.Register(4, LLIL_TEMP(0)))));
      if (upd && ops[1].mem.reg != PPC_REG_GPR0) {
        il.AddInstruction(il.SetRegister(4, map_gpr(ops[1].mem.reg), il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_LWZX:
    case PPC_ID_LWZUX: {
      const bool upd = (insn.id == PPC_ID_LWZUX);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_xform(il, ops[1], ops[2], !upd)));
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg), il.Load(4, il.Register(4, LLIL_TEMP(0)))));
      const uint32_t ra_reg = xform_ra_reg(ops[1]);
      if (upd && ra_reg != REG_R0) {
        il.AddInstruction(il.SetRegister(4, ra_reg, il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_LHBRX:
      lift_byte_swap_load(il, map_gpr(ops[0].reg), ea_xform(il, ops[1], ops[2], true), 2);
      return true;

    case PPC_ID_LWBRX:
      lift_byte_swap_load(il, map_gpr(ops[0].reg), ea_xform(il, ops[1], ops[2], true), 4);
      return true;

    case PPC_ID_LMW: {
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_dform(il, ops[1], true)));
      const uint32_t start_r = map_gpr(ops[0].reg);
      uint32_t off = 0;
      for (uint32_t r = start_r; r <= REG_R31; ++r, off += 4) {
        ExprId a =
            (off == 0) ? il.Register(4, LLIL_TEMP(0)) : il.Add(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, off));
        il.AddInstruction(il.SetRegister(4, r, il.Load(4, a)));
      }
      return true;
    }

    case PPC_ID_STB:
    case PPC_ID_STBU: {
      const bool upd = (insn.id == PPC_ID_STBU);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_dform(il, ops[1], !upd)));
      il.AddInstruction(il.Store(1, il.Register(4, LLIL_TEMP(0)), il.LowPart(1, g(ops[0].reg))));
      if (upd && ops[1].mem.reg != PPC_REG_GPR0) {
        il.AddInstruction(il.SetRegister(4, map_gpr(ops[1].mem.reg), il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_STBX:
    case PPC_ID_STBUX: {
      const bool upd = (insn.id == PPC_ID_STBUX);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_xform(il, ops[1], ops[2], !upd)));
      il.AddInstruction(il.Store(1, il.Register(4, LLIL_TEMP(0)), il.LowPart(1, g(ops[0].reg))));
      const uint32_t ra_reg = xform_ra_reg(ops[1]);
      if (upd && ra_reg != REG_R0) {
        il.AddInstruction(il.SetRegister(4, ra_reg, il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_STH:
    case PPC_ID_STHU: {
      const bool upd = (insn.id == PPC_ID_STHU);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_dform(il, ops[1], !upd)));
      il.AddInstruction(il.Store(2, il.Register(4, LLIL_TEMP(0)), il.LowPart(2, g(ops[0].reg))));
      if (upd && ops[1].mem.reg != PPC_REG_GPR0) {
        il.AddInstruction(il.SetRegister(4, map_gpr(ops[1].mem.reg), il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_STHX:
    case PPC_ID_STHUX: {
      const bool upd = (insn.id == PPC_ID_STHUX);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_xform(il, ops[1], ops[2], !upd)));
      il.AddInstruction(il.Store(2, il.Register(4, LLIL_TEMP(0)), il.LowPart(2, g(ops[0].reg))));
      const uint32_t ra_reg = xform_ra_reg(ops[1]);
      if (upd && ra_reg != REG_R0) {
        il.AddInstruction(il.SetRegister(4, ra_reg, il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_STW:
    case PPC_ID_STWU: {
      const bool upd = (insn.id == PPC_ID_STWU);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_dform(il, ops[1], !upd)));
      il.AddInstruction(il.Store(4, il.Register(4, LLIL_TEMP(0)), g(ops[0].reg)));
      if (upd && ops[1].mem.reg != PPC_REG_GPR0) {
        il.AddInstruction(il.SetRegister(4, map_gpr(ops[1].mem.reg), il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_STWX:
    case PPC_ID_STWUX: {
      const bool upd = (insn.id == PPC_ID_STWUX);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_xform(il, ops[1], ops[2], !upd)));
      il.AddInstruction(il.Store(4, il.Register(4, LLIL_TEMP(0)), g(ops[0].reg)));
      const uint32_t ra_reg = xform_ra_reg(ops[1]);
      if (upd && ra_reg != REG_R0) {
        il.AddInstruction(il.SetRegister(4, ra_reg, il.Register(4, LLIL_TEMP(0))));
      }
      return true;
    }

    case PPC_ID_STHBRX:
      lift_byte_swap_store(il, map_gpr(ops[0].reg), ea_xform(il, ops[1], ops[2], true), 2);
      return true;

    case PPC_ID_STWBRX:
      lift_byte_swap_store(il, map_gpr(ops[0].reg), ea_xform(il, ops[1], ops[2], true), 4);
      return true;

    case PPC_ID_STMW: {
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ea_dform(il, ops[1], true)));
      const uint32_t start_r = map_gpr(ops[0].reg);
      uint32_t off = 0;
      for (uint32_t r = start_r; r <= REG_R31; ++r, off += 4) {
        ExprId a =
            (off == 0) ? il.Register(4, LLIL_TEMP(0)) : il.Add(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, off));
        il.AddInstruction(il.Store(4, a, il.Register(4, r)));
      }
      return true;
    }

    case PPC_ID_LWARX: {
      ExprId ea = ea_xform(il, ops[1], ops[2], true);
      il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(map_gpr(ops[0].reg))}, INTRIN_LWARX, {ea}));
      return true;
    }

    case PPC_ID_STWCX: {
      // stwcx. ALWAYS updates CR0: LT=0, GT=0, EQ=reservation_ok, SO=XER.SO.
      ExprId ea = ea_xform(il, ops[1], ops[2], true);
      il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(LLIL_TEMP(0))}, INTRIN_STWCX, {ea, g(ops[0].reg)}));
      il.AddInstruction(il.SetFlag(cr_bit(0, 0), il.Const(0, 0)));
      il.AddInstruction(il.SetFlag(cr_bit(0, 1), il.Const(0, 0)));
      il.AddInstruction(il.SetFlag(cr_bit(0, 2), il.CompareNotEqual(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, 0))));
      il.AddInstruction(il.SetFlag(cr_bit(0, 3), il.Flag(FLAG_XER_SO)));
      return true;
    }

    case PPC_ID_LSWI: {
      const uint32_t nb_raw = (word >> 11) & 0x1Fu;
      const uint32_t nb = nb_raw == 0 ? 32u : nb_raw;
      const uint32_t start_r = (word >> 21) & 0x1Fu;
      const uint32_t ra_idx = (word >> 16) & 0x1Fu;
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ra_idx == 0 ? il.Const(4, 0) : il.Register(4, gpr(ra_idx))));
      uint32_t rem = nb;
      uint32_t off = 0;
      uint32_t cur_r = start_r;
      while (rem > 0) {
        if (rem >= 4) {
          ExprId a =
              off == 0 ? il.Register(4, LLIL_TEMP(0)) : il.Add(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, off));
          il.AddInstruction(il.SetRegister(4, gpr(cur_r), il.Load(4, a)));
          rem -= 4;
          off += 4;
        } else {
          ExprId acc = il.Const(4, 0);
          for (uint32_t i = 0; i < rem; ++i) {
            ExprId a = (off + i == 0) ? il.Register(4, LLIL_TEMP(0))
                                      : il.Add(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, off + i));
            ExprId b = il.ShiftLeft(4, il.ZeroExtend(4, il.Load(1, a)), il.Const(4, (3u - i) * 8u));
            acc = (i == 0) ? b : il.Or(4, acc, b);
          }
          il.AddInstruction(il.SetRegister(4, gpr(cur_r), acc));
          rem = 0;
        }
        cur_r = (cur_r + 1) & 31u;
      }
      return true;
    }

    case PPC_ID_STSWI: {
      const uint32_t nb_raw = (word >> 11) & 0x1Fu;
      const uint32_t nb = nb_raw == 0 ? 32u : nb_raw;
      const uint32_t start_r = (word >> 21) & 0x1Fu;
      const uint32_t ra_idx = (word >> 16) & 0x1Fu;
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), ra_idx == 0 ? il.Const(4, 0) : il.Register(4, gpr(ra_idx))));
      uint32_t rem = nb;
      uint32_t off = 0;
      uint32_t cur_r = start_r;
      while (rem > 0) {
        if (rem >= 4) {
          ExprId a =
              off == 0 ? il.Register(4, LLIL_TEMP(0)) : il.Add(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, off));
          il.AddInstruction(il.Store(4, a, il.Register(4, gpr(cur_r))));
          rem -= 4;
          off += 4;
        } else {
          for (uint32_t i = 0; i < rem; ++i) {
            ExprId a = (off + i == 0) ? il.Register(4, LLIL_TEMP(0))
                                      : il.Add(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, off + i));
            ExprId b = il.LowPart(1, il.LogicalShiftRight(4, il.Register(4, gpr(cur_r)), il.Const(4, (3u - i) * 8u)));
            il.AddInstruction(il.Store(1, a, b));
          }
          rem = 0;
        }
        cur_r = (cur_r + 1) & 31u;
      }
      return true;
    }

    case PPC_ID_LSWX: {
      ExprId ea = ea_xform(il, ops[1], ops[2], true);
      ExprId nb = il.And(4, il.Register(4, REG_XER), il.Const(4, 0x7Fu));
      il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(map_gpr(ops[0].reg))}, INTRIN_LSWX, {ea, nb}));
      return true;
    }

    case PPC_ID_STSWX: {
      ExprId ea = ea_xform(il, ops[1], ops[2], true);
      ExprId nb = il.And(4, il.Register(4, REG_XER), il.Const(4, 0x7Fu));
      il.AddInstruction(il.Intrinsic({}, INTRIN_STSWX, {ea, g(ops[0].reg), nb}));
      return true;
    }

    case PPC_ID_ECIWX: {
      ExprId ea = ea_xform(il, ops[1], ops[2], true);
      il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(map_gpr(ops[0].reg))}, INTRIN_ECIWX, {ea}));
      return true;
    }

    case PPC_ID_ECOWX: {
      ExprId ea = ea_xform(il, ops[1], ops[2], true);
      il.AddInstruction(il.Intrinsic({}, INTRIN_ECOWX, {ea, g(ops[0].reg)}));
      return true;
    }

    // -------------------------------------------------------------------------
    // Integer Arithmetic & Immediates
    // -------------------------------------------------------------------------
    case PPC_ID_LI:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg), il.Const(4, static_cast<uint32_t>(ops[1].simm))));
      return true;

    case PPC_ID_LIS:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg), il.Const(4, static_cast<uint32_t>(ops[1].simm) << 16)));
      return true;

    case PPC_ID_ADDIx:
      il.AddInstruction(il.SetRegister(
          4, map_gpr(ops[0].reg), il.Add(4, reg_or_zero(il, ops[1]), il.Const(4, static_cast<uint32_t>(ops[2].simm)))));
      return true;

    case PPC_ID_ADDIS:
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg),
                         il.Add(4, reg_or_zero(il, ops[1]), il.Const(4, static_cast<uint32_t>(ops[2].simm) << 16))));
      return true;

    case PPC_ID_ADDICx:
      il.AddInstruction(il.SetRegister(
          4, map_gpr(ops[0].reg),
          il.Add(4, g(ops[1].reg), il.Const(4, static_cast<uint32_t>(ops[2].simm)), alu_fw(rc, false, true))));
      return true;

    case PPC_ID_ADDx:
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.Add(4, g(ops[1].reg), g(ops[2].reg), alu_fw(rc, oe, false))));
      return true;

    case PPC_ID_ADDCx:
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.Add(4, g(ops[1].reg), g(ops[2].reg), alu_fw(rc, oe, true))));
      return true;

    case PPC_ID_ADDEx:
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg),
                         il.AddCarry(4, g(ops[1].reg), g(ops[2].reg), il.Flag(FLAG_XER_CA), alu_fw(rc, oe, true))));
      return true;

    case PPC_ID_ADDMEx:
      il.AddInstruction(il.SetRegister(
          4, map_gpr(ops[0].reg),
          il.AddCarry(4, g(ops[1].reg), il.Const(4, 0xFFFFFFFFu), il.Flag(FLAG_XER_CA), alu_fw(rc, oe, true))));
      return true;

    case PPC_ID_ADDZEx:
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg),
                         il.AddCarry(4, g(ops[1].reg), il.Const(4, 0), il.Flag(FLAG_XER_CA), alu_fw(rc, oe, true))));
      return true;

    case PPC_ID_SUBFx: {
      // subf rD, rA, rB -> rD = rB - rA; Rc=1 compares the 32-bit result rD against 0
      // (NOT cmpw(rB, rA), which differs on signed overflow!).
      const uint32_t rd = map_gpr(ops[0].reg);
      il.AddInstruction(il.SetRegister(4, rd, il.Sub(4, g(ops[2].reg), g(ops[1].reg), alu_fw(false, oe, false))));
      if (rc) {
        il.AddInstruction(il.Sub(4, il.Register(4, rd), il.Const(4, 0), FW_CR0_S));
      }
      return true;
    }

    case PPC_ID_SUBFCx: {
      // subfc rD, rA, rB -> rD = rB - rA, CA = (rB >=u rA); Rc=1 compares rD vs 0.
      const uint32_t rd = map_gpr(ops[0].reg);
      il.AddInstruction(il.SetRegister(4, rd, il.Sub(4, g(ops[2].reg), g(ops[1].reg), alu_fw(false, oe, true))));
      if (rc) {
        il.AddInstruction(il.Sub(4, il.Register(4, rd), il.Const(4, 0), FW_CR0_S));
      }
      return true;
    }

    case PPC_ID_SUBFICx:
      // subfic rD, rA, simm -> rD = simm - rA, CA = (simm >=u rA)
      il.AddInstruction(il.SetRegister(
          4, map_gpr(ops[0].reg),
          il.Sub(4, il.Const(4, static_cast<uint32_t>(ops[2].simm)), g(ops[1].reg), alu_fw(rc, false, true))));
      return true;

    case PPC_ID_SUBFEx:
      // subfe rD, rA, rB -> rD = rB + ~rA + CA (PPC active-high carry!)
      il.AddInstruction(il.SetRegister(
          4, map_gpr(ops[0].reg),
          il.AddCarry(4, g(ops[2].reg), il.Not(4, g(ops[1].reg)), il.Flag(FLAG_XER_CA), alu_fw(rc, oe, true))));
      return true;

    case PPC_ID_SUBFMEx:
      // subfme rD, rA -> rD = ~rA + 0xFFFFFFFF + CA
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg),
                                       il.AddCarry(4, il.Not(4, g(ops[1].reg)), il.Const(4, 0xFFFFFFFFu),
                                                   il.Flag(FLAG_XER_CA), alu_fw(rc, oe, true))));
      return true;

    case PPC_ID_SUBFZEx:
      // subfze rD, rA -> rD = ~rA + 0 + CA
      il.AddInstruction(il.SetRegister(
          4, map_gpr(ops[0].reg),
          il.AddCarry(4, il.Not(4, g(ops[1].reg)), il.Const(4, 0), il.Flag(FLAG_XER_CA), alu_fw(rc, oe, true))));
      return true;

    case PPC_ID_NEGx:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg), il.Neg(4, g(ops[1].reg), alu_fw(rc, oe, false))));
      return true;

    case PPC_ID_MULLI:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg),
                                       il.Mult(4, g(ops[1].reg), il.Const(4, static_cast<uint32_t>(ops[2].simm)))));
      return true;

    case PPC_ID_MULLWx:
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.Mult(4, g(ops[1].reg), g(ops[2].reg), alu_fw(rc, oe, false))));
      return true;

    case PPC_ID_MULHWx: {
      ExprId prod = il.MultDoublePrecSigned(8, g(ops[1].reg), g(ops[2].reg));
      ExprId hi = il.LowPart(4, il.LogicalShiftRight(8, prod, il.Const(4, 32)));
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg), hi, rc ? FW_CR0_S : FW_NONE));
      return true;
    }

    case PPC_ID_MULHWUx: {
      ExprId prod = il.MultDoublePrecUnsigned(8, g(ops[1].reg), g(ops[2].reg));
      ExprId hi = il.LowPart(4, il.LogicalShiftRight(8, prod, il.Const(4, 32)));
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg), hi, rc ? FW_CR0_S : FW_NONE));
      return true;
    }

    case PPC_ID_DIVWx:
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.DivSigned(4, g(ops[1].reg), g(ops[2].reg), alu_fw(rc, oe, false))));
      return true;

    case PPC_ID_DIVWUx:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg),
                                       il.DivUnsigned(4, g(ops[1].reg), g(ops[2].reg), alu_fw(rc, oe, false))));
      return true;

    // -------------------------------------------------------------------------
    // Logical, Sign-Extend, Bit-Count
    // -------------------------------------------------------------------------
    case PPC_ID_MRx:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg), g(ops[1].reg), rc ? FW_CR0_S : FW_NONE));
      return true;

    case PPC_ID_ANDx:
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.And(4, g(ops[1].reg), g(ops[2].reg), rc ? FW_CR0_S : FW_NONE)));
      return true;

    case PPC_ID_ANDCx:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg),
                                       il.And(4, g(ops[1].reg), il.Not(4, g(ops[2].reg)), rc ? FW_CR0_S : FW_NONE)));
      return true;

    case PPC_ID_ANDIx:
      il.AddInstruction(il.SetRegister(
          4, map_gpr(ops[0].reg), il.And(4, g(ops[1].reg), il.Const(4, static_cast<uint32_t>(ops[2].uimm)), FW_CR0_S)));
      return true;

    case PPC_ID_ANDIS:
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg),
                         il.And(4, g(ops[1].reg), il.Const(4, static_cast<uint32_t>(ops[2].uimm) << 16), FW_CR0_S)));
      return true;

    case PPC_ID_ORx:
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.Or(4, g(ops[1].reg), g(ops[2].reg), rc ? FW_CR0_S : FW_NONE)));
      return true;

    case PPC_ID_ORCx:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg),
                                       il.Or(4, g(ops[1].reg), il.Not(4, g(ops[2].reg)), rc ? FW_CR0_S : FW_NONE)));
      return true;

    case PPC_ID_ORIx:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg),
                                       il.Or(4, g(ops[1].reg), il.Const(4, static_cast<uint32_t>(ops[2].uimm)))));
      return true;

    case PPC_ID_ORIS:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg),
                                       il.Or(4, g(ops[1].reg), il.Const(4, static_cast<uint32_t>(ops[2].uimm) << 16))));
      return true;

    case PPC_ID_XORx:
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.Xor(4, g(ops[1].reg), g(ops[2].reg), rc ? FW_CR0_S : FW_NONE)));
      return true;

    case PPC_ID_XORIx:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg),
                                       il.Xor(4, g(ops[1].reg), il.Const(4, static_cast<uint32_t>(ops[2].uimm)))));
      return true;

    case PPC_ID_XORIS:
      il.AddInstruction(il.SetRegister(
          4, map_gpr(ops[0].reg), il.Xor(4, g(ops[1].reg), il.Const(4, static_cast<uint32_t>(ops[2].uimm) << 16))));
      return true;

    case PPC_ID_NANDx:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg),
                                       il.Not(4, il.And(4, g(ops[1].reg), g(ops[2].reg)), rc ? FW_CR0_S : FW_NONE)));
      return true;

    case PPC_ID_NORx: {
      // `nor rA, rS, rS` is `not rA, rS`
      ExprId expr = (ops[1].reg == ops[2].reg)
                        ? il.Not(4, g(ops[1].reg), rc ? FW_CR0_S : FW_NONE)
                        : il.Not(4, il.Or(4, g(ops[1].reg), g(ops[2].reg)), rc ? FW_CR0_S : FW_NONE);
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg), expr));
      return true;
    }

    case PPC_ID_EQVx:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg),
                                       il.Not(4, il.Xor(4, g(ops[1].reg), g(ops[2].reg)), rc ? FW_CR0_S : FW_NONE)));
      return true;

    case PPC_ID_EXTSBx:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg), il.SignExtend(4, il.LowPart(1, g(ops[1].reg))),
                                       rc ? FW_CR0_S : FW_NONE));
      return true;

    case PPC_ID_EXTSHx:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg), il.SignExtend(4, il.LowPart(2, g(ops[1].reg))),
                                       rc ? FW_CR0_S : FW_NONE));
      return true;

    case PPC_ID_CNTLZWx: {
      // Fixes stock BN's swapped operands AND missing Rc!
      const uint32_t dst = map_gpr(ops[0].reg);
      il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(dst)}, INTRIN_CNTLZW, {g(ops[1].reg)}));
      if (rc) {
        il.AddInstruction(il.Sub(4, il.Register(4, dst), il.Const(4, 0), FW_CR0_S));
      }
      return true;
    }

    // -------------------------------------------------------------------------
    // Shifts & Rotates (32-bit, hardware-exact 6-bit shift count semantics!)
    // -------------------------------------------------------------------------
    case PPC_ID_SLWx: {
      // PPC32: if (rB & 0x20) result = 0; else rS << (rB & 0x1F)
      ExprId cnt = il.And(4, g(ops[2].reg), il.Const(4, 0x3Fu));
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.ShiftLeft(4, g(ops[1].reg), cnt, rc ? FW_CR0_S : FW_NONE)));
      return true;
    }

    case PPC_ID_SRWx: {
      ExprId cnt = il.And(4, g(ops[2].reg), il.Const(4, 0x3Fu));
      il.AddInstruction(
          il.SetRegister(4, map_gpr(ops[0].reg), il.LogicalShiftRight(4, g(ops[1].reg), cnt, rc ? FW_CR0_S : FW_NONE)));
      return true;
    }

    case PPC_ID_SRAWIx: {
      const uint32_t rs_id = map_gpr(ops[1].reg);
      const uint32_t ra_id = map_gpr(ops[0].reg);
      const uint32_t sh = (word >> 11) & 0x1Fu;
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), il.Register(4, rs_id)));
      if (sh == 0) {
        il.AddInstruction(il.SetRegister(4, ra_id, il.Register(4, LLIL_TEMP(0)), rc ? FW_CR0_S : FW_NONE));
        il.AddInstruction(il.SetFlag(FLAG_XER_CA, il.Const(0, 0)));
      } else {
        il.AddInstruction(il.SetRegister(
            4, ra_id, il.ArithShiftRight(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, sh), rc ? FW_CR0_S : FW_NONE)));
        const uint32_t low_mask = (1u << sh) - 1u;
        ExprId neg = il.CompareSignedLessThan(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, 0));
        ExprId lost_bits =
            il.CompareNotEqual(4, il.And(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, low_mask)), il.Const(4, 0));
        il.AddInstruction(il.SetFlag(FLAG_XER_CA, il.And(0, neg, lost_bits)));
      }
      return true;
    }

    case PPC_ID_SRAWx: {
      const uint32_t rs_id = map_gpr(ops[1].reg);
      const uint32_t rb_id = map_gpr(ops[2].reg);
      const uint32_t ra_id = map_gpr(ops[0].reg);
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), il.Register(4, rs_id)));
      il.AddInstruction(il.SetRegister(4, LLIL_TEMP(1), il.And(4, il.Register(4, rb_id), il.Const(4, 0x3Fu))));
      // If shift >= 32, PPC32 shifts to sign bit (all 0s or all 1s) -> shift by 31.
      LowLevelILLabel ge32_lbl;
      LowLevelILLabel lt32_lbl;
      LowLevelILLabel done_lbl;
      il.AddInstruction(
          il.If(il.CompareUnsignedGreaterEqual(4, il.Register(4, LLIL_TEMP(1)), il.Const(4, 32)), ge32_lbl, lt32_lbl));
      il.MarkLabel(ge32_lbl);
      il.AddInstruction(il.SetRegister(
          4, ra_id, il.ArithShiftRight(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, 31), rc ? FW_CR0_S : FW_NONE)));
      il.AddInstruction(
          il.SetFlag(FLAG_XER_CA, il.CompareSignedLessThan(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, 0))));
      il.AddInstruction(il.Goto(done_lbl));
      il.MarkLabel(lt32_lbl);
      il.AddInstruction(il.SetRegister(
          4, ra_id,
          il.ArithShiftRight(4, il.Register(4, LLIL_TEMP(0)), il.Register(4, LLIL_TEMP(1)), rc ? FW_CR0_S : FW_NONE)));
      ExprId mask = il.Sub(4, il.ShiftLeft(4, il.Const(4, 1), il.Register(4, LLIL_TEMP(1))), il.Const(4, 1));
      ExprId neg = il.CompareSignedLessThan(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, 0));
      ExprId lost = il.CompareNotEqual(4, il.And(4, il.Register(4, LLIL_TEMP(0)), mask), il.Const(4, 0));
      il.AddInstruction(il.SetFlag(FLAG_XER_CA, il.And(0, neg, lost)));
      il.MarkLabel(done_lbl);
      return true;
    }

    case PPC_ID_RLWINMx:
    case PPC_ID_CLRLWIx:
    case PPC_ID_CLRRWIx:
    case PPC_ID_SLWIx:
    case PPC_ID_SRWIx:
    case PPC_ID_ROTLWIx: {
      // Decode directly from the raw instruction word (op 21) so every extended mnemonic is exact.
      const uint32_t rs = (word >> 21) & 0x1Fu;
      const uint32_t ra = (word >> 16) & 0x1Fu;
      const uint32_t sh = (word >> 11) & 0x1Fu;
      const uint32_t mb = (word >> 6) & 0x1Fu;
      const uint32_t me = (word >> 1) & 0x1Fu;
      ExprId res = lift_rotl_masked(il, il.Register(4, gpr(rs)), sh, mb, me);
      il.AddInstruction(il.SetRegister(4, gpr(ra), res, rc ? FW_CR0_S : FW_NONE));
      return true;
    }

    case PPC_ID_RLWIMIx: {
      const uint32_t rs = (word >> 21) & 0x1Fu;
      const uint32_t ra = (word >> 16) & 0x1Fu;
      const uint32_t sh = (word >> 11) & 0x1Fu;
      const uint32_t mb = (word >> 6) & 0x1Fu;
      const uint32_t me = (word >> 1) & 0x1Fu;
      const uint32_t mask = ppc_mask32(mb, me);
      ExprId ins = lift_rotl_masked(il, il.Register(4, gpr(rs)), sh, mb, me);
      ExprId combined =
          (mask == 0xFFFFFFFFu) ? ins : il.Or(4, il.And(4, il.Register(4, gpr(ra)), il.Const(4, ~mask)), ins);
      il.AddInstruction(il.SetRegister(4, gpr(ra), combined, rc ? FW_CR0_S : FW_NONE));
      return true;
    }

    case PPC_ID_RLWNMx:
    case PPC_ID_ROTLWx: {
      const uint32_t rs = (word >> 21) & 0x1Fu;
      const uint32_t ra = (word >> 16) & 0x1Fu;
      const uint32_t rb = (word >> 11) & 0x1Fu;
      const uint32_t mb = (word >> 6) & 0x1Fu;
      const uint32_t me = (word >> 1) & 0x1Fu;
      const uint32_t mask = ppc_mask32(mb, me);
      ExprId rot = il.RotateLeft(4, il.Register(4, gpr(rs)), il.And(4, il.Register(4, gpr(rb)), il.Const(4, 0x1Fu)));
      ExprId res = (mask == 0xFFFFFFFFu) ? rot : il.And(4, rot, il.Const(4, mask));
      il.AddInstruction(il.SetRegister(4, gpr(ra), res, rc ? FW_CR0_S : FW_NONE));
      return true;
    }

    // -------------------------------------------------------------------------
    // Integer Compares & CR Logical Operations
    // -------------------------------------------------------------------------
    case PPC_ID_CMPW: {
      const uint32_t crf = (word >> 23) & 7u;
      const uint32_t ra = (word >> 16) & 31u;
      const uint32_t rb = (word >> 11) & 31u;
      il.AddInstruction(il.Sub(4, il.Register(4, gpr(ra)), il.Register(4, gpr(rb)), fw_cr(crf, SUF_S)));
      return true;
    }

    case PPC_ID_CMPWI: {
      const uint32_t crf = (word >> 23) & 7u;
      const uint32_t ra = (word >> 16) & 31u;
      const uint32_t simm = static_cast<uint32_t>(sext16(word));
      il.AddInstruction(il.Sub(4, il.Register(4, gpr(ra)), il.Const(4, simm), fw_cr(crf, SUF_S)));
      return true;
    }

    case PPC_ID_CMPLW: {
      const uint32_t crf = (word >> 23) & 7u;
      const uint32_t ra = (word >> 16) & 31u;
      const uint32_t rb = (word >> 11) & 31u;
      il.AddInstruction(il.Sub(4, il.Register(4, gpr(ra)), il.Register(4, gpr(rb)), fw_cr(crf, SUF_U)));
      return true;
    }

    case PPC_ID_CMPLWI: {
      const uint32_t crf = (word >> 23) & 7u;
      const uint32_t ra = (word >> 16) & 31u;
      const uint32_t uimm = word & 0xFFFFu;
      il.AddInstruction(il.Sub(4, il.Register(4, gpr(ra)), il.Const(4, uimm), fw_cr(crf, SUF_U)));
      return true;
    }

    case PPC_ID_CRAND:
    case PPC_ID_CRANDC:
    case PPC_ID_CREQV:
    case PPC_ID_CRNAND:
    case PPC_ID_CRNOR:
    case PPC_ID_CROR:
    case PPC_ID_CRORC:
    case PPC_ID_CRXOR:
    case PPC_ID_CRSET:
    case PPC_ID_CRCLR:
    case PPC_ID_CRMOVE:
    case PPC_ID_CRNOT: {
      const uint32_t d = (word >> 21) & 31u;
      const uint32_t a = (word >> 16) & 31u;
      const uint32_t b = (word >> 11) & 31u;
      ExprId expr = 0;
      switch (insn.id) {
        case PPC_ID_CRAND:
          expr = il.And(0, il.Flag(a), il.Flag(b));
          break;
        case PPC_ID_CRANDC:
          expr = il.And(0, il.Flag(a), il.Not(0, il.Flag(b)));
          break;
        case PPC_ID_CREQV:
        case PPC_ID_CRSET:
          expr = (a == b) ? il.Const(0, 1) : il.Not(0, il.Xor(0, il.Flag(a), il.Flag(b)));
          break;
        case PPC_ID_CRNAND:
          expr = il.Not(0, il.And(0, il.Flag(a), il.Flag(b)));
          break;
        case PPC_ID_CRNOR:
        case PPC_ID_CRNOT:
          expr = (a == b) ? il.Not(0, il.Flag(a)) : il.Not(0, il.Or(0, il.Flag(a), il.Flag(b)));
          break;
        case PPC_ID_CROR:
        case PPC_ID_CRMOVE:
          expr = (a == b) ? il.Flag(a) : il.Or(0, il.Flag(a), il.Flag(b));
          break;
        case PPC_ID_CRORC:
          expr = il.Or(0, il.Flag(a), il.Not(0, il.Flag(b)));
          break;
        case PPC_ID_CRXOR:
        case PPC_ID_CRCLR:
          expr = (a == b) ? il.Const(0, 0) : il.Xor(0, il.Flag(a), il.Flag(b));
          break;
        default:
          break;
      }
      il.AddInstruction(il.SetFlag(d, expr));
      return true;
    }

    case PPC_ID_MCRF: {
      // Fixes stock BN's broken FlagBit(0, flag, 31-flag) bug!
      const uint32_t crfD = (word >> 23) & 7u;
      const uint32_t crfS = (word >> 18) & 7u;
      for (uint32_t i = 0; i < 4; ++i) {
        il.AddInstruction(il.SetFlag(cr_bit(crfD, i), il.Flag(cr_bit(crfS, i))));
      }
      return true;
    }

    case PPC_ID_MCRXR: {
      const uint32_t crfD = (word >> 23) & 7u;
      il.AddInstruction(il.SetFlag(cr_bit(crfD, 0), il.Flag(FLAG_XER_SO)));
      il.AddInstruction(il.SetFlag(cr_bit(crfD, 1), il.Flag(FLAG_XER_OV)));
      il.AddInstruction(il.SetFlag(cr_bit(crfD, 2), il.Flag(FLAG_XER_CA)));
      il.AddInstruction(il.SetFlag(cr_bit(crfD, 3), il.Const(0, 0)));
      il.AddInstruction(il.SetFlag(FLAG_XER_SO, il.Const(0, 0)));
      il.AddInstruction(il.SetFlag(FLAG_XER_OV, il.Const(0, 0)));
      il.AddInstruction(il.SetFlag(FLAG_XER_CA, il.Const(0, 0)));
      return true;
    }

    case PPC_ID_MFCR:
    case PPC_ID_MFOCRF: {
      const uint32_t rd = (word >> 21) & 31u;
      // Assemble 32-bit CR word from individual CR flags (MSB-0: bit 0 -> 1<<31, bit 31 -> 1<<0).
      ExprId acc = il.Const(4, 0);
      for (uint32_t b = 0; b < 32; ++b) {
        ExprId bit_val = il.ShiftLeft(4, il.ZeroExtend(4, il.Flag(b)), il.Const(4, 31u - b));
        acc = (b == 0) ? bit_val : il.Or(4, acc, bit_val);
      }
      il.AddInstruction(il.SetRegister(4, gpr(rd), acc));
      return true;
    }

    case PPC_ID_MTCRF:
    case PPC_ID_MTOCRF: {
      const uint32_t rs = (word >> 21) & 31u;
      const uint32_t crm = (word >> 12) & 0xFFu;
      for (uint32_t field = 0; field < 8; ++field) {
        if ((crm & (0x80u >> field)) == 0) {
          continue;
        }
        for (uint32_t i = 0; i < 4; ++i) {
          const uint32_t bit = cr_bit(field, i);
          const uint32_t mask = 1u << (31u - bit);
          il.AddInstruction(il.SetFlag(
              bit, il.CompareNotEqual(4, il.And(4, il.Register(4, gpr(rs)), il.Const(4, mask)), il.Const(4, 0))));
        }
      }
      return true;
    }

    // -------------------------------------------------------------------------
    // Special Purpose Registers, Timebase, MSR, Segment Registers
    // -------------------------------------------------------------------------
    case PPC_ID_MFLR:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg), il.Register(4, REG_LR)));
      return true;

    case PPC_ID_MTLR:
      il.AddInstruction(il.SetRegister(4, REG_LR, g(ops[0].reg)));
      return true;

    case PPC_ID_MFCTR:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg), il.Register(4, REG_CTR)));
      return true;

    case PPC_ID_MTCTR:
      il.AddInstruction(il.SetRegister(4, REG_CTR, g(ops[0].reg)));
      return true;

    case PPC_ID_MFXER: {
      ExprId xer_flags = il.Or(4,
                               il.Or(4, il.ShiftLeft(4, il.ZeroExtend(4, il.Flag(FLAG_XER_SO)), il.Const(4, 31)),
                                     il.ShiftLeft(4, il.ZeroExtend(4, il.Flag(FLAG_XER_OV)), il.Const(4, 30))),
                               il.ShiftLeft(4, il.ZeroExtend(4, il.Flag(FLAG_XER_CA)), il.Const(4, 29)));
      il.AddInstruction(il.SetRegister(
          4, map_gpr(ops[0].reg), il.Or(4, il.And(4, il.Register(4, REG_XER), il.Const(4, 0x1FFFFFFFu)), xer_flags)));
      return true;
    }

    case PPC_ID_MTXER: {
      const uint32_t src = map_gpr(ops[0].reg);
      il.AddInstruction(il.SetRegister(4, REG_XER, il.Register(4, src)));
      il.AddInstruction(
          il.SetFlag(FLAG_XER_SO,
                     il.CompareNotEqual(4, il.And(4, il.Register(4, src), il.Const(4, 0x80000000u)), il.Const(4, 0))));
      il.AddInstruction(
          il.SetFlag(FLAG_XER_OV,
                     il.CompareNotEqual(4, il.And(4, il.Register(4, src), il.Const(4, 0x40000000u)), il.Const(4, 0))));
      il.AddInstruction(
          il.SetFlag(FLAG_XER_CA,
                     il.CompareNotEqual(4, il.And(4, il.Register(4, src), il.Const(4, 0x20000000u)), il.Const(4, 0))));
      return true;
    }

    case PPC_ID_MFSPR: {
      const uint32_t rd = (word >> 21) & 31u;
      const uint32_t spr = decode_split_spr(word);
      const SprInfo* info = lookup_spr(spr);
      if (info && info->bn_reg != 0) {
        il.AddInstruction(il.SetRegister(4, gpr(rd), il.Register(4, info->bn_reg)));
      } else {
        il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(gpr(rd))}, INTRIN_MFSPR, {il.Const(4, spr)}));
      }
      return true;
    }

    case PPC_ID_MTSPR: {
      const uint32_t rs = (word >> 21) & 31u;
      const uint32_t spr = decode_split_spr(word);
      const SprInfo* info = lookup_spr(spr);
      if (info && info->bn_reg != 0) {
        il.AddInstruction(il.SetRegister(4, info->bn_reg, il.Register(4, gpr(rs))));
        if (info->bn_reg >= REG_GQR0 && info->bn_reg <= REG_GQR7) {
          // Also emit __mtspr side-effect so writes to GQR0..7 in init functions like
          // OSInitFastCast are preserved in HLIL while SetRegister feeds local GQR dataflow.
          il.AddInstruction(il.Intrinsic({}, INTRIN_MTSPR, {il.Const(4, spr), il.Register(4, gpr(rs))}));
        }
      } else {
        il.AddInstruction(il.Intrinsic({}, INTRIN_MTSPR, {il.Const(4, spr), il.Register(4, gpr(rs))}));
      }
      return true;
    }

    case PPC_ID_MFTB:
    case PPC_ID_MFTBU: {
      const uint32_t rd = (word >> 21) & 31u;
      const uint32_t tbr = decode_split_spr(word);
      il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(gpr(rd))}, INTRIN_MFTB, {il.Const(4, tbr)}));
      return true;
    }

    case PPC_ID_MFMSR:
      il.AddInstruction(il.SetRegister(4, map_gpr(ops[0].reg), il.Register(4, REG_MSR)));
      return true;

    case PPC_ID_MTMSR:
      il.AddInstruction(il.SetRegister(4, REG_MSR, g(ops[0].reg)));
      return true;

    case PPC_ID_MFSR: {
      const uint32_t rd = (word >> 21) & 31u;
      const uint32_t sr = (word >> 16) & 0xFu;
      il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(gpr(rd))}, INTRIN_MFSR, {il.Const(4, sr)}));
      return true;
    }

    case PPC_ID_MTSR: {
      const uint32_t rs = (word >> 21) & 31u;
      const uint32_t sr = (word >> 16) & 0xFu;
      il.AddInstruction(il.Intrinsic({}, INTRIN_MTSR, {il.Const(4, sr), il.Register(4, gpr(rs))}));
      return true;
    }

    case PPC_ID_MFSRIN: {
      const uint32_t rd = (word >> 21) & 31u;
      const uint32_t rb = (word >> 11) & 31u;
      il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(gpr(rd))}, INTRIN_MFSR,
                                     {il.LogicalShiftRight(4, il.Register(4, gpr(rb)), il.Const(4, 28))}));
      return true;
    }

    case PPC_ID_MTSRIN: {
      const uint32_t rs = (word >> 21) & 31u;
      const uint32_t rb = (word >> 11) & 31u;
      il.AddInstruction(
          il.Intrinsic({}, INTRIN_MTSR,
                       {il.LogicalShiftRight(4, il.Register(4, gpr(rb)), il.Const(4, 28)), il.Register(4, gpr(rs))}));
      return true;
    }

    // -------------------------------------------------------------------------
    // Cache, Memory Barriers, TLB & Traps
    // -------------------------------------------------------------------------
    case PPC_ID_DCBZ:
      il.AddInstruction(il.Intrinsic({}, INTRIN_DCBZ, {ea_xform(il, ops[0], ops[1], true)}));
      return true;
    case PPC_ID_DCBF:
      il.AddInstruction(il.Intrinsic({}, INTRIN_DCBF, {ea_xform(il, ops[0], ops[1], true)}));
      return true;
    case PPC_ID_DCBST:
      il.AddInstruction(il.Intrinsic({}, INTRIN_DCBST, {ea_xform(il, ops[0], ops[1], true)}));
      return true;
    case PPC_ID_DCBI:
      il.AddInstruction(il.Intrinsic({}, INTRIN_DCBI, {ea_xform(il, ops[0], ops[1], true)}));
      return true;
    case PPC_ID_DCBT:
    case PPC_ID_DCBTST:
      il.AddInstruction(il.Intrinsic({}, INTRIN_DCBT, {ea_xform(il, ops[0], ops[1], true)}));
      return true;
    case PPC_ID_ICBI:
      il.AddInstruction(il.Intrinsic({}, INTRIN_ICBI, {ea_xform(il, ops[0], ops[1], true)}));
      return true;
    case PPC_ID_SYNC:
    case PPC_ID_LWSYNC:
    case PPC_ID_PTESYNC:
      il.AddInstruction(il.Intrinsic({}, INTRIN_SYNC, {}));
      return true;
    case PPC_ID_ISYNC:
      il.AddInstruction(il.Intrinsic({}, INTRIN_ISYNC, {}));
      return true;
    case PPC_ID_EIEIO:
      il.AddInstruction(il.Intrinsic({}, INTRIN_EIEIO, {}));
      return true;
    case PPC_ID_TLBIE:
      il.AddInstruction(il.Intrinsic({}, INTRIN_TLBIE, {g(ops[0].reg)}));
      return true;
    case PPC_ID_TLBSYNC:
      il.AddInstruction(il.Intrinsic({}, INTRIN_TLBSYNC, {}));
      return true;

    case PPC_ID_TRAP:
    case PPC_ID_TWU:
    case PPC_ID_TWUI:
      il.AddInstruction(il.Trap(0));
      return true;

    case PPC_ID_TW:
    case PPC_ID_TWEQ:
    case PPC_ID_TWGT:
    case PPC_ID_TWLT:
    case PPC_ID_TWNE:
    case PPC_ID_TWLGT:
    case PPC_ID_TWLLT: {
      const uint32_t to = (word >> 21) & 31u;
      const uint32_t ra = (word >> 16) & 31u;
      const uint32_t rb = (word >> 11) & 31u;
      lift_trap_cond(il, to, il.Register(4, gpr(ra)), il.Register(4, gpr(rb)));
      return true;
    }

    case PPC_ID_TWI:
    case PPC_ID_TWEQI:
    case PPC_ID_TWGTI:
    case PPC_ID_TWLTI:
    case PPC_ID_TWNEI:
    case PPC_ID_TWLGTI:
    case PPC_ID_TWLLTI: {
      const uint32_t to = (word >> 21) & 31u;
      const uint32_t ra = (word >> 16) & 31u;
      const uint32_t simm = static_cast<uint32_t>(sext16(word));
      lift_trap_cond(il, to, il.Register(4, gpr(ra)), il.Const(4, simm));
      return true;
    }

    default:
      return false;
  }
}

}  // namespace wii::ppc
