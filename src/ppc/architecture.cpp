#include "ppc/architecture.hpp"

#include <array>
#include <cstdio>
#include <cstring>

#include "ppc/spr_table.hpp"
#include "util.hpp"

namespace wii::ppc {

using namespace BinaryNinja;

uint32_t map_gpr(Register r) {
  if (r >= PPC_REG_GPR0 && r <= PPC_REG_GPR31) {
    return REG_R0 + static_cast<uint32_t>(r - PPC_REG_GPR0);
  }
  return REG_R0;
}

uint32_t map_fpr(Register r) {
  if (r >= PPC_REG_FR0 && r <= PPC_REG_FR31) {
    return REG_F0 + static_cast<uint32_t>(r - PPC_REG_FR0);
  }
  return REG_F0;
}

uint32_t map_fpr_ps1(Register r) {
  if (r >= PPC_REG_FR0 && r <= PPC_REG_FR31) {
    return REG_F0_PS1 + static_cast<uint32_t>(r - PPC_REG_FR0);
  }
  return REG_F0_PS1;
}

uint32_t map_crf_index(Register r) {
  if (r >= PPC_REG_CRF0 && r <= PPC_REG_CRF7) {
    return static_cast<uint32_t>(r - PPC_REG_CRF0);
  }
  return 0;
}

namespace {

// Strict PPC 750CXe / 750CL (Gekko & Broadway) instruction allowlist.
// Matches exactly the 32-bit PPC 750CL + Paired Singles instructions lifted cleanly by
// lift_core/lift_fp, rejecting 64-bit, SPE, AltiVec, VSX, VLE, BookE, TM, and POWER4+ extensions.
bool is_valid_gekko_insn(InstructionId id) {
  switch (id) {
    case PPC_ID_ADDCx:
    case PPC_ID_ADDEx:
    case PPC_ID_ADDICx:
    case PPC_ID_ADDIS:
    case PPC_ID_ADDIx:
    case PPC_ID_ADDMEx:
    case PPC_ID_ADDZEx:
    case PPC_ID_ADDx:
    case PPC_ID_ANDCx:
    case PPC_ID_ANDIS:
    case PPC_ID_ANDIx:
    case PPC_ID_ANDx:
    case PPC_ID_BCCTRx:
    case PPC_ID_BCLRx:
    case PPC_ID_BCx:
    case PPC_ID_Bx:
    case PPC_ID_CLRLWIx:
    case PPC_ID_CLRRWIx:
    case PPC_ID_CMPLW:
    case PPC_ID_CMPLWI:
    case PPC_ID_CMPW:
    case PPC_ID_CMPWI:
    case PPC_ID_CNTLZWx:
    case PPC_ID_CRAND:
    case PPC_ID_CRANDC:
    case PPC_ID_CRCLR:
    case PPC_ID_CREQV:
    case PPC_ID_CRMOVE:
    case PPC_ID_CRNAND:
    case PPC_ID_CRNOR:
    case PPC_ID_CRNOT:
    case PPC_ID_CROR:
    case PPC_ID_CRORC:
    case PPC_ID_CRSET:
    case PPC_ID_CRXOR:
    case PPC_ID_DCBF:
    case PPC_ID_DCBI:
    case PPC_ID_DCBST:
    case PPC_ID_DCBT:
    case PPC_ID_DCBTST:
    case PPC_ID_DCBZ:
    case PPC_ID_DIVWUx:
    case PPC_ID_DIVWx:
    case PPC_ID_ECIWX:
    case PPC_ID_ECOWX:
    case PPC_ID_EIEIO:
    case PPC_ID_EQVx:
    case PPC_ID_EXTSBx:
    case PPC_ID_EXTSHx:
    case PPC_ID_FABSx:
    case PPC_ID_FADDSx:
    case PPC_ID_FADDx:
    case PPC_ID_FCMPO:
    case PPC_ID_FCMPU:
    case PPC_ID_FCTIWZx:
    case PPC_ID_FCTIWx:
    case PPC_ID_FDIVSx:
    case PPC_ID_FDIVx:
    case PPC_ID_FMADDSx:
    case PPC_ID_FMADDx:
    case PPC_ID_FMRx:
    case PPC_ID_FMSUBSx:
    case PPC_ID_FMSUBx:
    case PPC_ID_FMULSx:
    case PPC_ID_FMULx:
    case PPC_ID_FNABSx:
    case PPC_ID_FNEGx:
    case PPC_ID_FNMADDSx:
    case PPC_ID_FNMADDx:
    case PPC_ID_FNMSUBSx:
    case PPC_ID_FNMSUBx:
    case PPC_ID_FRESx:
    case PPC_ID_FRSPx:
    case PPC_ID_FRSQRTEx:
    case PPC_ID_FSELx:
    case PPC_ID_FSUBSx:
    case PPC_ID_FSUBx:
    case PPC_ID_ICBI:
    case PPC_ID_ISYNC:
    case PPC_ID_LBZ:
    case PPC_ID_LBZU:
    case PPC_ID_LBZUX:
    case PPC_ID_LBZX:
    case PPC_ID_LFD:
    case PPC_ID_LFDU:
    case PPC_ID_LFDUX:
    case PPC_ID_LFDX:
    case PPC_ID_LFS:
    case PPC_ID_LFSU:
    case PPC_ID_LFSUX:
    case PPC_ID_LFSX:
    case PPC_ID_LHA:
    case PPC_ID_LHAU:
    case PPC_ID_LHAUX:
    case PPC_ID_LHAX:
    case PPC_ID_LHBRX:
    case PPC_ID_LHZ:
    case PPC_ID_LHZU:
    case PPC_ID_LHZUX:
    case PPC_ID_LHZX:
    case PPC_ID_LI:
    case PPC_ID_LIS:
    case PPC_ID_LMW:
    case PPC_ID_LSWI:
    case PPC_ID_LSWX:
    case PPC_ID_LWARX:
    case PPC_ID_LWBRX:
    case PPC_ID_LWZ:
    case PPC_ID_LWZU:
    case PPC_ID_LWZUX:
    case PPC_ID_LWZX:
    case PPC_ID_MCRF:
    case PPC_ID_MCRFS:
    case PPC_ID_MCRXR:
    case PPC_ID_MFCR:
    case PPC_ID_MFCTR:
    case PPC_ID_MFFSx:
    case PPC_ID_MFLR:
    case PPC_ID_MFMSR:
    case PPC_ID_MFSPR:
    case PPC_ID_MFSR:
    case PPC_ID_MFSRIN:
    case PPC_ID_MFTB:
    case PPC_ID_MFTBU:
    case PPC_ID_MFXER:
    case PPC_ID_MRx:
    case PPC_ID_MTCRF:
    case PPC_ID_MTCTR:
    case PPC_ID_MTFSB0x:
    case PPC_ID_MTFSB1x:
    case PPC_ID_MTFSFIx:
    case PPC_ID_MTFSFx:
    case PPC_ID_MTLR:
    case PPC_ID_MTMSR:
    case PPC_ID_MTSPR:
    case PPC_ID_MTSR:
    case PPC_ID_MTSRIN:
    case PPC_ID_MTXER:
    case PPC_ID_MULHWUx:
    case PPC_ID_MULHWx:
    case PPC_ID_MULLI:
    case PPC_ID_MULLWx:
    case PPC_ID_NANDx:
    case PPC_ID_NEGx:
    case PPC_ID_NOP:
    case PPC_ID_NORx:
    case PPC_ID_ORCx:
    case PPC_ID_ORIS:
    case PPC_ID_ORIx:
    case PPC_ID_ORx:
    case PPC_ID_PAIREDSINGLE_DCBZ_L:
    case PPC_ID_PAIREDSINGLE_PSQ_L:
    case PPC_ID_PAIREDSINGLE_PSQ_LU:
    case PPC_ID_PAIREDSINGLE_PSQ_LUX:
    case PPC_ID_PAIREDSINGLE_PSQ_LX:
    case PPC_ID_PAIREDSINGLE_PSQ_ST:
    case PPC_ID_PAIREDSINGLE_PSQ_STU:
    case PPC_ID_PAIREDSINGLE_PSQ_STUX:
    case PPC_ID_PAIREDSINGLE_PSQ_STX:
    case PPC_ID_PAIREDSINGLE_PS_ABSx:
    case PPC_ID_PAIREDSINGLE_PS_ADDx:
    case PPC_ID_PAIREDSINGLE_PS_CMPO0:
    case PPC_ID_PAIREDSINGLE_PS_CMPO1:
    case PPC_ID_PAIREDSINGLE_PS_CMPU0:
    case PPC_ID_PAIREDSINGLE_PS_CMPU1:
    case PPC_ID_PAIREDSINGLE_PS_DIVx:
    case PPC_ID_PAIREDSINGLE_PS_MADDS0x:
    case PPC_ID_PAIREDSINGLE_PS_MADDS1x:
    case PPC_ID_PAIREDSINGLE_PS_MADDx:
    case PPC_ID_PAIREDSINGLE_PS_MERGE00x:
    case PPC_ID_PAIREDSINGLE_PS_MERGE01x:
    case PPC_ID_PAIREDSINGLE_PS_MERGE10x:
    case PPC_ID_PAIREDSINGLE_PS_MERGE11x:
    case PPC_ID_PAIREDSINGLE_PS_MRx:
    case PPC_ID_PAIREDSINGLE_PS_MSUBx:
    case PPC_ID_PAIREDSINGLE_PS_MULS0x:
    case PPC_ID_PAIREDSINGLE_PS_MULS1x:
    case PPC_ID_PAIREDSINGLE_PS_MULx:
    case PPC_ID_PAIREDSINGLE_PS_NABSx:
    case PPC_ID_PAIREDSINGLE_PS_NEGx:
    case PPC_ID_PAIREDSINGLE_PS_NMADDx:
    case PPC_ID_PAIREDSINGLE_PS_NMSUBx:
    case PPC_ID_PAIREDSINGLE_PS_RESx:
    case PPC_ID_PAIREDSINGLE_PS_RSQRTEx:
    case PPC_ID_PAIREDSINGLE_PS_SELx:
    case PPC_ID_PAIREDSINGLE_PS_SUBx:
    case PPC_ID_PAIREDSINGLE_PS_SUM0x:
    case PPC_ID_PAIREDSINGLE_PS_SUM1x:
    case PPC_ID_RFI:
    case PPC_ID_RLWIMIx:
    case PPC_ID_RLWINMx:
    case PPC_ID_RLWNMx:
    case PPC_ID_ROTLWIx:
    case PPC_ID_ROTLWx:
    case PPC_ID_SC:
    case PPC_ID_SLWIx:
    case PPC_ID_SLWx:
    case PPC_ID_SRAWIx:
    case PPC_ID_SRAWx:
    case PPC_ID_SRWIx:
    case PPC_ID_SRWx:
    case PPC_ID_STB:
    case PPC_ID_STBU:
    case PPC_ID_STBUX:
    case PPC_ID_STBX:
    case PPC_ID_STFD:
    case PPC_ID_STFDU:
    case PPC_ID_STFDUX:
    case PPC_ID_STFDX:
    case PPC_ID_STFIWX:
    case PPC_ID_STFS:
    case PPC_ID_STFSU:
    case PPC_ID_STFSUX:
    case PPC_ID_STFSX:
    case PPC_ID_STH:
    case PPC_ID_STHBRX:
    case PPC_ID_STHU:
    case PPC_ID_STHUX:
    case PPC_ID_STHX:
    case PPC_ID_STMW:
    case PPC_ID_STSWI:
    case PPC_ID_STSWX:
    case PPC_ID_STW:
    case PPC_ID_STWBRX:
    case PPC_ID_STWCX:
    case PPC_ID_STWU:
    case PPC_ID_STWUX:
    case PPC_ID_STWX:
    case PPC_ID_SUBFCx:
    case PPC_ID_SUBFEx:
    case PPC_ID_SUBFICx:
    case PPC_ID_SUBFMEx:
    case PPC_ID_SUBFZEx:
    case PPC_ID_SUBFx:
    case PPC_ID_SYNC:
    case PPC_ID_TLBIE:
    case PPC_ID_TLBSYNC:
    case PPC_ID_TRAP:
    case PPC_ID_TW:
    case PPC_ID_TWEQ:
    case PPC_ID_TWEQI:
    case PPC_ID_TWGT:
    case PPC_ID_TWGTI:
    case PPC_ID_TWI:
    case PPC_ID_TWLGT:
    case PPC_ID_TWLGTI:
    case PPC_ID_TWLLT:
    case PPC_ID_TWLLTI:
    case PPC_ID_TWLT:
    case PPC_ID_TWLTI:
    case PPC_ID_TWNE:
    case PPC_ID_TWNEI:
    case PPC_ID_TWU:
    case PPC_ID_TWUI:
    case PPC_ID_XNOP:
    case PPC_ID_XORIS:
    case PPC_ID_XORIx:
    case PPC_ID_XORx:
      return true;
    default:
      return false;
  }
}

bool is_dform_ra_or_zero(InstructionId id) {
  switch (id) {
    case PPC_ID_LBZ:
    case PPC_ID_LHA:
    case PPC_ID_LHZ:
    case PPC_ID_LWZ:
    case PPC_ID_LMW:
    case PPC_ID_LFS:
    case PPC_ID_LFD:
    case PPC_ID_STB:
    case PPC_ID_STH:
    case PPC_ID_STW:
    case PPC_ID_STMW:
    case PPC_ID_STFS:
    case PPC_ID_STFD:
    case PPC_ID_PAIREDSINGLE_PSQ_L:
    case PPC_ID_PAIREDSINGLE_PSQ_ST:
      return true;
    default:
      return false;
  }
}

void pad_mnemonic(std::vector<InstructionTextToken>& out, const std::string& mnem) {
  out.emplace_back(InstructionToken, mnem);
  const size_t pad = mnem.size() < 10 ? (10 - mnem.size()) : 1;
  out.emplace_back(TextToken, std::string(pad, ' '));
}

void emit_operand_tokens(const Instruction& insn, const Operand& op, std::vector<InstructionTextToken>& out) {
  switch (op.cls) {
    case PPC_OP_UIMM:
      if (op.uimm <= 9) {
        out.emplace_back(IntegerToken, std::to_string(op.uimm), op.uimm);
      } else {
        out.emplace_back(IntegerToken, hex_u32(static_cast<uint32_t>(op.uimm)), op.uimm);
      }
      break;
    case PPC_OP_SIMM:
      out.emplace_back(IntegerToken, hex_s32(static_cast<int32_t>(op.simm)), static_cast<uint64_t>(op.simm));
      break;
    case PPC_OP_LABEL: {
      const uint64_t lbl = op.label & 0xFFFFFFFFULL;
      out.emplace_back(PossibleAddressToken, hex_addr(lbl), lbl);
      break;
    }
    case PPC_OP_MEM_RA: {
      out.emplace_back(BeginMemoryOperandToken, "");
      out.emplace_back(IntegerToken, hex_s32(op.mem.offset),
                       static_cast<uint64_t>(static_cast<int64_t>(op.mem.offset)));
      out.emplace_back(TextToken, "(");
      if (op.mem.reg == PPC_REG_GPR0 && is_dform_ra_or_zero(insn.id)) {
        out.emplace_back(IntegerToken, "0", 0);
      } else {
        out.emplace_back(RegisterToken, PowerPCRegisterName(op.mem.reg));
      }
      out.emplace_back(TextToken, ")");
      out.emplace_back(EndMemoryOperandToken, "");
      break;
    }
    case PPC_OP_REG_RA:
    case PPC_OP_REG_RB:
    case PPC_OP_REG_RC:
    case PPC_OP_REG_RD:
    case PPC_OP_REG_RS:
    case PPC_OP_REG_FRA:
    case PPC_OP_REG_FRB:
    case PPC_OP_REG_FRC:
    case PPC_OP_REG_FRD:
    case PPC_OP_REG_FRS:
    case PPC_OP_REG_CRFD:
    case PPC_OP_REG_CRFD_IMPLY0:
    case PPC_OP_REG_CRFS:
    case PPC_OP_REG_CRFS_IMPLY0:
      out.emplace_back(RegisterToken, PowerPCRegisterName(op.reg));
      break;
    case PPC_OP_CRBIT:
    case PPC_OP_CRBIT_A:
    case PPC_OP_CRBIT_B:
    case PPC_OP_CRBIT_D:
      out.emplace_back(RegisterToken, GetCRBitName(op.crbit));
      break;
    default:
      out.emplace_back(TextToken, "?");
      break;
  }
}

void emit_operands_list(const Instruction& insn, const Operand* ops, size_t count,
                        std::vector<InstructionTextToken>& out) {
  for (size_t i = 0; i < count; ++i) {
    if (i > 0) {
      out.emplace_back(OperandSeparatorToken, ", ");
    }
    emit_operand_tokens(insn, ops[i], out);
  }
}

}  // namespace

bool decode_gekko(uint32_t word, uint64_t addr, Instruction& out) {
  std::memset(&out, 0, sizeof(out));
  if (!Decompose32(&out, word, addr, DECODE_FLAGS_PS)) {
    return false;
  }
  if (!is_valid_gekko_insn(out.id)) {
    return false;
  }
  // Enforce strict 750CXe/750CL reserved-field rules (reject POWER4+/ISA 2.01+/2.05 extensions).
  switch (out.id) {
    case PPC_ID_MFTB:
    case PPC_ID_MFTBU: {
      const uint32_t tbr = ((word >> 16) & 0x1Fu) | (((word >> 11) & 0x1Fu) << 5);
      if (tbr != 268u && tbr != 269u) return false;
      break;
    }
    case PPC_ID_LWARX:
      if ((word & 1u) != 0) return false;  // EH bit (ISA 2.05)
      break;
    case PPC_ID_MTMSR:
      if (((word >> 16) & 1u) != 0) return false;  // L bit (ISA 2.01)
      break;
    case PPC_ID_TLBIE:
      if (((word >> 21) & 0x1Fu) != 0) return false;  // rS (POWER7)
      break;
    case PPC_ID_MTFSFx:
      if (((word >> 25) & 1u) != 0 || ((word >> 16) & 1u) != 0) return false;  // L/W bits (ISA 2.05)
      break;
    case PPC_ID_MTFSFIx:
      if (((word >> 16) & 1u) != 0) return false;  // W bit (ISA 2.05)
      break;
    case PPC_ID_SYNC:
      if (((word >> 21) & 3u) != 0) return false;  // L != 0 (lwsync/ptesync/reserved)
      break;
    case PPC_ID_DCBF:
      if (((word >> 21) & 3u) != 0) return false;  // L != 0 (reserved on 750CL)
      break;
    case PPC_ID_DCBT:
    case PPC_ID_DCBTST:
      if (((word >> 21) & 0x1Fu) != 0) return false;  // TH != 0 (ISA 2.0, reserved on 750CL)
      break;
    case PPC_ID_SC:
      if (((word >> 5) & 0x7Fu) != 0) return false;  // LEV != 0 (ISA 2.0)
      break;
    case PPC_ID_BCCTRx:
      if ((word & 0x00800000u) == 0 || (word & 0x00001800u) != 0) return false;  // BO[2]==0 invalid / BH != 0
      break;
    case PPC_ID_BCLRx:
      if ((word & 0x00001800u) != 0) return false;  // BH != 0 (ISA 2.0)
      break;
    default:
      break;
  }
  return true;
}

GekkoArchitecture::GekkoArchitecture() : Architecture(kGekkoArchName) {}

bool GekkoArchitecture::GetInstructionInfo(const uint8_t* data, uint64_t addr, size_t maxLen, InstructionInfo& result) {
  if (maxLen < 4) {
    return false;
  }
  const uint32_t word = rd_u32_be(data);
  Instruction insn;
  if (!decode_gekko(word, addr, insn)) {
    return false;
  }
  result.length = 4;

  switch (insn.id) {
    case PPC_ID_Bx: {
      const uint64_t target = insn.operands[0].label & 0xFFFFFFFFULL;
      if (insn.flags.lk) {
        // PIC idiom: `bl $+4` puts PC in LR without calling a function.
        if (target != ((addr + 4) & 0xFFFFFFFFULL)) {
          result.AddBranch(CallDestination, target);
        }
      } else {
        result.AddBranch(UnconditionalBranch, target);
      }
      break;
    }

    case PPC_ID_BCx: {
      const uint32_t bo = static_cast<uint32_t>(insn.operands[0].uimm);
      const uint64_t target = insn.operands[2].label & 0xFFFFFFFFULL;
      if (target != ((addr + 4) & 0xFFFFFFFFULL)) {
        if ((bo & 0x14u) == 0x14u) {
          result.AddBranch(insn.flags.lk ? CallDestination : UnconditionalBranch, target);
        } else if (insn.flags.lk) {
          result.AddBranch(CallDestination, target);
        } else {
          result.AddBranch(TrueBranch, target);
          result.AddBranch(FalseBranch, (addr + 4) & 0xFFFFFFFFULL);
        }
      }
      break;
    }

    case PPC_ID_BCLRx: {
      const uint32_t bo = static_cast<uint32_t>(insn.operands[0].uimm);
      if (!insn.flags.lk && (bo & 0x14u) == 0x14u) {
        result.AddBranch(FunctionReturn);
      }
      break;
    }

    case PPC_ID_BCCTRx: {
      const uint32_t bo = static_cast<uint32_t>(insn.operands[0].uimm);
      if (!insn.flags.lk && (bo & 0x14u) == 0x14u) {
        result.AddBranch(UnresolvedBranch);
      }
      break;
    }

    case PPC_ID_TWU:
    case PPC_ID_TWUI:
    case PPC_ID_TRAP:
      result.AddBranch(UnresolvedBranch);
      break;

    case PPC_ID_RFI:
      result.AddBranch(FunctionReturn);
      break;

    case PPC_ID_SC:
      result.AddBranch(SystemCall);
      break;

    default:
      break;
  }
  return true;
}

bool GekkoArchitecture::GetInstructionText(const uint8_t* data, uint64_t addr, size_t& len,
                                           std::vector<InstructionTextToken>& result) {
  if (len < 4) {
    return false;
  }
  const uint32_t word = rd_u32_be(data);
  Instruction insn;
  if (!decode_gekko(word, addr, insn)) {
    return false;
  }
  len = 4;

  // Pretty-print Gekko/Broadway/750CL SPRs & Timebase registers.
  if (insn.id == PPC_ID_MFSPR && insn.numOperands >= 2) {
    const uint32_t spr = decode_split_spr(word);
    if (const SprInfo* info = lookup_spr(spr)) {
      if (info->mf_mnemonic && spr <= 287) {
        pad_mnemonic(result, info->mf_mnemonic);
        emit_operand_tokens(insn, insn.operands[0], result);
        return true;
      }
      pad_mnemonic(result, "mfspr");
      emit_operand_tokens(insn, insn.operands[0], result);
      result.emplace_back(OperandSeparatorToken, ", ");
      result.emplace_back(RegisterToken, info->name);
      return true;
    }
  } else if (insn.id == PPC_ID_MTSPR && insn.numOperands >= 2) {
    const uint32_t spr = decode_split_spr(word);
    if (const SprInfo* info = lookup_spr(spr)) {
      if (info->mt_mnemonic && spr <= 287) {
        pad_mnemonic(result, info->mt_mnemonic);
        emit_operand_tokens(insn, insn.operands[1], result);
        return true;
      }
      pad_mnemonic(result, "mtspr");
      result.emplace_back(RegisterToken, info->name);
      result.emplace_back(OperandSeparatorToken, ", ");
      emit_operand_tokens(insn, insn.operands[1], result);
      return true;
    }
  } else if (insn.id == PPC_ID_MFTB && insn.numOperands >= 1) {
    const uint32_t tbr = decode_split_spr(word);
    if (tbr == SPR_TBL_RO) {
      pad_mnemonic(result, "mftbl");
      emit_operand_tokens(insn, insn.operands[0], result);
      return true;
    }
  }

  const char* mnem = GetMnemonic(&insn);
  if (!mnem) {
    return false;
  }

  // Canonicalize extended branch syntax (beq, bne, bdnz, blr, bctr, ...).
  if (insn.id == PPC_ID_BCx) {
    OperandsList list{};
    FillBcxOperands(&list, &insn);
    if (list.numOperands == 0) {
      result.emplace_back(InstructionToken, mnem);
    } else {
      pad_mnemonic(result, mnem);
      emit_operands_list(insn, list.operands, list.numOperands, result);
    }
    return true;
  }
  if (insn.id == PPC_ID_BCLRx) {
    OperandsList list{};
    FillBclrxOperands(&list, &insn);
    if (list.numOperands == 0) {
      result.emplace_back(InstructionToken, mnem);
    } else {
      pad_mnemonic(result, mnem);
      emit_operands_list(insn, list.operands, list.numOperands, result);
    }
    return true;
  }
  if (insn.id == PPC_ID_BCCTRx) {
    OperandsList list{};
    FillBcctrxOperands(&list, &insn);
    if (list.numOperands == 0) {
      result.emplace_back(InstructionToken, mnem);
    } else {
      pad_mnemonic(result, mnem);
      emit_operands_list(insn, list.operands, list.numOperands, result);
    }
    return true;
  }

  if (insn.id == PPC_ID_TLBIE && insn.numOperands >= 1) {
    pad_mnemonic(result, mnem);
    emit_operand_tokens(insn, insn.operands[0], result);
    return true;
  }

  if (insn.numOperands == 0) {
    result.emplace_back(InstructionToken, mnem);
  } else {
    pad_mnemonic(result, mnem);
    emit_operands_list(insn, insn.operands, insn.numOperands, result);
  }
  return true;
}

bool GekkoArchitecture::GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len,
                                                 LowLevelILFunction& il) {
  if (len < 4) {
    return false;
  }
  const uint32_t word = rd_u32_be(data);
  Instruction insn;
  if (!decode_gekko(word, addr, insn)) {
    return false;
  }
  len = 4;

  if (lift_fp(insn, word, addr, il)) {
    return true;
  }
  if (lift_core(insn, word, addr, il)) {
    return true;
  }
  il.AddInstruction(il.Unimplemented());
  return true;
}

std::string GekkoArchitecture::GetRegisterName(uint32_t reg) {
  if (reg >= REG_R0 && reg <= REG_R31) {
    return "r" + std::to_string(reg - REG_R0);
  }
  if (reg >= REG_F0 && reg <= REG_F31) {
    return "f" + std::to_string(reg - REG_F0);
  }
  if (reg >= REG_F0_PS1 && reg <= REG_F31_PS1) {
    return "f" + std::to_string(reg - REG_F0_PS1) + "_ps1";
  }
  if (reg >= REG_GQR0 && reg <= REG_GQR7) {
    return "gqr" + std::to_string(reg - REG_GQR0);
  }
  switch (reg) {
    case REG_LR:
      return "lr";
    case REG_CTR:
      return "ctr";
    case REG_XER:
      return "xer";
    case REG_MSR:
      return "msr";
    case REG_SRR0:
      return "srr0";
    case REG_SRR1:
      return "srr1";
    case REG_HID0:
      return "hid0";
    case REG_HID2:
      return "hid2";
    case REG_HID4:
      return "hid4";
    case REG_WPAR:
      return "wpar";
    case REG_DMA_U:
      return "dma_u";
    case REG_DMA_L:
      return "dma_l";
    default:
      return "";
  }
}

std::vector<uint32_t> GekkoArchitecture::GetAllRegisters() {
  std::vector<uint32_t> regs;
  regs.reserve(REG_COUNT_MARKER - 1);
  for (uint32_t r = REG_R0; r < REG_COUNT_MARKER; ++r) {
    regs.push_back(r);
  }
  return regs;
}

std::vector<uint32_t> GekkoArchitecture::GetFullWidthRegisters() { return GetAllRegisters(); }

std::vector<uint32_t> GekkoArchitecture::GetGlobalRegisters() {
  // r2 (_SDA2_BASE_), r13 (_SDA_BASE_), and hardware quantization registers GQR0..7
  // are machine-global state and must never be dead-store-eliminated.
  return {
      REG_R2, REG_R13, REG_GQR0, REG_GQR1, REG_GQR2, REG_GQR3, REG_GQR4, REG_GQR5, REG_GQR6, REG_GQR7,
  };
}

std::vector<uint32_t> GekkoArchitecture::GetSystemRegisters() {
  return {
      REG_MSR, REG_SRR0, REG_SRR1, REG_HID0, REG_HID2, REG_HID4, REG_WPAR, REG_DMA_U, REG_DMA_L,
  };
}

BNRegisterInfo GekkoArchitecture::GetRegisterInfo(uint32_t reg) {
  if ((reg >= REG_F0 && reg <= REG_F31) || (reg >= REG_F0_PS1 && reg <= REG_F31_PS1)) {
    return {reg, 0, 8, NoExtend};
  }
  if (reg >= REG_R0 && reg < REG_COUNT_MARKER) {
    return {reg, 0, 4, NoExtend};
  }
  return {0, 0, 0, NoExtend};
}

std::string GekkoArchitecture::GetFlagName(uint32_t flag) {
  static constexpr std::array<const char*, 4> kCrSuffix = {"lt", "gt", "eq", "so"};
  if (flag < 32) {
    return "cr" + std::to_string(flag >> 2) + kCrSuffix[flag & 3u];
  }
  switch (flag) {
    case FLAG_XER_SO:
      return "xer_so";
    case FLAG_XER_OV:
      return "xer_ov";
    case FLAG_XER_CA:
      return "xer_ca";
    case FLAG_FPSCR_FX:
      return "fpscr_fx";
    case FLAG_FPSCR_FEX:
      return "fpscr_fex";
    case FLAG_FPSCR_VX:
      return "fpscr_vx";
    case FLAG_FPSCR_OX:
      return "fpscr_ox";
    default:
      return "";
  }
}

std::vector<uint32_t> GekkoArchitecture::GetAllFlags() {
  std::vector<uint32_t> flags;
  flags.reserve(FLAG_COUNT_MARKER);
  for (uint32_t f = 0; f < FLAG_COUNT_MARKER; ++f) {
    flags.push_back(f);
  }
  return flags;
}

BNFlagRole GekkoArchitecture::GetFlagRole(uint32_t flag, uint32_t semClass) {
  if (flag < 32) {
    const uint32_t bit = flag & 3u;
    const bool is_float = (semClass >= 1 && semClass <= 24 && ((semClass - 1) % SUF_COUNT) == SUF_F);
    const bool is_unsigned = (semClass >= 1 && semClass <= 24 && ((semClass - 1) % SUF_COUNT) == SUF_U);
    if (bit == 0) {
      return is_float ? SpecialFlagRole : (is_unsigned ? CarryFlagRole : NegativeSignFlagRole);
    }
    if (bit == 1) {
      return SpecialFlagRole;
    }
    if (bit == 2) {
      return ZeroFlagRole;
    }
    return is_float ? UnorderedFlagRole : OverflowFlagRole;
  }
  switch (flag) {
    case FLAG_XER_CA:
      return CarryFlagRole;
    case FLAG_XER_OV:
    case FLAG_XER_SO:
      return OverflowFlagRole;
    default:
      return SpecialFlagRole;
  }
}

std::vector<uint32_t> GekkoArchitecture::GetAllFlagWriteTypes() {
  std::vector<uint32_t> out;
  out.reserve(FW_COUNT_MARKER - 1);
  for (uint32_t w = 1; w < FW_COUNT_MARKER; ++w) {
    out.push_back(w);
  }
  return out;
}

std::string GekkoArchitecture::GetFlagWriteTypeName(uint32_t flags) {
  static constexpr std::array<const char*, 3> kSuf = {"s", "u", "f"};
  if (flags >= FW_CR0_S && flags <= FW_CR7_F) {
    const uint32_t idx = flags - 1;
    return "cr" + std::to_string(idx / SUF_COUNT) + "_" + kSuf[idx % SUF_COUNT];
  }
  switch (flags) {
    case FW_XER_CA:
      return "xer_ca";
    case FW_XER_OV:
      return "xer_ov";
    case FW_XER_OV_CA:
      return "xer_ov_ca";
    case FW_CR0_S_CA:
      return "cr0_s_ca";
    case FW_CR0_S_OV:
      return "cr0_s_ov";
    case FW_CR0_S_OV_CA:
      return "cr0_s_ov_ca";
    default:
      return "";
  }
}

std::vector<uint32_t> GekkoArchitecture::GetFlagsWrittenByFlagWriteType(uint32_t flags) {
  if (flags >= FW_CR0_S && flags <= FW_CR7_F) {
    const uint32_t cr = (flags - 1) / SUF_COUNT;
    return {cr_bit(cr, 0), cr_bit(cr, 1), cr_bit(cr, 2), cr_bit(cr, 3)};
  }
  switch (flags) {
    case FW_XER_CA:
      return {FLAG_XER_CA};
    case FW_XER_OV:
      return {FLAG_XER_OV, FLAG_XER_SO};
    case FW_XER_OV_CA:
      return {FLAG_XER_OV, FLAG_XER_SO, FLAG_XER_CA};
    case FW_CR0_S_CA:
      return {0, 1, 2, 3, FLAG_XER_CA};
    case FW_CR0_S_OV:
      return {0, 1, 2, 3, FLAG_XER_OV, FLAG_XER_SO};
    case FW_CR0_S_OV_CA:
      return {0, 1, 2, 3, FLAG_XER_OV, FLAG_XER_SO, FLAG_XER_CA};
    default:
      return {};
  }
}

uint32_t GekkoArchitecture::GetSemanticClassForFlagWriteType(uint32_t writeType) {
  if (writeType >= FW_CR0_S && writeType <= FW_CR7_F) {
    return writeType;
  }
  if (writeType == FW_CR0_S_CA || writeType == FW_CR0_S_OV || writeType == FW_CR0_S_OV_CA) {
    return sem_flag_class(0, SUF_S);
  }
  return 0;
}

std::vector<uint32_t> GekkoArchitecture::GetAllSemanticFlagClasses() {
  std::vector<uint32_t> out;
  out.reserve(24);
  for (uint32_t c = 1; c <= 24; ++c) {
    out.push_back(c);
  }
  return out;
}

std::string GekkoArchitecture::GetSemanticFlagClassName(uint32_t semClass) { return GetFlagWriteTypeName(semClass); }

std::vector<uint32_t> GekkoArchitecture::GetAllSemanticFlagGroups() {
  std::vector<uint32_t> out;
  out.reserve(8 * COND_COUNT);
  for (uint32_t g = 0; g < 8 * COND_COUNT; ++g) {
    out.push_back(g);
  }
  return out;
}

std::string GekkoArchitecture::GetSemanticFlagGroupName(uint32_t semGroup) {
  static constexpr std::array<const char*, COND_COUNT> kCond = {"lt", "le", "gt", "ge", "eq", "ne"};
  const uint32_t cr = semGroup / COND_COUNT;
  const uint32_t c = semGroup % COND_COUNT;
  if (cr >= 8) {
    return "";
  }
  return "cr" + std::to_string(cr) + "_" + kCond[c];
}

std::vector<uint32_t> GekkoArchitecture::GetFlagsRequiredForSemanticFlagGroup(uint32_t semGroup) {
  // PPC condition bit mapping (fixes stock BN's swapped LE/GE bug!):
  //   LT -> CR.LT,  GE -> !CR.LT
  //   GT -> CR.GT,  LE -> !CR.GT
  //   EQ -> CR.EQ,  NE -> !CR.EQ
  static constexpr std::array<uint32_t, COND_COUNT> kBit = {0, 1, 1, 0, 2, 2};
  const uint32_t cr = semGroup / COND_COUNT;
  const uint32_t c = semGroup % COND_COUNT;
  if (cr >= 8) {
    return {};
  }
  return {cr_bit(cr, kBit[c])};
}

std::map<uint32_t, BNLowLevelILFlagCondition> GekkoArchitecture::GetFlagConditionsForSemanticFlagGroup(
    uint32_t semGroup) {
  const uint32_t cr = semGroup / COND_COUNT;
  const uint32_t c = semGroup % COND_COUNT;
  if (cr >= 8) {
    return {};
  }
  static constexpr std::array<BNLowLevelILFlagCondition, COND_COUNT> kSigned = {LLFC_SLT, LLFC_SLE, LLFC_SGT,
                                                                                LLFC_SGE, LLFC_E,   LLFC_NE};
  static constexpr std::array<BNLowLevelILFlagCondition, COND_COUNT> kUnsigned = {LLFC_ULT, LLFC_ULE, LLFC_UGT,
                                                                                  LLFC_UGE, LLFC_E,   LLFC_NE};
  static constexpr std::array<BNLowLevelILFlagCondition, COND_COUNT> kFloat = {LLFC_FLT, LLFC_FLE, LLFC_FGT,
                                                                               LLFC_FGE, LLFC_FE,  LLFC_FNE};

  return {
      {sem_flag_class(cr, SUF_S), kSigned[c]},
      {sem_flag_class(cr, SUF_U), kUnsigned[c]},
      {sem_flag_class(cr, SUF_F), kFloat[c]},
  };
}

size_t GekkoArchitecture::GetFlagWriteLowLevelIL(BNLowLevelILOperation op, size_t size, uint32_t flagWriteType,
                                                 uint32_t flag, BNRegisterOrConstant* operands, size_t operandCount,
                                                 LowLevelILFunction& il) {
  auto emit_ppc_overflow = [&]() -> ExprId {
    if (op == LLIL_MUL && operandCount == 2) {
      ExprId a = il.GetExprForRegisterOrConstant(operands[0], size);
      ExprId b = il.GetExprForRegisterOrConstant(operands[1], size);
      ExprId prod = il.MultDoublePrecSigned(8, a, b);
      ExprId lo_sext = il.SignExtend(8, il.LowPart(4, prod));
      return il.CompareNotEqual(8, prod, lo_sext);
    }
    if (op == LLIL_DIVS && operandCount == 2) {
      ExprId a = il.GetExprForRegisterOrConstant(operands[0], size);
      ExprId b = il.GetExprForRegisterOrConstant(operands[1], size);
      ExprId div_zero = il.CompareEqual(size, b, il.Const(size, 0));
      ExprId min_neg1 = il.And(0, il.CompareEqual(size, a, il.Const(size, 0x80000000u)),
                               il.CompareEqual(size, b, il.Const(size, 0xFFFFFFFFu)));
      return il.Or(0, div_zero, min_neg1);
    }
    if (op == LLIL_DIVU && operandCount == 2) {
      ExprId b = il.GetExprForRegisterOrConstant(operands[1], size);
      return il.CompareEqual(size, b, il.Const(size, 0));
    }
    if (op == LLIL_NEG && operandCount == 1) {
      ExprId a = il.GetExprForRegisterOrConstant(operands[0], size);
      return il.CompareEqual(size, a, il.Const(size, 0x80000000u));
    }
    if (op == LLIL_ADC && operandCount == 3) {
      ExprId a = il.GetExprForRegisterOrConstant(operands[0], size);
      ExprId b = il.GetExprForRegisterOrConstant(operands[1], size);
      ExprId res = il.GetExprForRegisterOrConstantOperation(op, size, operands, operandCount);
      return il.CompareNotEqual(
          size, il.And(size, il.And(size, il.Xor(size, a, res), il.Xor(size, b, res)), il.Const(size, 0x80000000u)),
          il.Const(size, 0));
    }
    return GetDefaultFlagWriteLowLevelIL(op, size, OverflowFlagRole, operands, operandCount, il);
  };

  // Handle XER.SO (bit 3 of CR0..7 on integer flag writes).
  if (flag < 32 && (flag & 3u) == 3u) {
    const bool is_float =
        (flagWriteType >= FW_CR0_S && flagWriteType <= FW_CR7_F && ((flagWriteType - 1) % SUF_COUNT) == SUF_F);
    if (!is_float) {
      if (flagWriteType == FW_CR0_S_OV || flagWriteType == FW_CR0_S_OV_CA) {
        ExprId ov = emit_ppc_overflow();
        return il.Or(0, il.Flag(FLAG_XER_SO), ov);
      }
      return il.Flag(FLAG_XER_SO);
    }
    // Float unordered bit (NaN): check !(a == a && b == b) via default FSUB handling.
    if (op == LLIL_FSUB && operandCount == 2) {
      ExprId a = il.GetExprForRegisterOrConstant(operands[0], size);
      ExprId b = il.GetExprForRegisterOrConstant(operands[1], size);
      return il.Or(0, il.FloatCompareNotEqual(size, a, a), il.FloatCompareNotEqual(size, b, b));
    }
    return il.Const(0, 0);
  }

  // Handle XER.CA / XER.OV / XER.SO explicit writes.
  if (flag == FLAG_XER_CA) {
    if ((op == LLIL_ADD || op == LLIL_ADC) && operandCount >= 2) {
      return GetDefaultFlagWriteLowLevelIL(op, size, CarryFlagRole, operands, operandCount, il);
    }
    if (op == LLIL_SUB && operandCount == 2) {
      // PPC active-high carry on subtraction (rB - rA = rB + ~rA + 1): CA = (rB >=u rA).
      ExprId lhs = il.GetExprForRegisterOrConstant(operands[0], size);
      ExprId rhs = il.GetExprForRegisterOrConstant(operands[1], size);
      return il.CompareUnsignedGreaterEqual(size, lhs, rhs);
    }
    return il.Unimplemented();
  }
  if (flag == FLAG_XER_OV) {
    return emit_ppc_overflow();
  }
  if (flag == FLAG_XER_SO) {
    ExprId ov = emit_ppc_overflow();
    return il.Or(0, il.Flag(FLAG_XER_SO), ov);
  }

  // Handle CRx LT/GT/EQ bits cleanly for S/U/F comparisons AND arithmetic Rc=1 (compare result vs 0).
  if (flag < 32) {
    const uint32_t bit = flag & 3u;
    const bool is_float =
        (flagWriteType >= FW_CR0_S && flagWriteType <= FW_CR7_F && ((flagWriteType - 1) % SUF_COUNT) == SUF_F);
    const bool is_unsigned =
        (flagWriteType >= FW_CR0_S && flagWriteType <= FW_CR7_F && ((flagWriteType - 1) % SUF_COUNT) == SUF_U);

    if (is_float && op == LLIL_FSUB && operandCount == 2) {
      ExprId a = il.GetExprForRegisterOrConstant(operands[0], size);
      ExprId b = il.GetExprForRegisterOrConstant(operands[1], size);
      if (bit == 0) return il.FloatCompareLessThan(size, a, b);
      if (bit == 1) return il.FloatCompareGreaterThan(size, a, b);
      return il.FloatCompareEqual(size, a, b);
    }

    if (op == LLIL_SUB && operandCount == 2 && (flagWriteType >= FW_CR0_S && flagWriteType <= FW_CR7_F)) {
      ExprId a = il.GetExprForRegisterOrConstant(operands[0], size);
      ExprId b = il.GetExprForRegisterOrConstant(operands[1], size);
      if (is_unsigned) {
        if (bit == 0) return il.CompareUnsignedLessThan(size, a, b);
        if (bit == 1) return il.CompareUnsignedGreaterThan(size, a, b);
        return il.CompareEqual(size, a, b);
      }
      if (bit == 0) return il.CompareSignedLessThan(size, a, b);
      if (bit == 1) return il.CompareSignedGreaterThan(size, a, b);
      return il.CompareEqual(size, a, b);
    }

    // General integer Rc=1 op: compare operation result against signed 0.
    ExprId res = il.GetExprForRegisterOrConstantOperation(op, size, operands, operandCount);
    if (bit == 0) return il.CompareSignedLessThan(size, res, il.Const(size, 0));
    if (bit == 1) return il.CompareSignedGreaterThan(size, res, il.Const(size, 0));
    return il.CompareEqual(size, res, il.Const(size, 0));
  }

  return il.Unimplemented();
}

size_t GekkoArchitecture::GetSemanticFlagGroupLowLevelIL(uint32_t semGroup, LowLevelILFunction& il) {
  const uint32_t cr = semGroup / COND_COUNT;
  const uint32_t c = semGroup % COND_COUNT;
  if (cr >= 8) {
    return il.Unimplemented();
  }
  switch (c) {
    case COND_LT:
      return il.Flag(cr_bit(cr, 0));
    case COND_LE:
      return il.Not(0, il.Flag(cr_bit(cr, 1)));
    case COND_GT:
      return il.Flag(cr_bit(cr, 1));
    case COND_GE:
      return il.Not(0, il.Flag(cr_bit(cr, 0)));
    case COND_EQ:
      return il.Flag(cr_bit(cr, 2));
    case COND_NE:
      return il.Not(0, il.Flag(cr_bit(cr, 2)));
    default:
      return il.Unimplemented();
  }
}

std::vector<uint32_t> GekkoArchitecture::GetAllIntrinsics() {
  std::vector<uint32_t> out;
  out.reserve(INTRIN_COUNT_MARKER - 1);
  for (uint32_t id = 1; id < INTRIN_COUNT_MARKER; ++id) {
    out.push_back(id);
  }
  return out;
}

std::string GekkoArchitecture::GetIntrinsicName(uint32_t intrinsic) {
  switch (intrinsic) {
    case INTRIN_PSQ_LOAD_PAIR:
      return "__psq_load_pair";
    case INTRIN_PSQ_LOAD_SINGLE:
      return "__psq_load_single";
    case INTRIN_PSQ_STORE_PAIR:
      return "__psq_store_pair";
    case INTRIN_PSQ_STORE_SINGLE:
      return "__psq_store_single";
    case INTRIN_MFSPR:
      return "__mfspr";
    case INTRIN_MTSPR:
      return "__mtspr";
    case INTRIN_MFTB:
      return "__mftb";
    case INTRIN_MFSR:
      return "__mfsr";
    case INTRIN_MTSR:
      return "__mtsr";
    case INTRIN_DCBZ:
      return "__dcbz";
    case INTRIN_DCBZ_L:
      return "__dcbz_l";
    case INTRIN_DCBF:
      return "__dcbf";
    case INTRIN_DCBST:
      return "__dcbst";
    case INTRIN_DCBI:
      return "__dcbi";
    case INTRIN_DCBT:
      return "__dcbt";
    case INTRIN_ICBI:
      return "__icbi";
    case INTRIN_SYNC:
      return "__sync";
    case INTRIN_ISYNC:
      return "__isync";
    case INTRIN_EIEIO:
      return "__eieio";
    case INTRIN_TLBIE:
      return "__tlbie";
    case INTRIN_TLBSYNC:
      return "__tlbsync";
    case INTRIN_RFI:
      return "__rfi";
    case INTRIN_CNTLZW:
      return "__cntlzw";
    case INTRIN_LWARX:
      return "__lwarx";
    case INTRIN_STWCX:
      return "__stwcx";
    case INTRIN_LSWX:
      return "__lswx";
    case INTRIN_STSWX:
      return "__stswx";
    case INTRIN_ECIWX:
      return "__eciwx";
    case INTRIN_ECOWX:
      return "__ecowx";
    case INTRIN_MFFS:
      return "__mffs";
    case INTRIN_MTFSF:
      return "__mtfsf";
    case INTRIN_MTFSFI:
      return "__mtfsfi";
    case INTRIN_MTFSB0:
      return "__mtfsb0";
    case INTRIN_MTFSB1:
      return "__mtfsb1";
    default:
      return "";
  }
}

std::vector<NameAndType> GekkoArchitecture::GetIntrinsicInputs(uint32_t intrinsic) {
  auto u32 = Type::IntegerType(4, false);
  auto ptr = Type::PointerType(4, Type::VoidType());
  auto f64 = Type::FloatType(8);
  switch (intrinsic) {
    case INTRIN_PSQ_LOAD_PAIR:
    case INTRIN_PSQ_LOAD_SINGLE:
      return {{"addr", ptr}, {"gqr", u32}};
    case INTRIN_PSQ_STORE_PAIR:
      return {{"addr", ptr}, {"ps0", f64}, {"ps1", f64}, {"gqr", u32}};
    case INTRIN_PSQ_STORE_SINGLE:
      return {{"addr", ptr}, {"ps0", f64}, {"gqr", u32}};
    case INTRIN_MFSPR:
      return {{"spr", u32}};
    case INTRIN_MTSPR:
      return {{"spr", u32}, {"val", u32}};
    case INTRIN_MFTB:
      return {{"tbr", u32}};
    case INTRIN_MFSR:
      return {{"sr", u32}};
    case INTRIN_MTSR:
      return {{"sr", u32}, {"val", u32}};
    case INTRIN_DCBZ:
    case INTRIN_DCBZ_L:
    case INTRIN_DCBF:
    case INTRIN_DCBST:
    case INTRIN_DCBI:
    case INTRIN_DCBT:
    case INTRIN_ICBI:
    case INTRIN_TLBIE:
    case INTRIN_LWARX:
    case INTRIN_ECIWX:
      return {{"addr", ptr}};
    case INTRIN_STWCX:
    case INTRIN_ECOWX:
      return {{"addr", ptr}, {"val", u32}};
    case INTRIN_LSWX:
      return {{"addr", ptr}, {"nbytes", u32}};
    case INTRIN_STSWX:
      return {{"addr", ptr}, {"val", u32}, {"nbytes", u32}};
    case INTRIN_CNTLZW:
      return {{"val", u32}};
    case INTRIN_MTFSF:
      return {{"fm", u32}, {"val", f64}};
    case INTRIN_MTFSFI:
      return {{"crf", u32}, {"imm", u32}};
    case INTRIN_MTFSB0:
    case INTRIN_MTFSB1:
      return {{"bit", u32}};
    default:
      return {};
  }
}

std::vector<Confidence<Ref<Type>>> GekkoArchitecture::GetIntrinsicOutputs(uint32_t intrinsic) {
  auto u32 = Type::IntegerType(4, false);
  auto f64 = Type::FloatType(8);
  switch (intrinsic) {
    case INTRIN_PSQ_LOAD_PAIR:
      return {f64, f64};
    case INTRIN_PSQ_LOAD_SINGLE:
    case INTRIN_MFFS:
      return {f64};
    case INTRIN_MFSPR:
    case INTRIN_MFTB:
    case INTRIN_MFSR:
    case INTRIN_CNTLZW:
    case INTRIN_LWARX:
    case INTRIN_STWCX:
    case INTRIN_LSWX:
    case INTRIN_ECIWX:
      return {u32};
    default:
      return {};
  }
}

}  // namespace wii::ppc
