#include "dsp/context.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <map>
#include <queue>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "dsp/decode.hpp"
#include "dsp/platform.hpp"
#include "dsp/registers.hpp"
#include "util.hpp"

namespace wii::dsp {

using namespace BinaryNinja;

namespace {

DspTriState join_tri(DspTriState a, DspTriState b) { return (a == b) ? a : DspTriState::Unknown; }

bool modal_eq(const DspModalState& a, const DspModalState& b) {
  return a.sxm_40 == b.sxm_40 && a.am_m0 == b.am_m0 && a.su_15 == b.su_15 && a.cr_known == b.cr_known &&
         (!a.cr_known || a.cr_page == b.cr_page) && a.wr_linear[0] == b.wr_linear[0] &&
         a.wr_linear[1] == b.wr_linear[1] && a.wr_linear[2] == b.wr_linear[2] && a.wr_linear[3] == b.wr_linear[3] &&
         a.prod_m2_zero == b.prod_m2_zero && a.ac_fits_s32[0] == b.ac_fits_s32[0] &&
         a.ac_fits_s32[1] == b.ac_fits_s32[1];
}

// Persistent-only equality (ignores intra-procedural prod_m2_zero / ac_fits_s32).
bool persistent_eq(const DspModalState& a, const DspModalState& b) {
  return a.sxm_40 == b.sxm_40 && a.am_m0 == b.am_m0 && a.su_15 == b.su_15 && a.cr_known == b.cr_known &&
         (!a.cr_known || a.cr_page == b.cr_page) && a.wr_linear[0] == b.wr_linear[0] &&
         a.wr_linear[1] == b.wr_linear[1] && a.wr_linear[2] == b.wr_linear[2] && a.wr_linear[3] == b.wr_linear[3];
}

DspModalState strip_transient(DspModalState m) {
  m.prod_m2_zero = false;
  m.ac_fits_s32[0] = false;
  m.ac_fits_s32[1] = false;
  return m;
}

// Commutative, associative, monotonic conservative join at CFG merge points.
DspModalState join_modal(const DspModalState& a, const DspModalState& b) {
  DspModalState out = a;
  out.sxm_40 = join_tri(a.sxm_40, b.sxm_40);
  out.am_m0 = join_tri(a.am_m0, b.am_m0);
  out.su_15 = join_tri(a.su_15, b.su_15);
  if (!a.cr_known || !b.cr_known || a.cr_page != b.cr_page) {
    out.cr_known = false;
  }
  for (int i = 0; i < 4; ++i) {
    out.wr_linear[i] = a.wr_linear[i] && b.wr_linear[i];
  }
  out.prod_m2_zero = a.prod_m2_zero && b.prod_m2_zero;
  out.ac_fits_s32[0] = a.ac_fits_s32[0] && b.ac_fits_s32[0];
  out.ac_fits_s32[1] = a.ac_fits_s32[1] && b.ac_fits_s32[1];
  return out;
}

uint64_t pack_persistent_modal(const DspModalState& m) {
  uint64_t v = (1ull << 20);  // valid sentinel
  v |= (static_cast<uint64_t>(m.sxm_40) & 3ull);
  v |= (static_cast<uint64_t>(m.am_m0) & 3ull) << 2;
  v |= (static_cast<uint64_t>(m.su_15) & 3ull) << 4;
  if (m.cr_known) {
    v |= (1ull << 6);
    v |= static_cast<uint64_t>(m.cr_page) << 8;
  }
  for (int i = 0; i < 4; ++i) {
    if (m.wr_linear[i]) v |= (1ull << (16 + i));
  }
  return v;
}

bool unpack_persistent_modal(uint64_t v, DspModalState& out) {
  if ((v & (1ull << 20)) == 0) return false;
  auto dec_tri = [](uint64_t bits) -> DspTriState {
    return (bits == 0) ? DspTriState::False : ((bits == 1) ? DspTriState::True : DspTriState::Unknown);
  };
  out = DspModalState::Unknown();
  out.sxm_40 = dec_tri(v & 3ull);
  out.am_m0 = dec_tri((v >> 2) & 3ull);
  out.su_15 = dec_tri((v >> 4) & 3ull);
  out.cr_known = ((v >> 6) & 1ull) != 0;
  out.cr_page = static_cast<uint8_t>((v >> 8) & 0xFFu);
  for (int i = 0; i < 4; ++i) {
    out.wr_linear[i] = ((v >> (16 + i)) & 1ull) != 0;
  }
  return true;
}

std::string va_key(uint64_t va) {
  char buf[24];
  std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(va));
  return buf;
}

// Registers whose 16-bit write does NOT preserve a raw 0xFFFF value (masked, truncated, or stack).
bool is_non_exact_16bit_dst(uint8_t r) {
  return r == DSP_REG_CR || r == DSP_REG_SR || r == DSP_REG_PROD_H || (r >= DSP_REG_ST0 && r <= DSP_REG_ST3);
}

// Returns false only when an unconditional call targets an unvisited internal callee during optimistic solving
// (caller fallthrough waits for the callee's exit summary rather than poisoning with Unknown on iter 0).
bool apply_call_modal_effect(uint64_t target_va, bool is_indirect, bool is_conditional, const DspCallSummaries* sums,
                             DspModalState& cur, bool reg_is_ffff[32]) {
  DspModalState after = cur;
  bool after_ffff[32]{};
  // Conservatively clear all caller-saved reg_is_ffff entries; keep only $wr0..3 synced from wr_linear.
  if (is_indirect) {
    if (sums && sums->has_indirect_exit) {
      after = strip_transient(sums->indirect_exit);
    } else if (sums && sums->defer_unvisited_calls) {
      return is_conditional;  // Conditional CALLRcc still falls through on not-taken path with `cur`.
    } else {
      after = DspModalState::Unknown();
    }
  } else if (target_va >= kImemIromBase) {
    // If IROM bytes were loaded and analyzed (`dsp_rom.bin`), prefer the exact analyzed callee summary.
    if (sums) {
      if (auto it = sums->callee_exit.find(target_va); it != sums->callee_exit.end()) {
        after = strip_transient(it->second);
      } else if (sums->defer_unvisited_calls && sums->known_funcs && sums->known_funcs->count(target_va)) {
        return is_conditional;
      } else if (target_va == imem_word_to_va(0x8000u) || target_va == imem_word_to_va(0x80B5u) ||
                 target_va == imem_word_to_va(0x80BCu)) {
        // Non-returning IROM reset / microcode boot vectors (never return to caller).
        return is_conditional;
      } else if (target_va != imem_word_to_va(0x8078u) && target_va != imem_word_to_va(0x807Eu) &&
                 target_va != imem_word_to_va(0x808Bu) && target_va != imem_word_to_va(0x81F9u) &&
                 target_va != imem_word_to_va(0x8644u)) {
        // Known hardware IROM helpers (mailbox wait, DMA, card unlock) preserve persistent SR/$cr/$wr modes;
        // unknown IROM entry points conservatively invalidate persistent modes.
        after = DspModalState::Unknown();
      }
    } else if (target_va != imem_word_to_va(0x8078u) && target_va != imem_word_to_va(0x807Eu) &&
               target_va != imem_word_to_va(0x808Bu) && target_va != imem_word_to_va(0x81F9u) &&
               target_va != imem_word_to_va(0x8644u)) {
      after = DspModalState::Unknown();
    }
  } else if (sums) {
    if (auto it = sums->callee_exit.find(target_va); it != sums->callee_exit.end()) {
      after = strip_transient(it->second);
    } else if (sums->defer_unvisited_calls && sums->known_funcs && sums->known_funcs->count(target_va)) {
      return is_conditional;  // Wait for callee's exit summary before propagating past this CALL.
    } else {
      after = DspModalState::Unknown();
    }
  } else {
    // Without inter-procedural summary, preserve persistent modes and invalidate transient $prod/$ac and reg_is_ffff.
  }
  after = strip_transient(after);
  for (int i = 0; i < 4; ++i) {
    after_ffff[DSP_REG_WR0 + i] = after.wr_linear[i];
  }
  if (is_conditional) {
    cur = join_modal(cur, after);
    for (int r = 0; r < 32; ++r) {
      reg_is_ffff[r] = reg_is_ffff[r] && after_ffff[r];
    }
  } else {
    cur = after;
    std::copy(after_ffff, after_ffff + 32, reg_is_ffff);
  }
  return true;
}

bool apply_modal_insn(const DspInsn& insn, DspModalState& cur, bool reg_is_ffff[32],
                      const DspCallSummaries* call_summaries = nullptr) {
  auto clear_reg_ffff = [&](uint8_t r) {
    if (r < 32u) reg_is_ffff[r] = false;
    if (r == DSP_REG_AC0) {
      reg_is_ffff[DSP_REG_AC0_H] = false;
      reg_is_ffff[DSP_REG_AC0_M] = false;
      reg_is_ffff[DSP_REG_AC0_L] = false;
      cur.ac_fits_s32[0] = false;
    } else if (r == DSP_REG_AC1) {
      reg_is_ffff[DSP_REG_AC1_H] = false;
      reg_is_ffff[DSP_REG_AC1_M] = false;
      reg_is_ffff[DSP_REG_AC1_L] = false;
      cur.ac_fits_s32[1] = false;
    } else if (r == DSP_REG_AX0) {
      reg_is_ffff[DSP_REG_AX0_L] = false;
      reg_is_ffff[DSP_REG_AX0_H] = false;
    } else if (r == DSP_REG_AX1) {
      reg_is_ffff[DSP_REG_AX1_L] = false;
      reg_is_ffff[DSP_REG_AX1_H] = false;
    }
  };
  // Track writes via architectural OpWriteRegister (write_reg16):
  //   - Writing $acX.m in SET40 mode sign-extends .h and zeroes .l -> fits in s32!
  //   - Writing $acX.m in SET16 / Unknown mode does NOT guarantee s32 fit!
  //   - Writing $acX.h breaks s32 fit AND invalidates reg_is_ffff[AC*_M] (SET40 saturation)!
  //   - Writing any $prod.* subregister invalidates prod_m2_zero!
  auto apply_write_reg16_side_effects = [&](uint8_t r) {
    if (r == DSP_REG_AC0_M || r == DSP_REG_AC1_M) {
      const uint8_t idx = (r == DSP_REG_AC0_M) ? 0u : 1u;
      if (cur.sxm_40 == DspTriState::True) {
        cur.ac_fits_s32[idx] = true;
        reg_is_ffff[DSP_REG_AC0_L + idx] = false;
        reg_is_ffff[DSP_REG_AC0_H + idx] = false;
      } else {
        cur.ac_fits_s32[idx] = false;
        if (cur.sxm_40 == DspTriState::Unknown) {
          reg_is_ffff[DSP_REG_AC0_L + idx] = false;
          reg_is_ffff[DSP_REG_AC0_H + idx] = false;
        }
      }
    } else if (r == DSP_REG_AC0_H || r == DSP_REG_AC1_H) {
      const uint8_t idx = (r == DSP_REG_AC0_H) ? 0u : 1u;
      cur.ac_fits_s32[idx] = false;
      reg_is_ffff[DSP_REG_AC0_M + idx] = false;
    } else if (r >= DSP_REG_PROD_L && r <= DSP_REG_PROD_M2) {
      cur.prod_m2_zero = false;
    }
  };

  switch (insn.main_op) {
    case DspMainOp::SET16:
      cur.sxm_40 = DspTriState::False;
      break;
    case DspMainOp::SET40:
      cur.sxm_40 = DspTriState::True;
      break;
    case DspMainOp::M2:
      cur.am_m0 = DspTriState::False;
      break;
    case DspMainOp::M0:
      cur.am_m0 = DspTriState::True;
      break;
    case DspMainOp::CLR15:
      cur.su_15 = DspTriState::False;
      break;
    case DspMainOp::SET15:
      cur.su_15 = DspTriState::True;
      break;
    case DspMainOp::SBSET:
      if (insn.imm == 7u) cur.am_m0 = DspTriState::True;  // bit 13 = AM
      break;
    case DspMainOp::SBCLR:
      if (insn.imm == 7u) cur.am_m0 = DspTriState::False;
      break;
    case DspMainOp::LRI:
      if (insn.dst_reg < 32u) {
        reg_is_ffff[insn.dst_reg] = (!is_non_exact_16bit_dst(insn.dst_reg)) && (insn.imm == 0xFFFFu);
      }
      apply_write_reg16_side_effects(insn.dst_reg);
      if (insn.dst_reg == DSP_REG_CR) {
        cur.cr_known = true;
        cur.cr_page = static_cast<uint8_t>(insn.imm & 0xFFu);
      } else if (insn.dst_reg == DSP_REG_SR) {
        cur.am_m0 = (((insn.imm >> 13) & 1u) != 0) ? DspTriState::True : DspTriState::False;
        cur.sxm_40 = (((insn.imm >> 14) & 1u) != 0) ? DspTriState::True : DspTriState::False;
        cur.su_15 = (((insn.imm >> 15) & 1u) != 0) ? DspTriState::True : DspTriState::False;
      } else if (insn.dst_reg >= DSP_REG_WR0 && insn.dst_reg <= DSP_REG_WR3) {
        cur.wr_linear[insn.dst_reg - DSP_REG_WR0] = (insn.imm == 0xFFFFu);
      }
      break;
    case DspMainOp::MRR: {
      bool src_ffff = (insn.src_reg < 32u) && !is_non_exact_16bit_dst(insn.src_reg) && reg_is_ffff[insn.src_reg];
      if ((insn.src_reg == DSP_REG_AC0_M || insn.src_reg == DSP_REG_AC1_M) && cur.sxm_40 != DspTriState::False) {
        const uint8_t sidx = (insn.src_reg == DSP_REG_AC0_M) ? 0u : 1u;
        if (!cur.ac_fits_s32[sidx]) src_ffff = false;
      }
      if (insn.dst_reg < 32u) {
        reg_is_ffff[insn.dst_reg] = (!is_non_exact_16bit_dst(insn.dst_reg)) && src_ffff;
      }
      apply_write_reg16_side_effects(insn.dst_reg);
      if (insn.dst_reg == DSP_REG_CR) cur.cr_known = false;
      if (insn.dst_reg == DSP_REG_SR) {
        cur.sxm_40 = DspTriState::Unknown;
        cur.am_m0 = DspTriState::Unknown;
        cur.su_15 = DspTriState::Unknown;
      }
      if (insn.dst_reg >= DSP_REG_WR0 && insn.dst_reg <= DSP_REG_WR3) {
        cur.wr_linear[insn.dst_reg - DSP_REG_WR0] = src_ffff;
      }
      break;
    }
    case DspMainOp::LR:
    case DspMainOp::LRR:
    case DspMainOp::LRRD:
    case DspMainOp::LRRI:
    case DspMainOp::LRRN:
      clear_reg_ffff(insn.dst_reg);
      apply_write_reg16_side_effects(insn.dst_reg);
      if (insn.dst_reg == DSP_REG_CR) cur.cr_known = false;
      if (insn.dst_reg == DSP_REG_SR) {
        cur.sxm_40 = DspTriState::Unknown;
        cur.am_m0 = DspTriState::Unknown;
        cur.su_15 = DspTriState::Unknown;
      }
      if (insn.dst_reg >= DSP_REG_WR0 && insn.dst_reg <= DSP_REG_WR3) {
        cur.wr_linear[insn.dst_reg - DSP_REG_WR0] = false;
      }
      if (insn.main_op == DspMainOp::LRRD || insn.main_op == DspMainOp::LRRI || insn.main_op == DspMainOp::LRRN) {
        clear_reg_ffff(static_cast<uint8_t>(DSP_REG_AR0 + (insn.src_reg & 3u)));
      }
      break;
    case DspMainOp::LRIS:
      if (insn.dst_reg < 32u) {
        reg_is_ffff[insn.dst_reg] = (!is_non_exact_16bit_dst(insn.dst_reg)) && ((insn.imm & 0xFFu) == 0xFFu);
      }
      apply_write_reg16_side_effects(insn.dst_reg);
      break;
    case DspMainOp::LRS:
    case DspMainOp::ILRR:
    case DspMainOp::ILRRD:
    case DspMainOp::ILRRI:
    case DspMainOp::ILRRN:
      clear_reg_ffff(insn.dst_reg);
      apply_write_reg16_side_effects(insn.dst_reg);
      if (insn.main_op == DspMainOp::ILRRD || insn.main_op == DspMainOp::ILRRI || insn.main_op == DspMainOp::ILRRN) {
        clear_reg_ffff(static_cast<uint8_t>(DSP_REG_AR0 + (insn.src_reg & 3u)));
      }
      break;
    case DspMainOp::CLR:
    case DspMainOp::MOVR:
    case DspMainOp::MOVAX:
      clear_reg_ffff(insn.dst_reg);
      if (insn.dst_reg == DSP_REG_AC0 || insn.dst_reg == DSP_REG_AC1) {
        cur.ac_fits_s32[insn.dst_reg - DSP_REG_AC0] = true;
      }
      break;
    case DspMainOp::MOV: {
      const bool src_s32 =
          (insn.src_reg == DSP_REG_AC0 || insn.src_reg == DSP_REG_AC1) && cur.ac_fits_s32[insn.src_reg - DSP_REG_AC0];
      clear_reg_ffff(insn.dst_reg);
      if (insn.dst_reg == DSP_REG_AC0 || insn.dst_reg == DSP_REG_AC1) {
        cur.ac_fits_s32[insn.dst_reg - DSP_REG_AC0] = src_s32;
      }
      break;
    }
    case DspMainOp::ASR:
    case DspMainOp::ASR16: {
      const bool keep_s32 =
          (insn.dst_reg == DSP_REG_AC0 || insn.dst_reg == DSP_REG_AC1) && cur.ac_fits_s32[insn.dst_reg - DSP_REG_AC0];
      clear_reg_ffff(insn.dst_reg);
      if (insn.dst_reg == DSP_REG_AC0 || insn.dst_reg == DSP_REG_AC1) {
        cur.ac_fits_s32[insn.dst_reg - DSP_REG_AC0] = keep_s32;
      }
      break;
    }
    case DspMainOp::LSRN:
    case DspMainOp::ASRN:
      // LSRN/ASRN always write $ac0 (decode.cpp leaves dst_reg == 0).
      clear_reg_ffff(DSP_REG_AC0);
      break;
    case DspMainOp::CLRL:
      // Banker's rounding can carry out of .l into .m/.h across the full 40-bit accumulator.
      clear_reg_ffff(static_cast<uint8_t>(DSP_REG_AC0 + (insn.dst_reg - DSP_REG_AC0_L)));
      break;
    case DspMainOp::XORI:
    case DspMainOp::ANDI:
    case DspMainOp::ORI:
    case DspMainOp::XORR:
    case DspMainOp::XORC:
    case DspMainOp::ANDR:
    case DspMainOp::ANDC:
    case DspMainOp::ORR:
    case DspMainOp::ORC:
    case DspMainOp::NOT:
      clear_reg_ffff(insn.dst_reg);
      if (insn.dst_reg == DSP_REG_AC0_M || insn.dst_reg == DSP_REG_AC1_M) {
        cur.ac_fits_s32[insn.dst_reg - DSP_REG_AC0_M] = false;
      }
      break;
    case DspMainOp::MULMV:
    case DspMainOp::MULMVZ:
    case DspMainOp::MULAC:
    case DspMainOp::MULXMV:
    case DspMainOp::MULXMVZ:
    case DspMainOp::MULXAC:
    case DspMainOp::MULCMV:
    case DspMainOp::MULCMVZ:
    case DspMainOp::MULCAC:
      // dst_reg/src_reg are multiplier inputs; dst2_reg is the written accumulator!
      clear_reg_ffff(insn.dst2_reg);
      reg_is_ffff[DSP_REG_PROD_L] = false;
      reg_is_ffff[DSP_REG_PROD_M1] = false;
      reg_is_ffff[DSP_REG_PROD_H] = false;
      reg_is_ffff[DSP_REG_PROD_M2] = false;
      cur.prod_m2_zero = true;
      break;
    case DspMainOp::MUL:
    case DspMainOp::MULC:
    case DspMainOp::MULX:
    case DspMainOp::MULAXH:
    case DspMainOp::MADD:
    case DspMainOp::MADDC:
    case DspMainOp::MADDX:
    case DspMainOp::MSUB:
    case DspMainOp::MSUBC:
    case DspMainOp::MSUBX:
      reg_is_ffff[DSP_REG_PROD_L] = false;
      reg_is_ffff[DSP_REG_PROD_M1] = false;
      reg_is_ffff[DSP_REG_PROD_H] = false;
      reg_is_ffff[DSP_REG_PROD_M2] = false;
      cur.prod_m2_zero = true;
      break;
    case DspMainOp::CLRP:
      reg_is_ffff[DSP_REG_PROD_L] = false;
      reg_is_ffff[DSP_REG_PROD_M1] = false;
      reg_is_ffff[DSP_REG_PROD_H] = false;
      reg_is_ffff[DSP_REG_PROD_M2] = false;
      cur.prod_m2_zero = false;
      break;
    case DspMainOp::CALLcc:
      if (!apply_call_modal_effect(imem_word_to_va(insn.imm), false, insn.cond != 0xFu, call_summaries, cur,
                                   reg_is_ffff)) {
        return false;
      }
      break;
    case DspMainOp::CALLRcc:
      if (!apply_call_modal_effect(0, true, insn.cond != 0xFu, call_summaries, cur, reg_is_ffff)) {
        return false;
      }
      break;
    case DspMainOp::SRRD:
    case DspMainOp::SRRI:
    case DspMainOp::SRRN:
      clear_reg_ffff(static_cast<uint8_t>(DSP_REG_AR0 + (insn.dst_reg & 3u)));
      break;
    case DspMainOp::NOP:
    case DspMainOp::NX:
    case DspMainOp::HALT:
    case DspMainOp::Jcc:
    case DspMainOp::JRcc:
    case DspMainOp::RETcc:
    case DspMainOp::RTIcc:
    case DspMainOp::IFcc:
    case DspMainOp::SR:
    case DspMainOp::SI:
    case DspMainOp::SRS:
    case DspMainOp::SRSH:
    case DspMainOp::SRR:
    case DspMainOp::CMP:
    case DspMainOp::CMPI:
    case DspMainOp::CMPIS:
    case DspMainOp::CMPAXH:
    case DspMainOp::TST:
    case DspMainOp::TSTPROD:
    case DspMainOp::TSTAXH:
    case DspMainOp::ANDF:
    case DspMainOp::ANDCF:
    case DspMainOp::LOOP:
    case DspMainOp::LOOPI:
    case DspMainOp::BLOOP:
    case DspMainOp::BLOOPI:
      break;
    default:
      clear_reg_ffff(insn.dst_reg);
      break;
  }

  // Parallel extension ops ALSO mutate registers ($ax*, $ac*, $ar*) — update soundly!
  if (insn.has_ext) {
    switch (insn.ext_op) {
      case DspExtOp::NONE:
        break;
      case DspExtOp::DR:
      case DspExtOp::IR:
      case DspExtOp::NR:
      case DspExtOp::S:
      case DspExtOp::SN:
        clear_reg_ffff(static_cast<uint8_t>(DSP_REG_AR0 + (insn.ext_ar & 3u)));
        break;
      case DspExtOp::MV:
        clear_reg_ffff(insn.ext_r0);
        apply_write_reg16_side_effects(insn.ext_r0);
        break;
      case DspExtOp::L:
      case DspExtOp::LN:
        clear_reg_ffff(insn.ext_r0);
        apply_write_reg16_side_effects(insn.ext_r0);
        clear_reg_ffff(static_cast<uint8_t>(DSP_REG_AR0 + (insn.ext_ar & 3u)));
        break;
      case DspExtOp::LS:
      case DspExtOp::LSN:
      case DspExtOp::LSM:
      case DspExtOp::LSNM:
      case DspExtOp::SL:
      case DspExtOp::SLN:
      case DspExtOp::SLM:
      case DspExtOp::SLNM:
        clear_reg_ffff(insn.ext_r0);
        apply_write_reg16_side_effects(insn.ext_r0);
        clear_reg_ffff(DSP_REG_AR0);
        clear_reg_ffff(DSP_REG_AR3);
        break;
      case DspExtOp::LDAX:
      case DspExtOp::LDAXN:
      case DspExtOp::LDAXM:
      case DspExtOp::LDAXNM:
        clear_reg_ffff(insn.ext_r0);
        clear_reg_ffff(static_cast<uint8_t>(DSP_REG_AR0 + (insn.ext_ar & 3u)));
        clear_reg_ffff(DSP_REG_AR3);
        break;
      case DspExtOp::LD:
      case DspExtOp::LDN:
      case DspExtOp::LDM:
      case DspExtOp::LDNM:
        clear_reg_ffff(insn.ext_r0);
        clear_reg_ffff(insn.ext_r1);
        clear_reg_ffff(static_cast<uint8_t>(DSP_REG_AR0 + (insn.ext_ar & 3u)));
        clear_reg_ffff(DSP_REG_AR3);
        break;
    }
  }
  return true;
}

uint8_t peek_insn_len(BinaryView* view, uint64_t va) {
  uint8_t b[2]{};
  if (view->Read(b, va, 2) < 2) return 2;
  return dsp_word0_byte_len(rd_u16_be(b));
}

bool is_uncond_terminator(const DspInsn& insn) {
  if (insn.main_op == DspMainOp::HALT) return true;
  if ((insn.main_op == DspMainOp::Jcc || insn.main_op == DspMainOp::JRcc || insn.main_op == DspMainOp::RETcc ||
       insn.main_op == DspMainOp::RTIcc) &&
      insn.cond == 0xFu) {
    return true;
  }
  return false;
}

// Trace the microcode's own reset vector prologue (0x0000 -> JMP target -> linear init block)
// to derive its steady-state boot modal configuration without hardcoding JAudio vs AX!
DspModalState trace_reset_boot_modal(BinaryView* view, uint64_t& out_reset_va) {
  out_reset_va = query_u64_metadata(view, "wii.dsp_entry").value_or(0);
  if (!view) return DspModalState::Unknown();

  // If vector 0 at 0x0000 is `jmp target`, follow it to the real reset handler.
  uint8_t v0[4]{};
  if (view->Read(v0, 0, 4) == 4 && rd_u16_be(v0) == 0x029Fu) {
    const uint16_t tgt_w = rd_u16_be(v0 + 2);
    const uint64_t tgt_va = imem_word_to_va(tgt_w);
    if (view->IsValidOffset(tgt_va)) {
      out_reset_va = tgt_va;
    }
  }

  DspModalState cur = DspModalState::Unknown();
  bool reg_is_ffff[32]{};
  uint64_t va = out_reset_va;
  for (int step = 0; step < 64; ++step) {
    uint8_t raw[4]{};
    const size_t n = view->Read(raw, va, 4);
    if (n < 2) break;
    DspInsn insn;
    if (!decode_dsp(raw, n, insn)) break;
    // Stop at any control transfer, call, or hardware loop (after prologue setup completes).
    if (insn.main_op == DspMainOp::Jcc || insn.main_op == DspMainOp::JRcc || insn.main_op == DspMainOp::CALLcc ||
        insn.main_op == DspMainOp::CALLRcc || insn.main_op == DspMainOp::RETcc || insn.main_op == DspMainOp::RTIcc ||
        insn.main_op == DspMainOp::IFcc || insn.main_op == DspMainOp::HALT || insn.main_op == DspMainOp::LOOP ||
        insn.main_op == DspMainOp::LOOPI || insn.main_op == DspMainOp::BLOOP || insn.main_op == DspMainOp::BLOOPI) {
      break;
    }
    apply_modal_insn(insn, cur, reg_is_ffff);
    va += insn.byte_len;
  }
  return strip_transient(cur);
}

}  // namespace

void analyze_dsp_function_context(BinaryView* view, uint64_t fn_entry_va, const std::vector<Ref<BasicBlock>>& blocks,
                                  DspFnCtx& out, const DspModalState* entry_override,
                                  const DspCallSummaries* call_summaries) {
  out = DspFnCtx{};
  if (!view || blocks.empty()) return;

  std::vector<Ref<BasicBlock>> sorted = blocks;
  std::sort(sorted.begin(), sorted.end(),
            [](const Ref<BasicBlock>& a, const Ref<BasicBlock>& b) { return a->GetStart() < b->GetStart(); });

  // Decode each basic block once and flatten into instruction-level nodes so intra-block
  // hardware loops, LOOPI #0 skips, and IFcc guards are modeled with exact CFG precision!
  struct InsnNode {
    uint64_t va = 0;
    size_t bb_idx = 0;
    bool is_last_in_bb = false;
    DspInsn insn;
  };
  std::vector<InsnNode> nodes;
  std::unordered_map<uint64_t, size_t> node_by_va;
  std::unordered_map<uint64_t, size_t> blk_by_start;
  blk_by_start.reserve(sorted.size());

  for (size_t bi = 0; bi < sorted.size(); ++bi) {
    const auto& bb = sorted[bi];
    if (!bb) continue;
    blk_by_start[bb->GetStart()] = bi;
    if (bb->GetLength() == 0 || bb->GetLength() > 0x4000) continue;

    DataBuffer buf = view->ReadBuffer(bb->GetStart(), static_cast<size_t>(bb->GetLength()));
    const auto* p = static_cast<const uint8_t*>(buf.GetData());
    const size_t blen = buf.GetLength();

    size_t off = 0;
    bool prev_ifcc = false;
    size_t first_node = nodes.size();
    while (off + 2 <= blen) {
      const uint64_t addr = bb->GetStart() + off;
      DspInsn insn;
      if (!decode_dsp(p + off, blen - off, insn)) {
        off += 2;
        prev_ifcc = false;
        continue;
      }
      out.valid_insn_vas.insert(addr);

      if (insn.main_op == DspMainOp::LOOP || insn.main_op == DspMainOp::LOOPI || insn.main_op == DspMainOp::BLOOP ||
          insn.main_op == DspMainOp::BLOOPI) {
        DspLoopDesc ld;
        ld.header_va = addr;
        ld.body_start_va = addr + insn.byte_len;
        ld.count_is_imm = (insn.main_op == DspMainOp::LOOPI || insn.main_op == DspMainOp::BLOOPI);
        ld.count_imm = (insn.main_op == DspMainOp::BLOOPI) ? insn.dst_reg : insn.imm;
        ld.count_reg = insn.src_reg;
        ld.zero_count = ld.count_is_imm && ld.count_imm == 0;
        ld.guarded = prev_ifcc;

        if (insn.main_op == DspMainOp::LOOP || insn.main_op == DspMainOp::LOOPI) {
          ld.body_last_va = ld.body_start_va;
          ld.after_va = ld.body_start_va + peek_insn_len(view, ld.body_start_va);
        } else {
          ld.body_last_va = imem_word_to_va(insn.imm);
          ld.after_va = ld.body_last_va + peek_insn_len(view, ld.body_last_va);
        }

        if (ld.body_last_va >= ld.body_start_va && ld.body_last_va - ld.body_start_va < 0x1000) {
          const size_t idx = out.loops.size();
          out.loops.push_back(ld);
          out.loop_by_header[ld.header_va] = idx;
        }
      }

      prev_ifcc = (insn.main_op == DspMainOp::IFcc && insn.cond != 0xFu);
      node_by_va[addr] = nodes.size();
      nodes.push_back(InsnNode{addr, bi, false, insn});
      off += insn.byte_len;
    }
    if (nodes.size() > first_node) {
      nodes.back().is_last_in_bb = true;
    }
  }
  if (nodes.empty()) return;

  // Mark any loop whose header starts a block immediately targeted by an IFcc prefix as guarded.
  for (const auto& nd : nodes) {
    if (nd.insn.main_op == DspMainOp::IFcc && nd.insn.cond != 0xFu) {
      if (auto lit = out.loop_by_header.find(nd.va + nd.insn.byte_len); lit != out.loop_by_header.end()) {
        out.loops[lit->second].guarded = true;
      }
    }
  }

  // Build block-level CFG from BN outgoing edges to validate loop dominance & nesting soundly.
  auto find_block_containing = [&](uint64_t va) -> int {
    for (size_t bi = 0; bi < sorted.size(); ++bi) {
      if (sorted[bi] && va >= sorted[bi]->GetStart() && va < sorted[bi]->GetEnd()) {
        return static_cast<int>(bi);
      }
    }
    return -1;
  };
  std::vector<std::vector<size_t>> bb_succs(sorted.size());
  std::vector<bool> bb_has_pred(sorted.size(), false);
  for (size_t bi = 0; bi < sorted.size(); ++bi) {
    if (!sorted[bi]) continue;
    for (const auto& edge : sorted[bi]->GetOutgoingEdges()) {
      if (!edge.target) continue;
      if (auto it = blk_by_start.find(edge.target->GetStart()); it != blk_by_start.end()) {
        auto& sv = bb_succs[bi];
        if (std::find(sv.begin(), sv.end(), it->second) == sv.end()) {
          sv.push_back(it->second);
          bb_has_pred[it->second] = true;
        }
      }
    }
  }

  size_t entry_bi = 0;
  for (size_t bi = 0; bi < sorted.size(); ++bi) {
    if (sorted[bi] && sorted[bi]->GetStart() == fn_entry_va) {
      entry_bi = bi;
      break;
    }
  }
  auto dominates = [&](size_t dom_b, size_t target_b) -> bool {
    if (dom_b == target_b) return true;
    std::vector<bool> vis(sorted.size(), false);
    std::queue<size_t> bfs;
    for (size_t bi = 0; bi < sorted.size(); ++bi) {
      if (!sorted[bi] || bi == dom_b) continue;
      if (bi == entry_bi || !bb_has_pred[bi]) {
        vis[bi] = true;
        bfs.push(bi);
      }
    }
    while (!bfs.empty()) {
      const size_t u = bfs.front();
      bfs.pop();
      if (u == target_b) return false;
      for (const size_t v : bb_succs[u]) {
        if (v != dom_b && !vis[v]) {
          vis[v] = true;
          bfs.push(v);
        }
      }
    }
    return true;
  };

  for (size_t i = 0; i < out.loops.size(); ++i) {
    auto& ld = out.loops[i];
    if (ld.zero_count || ld.guarded) continue;
    const int hdr_b = find_block_containing(ld.header_va);
    const int tail_b = find_block_containing(ld.body_last_va);
    if (hdr_b < 0 || tail_b < 0 || !dominates(static_cast<size_t>(hdr_b), static_cast<size_t>(tail_b))) {
      ld.guarded = true;
    }
  }
  for (size_t i = 0; i < out.loops.size(); ++i) {
    auto& ld = out.loops[i];
    if (ld.zero_count || ld.guarded) continue;
    const int ld_hdr_b = find_block_containing(ld.header_va);
    uint8_t depth = 0;
    for (size_t j = 0; j < out.loops.size(); ++j) {
      if (i == j) continue;
      const auto& outer = out.loops[j];
      if (outer.zero_count || outer.guarded) continue;
      if (outer.header_va < ld.header_va && ld.body_last_va <= outer.body_last_va) {
        const int outer_hdr_b = find_block_containing(outer.header_va);
        if (outer_hdr_b >= 0 && ld_hdr_b >= 0 &&
            dominates(static_cast<size_t>(outer_hdr_b), static_cast<size_t>(ld_hdr_b))) {
          if (depth < 3) ++depth;
        }
      }
    }
    ld.depth = depth;
    out.loops_ending_at[ld.body_last_va].push_back(i);
  }
  for (auto& [tail_va, indices] : out.loops_ending_at) {
    (void) tail_va;
    std::sort(indices.begin(), indices.end(), [&](size_t a, size_t b) {
      if (out.loops[a].depth != out.loops[b].depth) return out.loops[a].depth < out.loops[b].depth;
      return out.loops[a].header_va < out.loops[b].header_va;
    });
  }

  // Build exact instruction-level CFG edges (handles intra-block loops, LOOPI #0 skips, and IFcc!).
  const size_t N = nodes.size();
  std::vector<std::vector<size_t>> succs(N);
  std::vector<bool> has_pred(N, false);
  auto add_edge = [&](size_t u, size_t v) {
    auto& sv = succs[u];
    if (std::find(sv.begin(), sv.end(), v) == sv.end()) {
      sv.push_back(v);
      has_pred[v] = true;
    }
  };
  auto add_edge_va = [&](size_t u, uint64_t va) {
    if (auto it = node_by_va.find(va); it != node_by_va.end()) {
      add_edge(u, it->second);
    }
  };

  for (size_t u = 0; u < N; ++u) {
    const auto& nd = nodes[u];
    const auto& insn = nd.insn;

    if (auto hit = out.loop_by_header.find(nd.va); hit != out.loop_by_header.end() && !out.loops[hit->second].guarded) {
      const auto& ld = out.loops[hit->second];
      if (ld.zero_count) {
        add_edge_va(u, ld.after_va);
      } else {
        add_edge_va(u, ld.body_start_va);
        if (!ld.count_is_imm) {
          add_edge_va(u, ld.after_va);
        }
      }
      continue;
    }

    if (insn.main_op == DspMainOp::IFcc && insn.cond != 0xFu) {
      const uint64_t next_va = nd.va + insn.byte_len;
      const uint64_t skip_va = next_va + peek_insn_len(view, next_va);
      add_edge_va(u, next_va);
      add_edge_va(u, skip_va);
      continue;
    }

    if (!nd.is_last_in_bb) {
      if (!is_uncond_terminator(insn) && u + 1 < N) {
        add_edge(u, u + 1);
      }
    } else if (sorted[nd.bb_idx]) {
      for (const auto& edge : sorted[nd.bb_idx]->GetOutgoingEdges()) {
        if (edge.target) {
          add_edge_va(u, edge.target->GetStart());
        }
      }
    }

    if (!is_uncond_terminator(insn)) {
      if (auto eit = out.loops_ending_at.find(nd.va); eit != out.loops_ending_at.end()) {
        for (size_t lidx : eit->second) {
          add_edge_va(u, out.loops[lidx].body_start_va);
          add_edge_va(u, out.loops[lidx].after_va);
        }
      }
    }
  }

  // Instruction-level monotonic worklist dataflow (tracks both DspModalState and reg_is_ffff[32]).
  struct NodeState {
    DspModalState modal;
    bool reg_ffff[32]{};
  };
  auto state_eq = [](const NodeState& a, const NodeState& b) {
    if (!modal_eq(a.modal, b.modal)) return false;
    for (int r = 0; r < 32; ++r) {
      if (a.reg_ffff[r] != b.reg_ffff[r]) return false;
    }
    return true;
  };
  auto join_state = [](const NodeState& a, const NodeState& b) {
    NodeState res;
    res.modal = join_modal(a.modal, b.modal);
    for (int r = 0; r < 32; ++r) {
      res.reg_ffff[r] = a.reg_ffff[r] && b.reg_ffff[r];
    }
    return res;
  };

  NodeState seed;
  seed.modal = entry_override ? strip_transient(*entry_override) : DspModalState{};
  for (int i = 0; i < 4; ++i) {
    seed.reg_ffff[DSP_REG_WR0 + i] = seed.modal.wr_linear[i];
  }

  std::vector<bool> has_in(N, false);
  std::vector<NodeState> in_state(N);
  std::vector<bool> in_q(N, false);
  std::queue<size_t> q;

  auto enqueue = [&](size_t u, const NodeState& st) {
    if (!has_in[u]) {
      has_in[u] = true;
      in_state[u] = st;
      if (!in_q[u]) {
        in_q[u] = true;
        q.push(u);
      }
    } else {
      NodeState merged = join_state(in_state[u], st);
      if (!state_eq(in_state[u], merged)) {
        in_state[u] = merged;
        if (!in_q[u]) {
          in_q[u] = true;
          q.push(u);
        }
      }
    }
  };

  if (auto eit = node_by_va.find(fn_entry_va); eit != node_by_va.end()) {
    enqueue(eit->second, seed);
  }
  for (size_t u = 0; u < N; ++u) {
    if (!has_pred[u] && !has_in[u]) {
      enqueue(u, seed);
    }
  }
  if (q.empty()) {
    enqueue(0, seed);
  }

  size_t iterations = 0;
  const size_t max_iters = N * 32u + 512u;
  while (!q.empty() && iterations++ < max_iters) {
    const size_t u = q.front();
    q.pop();
    in_q[u] = false;

    NodeState cur = in_state[u];
    if (apply_modal_insn(nodes[u].insn, cur.modal, cur.reg_ffff, call_summaries)) {
      for (const size_t v : succs[u]) {
        enqueue(v, cur);
      }
    }
  }

  // Record converged per-instruction modal states + inter-procedural call/exit summaries.
  for (size_t u = 0; u < N; ++u) {
    if (!has_in[u]) continue;
    const auto& nd = nodes[u];
    const DspModalState& st = in_state[u].modal;
    out.modal_at[nd.va] = st;

    if (nd.insn.main_op == DspMainOp::CALLcc) {
      out.direct_calls.emplace_back(imem_word_to_va(nd.insn.imm), strip_transient(st));
    } else if (nd.insn.main_op == DspMainOp::CALLRcc || nd.insn.main_op == DspMainOp::JRcc) {
      out.indirect_calls.push_back(strip_transient(st));
    } else if (nd.insn.main_op == DspMainOp::Jcc) {
      const uint64_t tgt_va = imem_word_to_va(nd.insn.imm);
      if (!node_by_va.count(tgt_va)) {
        out.tail_jumps.emplace_back(tgt_va, strip_transient(st));
      }
    } else if (nd.insn.main_op == DspMainOp::RETcc || nd.insn.main_op == DspMainOp::RTIcc) {
      const DspModalState ex = strip_transient(st);
      if (!out.has_exit) {
        out.has_exit = true;
        out.exit_state = ex;
      } else {
        out.exit_state = join_modal(out.exit_state, ex);
      }
    }
    // Multi-entry-point fallthrough into another function (block ends without terminator or intra-fn succ).
    if (nd.is_last_in_bb && !is_uncond_terminator(nd.insn) && succs[u].empty()) {
      const uint64_t next_va = nd.va + nd.insn.byte_len;
      if (!node_by_va.count(next_va)) {
        NodeState after = in_state[u];
        if (apply_modal_insn(nd.insn, after.modal, after.reg_ffff, call_summaries)) {
          out.tail_jumps.emplace_back(next_va, strip_transient(after.modal));
        }
      }
    }
  }
}

bool query_dsp_fn_modal(BinaryView* view, uint64_t fn_entry_va, DspModalState& out_entry,
                        DspCallSummaries& out_summaries) {
  if (!view) return false;
  auto root = view->QueryMetadata("wii.dsp_modal");
  if (!root || !root->IsKeyValueStore()) return false;
  auto kv = root->GetKeyValueStore();

  bool found_entry = false;
  if (auto it = kv.find("entry"); it != kv.end() && it->second && it->second->IsKeyValueStore()) {
    auto emap = it->second->GetKeyValueStore();
    if (auto eit = emap.find(va_key(fn_entry_va));
        eit != emap.end() && eit->second && eit->second->IsUnsignedInteger()) {
      found_entry = unpack_persistent_modal(eit->second->GetUnsignedInteger(), out_entry);
    }
  }
  if (!found_entry) return false;

  out_summaries = DspCallSummaries{};
  if (auto it = kv.find("exit"); it != kv.end() && it->second && it->second->IsKeyValueStore()) {
    for (const auto& [k, v] : it->second->GetKeyValueStore()) {
      if (!v || !v->IsUnsignedInteger()) continue;
      DspModalState ms;
      if (unpack_persistent_modal(v->GetUnsignedInteger(), ms)) {
        out_summaries.callee_exit[std::stoull(k, nullptr, 16)] = ms;
      }
    }
  }
  if (auto it = kv.find("ind_exit"); it != kv.end() && it->second && it->second->IsUnsignedInteger()) {
    out_summaries.has_indirect_exit =
        unpack_persistent_modal(it->second->GetUnsignedInteger(), out_summaries.indirect_exit);
  }
  return true;
}

void run_dsp_modal_workflow(Ref<AnalysisContext> ctx) {
  if (!ctx) return;
  auto view = ctx->GetBinaryView();
  if (!view) return;
  auto plat = view->GetDefaultPlatform();
  if (!plat || plat->GetName() != kDspPlatformName) return;

  const auto funcs = view->GetAnalysisFunctionList();
  if (funcs.empty()) return;

  // 1. Discover any BLOOP `after_va` instructions stranded after a terminating loop body (e.g. HALT),
  //    since BN's GetInstructionInfo maxLen == 4 cannot inspect `last_va` directly.
  for (const auto& fn : funcs) {
    if (!fn) continue;
    for (const auto& bb : fn->GetBasicBlocks()) {
      if (!bb || bb->GetLength() < 4 || bb->GetLength() > 0x4000) continue;
      DataBuffer buf = view->ReadBuffer(bb->GetStart(), static_cast<size_t>(bb->GetLength()));
      const auto* p = static_cast<const uint8_t*>(buf.GetData());
      size_t off = 0;
      while (off + 2 <= buf.GetLength()) {
        DspInsn insn;
        if (!decode_dsp(p + off, buf.GetLength() - off, insn)) {
          off += 2;
          continue;
        }
        if (insn.main_op == DspMainOp::BLOOP) {
          const uint64_t body_va = bb->GetStart() + off + insn.byte_len;
          const uint64_t last_va = imem_word_to_va(insn.imm);
          if (last_va >= body_va && last_va - body_va < 0x1000 && view->IsOffsetExecutable(last_va)) {
            const uint64_t after_va = last_va + peek_insn_len(view, last_va);
            if (view->IsOffsetExecutable(after_va) && view->GetBasicBlocksForAddress(after_va).empty()) {
              view->AddFunctionForAnalysis(plat, after_va, /*autoDiscovered=*/true);
            }
          }
        }
        off += insn.byte_len;
      }
    }
  }

  // Snapshot function list and blocks.
  std::map<uint64_t, Ref<Function>> fn_by_va;
  for (const auto& fn : view->GetAnalysisFunctionList()) {
    if (fn) fn_by_va[fn->GetStart()] = fn;
  }
  if (fn_by_va.empty()) return;

  // 2. Derive reset-vector steady-state boot configuration `M_boot` directly from IRAM.
  uint64_t reset_va = 0;
  const DspModalState m_boot = trace_reset_boot_modal(view, reset_va);
  const uint64_t entry_va = query_u64_metadata(view, "wii.dsp_entry").value_or(0);

  // Identify async IRQ vector roots (vectors 1..7 at word 0x0002..0x000E -> byte 0x0004..0x001E).
  std::unordered_set<uint64_t> irq_roots;
  {
    uint8_t vecs[32]{};
    const size_t vn = view->Read(vecs, 0, sizeof(vecs));
    for (size_t v = 1; v < 8 && v * 4 + 4 <= vn; ++v) {
      irq_roots.insert(v * 4u);
      if (rd_u16_be(vecs + v * 4) == 0x029Fu) {
        irq_roots.insert(imem_word_to_va(rd_u16_be(vecs + v * 4 + 2)));
      }
    }
  }

  // Scan immediate operands (LRI/SI), non-code IRAM data tables, and file-backed DRAM for 16-bit word-address
  // references to detect address-taken functions without misclassifying instruction opcode words as function pointers!
  std::unordered_set<uint64_t> address_taken;
  std::unordered_map<uint64_t, std::vector<Ref<BasicBlock>>> fn_blocks;
  std::unordered_set<uint64_t> known_funcs;
  for (const auto& [va, fn] : fn_by_va) {
    fn_blocks[va] = fn->GetBasicBlocks();
    known_funcs.insert(va);
  }
  {
    std::unordered_set<uint16_t> fn_words;
    for (const auto& [va, _] : fn_by_va) {
      if (va < 0x2000u && (va & 1u) == 0) {
        fn_words.insert(static_cast<uint16_t>(va >> 1));
      }
    }
    std::vector<bool> code_word_covered(0x1000u, false);
    for (const auto& [va, bbs] : fn_blocks) {
      (void) va;
      for (const auto& bb : bbs) {
        if (!bb || bb->GetStart() >= 0x2000u || bb->GetLength() < 2) continue;
        DataBuffer b = view->ReadBuffer(bb->GetStart(), static_cast<size_t>(bb->GetLength()));
        const auto* p = static_cast<const uint8_t*>(b.GetData());
        size_t off = 0;
        while (off + 2 <= b.GetLength()) {
          DspInsn insn;
          if (!decode_dsp(p + off, b.GetLength() - off, insn)) {
            off += 2;
            continue;
          }
          const uint64_t iva = bb->GetStart() + off;
          if ((iva >> 1) < code_word_covered.size()) code_word_covered[iva >> 1] = true;
          if (insn.byte_len == 4 && ((iva + 2) >> 1) < code_word_covered.size()) {
            code_word_covered[(iva + 2) >> 1] = true;
            if ((insn.main_op == DspMainOp::LRI || insn.main_op == DspMainOp::SI) && fn_words.count(insn.word1)) {
              address_taken.insert(imem_word_to_va(insn.word1));
            }
          }
          off += insn.byte_len;
        }
      }
    }
    // Check non-instruction IRAM words (embedded jump tables).
    if (auto seg = view->GetSegmentAt(kImemIramBase); seg && seg->GetDataLength() > 0) {
      const size_t len = std::min<size_t>(static_cast<size_t>(seg->GetDataLength()), 0x2000u);
      DataBuffer b = view->ReadBuffer(kImemIramBase, len);
      const auto* p = static_cast<const uint8_t*>(b.GetData());
      for (size_t off = 0; off + 2 <= b.GetLength(); off += 2) {
        if (code_word_covered[off >> 1]) continue;
        const uint16_t w = rd_u16_be(p + off);
        if (fn_words.count(w)) address_taken.insert(imem_word_to_va(w));
      }
    }
    // Check file-backed DRAM words (RAM jump tables).
    if (auto seg = view->GetSegmentAt(kDmemBase); seg && seg->GetDataLength() > 0) {
      const size_t len = std::min<size_t>(static_cast<size_t>(seg->GetDataLength()), 0x2000u);
      DataBuffer b = view->ReadBuffer(kDmemBase, len);
      const auto* p = static_cast<const uint8_t*>(b.GetData());
      for (size_t off = 0; off + 2 <= b.GetLength(); off += 2) {
        const uint16_t w = rd_u16_be(p + off);
        if (fn_words.count(w)) address_taken.insert(imem_word_to_va(w));
      }
    }
  }

  // Identify direct callers from initial single-pass scan (also builds conservative M_global_inv for IRQs).
  std::unordered_set<uint64_t> has_direct_caller;

  DspModalState m_indirect = m_boot;
  DspModalState m_global_inv = m_boot;
  std::unordered_map<uint64_t, DspModalState> fn_entry;
  std::unordered_map<uint64_t, bool> fn_has_entry;
  DspCallSummaries sums;
  sums.known_funcs = &known_funcs;

  // Initial pass to collect direct caller graph + global invariant bounds.
  for (const auto& [va, _] : fn_by_va) {
    DspFnCtx ctx0;
    DspModalState init_st = (va == 0 || va == entry_va || va == reset_va) ? DspModalState::Unknown() : m_boot;
    analyze_dsp_function_context(view, va, fn_blocks[va], ctx0, &init_st, nullptr);
    for (const auto& [tgt, _st] : ctx0.direct_calls) {
      if (fn_by_va.count(tgt)) has_direct_caller.insert(tgt);
    }
    for (const auto& [tgt, _st] : ctx0.tail_jumps) {
      if (fn_by_va.count(tgt)) has_direct_caller.insert(tgt);
    }
    for (const auto& [_iva, mst] : ctx0.modal_at) {
      m_global_inv = join_modal(m_global_inv, strip_transient(mst));
    }
  }

  // Seed initial entry states:
  //   - Reset root (`0`, `entry_va`, `reset_va`): Unknown (its own prologue sets M_boot)
  //   - Async IRQ vectors (1..7): M_global_inv (only modes invariant across entire IRAM!)
  //   - Zero-caller / address-taken functions: M_indirect (starts at M_boot, widens if CALLR/JR passes non-boot)
  //   - Purely direct-called functions: start unseeded (seeded purely from caller CALL/JMP states!)
  auto seed_roots = [&]() {
    for (const auto& [va, _] : fn_by_va) {
      if (va == 0 || va == entry_va || va == reset_va) {
        fn_has_entry[va] = true;
        fn_entry[va] = DspModalState::Unknown();
      } else if (irq_roots.count(va)) {
        fn_has_entry[va] = true;
        fn_entry[va] = m_global_inv;
      } else if (!has_direct_caller.count(va) || address_taken.count(va)) {
        if (!fn_has_entry[va]) {
          fn_has_entry[va] = true;
          fn_entry[va] = m_indirect;
        } else {
          fn_entry[va] = join_modal(fn_entry[va], m_indirect);
        }
      }
    }
  };
  seed_roots();

  // 3. Two-phase monotonic inter-procedural fixed-point solver:
  //    Phase 1 (defer_unvisited_calls = true): optimistic solving so unvisited internal callees wait
  //    for their exit summaries rather than poisoning callers with Unknown on iteration 0.
  //    Phase 2 (defer_unvisited_calls = false): conservative soundness completion for any genuinely
  //    non-returning or unresolvable call target that still has no exit summary.
  auto run_fixed_point = [&](bool defer_unvisited, int max_passes) {
    sums.defer_unvisited_calls = defer_unvisited;
    for (int iter = 0; iter < max_passes; ++iter) {
      bool changed = false;

      for (const auto& [va, _] : fn_by_va) {
        if (!fn_has_entry[va]) continue;
        DspFnCtx fctx;
        analyze_dsp_function_context(view, va, fn_blocks[va], fctx, &fn_entry[va], &sums);

        // Propagate direct CALL and inter-function JMP/fallthrough states into callee entry states.
        auto prop_to_callee = [&](uint64_t tgt, const DspModalState& st) {
          if (!fn_by_va.count(tgt)) return;
          if (!fn_has_entry[tgt]) {
            fn_has_entry[tgt] = true;
            fn_entry[tgt] = st;
            changed = true;
          } else {
            DspModalState merged = join_modal(fn_entry[tgt], st);
            if (!persistent_eq(fn_entry[tgt], merged)) {
              fn_entry[tgt] = merged;
              changed = true;
            }
          }
        };
        for (const auto& [tgt, st] : fctx.direct_calls) prop_to_callee(tgt, st);
        for (const auto& [tgt, st] : fctx.tail_jumps) prop_to_callee(tgt, st);

        // Propagate CALLR/JR states into M_indirect (and widen all indirect-callable roots!).
        for (const auto& ist : fctx.indirect_calls) {
          DspModalState merged = join_modal(m_indirect, ist);
          if (!persistent_eq(m_indirect, merged)) {
            m_indirect = merged;
            changed = true;
          }
        }

        // Compute function exit state (from RET/RTI and any tail-jump/fallthrough callees).
        bool has_ex = fctx.has_exit;
        DspModalState ex = fctx.exit_state;
        for (const auto& [tgt, _st] : fctx.tail_jumps) {
          if (auto it = sums.callee_exit.find(tgt); it != sums.callee_exit.end()) {
            if (!has_ex) {
              has_ex = true;
              ex = it->second;
            } else {
              ex = join_modal(ex, it->second);
            }
          }
        }
        if (has_ex) {
          auto it = sums.callee_exit.find(va);
          if (it == sums.callee_exit.end()) {
            sums.callee_exit[va] = ex;
            changed = true;
          } else {
            DspModalState merged = join_modal(it->second, ex);
            if (!persistent_eq(it->second, merged)) {
              it->second = merged;
              changed = true;
            }
          }
          // Indirect-callable non-IRQ functions contribute to `sums.indirect_exit` (for CALLR).
          if (!irq_roots.count(va) && va != 0 && va != entry_va && va != reset_va &&
              (!has_direct_caller.count(va) || address_taken.count(va))) {
            if (!sums.has_indirect_exit) {
              sums.has_indirect_exit = true;
              sums.indirect_exit = ex;
              changed = true;
            } else {
              DspModalState merged = join_modal(sums.indirect_exit, ex);
              if (!persistent_eq(sums.indirect_exit, merged)) {
                sums.indirect_exit = merged;
                changed = true;
              }
            }
          }
        }
      }

      // Re-widen indirect-callable roots whenever m_indirect changed.
      for (const auto& [va, _] : fn_by_va) {
        if (va == 0 || va == entry_va || va == reset_va || irq_roots.count(va)) continue;
        if (!has_direct_caller.count(va) || address_taken.count(va)) {
          DspModalState merged = join_modal(fn_entry[va], m_indirect);
          if (!persistent_eq(fn_entry[va], merged)) {
            fn_entry[va] = merged;
            changed = true;
          }
        }
      }
      if (!changed) break;
    }
  };
  run_fixed_point(/*defer_unvisited=*/true, 24);
  run_fixed_point(/*defer_unvisited=*/false, 16);
  sums.defer_unvisited_calls = false;

  // Fallback for any unreachable cycle of functions that never got seeded: use m_indirect.
  for (const auto& [va, _] : fn_by_va) {
    if (!fn_has_entry[va]) {
      fn_has_entry[va] = true;
      fn_entry[va] = m_indirect;
    }
  }

  // 4. Compare against any existing `wii.dsp_modal` metadata, persist new metadata, and
  //    reanalyze ONLY when the summary actually changed (prevents any re-analysis loop!).
  std::map<std::string, Ref<Metadata>> entry_meta;
  std::map<std::string, Ref<Metadata>> exit_meta;
  for (const auto& [va, st] : fn_entry) {
    entry_meta[va_key(va)] = new Metadata(pack_persistent_modal(st));
  }
  for (const auto& [va, st] : sums.callee_exit) {
    exit_meta[va_key(va)] = new Metadata(pack_persistent_modal(st));
  }

  std::unordered_map<uint64_t, uint64_t> prev_entries;
  std::unordered_map<uint64_t, uint64_t> prev_exits;
  uint64_t prev_ind_exit = 0;
  bool had_prev = false;
  if (auto old = view->QueryMetadata("wii.dsp_modal"); old && old->IsKeyValueStore()) {
    had_prev = true;
    auto okv = old->GetKeyValueStore();
    if (auto it = okv.find("entry"); it != okv.end() && it->second && it->second->IsKeyValueStore()) {
      for (const auto& [k, v] : it->second->GetKeyValueStore()) {
        if (v && v->IsUnsignedInteger()) prev_entries[std::stoull(k, nullptr, 16)] = v->GetUnsignedInteger();
      }
    }
    if (auto it = okv.find("exit"); it != okv.end() && it->second && it->second->IsKeyValueStore()) {
      for (const auto& [k, v] : it->second->GetKeyValueStore()) {
        if (v && v->IsUnsignedInteger()) prev_exits[std::stoull(k, nullptr, 16)] = v->GetUnsignedInteger();
      }
    }
    if (auto it = okv.find("ind_exit"); it != okv.end() && it->second && it->second->IsUnsignedInteger()) {
      prev_ind_exit = it->second->GetUnsignedInteger();
    }
  }

  const uint64_t new_ind_exit = sums.has_indirect_exit ? pack_persistent_modal(sums.indirect_exit) : 0ull;
  bool any_exit_changed =
      !had_prev || (new_ind_exit != prev_ind_exit) || (sums.callee_exit.size() != prev_exits.size());
  if (!any_exit_changed) {
    for (const auto& [va, st] : sums.callee_exit) {
      auto pit = prev_exits.find(va);
      if (pit == prev_exits.end() || pit->second != pack_persistent_modal(st)) {
        any_exit_changed = true;
        break;
      }
    }
  }

  std::vector<Ref<Function>> to_reanalyze;
  for (const auto& [va, fn] : fn_by_va) {
    const uint64_t packed = pack_persistent_modal(fn_entry[va]);
    auto pit = prev_entries.find(va);
    if (!had_prev || any_exit_changed || pit == prev_entries.end() || pit->second != packed) {
      to_reanalyze.push_back(fn);
    }
  }

  if (to_reanalyze.empty()) return;

  std::map<std::string, Ref<Metadata>> root_map;
  root_map["entry"] = new Metadata(entry_meta);
  root_map["exit"] = new Metadata(exit_meta);
  if (sums.has_indirect_exit) {
    root_map["ind_exit"] = new Metadata(new_ind_exit);
  }
  view->StoreMetadata("wii.dsp_modal", new Metadata(root_map));

  for (const auto& fn : to_reanalyze) {
    fn->Reanalyze(FullAutoFunctionUpdate);
  }
}

}  // namespace wii::dsp
