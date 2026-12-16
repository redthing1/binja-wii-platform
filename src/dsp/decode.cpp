#include "dsp/decode.hpp"

#include <cstdio>
#include <string>

#include "dsp/registers.hpp"
#include "util.hpp"

namespace wii::dsp {

// ---------------------------------------------------------------------------
// Hardware-exact Macronix DSP Circular Addressing (verified against Dolphin silicon tests)
// ---------------------------------------------------------------------------
uint16_t dsp_circ_inc(uint16_t ar, uint16_t wr) {
  uint32_t nar = static_cast<uint32_t>(ar) + 1u;
  if ((nar ^ ar) > ((static_cast<uint32_t>(wr) | 1u) << 1)) {
    nar -= static_cast<uint32_t>(wr) + 1u;
  }
  return static_cast<uint16_t>(nar);
}

uint16_t dsp_circ_dec(uint16_t ar, uint16_t wr) {
  uint32_t nar = static_cast<uint32_t>(ar) + static_cast<uint32_t>(wr);
  if (((nar ^ ar) & ((static_cast<uint32_t>(wr) | 1u) << 1)) > wr) {
    nar -= static_cast<uint32_t>(wr) + 1u;
  }
  return static_cast<uint16_t>(nar);
}

uint16_t dsp_circ_add(uint16_t ar, uint16_t wr, int16_t ix) {
  const uint32_t uar = ar;
  const uint32_t uwr = wr;
  const uint32_t uix = static_cast<uint32_t>(static_cast<int32_t>(ix));
  const uint32_t mx = (uwr | 1u) << 1;
  uint32_t nar = uar + uix;
  const uint32_t dar = (nar ^ uar ^ uix) & mx;
  if (ix >= 0) {
    if (dar > uwr) {
      nar -= uwr + 1u;
    }
  } else {
    if ((((nar + uwr + 1u) ^ nar) & dar) <= uwr) {
      nar += uwr + 1u;
    }
  }
  return static_cast<uint16_t>(nar);
}

uint16_t dsp_circ_sub(uint16_t ar, uint16_t wr, int16_t ix) {
  const uint32_t uar = ar;
  const uint32_t uwr = wr;
  const uint32_t uix = static_cast<uint32_t>(static_cast<int32_t>(ix));
  const uint32_t mx = (uwr | 1u) << 1;
  uint32_t nar = uar - uix;
  const uint32_t dar = (nar ^ uar ^ ~uix) & mx;
  if (uix > 0xFFFF8000u) {
    if (dar > uwr) {
      nar -= uwr + 1u;
    }
  } else {
    if ((((nar + uwr + 1u) ^ nar) & dar) <= uwr) {
      nar += uwr + 1u;
    }
  }
  return static_cast<uint16_t>(nar);
}

const char* dsp_reg_name(uint32_t reg_id) {
  static constexpr const char* kNames[DSP_REG_COUNT] = {
      "$ar0",   "$ar1",   "$ar2",    "$ar3",     "$ix0",    "$ix1",     "$ix2",   "$ix3",   "$wr0",
      "$wr1",   "$wr2",   "$wr3",    "$st0",     "$st1",    "$st2",     "$st3",   "$ac0.h", "$ac1.h",
      "$cr",    "$sr",    "$prod.l", "$prod.m1", "$prod.h", "$prod.m2", "$ax0.l", "$ax1.l", "$ax0.h",
      "$ax1.h", "$ac0.l", "$ac1.l",  "$ac0.m",   "$ac1.m",  "$ac0",     "$ac1",   "$ax0",   "$ax1",
      "$prod",  "$sp",    "$lc0",    "$lc1",     "$lc2",    "$lc3",
  };
  return (reg_id < DSP_REG_COUNT) ? kNames[reg_id] : "$unk";
}

const char* dsp_cond_suffix(uint8_t cc) {
  static constexpr const char* kConds[16] = {
      "ge", "l", "g", "le", "nz", "z", "nc", "c", "x8", "x9", "xa", "xb", "lnz", "lz", "o", "",
  };
  return kConds[cc & 15u];
}

namespace {

// Decode parallel extension opcode (7-bit for 0x3xxx main ops, 8-bit for 0x4xxx..0xFxxx).
// CRITICAL: 'LDAX* ((ext & 0xC3) == 0xC3) MUST match BEFORE 'LD* ((ext & 0xC0) == 0xC0)!
void decode_ext(uint8_t ext, bool is_7bit, DspInsn& out) {
  const uint8_t e = is_7bit ? static_cast<uint8_t>(ext & 0x7Fu) : ext;
  if ((e & 0xFCu) == 0x00u) {
    out.has_ext = false;
    out.ext_op = DspExtOp::NONE;
    return;
  }
  out.has_ext = true;

  if ((e & 0xFCu) == 0x04u) {
    out.ext_op = DspExtOp::DR;
    out.ext_ar = e & 3u;
    return;
  }
  if ((e & 0xFCu) == 0x08u) {
    out.ext_op = DspExtOp::IR;
    out.ext_ar = e & 3u;
    return;
  }
  if ((e & 0xFCu) == 0x0Cu) {
    out.ext_op = DspExtOp::NR;
    out.ext_ar = e & 3u;
    return;
  }
  if ((e & 0xF0u) == 0x10u) {
    out.ext_op = DspExtOp::MV;
    out.ext_r0 = static_cast<uint8_t>(0x18u + ((e >> 2) & 3u));  // ax0.l, ax1.l, ax0.h, ax1.h
    out.ext_r1 = static_cast<uint8_t>(0x1Cu + (e & 3u));         // ac0.l, ac1.l, ac0.m, ac1.m
    return;
  }
  if ((e & 0xE0u) == 0x20u) {
    out.ext_op = (e & 0x04u) ? DspExtOp::SN : DspExtOp::S;
    out.ext_ar = e & 3u;
    out.ext_r0 = static_cast<uint8_t>(0x1Cu + ((e >> 3) & 3u));
    return;
  }
  if ((e & 0xC0u) == 0x40u) {
    out.ext_op = (e & 0x04u) ? DspExtOp::LN : DspExtOp::L;
    out.ext_ar = e & 3u;
    out.ext_r0 = static_cast<uint8_t>(0x18u + ((e >> 3) & 7u));  // 0x18..0x1F
    return;
  }

  // 8-bit only parallel extensions (0x80..0xFF):
  if ((e & 0xC0u) == 0x80u) {
    out.ext_r0 = static_cast<uint8_t>(0x18u + ((e >> 4) & 3u));   // ax0.l..ax1.h
    out.ext_r1 = static_cast<uint8_t>(DSP_REG_AC0_M + (e & 1u));  // ac0.m / ac1.m
    static constexpr DspExtOp kLsTable[8] = {
        DspExtOp::LS,  DspExtOp::SL,  DspExtOp::LSN,  DspExtOp::SLN,
        DspExtOp::LSM, DspExtOp::SLM, DspExtOp::LSNM, DspExtOp::SLNM,
    };
    out.ext_op = kLsTable[(e >> 1) & 7u];
    return;
  }
  if ((e & 0xC3u) == 0xC3u) {
    // 'LDAX* MUST precede 'LD*!
    out.ext_r0 = static_cast<uint8_t>(DSP_REG_AX0 + ((e >> 4) & 1u));
    out.ext_ar = static_cast<uint8_t>((e >> 5) & 1u);  // $ar0 or $ar1 (plus $ar3)
    static constexpr DspExtOp kLdaxTable[4] = {
        DspExtOp::LDAX,
        DspExtOp::LDAXN,
        DspExtOp::LDAXM,
        DspExtOp::LDAXNM,
    };
    out.ext_op = kLdaxTable[(e >> 2) & 3u];
    return;
  }
  if ((e & 0xC0u) == 0xC0u) {
    // 'LD*: $ax0.{l/h} = MEM[$arS]; $ax1.{l/h} = MEM[$ar3]
    out.ext_r0 = static_cast<uint8_t>(0x18u + (((e >> 5) & 1u) << 1));  // ax0.l / ax0.h
    out.ext_r1 = static_cast<uint8_t>(0x19u + (((e >> 4) & 1u) << 1));  // ax1.l / ax1.h
    out.ext_ar = e & 3u;
    static constexpr DspExtOp kLdTable[4] = {
        DspExtOp::LD,
        DspExtOp::LDN,
        DspExtOp::LDM,
        DspExtOp::LDNM,
    };
    out.ext_op = kLdTable[(e >> 2) & 3u];
    return;
  }

  out.has_ext = false;
  out.ext_op = DspExtOp::NONE;
}

bool require_word1(const uint8_t* data, size_t avail, DspInsn& out) {
  if (avail < 4) {
    out.valid = false;
    return false;
  }
  out.word1 = rd_u16_be(data + 2);
  out.byte_len = 4;
  return true;
}

}  // namespace

uint8_t dsp_word0_byte_len(uint16_t w) {
  const uint8_t hi4 = static_cast<uint8_t>(w >> 12);
  if (hi4 == 0x0u) {
    if ((w & 0xFFE0u) == 0x0060u || (w & 0xFFE0u) == 0x0080u || (w & 0xFFC0u) == 0x00C0u) {
      return 4;
    }
    if ((w & 0xFEFFu) == 0x0200u || (w & 0xFEFFu) == 0x0220u || (w & 0xFEFFu) == 0x0240u || (w & 0xFEFFu) == 0x0260u ||
        (w & 0xFEFFu) == 0x0280u || (w & 0xFEFFu) == 0x02A0u || (w & 0xFEFFu) == 0x02C0u || (w & 0xFFF0u) == 0x0290u ||
        (w & 0xFFF0u) == 0x02B0u) {
      return 4;
    }
  } else if (hi4 == 0x1u) {
    if ((w & 0xFF00u) == 0x1100u || (w & 0xFF00u) == 0x1600u) {
      return 4;
    }
  }
  return 2;
}

bool decode_dsp(const uint8_t* data, size_t avail, DspInsn& out) {
  out = DspInsn{};
  if (!data || avail < 2) return false;

  const uint16_t w = rd_u16_be(data);
  out.word0 = w;
  out.byte_len = 2;
  out.valid = true;

  const uint8_t hi4 = static_cast<uint8_t>(w >> 12);

  // -------------------------------------------------------------------------
  // Non-extendable opcodes (0x0xxx .. 0x2xxx)
  // -------------------------------------------------------------------------
  if (hi4 == 0x0u) {
    if ((w & 0xFFFCu) == 0x0000u) {
      out.main_op = DspMainOp::NOP;
      return true;
    }
    if ((w & 0xFFFCu) == 0x0004u) {
      out.main_op = DspMainOp::DAR;
      out.dst_reg = w & 3u;
      return true;
    }
    if ((w & 0xFFFCu) == 0x0008u) {
      out.main_op = DspMainOp::IAR;
      out.dst_reg = w & 3u;
      return true;
    }
    if ((w & 0xFFFCu) == 0x000Cu) {
      out.main_op = DspMainOp::SUBARN;
      out.dst_reg = w & 3u;
      return true;
    }
    if ((w & 0xFFF0u) == 0x0010u) {
      out.main_op = DspMainOp::ADDARN;
      out.dst_reg = w & 3u;
      out.src_reg = static_cast<uint8_t>(4u + ((w >> 2) & 3u));
      return true;
    }
    if (w == 0x0021u) {
      out.main_op = DspMainOp::HALT;
      return true;
    }
    if ((w & 0xFFE0u) == 0x0040u) {
      out.main_op = DspMainOp::LOOP;
      out.src_reg = w & 0x1Fu;
      return true;
    }
    if ((w & 0xFFE0u) == 0x0060u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::BLOOP;
      out.src_reg = w & 0x1Fu;
      out.imm = out.word1;
      return true;
    }
    if ((w & 0xFFE0u) == 0x0080u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::LRI;
      out.dst_reg = w & 0x1Fu;
      out.imm = out.word1;
      return true;
    }
    if ((w & 0xFFE0u) == 0x00C0u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::LR;
      out.dst_reg = w & 0x1Fu;
      out.imm = out.word1;
      return true;
    }
    if ((w & 0xFFE0u) == 0x00E0u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::SR;
      out.src_reg = w & 0x1Fu;
      out.imm = out.word1;
      return true;
    }

    // 0x02xx group
    if ((w & 0xFEFFu) == 0x0200u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::ADDI;
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0 + ((w >> 8) & 1u));
      out.imm = out.word1;
      return true;
    }
    if ((w & 0xFEFFu) == 0x0220u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::XORI;
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0_M + ((w >> 8) & 1u));
      out.imm = out.word1;
      return true;
    }
    if ((w & 0xFEFFu) == 0x0240u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::ANDI;
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0_M + ((w >> 8) & 1u));
      out.imm = out.word1;
      return true;
    }
    if ((w & 0xFEFFu) == 0x0260u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::ORI;
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0_M + ((w >> 8) & 1u));
      out.imm = out.word1;
      return true;
    }
    if ((w & 0xFEFFu) == 0x0280u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::CMPI;
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0 + ((w >> 8) & 1u));
      out.imm = out.word1;
      return true;
    }
    if ((w & 0xFEFFu) == 0x02A0u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::ANDF;
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0_M + ((w >> 8) & 1u));
      out.imm = out.word1;
      return true;
    }
    if ((w & 0xFEFFu) == 0x02C0u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::ANDCF;
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0_M + ((w >> 8) & 1u));
      out.imm = out.word1;
      return true;
    }
    if ((w & 0xFEF0u) == 0x0210u) {
      static constexpr DspMainOp kIlrr[4] = {
          DspMainOp::ILRR,
          DspMainOp::ILRRD,
          DspMainOp::ILRRI,
          DspMainOp::ILRRN,
      };
      out.main_op = kIlrr[(w >> 2) & 3u];
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0_M + ((w >> 8) & 1u));
      out.src_reg = w & 3u;
      return true;
    }
    if (w == 0x02CAu) {
      out.main_op = DspMainOp::LSRN;
      return true;
    }
    if (w == 0x02CBu) {
      out.main_op = DspMainOp::ASRN;
      return true;
    }

    // Branches / Calls / Returns / IFcc in 0x0270..0x02FF
    if ((w & 0xFFF0u) == 0x0270u) {
      out.main_op = DspMainOp::IFcc;
      out.cond = w & 0xFu;
      return true;
    }
    if ((w & 0xFFF0u) == 0x0290u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::Jcc;
      out.cond = w & 0xFu;
      out.imm = out.word1;
      return true;
    }
    if ((w & 0xFFF0u) == 0x02B0u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::CALLcc;
      out.cond = w & 0xFu;
      out.imm = out.word1;
      return true;
    }
    if ((w & 0xFFF0u) == 0x02D0u) {
      out.main_op = DspMainOp::RETcc;
      out.cond = w & 0xFu;
      return true;
    }
    if ((w & 0xFFF0u) == 0x02F0u) {
      out.main_op = DspMainOp::RTIcc;
      out.cond = w & 0xFu;
      return true;
    }

    // 0x0400..0x0FFF short immediates
    if ((w & 0xFE00u) == 0x0400u) {
      out.main_op = DspMainOp::ADDIS;
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0 + ((w >> 8) & 1u));
      out.imm = w & 0xFFu;
      return true;
    }
    if ((w & 0xFE00u) == 0x0600u) {
      out.main_op = DspMainOp::CMPIS;
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0 + ((w >> 8) & 1u));
      out.imm = w & 0xFFu;
      return true;
    }
    if ((w & 0xF800u) == 0x0800u) {
      out.main_op = DspMainOp::LRIS;
      out.dst_reg = static_cast<uint8_t>(0x18u + ((w >> 8) & 7u));
      out.imm = w & 0xFFu;
      return true;
    }

    out.valid = false;
    return false;
  }

  if (hi4 == 0x1u) {
    if ((w & 0xFF00u) == 0x1000u) {
      out.main_op = DspMainOp::LOOPI;
      out.imm = w & 0xFFu;
      return true;
    }
    if ((w & 0xFF00u) == 0x1100u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::BLOOPI;
      out.dst_reg = static_cast<uint8_t>(w & 0xFFu);  // count
      out.imm = out.word1;                            // end addr
      return true;
    }
    if ((w & 0xFF00u) == 0x1200u) {
      out.main_op = DspMainOp::SBCLR;
      out.imm = w & 7u;
      return true;
    }
    if ((w & 0xFF00u) == 0x1300u) {
      out.main_op = DspMainOp::SBSET;
      out.imm = w & 7u;
      return true;
    }
    if ((w & 0xFEC0u) == 0x1400u) {
      out.main_op = DspMainOp::LSL;
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0 + ((w >> 8) & 1u));
      out.imm = w & 0x3Fu;
      return true;
    }
    if ((w & 0xFEC0u) == 0x1440u) {
      out.main_op = DspMainOp::LSR;
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0 + ((w >> 8) & 1u));
      out.imm = w & 0x3Fu;
      return true;
    }
    if ((w & 0xFEC0u) == 0x1480u) {
      out.main_op = DspMainOp::ASL;
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0 + ((w >> 8) & 1u));
      out.imm = w & 0x3Fu;
      return true;
    }
    if ((w & 0xFEC0u) == 0x14C0u) {
      out.main_op = DspMainOp::ASR;
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0 + ((w >> 8) & 1u));
      out.imm = w & 0x3Fu;
      return true;
    }
    if ((w & 0xFF00u) == 0x1600u) {
      if (!require_word1(data, avail, out)) return false;
      out.main_op = DspMainOp::SI;
      out.dst_reg = static_cast<uint8_t>(w & 0xFFu);  // sign-extended 8-bit DMEM addr (ignores $cr!)
      out.imm = out.word1;
      return true;
    }
    if ((w & 0xFF10u) == 0x1700u) {
      out.main_op = DspMainOp::JRcc;
      out.src_reg = (w >> 5) & 7u;
      out.cond = w & 0xFu;
      return true;
    }
    if ((w & 0xFF10u) == 0x1710u) {
      out.main_op = DspMainOp::CALLRcc;
      out.src_reg = (w >> 5) & 7u;
      out.cond = w & 0xFu;
      return true;
    }
    if ((w & 0xFE00u) == 0x1800u) {
      static constexpr DspMainOp kLrr[4] = {
          DspMainOp::LRR,
          DspMainOp::LRRD,
          DspMainOp::LRRI,
          DspMainOp::LRRN,
      };
      out.main_op = kLrr[(w >> 7) & 3u];
      out.dst_reg = w & 0x1Fu;
      out.src_reg = (w >> 5) & 3u;
      return true;
    }
    if ((w & 0xFE00u) == 0x1A00u) {
      static constexpr DspMainOp kSrr[4] = {
          DspMainOp::SRR,
          DspMainOp::SRRD,
          DspMainOp::SRRI,
          DspMainOp::SRRN,
      };
      out.main_op = kSrr[(w >> 7) & 3u];
      out.dst_reg = (w >> 5) & 3u;
      out.src_reg = w & 0x1Fu;
      return true;
    }
    if ((w & 0xFC00u) == 0x1C00u) {
      out.main_op = DspMainOp::MRR;
      out.dst_reg = (w >> 5) & 0x1Fu;
      out.src_reg = w & 0x1Fu;
      return true;
    }

    out.valid = false;
    return false;
  }

  if (hi4 == 0x2u) {
    if ((w & 0xF800u) == 0x2000u) {
      out.main_op = DspMainOp::LRS;
      out.dst_reg = static_cast<uint8_t>(0x18u + ((w >> 8) & 7u));
      out.imm = w & 0xFFu;
      return true;
    }
    if ((w & 0xFE00u) == 0x2800u) {
      out.main_op = DspMainOp::SRSH;
      out.src_reg = static_cast<uint8_t>(DSP_REG_AC0_H + ((w >> 8) & 1u));
      out.imm = w & 0xFFu;
      return true;
    }
    if ((w & 0xFC00u) == 0x2C00u) {
      out.main_op = DspMainOp::SRS;
      out.src_reg = static_cast<uint8_t>(0x1Cu + ((w >> 8) & 3u));
      out.imm = w & 0xFFu;
      return true;
    }
    out.valid = false;
    return false;
  }

  // -------------------------------------------------------------------------
  // Extendable opcodes (0x3xxx: 7-bit ext; 0x4xxx..0xFxxx: 8-bit ext)
  // -------------------------------------------------------------------------
  const bool is_7bit = (hi4 == 0x3u);
  decode_ext(static_cast<uint8_t>(w & 0xFFu), is_7bit, out);

  if (hi4 == 0x3u) {
    const uint8_t d = static_cast<uint8_t>((w >> 8) & 1u);
    const uint8_t s = static_cast<uint8_t>((w >> 9) & 1u);
    const uint16_t top = w & 0xFC80u;
    if (top == 0x3000u) {
      out.main_op = DspMainOp::XORR;
      out.dst_reg = DSP_REG_AC0_M + d;
      out.src_reg = DSP_REG_AX0_H + s;
      return true;
    }
    if (top == 0x3400u) {
      out.main_op = DspMainOp::ANDR;
      out.dst_reg = DSP_REG_AC0_M + d;
      out.src_reg = DSP_REG_AX0_H + s;
      return true;
    }
    if (top == 0x3800u) {
      out.main_op = DspMainOp::ORR;
      out.dst_reg = DSP_REG_AC0_M + d;
      out.src_reg = DSP_REG_AX0_H + s;
      return true;
    }
    if ((w & 0xFE80u) == 0x3C00u) {
      out.main_op = DspMainOp::ANDC;
      out.dst_reg = DSP_REG_AC0_M + d;
      out.src_reg = DSP_REG_AC0_M + (1u - d);
      return true;
    }
    if ((w & 0xFE80u) == 0x3E00u) {
      out.main_op = DspMainOp::ORC;
      out.dst_reg = DSP_REG_AC0_M + d;
      out.src_reg = DSP_REG_AC0_M + (1u - d);
      return true;
    }
    if ((w & 0xFE80u) == 0x3080u) {
      out.main_op = DspMainOp::XORC;
      out.dst_reg = DSP_REG_AC0_M + d;
      out.src_reg = DSP_REG_AC0_M + (1u - d);
      return true;
    }
    if ((w & 0xFE80u) == 0x3280u) {
      out.main_op = DspMainOp::NOT;
      out.dst_reg = DSP_REG_AC0_M + d;
      return true;
    }
    if (top == 0x3480u) {
      out.main_op = DspMainOp::LSRNRX;
      out.dst_reg = DSP_REG_AC0 + d;
      out.src_reg = DSP_REG_AX0_H + s;
      return true;
    }
    if (top == 0x3880u) {
      out.main_op = DspMainOp::ASRNRX;
      out.dst_reg = DSP_REG_AC0 + d;
      out.src_reg = DSP_REG_AX0_H + s;
      return true;
    }
    if ((w & 0xFE80u) == 0x3C80u) {
      out.main_op = DspMainOp::LSRNR;
      out.dst_reg = DSP_REG_AC0 + d;
      out.src_reg = DSP_REG_AC0_M + (1u - d);
      return true;
    }
    if ((w & 0xFE80u) == 0x3E80u) {
      out.main_op = DspMainOp::ASRNR;
      out.dst_reg = DSP_REG_AC0 + d;
      out.src_reg = DSP_REG_AC0_M + (1u - d);
      return true;
    }
    out.valid = false;
    return false;
  }

  // 0x4xxx (ADD), 0x5xxx (SUB), 0x6xxx (MOV)
  if (hi4 == 0x4u || hi4 == 0x5u || hi4 == 0x6u) {
    const uint8_t d = static_cast<uint8_t>((w >> 8) & 1u);
    const uint8_t sub = static_cast<uint8_t>((w >> 9) & 7u);
    out.dst_reg = DSP_REG_AC0 + d;
    if (sub < 4u) {
      out.main_op = (hi4 == 0x4u) ? DspMainOp::ADDR : ((hi4 == 0x5u) ? DspMainOp::SUBR : DspMainOp::MOVR);
      out.src_reg = static_cast<uint8_t>(0x18u + sub);
      return true;
    }
    if (sub == 4u || sub == 5u) {
      out.main_op = (hi4 == 0x4u) ? DspMainOp::ADDAX : ((hi4 == 0x5u) ? DspMainOp::SUBAX : DspMainOp::MOVAX);
      out.src_reg = static_cast<uint8_t>(DSP_REG_AX0 + (sub & 1u));
      return true;
    }
    if (sub == 6u) {
      out.main_op = (hi4 == 0x4u) ? DspMainOp::ADD : ((hi4 == 0x5u) ? DspMainOp::SUB : DspMainOp::MOV);
      out.src_reg = static_cast<uint8_t>(DSP_REG_AC0 + (1u - d));
      return true;
    }
    out.main_op = (hi4 == 0x4u) ? DspMainOp::ADDP : ((hi4 == 0x5u) ? DspMainOp::SUBP : DspMainOp::MOVP);
    return true;
  }

  // 0x7xxx
  if (hi4 == 0x7u) {
    const uint8_t d = static_cast<uint8_t>((w >> 8) & 1u);
    const uint8_t sub = static_cast<uint8_t>((w >> 9) & 7u);
    out.dst_reg = DSP_REG_AC0 + d;
    if (sub == 0u || sub == 1u) {
      out.main_op = DspMainOp::ADDAXL;
      out.src_reg = static_cast<uint8_t>(DSP_REG_AX0_L + sub);
      return true;
    }
    switch (sub) {
      case 2u:
        out.main_op = DspMainOp::INCM;
        return true;
      case 3u:
        out.main_op = DspMainOp::INC;
        return true;
      case 4u:
        out.main_op = DspMainOp::DECM;
        return true;
      case 5u:
        out.main_op = DspMainOp::DEC;
        return true;
      case 6u:
        out.main_op = DspMainOp::NEG;
        return true;
      case 7u:
        out.main_op = DspMainOp::MOVNP;
        return true;
    }
  }

  // 0x8xxx
  if (hi4 == 0x8u) {
    const uint8_t op8 = static_cast<uint8_t>((w >> 8) & 0xFu);
    switch (op8) {
      case 0x0u:
      case 0x8u:
        out.main_op = DspMainOp::NX;
        return true;
      case 0x1u:
      case 0x9u:
        out.main_op = DspMainOp::CLR;
        out.dst_reg = DSP_REG_AC0 + ((w >> 11) & 1u);
        return true;
      case 0x2u:
        out.main_op = DspMainOp::CMP;
        return true;
      case 0x3u:
        out.main_op = DspMainOp::MULAXH;
        return true;
      case 0x4u:
        out.main_op = DspMainOp::CLRP;
        return true;
      case 0x5u:
        out.main_op = DspMainOp::TSTPROD;
        return true;
      case 0x6u:
      case 0x7u:
        out.main_op = DspMainOp::TSTAXH;
        out.src_reg = DSP_REG_AX0_H + (op8 & 1u);
        return true;
      case 0xAu:
        out.main_op = DspMainOp::M2;
        return true;
      case 0xBu:
        out.main_op = DspMainOp::M0;
        return true;
      case 0xCu:
        out.main_op = DspMainOp::CLR15;
        return true;
      case 0xDu:
        out.main_op = DspMainOp::SET15;
        return true;
      case 0xEu:
        out.main_op = DspMainOp::SET16;
        return true;
      case 0xFu:
        out.main_op = DspMainOp::SET40;
        return true;
    }
  }

  // 0x9xxx (MUL / ASR16 / MULMVZ / MULAC / MULMV)
  if (hi4 == 0x9u) {
    const uint8_t s = static_cast<uint8_t>((w >> 11) & 1u);
    const uint8_t sub = static_cast<uint8_t>((w >> 8) & 7u);
    out.dst_reg = static_cast<uint8_t>(DSP_REG_AX0_L + s);
    out.src_reg = static_cast<uint8_t>(DSP_REG_AX0_H + s);
    out.dst2_reg = static_cast<uint8_t>(DSP_REG_AC0 + (sub & 1u));
    if (sub == 0u) {
      out.main_op = DspMainOp::MUL;
      return true;
    }
    if (sub == 1u) {
      out.main_op = DspMainOp::ASR16;
      out.dst_reg = DSP_REG_AC0 + s;
      return true;
    }
    if (sub == 2u || sub == 3u) {
      out.main_op = DspMainOp::MULMVZ;
      return true;
    }
    if (sub == 4u || sub == 5u) {
      out.main_op = DspMainOp::MULAC;
      return true;
    }
    out.main_op = DspMainOp::MULMV;
    return true;
  }

  // 0xAxxx..0xBxxx (MULX / ABS / TST / MULX*)
  if (hi4 == 0xAu || hi4 == 0xBu) {
    const uint8_t sub = static_cast<uint8_t>((w >> 8) & 7u);
    if (sub == 1u) {
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0 + ((w >> 11) & 1u));
      out.main_op = (hi4 == 0xAu) ? DspMainOp::ABS : DspMainOp::TST;
      return true;
    }
    // MULX*: ax0.{l/h} from bit 12, ax1.{l/h} from bit 11
    out.dst_reg = static_cast<uint8_t>(0x18u + (((w >> 12) & 1u) << 1));
    out.src_reg = static_cast<uint8_t>(0x19u + (((w >> 11) & 1u) << 1));
    out.dst2_reg = static_cast<uint8_t>(DSP_REG_AC0 + (sub & 1u));
    if (sub == 0u) {
      out.main_op = DspMainOp::MULX;
      return true;
    }
    if (sub == 2u || sub == 3u) {
      out.main_op = DspMainOp::MULXMVZ;
      return true;
    }
    if (sub == 4u || sub == 5u) {
      out.main_op = DspMainOp::MULXAC;
      return true;
    }
    out.main_op = DspMainOp::MULXMV;
    return true;
  }

  // 0xCxxx..0xDxxx (MULC / CMPAXH / MULC*)
  if (hi4 == 0xCu || hi4 == 0xDu) {
    const uint8_t sub = static_cast<uint8_t>((w >> 8) & 7u);
    if (sub == 1u) {
      out.main_op = DspMainOp::CMPAXH;
      out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0 + ((w >> 11) & 1u));
      out.src_reg = static_cast<uint8_t>(DSP_REG_AX0_H + ((w >> 12) & 1u));
      return true;
    }
    out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0_M + ((w >> 12) & 1u));
    out.src_reg = static_cast<uint8_t>(DSP_REG_AX0_H + ((w >> 11) & 1u));
    out.dst2_reg = static_cast<uint8_t>(DSP_REG_AC0 + (sub & 1u));
    if (sub == 0u) {
      out.main_op = DspMainOp::MULC;
      return true;
    }
    if (sub == 2u || sub == 3u) {
      out.main_op = DspMainOp::MULCMVZ;
      return true;
    }
    if (sub == 4u || sub == 5u) {
      out.main_op = DspMainOp::MULCAC;
      return true;
    }
    out.main_op = DspMainOp::MULCMV;
    return true;
  }

  // 0xExxx (MADDX / MSUBX / MADDC / MSUBC — FIX: MADDC/MSUBC use $axT.h = 0x1A + bit8!)
  if (hi4 == 0xEu) {
    const uint8_t grp = static_cast<uint8_t>((w >> 10) & 3u);
    if (grp == 0u || grp == 1u) {
      out.main_op = (grp == 0u) ? DspMainOp::MADDX : DspMainOp::MSUBX;
      out.dst_reg = static_cast<uint8_t>(0x18u + (((w >> 9) & 1u) << 1));
      out.src_reg = static_cast<uint8_t>(0x19u + (((w >> 8) & 1u) << 1));
      return true;
    }
    out.main_op = (grp == 2u) ? DspMainOp::MADDC : DspMainOp::MSUBC;
    out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0_M + ((w >> 9) & 1u));
    out.src_reg = static_cast<uint8_t>(DSP_REG_AX0_H + ((w >> 8) & 1u));  // Fixed vs Dolphin DSPTables!
    return true;
  }

  // 0xFxxx (FIX: ADDPAXZ $acD=bit8, $axS=bit9; CLRL $acR.l=bit8!)
  if (hi4 == 0xFu) {
    const uint8_t op8 = static_cast<uint8_t>((w >> 8) & 0xFu);
    switch (op8 >> 1) {
      case 0u:
        out.main_op = DspMainOp::LSL16;
        out.dst_reg = DSP_REG_AC0 + (op8 & 1u);
        return true;
      case 1u:
        out.main_op = DspMainOp::MADD;
        out.dst_reg = DSP_REG_AX0_L + (op8 & 1u);
        out.src_reg = DSP_REG_AX0_H + (op8 & 1u);
        return true;
      case 2u:
        out.main_op = DspMainOp::LSR16;
        out.dst_reg = DSP_REG_AC0 + (op8 & 1u);
        return true;
      case 3u:
        out.main_op = DspMainOp::MSUB;
        out.dst_reg = DSP_REG_AX0_L + (op8 & 1u);
        out.src_reg = DSP_REG_AX0_H + (op8 & 1u);
        return true;
      case 4u:
      case 5u:
        // ADDPAXZ: $acD = bit 8 (0x0100), $axS = bit 9 (0x0200) — Fixed vs Dolphin DSPTables!
        out.main_op = DspMainOp::ADDPAXZ;
        out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0 + ((w >> 8) & 1u));
        out.src_reg = static_cast<uint8_t>(DSP_REG_AX0 + ((w >> 9) & 1u));
        return true;
      case 6u:
        // CLRL: $acR.l = bit 8 (0x0100) — Fixed vs Dolphin DSPTables (which had 0x0800)!
        out.main_op = DspMainOp::CLRL;
        out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0_L + ((w >> 8) & 1u));
        return true;
      case 7u:
        out.main_op = DspMainOp::MOVPZ;
        out.dst_reg = static_cast<uint8_t>(DSP_REG_AC0 + (op8 & 1u));
        return true;
    }
  }

  out.valid = false;
  return false;
}

namespace {

std::string format_ext(const DspInsn& insn) {
  char buf[96];
  switch (insn.ext_op) {
    case DspExtOp::NONE:
      return {};
    case DspExtOp::DR:
      std::snprintf(buf, sizeof(buf), "'dr %s", dsp_reg_name(insn.ext_ar));
      return buf;
    case DspExtOp::IR:
      std::snprintf(buf, sizeof(buf), "'ir %s", dsp_reg_name(insn.ext_ar));
      return buf;
    case DspExtOp::NR:
      std::snprintf(buf, sizeof(buf), "'nr %s", dsp_reg_name(insn.ext_ar));
      return buf;
    case DspExtOp::MV:
      std::snprintf(buf, sizeof(buf), "'mv %s, %s", dsp_reg_name(insn.ext_r0), dsp_reg_name(insn.ext_r1));
      return buf;
    case DspExtOp::S:
      std::snprintf(buf, sizeof(buf), "'s @%s, %s", dsp_reg_name(insn.ext_ar), dsp_reg_name(insn.ext_r0));
      return buf;
    case DspExtOp::SN:
      std::snprintf(buf, sizeof(buf), "'sn @%s, %s", dsp_reg_name(insn.ext_ar), dsp_reg_name(insn.ext_r0));
      return buf;
    case DspExtOp::L:
      std::snprintf(buf, sizeof(buf), "'l %s, @%s", dsp_reg_name(insn.ext_r0), dsp_reg_name(insn.ext_ar));
      return buf;
    case DspExtOp::LN:
      std::snprintf(buf, sizeof(buf), "'ln %s, @%s", dsp_reg_name(insn.ext_r0), dsp_reg_name(insn.ext_ar));
      return buf;
    case DspExtOp::LS:
    case DspExtOp::LSN:
    case DspExtOp::LSM:
    case DspExtOp::LSNM: {
      const char* mn = (insn.ext_op == DspExtOp::LS)    ? "'ls"
                       : (insn.ext_op == DspExtOp::LSN) ? "'lsn"
                       : (insn.ext_op == DspExtOp::LSM) ? "'lsm"
                                                        : "'lsnm";
      std::snprintf(buf, sizeof(buf), "%s %s, %s", mn, dsp_reg_name(insn.ext_r0), dsp_reg_name(insn.ext_r1));
      return buf;
    }
    case DspExtOp::SL:
    case DspExtOp::SLN:
    case DspExtOp::SLM:
    case DspExtOp::SLNM: {
      const char* mn = (insn.ext_op == DspExtOp::SL)    ? "'sl"
                       : (insn.ext_op == DspExtOp::SLN) ? "'sln"
                       : (insn.ext_op == DspExtOp::SLM) ? "'slm"
                                                        : "'slnm";
      std::snprintf(buf, sizeof(buf), "%s %s, %s", mn, dsp_reg_name(insn.ext_r1), dsp_reg_name(insn.ext_r0));
      return buf;
    }
    case DspExtOp::LDAX:
    case DspExtOp::LDAXN:
    case DspExtOp::LDAXM:
    case DspExtOp::LDAXNM: {
      const char* mn = (insn.ext_op == DspExtOp::LDAX)    ? "'ldax"
                       : (insn.ext_op == DspExtOp::LDAXN) ? "'ldaxn"
                       : (insn.ext_op == DspExtOp::LDAXM) ? "'ldaxm"
                                                          : "'ldaxnm";
      std::snprintf(buf, sizeof(buf), "%s %s, @%s", mn, dsp_reg_name(insn.ext_r0), dsp_reg_name(insn.ext_ar));
      return buf;
    }
    case DspExtOp::LD:
    case DspExtOp::LDN:
    case DspExtOp::LDM:
    case DspExtOp::LDNM: {
      const char* mn = (insn.ext_op == DspExtOp::LD)    ? "'ld"
                       : (insn.ext_op == DspExtOp::LDN) ? "'ldn"
                       : (insn.ext_op == DspExtOp::LDM) ? "'ldm"
                                                        : "'ldnm";
      std::snprintf(buf, sizeof(buf), "%s %s, %s, @%s", mn, dsp_reg_name(insn.ext_r0), dsp_reg_name(insn.ext_r1),
                    dsp_reg_name(insn.ext_ar));
      return buf;
    }
  }
  return {};
}

}  // namespace

std::string format_dsp_insn(const DspInsn& insn) {
  if (!insn.valid) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "cw 0x%04x", insn.word0);
    return buf;
  }

  char buf[128];
  std::string main_str;
  auto fmt = [&](const char* s) { main_str = s; };

  switch (insn.main_op) {
    case DspMainOp::NOP:
      fmt("nop");
      break;
    case DspMainOp::HALT:
      fmt("halt");
      break;
    case DspMainOp::DAR:
      std::snprintf(buf, sizeof(buf), "dar %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::IAR:
      std::snprintf(buf, sizeof(buf), "iar %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::SUBARN:
      std::snprintf(buf, sizeof(buf), "subarn %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::ADDARN:
      std::snprintf(buf, sizeof(buf), "addarn %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::RETcc:
      std::snprintf(buf, sizeof(buf), "ret%s", dsp_cond_suffix(insn.cond));
      fmt(buf);
      break;
    case DspMainOp::RTIcc:
      std::snprintf(buf, sizeof(buf), "rti%s", dsp_cond_suffix(insn.cond));
      fmt(buf);
      break;
    case DspMainOp::IFcc:
      std::snprintf(buf, sizeof(buf), "if%s", dsp_cond_suffix(insn.cond));
      fmt(buf);
      break;
    case DspMainOp::Jcc:
      std::snprintf(buf, sizeof(buf), "j%s 0x%04x", insn.cond == 0xFu ? "mp" : dsp_cond_suffix(insn.cond), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::CALLcc:
      std::snprintf(buf, sizeof(buf), "call%s 0x%04x", dsp_cond_suffix(insn.cond), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::JRcc:
      if (insn.cond == 0xFu) {
        std::snprintf(buf, sizeof(buf), "jmpr %s", dsp_reg_name(insn.src_reg));
      } else {
        std::snprintf(buf, sizeof(buf), "jr%s %s", dsp_cond_suffix(insn.cond), dsp_reg_name(insn.src_reg));
      }
      fmt(buf);
      break;
    case DspMainOp::CALLRcc:
      std::snprintf(buf, sizeof(buf), "callr%s %s", dsp_cond_suffix(insn.cond), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::SBCLR:
      std::snprintf(buf, sizeof(buf), "sbclr #0x%02x", insn.imm);
      fmt(buf);
      break;
    case DspMainOp::SBSET:
      std::snprintf(buf, sizeof(buf), "sbset #0x%02x", insn.imm);
      fmt(buf);
      break;
    case DspMainOp::LSL:
      std::snprintf(buf, sizeof(buf), "lsl %s, #%u", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::LSR:
      std::snprintf(buf, sizeof(buf), "lsr %s, #-%u", dsp_reg_name(insn.dst_reg), insn.imm == 0 ? 0u : 64u - insn.imm);
      fmt(buf);
      break;
    case DspMainOp::ASL:
      std::snprintf(buf, sizeof(buf), "asl %s, #%u", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::ASR:
      std::snprintf(buf, sizeof(buf), "asr %s, #-%u", dsp_reg_name(insn.dst_reg), insn.imm == 0 ? 0u : 64u - insn.imm);
      fmt(buf);
      break;
    case DspMainOp::LSRN:
      fmt("lsrn");
      break;
    case DspMainOp::ASRN:
      fmt("asrn");
      break;
    case DspMainOp::LRI:
      std::snprintf(buf, sizeof(buf), "lri %s, #0x%04x", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::LR:
      std::snprintf(buf, sizeof(buf), "lr %s, @0x%04x", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::SR:
      std::snprintf(buf, sizeof(buf), "sr @0x%04x, %s", insn.imm, dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::MRR:
      std::snprintf(buf, sizeof(buf), "mrr %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::SI:
      std::snprintf(buf, sizeof(buf), "si @0x%04x, #0x%04x", static_cast<uint16_t>(static_cast<int8_t>(insn.dst_reg)),
                    insn.imm);
      fmt(buf);
      break;
    case DspMainOp::ADDIS:
      std::snprintf(buf, sizeof(buf), "addis %s, #0x%02x", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::CMPIS:
      std::snprintf(buf, sizeof(buf), "cmpis %s, #0x%02x", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::LRIS:
      std::snprintf(buf, sizeof(buf), "lris %s, #0x%02x", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::ADDI:
      std::snprintf(buf, sizeof(buf), "addi %s, #0x%04x", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::XORI:
      std::snprintf(buf, sizeof(buf), "xori %s, #0x%04x", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::ANDI:
      std::snprintf(buf, sizeof(buf), "andi %s, #0x%04x", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::ORI:
      std::snprintf(buf, sizeof(buf), "ori %s, #0x%04x", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::CMPI:
      std::snprintf(buf, sizeof(buf), "cmpi %s, #0x%04x", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::ANDF:
      std::snprintf(buf, sizeof(buf), "andf %s, #0x%04x", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::ANDCF:
      std::snprintf(buf, sizeof(buf), "andcf %s, #0x%04x", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::ILRR:
    case DspMainOp::ILRRD:
    case DspMainOp::ILRRI:
    case DspMainOp::ILRRN: {
      const char* m = (insn.main_op == DspMainOp::ILRR)    ? "ilrr"
                      : (insn.main_op == DspMainOp::ILRRD) ? "ilrrd"
                      : (insn.main_op == DspMainOp::ILRRI) ? "ilrri"
                                                           : "ilrrn";
      std::snprintf(buf, sizeof(buf), "%s %s, @%s", m, dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    }
    case DspMainOp::LOOP:
      std::snprintf(buf, sizeof(buf), "loop %s", dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::BLOOP:
      std::snprintf(buf, sizeof(buf), "bloop %s, 0x%04x", dsp_reg_name(insn.src_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::LOOPI:
      std::snprintf(buf, sizeof(buf), "loopi #0x%02x", insn.imm);
      fmt(buf);
      break;
    case DspMainOp::BLOOPI:
      std::snprintf(buf, sizeof(buf), "bloopi #0x%02x, 0x%04x", insn.dst_reg, insn.imm);
      fmt(buf);
      break;
    case DspMainOp::LRR:
    case DspMainOp::LRRD:
    case DspMainOp::LRRI:
    case DspMainOp::LRRN: {
      const char* m = (insn.main_op == DspMainOp::LRR)    ? "lrr"
                      : (insn.main_op == DspMainOp::LRRD) ? "lrrd"
                      : (insn.main_op == DspMainOp::LRRI) ? "lrri"
                                                          : "lrrn";
      std::snprintf(buf, sizeof(buf), "%s %s, @%s", m, dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    }
    case DspMainOp::SRR:
    case DspMainOp::SRRD:
    case DspMainOp::SRRI:
    case DspMainOp::SRRN: {
      const char* m = (insn.main_op == DspMainOp::SRR)    ? "srr"
                      : (insn.main_op == DspMainOp::SRRD) ? "srrd"
                      : (insn.main_op == DspMainOp::SRRI) ? "srri"
                                                          : "srrn";
      std::snprintf(buf, sizeof(buf), "%s @%s, %s", m, dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    }
    case DspMainOp::LRS:
      std::snprintf(buf, sizeof(buf), "lrs %s, @0x%02x", dsp_reg_name(insn.dst_reg), insn.imm);
      fmt(buf);
      break;
    case DspMainOp::SRSH:
      std::snprintf(buf, sizeof(buf), "srsh @0x%02x, %s", insn.imm, dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::SRS:
      std::snprintf(buf, sizeof(buf), "srs @0x%02x, %s", insn.imm, dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;

    // Extended-capable ops
    case DspMainOp::XORR:
      std::snprintf(buf, sizeof(buf), "xorr %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::ANDR:
      std::snprintf(buf, sizeof(buf), "andr %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::ORR:
      std::snprintf(buf, sizeof(buf), "orr %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::ANDC:
      std::snprintf(buf, sizeof(buf), "andc %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::ORC:
      std::snprintf(buf, sizeof(buf), "orc %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::XORC:
      std::snprintf(buf, sizeof(buf), "xorc %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::NOT:
      std::snprintf(buf, sizeof(buf), "not %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::LSRNRX:
      std::snprintf(buf, sizeof(buf), "lsrnrx %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::ASRNRX:
      std::snprintf(buf, sizeof(buf), "asrnrx %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::LSRNR:
      std::snprintf(buf, sizeof(buf), "lsrnr %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::ASRNR:
      std::snprintf(buf, sizeof(buf), "asrnr %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::ADDR:
      std::snprintf(buf, sizeof(buf), "addr %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::ADDAX:
      std::snprintf(buf, sizeof(buf), "addax %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::ADD:
      std::snprintf(buf, sizeof(buf), "add %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::ADDP:
      std::snprintf(buf, sizeof(buf), "addp %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::SUBR:
      std::snprintf(buf, sizeof(buf), "subr %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::SUBAX:
      std::snprintf(buf, sizeof(buf), "subax %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::SUB:
      std::snprintf(buf, sizeof(buf), "sub %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::SUBP:
      std::snprintf(buf, sizeof(buf), "subp %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::MOVR:
      std::snprintf(buf, sizeof(buf), "movr %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::MOVAX:
      std::snprintf(buf, sizeof(buf), "movax %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::MOV:
      std::snprintf(buf, sizeof(buf), "mov %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::MOVP:
      std::snprintf(buf, sizeof(buf), "movp %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::ADDAXL:
      std::snprintf(buf, sizeof(buf), "addaxl %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::INCM:
      std::snprintf(buf, sizeof(buf), "incm %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::INC:
      std::snprintf(buf, sizeof(buf), "inc %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::DECM:
      std::snprintf(buf, sizeof(buf), "decm %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::DEC:
      std::snprintf(buf, sizeof(buf), "dec %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::NEG:
      std::snprintf(buf, sizeof(buf), "neg %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::MOVNP:
      std::snprintf(buf, sizeof(buf), "movnp %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::NX:
      fmt("nx");
      break;
    case DspMainOp::CLR:
      std::snprintf(buf, sizeof(buf), "clr %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::CMP:
      fmt("cmp");
      break;
    case DspMainOp::MULAXH:
      fmt("mulaxh");
      break;
    case DspMainOp::CLRP:
      fmt("clrp");
      break;
    case DspMainOp::TSTPROD:
      fmt("tstprod");
      break;
    case DspMainOp::TSTAXH:
      std::snprintf(buf, sizeof(buf), "tstaxh %s", dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::M2:
      fmt("m2");
      break;
    case DspMainOp::M0:
      fmt("m0");
      break;
    case DspMainOp::CLR15:
      fmt("clr15");
      break;
    case DspMainOp::SET15:
      fmt("set15");
      break;
    case DspMainOp::SET16:
      fmt("set16");
      break;
    case DspMainOp::SET40:
      fmt("set40");
      break;
    case DspMainOp::MUL:
      std::snprintf(buf, sizeof(buf), "mul %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::ASR16:
      std::snprintf(buf, sizeof(buf), "asr16 %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::MULMVZ:
      std::snprintf(buf, sizeof(buf), "mulmvz %s, %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg),
                    dsp_reg_name(insn.dst2_reg));
      fmt(buf);
      break;
    case DspMainOp::MULAC:
      std::snprintf(buf, sizeof(buf), "mulac %s, %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg),
                    dsp_reg_name(insn.dst2_reg));
      fmt(buf);
      break;
    case DspMainOp::MULMV:
      std::snprintf(buf, sizeof(buf), "mulmv %s, %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg),
                    dsp_reg_name(insn.dst2_reg));
      fmt(buf);
      break;
    case DspMainOp::MULX:
      std::snprintf(buf, sizeof(buf), "mulx %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::ABS:
      std::snprintf(buf, sizeof(buf), "abs %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::TST:
      std::snprintf(buf, sizeof(buf), "tst %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::MULXMVZ:
      std::snprintf(buf, sizeof(buf), "mulxmvz %s, %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg),
                    dsp_reg_name(insn.dst2_reg));
      fmt(buf);
      break;
    case DspMainOp::MULXAC:
      std::snprintf(buf, sizeof(buf), "mulxac %s, %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg),
                    dsp_reg_name(insn.dst2_reg));
      fmt(buf);
      break;
    case DspMainOp::MULXMV:
      std::snprintf(buf, sizeof(buf), "mulxmv %s, %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg),
                    dsp_reg_name(insn.dst2_reg));
      fmt(buf);
      break;
    case DspMainOp::MULC:
      std::snprintf(buf, sizeof(buf), "mulc %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::CMPAXH:
      std::snprintf(buf, sizeof(buf), "cmpaxh %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::MULCMVZ:
      std::snprintf(buf, sizeof(buf), "mulcmvz %s, %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg),
                    dsp_reg_name(insn.dst2_reg));
      fmt(buf);
      break;
    case DspMainOp::MULCAC:
      std::snprintf(buf, sizeof(buf), "mulcac %s, %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg),
                    dsp_reg_name(insn.dst2_reg));
      fmt(buf);
      break;
    case DspMainOp::MULCMV:
      std::snprintf(buf, sizeof(buf), "mulcmv %s, %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg),
                    dsp_reg_name(insn.dst2_reg));
      fmt(buf);
      break;
    case DspMainOp::MADDX:
      std::snprintf(buf, sizeof(buf), "maddx %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::MSUBX:
      std::snprintf(buf, sizeof(buf), "msubx %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::MADDC:
      std::snprintf(buf, sizeof(buf), "maddc %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::MSUBC:
      std::snprintf(buf, sizeof(buf), "msubc %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::LSL16:
      std::snprintf(buf, sizeof(buf), "lsl16 %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::MADD:
      std::snprintf(buf, sizeof(buf), "madd %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::LSR16:
      std::snprintf(buf, sizeof(buf), "lsr16 %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::MSUB:
      std::snprintf(buf, sizeof(buf), "msub %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::ADDPAXZ:
      std::snprintf(buf, sizeof(buf), "addpaxz %s, %s", dsp_reg_name(insn.dst_reg), dsp_reg_name(insn.src_reg));
      fmt(buf);
      break;
    case DspMainOp::CLRL:
      std::snprintf(buf, sizeof(buf), "clrl %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::MOVPZ:
      std::snprintf(buf, sizeof(buf), "movpz %s", dsp_reg_name(insn.dst_reg));
      fmt(buf);
      break;
    case DspMainOp::INVALID:
      fmt("cw");
      break;
  }

  if (insn.has_ext) {
    const std::string ext_s = format_ext(insn);
    if (!ext_s.empty()) {
      main_str += " : ";
      main_str += ext_s;
    }
  }
  return main_str;
}

}  // namespace wii::dsp
