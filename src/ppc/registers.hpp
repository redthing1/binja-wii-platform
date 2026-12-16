#pragma once

#include <cstdint>

namespace wii::ppc {

enum RegisterId : uint32_t {
  REG_R0 = 1,
  REG_R1,
  REG_R2,
  REG_R3,
  REG_R4,
  REG_R5,
  REG_R6,
  REG_R7,
  REG_R8,
  REG_R9,
  REG_R10,
  REG_R11,
  REG_R12,
  REG_R13,
  REG_R14,
  REG_R15,
  REG_R16,
  REG_R17,
  REG_R18,
  REG_R19,
  REG_R20,
  REG_R21,
  REG_R22,
  REG_R23,
  REG_R24,
  REG_R25,
  REG_R26,
  REG_R27,
  REG_R28,
  REG_R29,
  REG_R30,
  REG_R31,

  // Scalar & PS0 lanes (8-byte IEEE double)
  REG_F0 = 33,
  REG_F31 = 64,

  // Paired-singles PS1 lanes (independent 8-byte IEEE double)
  REG_F0_PS1 = 65,
  REG_F31_PS1 = 96,

  // Gekko/Broadway Graphics Quantization Registers (SPR 912..919)
  REG_GQR0 = 97,
  REG_GQR1,
  REG_GQR2,
  REG_GQR3,
  REG_GQR4,
  REG_GQR5,
  REG_GQR6,
  REG_GQR7,

  // Control / Special Purpose Registers
  REG_LR = 105,
  REG_CTR,
  REG_XER,
  REG_MSR,
  REG_SRR0,
  REG_SRR1,
  REG_HID0,
  REG_HID2,
  REG_HID4,
  REG_WPAR,
  REG_DMA_U,
  REG_DMA_L,
  REG_COUNT_MARKER
};

constexpr uint32_t gpr(uint32_t idx) { return REG_R0 + (idx & 31u); }
constexpr uint32_t fpr(uint32_t idx) { return REG_F0 + (idx & 31u); }
constexpr uint32_t gqr(uint32_t idx) { return REG_GQR0 + (idx & 7u); }

// Flags: CR bits 0..31 match PPC MSB-0 CR bit numbering directly (CR field c, bit b => 4*c + b).
enum FlagId : uint32_t {
  FLAG_CR0_LT = 0,
  FLAG_CR0_GT = 1,
  FLAG_CR0_EQ = 2,
  FLAG_CR0_SO = 3,
  // ... CR1..CR7 occupy 4..31 ...
  FLAG_CR7_SO = 31,

  FLAG_XER_SO = 32,
  FLAG_XER_OV = 33,
  FLAG_XER_CA = 34,

  FLAG_FPSCR_FX = 35,
  FLAG_FPSCR_FEX = 36,
  FLAG_FPSCR_VX = 37,
  FLAG_FPSCR_OX = 38,
  FLAG_COUNT_MARKER = 39
};

constexpr uint32_t cr_bit(uint32_t field, uint32_t bit) { return ((field & 7u) << 2) | (bit & 3u); }

enum FlagSuffix : uint32_t {
  SUF_S = 0,  // Signed integer comparison
  SUF_U = 1,  // Unsigned integer comparison
  SUF_F = 2,  // Floating-point comparison
  SUF_COUNT = 3
};

// Semantic flag classes: 1..24 => 1 + cr*3 + suf.
constexpr uint32_t sem_flag_class(uint32_t cr, FlagSuffix suf) {
  return 1u + (cr & 7u) * SUF_COUNT + static_cast<uint32_t>(suf);
}

// Flag write types:
//   1..24: CRx_{S,U,F} (writes 4 bits of CRx)
//   25:    XER_CA (carry only)
//   26:    XER_OV (overflow + sticky SO)
//   27:    XER_OV_CA (both)
//   28:    CR0_S_CA (CR0 signed + XER.CA, e.g. addic., subfc.)
//   29:    CR0_S_OV (CR0 signed + XER.OV/SO, e.g. addo.)
//   30:    CR0_S_OV_CA (CR0 signed + XER.OV/SO + XER.CA)
enum FlagWriteType : uint32_t {
  FW_NONE = 0,
  FW_CR0_S = 1,
  FW_CR7_F = 24,
  FW_XER_CA = 25,
  FW_XER_OV = 26,
  FW_XER_OV_CA = 27,
  FW_CR0_S_CA = 28,
  FW_CR0_S_OV = 29,
  FW_CR0_S_OV_CA = 30,
  FW_COUNT_MARKER = 31
};

constexpr uint32_t fw_cr(uint32_t cr, FlagSuffix suf) {
  return 1u + (cr & 7u) * SUF_COUNT + static_cast<uint32_t>(suf);
}

// Semantic flag groups: cr * 6 + cond (0..47)
enum FlagGroupCond : uint32_t {
  COND_LT = 0,
  COND_LE = 1,
  COND_GT = 2,
  COND_GE = 3,
  COND_EQ = 4,
  COND_NE = 5,
  COND_COUNT = 6
};

constexpr uint32_t sem_flag_group(uint32_t cr, FlagGroupCond c) {
  return (cr & 7u) * COND_COUNT + static_cast<uint32_t>(c);
}

enum IntrinsicId : uint32_t {
  INTRIN_PSQ_LOAD_PAIR = 1,  // (u32 ea, u32 gqr) -> (f64 ps0, f64 ps1)
  INTRIN_PSQ_LOAD_SINGLE,    // (u32 ea, u32 gqr) -> (f64 ps0)
  INTRIN_PSQ_STORE_PAIR,     // (u32 ea, f64 ps0, f64 ps1, u32 gqr) -> ()
  INTRIN_PSQ_STORE_SINGLE,   // (u32 ea, f64 ps0, u32 gqr) -> ()
  INTRIN_MFSPR,              // (u32 spr_num) -> (u32)
  INTRIN_MTSPR,              // (u32 spr_num, u32 val) -> ()
  INTRIN_MFTB,               // (u32 tbr_num) -> (u32)
  INTRIN_MFSR,               // (u32 sr_num) -> (u32)
  INTRIN_MTSR,               // (u32 sr_num, u32 val) -> ()
  INTRIN_DCBZ,               // (u32 ea) -> ()
  INTRIN_DCBZ_L,             // (u32 ea) -> ()
  INTRIN_DCBF,               // (u32 ea) -> ()
  INTRIN_DCBST,              // (u32 ea) -> ()
  INTRIN_DCBI,               // (u32 ea) -> ()
  INTRIN_DCBT,               // (u32 ea) -> ()
  INTRIN_ICBI,               // (u32 ea) -> ()
  INTRIN_SYNC,               // () -> ()
  INTRIN_ISYNC,              // () -> ()
  INTRIN_EIEIO,              // () -> ()
  INTRIN_TLBIE,              // (u32 ea) -> ()
  INTRIN_TLBSYNC,            // () -> ()
  INTRIN_RFI,                // () -> ()
  INTRIN_CNTLZW,             // (u32 val) -> (u32)
  INTRIN_LWARX,              // (u32 ea) -> (u32)
  INTRIN_STWCX,              // (u32 ea, u32 val) -> (u32 ok)
  INTRIN_LSWX,               // (u32 ea, u32 nbytes) -> (u32)
  INTRIN_STSWX,              // (u32 ea, u32 val, u32 nbytes) -> ()
  INTRIN_ECIWX,              // (u32 ea) -> (u32)
  INTRIN_ECOWX,              // (u32 ea, u32 val) -> ()
  INTRIN_MFFS,               // () -> (f64)
  INTRIN_MTFSF,              // (u32 fm, f64 val) -> ()
  INTRIN_MTFSFI,             // (u32 crf, u32 imm) -> ()
  INTRIN_MTFSB0,             // (u32 bit) -> ()
  INTRIN_MTFSB1,             // (u32 bit) -> ()
  INTRIN_COUNT_MARKER
};

}  // namespace wii::ppc
