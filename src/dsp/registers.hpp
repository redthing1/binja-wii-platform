#pragma once

#include <cstdint>

namespace wii::dsp {

// Flat byte-scaled Harvard address space for Binary Ninja (16-bit word addresses shifted << 1):
//   IMEM:
//     IRAM: 0x000000 .. 0x001FFF  (word 0x0000 .. 0x0FFF, 4096 words = 8 KiB)
//     IROM: 0x010000 .. 0x011FFF  (word 0x8000 .. 0x8FFF, 4096 words = 8 KiB)
//   DMEM:
//     DRAM: 0x100000 .. 0x101FFF  (word 0x0000 .. 0x0FFF, 4096 words = 8 KiB)
//     COEF: 0x102000 .. 0x102FFF  (word 0x1000 .. 0x17FF, 2048 words = 4 KiB; mirrored at 0x1800..0x1FFF)
//     IFX:  0x11FE00 .. 0x11FFFF  (word 0xFF00 .. 0xFFFF, 256 words = 512 B MMIO)
constexpr uint32_t kImemIramBase = 0x000000u;
constexpr uint32_t kImemIromBase = 0x010000u;
constexpr uint32_t kDmemBase = 0x100000u;
constexpr uint32_t kDmemCoefBase = 0x102000u;
constexpr uint32_t kDmemIfxBase = 0x11FE00u;

constexpr uint32_t imem_word_to_va(uint16_t word_addr) { return static_cast<uint32_t>(word_addr) << 1; }

constexpr uint32_t dmem_word_to_va(uint16_t word_addr) { return kDmemBase | (static_cast<uint32_t>(word_addr) << 1); }

// Architectural 5-bit register IDs (0x00..0x1F) match Macronix DSP encoding directly!
enum DspRegId : uint32_t {
  DSP_REG_AR0 = 0x00,
  DSP_REG_AR1 = 0x01,
  DSP_REG_AR2 = 0x02,
  DSP_REG_AR3 = 0x03,
  DSP_REG_IX0 = 0x04,
  DSP_REG_IX1 = 0x05,
  DSP_REG_IX2 = 0x06,
  DSP_REG_IX3 = 0x07,
  DSP_REG_WR0 = 0x08,
  DSP_REG_WR1 = 0x09,
  DSP_REG_WR2 = 0x0A,
  DSP_REG_WR3 = 0x0B,
  DSP_REG_ST0 = 0x0C,
  DSP_REG_ST1 = 0x0D,
  DSP_REG_ST2 = 0x0E,
  DSP_REG_ST3 = 0x0F,
  DSP_REG_AC0_H = 0x10,
  DSP_REG_AC1_H = 0x11,
  DSP_REG_CR = 0x12,
  DSP_REG_SR = 0x13,
  DSP_REG_PROD_L = 0x14,
  DSP_REG_PROD_M1 = 0x15,
  DSP_REG_PROD_H = 0x16,
  DSP_REG_PROD_M2 = 0x17,
  DSP_REG_AX0_L = 0x18,
  DSP_REG_AX1_L = 0x19,
  DSP_REG_AX0_H = 0x1A,
  DSP_REG_AX1_H = 0x1B,
  DSP_REG_AC0_L = 0x1C,
  DSP_REG_AC1_L = 0x1D,
  DSP_REG_AC0_M = 0x1E,
  DSP_REG_AC1_M = 0x1F,

  // Full-width composite registers (parents of sub-registers above)
  DSP_REG_AC0 = 0x20,  // 8-byte (holds signed 40-bit accumulator: .l [0..1], .m [2..3], .h [4])
  DSP_REG_AC1 = 0x21,
  DSP_REG_AX0 = 0x22,  // 4-byte (.l [0..1], .h [2..3])
  DSP_REG_AX1 = 0x23,
  DSP_REG_PROD = 0x24,  // 8-byte (holds 40-bit product: .l, .m1, .h, .m2)

  // Synthetic architectural helpers (BN stack pointer + 4 nested hardware loop counters)
  DSP_REG_SP = 0x25,
  DSP_REG_LC0 = 0x26,
  DSP_REG_LC1 = 0x27,
  DSP_REG_LC2 = 0x28,
  DSP_REG_LC3 = 0x29,

  DSP_REG_COUNT = 0x2A
};

// Macronix DSP Status Register ($sr) flag bits
enum DspFlagId : uint32_t {
  DSP_FLAG_C = 0,     // Bit 0: Carry
  DSP_FLAG_O = 1,     // Bit 1: Arithmetic overflow
  DSP_FLAG_Z = 2,     // Bit 2: Arithmetic zero
  DSP_FLAG_S = 3,     // Bit 3: Sign (negative)
  DSP_FLAG_AS = 4,    // Bit 4: Above S32 (accumulator exceeds 32-bit signed range)
  DSP_FLAG_TT = 5,    // Bit 5: Top two bits of .m equal
  DSP_FLAG_LZ = 6,    // Bit 6: Logic zero (set by ANDF/ANDCF, toggled by SBCLR/SBSET #0)
  DSP_FLAG_AM = 13,   // Bit 13: Product shift mode (0 = M2 x2, 1 = M0 x1)
  DSP_FLAG_SXM = 14,  // Bit 14: Sign extension / saturation mode (0 = SET16, 1 = SET40)
  DSP_FLAG_SU = 15,   // Bit 15: Unsigned MULX mode (0 = CLR15, 1 = SET15)
};

enum DspIntrinsicId : uint32_t {
  DSP_INTRIN_HALT = 1,
  DSP_INTRIN_RTI,
  DSP_INTRIN_SAT16,       // (s64 acc40) -> (s16) SET40 OpReadRegister saturation
  DSP_INTRIN_CIRC_INC,    // (u16 ar, u16 wr) -> (u16)
  DSP_INTRIN_CIRC_DEC,    // (u16 ar, u16 wr) -> (u16)
  DSP_INTRIN_CIRC_ADD,    // (u16 ar, u16 wr, s16 ix) -> (u16)
  DSP_INTRIN_CIRC_SUB,    // (u16 ar, u16 wr, s16 ix) -> (u16)
  DSP_INTRIN_PUSH_ST0,    // (u16 val) -> ()
  DSP_INTRIN_PUSH_ST1,    // (u16 val) -> ()
  DSP_INTRIN_PUSH_ST2,    // (u16 val) -> ()
  DSP_INTRIN_PUSH_ST3,    // (u16 val) -> ()
  DSP_INTRIN_POP_ST0,     // () -> (u16)
  DSP_INTRIN_POP_ST1,     // () -> (u16)
  DSP_INTRIN_POP_ST2,     // () -> (u16)
  DSP_INTRIN_POP_ST3,     // () -> (u16)
  DSP_INTRIN_SR_SET_BIT,  // (u16 bit) -> ()
  DSP_INTRIN_SR_CLR_BIT,  // (u16 bit) -> ()
  DSP_INTRIN_COUNT
};

}  // namespace wii::dsp
