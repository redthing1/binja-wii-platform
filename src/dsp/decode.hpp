#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace wii::dsp {

enum class DspMainOp : uint16_t {
  INVALID = 0,
  NOP,
  DAR,
  IAR,
  SUBARN,
  ADDARN,
  HALT,
  RETcc,
  RTIcc,
  CALLcc,
  IFcc,
  Jcc,
  JRcc,
  CALLRcc,
  SBCLR,
  SBSET,
  LSL,
  LSR,
  ASL,
  ASR,
  LSRN,
  ASRN,
  LRI,
  LR,
  SR,
  MRR,
  SI,
  ADDIS,
  CMPIS,
  LRIS,
  ADDI,
  XORI,
  ANDI,
  ORI,
  CMPI,
  ANDF,
  ANDCF,
  ILRR,
  ILRRD,
  ILRRI,
  ILRRN,
  LOOP,
  BLOOP,
  LOOPI,
  BLOOPI,
  LRR,
  LRRD,
  LRRI,
  LRRN,
  SRR,
  SRRD,
  SRRI,
  SRRN,
  LRS,
  SRSH,
  SRS,
  // Extended-capable main ops (0x3xxx..0xFxxx)
  XORR,
  ANDR,
  ORR,
  ANDC,
  ORC,
  XORC,
  NOT,
  LSRNRX,
  ASRNRX,
  LSRNR,
  ASRNR,
  ADDR,
  ADDAX,
  ADD,
  ADDP,
  SUBR,
  SUBAX,
  SUB,
  SUBP,
  MOVR,
  MOVAX,
  MOV,
  MOVP,
  ADDAXL,
  INCM,
  INC,
  DECM,
  DEC,
  NEG,
  MOVNP,
  NX,
  CLR,
  CMP,
  MULAXH,
  CLRP,
  TSTPROD,
  TSTAXH,
  M2,
  M0,
  CLR15,
  SET15,
  SET16,
  SET40,
  MUL,
  ASR16,
  MULMVZ,
  MULAC,
  MULMV,
  MULX,
  ABS,
  MULXMVZ,
  MULXAC,
  MULXMV,
  TST,
  MULC,
  CMPAXH,
  MULCMVZ,
  MULCAC,
  MULCMV,
  MADDX,
  MSUBX,
  MADDC,
  MSUBC,
  LSL16,
  MADD,
  LSR16,
  MSUB,
  ADDPAXZ,
  CLRL,
  MOVPZ,
};

enum class DspExtOp : uint8_t {
  NONE = 0,
  DR,
  IR,
  NR,
  MV,
  S,
  SN,
  L,
  LN,
  LS,
  SL,
  LSN,
  SLN,
  LSM,
  SLM,
  LSNM,
  SLNM,
  LDAX,
  LDAXN,
  LDAXM,
  LDAXNM,
  LD,
  LDN,
  LDM,
  LDNM,
};

struct DspInsn {
  uint16_t word0 = 0;
  uint16_t word1 = 0;
  uint8_t byte_len = 2;  // 2 (1 word) or 4 (2 words)
  bool valid = false;

  DspMainOp main_op = DspMainOp::INVALID;
  uint8_t cond = 0xFu;   // 0..15 for conditional ops (0xF = unconditional)
  uint8_t dst_reg = 0;   // primary reg / acc / ax
  uint8_t src_reg = 0;   // secondary reg / acc / ax
  uint8_t dst2_reg = 0;  // 3rd operand (e.g. MULAC/MULMV/MULMVZ target acc)
  uint16_t imm = 0;      // immediate / address / shift / bit

  bool has_ext = false;
  DspExtOp ext_op = DspExtOp::NONE;
  uint8_t ext_r0 = 0;
  uint8_t ext_r1 = 0;
  uint8_t ext_ar = 0;
};

// Return instruction byte length (2 or 4) directly from its first 16-bit word.
uint8_t dsp_word0_byte_len(uint16_t word0);

// Decode 1-word (2B) or 2-word (4B) big-endian Macronix DSP instruction.
bool decode_dsp(const uint8_t* data, size_t avail, DspInsn& out);

// Format mnemonic & operands (including parallel `: 'ext` suffix when present).
std::string format_dsp_insn(const DspInsn& insn);
const char* dsp_reg_name(uint32_t reg_id);
const char* dsp_cond_suffix(uint8_t cc);

// Hardware-exact 32-bit unsigned circular addressing helpers (verified against Dolphin DSPMemoryMap).
uint16_t dsp_circ_inc(uint16_t ar, uint16_t wr);
uint16_t dsp_circ_dec(uint16_t ar, uint16_t wr);
uint16_t dsp_circ_add(uint16_t ar, uint16_t wr, int16_t ix);
uint16_t dsp_circ_sub(uint16_t ar, uint16_t wr, int16_t ix);

}  // namespace wii::dsp
