#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "decode.h"
#include "lowlevelilinstruction.h"
#include "ppc/registers.hpp"

namespace wii::ppc {

inline constexpr const char* kGekkoArchName = "ppc-gekko";

// Map decoder register enum (PPC_REG_*) -> our Gekko RegisterId.
uint32_t map_gpr(Register r);
uint32_t map_fpr(Register r);
uint32_t map_fpr_ps1(Register r);
uint32_t map_crf_index(Register r);

// Shared D-form / X-form effective-address helpers (safe on rA == 0 / PPC_OP_UIMM).
BinaryNinja::ExprId ea_dform(BinaryNinja::LowLevelILFunction& il, const Operand& mem_op, bool ra_or_zero);
BinaryNinja::ExprId ea_xform(BinaryNinja::LowLevelILFunction& il, const Operand& ra_op, const Operand& rb_op,
                             bool ra_or_zero);
uint32_t xform_ra_reg(const Operand& ra_op);

// Strictly decode a single 32-bit Gekko/Broadway (PPC 750CL + Paired Singles) instruction.
// Rejects 64-bit, AltiVec, VSX, SPE, VLE, and post-750CL ISA 2.0+ instructions.
bool decode_gekko(uint32_t word, uint64_t addr, Instruction& out);

// Core integer/branch/CR/SPR/cache lifter (src/ppc/lift_core.cpp).
bool lift_core(const Instruction& insn, uint32_t word, uint64_t addr, BinaryNinja::LowLevelILFunction& il);

// Native-FP scalar + all 30 ps_* + all 8 psq_* + dcbz_l lifter (src/ppc/lift_fp.cpp).
bool lift_fp(const Instruction& insn, uint32_t word, uint64_t addr, BinaryNinja::LowLevelILFunction& il);

class GekkoArchitecture final : public BinaryNinja::Architecture {
 public:
  GekkoArchitecture();

  BNEndianness GetEndianness() const override { return BigEndian; }
  size_t GetAddressSize() const override { return 4; }
  size_t GetDefaultIntegerSize() const override { return 4; }
  size_t GetInstructionAlignment() const override { return 4; }
  size_t GetMaxInstructionLength() const override { return 4; }

  bool GetInstructionInfo(const uint8_t* data, uint64_t addr, size_t maxLen,
                          BinaryNinja::InstructionInfo& result) override;
  bool GetInstructionText(const uint8_t* data, uint64_t addr, size_t& len,
                          std::vector<BinaryNinja::InstructionTextToken>& result) override;
  bool GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len,
                                BinaryNinja::LowLevelILFunction& il) override;

  std::string GetRegisterName(uint32_t reg) override;
  std::vector<uint32_t> GetAllRegisters() override;
  std::vector<uint32_t> GetFullWidthRegisters() override;
  std::vector<uint32_t> GetGlobalRegisters() override;
  std::vector<uint32_t> GetSystemRegisters() override;
  BNRegisterInfo GetRegisterInfo(uint32_t reg) override;
  uint32_t GetStackPointerRegister() override { return REG_R1; }
  uint32_t GetLinkRegister() override { return REG_LR; }

  std::string GetFlagName(uint32_t flag) override;
  std::vector<uint32_t> GetAllFlags() override;
  BNFlagRole GetFlagRole(uint32_t flag, uint32_t semClass) override;
  std::vector<uint32_t> GetAllFlagWriteTypes() override;
  std::string GetFlagWriteTypeName(uint32_t flags) override;
  std::vector<uint32_t> GetFlagsWrittenByFlagWriteType(uint32_t flags) override;
  uint32_t GetSemanticClassForFlagWriteType(uint32_t writeType) override;
  std::vector<uint32_t> GetAllSemanticFlagClasses() override;
  std::string GetSemanticFlagClassName(uint32_t semClass) override;
  std::vector<uint32_t> GetAllSemanticFlagGroups() override;
  std::string GetSemanticFlagGroupName(uint32_t semGroup) override;
  std::vector<uint32_t> GetFlagsRequiredForSemanticFlagGroup(uint32_t semGroup) override;
  std::map<uint32_t, BNLowLevelILFlagCondition> GetFlagConditionsForSemanticFlagGroup(uint32_t semGroup) override;
  size_t GetFlagWriteLowLevelIL(BNLowLevelILOperation op, size_t size, uint32_t flagWriteType, uint32_t flag,
                                BNRegisterOrConstant* operands, size_t operandCount,
                                BinaryNinja::LowLevelILFunction& il) override;
  size_t GetSemanticFlagGroupLowLevelIL(uint32_t semGroup, BinaryNinja::LowLevelILFunction& il) override;

  std::vector<uint32_t> GetAllIntrinsics() override;
  std::string GetIntrinsicName(uint32_t intrinsic) override;
  std::vector<BinaryNinja::NameAndType> GetIntrinsicInputs(uint32_t intrinsic) override;
  std::vector<BinaryNinja::Confidence<BinaryNinja::Ref<BinaryNinja::Type>>> GetIntrinsicOutputs(
      uint32_t intrinsic) override;
};

}  // namespace wii::ppc
