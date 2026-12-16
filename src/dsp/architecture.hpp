#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "dsp/context.hpp"
#include "dsp/decode.hpp"

namespace wii::dsp {

constexpr const char* kDspArchName = "gc-dsp";

class DspArchitecture final : public BinaryNinja::Architecture {
 public:
  DspArchitecture();

  BNEndianness GetEndianness() const override { return BigEndian; }
  size_t GetAddressSize() const override { return 4; }
  size_t GetDefaultIntegerSize() const override { return 2; }
  size_t GetInstructionAlignment() const override { return 2; }
  size_t GetMaxInstructionLength() const override { return 4; }

  bool GetInstructionInfo(const uint8_t* data, uint64_t addr, size_t maxLen,
                          BinaryNinja::InstructionInfo& result) override;
  bool GetInstructionText(const uint8_t* data, uint64_t addr, size_t& len,
                          std::vector<BinaryNinja::InstructionTextToken>& result) override;
  bool GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len,
                                BinaryNinja::LowLevelILFunction& il) override;

  bool LiftFunction(BinaryNinja::LowLevelILFunction* function, BinaryNinja::FunctionLifterContext& context) override;

  std::string GetRegisterName(uint32_t reg) override;
  std::vector<uint32_t> GetAllRegisters() override;
  std::vector<uint32_t> GetFullWidthRegisters() override;
  BNRegisterInfo GetRegisterInfo(uint32_t reg) override;
  uint32_t GetStackPointerRegister() override;
  uint32_t GetLinkRegister() override;

  std::string GetFlagName(uint32_t flag) override;
  std::vector<uint32_t> GetAllFlags() override;
  BNFlagRole GetFlagRole(uint32_t flag, uint32_t semClass) override;

  std::vector<uint32_t> GetAllIntrinsics() override;
  std::string GetIntrinsicName(uint32_t intrinsic) override;
  std::vector<BinaryNinja::NameAndType> GetIntrinsicInputs(uint32_t intrinsic) override;
  std::vector<BinaryNinja::Confidence<BinaryNinja::Ref<BinaryNinja::Type>>> GetIntrinsicOutputs(
      uint32_t intrinsic) override;
};

// Implemented in lift.cpp (returns true if the instruction emitted a block-terminating branch/return/halt)
BinaryNinja::ExprId read_dsp_reg16(BinaryNinja::LowLevelILFunction& il, uint8_t reg, const DspModalState& modal);
bool lift_dsp_instruction(BinaryNinja::Architecture* arch, const DspInsn& insn, uint64_t addr,
                          const DspModalState& modal, uint64_t if_skip_va, BinaryNinja::LowLevelILFunction& il,
                          bool has_loop_tail = false);

}  // namespace wii::dsp
