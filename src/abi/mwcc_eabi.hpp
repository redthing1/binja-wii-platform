#pragma once

#include "binaryninjaapi.h"

namespace wii::abi {

inline constexpr const char* kMwccEabiName = "mwcc-eabi";

class MwccEabiCallingConvention final : public BinaryNinja::CallingConvention {
 public:
  explicit MwccEabiCallingConvention(BinaryNinja::Architecture* arch);

  std::vector<uint32_t> GetCallerSavedRegisters() override;
  std::vector<uint32_t> GetCalleeSavedRegisters() override;
  std::vector<uint32_t> GetIntegerArgumentRegisters() override;
  std::vector<uint32_t> GetFloatArgumentRegisters() override;
  bool AreArgumentRegistersSharedIndex() override { return false; }
  bool AreArgumentRegistersUsedForVarArgs() override { return true; }
  bool IsStackReservedForArgumentRegisters() override { return false; }
  bool AreStackArgumentsNaturallyAligned() override { return true; }

  uint32_t GetIntegerReturnValueRegister() override;
  uint32_t GetHighIntegerReturnValueRegister() override;
  uint32_t GetFloatReturnValueRegister() override;

  std::vector<uint32_t> GetGlobalPointerRegisters() override;
  std::vector<uint32_t> GetImplicitlyDefinedRegisters() override;
  BinaryNinja::RegisterValue GetIncomingRegisterValue(uint32_t reg, BinaryNinja::Function* func) override;

  bool IsReturnTypeRegisterCompatible(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  BinaryNinja::Variable GetIndirectReturnValueLocation() override;
  std::optional<BinaryNinja::Variable> GetReturnedIndirectReturnValuePointer() override;
  BinaryNinja::ValueLocation GetReturnValueLocation(BinaryNinja::BinaryView* view,
                                                    const BinaryNinja::ReturnValue& returnValue) override;

  bool IsArgumentTypeRegisterCompatible(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  bool IsNonRegisterArgumentIndirect(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  std::vector<BinaryNinja::ValueLocation> GetParameterLocations(
      BinaryNinja::BinaryView* view, const std::optional<BinaryNinja::ValueLocation>& returnValue,
      const std::vector<BinaryNinja::FunctionParameter>& params,
      const std::optional<std::set<uint32_t>>& permittedRegs = std::nullopt) override;
};

BinaryNinja::Ref<MwccEabiCallingConvention> register_mwcc_eabi(BinaryNinja::Architecture* arch);

}  // namespace wii::abi
