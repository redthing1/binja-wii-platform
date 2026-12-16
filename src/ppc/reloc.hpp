#pragma once

#include "binaryninjaapi.h"

namespace wii::ppc {

// Clean PPC32 ELF relocation handler for ppc-gekko (fixes stock BN R_PPC_ADDR16_HA +0x8000 bug
// and adds R_PPC_EMB_SDA21 / R_PPC_SDAREL16 / R_PPC_EMB_SDA2REL / R_PPC_ADDR14 / R_PPC_REL14).
class GekkoElfRelocationHandler final : public BinaryNinja::RelocationHandler {
 public:
  bool GetRelocationInfo(BinaryNinja::Ref<BinaryNinja::BinaryView> view,
                         BinaryNinja::Ref<BinaryNinja::Architecture> arch,
                         std::vector<BNRelocationInfo>& result) override;
  bool ApplyRelocation(BinaryNinja::Ref<BinaryNinja::BinaryView> view, BinaryNinja::Ref<BinaryNinja::Architecture> arch,
                       BinaryNinja::Ref<BinaryNinja::Relocation> reloc, uint8_t* dest, size_t len) override;
  size_t GetOperandForExternalRelocation(const uint8_t* data, uint64_t addr, size_t length,
                                         BinaryNinja::Ref<BinaryNinja::LowLevelILFunction> il,
                                         BinaryNinja::Ref<BinaryNinja::Relocation> relocation) override;
};

void register_gekko_relocation_handler(BinaryNinja::Architecture* arch);

}  // namespace wii::ppc
