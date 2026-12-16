#pragma once

#include <utility>

#include "binaryninjaapi.h"

namespace wii::platform {

inline constexpr const char* kGameCubePlatformName = "gamecube";
inline constexpr const char* kWiiPlatformName = "wii";

class GcWiiPlatform final : public BinaryNinja::Platform {
 public:
  GcWiiPlatform(BinaryNinja::Architecture* arch, const std::string& name);

  void AdjustTypeParserInput(BinaryNinja::Ref<BinaryNinja::TypeParser> parser, std::vector<std::string>& arguments,
                             std::vector<std::pair<std::string, std::string>>& sourceFiles) override;
};

// Register both `gamecube` and `wii` platforms on `ppc-gekko` with `mwcc-eabi`.
std::pair<BinaryNinja::Ref<GcWiiPlatform>, BinaryNinja::Ref<GcWiiPlatform>> register_gcwii_platforms(
    BinaryNinja::Architecture* gekko_arch);

// Map OSGlobals + Flipper (+ Wii Hollywood) MMIO segments, sections, symbols & typed data variables
// safely (never overlapping already-mapped DOL/module segments!).
// When is_reopen is true, maps unpersisted auto-segments/sections without recreating persisted
// types, symbols, data variables, or comments.
void apply_hardware_layout(BinaryNinja::BinaryView* view, bool is_wii, uint32_t min_loaded_ram = 0x80004000,
                           bool is_reopen = false);

}  // namespace wii::platform
