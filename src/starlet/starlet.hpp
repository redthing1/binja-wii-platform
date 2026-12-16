#pragma once

#include <cstdint>

namespace BinaryNinja {
class Architecture;
class BinaryView;
}  // namespace BinaryNinja

namespace wii::starlet {

constexpr const char* kStarletArmArchName = "wii-starlet-arm";
constexpr const char* kStarletThumbArchName = "wii-starlet-thumb";
constexpr const char* kStarletPlatformName = "wii-starlet";
constexpr const char* kStarletThumbPlatformName = "wii-starlet-thumb";

// Dedicated synthetic register ID for Wii IOS undefined-instruction syscalls (0xE6000010 | (n<<5)).
// High ID avoids any collision with stock armv7eb register IDs.
constexpr uint32_t kStarletSyscallReg = 0x2000u;

// Register wii-starlet-arm / wii-starlet-thumb architectures, platforms, calling conventions,
// and zero-hijack big-endian ARM Starlet IOS ELF recognizer.
void register_starlet_support();

// Apply Starlet physical Hollywood MMIO map (0x0D000000, 0x0D800000, 0x0D8B4000, 0xFFFF0000).
void apply_starlet_hardware_layout(BinaryNinja::BinaryView* view, bool is_reopen = false);

}  // namespace wii::starlet
