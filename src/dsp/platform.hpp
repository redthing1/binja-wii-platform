#pragma once

namespace BinaryNinja {
class Architecture;
class BinaryView;
}  // namespace BinaryNinja

namespace wii::dsp {

constexpr const char* kDspPlatformName = "gc-dsp";

// Register gc-dsp calling convention and platform.
void register_dsp_platform(BinaryNinja::Architecture* dsp_arch);

// Apply standard GC/Wii DSP memory map (IROM symbols + COEF + IFX named MMIO regs).
void apply_dsp_hardware_layout(BinaryNinja::BinaryView* view, bool is_reopen = false);

// Register GCDSP container BinaryView ("GC/Wii DSP Microcode").
void register_gcdsp_view();

}  // namespace wii::dsp
