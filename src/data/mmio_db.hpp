#pragma once

#include <cstdint>
#include <span>

namespace wii::data {

struct MmioReg {
  uint32_t addr;
  uint8_t size;  // Exact native bus width: 2 for CP/PE/VI/MI/DSP/MEM2-DDR, 4 for PI/DI/SI/EXI/AI/Hollywood
  const char* name;
  const char* comment;
};

struct RegionDef {
  const char* name;
  uint32_t vaddr;
  uint32_t length;
  bool executable;
  bool writable;
  bool is_mmio;
};

struct OsGlobalSym {
  uint32_t addr;
  const char* name;
  const char* type_str;
  const char* comment;
  bool is_function;
};

// Flipper MMIO (0xCC000000..0xCC008020) — common to GameCube and Wii.
std::span<const MmioReg> flipper_mmio_regs();

// Hollywood MMIO (0xCD000000..0xCD8BFFFF) — Wii Broadway only.
std::span<const MmioReg> hollywood_mmio_regs();

// Starlet physical Hollywood MMIO (0x0D000000..0x0D8BFFFF) — Wii Starlet ARM9 only.
std::span<const MmioReg> starlet_mmio_regs();

// OS low-memory globals common to GC & Wii (0x80000000..0x800030FF).
std::span<const OsGlobalSym> common_os_globals();

// Wii-only OS low-memory globals (0x80003100..0x8000319F).
std::span<const OsGlobalSym> wii_os_globals();

// Hardware memory regions for GameCube vs Wii.
std::span<const RegionDef> gamecube_mmio_regions();
std::span<const RegionDef> wii_mmio_regions();

}  // namespace wii::data
