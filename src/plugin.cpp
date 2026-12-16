#include "analysis/workflows.hpp"
#include "binaryninjaapi.h"
#include "demangle/cw_demangler.hpp"
#include "dsp/architecture.hpp"
#include "dsp/platform.hpp"
#include "loader/common.hpp"
#include "platform/gcwii_platform.hpp"
#include "ppc/architecture.hpp"
#include "ppc/reloc.hpp"
#include "render/renderers.hpp"
#include "starlet/starlet.hpp"

using namespace BinaryNinja;

extern "C" {

BN_DECLARE_CORE_ABI_VERSION

BINARYNINJAPLUGIN void CorePluginDependencies() {
  AddOptionalPluginDependency("arch_armv7");
  AddOptionalPluginDependency("view_elf");
}

BINARYNINJAPLUGIN bool CorePluginInit() {
  auto* gekko = new wii::ppc::GekkoArchitecture();
  Architecture::Register(gekko);
  wii::ppc::register_gekko_relocation_handler(gekko);
  wii::platform::register_gcwii_platforms(gekko);
  wii::demangle::register_cw_demangler();
  wii::loader::register_ppc_loaders();
  wii::analysis::register_workflows();
  wii::render::register_renderers();

  // Macronix 16-bit GameCube/Wii DSP architecture, platform, and GCDSP container loader.
  auto* dsp_arch = new wii::dsp::DspArchitecture();
  Architecture::Register(dsp_arch);
  wii::dsp::register_dsp_platform(dsp_arch);
  wii::dsp::register_gcdsp_view();

  // Wii Starlet ARM926EJ-S IOS architectures, platforms, and ELF recognizer.
  wii::starlet::register_starlet_support();
  return true;
}

}  // extern "C"
