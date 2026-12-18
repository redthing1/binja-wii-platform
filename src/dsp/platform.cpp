#include "dsp/platform.hpp"

#include <cstdint>
#include <vector>

#include "binaryninjaapi.h"
#include "dsp/registers.hpp"

namespace wii::dsp {

using namespace BinaryNinja;

namespace {

class DspCallingConvention final : public CallingConvention {
 public:
  explicit DspCallingConvention(Architecture* arch) : CallingConvention(arch, "gc-dsp") {}

  std::vector<uint32_t> GetCallerSavedRegisters() override {
    return {
        DSP_REG_AR0, DSP_REG_AR1, DSP_REG_AR2, DSP_REG_AR3, DSP_REG_IX0, DSP_REG_IX1,  DSP_REG_IX2,
        DSP_REG_IX3, DSP_REG_AC0, DSP_REG_AC1, DSP_REG_AX0, DSP_REG_AX1, DSP_REG_PROD, DSP_REG_PROD_M2,
    };
  }
  std::vector<uint32_t> GetCalleeSavedRegisters() override {
    return {DSP_REG_WR0, DSP_REG_WR1, DSP_REG_WR2, DSP_REG_WR3, DSP_REG_CR};
  }
  std::vector<uint32_t> GetIntegerArgumentRegisters() override {
    return {DSP_REG_AR0, DSP_REG_AR1, DSP_REG_AR2, DSP_REG_AR3, DSP_REG_AC0_M, DSP_REG_AC1_M};
  }
  uint32_t GetIntegerReturnValueRegister() override { return DSP_REG_AC0_M; }
  std::vector<uint32_t> GetImplicitlyDefinedRegisters() override {
    return {DSP_REG_WR0, DSP_REG_WR1, DSP_REG_WR2, DSP_REG_WR3, DSP_REG_CR, DSP_REG_SR, DSP_REG_ST0};
  }
};

class DspPlatform final : public Platform {
 public:
  explicit DspPlatform(Architecture* arch) : Platform(arch, kDspPlatformName) {}
};

struct DspSym {
  uint16_t word_addr;
  const char* name;
  const char* comment;
};

// Named Macronix DSP IFX MMIO registers (word 0xFF00..0xFFFF -> VA 0x11FE00..0x11FFFF)
constexpr DspSym kIfxRegs[] = {
    {0xFFA0, "COEF_A1_0", "ADPCM filter coeff A1[0]"},
    {0xFFA1, "COEF_A2_0", "ADPCM filter coeff A2[0]"},
    {0xFFA2, "COEF_A1_1", "ADPCM filter coeff A1[1]"},
    {0xFFA3, "COEF_A2_1", "ADPCM filter coeff A2[1]"},
    {0xFFA4, "COEF_A1_2", "ADPCM filter coeff A1[2]"},
    {0xFFA5, "COEF_A2_2", "ADPCM filter coeff A2[2]"},
    {0xFFA6, "COEF_A1_3", "ADPCM filter coeff A1[3]"},
    {0xFFA7, "COEF_A2_3", "ADPCM filter coeff A2[3]"},
    {0xFFA8, "COEF_A1_4", "ADPCM filter coeff A1[4]"},
    {0xFFA9, "COEF_A2_4", "ADPCM filter coeff A2[4]"},
    {0xFFAA, "COEF_A1_5", "ADPCM filter coeff A1[5]"},
    {0xFFAB, "COEF_A2_5", "ADPCM filter coeff A2[5]"},
    {0xFFAC, "COEF_A1_6", "ADPCM filter coeff A1[6]"},
    {0xFFAD, "COEF_A2_6", "ADPCM filter coeff A2[6]"},
    {0xFFAE, "COEF_A1_7", "ADPCM filter coeff A1[7]"},
    {0xFFAF, "COEF_A2_7", "ADPCM filter coeff A2[7]"},
    {0xFFC9, "DSCR", "DSP status/control"},
    {0xFFCB, "DSBL", "DSP DMA block length"},
    {0xFFCD, "DSPA", "DSP DMA internal address"},
    {0xFFCE, "DSMAH", "DSP DMA main memory address high"},
    {0xFFCF, "DSMAL", "DSP DMA main memory address low"},
    {0xFFD1, "FORMAT", "Accelerator sample format"},
    {0xFFD2, "ACUNK", "Accelerator misc control"},
    {0xFFD3, "ACDAT2", "Accelerator raw read/write"},
    {0xFFD4, "ACSAH", "Accelerator start address high"},
    {0xFFD5, "ACSAL", "Accelerator start address low"},
    {0xFFD6, "ACEAH", "Accelerator end address high"},
    {0xFFD7, "ACEAL", "Accelerator end address low"},
    {0xFFD8, "ACCAH", "Accelerator current address high"},
    {0xFFD9, "ACCAL", "Accelerator current address low"},
    {0xFFDA, "PRED_SCALE", "ADPCM predictor/scale"},
    {0xFFDB, "YN1", "ADPCM history sample yn1"},
    {0xFFDC, "YN2", "ADPCM history sample yn2"},
    {0xFFDD, "ACDAT", "Accelerator decoded sample read"},
    {0xFFDE, "GAIN", "Accelerator gain"},
    {0xFFDF, "ACIN", "Accelerator MMIO PCM input value"},
    {0xFFEF, "AMDM", "ARAM DMA request mask"},
    {0xFFFB, "DIRQ", "DSP->CPU interrupt request"},
    {0xFFFC, "DMBH", "DSP->CPU mailbox high"},
    {0xFFFD, "DMBL", "DSP->CPU mailbox low"},
    {0xFFFE, "CMBH", "CPU->DSP mailbox high"},
    {0xFFFF, "CMBL", "CPU->DSP mailbox low"},
};

// Well-known GameCube/Wii DSP IROM utility entry points (word 0x8000..0x8FFF)
constexpr DspSym kIromEntries[] = {
    {0x8000, "irom_reset", "DSP IROM reset/boot vector"},
    {0x8078, "irom_wait_for_cpu_mbox", "Poll CMBH until bit 15 set, return mailbox"},
    {0x807E, "irom_wait_for_dsp_mbox", "Poll DMBH until CPU reads DSP mailbox"},
    {0x808B, "irom_dram_to_cpu", "DMA transfer DRAM -> Main RAM"},
    {0x80B5, "irom_bootucode", "Boot new microcode from Main RAM into IRAM"},
    {0x80BC, "irom_bootucode_ax", "Boot audio microcode entry"},
    {0x80E7, "irom_mixer_init", "IROM boot audio mixer init"},
    {0x81F9, "irom_dma_transfer", "IROM generic DMA transfer helper"},
    {0x8644, "irom_card_unlock", "Memory Card DES/hash unlock helper"},
};

}  // namespace

void register_dsp_platform(Architecture* dsp_arch) {
  if (!dsp_arch) return;
  Ref<CallingConvention> cc = new DspCallingConvention(dsp_arch);
  dsp_arch->RegisterCallingConvention(cc);
  dsp_arch->SetDefaultCallingConvention(cc);

  Ref<Platform> plat = new DspPlatform(dsp_arch);
  plat->RegisterDefaultCallingConvention(cc);
  Platform::Register("gc-dsp", plat);
}

void apply_dsp_hardware_layout(BinaryView* view, bool is_reopen) {
  if (!view) return;
  auto u16 = Type::IntegerType(2, false);

  // Auto-segments/sections are not persisted in .bndb, so always create them.
  if (!view->GetSegmentAt(kImemIromBase)) {
    view->AddAutoSegment(kImemIromBase, 0x2000, 0, 0, SegmentReadable | SegmentExecutable);
    view->AddAutoSection("IROM", kImemIromBase, 0x2000, ReadOnlyCodeSectionSemantics);
  }
  if (!view->GetSegmentAt(kDmemCoefBase)) {
    // Hardware COEF DROM is 2048 words (0x1000 bytes, words 0x1000..0x17FF) mirrored at 0x1800..0x1FFF.
    view->AddAutoSegment(kDmemCoefBase, 0x2000, 0, 0, SegmentReadable);
    view->AddAutoSection("COEF", kDmemCoefBase, 0x1000, ReadOnlyDataSectionSemantics);
    view->AddAutoSection("COEF_MIRROR", kDmemCoefBase + 0x1000, 0x1000, ReadOnlyDataSectionSemantics);
  }
  if (!view->GetSegmentAt(kDmemIfxBase)) {
    view->AddAutoSegment(kDmemIfxBase, 0x200, 0, 0, SegmentReadable | SegmentWritable);
    view->AddAutoSection("IFX", kDmemIfxBase, 0x200, ReadWriteDataSectionSemantics, "MMIO");
  }

  if (is_reopen) return;

  for (const auto& s : kIromEntries) {
    const uint64_t va = imem_word_to_va(s.word_addr);
    if (!view->GetSymbolByAddress(va)) {
      view->DefineAutoSymbol(new Symbol(ImportedFunctionSymbol, s.name, va));
    }
    if (view->GetCommentForAddress(va).empty()) {
      view->SetCommentForAddress(va, s.comment);
    }
  }
  for (const auto& r : kIfxRegs) {
    const uint64_t va = dmem_word_to_va(r.word_addr);
    if (!view->GetSymbolByAddress(va)) {
      view->DefineAutoSymbol(new Symbol(DataSymbol, r.name, va));
    }
    view->DefineDataVariable(va, u16);
    if (view->GetCommentForAddress(va).empty()) {
      view->SetCommentForAddress(va, r.comment);
    }
  }
}

}  // namespace wii::dsp
