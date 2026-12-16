#include "data/mmio_db.hpp"

#include <array>
#include <iterator>
#include <vector>

namespace wii::data {

namespace {

// Verified against Dolphin RegisterMMIO & libogc tuxedo/mm.h:
//   16-bit native buses (u16): CP, PE, VI, MI, DSP
//   32-bit native buses (u32): PI, DI, SI, EXI, AI
constexpr MmioReg kFlipperRegs[] = {
    // CP — Command Processor (0xCC000000, u16)
    {0xCC000000, 2, "CP_SR", "CP status (b0=ovf, b1=unf, b2=read_idle, b3=cmd_idle, b4=bp)"},
    {0xCC000002, 2, "CP_CR", "CP control (b0=gp_read, b1=irq, b2=hi_irq, b3=lo_irq, b4=link, b5=bp)"},
    {0xCC000004, 2, "CP_CLR", "CP clear (W1C: b0=ovf, b1=unf)"},
    {0xCC000006, 2, "CP_PERF_SELECT", "CP performance counter select"},
    {0xCC00000A, 2, "CP_UNK_0A", "CP misc register"},
    {0xCC000020, 2, "CP_FIFO_BASE_LO", "GP FIFO base low (32B aligned)"},
    {0xCC000022, 2, "CP_FIFO_BASE_HI", "GP FIFO base high"},
    {0xCC000024, 2, "CP_FIFO_END_LO", "GP FIFO end low"},
    {0xCC000026, 2, "CP_FIFO_END_HI", "GP FIFO end high"},
    {0xCC000028, 2, "CP_FIFO_HIWATER_LO", "GP FIFO high watermark low"},
    {0xCC00002A, 2, "CP_FIFO_HIWATER_HI", "GP FIFO high watermark high"},
    {0xCC00002C, 2, "CP_FIFO_LOWATER_LO", "GP FIFO low watermark low"},
    {0xCC00002E, 2, "CP_FIFO_LOWATER_HI", "GP FIFO low watermark high"},
    {0xCC000030, 2, "CP_FIFO_RW_DIST_LO", "GP FIFO read/write distance low"},
    {0xCC000032, 2, "CP_FIFO_RW_DIST_HI", "GP FIFO read/write distance high"},
    {0xCC000034, 2, "CP_FIFO_WPTR_LO", "GP FIFO write pointer low"},
    {0xCC000036, 2, "CP_FIFO_WPTR_HI", "GP FIFO write pointer high"},
    {0xCC000038, 2, "CP_FIFO_RPTR_LO", "GP FIFO read pointer low"},
    {0xCC00003A, 2, "CP_FIFO_RPTR_HI", "GP FIFO read pointer high"},
    {0xCC00003C, 2, "CP_FIFO_BP_LO", "GP FIFO breakpoint low"},
    {0xCC00003E, 2, "CP_FIFO_BP_HI", "GP FIFO breakpoint high"},
    {0xCC000040, 2, "CP_XF_RASBUSY_L", "XF raster busy clocks low"},
    {0xCC000042, 2, "CP_XF_RASBUSY_H", "XF raster busy clocks high"},
    {0xCC000044, 2, "CP_XF_CLKS_L", "XF clocks low"},
    {0xCC000046, 2, "CP_XF_CLKS_H", "XF clocks high"},
    {0xCC000048, 2, "CP_XF_WAIT_IN_L", "XF wait input clocks low"},
    {0xCC00004A, 2, "CP_XF_WAIT_IN_H", "XF wait input clocks high"},
    {0xCC00004C, 2, "CP_XF_WAIT_OUT_L", "XF wait output clocks low"},
    {0xCC00004E, 2, "CP_XF_WAIT_OUT_H", "XF wait output clocks high"},
    {0xCC000050, 2, "CP_VCACHE_CHECK_L", "Vertex cache metric checks low"},
    {0xCC000052, 2, "CP_VCACHE_CHECK_H", "Vertex cache metric checks high"},
    {0xCC000054, 2, "CP_VCACHE_MISS_L", "Vertex cache metric misses low"},
    {0xCC000056, 2, "CP_VCACHE_MISS_H", "Vertex cache metric misses high"},
    {0xCC000058, 2, "CP_VCACHE_STALL_L", "Vertex cache metric stalls low"},
    {0xCC00005A, 2, "CP_VCACHE_STALL_H", "Vertex cache metric stalls high"},
    {0xCC000060, 2, "CP_CLKS_PER_VTX_IN_L", "Clocks per vertex in low"},
    {0xCC000062, 2, "CP_CLKS_PER_VTX_IN_H", "Clocks per vertex in high"},
    {0xCC000064, 2, "CP_CLKS_PER_VTX_OUT", "Clocks per vertex out"},

    // PE — Pixel Engine (0xCC001000, u16)
    {0xCC001000, 2, "PE_ZCONF", "PE Z-buffer config"},
    {0xCC001002, 2, "PE_ALPHACONF", "PE blend/logic/dither config"},
    {0xCC001004, 2, "PE_DSTALPHACONF", "PE destination alpha config"},
    {0xCC001006, 2, "PE_ALPHAMODE", "PE alpha compare mode/threshold"},
    {0xCC001008, 2, "PE_ALPHAREAD", "PE EFB peek alpha mode"},
    {0xCC00100A, 2, "PE_CTRL", "PE interrupt control/status (W1C: b2=token, b3=finish)"},
    {0xCC00100E, 2, "PE_TOKEN", "Last PE token value (RO)"},
    {0xCC001010, 2, "PE_BBOX_LEFT", "Hardware bounding box left (RO)"},
    {0xCC001012, 2, "PE_BBOX_RIGHT", "Hardware bounding box right (RO)"},
    {0xCC001014, 2, "PE_BBOX_TOP", "Hardware bounding box top (RO)"},
    {0xCC001016, 2, "PE_BBOX_BOTTOM", "Hardware bounding box bottom (RO)"},
    {0xCC001018, 2, "PE_PERF_ZCOMP_IN_ZCOMPLOC_L", "PE perf Z-comp in (pre-tex) low"},
    {0xCC00101A, 2, "PE_PERF_ZCOMP_IN_ZCOMPLOC_H", "PE perf Z-comp in (pre-tex) high"},
    {0xCC00101C, 2, "PE_PERF_ZCOMP_OUT_ZCOMPLOC_L", "PE perf Z-comp out (pre-tex) low"},
    {0xCC00101E, 2, "PE_PERF_ZCOMP_OUT_ZCOMPLOC_H", "PE perf Z-comp out (pre-tex) high"},
    {0xCC001020, 2, "PE_PERF_ZCOMP_IN_L", "PE perf Z-comp in low"},
    {0xCC001022, 2, "PE_PERF_ZCOMP_IN_H", "PE perf Z-comp in high"},
    {0xCC001024, 2, "PE_PERF_ZCOMP_OUT_L", "PE perf Z-comp out low"},
    {0xCC001026, 2, "PE_PERF_ZCOMP_OUT_H", "PE perf Z-comp out high"},
    {0xCC001028, 2, "PE_PERF_BLEND_IN_L", "PE perf blend in low"},
    {0xCC00102A, 2, "PE_PERF_BLEND_IN_H", "PE perf blend in high"},
    {0xCC00102C, 2, "PE_PERF_EFB_COPY_CLKS_L", "PE perf EFB copy clocks low"},
    {0xCC00102E, 2, "PE_PERF_EFB_COPY_CLKS_H", "PE perf EFB copy clocks high"},

    // VI — Video Interface (0xCC002000, u16 native pairs: _HI at +0, _LO at +2)
    {0xCC002000, 2, "VI_VTR", "VI vertical timing"},
    {0xCC002002, 2, "VI_DCR", "VI display config (ENB, RST, NIN, DLR, LE0/1, FMT)"},
    {0xCC002004, 2, "VI_HTR0_HI", "VI horizontal timing 0 high"},
    {0xCC002006, 2, "VI_HTR0_LO", "VI horizontal timing 0 low"},
    {0xCC002008, 2, "VI_HTR1_HI", "VI horizontal timing 1 high"},
    {0xCC00200A, 2, "VI_HTR1_LO", "VI horizontal timing 1 low"},
    {0xCC00200C, 2, "VI_VTO_HI", "VI odd field vertical timing high"},
    {0xCC00200E, 2, "VI_VTO_LO", "VI odd field vertical timing low"},
    {0xCC002010, 2, "VI_VTE_HI", "VI even field vertical timing high"},
    {0xCC002012, 2, "VI_VTE_LO", "VI even field vertical timing low"},
    {0xCC002014, 2, "VI_BBOI_HI", "VI odd field burst blanking high"},
    {0xCC002016, 2, "VI_BBOI_LO", "VI odd field burst blanking low"},
    {0xCC002018, 2, "VI_BBEI_HI", "VI even field burst blanking high"},
    {0xCC00201A, 2, "VI_BBEI_LO", "VI even field burst blanking low"},
    {0xCC00201C, 2, "VI_TFBL_HI", "VI top field base left high"},
    {0xCC00201E, 2, "VI_TFBL_LO", "VI top field base left low"},
    {0xCC002020, 2, "VI_TFBR_HI", "VI top field base right high"},
    {0xCC002022, 2, "VI_TFBR_LO", "VI top field base right low"},
    {0xCC002024, 2, "VI_BFBL_HI", "VI bottom field base left high"},
    {0xCC002026, 2, "VI_BFBL_LO", "VI bottom field base left low"},
    {0xCC002028, 2, "VI_BFBR_HI", "VI bottom field base right high"},
    {0xCC00202A, 2, "VI_BFBR_LO", "VI bottom field base right low"},
    {0xCC00202C, 2, "VI_DPV", "VI vertical beam position"},
    {0xCC00202E, 2, "VI_DPH", "VI horizontal beam position"},
    {0xCC002030, 2, "VI_DI0_HI", "VI display interrupt 0 high"},
    {0xCC002032, 2, "VI_DI0_LO", "VI display interrupt 0 low"},
    {0xCC002034, 2, "VI_DI1_HI", "VI display interrupt 1 high"},
    {0xCC002036, 2, "VI_DI1_LO", "VI display interrupt 1 low"},
    {0xCC002038, 2, "VI_DI2_HI", "VI display interrupt 2 high"},
    {0xCC00203A, 2, "VI_DI2_LO", "VI display interrupt 2 low"},
    {0xCC00203C, 2, "VI_DI3_HI", "VI display interrupt 3 high"},
    {0xCC00203E, 2, "VI_DI3_LO", "VI display interrupt 3 low"},
    {0xCC002040, 2, "VI_DL0_HI", "VI display latch 0 high"},
    {0xCC002042, 2, "VI_DL0_LO", "VI display latch 0 low"},
    {0xCC002044, 2, "VI_DL1_HI", "VI display latch 1 high"},
    {0xCC002046, 2, "VI_DL1_LO", "VI display latch 1 low"},
    {0xCC002048, 2, "VI_HSW", "VI horizontal picture width/stride"},
    {0xCC00204A, 2, "VI_HSR", "VI horizontal scaling"},
    {0xCC00204C, 2, "VI_FCT0_HI", "VI filter coeff 0 high"},
    {0xCC00204E, 2, "VI_FCT0_LO", "VI filter coeff 0 low"},
    {0xCC002050, 2, "VI_FCT1_HI", "VI filter coeff 1 high"},
    {0xCC002052, 2, "VI_FCT1_LO", "VI filter coeff 1 low"},
    {0xCC002054, 2, "VI_FCT2_HI", "VI filter coeff 2 high"},
    {0xCC002056, 2, "VI_FCT2_LO", "VI filter coeff 2 low"},
    {0xCC002058, 2, "VI_FCT3_HI", "VI filter coeff 3 high"},
    {0xCC00205A, 2, "VI_FCT3_LO", "VI filter coeff 3 low"},
    {0xCC00205C, 2, "VI_FCT4_HI", "VI filter coeff 4 high"},
    {0xCC00205E, 2, "VI_FCT4_LO", "VI filter coeff 4 low"},
    {0xCC002060, 2, "VI_FCT5_HI", "VI filter coeff 5 high"},
    {0xCC002062, 2, "VI_FCT5_LO", "VI filter coeff 5 low"},
    {0xCC002064, 2, "VI_FCT6_HI", "VI filter coeff 6 high"},
    {0xCC002066, 2, "VI_FCT6_LO", "VI filter coeff 6 low"},
    {0xCC002068, 2, "VI_UNK_AA_HI", "VI AA config high"},
    {0xCC00206A, 2, "VI_UNK_AA_LO", "VI AA config low"},
    {0xCC00206C, 2, "VI_CLKSEL", "VI clock select (0=27MHz, 1=54MHz)"},
    {0xCC00206E, 2, "VI_DTVSTAT", "VI DTV cable status"},
    {0xCC002070, 2, "VI_FBWIDTH", "VI horizontal framebuffer width"},
    {0xCC002072, 2, "VI_BORDER_HBE", "VI border HBE"},
    {0xCC002074, 2, "VI_BORDER_HBS", "VI border HBS"},

    // PI — Processor Interface (0xCC003000, u32)
    {0xCC003000, 4, "PI_INTSR", "PI interrupt cause (W1C; b14=WII_IPC, b16=RST_BTN)"},
    {0xCC003004, 4, "PI_INTMR", "PI interrupt mask"},
    {0xCC00300C, 4, "PI_FIFO_BASE", "CPU write-gather FIFO base"},
    {0xCC003010, 4, "PI_FIFO_END", "CPU write-gather FIFO end"},
    {0xCC003014, 4, "PI_FIFO_WPTR", "CPU write-gather FIFO write pointer"},
    {0xCC003018, 4, "PI_FIFO_RESET", "CPU write-gather FIFO reset (WO)"},
    {0xCC00301C, 4, "PI_ERROR_CAUSE", "PI bus error cause"},
    {0xCC003020, 4, "PI_ERROR_ADDR", "PI bus error faulting address (RO)"},
    {0xCC003024, 4, "PI_RESET_CODE", "PI reset control"},
    {0xCC003028, 4, "PI_UNK_28", "PI misc control"},
    {0xCC00302C, 4, "PI_FLIPPER_REV", "Flipper/console revision (RO)"},
    {0xCC003030, 4, "PI_BUS_STRENGTH", "Flipper bus drive strength"},

    // MI — Memory Interface (0xCC004000, u16)
    {0xCC004000, 2, "MI_REGION0_FIRST", "MI protected region 0 first 1KB page"},
    {0xCC004002, 2, "MI_REGION0_LAST", "MI protected region 0 last 1KB page"},
    {0xCC004004, 2, "MI_REGION1_FIRST", "MI protected region 1 first 1KB page"},
    {0xCC004006, 2, "MI_REGION1_LAST", "MI protected region 1 last 1KB page"},
    {0xCC004008, 2, "MI_REGION2_FIRST", "MI protected region 2 first 1KB page"},
    {0xCC00400A, 2, "MI_REGION2_LAST", "MI protected region 2 last 1KB page"},
    {0xCC00400C, 2, "MI_REGION3_FIRST", "MI protected region 3 first 1KB page"},
    {0xCC00400E, 2, "MI_REGION3_LAST", "MI protected region 3 last 1KB page"},
    {0xCC004010, 2, "MI_PROT_TYPE", "MI protection types (2 bits per region)"},
    {0xCC00401C, 2, "MI_IRQMASK", "MI interrupt mask"},
    {0xCC00401E, 2, "MI_IRQFLAG", "MI interrupt status (W1C)"},
    {0xCC004022, 2, "MI_PROT_ADDR_LO", "MI fault address part 0"},
    {0xCC004024, 2, "MI_PROT_ADDR_HI", "MI fault address part 1"},

    // DSP / ARAM / Audio DMA (0xCC005000, u16)
    {0xCC005000, 2, "DSP_MAIL_TO_DSP_HI", "CPU->DSP mailbox high (b15=valid)"},
    {0xCC005002, 2, "DSP_MAIL_TO_DSP_LO", "CPU->DSP mailbox low"},
    {0xCC005004, 2, "DSP_MAIL_FROM_DSP_HI", "DSP->CPU mailbox high (RO, b15=valid)"},
    {0xCC005006, 2, "DSP_MAIL_FROM_DSP_LO", "DSP->CPU mailbox low (RO)"},
    {0xCC00500A, 2, "DSP_CSR", "DSP control/status (RST, INT, HALT, AID/ARAM/DSP IRQ)"},
    {0xCC005010, 2, "DSP_INT_CTRL", "DSP interrupt control"},
    {0xCC005012, 2, "AR_SIZE", "ARAM size/info"},
    {0xCC005016, 2, "AR_MODE", "ARAM mode (RO)"},
    {0xCC00501A, 2, "AR_REFRESH", "ARAM refresh"},
    {0xCC005020, 2, "AR_DMA_MMADDR_H", "ARAM DMA main memory addr high"},
    {0xCC005022, 2, "AR_DMA_MMADDR_L", "ARAM DMA main memory addr low"},
    {0xCC005024, 2, "AR_DMA_ARADDR_H", "ARAM DMA ARAM addr high"},
    {0xCC005026, 2, "AR_DMA_ARADDR_L", "ARAM DMA ARAM addr low"},
    {0xCC005028, 2, "AR_DMA_CNT_H", "ARAM DMA control/count high (b15=dir)"},
    {0xCC00502A, 2, "AR_DMA_CNT_L", "ARAM DMA count low (write starts DMA)"},
    {0xCC005030, 2, "AI_DMA_START_H", "Audio DMA start addr high"},
    {0xCC005032, 2, "AI_DMA_START_L", "Audio DMA start addr low (32B aligned)"},
    {0xCC005036, 2, "AI_DMA_CTL_LEN", "Audio DMA control (b15=en) & 32B block count"},
    {0xCC00503A, 2, "AI_DMA_BLOCKS_LEFT", "Audio DMA remaining 32-byte blocks (RO)"},
};

constexpr MmioReg kFlipper32Regs[] = {
    // DI (0xCC006000, u32)
    {0xCC006000, 4, "DI_SR", "DVD interface status"},
    {0xCC006004, 4, "DI_CVR", "DVD cover status"},
    {0xCC006008, 4, "DI_CMDBUF0", "DVD command word 0"},
    {0xCC00600C, 4, "DI_CMDBUF1", "DVD command word 1"},
    {0xCC006010, 4, "DI_CMDBUF2", "DVD command word 2"},
    {0xCC006014, 4, "DI_MAR", "DVD DMA memory address"},
    {0xCC006018, 4, "DI_LENGTH", "DVD DMA transfer length"},
    {0xCC00601C, 4, "DI_CR", "DVD control (b0=TSTART, b1=DMA, b2=RW)"},
    {0xCC006020, 4, "DI_IMMBUF", "DVD immediate data buffer"},
    {0xCC006024, 4, "DI_CFG", "DVD config (RO)"},

    // SI (0xCC006400, u32)
    {0xCC006400, 4, "SI_C0_OUTBUF", "SI channel 0 output buffer"},
    {0xCC006404, 4, "SI_C0_INBUF_HI", "SI channel 0 input high"},
    {0xCC006408, 4, "SI_C0_INBUF_LO", "SI channel 0 input low"},
    {0xCC00640C, 4, "SI_C1_OUTBUF", "SI channel 1 output buffer"},
    {0xCC006410, 4, "SI_C1_INBUF_HI", "SI channel 1 input high"},
    {0xCC006414, 4, "SI_C1_INBUF_LO", "SI channel 1 input low"},
    {0xCC006418, 4, "SI_C2_OUTBUF", "SI channel 2 output buffer"},
    {0xCC00641C, 4, "SI_C2_INBUF_HI", "SI channel 2 input high"},
    {0xCC006420, 4, "SI_C2_INBUF_LO", "SI channel 2 input low"},
    {0xCC006424, 4, "SI_C3_OUTBUF", "SI channel 3 output buffer"},
    {0xCC006428, 4, "SI_C3_INBUF_HI", "SI channel 3 input high"},
    {0xCC00642C, 4, "SI_C3_INBUF_LO", "SI channel 3 input low"},
    {0xCC006430, 4, "SI_POLL", "SI polling control"},
    {0xCC006434, 4, "SI_COMCSR", "SI communication control/status"},
    {0xCC006438, 4, "SI_SR", "SI status"},
    {0xCC00643C, 4, "SI_EXILK", "SI EXI clock lock"},
    {0xCC006480, 4, "SI_IO_BUFFER", "SI 128-byte I/O transfer buffer"},

    // EXI (0xCC006800, u32, 3 channels × 5 regs)
    {0xCC006800, 4, "EXI0_CSR", "EXI ch0 control/status"},
    {0xCC006804, 4, "EXI0_MAR", "EXI ch0 DMA address"},
    {0xCC006808, 4, "EXI0_LENGTH", "EXI ch0 DMA length"},
    {0xCC00680C, 4, "EXI0_CR", "EXI ch0 transfer control"},
    {0xCC006810, 4, "EXI0_DATA", "EXI ch0 immediate data"},
    {0xCC006814, 4, "EXI1_CSR", "EXI ch1 control/status"},
    {0xCC006818, 4, "EXI1_MAR", "EXI ch1 DMA address"},
    {0xCC00681C, 4, "EXI1_LENGTH", "EXI ch1 DMA length"},
    {0xCC006820, 4, "EXI1_CR", "EXI ch1 transfer control"},
    {0xCC006824, 4, "EXI1_DATA", "EXI ch1 immediate data"},
    {0xCC006828, 4, "EXI2_CSR", "EXI ch2 control/status"},
    {0xCC00682C, 4, "EXI2_MAR", "EXI ch2 DMA address"},
    {0xCC006830, 4, "EXI2_LENGTH", "EXI ch2 DMA length"},
    {0xCC006834, 4, "EXI2_CR", "EXI ch2 transfer control"},
    {0xCC006838, 4, "EXI2_DATA", "EXI ch2 immediate data"},

    // AI (0xCC006C00, u32)
    {0xCC006C00, 4, "AI_AICR", "Audio interface control"},
    {0xCC006C04, 4, "AI_AIVR", "Audio interface volume"},
    {0xCC006C08, 4, "AI_AISCNT", "Audio streaming sample counter"},
    {0xCC006C0C, 4, "AI_AIIT", "Audio streaming interrupt timing"},
};

// Combined Flipper table built once cleanly.
const std::vector<MmioReg>& all_flipper_regs() {
  static const std::vector<MmioReg> table = [] {
    std::vector<MmioReg> out;
    out.insert(out.end(), std::begin(kFlipperRegs), std::end(kFlipperRegs));
    out.insert(out.end(), std::begin(kFlipper32Regs), std::end(kFlipper32Regs));
    return out;
  }();
  return table;
}

// Wii Hollywood MMIO (Broadway uncached: 0xCD000000 / 0xCD800000 / 0xCD8B4000).
constexpr MmioReg kHollywoodRegs[] = {
    // ACR / IPC / IRQ / GPIO / Clocks / OTP (0xCD000000, u32)
    {0xCD000000, 4, "HW_IPC_PPCMSG", "IPC message PPC->ARM (physical IPCRequest*)"},
    {0xCD000004, 4, "HW_IPC_PPCCTRL", "IPC control PPC (X1, Y2 W1C, Y1 W1C, X2, IY1, IY2)"},
    {0xCD000008, 4, "HW_IPC_ARMMSG", "IPC message ARM->PPC (physical IPCRequest*)"},
    {0xCD00000C, 4, "HW_IPC_ARMCTRL", "IPC control ARM (Y1, X2 W1C, X1 W1C, Y2, IX1, IX2)"},
    {0xCD000010, 4, "HW_TIMER", "Hollywood timer (~1.898MHz = 243MHz/128)"},
    {0xCD000014, 4, "HW_ALARM", "Hollywood timer alarm"},
    {0xCD000018, 4, "HW_VI1CFG", "Hollywood VI1 config / PPCSPEED"},
    {0xCD00001C, 4, "HW_VIDIM", "Hollywood video dimming"},
    {0xCD000024, 4, "HW_VISOLID", "Hollywood solid video color"},
    {0xCD000030, 4, "HW_PPCIRQFLAG", "Hollywood PPC IRQ status (W1C)"},
    {0xCD000034, 4, "HW_PPCIRQMASK", "Hollywood PPC IRQ mask"},
    // Trusted / AHBPROT-gated Hollywood ACR registers (0xCD800000 uncached / 0x0D800000 Starlet phys)
    {0xCD800038, 4, "HW_ARMIRQFLAG", "Hollywood ARM IRQ status (W1C)"},
    {0xCD80003C, 4, "HW_ARMIRQMASK", "Hollywood ARM IRQ mask"},
    {0xCD800040, 4, "HW_ARMFIQMASK", "Hollywood ARM FIQ mask"},
    {0xCD800060, 4, "HW_SRNPROT", "SRAM protection and bank swap"},
    {0xCD800064, 4, "HW_AHBPROT", "AHB peripheral access control (0xFFFFFFFF = unlocked)"},
    {0xCD800070, 4, "HW_AIPPROT", "Flipper AIP compatibility protection"},
    {0xCD800074, 4, "HW_AIPIOCTRL", "Flipper AIP IO control"},
    {0xCD8000C0, 4, "HW_GPIOB_OUT", "Broadway GPIO output"},
    {0xCD8000C4, 4, "HW_GPIOB_DIR", "Broadway GPIO direction"},
    {0xCD8000C8, 4, "HW_GPIOB_IN", "Broadway GPIO input"},
    {0xCD8000D0, 4, "HW_GPIOB_INTFLAG", "Broadway GPIO IRQ flag"},
    {0xCD8000D4, 4, "HW_GPIOB_INTMASK", "Broadway GPIO IRQ mask"},
    {0xCD8000DC, 4, "HW_GPIO_ENABLE", "Hollywood GPIO enable"},
    {0xCD8000E0, 4, "HW_GPIO_OUT", "Starlet GPIO output"},
    {0xCD8000E4, 4, "HW_GPIO_DIR", "Starlet GPIO direction"},
    {0xCD8000E8, 4, "HW_GPIO_IN", "Starlet GPIO input"},
    {0xCD8000FC, 4, "HW_GPIO_OWNER", "Hollywood GPIO owner (0=Starlet, 1=Broadway)"},
    {0xCD800180, 4, "HW_COMPAT", "Hollywood compatibility flags"},
    {0xCD800184, 4, "HW_RESET_AHB", "Hollywood AHB reset"},
    {0xCD80018C, 4, "HW_BOOT0", "Hollywood boot0 mapping control"},
    {0xCD800190, 4, "HW_CLOCKS", "Hollywood system clock control"},
    {0xCD800194, 4, "HW_RESETS", "Hollywood active-low resets (b10=DI)"},
    {0xCD800198, 4, "HW_IFPOWER", "Hollywood interface clock gating"},
    {0xCD8001EC, 4, "HW_OTPCMD", "Hollywood OTP command/address"},
    {0xCD8001F0, 4, "HW_OTPDATA", "Hollywood OTP data"},
    {0xCD800214, 4, "HW_VERSION", "Hollywood chip version/revision"},

    // Wii legacy peripheral mirrors (0xCD006000..0xCD006C00, u32)
    {0xCD006000, 4, "WII_DI_SR", "Wii DI status"},
    {0xCD006004, 4, "WII_DI_CVR", "Wii DI cover"},
    {0xCD006008, 4, "WII_DI_CMDBUF0", "Wii DI command 0"},
    {0xCD00600C, 4, "WII_DI_CMDBUF1", "Wii DI command 1"},
    {0xCD006010, 4, "WII_DI_CMDBUF2", "Wii DI command 2"},
    {0xCD006014, 4, "WII_DI_MAR", "Wii DI DMA address (MEM1/MEM2)"},
    {0xCD006018, 4, "WII_DI_LENGTH", "Wii DI DMA length"},
    {0xCD00601C, 4, "WII_DI_CR", "Wii DI control"},
    {0xCD006020, 4, "WII_DI_IMMBUF", "Wii DI immediate buffer"},
    {0xCD006024, 4, "WII_DI_CFG", "Wii DI config"},
    {0xCD006400, 4, "WII_SI_C0_OUTBUF", "Wii SI channel 0 output"},
    {0xCD006430, 4, "WII_SI_POLL", "Wii SI poll"},
    {0xCD006434, 4, "WII_SI_COMCSR", "Wii SI control/status"},
    {0xCD006800, 4, "WII_EXI0_CSR", "Wii EXI0 control/status"},
    {0xCD006C00, 4, "WII_AI_AICR", "Wii AI control"},
    {0xCD006C04, 4, "WII_AI_AIVR", "Wii AI volume"},
    {0xCD006C08, 4, "WII_AI_AISCNT", "Wii AI sample counter"},
    {0xCD006C0C, 4, "WII_AI_AIIT", "Wii AI interrupt timing"},

    // Hollywood AHB hardware engines (0xCD010000..0xCD030000, u32)
    {0xCD010000, 4, "NAND_CTRL", "NAND flash controller control"},
    {0xCD010004, 4, "NAND_CONFIG", "NAND flash config"},
    {0xCD010008, 4, "NAND_ADDR1", "NAND address 1"},
    {0xCD01000C, 4, "NAND_ADDR2", "NAND address 2"},
    {0xCD010010, 4, "NAND_DATABUF", "NAND DMA data buffer"},
    {0xCD010014, 4, "NAND_ECCBUF", "NAND DMA ECC buffer"},
    {0xCD020000, 4, "AES_CTRL", "Hardware AES-128-CBC control"},
    {0xCD020004, 4, "AES_SRC", "AES DMA source address"},
    {0xCD020008, 4, "AES_DEST", "AES DMA destination address"},
    {0xCD02000C, 4, "AES_KEY", "AES key FIFO"},
    {0xCD020010, 4, "AES_IV", "AES IV FIFO"},
    {0xCD030000, 4, "SHA_CTRL", "Hardware SHA-1 control"},
    {0xCD030004, 4, "SHA_SRC", "SHA-1 DMA source address"},

    // Hollywood Memory Controller / MEM2 DDR (0xCD8B4000 — NOT 0xCD0B4000!, u16)
    {0xCD8B420A, 2, "MEM_PROT_DDR", "MEM2 DDR protection enable"},
    {0xCD8B420C, 2, "MEM_PROT_DDR_BASE", "MEM2 DDR protection base (phys >> 16)"},
    {0xCD8B420E, 2, "MEM_PROT_DDR_END", "MEM2 DDR protection end (phys >> 16)"},
    {0xCD8B4228, 2, "MEM_AHMFLUSH", "AHB memory flush request"},
    {0xCD8B422A, 2, "MEM_AHMFLUSH_ACK", "AHB memory flush ack"},
};

const std::vector<MmioReg>& starlet_physical_regs() {
  static const std::vector<MmioReg> table = [] {
    std::vector<MmioReg> out(std::begin(kHollywoodRegs), std::end(kHollywoodRegs));
    for (auto& r : out) {
      r.addr &= 0x0FFFFFFFu;  // 0xCDxxxxxx -> 0x0Dxxxxxx physical Starlet address
    }
    return out;
  }();
  return table;
}

constexpr std::array<OsGlobalSym, 50> kCommonOsGlobals = {{
    {0x80000000, "__OSBootInfo", "DVDDiskID", "Disc ID / OSBootInfo header", false},
    {0x80000020, "OSBootInfo_magic", "uint32_t", "Standard boot magic (0x0D15EA5E)", false},
    {0x80000024, "OSBootInfo_version", "uint32_t", "Apploader version", false},
    {0x80000028, "OSPhysicalMemSize", "uint32_t", "Physical MEM1 size (0x01800000)", false},
    {0x8000002C, "OSConsoleType", "uint32_t", "Console / board revision ID", false},
    {0x80000030, "OSArenaLo", "void*", "Legacy MEM1 ArenaLo", false},
    {0x80000034, "OSArenaHi", "void*", "Legacy MEM1 ArenaHi", false},
    {0x80000038, "OSFSTLocation", "void*", "Loaded FST pointer", false},
    {0x8000003C, "OSFSTMaxLength", "uint32_t", "Loaded FST max length", false},
    {0x80000040, "__DBInterface", "uint32_t", "Debugger present flag (DBInterface.bPresent)", false},
    {0x80000044, "DBExceptionMask", "uint32_t", "Debugger exception mask", false},
    {0x80000048, "DBExceptionDest", "void*", "Debugger exception destination", false},
    {0x8000004C, "DBReturnAddr", "void*", "Debugger return address", false},
    {0x800000C0, "__OSCurrentContextReal", "OSContext*", "Physical pointer to current OSContext", false},
    {0x800000C4, "__OSPrevInterruptMask", "uint32_t", "User interrupt mask", false},
    {0x800000C8, "__OSCurrentInterruptMask", "uint32_t", "OS interrupt mask", false},
    {0x800000CC, "OSTVMode", "uint32_t", "Video mode (0=NTSC, 1=PAL, 2=MPAL, 5=EURGB60)", false},
    {0x800000D0, "OSARAMSize", "uint32_t", "GC ARAM size (0x01000000)", false},
    {0x800000D4, "__OSCurrentContext", "OSContext*", "Virtual pointer to current OSContext", false},
    {0x800000D8, "__OSFPUContext", "OSContext*", "Owner of live FPU registers", false},
    {0x800000DC, "__OSActiveThreadQueue", "OSThreadQueue", "Active OSThread doubly-linked queue", false},
    {0x800000E4, "__OSCurrentThread", "OSThread*", "Currently running OSThread*", false},
    {0x800000E8, "OSDebugMonitorSize", "uint32_t", "Debug monitor size", false},
    {0x800000EC, "OSDebugMonitor", "void*", "Debug monitor address", false},
    {0x800000F0, "OSSimulatedMemSize", "uint32_t", "Simulated MEM1 size", false},
    {0x800000F4, "__OSBI2", "void*", "Pointer to bi2.bin", false},
    {0x800000F8, "OSBusClock", "uint32_t", "Bus clock Hz (162MHz GC / 243MHz Wii)", false},
    {0x800000FC, "OSCoreClock", "uint32_t", "CPU clock Hz (486MHz GC / 729MHz Wii)", false},
    // PPC 750CXe / 750CL Exception Vectors
    {0x80000100, "SystemResetHandler", nullptr, "PPC exception 0x0100", true},
    {0x80000200, "MachineCheckHandler", nullptr, "PPC exception 0x0200", true},
    {0x80000300, "DSIHandler", nullptr, "PPC exception 0x0300", true},
    {0x80000400, "ISIHandler", nullptr, "PPC exception 0x0400", true},
    {0x80000500, "ExternalInterruptHandler", nullptr, "PPC exception 0x0500", true},
    {0x80000600, "AlignmentHandler", nullptr, "PPC exception 0x0600", true},
    {0x80000700, "ProgramExceptionHandler", nullptr, "PPC exception 0x0700", true},
    {0x80000800, "FPUnavailableHandler", nullptr, "PPC exception 0x0800", true},
    {0x80000900, "DecrementerHandler", nullptr, "PPC exception 0x0900", true},
    {0x80000C00, "SystemCallHandler", nullptr, "PPC exception 0x0C00", true},
    {0x80000D00, "TraceHandler", nullptr, "PPC exception 0x0D00", true},
    {0x80000F00, "PerformanceMonitorHandler", nullptr, "PPC 750CL exception 0x0F00 (PerfMon)", true},
    {0x80001300, "IABRHandler", nullptr, "PPC exception 0x1300", true},
    {0x80001400, "SMIHandler", nullptr, "PPC exception 0x1400", true},
    {0x80001700, "ThermalManagementHandler", nullptr, "PPC exception 0x1700", true},
    // OS Low-memory runtime tables (0x80003000..0x800030FF)
    {0x80003000, "__OSExceptionTable", "void*[15]", "15 OS exception handler pointers", false},
    {0x80003040, "__OSInterruptTable", "void*[32]", "32-entry OS interrupt handler table", false},
    {0x800030C0, "__EXIProbeStartTime", "uint32_t[2]", "EXI ch0/ch1 probe timestamps", false},
    {0x800030C8, "__OSModuleList", "OSModuleLink", "Head/tail of linked REL OSModuleInfo list", false},
    {0x800030D0, "__OSStringTable", "void*", "REL module string table pointer", false},
    {0x800030D4, "OSAppLoadSize", "uint32_t", "Apploader size", false},
    {0x800030D8, "__OSStartTime", "int64_t", "Base OSTime (ticks @ bus/4: 40.5MHz GC / 60.75MHz Wii)", false},
}};

constexpr std::array<OsGlobalSym, 29> kWiiOsGlobals = {{
    {0x80003100, "OSMEM1PhysSize", "uint32_t", "Physical MEM1 size (0x01800000)", false},
    {0x80003104, "OSMEM1SimSize", "uint32_t", "Simulated MEM1 size", false},
    {0x80003108, "OSMEM1End", "void*", "End of MEM1 (0x81800000)", false},
    {0x8000310C, "OSMEM1ArenaLo", "void*", "Wii MEM1 ArenaLo", false},
    {0x80003110, "OSMEM1ArenaHi", "void*", "Wii MEM1 ArenaHi", false},
    {0x80003118, "OSMEM2PhysSize", "uint32_t", "Physical MEM2 size (0x04000000)", false},
    {0x8000311C, "OSMEM2SimSize", "uint32_t", "Simulated MEM2 size", false},
    {0x80003120, "OSMEM2End", "void*", "End of usable MEM2 (e.g. 0x93600000)", false},
    {0x80003124, "OSMEM2ArenaLo", "void*", "Wii MEM2 ArenaLo (0x90000800)", false},
    {0x80003128, "OSMEM2ArenaHi", "void*", "Wii MEM2 ArenaHi (0x935E0000)", false},
    {0x80003130, "OSIPCBufferLo", "void*", "IPC shared buffer start", false},
    {0x80003134, "OSIPCBufferHi", "void*", "IPC shared buffer end", false},
    {0x80003138, "OSHollywoodVersion", "uint32_t", "Hollywood chip version", false},
    {0x80003140, "OSIOSVersion", "uint32_t", "Loaded IOS version ((major<<16)|minor)", false},
    {0x80003144, "OSIOSBuildDate", "uint32_t", "IOS build date (0x00MMDDYY)", false},
    {0x80003148, "OSIOSHeapLo", "void*", "IOS heap start", false},
    {0x8000314C, "OSIOSHeapHi", "void*", "IOS heap end", false},
    {0x80003158, "OSGDDRVendorCode", "uint32_t", "GDDR3 vendor code", false},
    {0x8000315C, "OSBootIndicator", "uint8_t", "Boot indicator", false},
    {0x8000315D, "OSEnableLegacyDI", "uint8_t", "Legacy DI enabled flag", false},
    {0x8000315E, "OSDevkitBootVer", "uint16_t", "Devkit boot program version", false},
    {0x80003160, "OSInitSemaphore", "uint32_t", "Init semaphore", false},
    {0x80003164, "OSGCModeFlag", "uint32_t", "GC compatibility mode flag", false},
    {0x80003180, "OSWC24GameID", "char[4]", "WiiConnect24 / running title game ID", false},
    {0x80003184, "OSAppType", "uint8_t", "Application type (0x80=disc, 0x81=channel)", false},
    {0x80003188, "OSMinIOSVersion", "uint32_t", "Minimum required IOS version", false},
    {0x8000318C, "OSTitleLaunchCode", "uint32_t", "Title launch code", false},
    {0x80003190, "OSTitleReturnCode", "uint32_t", "Title return code", false},
    {0x8000319C, "OSDiscLayerFlag", "uint8_t", "Dual-layer disc flag", false},
}};

constexpr std::array<RegionDef, 11> kGcMmioRegions = {{
    {"CP", 0xCC000000, 0x80, false, true, true},
    {"PE", 0xCC001000, 0x40, false, true, true},
    {"VI", 0xCC002000, 0x80, false, true, true},
    {"PI", 0xCC003000, 0x40, false, true, true},
    {"MI", 0xCC004000, 0x80, false, true, true},
    {"DSP", 0xCC005000, 0x40, false, true, true},
    {"DI", 0xCC006000, 0x40, false, true, true},
    {"SI", 0xCC006400, 0x100, false, true, true},
    {"EXI", 0xCC006800, 0x40, false, true, true},
    {"AI", 0xCC006C00, 0x40, false, true, true},
    {"WGPipe", 0xCC008000, 0x20, false, true, true},
}};

constexpr std::array<RegionDef, 21> kWiiMmioRegions = {{
    {"CP", 0xCC000000, 0x80, false, true, true},        {"PE", 0xCC001000, 0x40, false, true, true},
    {"VI", 0xCC002000, 0x80, false, true, true},        {"PI", 0xCC003000, 0x40, false, true, true},
    {"MI", 0xCC004000, 0x80, false, true, true},        {"DSP", 0xCC005000, 0x40, false, true, true},
    {"DI", 0xCC006000, 0x40, false, true, true},        {"SI", 0xCC006400, 0x100, false, true, true},
    {"EXI", 0xCC006800, 0x40, false, true, true},       {"AI", 0xCC006C00, 0x40, false, true, true},
    {"WGPipe", 0xCC008000, 0x20, false, true, true},    {"HOLLYWOOD", 0xCD000000, 0x400, false, true, true},
    {"WII_DI", 0xCD006000, 0x40, false, true, true},    {"WII_SI", 0xCD006400, 0x100, false, true, true},
    {"WII_EXI", 0xCD006800, 0x40, false, true, true},   {"WII_AI", 0xCD006C00, 0x40, false, true, true},
    {"NAND_MMIO", 0xCD010000, 0x40, false, true, true}, {"AES_MMIO", 0xCD020000, 0x40, false, true, true},
    {"SHA_MMIO", 0xCD030000, 0x40, false, true, true},  {"HOLLYWOOD_TRUSTED", 0xCD800000, 0x400, false, true, true},
    {"MEM2_DDR", 0xCD8B4000, 0x400, false, true, true},
}};

}  // namespace

std::span<const MmioReg> flipper_mmio_regs() { return all_flipper_regs(); }
std::span<const MmioReg> hollywood_mmio_regs() { return kHollywoodRegs; }
std::span<const MmioReg> starlet_mmio_regs() { return starlet_physical_regs(); }
std::span<const OsGlobalSym> common_os_globals() { return kCommonOsGlobals; }
std::span<const OsGlobalSym> wii_os_globals() { return kWiiOsGlobals; }
std::span<const RegionDef> gamecube_mmio_regions() { return kGcMmioRegions; }
std::span<const RegionDef> wii_mmio_regions() { return kWiiMmioRegions; }

}  // namespace wii::data
