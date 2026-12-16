#pragma once

#include <cstdint>

namespace wii::ppc {

struct SprInfo {
  uint16_t number;
  const char* name;
  const char* mf_mnemonic;  // Optional extended mfspr mnemonic (e.g. "mflr"), or nullptr
  const char* mt_mnemonic;  // Optional extended mtspr mnemonic (e.g. "mtlr"), or nullptr
  uint32_t bn_reg;          // Mapped BN register ID, or 0 if intrinsic-only
  bool broadway_only;       // True for 750CL-only SPRs (HID4, IBAT4..7, DBAT4..7, TDCL/H)
};

// Look up a Gekko / Broadway (PPC 750CL) SPR by 10-bit SPR number.
const SprInfo* lookup_spr(uint32_t spr);

// Decode the split 10-bit SPR field from an mfspr/mtspr/mftb instruction word.
constexpr uint32_t decode_split_spr(uint32_t word) { return ((word >> 16) & 0x1Fu) | (((word >> 11) & 0x1Fu) << 5); }

// Well-known SPR numbers.
constexpr uint32_t SPR_XER = 1;
constexpr uint32_t SPR_LR = 8;
constexpr uint32_t SPR_CTR = 9;
constexpr uint32_t SPR_DSISR = 18;
constexpr uint32_t SPR_DAR = 19;
constexpr uint32_t SPR_DEC = 22;
constexpr uint32_t SPR_SDR1 = 25;
constexpr uint32_t SPR_SRR0 = 26;
constexpr uint32_t SPR_SRR1 = 27;
constexpr uint32_t SPR_TBL_RO = 268;
constexpr uint32_t SPR_TBU_RO = 269;
constexpr uint32_t SPR_SPRG0 = 272;
constexpr uint32_t SPR_SPRG1 = 273;
constexpr uint32_t SPR_SPRG2 = 274;
constexpr uint32_t SPR_SPRG3 = 275;
constexpr uint32_t SPR_EAR = 282;
constexpr uint32_t SPR_TBL_WO = 284;
constexpr uint32_t SPR_TBU_WO = 285;
constexpr uint32_t SPR_PVR = 287;
constexpr uint32_t SPR_GQR0 = 912;
constexpr uint32_t SPR_GQR7 = 919;
constexpr uint32_t SPR_HID2 = 920;
constexpr uint32_t SPR_WPAR = 921;
constexpr uint32_t SPR_DMA_U = 922;
constexpr uint32_t SPR_DMA_L = 923;
constexpr uint32_t SPR_ECID_U = 924;
constexpr uint32_t SPR_ECID_M = 925;
constexpr uint32_t SPR_ECID_L = 926;
constexpr uint32_t SPR_HID0 = 1008;
constexpr uint32_t SPR_HID1 = 1009;
constexpr uint32_t SPR_IABR = 1010;
constexpr uint32_t SPR_HID4 = 1011;
constexpr uint32_t SPR_TDCL = 1012;
constexpr uint32_t SPR_DABR = 1013;
constexpr uint32_t SPR_L2CR = 1017;
constexpr uint32_t SPR_TDCH = 1018;
constexpr uint32_t SPR_ICTC = 1019;
constexpr uint32_t SPR_THRM1 = 1020;
constexpr uint32_t SPR_THRM2 = 1021;
constexpr uint32_t SPR_THRM3 = 1022;

}  // namespace wii::ppc
