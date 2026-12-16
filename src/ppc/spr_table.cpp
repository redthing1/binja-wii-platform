#include "ppc/spr_table.hpp"

#include <algorithm>
#include <array>

#include "ppc/registers.hpp"

namespace wii::ppc {

namespace {

// Sorted by SPR number for binary search.
constexpr std::array<SprInfo, 69> kSprTable = {{
    {1, "xer", "mfxer", "mtxer", REG_XER, false},
    {8, "lr", "mflr", "mtlr", REG_LR, false},
    {9, "ctr", "mfctr", "mtctr", REG_CTR, false},
    {18, "dsisr", "mfdsisr", "mtdsisr", 0, false},
    {19, "dar", "mfdar", "mtdar", 0, false},
    {22, "dec", "mfdec", "mtdec", 0, false},
    {25, "sdr1", "mfsdr1", "mtsdr1", 0, false},
    {26, "srr0", "mfsrr0", "mtsrr0", REG_SRR0, false},
    {27, "srr1", "mfsrr1", "mtsrr1", REG_SRR1, false},
    {272, "sprg0", "mfsprg0", "mtsprg0", 0, false},
    {273, "sprg1", "mfsprg1", "mtsprg1", 0, false},
    {274, "sprg2", "mfsprg2", "mtsprg2", 0, false},
    {275, "sprg3", "mfsprg3", "mtsprg3", 0, false},
    {282, "ear", "mfear", "mtear", 0, false},
    {284, "tbl", nullptr, "mttbl", 0, false},
    {285, "tbu", nullptr, "mttbu", 0, false},
    {287, "pvr", "mfpvr", nullptr, 0, false},
    {528, "ibat0u", nullptr, nullptr, 0, false},
    {529, "ibat0l", nullptr, nullptr, 0, false},
    {530, "ibat1u", nullptr, nullptr, 0, false},
    {531, "ibat1l", nullptr, nullptr, 0, false},
    {532, "ibat2u", nullptr, nullptr, 0, false},
    {533, "ibat2l", nullptr, nullptr, 0, false},
    {534, "ibat3u", nullptr, nullptr, 0, false},
    {535, "ibat3l", nullptr, nullptr, 0, false},
    {536, "dbat0u", nullptr, nullptr, 0, false},
    {537, "dbat0l", nullptr, nullptr, 0, false},
    {538, "dbat1u", nullptr, nullptr, 0, false},
    {539, "dbat1l", nullptr, nullptr, 0, false},
    {540, "dbat2u", nullptr, nullptr, 0, false},
    {541, "dbat2l", nullptr, nullptr, 0, false},
    {542, "dbat3u", nullptr, nullptr, 0, false},
    {543, "dbat3l", nullptr, nullptr, 0, false},
    {560, "ibat4u", nullptr, nullptr, 0, true},
    {561, "ibat4l", nullptr, nullptr, 0, true},
    {562, "ibat5u", nullptr, nullptr, 0, true},
    {563, "ibat5l", nullptr, nullptr, 0, true},
    {564, "ibat6u", nullptr, nullptr, 0, true},
    {565, "ibat6l", nullptr, nullptr, 0, true},
    {566, "ibat7u", nullptr, nullptr, 0, true},
    {567, "ibat7l", nullptr, nullptr, 0, true},
    {568, "dbat4u", nullptr, nullptr, 0, true},
    {569, "dbat4l", nullptr, nullptr, 0, true},
    {570, "dbat5u", nullptr, nullptr, 0, true},
    {571, "dbat5l", nullptr, nullptr, 0, true},
    {572, "dbat6u", nullptr, nullptr, 0, true},
    {573, "dbat6l", nullptr, nullptr, 0, true},
    {574, "dbat7u", nullptr, nullptr, 0, true},
    {575, "dbat7l", nullptr, nullptr, 0, true},
    {912, "gqr0", nullptr, nullptr, REG_GQR0, false},
    {913, "gqr1", nullptr, nullptr, REG_GQR1, false},
    {914, "gqr2", nullptr, nullptr, REG_GQR2, false},
    {915, "gqr3", nullptr, nullptr, REG_GQR3, false},
    {916, "gqr4", nullptr, nullptr, REG_GQR4, false},
    {917, "gqr5", nullptr, nullptr, REG_GQR5, false},
    {918, "gqr6", nullptr, nullptr, REG_GQR6, false},
    {919, "gqr7", nullptr, nullptr, REG_GQR7, false},
    {920, "hid2", nullptr, nullptr, REG_HID2, false},
    {921, "wpar", nullptr, nullptr, REG_WPAR, false},
    {922, "dma_u", nullptr, nullptr, REG_DMA_U, false},
    {923, "dma_l", nullptr, nullptr, REG_DMA_L, false},
    {924, "ecid_u", nullptr, nullptr, 0, false},
    {925, "ecid_m", nullptr, nullptr, 0, false},
    {926, "ecid_l", nullptr, nullptr, 0, false},
    {936, "ummcr0", nullptr, nullptr, 0, false},
    {937, "upmc1", nullptr, nullptr, 0, false},
    {938, "upmc2", nullptr, nullptr, 0, false},
    {939, "usia", nullptr, nullptr, 0, false},
    {940, "ummcr1", nullptr, nullptr, 0, false},
}};

// Secondary tail for remaining 750CL SPRs (941..1022).
constexpr std::array<SprInfo, 18> kSprTableHigh = {{
    {941, "upmc3", nullptr, nullptr, 0, false},
    {942, "upmc4", nullptr, nullptr, 0, false},
    {952, "mmcr0", nullptr, nullptr, 0, false},
    {953, "pmc1", nullptr, nullptr, 0, false},
    {954, "pmc2", nullptr, nullptr, 0, false},
    {955, "sia", nullptr, nullptr, 0, false},
    {956, "mmcr1", nullptr, nullptr, 0, false},
    {957, "pmc3", nullptr, nullptr, 0, false},
    {958, "pmc4", nullptr, nullptr, 0, false},
    {1008, "hid0", nullptr, nullptr, REG_HID0, false},
    {1009, "hid1", nullptr, nullptr, 0, false},
    {1010, "iabr", nullptr, nullptr, 0, false},
    {1011, "hid4", nullptr, nullptr, REG_HID4, true},
    {1012, "tdcl", nullptr, nullptr, 0, true},
    {1013, "dabr", nullptr, nullptr, 0, false},
    {1017, "l2cr", nullptr, nullptr, 0, false},
    {1018, "tdch", nullptr, nullptr, 0, true},
    {1019, "ictc", nullptr, nullptr, 0, false},
}};

constexpr std::array<SprInfo, 3> kSprTableThermal = {{
    {1020, "thrm1", nullptr, nullptr, 0, false},
    {1021, "thrm2", nullptr, nullptr, 0, false},
    {1022, "thrm3", nullptr, nullptr, 0, false},
}};

template <size_t N>
const SprInfo* bsearch_spr(const std::array<SprInfo, N>& tbl, uint32_t spr) {
  auto it = std::lower_bound(tbl.begin(), tbl.end(), spr, [](const SprInfo& e, uint32_t v) { return e.number < v; });
  if (it != tbl.end() && it->number == spr) {
    return &(*it);
  }
  return nullptr;
}

}  // namespace

const SprInfo* lookup_spr(uint32_t spr) {
  if (spr <= 940) {
    return bsearch_spr(kSprTable, spr);
  }
  if (spr <= 1019) {
    return bsearch_spr(kSprTableHigh, spr);
  }
  return bsearch_spr(kSprTableThermal, spr);
}

}  // namespace wii::ppc
