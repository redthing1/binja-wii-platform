#include "ppc/reloc.hpp"

#include <cstdint>

#include "util.hpp"

namespace wii::ppc {

using namespace BinaryNinja;

namespace {

enum ElfPpcReloc : uint64_t {
  R_PPC_NONE = 0,
  R_PPC_ADDR32 = 1,
  R_PPC_ADDR24 = 2,
  R_PPC_ADDR16 = 3,
  R_PPC_ADDR16_LO = 4,
  R_PPC_ADDR16_HI = 5,
  R_PPC_ADDR16_HA = 6,
  R_PPC_ADDR14 = 7,
  R_PPC_ADDR14_BRTAKEN = 8,
  R_PPC_ADDR14_BRNTAKEN = 9,
  R_PPC_REL24 = 10,
  R_PPC_REL14 = 11,
  R_PPC_REL14_BRTAKEN = 12,
  R_PPC_REL14_BRNTAKEN = 13,
  R_PPC_LOCAL24PC = 23,
  R_PPC_UADDR32 = 24,
  R_PPC_UADDR16 = 25,
  R_PPC_REL32 = 26,
  R_PPC_SDAREL16 = 32,
  R_PPC_EMB_SDA2REL = 108,
  R_PPC_EMB_SDA21 = 109,
  R_PPC_REL16 = 249,
  R_PPC_REL16_LO = 250,
  R_PPC_REL16_HI = 251,
  R_PPC_REL16_HA = 252,
};

uint64_t resolve_sda_base(BinaryView* view, bool is_sda2) {
  if (!view) return 0;
  const char* meta_key = is_sda2 ? "wii.sda2_base" : "wii.sda_base";
  if (auto v = query_u64_metadata(view, meta_key); v && *v != 0) {
    return *v;
  }
  const char* sym_name = is_sda2 ? "_SDA2_BASE_" : "_SDA_BASE_";
  for (const auto& sym : view->GetSymbolsByName(sym_name)) {
    if (sym && sym->GetAddress() != 0) {
      return sym->GetAddress();
    }
  }
  const char* sec_name = is_sda2 ? ".sdata2" : ".sdata";
  if (auto sec = view->GetSectionByName(sec_name)) {
    return sec->GetStart() + 0x8000u;
  }
  const char* bss_name = is_sda2 ? ".sbss2" : ".sbss";
  if (auto sec = view->GetSectionByName(bss_name)) {
    return sec->GetStart() + 0x8000u;
  }
  return 0;
}

}  // namespace

bool GekkoElfRelocationHandler::GetRelocationInfo(Ref<BinaryView> /*view*/, Ref<Architecture> /*arch*/,
                                                  std::vector<BNRelocationInfo>& result) {
  for (auto& reloc : result) {
    reloc.type = StandardRelocationType;
    reloc.pcRelative = false;
    reloc.baseRelative = false;
    reloc.hasSign = false;
    reloc.implicitAddend = false;
    switch (reloc.nativeType) {
      case R_PPC_NONE:
        reloc.type = IgnoredRelocation;
        reloc.size = 0;
        break;
      case R_PPC_ADDR32:
      case R_PPC_UADDR32:
        reloc.size = 4;
        reloc.dataRelocation = true;
        break;
      case R_PPC_REL32:
        reloc.size = 4;
        reloc.pcRelative = true;
        break;
      case R_PPC_REL16:
      case R_PPC_REL16_LO:
      case R_PPC_REL16_HI:
      case R_PPC_REL16_HA:
        reloc.size = 2;
        reloc.pcRelative = true;
        break;
      case R_PPC_ADDR16:
      case R_PPC_ADDR16_LO:
      case R_PPC_ADDR16_HI:
      case R_PPC_ADDR16_HA:
      case R_PPC_UADDR16:
      case R_PPC_SDAREL16:
      case R_PPC_EMB_SDA2REL:
        reloc.size = 2;
        break;
      case R_PPC_ADDR24:
      case R_PPC_ADDR14:
      case R_PPC_ADDR14_BRTAKEN:
      case R_PPC_ADDR14_BRNTAKEN:
      case R_PPC_EMB_SDA21:
        reloc.size = 4;
        break;
      case R_PPC_REL24:
      case R_PPC_LOCAL24PC:
      case R_PPC_REL14:
      case R_PPC_REL14_BRTAKEN:
      case R_PPC_REL14_BRNTAKEN:
        reloc.size = 4;
        reloc.pcRelative = true;
        break;
      default:
        reloc.type = UnhandledRelocation;
        break;
    }
  }
  return true;
}

bool GekkoElfRelocationHandler::ApplyRelocation(Ref<BinaryView> view, Ref<Architecture> /*arch*/, Ref<Relocation> reloc,
                                                uint8_t* dest, size_t len) {
  const auto info = reloc->GetInfo();
  const uint64_t addr = reloc->GetAddress();
  const uint64_t target = reloc->GetTarget();
  const uint64_t val = static_cast<uint64_t>(static_cast<int64_t>(target) + info.addend);

  switch (info.nativeType) {
    case R_PPC_NONE:
      return true;
    case R_PPC_ADDR32:
    case R_PPC_UADDR32:
      if (len < 4) return false;
      wr_u32_be(dest, static_cast<uint32_t>(val));
      return true;
    case R_PPC_REL32:
      if (len < 4) return false;
      wr_u32_be(dest, static_cast<uint32_t>(val - addr));
      return true;
    case R_PPC_ADDR16:
    case R_PPC_ADDR16_LO:
    case R_PPC_UADDR16:
      if (len < 2) return false;
      wr_u16_be(dest, static_cast<uint16_t>(val & 0xFFFFu));
      return true;
    case R_PPC_ADDR16_HI:
      if (len < 2) return false;
      wr_u16_be(dest, static_cast<uint16_t>((val >> 16) & 0xFFFFu));
      return true;
    case R_PPC_ADDR16_HA:
      // Fixed: proper PPC HA adjustment (+ 0x8000 for signed low-16 carry!).
      if (len < 2) return false;
      wr_u16_be(dest, static_cast<uint16_t>(((val + 0x8000u) >> 16) & 0xFFFFu));
      return true;
    case R_PPC_REL16:
    case R_PPC_REL16_LO: {
      if (len < 2) return false;
      const uint32_t d = static_cast<uint32_t>(val - addr);
      wr_u16_be(dest, static_cast<uint16_t>(d & 0xFFFFu));
      return true;
    }
    case R_PPC_REL16_HI: {
      if (len < 2) return false;
      const uint32_t d = static_cast<uint32_t>(val - addr);
      wr_u16_be(dest, static_cast<uint16_t>((d >> 16) & 0xFFFFu));
      return true;
    }
    case R_PPC_REL16_HA: {
      if (len < 2) return false;
      const uint32_t d = static_cast<uint32_t>(val - addr);
      wr_u16_be(dest, static_cast<uint16_t>(((d + 0x8000u) >> 16) & 0xFFFFu));
      return true;
    }
    case R_PPC_ADDR24: {
      if (len < 4) return false;
      uint32_t insn = rd_u32_be(dest);
      insn = (insn & ~0x03FFFFFCu) | (static_cast<uint32_t>(val) & 0x03FFFFFCu);
      wr_u32_be(dest, insn);
      return true;
    }
    case R_PPC_REL24:
    case R_PPC_LOCAL24PC: {
      if (len < 4) return false;
      const int64_t delta = static_cast<int64_t>(val) - static_cast<int64_t>(addr);
      uint32_t insn = rd_u32_be(dest);
      insn = (insn & ~0x03FFFFFCu) | (static_cast<uint32_t>(delta) & 0x03FFFFFCu);
      wr_u32_be(dest, insn);
      return true;
    }
    case R_PPC_ADDR14:
    case R_PPC_ADDR14_BRTAKEN:
    case R_PPC_ADDR14_BRNTAKEN: {
      if (len < 4) return false;
      uint32_t insn = rd_u32_be(dest);
      insn = (insn & ~0x0000FFFCu) | (static_cast<uint32_t>(val) & 0x0000FFFCu);
      if (info.nativeType == R_PPC_ADDR14_BRTAKEN || info.nativeType == R_PPC_ADDR14_BRNTAKEN) {
        const bool neg = (static_cast<int16_t>(val & 0xFFFCu) < 0);
        const bool want_taken = (info.nativeType == R_PPC_ADDR14_BRTAKEN);
        if (want_taken != neg) {
          insn |= 0x00200000u;
        } else {
          insn &= ~0x00200000u;
        }
      }
      wr_u32_be(dest, insn);
      return true;
    }
    case R_PPC_REL14:
    case R_PPC_REL14_BRTAKEN:
    case R_PPC_REL14_BRNTAKEN: {
      if (len < 4) return false;
      const int64_t delta = static_cast<int64_t>(val) - static_cast<int64_t>(addr);
      uint32_t insn = rd_u32_be(dest);
      insn = (insn & ~0x0000FFFCu) | (static_cast<uint32_t>(delta) & 0x0000FFFCu);
      if (info.nativeType == R_PPC_REL14_BRTAKEN || info.nativeType == R_PPC_REL14_BRNTAKEN) {
        const bool neg = (delta < 0);
        const bool want_taken = (info.nativeType == R_PPC_REL14_BRTAKEN);
        if (want_taken != neg) {
          insn |= 0x00200000u;
        } else {
          insn &= ~0x00200000u;
        }
      }
      wr_u32_be(dest, insn);
      return true;
    }
    case R_PPC_SDAREL16: {
      if (len < 2) return false;
      const uint64_t sda = resolve_sda_base(view, false);
      if (sda == 0) return false;
      wr_u16_be(dest, static_cast<uint16_t>((val - sda) & 0xFFFFu));
      return true;
    }
    case R_PPC_EMB_SDA2REL: {
      if (len < 2) return false;
      const uint64_t sda2 = resolve_sda_base(view, true);
      if (sda2 == 0) return false;
      wr_u16_be(dest, static_cast<uint16_t>((val - sda2) & 0xFFFFu));
      return true;
    }
    case R_PPC_EMB_SDA21: {
      if (len < 4) return false;
      const uint64_t sda = resolve_sda_base(view, false);
      const uint64_t sda2 = resolve_sda_base(view, true);
      auto in_simm16 = [](uint64_t v, uint64_t b) {
        const int64_t d = static_cast<int64_t>(v) - static_cast<int64_t>(b);
        return b != 0 && d >= -0x8000 && d <= 0x7FFF;
      };
      // Prefer the section owning the target symbol (.sdata2/.sbss2 -> r2, .sdata/.sbss -> r13).
      bool prefer_sda2 = false;
      if (view) {
        for (const auto& sec : view->GetSectionsAt(val)) {
          const std::string& sn = sec->GetName();
          if (sn == ".sdata2" || sn == ".sbss2") {
            prefer_sda2 = true;
            break;
          }
          if (sn == ".sdata" || sn == ".sbss") {
            prefer_sda2 = false;
            break;
          }
        }
      }
      uint32_t reg = 0;
      uint64_t base = 0;
      if (prefer_sda2 && in_simm16(val, sda2)) {
        reg = 2;
        base = sda2;
      } else if (!prefer_sda2 && in_simm16(val, sda)) {
        reg = 13;
        base = sda;
      } else if (in_simm16(val, sda)) {
        reg = 13;
        base = sda;
      } else if (in_simm16(val, sda2)) {
        reg = 2;
        base = sda2;
      } else {
        return false;
      }
      uint32_t insn = rd_u32_be(dest);
      insn = (insn & ~0x001FFFFFu) | ((reg & 0x1Fu) << 16) | (static_cast<uint32_t>(val - base) & 0xFFFFu);
      wr_u32_be(dest, insn);
      return true;
    }
    default:
      return false;
  }
}

size_t GekkoElfRelocationHandler::GetOperandForExternalRelocation(const uint8_t* /*data*/, uint64_t /*addr*/,
                                                                  size_t /*length*/, Ref<LowLevelILFunction> /*il*/,
                                                                  Ref<Relocation> relocation) {
  const auto info = relocation->GetInfo();
  switch (info.nativeType) {
    case R_PPC_ADDR16_HA:
    case R_PPC_ADDR16_HI:
    case R_PPC_REL16_HA:
    case R_PPC_REL16_HI:
      return BN_NOCOERCE_EXTERN_PTR;
    default:
      return BN_AUTOCOERCE_EXTERN_PTR;
  }
}

void register_gekko_relocation_handler(Architecture* arch) {
  Ref<RelocationHandler> handler = new GekkoElfRelocationHandler();
  arch->RegisterRelocationHandler("ELF", handler);
}

}  // namespace wii::ppc
