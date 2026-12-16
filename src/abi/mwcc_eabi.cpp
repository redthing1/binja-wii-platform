#include "abi/mwcc_eabi.hpp"

#include <array>
#include <cstdint>

#include "ppc/registers.hpp"
#include "util.hpp"

namespace wii::abi {

using namespace BinaryNinja;
using namespace wii::ppc;

namespace {

Ref<Type> resolve_type(BinaryView* view, Ref<Type> type) {
  for (int depth = 0; depth < 16 && type && type->GetClass() == NamedTypeReferenceClass; ++depth) {
    if (!view) {
      break;
    }
    auto ntr = type->GetNamedTypeReference();
    if (!ntr) {
      break;
    }
    auto resolved = view->GetTypeByRef(ntr);
    if (!resolved || resolved == type) {
      break;
    }
    type = resolved;
  }
  return type;
}

bool is_aggregate_type(Type* t) {
  if (!t) return false;
  if (t->GetClass() == StructureTypeClass || t->GetClass() == ArrayTypeClass) {
    return true;
  }
  if (t->GetClass() == NamedTypeReferenceClass) {
    if (auto ntr = t->GetNamedTypeReference()) {
      const auto cls = ntr->GetTypeReferenceClass();
      return cls == StructNamedTypeClass || cls == ClassNamedTypeClass || cls == UnionNamedTypeClass;
    }
  }
  return false;
}

int64_t align_up(int64_t v, int64_t align) {
  if (align <= 1) return v;
  const int64_t rem = v % align;
  return rem == 0 ? v : v + (align - rem);
}

constexpr std::array<uint32_t, 8> kIntArgRegs = {
    REG_R3, REG_R4, REG_R5, REG_R6, REG_R7, REG_R8, REG_R9, REG_R10,
};

constexpr std::array<uint32_t, 8> kFloatArgRegs = {
    REG_F0 + 1, REG_F0 + 2, REG_F0 + 3, REG_F0 + 4, REG_F0 + 5, REG_F0 + 6, REG_F0 + 7, REG_F0 + 8,
};

}  // namespace

MwccEabiCallingConvention::MwccEabiCallingConvention(Architecture* arch) : CallingConvention(arch, kMwccEabiName) {}

std::vector<uint32_t> MwccEabiCallingConvention::GetCallerSavedRegisters() {
  std::vector<uint32_t> regs = {REG_R0, REG_LR, REG_CTR, REG_XER};
  for (uint32_t r = REG_R3; r <= REG_R12; ++r) regs.push_back(r);
  for (uint32_t i = 0; i <= 13; ++i) {
    regs.push_back(REG_F0 + i);
    regs.push_back(REG_F0_PS1 + i);
  }
  return regs;
}

std::vector<uint32_t> MwccEabiCallingConvention::GetCalleeSavedRegisters() {
  std::vector<uint32_t> regs = {REG_R1, REG_R2, REG_R13, REG_GQR0};
  for (uint32_t r = REG_R14; r <= REG_R31; ++r) regs.push_back(r);
  for (uint32_t i = 14; i <= 31; ++i) {
    regs.push_back(REG_F0 + i);
    regs.push_back(REG_F0_PS1 + i);
  }
  return regs;
}

std::vector<uint32_t> MwccEabiCallingConvention::GetIntegerArgumentRegisters() {
  return {kIntArgRegs.begin(), kIntArgRegs.end()};
}

std::vector<uint32_t> MwccEabiCallingConvention::GetFloatArgumentRegisters() {
  return {kFloatArgRegs.begin(), kFloatArgRegs.end()};
}

// Primary 32-bit return register is r3; GetReturnValueLocation handles exact Big-Endian
// 64-bit r3(high):r4(low) ordering while r4 stays registered as the secondary return reg.
uint32_t MwccEabiCallingConvention::GetIntegerReturnValueRegister() { return REG_R3; }
uint32_t MwccEabiCallingConvention::GetHighIntegerReturnValueRegister() { return REG_R4; }
uint32_t MwccEabiCallingConvention::GetFloatReturnValueRegister() { return REG_F0 + 1; }

std::vector<uint32_t> MwccEabiCallingConvention::GetGlobalPointerRegisters() {
  // BN 6.0 natively supports multiple global pointers: r2 (_SDA2_BASE_) and r13 (_SDA_BASE_).
  return {REG_R2, REG_R13};
}

std::vector<uint32_t> MwccEabiCallingConvention::GetImplicitlyDefinedRegisters() {
  return {
      REG_R2, REG_R13, REG_GQR0, REG_GQR1, REG_GQR2, REG_GQR3, REG_GQR4, REG_GQR5, REG_GQR6, REG_GQR7, REG_HID2,
  };
}

RegisterValue MwccEabiCallingConvention::GetIncomingRegisterValue(uint32_t reg, Function* func) {
  RegisterValue rv{};
  if (reg >= REG_GQR0 && reg <= REG_GQR7) {
    const uint32_t idx = reg - REG_GQR0;
    if (func && func->GetView()) {
      if (auto val = query_u64_metadata(func->GetView(), "wii.gqr." + std::to_string(idx))) {
        if (*val == 0xFFFFFFFFULL) {
          return rv;  // Conflict sentinel: do not assume constant even for GQR0.
        }
        rv.state = ConstantValue;
        rv.value = static_cast<int64_t>(*val);
        return rv;
      }
    }
    if (reg == REG_GQR0) {
      // Universal GC/Wii ABI invariant: GQR0 == 0 (IEEE float32, scale 0) unless overridden.
      rv.state = ConstantValue;
      rv.value = 0;
    }
    return rv;
  }

  if (!func || !func->GetView()) {
    return rv;
  }
  auto view = func->GetView();

  // Respect user-defined global pointer overrides first.
  if (reg == REG_R2 || reg == REG_R13) {
    if (view->UserGlobalPointerValuesSet()) {
      for (const auto& [gp_reg, gp_val] : view->GetUserGlobalPointerValues()) {
        if (gp_reg == reg) {
          return gp_val.GetValue();
        }
      }
    }
    const std::string key = (reg == REG_R2) ? "wii.sda2_base" : "wii.sda_base";
    if (auto addr = query_u64_metadata(view, key); addr && *addr != 0) {
      rv.state = ConstantPointerValue;
      rv.value = static_cast<int64_t>(*addr);
      return rv;
    }
  }

  return rv;
}

bool MwccEabiCallingConvention::IsReturnTypeRegisterCompatible(BinaryView* view, Type* type) {
  auto t = resolve_type(view, type);
  if (!t || t->IsVoid()) {
    return true;
  }
  if (is_aggregate_type(t)) {
    return false;
  }
  return t->GetWidth() <= 8;
}

Variable MwccEabiCallingConvention::GetIndirectReturnValueLocation() {
  return Variable(RegisterVariableSourceType, 0, REG_R3);
}

std::optional<Variable> MwccEabiCallingConvention::GetReturnedIndirectReturnValuePointer() {
  return Variable(RegisterVariableSourceType, 0, REG_R3);
}

ValueLocation MwccEabiCallingConvention::GetReturnValueLocation(BinaryView* view, const ReturnValue& returnValue) {
  if (!returnValue.defaultLocation) {
    return returnValue.location.GetValue();
  }
  Ref<Type> type = resolve_type(view, returnValue.type.GetValue());
  if (!type || type->IsVoid()) {
    return ValueLocation();
  }
  if (!IsReturnTypeRegisterCompatible(view, type)) {
    return ValueLocation({ValueLocationComponent(GetIndirectReturnValueLocation())}, true,
                         GetReturnedIndirectReturnValuePointer());
  }
  if (type->IsFloat() && (type->GetWidth() == 4 || type->GetWidth() == 8)) {
    // Leave .size unset on single-component locations for BN heuristic matching!
    return ValueLocation(Variable(RegisterVariableSourceType, 0, REG_F0 + 1));
  }
  const size_t width = type->GetWidth();
  if (width <= 4) {
    return ValueLocation(Variable(RegisterVariableSourceType, 0, REG_R3));
  }
  if (width <= 8) {
    // PPC32 Big-Endian 64-bit integer: r3 = HIGH (bits 32..63), r4 = LOW (bits 0..31) -> "r3:r4".
    return ValueLocation({
        ValueLocationComponent(Variable(RegisterVariableSourceType, 0, REG_R4), 0, 4),
        ValueLocationComponent(Variable(RegisterVariableSourceType, 0, REG_R3), 4, 4),
    });
  }
  return ValueLocation({ValueLocationComponent(GetIndirectReturnValueLocation())}, true,
                       GetReturnedIndirectReturnValuePointer());
}

bool MwccEabiCallingConvention::IsArgumentTypeRegisterCompatible(BinaryView* view, Type* type) {
  auto t = resolve_type(view, type);
  if (!t) return true;
  if (is_aggregate_type(t)) {
    return false;
  }
  return t->GetWidth() <= 8;
}

bool MwccEabiCallingConvention::IsNonRegisterArgumentIndirect(BinaryView* view, Type* type) {
  auto t = resolve_type(view, type);
  if (!t) return false;
  return is_aggregate_type(t) || t->GetWidth() > 8;
}

std::vector<ValueLocation> MwccEabiCallingConvention::GetParameterLocations(
    BinaryView* view, const std::optional<ValueLocation>& returnValue, const std::vector<FunctionParameter>& params,
    const std::optional<std::set<uint32_t>>& permittedRegs) {
  std::vector<ValueLocation> out;
  out.reserve(params.size());

  auto reg_ok = [&](uint32_t r) { return !permittedRegs.has_value() || permittedRegs->count(r) != 0; };

  size_t ic = 0;  // Next GPR index in kIntArgRegs (0..7)
  size_t fc = 0;  // Next FPR index in kFloatArgRegs (0..7)
  // PPC EABI: SP+0 = caller backchain, SP+4 = caller LR save; stack overflow args begin at SP+8!
  int64_t stack_off = 8;

  if (returnValue.has_value() && returnValue->indirect) {
    const bool uses_r3 = returnValue->components.empty() ||
                         (returnValue->components[0].variable.type == RegisterVariableSourceType &&
                          static_cast<uint32_t>(returnValue->components[0].variable.storage) == REG_R3);
    if (uses_r3) {
      ic = 1;  // Hidden sret pointer occupies r3.
    }
  }

  for (const auto& param : params) {
    if (param.locationSource == CustomLocationSource) {
      out.push_back(param.location);
      Ref<Type> custom_t = resolve_type(view, param.type.GetValue());
      const size_t fallback_sz =
          (!param.location.indirect && param.location.components.size() == 1 && custom_t && custom_t->GetWidth() > 0)
              ? custom_t->GetWidth()
              : 4u;
      for (const auto& comp : param.location.components) {
        if (comp.variable.type == RegisterVariableSourceType) {
          const uint32_t r = static_cast<uint32_t>(comp.variable.storage);
          for (size_t i = 0; i < kIntArgRegs.size(); ++i) {
            if (kIntArgRegs[i] == r && ic <= i) ic = i + 1;
          }
          for (size_t i = 0; i < kFloatArgRegs.size(); ++i) {
            if (kFloatArgRegs[i] == r && fc <= i) fc = i + 1;
          }
        } else if (comp.variable.type == StackVariableSourceType) {
          const int64_t comp_sz = static_cast<int64_t>(comp.size.value_or(fallback_sz));
          const int64_t end = align_up(comp.variable.storage + comp_sz, 4);
          if (end > stack_off) stack_off = end;
        }
      }
      continue;
    }

    Ref<Type> t = resolve_type(view, param.type.GetValue());
    const size_t width = t ? t->GetWidth() : 4;
    const bool is_float = t && t->IsFloat() && (width == 4 || width == 8);
    bool is_indirect = t && (is_aggregate_type(t) || width > 8);
    if (param.locationSource == PassByReferenceLocationSource) {
      is_indirect = true;
    } else if (param.locationSource == PassByValueLocationSource) {
      is_indirect = false;
    }

    if (is_indirect) {
      // PPC EABI passes aggregates and >8-byte values by hidden pointer in next GPR or 4-byte stack slot.
      while (ic < kIntArgRegs.size() && !reg_ok(kIntArgRegs[ic])) ++ic;
      if (ic < kIntArgRegs.size()) {
        out.emplace_back(std::vector<ValueLocationComponent>{ValueLocationComponent(
                             Variable(RegisterVariableSourceType, 0, kIntArgRegs[ic++]))},
                         /*indirect=*/true);
      } else {
        stack_off = align_up(stack_off, 4);
        out.emplace_back(std::vector<ValueLocationComponent>{ValueLocationComponent(
                             Variable(StackVariableSourceType, 0, stack_off))},
                         /*indirect=*/true);
        stack_off += 4;
      }
      continue;
    }

    if (is_float) {
      while (fc < kFloatArgRegs.size() && !reg_ok(kFloatArgRegs[fc])) ++fc;
      if (fc < kFloatArgRegs.size()) {
        out.emplace_back(Variable(RegisterVariableSourceType, 0, kFloatArgRegs[fc++]));
      } else {
        const int64_t align = (width >= 8) ? 8 : 4;
        stack_off = align_up(stack_off, align);
        out.emplace_back(Variable(StackVariableSourceType, 0, stack_off));
        stack_off += static_cast<int64_t>(width);
      }
      continue;
    }

    if (width > 4 && width <= 8) {
      // 64-bit integer: odd-even GPR pair (r3:r4, r5:r6, r7:r8, r9:r10 -> even ic index!).
      if (ic & 1u) ++ic;
      while (ic + 1 < kIntArgRegs.size() && (!reg_ok(kIntArgRegs[ic]) || !reg_ok(kIntArgRegs[ic + 1]))) {
        ic += 2;
      }
      if (ic + 1 < kIntArgRegs.size()) {
        const uint32_t hi_reg = kIntArgRegs[ic];
        const uint32_t lo_reg = kIntArgRegs[ic + 1];
        ic += 2;
        out.emplace_back(std::vector<ValueLocationComponent>{
            ValueLocationComponent(Variable(RegisterVariableSourceType, 0, lo_reg), 0, 4),
            ValueLocationComponent(Variable(RegisterVariableSourceType, 0, hi_reg), 4, 4),
        });
      } else {
        ic = kIntArgRegs.size();  // EABI: no backfill of remaining odd slot once 64-bit spills.
        stack_off = align_up(stack_off, 8);
        out.emplace_back(Variable(StackVariableSourceType, 0, stack_off));
        stack_off += 8;
      }
      continue;
    }

    if (width > 8) {
      // Explicit PassByValueLocationSource for >8-byte types: allocate full aligned stack slot.
      const int64_t align = (t && t->GetAlignment() >= 8) ? 8 : 4;
      stack_off = align_up(stack_off, align);
      out.emplace_back(Variable(StackVariableSourceType, 0, stack_off));
      stack_off += align_up(static_cast<int64_t>(width), 4);
      continue;
    }

    // Standard <= 4-byte integer / pointer argument (Big-Endian sub-word stack args are right-justified).
    while (ic < kIntArgRegs.size() && !reg_ok(kIntArgRegs[ic])) ++ic;
    if (ic < kIntArgRegs.size()) {
      out.emplace_back(Variable(RegisterVariableSourceType, 0, kIntArgRegs[ic++]));
    } else {
      stack_off = align_up(stack_off, 4);
      const int64_t slot_off = (width > 0 && width < 4) ? (stack_off + static_cast<int64_t>(4 - width)) : stack_off;
      out.emplace_back(Variable(StackVariableSourceType, 0, slot_off));
      stack_off += 4;
    }
  }

  return out;
}

Ref<MwccEabiCallingConvention> register_mwcc_eabi(Architecture* arch) {
  Ref<MwccEabiCallingConvention> cc = new MwccEabiCallingConvention(arch);
  arch->RegisterCallingConvention(cc);
  arch->SetDefaultCallingConvention(cc);
  arch->SetCdeclCallingConvention(cc);
  return cc;
}

}  // namespace wii::abi
