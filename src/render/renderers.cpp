#include "render/renderers.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#include "binaryninjaapi.h"
#include "data/gx_db.hpp"
#include "data/ios_db.hpp"
#include "highlevelilinstruction.h"
#include "platform/gcwii_platform.hpp"
#include "ppc/registers.hpp"
#include "util.hpp"

namespace wii::render {

using namespace BinaryNinja;

namespace {

bool is_gcwii_hlil_func(HighLevelILFunction* func) {
  if (!func) return false;
  auto fn = func->GetFunction();
  if (!fn) return false;
  auto plat = fn->GetPlatform();
  if (!plat) return false;
  const std::string& n = plat->GetName();
  return n == platform::kGameCubePlatformName || n == platform::kWiiPlatformName;
}

bool is_wii_hlil_func(HighLevelILFunction* func) {
  if (!func) return false;
  auto fn = func->GetFunction();
  if (!fn) return false;
  auto plat = fn->GetPlatform();
  return plat && plat->GetName() == platform::kWiiPlatformName;
}

bool is_gqr_var(Function* fn, const Variable& var) {
  if (var.type == RegisterVariableSourceType && static_cast<uint32_t>(var.storage) >= ppc::REG_GQR0 &&
      static_cast<uint32_t>(var.storage) <= ppc::REG_GQR7) {
    return true;
  }
  if (!fn) return false;
  const std::string s = fn->GetVariableName(var);
  return s.size() >= 4 && s.rfind("gqr", 0) == 0 && s[3] >= '0' && s[3] <= '7' && (s.size() == 4 || s[4] == '_');
}

// ---------------------------------------------------------------------------
// 1. GQR ConstantRenderer (HLIL)
// ---------------------------------------------------------------------------
// Renders integer constants assigned to gqr0..gqr7 (e.g. `gqr2 = GQR(ld=u8, st=u8)`
// or `gqr6 = GQR(ld=s16>>4, st=s16<<4)`).
class GqrConstantRenderer final : public ConstantRenderer {
 public:
  GqrConstantRenderer() : ConstantRenderer("wii.gqr_constant") {}

  bool IsValidForType(HighLevelILFunction* func, Type* type) override {
    if (!is_gcwii_hlil_func(func) || !type) return false;
    if (type->GetClass() == NamedTypeReferenceClass) {
      auto ntr = type->GetNamedTypeReference();
      return ntr && ntr->GetName().GetString() == "GQRValue";
    }
    return type->GetClass() == IntegerTypeClass && type->GetWidth() == 4;
  }

  bool RenderConstant(const HighLevelILInstruction& instr, Type* type, int64_t val, HighLevelILTokenEmitter& tokens,
                      DisassemblySettings* /*settings*/, BNOperatorPrecedence /*precedence*/) override {
    if (!is_gcwii_hlil_func(instr.function)) return false;

    // Case 0: Explicitly typed `GQRValue` constant anywhere in HLIL.
    if (type && type->GetClass() == NamedTypeReferenceClass && type->GetNamedTypeReference() &&
        type->GetNamedTypeReference()->GetName().GetString() == "GQRValue") {
      const uint32_t u = static_cast<uint32_t>(val);
      tokens.Append(InstructionTextToken(IntegerToken, data::format_gqr_value(u), static_cast<uint64_t>(u), 4));
      return true;
    }
    if (!instr.HasParent()) return false;
    auto parent = instr.GetParent();

    // Case 1: __mtspr(912..919, gqr_val) -> render arg 0 as `GQR0..7` and arg 1 as `GQR(ld=..., st=...)`.
    if (parent.operation == HLIL_INTRINSIC || parent.operation == HLIL_INTRINSIC_SSA) {
      auto fn = instr.function->GetFunction();
      auto arch = fn ? fn->GetArchitecture() : nullptr;
      const uint32_t intrin_id = (parent.operation == HLIL_INTRINSIC) ? parent.GetIntrinsic<HLIL_INTRINSIC>()
                                                                      : parent.GetIntrinsic<HLIL_INTRINSIC_SSA>();
      if (arch && arch->GetIntrinsicName(intrin_id) == "__mtspr") {
        const auto params = (parent.operation == HLIL_INTRINSIC) ? parent.GetParameterExprs<HLIL_INTRINSIC>()
                                                                 : parent.GetParameterExprs<HLIL_INTRINSIC_SSA>();
        if (params.size() == 2) {
          const auto p0 = params[0];
          const auto p1 = params[1];
          if (p0.operation == HLIL_CONST) {
            const uint64_t spr = static_cast<uint64_t>(p0.GetConstant());
            if (spr >= 912u && spr <= 919u) {
              if (instr.exprIndex == p0.exprIndex) {
                char nm[16];
                std::snprintf(nm, sizeof(nm), "GQR%u", static_cast<unsigned>(spr - 912u));
                tokens.Append(InstructionTextToken(EnumerationMemberToken, nm, spr, 4));
                return true;
              }
              if (instr.exprIndex == p1.exprIndex) {
                const uint32_t u = static_cast<uint32_t>(val);
                const std::string formatted = data::format_gqr_value(u);
                tokens.Append(InstructionTextToken(IntegerToken, formatted, static_cast<uint64_t>(u), 4));
                return true;
              }
            }
          }
        }
      }
    }

    // Case 2: Direct assignment to `gqr0..gqr7` (HLIL_ASSIGN / HLIL_VAR_INIT / SSA forms).
    bool is_gqr_assign = false;
    if (parent.operation == HLIL_ASSIGN) {
      auto dst = parent.GetDestExpr<HLIL_ASSIGN>();
      if (dst.operation == HLIL_VAR) {
        is_gqr_assign = is_gqr_var(instr.function->GetFunction(), dst.GetVariable<HLIL_VAR>());
      } else if (dst.operation == HLIL_VAR_SSA) {
        is_gqr_assign = is_gqr_var(instr.function->GetFunction(), dst.GetSSAVariable<HLIL_VAR_SSA>().var);
      }
    } else if (parent.operation == HLIL_VAR_INIT) {
      is_gqr_assign = is_gqr_var(instr.function->GetFunction(), parent.GetDestVariable<HLIL_VAR_INIT>());
    } else if (parent.operation == HLIL_VAR_INIT_SSA) {
      is_gqr_assign = is_gqr_var(instr.function->GetFunction(), parent.GetDestSSAVariable<HLIL_VAR_INIT_SSA>().var);
    }
    if (!is_gqr_assign) return false;

    const uint32_t u = static_cast<uint32_t>(val);
    const std::string formatted = data::format_gqr_value(u);
    tokens.Append(InstructionTextToken(IntegerToken, formatted, static_cast<uint64_t>(u), 4));
    return true;
  }
};

// ---------------------------------------------------------------------------
// 2. Wii IOS & NAND Error Code ConstantRenderer (HLIL)
// ---------------------------------------------------------------------------
// Renders negative Wii IOS/ISFS/ES/IOSC codes (`IPC_EINVAL (-4)`, `ES_EINVAL (-1017)`) AND
// distinct Revolution SDK NAND_* codes (`NAND_RESULT_EXISTS (-6)`, `NAND_RESULT_NOEXISTS (-12)`)
// without ever conflating the two error domains!
class IosResultConstantRenderer final : public ConstantRenderer {
 public:
  IosResultConstantRenderer() : ConstantRenderer("wii.ios_result_constant") {}

  bool IsValidForType(HighLevelILFunction* func, Type* type) override {
    if (!is_wii_hlil_func(func) || !type) return false;
    if (type->GetClass() == NamedTypeReferenceClass) {
      auto ntr = type->GetNamedTypeReference();
      if (!ntr) return false;
      const std::string nm = ntr->GetName().GetString();
      return nm == "IOSResult" || nm == "NANDResult";
    }
    return type->GetClass() == IntegerTypeClass && type->GetWidth() == 4;
  }

  bool RenderConstant(const HighLevelILInstruction& instr, Type* type, int64_t val, HighLevelILTokenEmitter& tokens,
                      DisassemblySettings* /*settings*/, BNOperatorPrecedence /*precedence*/) override {
    if (!is_wii_hlil_func(instr.function)) return false;
    const int32_t code = static_cast<int32_t>(val);
    if (code >= 0) return false;

    auto fn = instr.function->GetFunction();
    auto view = fn ? fn->GetView() : nullptr;
    if (!fn || !view) return false;

    enum class ErrDomain { None, Ios, Nand };

    auto type_domain = [](const Ref<Type>& t) -> ErrDomain {
      if (!t || t->GetClass() != NamedTypeReferenceClass || !t->GetNamedTypeReference()) return ErrDomain::None;
      const std::string nm = t->GetNamedTypeReference()->GetName().GetString();
      if (nm == "IOSResult") return ErrDomain::Ios;
      if (nm == "NANDResult") return ErrDomain::Nand;
      return ErrDomain::None;
    };

    auto call_domain = [&](const HighLevelILInstruction& call_expr) -> ErrDomain {
      if (call_expr.operation != HLIL_CALL && call_expr.operation != HLIL_CALL_SSA) return ErrDomain::None;
      const auto dest = call_expr.GetDestExpr();
      uint64_t target = 0;
      if (dest.operation == HLIL_CONST_PTR || dest.operation == HLIL_CONST || dest.operation == HLIL_IMPORT) {
        target = static_cast<uint64_t>(dest.GetConstant());
      } else {
        return ErrDomain::None;
      }
      // Prefer explicit callee return type (handles typed wrappers and avoids false positives).
      if (auto callee = view->GetAnalysisFunction(fn->GetPlatform(), target)) {
        if (auto td = type_domain(callee->GetReturnType().GetValue()); td != ErrDomain::None) return td;
        if (auto cty = callee->GetType()) {
          if (auto td = type_domain(cty->GetChildType().GetValue()); td != ErrDomain::None) return td;
        }
        if (callee->HasUserType()) {
          return ErrDomain::None;
        }
      }
      if (auto sym = view->GetSymbolByAddress(target)) {
        const std::string& sn = sym->GetShortName();
        // Restrict prefix fallback to C SDK functions (never C++ methods like `NANDSaveManager::GetSlotCount`).
        if (sn.find("::") == std::string::npos) {
          if (sn.rfind("NAND", 0) == 0 && sn.size() > 4 && (sn[4] == '_' || (sn[4] >= 'A' && sn[4] <= 'Z'))) {
            return ErrDomain::Nand;
          }
          if (sn.rfind("IOS_", 0) == 0 || sn.rfind("ISFS_", 0) == 0 || sn.rfind("ES_", 0) == 0) {
            return ErrDomain::Ios;
          }
        }
      }
      return ErrDomain::None;
    };

    auto unwrap_casts = [](HighLevelILInstruction e) {
      for (int i = 0; i < 4; ++i) {
        if (e.operation == HLIL_SX) {
          e = e.GetSourceExpr<HLIL_SX>();
        } else if (e.operation == HLIL_ZX) {
          e = e.GetSourceExpr<HLIL_ZX>();
        } else {
          break;
        }
      }
      return e;
    };

    auto ssa_fn = instr.function->GetSSAForm();
    auto trace_ssa_var = [&](auto&& self_var, auto&& self_expr, const SSAVariable& sv, int depth) -> ErrDomain {
      if (depth > 4 || !ssa_fn) return ErrDomain::None;
      if (auto td = type_domain(fn->GetVariableType(sv.var).GetValue()); td != ErrDomain::None) return td;
      const size_t def_idx = ssa_fn->GetSSAVarDefinition(sv);
      if (def_idx >= ssa_fn->GetExprCount()) return ErrDomain::None;
      const auto def = ssa_fn->GetExpr(def_idx);
      switch (def.operation) {
        case HLIL_VAR_INIT_SSA:
          return self_expr(self_expr, def.GetSourceExpr<HLIL_VAR_INIT_SSA>(), depth + 1);
        case HLIL_ASSIGN:
          return self_expr(self_expr, def.GetSourceExpr<HLIL_ASSIGN>(), depth + 1);
        case HLIL_ASSIGN_UNPACK:
          return self_expr(self_expr, def.GetSourceExpr<HLIL_ASSIGN_UNPACK>(), depth + 1);
        case HLIL_ASSIGN_MEM_SSA:
          return self_expr(self_expr, def.GetSourceExpr<HLIL_ASSIGN_MEM_SSA>(), depth + 1);
        case HLIL_ASSIGN_UNPACK_MEM_SSA:
          return self_expr(self_expr, def.GetSourceExpr<HLIL_ASSIGN_UNPACK_MEM_SSA>(), depth + 1);
        case HLIL_VAR_PHI: {
          ErrDomain dom = ErrDomain::None;
          for (const auto& src_sv : def.GetSourceSSAVariables<HLIL_VAR_PHI>()) {
            const ErrDomain d = self_var(self_var, self_expr, src_sv, depth + 1);
            if (d != ErrDomain::None) {
              if (dom != ErrDomain::None && dom != d) return ErrDomain::None;
              dom = d;
            }
          }
          return dom;
        }
        default:
          return ErrDomain::None;
      }
    };

    auto trace_ssa_expr = [&](auto&& self_expr, const HighLevelILInstruction& expr, int depth) -> ErrDomain {
      if (depth > 4) return ErrDomain::None;
      const auto e = unwrap_casts(expr);
      if (auto cd = call_domain(e); cd != ErrDomain::None) return cd;
      if (e.operation == HLIL_VAR_SSA) {
        return trace_ssa_var(trace_ssa_var, self_expr, e.GetSSAVariable<HLIL_VAR_SSA>(), depth);
      }
      return ErrDomain::None;
    };

    auto check_side = [&](const HighLevelILInstruction& raw_side) -> ErrDomain {
      const auto side = unwrap_casts(raw_side);
      if (auto cd = call_domain(side); cd != ErrDomain::None) return cd;
      if (side.operation == HLIL_VAR) {
        if (auto td = type_domain(fn->GetVariableType(side.GetVariable<HLIL_VAR>()).GetValue());
            td != ErrDomain::None) {
          return td;
        }
        if (ssa_fn) {
          return trace_ssa_expr(trace_ssa_expr, side.GetSSAForm(), 0);
        }
      } else if (side.operation == HLIL_VAR_SSA) {
        return trace_ssa_var(trace_ssa_var, trace_ssa_expr, side.GetSSAVariable<HLIL_VAR_SSA>(), 0);
      }
      return ErrDomain::None;
    };

    // Case 0: Explicitly typed `IOSResult` or `NANDResult` constant (e.g. struct fields, call args, casts).
    ErrDomain domain = type ? type_domain(Ref<Type>(type)) : ErrDomain::None;
    if (domain == ErrDomain::None && instr.HasParent()) {
      auto parent = instr.GetParent();
      if (parent.operation == HLIL_RET) {
        domain = type_domain(fn->GetReturnType().GetValue());
        if (domain == ErrDomain::None) {
          if (auto ftype = fn->GetType()) domain = type_domain(ftype->GetChildType().GetValue());
        }
      } else if (parent.operation == HLIL_ASSIGN) {
        auto dst = parent.GetDestExpr<HLIL_ASSIGN>();
        if (dst.operation == HLIL_VAR) {
          domain = type_domain(fn->GetVariableType(dst.GetVariable<HLIL_VAR>()).GetValue());
        } else if (dst.operation == HLIL_VAR_SSA) {
          domain = type_domain(fn->GetVariableType(dst.GetSSAVariable<HLIL_VAR_SSA>().var).GetValue());
        }
      } else if (parent.operation == HLIL_VAR_INIT) {
        domain = type_domain(fn->GetVariableType(parent.GetDestVariable<HLIL_VAR_INIT>()).GetValue());
      } else if (parent.operation == HLIL_VAR_INIT_SSA) {
        domain = type_domain(fn->GetVariableType(parent.GetDestSSAVariable<HLIL_VAR_INIT_SSA>().var).GetValue());
      } else if (parent.operation == HLIL_CASE && parent.HasParent()) {
        auto sw = parent.GetParent();
        if (sw.operation == HLIL_SWITCH) {
          domain = check_side(sw.GetConditionExpr<HLIL_SWITCH>());
        }
      } else if (parent.operation == HLIL_CMP_E || parent.operation == HLIL_CMP_NE ||
                 parent.operation == HLIL_CMP_SLT || parent.operation == HLIL_CMP_SLE ||
                 parent.operation == HLIL_CMP_SGT || parent.operation == HLIL_CMP_SGE ||
                 parent.operation == HLIL_CMP_ULT || parent.operation == HLIL_CMP_ULE ||
                 parent.operation == HLIL_CMP_UGT || parent.operation == HLIL_CMP_UGE) {
        domain = check_side(parent.GetLeftExpr());
        if (domain == ErrDomain::None) domain = check_side(parent.GetRightExpr());
      }
    }

    const char* ename = nullptr;
    if (domain == ErrDomain::Ios) {
      ename = data::ios_error_name(code);
    } else if (domain == ErrDomain::Nand) {
      ename = data::nand_error_name(code);
    }
    if (!ename) {
      return false;
    }

    char buf[96];
    std::snprintf(buf, sizeof(buf), "%s (%d)", ename, code);
    tokens.Append(InstructionTextToken(EnumerationMemberToken, buf, static_cast<uint64_t>(code), 4));
    return true;
  }
};

// ---------------------------------------------------------------------------
// 3. Sign-Bit ConstantRenderer (HLIL)
// ---------------------------------------------------------------------------
// MWCC converts `int -> double` via `xoris rD, rS, 0x8000` (and float sign manipulation uses
// `0x80000000` masks). Because MEM1 begins at 0x80000000 (`__OSBootInfo`), BN symbolizes the
// constant pointer as `&__OSBootInfo` inside bitwise ops; restore `0x80000000` cleanly while
// leaving genuine `&__OSBootInfo` pointer uses untouched.
class SignBitConstantRenderer final : public ConstantRenderer {
 public:
  SignBitConstantRenderer() : ConstantRenderer("wii.sign_bit_constant") {}

  bool IsValidForType(HighLevelILFunction* func, Type* type) override {
    return is_gcwii_hlil_func(func) && type && type->GetClass() == PointerTypeClass;
  }

  bool RenderConstantPointer(const HighLevelILInstruction& instr, Type* /*type*/, int64_t val,
                             HighLevelILTokenEmitter& tokens, DisassemblySettings* /*settings*/,
                             BNSymbolDisplayType /*symbolDisplay*/, BNOperatorPrecedence /*precedence*/) override {
    if (!is_gcwii_hlil_func(instr.function) || static_cast<uint32_t>(val) != 0x80000000u || !instr.HasParent()) {
      return false;
    }
    const auto op = instr.GetParent().operation;
    if (op != HLIL_XOR && op != HLIL_AND && op != HLIL_OR) {
      return false;
    }
    tokens.Append(InstructionTextToken(IntegerToken, "0x80000000", 0x80000000u, 4));
    return true;
  }
};

bool is_backed_gcwii_data(BinaryView* data, uint64_t addr, size_t size) {
  if (!data || !is_gcwii_platform(data->GetDefaultPlatform())) return false;
  auto seg = data->GetSegmentAt(addr);
  if (!seg || seg->GetDataLength() == 0 || addr < seg->GetStart() ||
      (addr - seg->GetStart()) + size > seg->GetDataLength()) {
    return false;
  }
  uint8_t probe[0x50];
  if (size > sizeof(probe)) return false;
  return data->Read(probe, addr, size) == size;
}

// ---------------------------------------------------------------------------
// 4. DataRenderers (`GXTexObj`, `DSPTaskInfo`, `OSModuleHeader`)
// ---------------------------------------------------------------------------
class GxTexObjDataRenderer final : public DataRenderer {
 public:
  bool IsValidForData(BinaryView* data, uint64_t addr, Type* type,
                      std::vector<std::pair<Type*, size_t>>& context) override {
    return type && IsStructOfTypeName(type, QualifiedName("GXTexObj"), context) && is_backed_gcwii_data(data, addr, 32);
  }

  std::vector<DisassemblyTextLine> GetLinesForData(BinaryView* data, uint64_t addr, Type* /*type*/,
                                                   const std::vector<InstructionTextToken>& prefix, size_t /*width*/,
                                                   std::vector<std::pair<Type*, size_t>>& /*context*/,
                                                   const std::string& /*language*/) override {
    std::vector<DisassemblyTextLine> lines;
    uint8_t raw[32]{};
    if (!data || data->Read(raw, addr, sizeof(raw)) != sizeof(raw)) return lines;

    const uint32_t mode0 = rd_u32_be(raw + 0);
    const uint32_t img0 = rd_u32_be(raw + 8);
    const uint32_t img3 = rd_u32_be(raw + 12);
    const uint32_t w = (img0 & 0x3FFu) + 1u;
    const uint32_t h = ((img0 >> 10) & 0x3FFu) + 1u;
    const uint32_t fmt = (img0 >> 20) & 0xFu;
    const uint32_t img_addr = 0x80000000u | ((img3 & 0x00FFFFFFu) << 5);
    const uint32_t wrap_s = mode0 & 3u;
    const uint32_t wrap_t = (mode0 >> 2) & 3u;

    char summary[160];
    std::snprintf(summary, sizeof(summary), "GXTexObj(%s, %ux%u, wrap=%u/%u, img=0x%08X)", data::gx_tex_fmt_name(fmt),
                  w, h, wrap_s, wrap_t, img_addr);

    DisassemblyTextLine line;
    line.addr = addr;
    line.tokens = prefix;
    line.tokens.emplace_back(AnnotationToken, summary);
    lines.push_back(std::move(line));
    return lines;
  }
};

class DspTaskInfoDataRenderer final : public DataRenderer {
 public:
  bool IsValidForData(BinaryView* data, uint64_t addr, Type* type,
                      std::vector<std::pair<Type*, size_t>>& context) override {
    return type && IsStructOfTypeName(type, QualifiedName("DSPTaskInfo"), context) &&
           is_backed_gcwii_data(data, addr, 0x50);
  }

  std::vector<DisassemblyTextLine> GetLinesForData(BinaryView* data, uint64_t addr, Type* /*type*/,
                                                   const std::vector<InstructionTextToken>& prefix, size_t /*width*/,
                                                   std::vector<std::pair<Type*, size_t>>& /*context*/,
                                                   const std::string& /*language*/) override {
    std::vector<DisassemblyTextLine> lines;
    uint8_t raw[0x50]{};
    if (!data || data->Read(raw, addr, sizeof(raw)) != sizeof(raw)) return lines;

    const uint32_t iram_mmem = rd_u32_be(raw + 0x0C);
    const uint32_t iram_len = rd_u32_be(raw + 0x10);
    const uint32_t iram_addr = rd_u32_be(raw + 0x14);
    const uint32_t dram_mmem = rd_u32_be(raw + 0x18);
    const uint32_t dram_len = rd_u32_be(raw + 0x1C);
    const uint16_t init_vec = rd_u16_be(raw + 0x24);

    char summary[160];
    std::snprintf(summary, sizeof(summary), "DSPTaskInfo(iram=0x%08X[%uB->0x%X], dram=0x%08X[%uB], vec=0x%04X)",
                  iram_mmem, iram_len, iram_addr, dram_mmem, dram_len, init_vec);

    DisassemblyTextLine line;
    line.addr = addr;
    line.tokens = prefix;
    line.tokens.emplace_back(AnnotationToken, summary);
    lines.push_back(std::move(line));
    return lines;
  }
};

class OsModuleHeaderDataRenderer final : public DataRenderer {
 public:
  bool IsValidForData(BinaryView* data, uint64_t addr, Type* type,
                      std::vector<std::pair<Type*, size_t>>& context) override {
    return type && IsStructOfTypeName(type, QualifiedName("OSModuleHeader"), context) &&
           is_backed_gcwii_data(data, addr, 0x40);
  }

  std::vector<DisassemblyTextLine> GetLinesForData(BinaryView* data, uint64_t addr, Type* /*type*/,
                                                   const std::vector<InstructionTextToken>& prefix, size_t /*width*/,
                                                   std::vector<std::pair<Type*, size_t>>& /*context*/,
                                                   const std::string& /*language*/) override {
    std::vector<DisassemblyTextLine> lines;
    uint8_t raw[0x40]{};
    if (!data || data->Read(raw, addr, sizeof(raw)) != sizeof(raw)) return lines;

    const uint32_t id = rd_u32_be(raw + 0x00);
    const uint32_t num_secs = rd_u32_be(raw + 0x0C);
    const uint32_t ver = rd_u32_be(raw + 0x1C);
    const uint32_t bss_sz = rd_u32_be(raw + 0x20);
    const uint32_t prolog = rd_u32_be(raw + 0x34);
    const uint32_t epilog = rd_u32_be(raw + 0x38);

    char summary[160];
    std::snprintf(summary, sizeof(summary), "OSModuleHeader(id=%u, v%u, secs=%u, bss=0x%X, prolog=0x%X, epilog=0x%X)",
                  id, ver, num_secs, bss_sz, prolog, epilog);

    DisassemblyTextLine line;
    line.addr = addr;
    line.tokens = prefix;
    line.tokens.emplace_back(AnnotationToken, summary);
    lines.push_back(std::move(line));
    return lines;
  }
};

}  // namespace

void register_renderers() {
  ConstantRenderer::Register(new GqrConstantRenderer());
  ConstantRenderer::Register(new IosResultConstantRenderer());
  ConstantRenderer::Register(new SignBitConstantRenderer());
  // BNRegisterTypeSpecificDataRenderer stores the raw pointer without AddRef; keep creator ref alive.
  DataRendererContainer::RegisterTypeSpecificDataRenderer(new GxTexObjDataRenderer());
  DataRendererContainer::RegisterTypeSpecificDataRenderer(new DspTaskInfoDataRenderer());
  DataRendererContainer::RegisterTypeSpecificDataRenderer(new OsModuleHeaderDataRenderer());
}

}  // namespace wii::render
