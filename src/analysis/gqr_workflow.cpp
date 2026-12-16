#include <cmath>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "analysis/workflows.hpp"
#include "binaryninjaapi.h"
#include "lowlevelilinstruction.h"
#include "platform/gcwii_platform.hpp"
#include "ppc/registers.hpp"
#include "util.hpp"

namespace wii::analysis {

using namespace BinaryNinja;

namespace {

struct GqrHalf {
  uint8_t type = 0;  // 0=f32, 4=u8, 5=u16, 6=s8, 7=s16
  int8_t scale = 0;  // 6-bit signed exponent (-32..+31)
};

GqrHalf decode_gqr_half(uint16_t raw) {
  GqrHalf h;
  h.type = static_cast<uint8_t>(raw & 7u);
  int32_t sc = static_cast<int32_t>((raw >> 8) & 0x3Fu);
  if (sc & 0x20) sc -= 64;
  h.scale = static_cast<int8_t>(sc);
  return h;
}

bool is_valid_gqr_type(uint8_t t) { return t == 0u || (t >= 4u && t <= 7u); }

uint32_t gqr_elem_size(uint8_t t) {
  switch (t) {
    case 0u:
      return 4u;  // float
    case 4u:
    case 6u:
      return 1u;  // u8 / s8
    case 5u:
    case 7u:
      return 2u;  // u16 / s16
    default:
      return 0u;
  }
}

// Recursively evaluate a constant expression in LLIL SSA form (depth-capped so cycles/phis terminate).
// Needed because analysis.wii.specializeGqr runs before MLIL/dataflow computes GetRegisterValueAtInstruction.
std::optional<uint32_t> eval_llil_ssa_const(LowLevelILFunction* ssa_fn, const LowLevelILInstruction& expr, int depth) {
  if (!ssa_fn || depth > 10) return std::nullopt;
  switch (expr.operation) {
    case LLIL_CONST:
      return static_cast<uint32_t>(expr.GetConstant<LLIL_CONST>());
    case LLIL_CONST_PTR:
      return static_cast<uint32_t>(expr.GetConstant<LLIL_CONST_PTR>());
    case LLIL_REG_SSA: {
      const SSARegister sreg = expr.GetSourceSSARegister<LLIL_REG_SSA>();
      if (sreg.version == 0) return std::nullopt;  // entry register (non-constant unless handled by caller)
      const size_t def_idx = ssa_fn->GetSSARegisterDefinition(sreg);
      if (def_idx >= ssa_fn->GetInstructionCount()) return std::nullopt;
      const auto def = ssa_fn->GetInstruction(def_idx);
      if (def.operation == LLIL_SET_REG_SSA) {
        return eval_llil_ssa_const(ssa_fn, def.GetSourceExpr<LLIL_SET_REG_SSA>(), depth + 1);
      }
      return std::nullopt;
    }
    case LLIL_OR: {
      auto l = eval_llil_ssa_const(ssa_fn, expr.GetLeftExpr<LLIL_OR>(), depth + 1);
      auto r = eval_llil_ssa_const(ssa_fn, expr.GetRightExpr<LLIL_OR>(), depth + 1);
      return (l && r) ? std::optional<uint32_t>(*l | *r) : std::nullopt;
    }
    case LLIL_AND: {
      auto l = eval_llil_ssa_const(ssa_fn, expr.GetLeftExpr<LLIL_AND>(), depth + 1);
      auto r = eval_llil_ssa_const(ssa_fn, expr.GetRightExpr<LLIL_AND>(), depth + 1);
      return (l && r) ? std::optional<uint32_t>(*l & *r) : std::nullopt;
    }
    case LLIL_XOR: {
      auto l = eval_llil_ssa_const(ssa_fn, expr.GetLeftExpr<LLIL_XOR>(), depth + 1);
      auto r = eval_llil_ssa_const(ssa_fn, expr.GetRightExpr<LLIL_XOR>(), depth + 1);
      return (l && r) ? std::optional<uint32_t>(*l ^ *r) : std::nullopt;
    }
    case LLIL_ADD: {
      auto l = eval_llil_ssa_const(ssa_fn, expr.GetLeftExpr<LLIL_ADD>(), depth + 1);
      auto r = eval_llil_ssa_const(ssa_fn, expr.GetRightExpr<LLIL_ADD>(), depth + 1);
      return (l && r) ? std::optional<uint32_t>(*l + *r) : std::nullopt;
    }
    case LLIL_SUB: {
      auto l = eval_llil_ssa_const(ssa_fn, expr.GetLeftExpr<LLIL_SUB>(), depth + 1);
      auto r = eval_llil_ssa_const(ssa_fn, expr.GetRightExpr<LLIL_SUB>(), depth + 1);
      return (l && r) ? std::optional<uint32_t>(*l - *r) : std::nullopt;
    }
    case LLIL_LSL: {
      auto l = eval_llil_ssa_const(ssa_fn, expr.GetLeftExpr<LLIL_LSL>(), depth + 1);
      auto r = eval_llil_ssa_const(ssa_fn, expr.GetRightExpr<LLIL_LSL>(), depth + 1);
      return (l && r && *r < 32u) ? std::optional<uint32_t>(*l << *r) : std::nullopt;
    }
    case LLIL_LSR: {
      auto l = eval_llil_ssa_const(ssa_fn, expr.GetLeftExpr<LLIL_LSR>(), depth + 1);
      auto r = eval_llil_ssa_const(ssa_fn, expr.GetRightExpr<LLIL_LSR>(), depth + 1);
      return (l && r && *r < 32u) ? std::optional<uint32_t>(*l >> *r) : std::nullopt;
    }
    case LLIL_ASR: {
      auto l = eval_llil_ssa_const(ssa_fn, expr.GetLeftExpr<LLIL_ASR>(), depth + 1);
      auto r = eval_llil_ssa_const(ssa_fn, expr.GetRightExpr<LLIL_ASR>(), depth + 1);
      return (l && r && *r < 32u) ? std::optional<uint32_t>(static_cast<uint32_t>(static_cast<int32_t>(*l) >> *r))
                                  : std::nullopt;
    }
    case LLIL_ROL: {
      auto l = eval_llil_ssa_const(ssa_fn, expr.GetLeftExpr<LLIL_ROL>(), depth + 1);
      auto r = eval_llil_ssa_const(ssa_fn, expr.GetRightExpr<LLIL_ROL>(), depth + 1);
      if (!l || !r) return std::nullopt;
      const uint32_t sh = *r & 31u;
      return sh == 0 ? *l : ((*l << sh) | (*l >> (32u - sh)));
    }
    case LLIL_ROR: {
      auto l = eval_llil_ssa_const(ssa_fn, expr.GetLeftExpr<LLIL_ROR>(), depth + 1);
      auto r = eval_llil_ssa_const(ssa_fn, expr.GetRightExpr<LLIL_ROR>(), depth + 1);
      if (!l || !r) return std::nullopt;
      const uint32_t sh = *r & 31u;
      return sh == 0 ? *l : ((*l >> sh) | (*l << (32u - sh)));
    }
    case LLIL_MUL: {
      auto l = eval_llil_ssa_const(ssa_fn, expr.GetLeftExpr<LLIL_MUL>(), depth + 1);
      auto r = eval_llil_ssa_const(ssa_fn, expr.GetRightExpr<LLIL_MUL>(), depth + 1);
      return (l && r) ? std::optional<uint32_t>(*l * *r) : std::nullopt;
    }
    case LLIL_NEG: {
      auto s = eval_llil_ssa_const(ssa_fn, expr.GetSourceExpr<LLIL_NEG>(), depth + 1);
      return s ? std::optional<uint32_t>(0u - *s) : std::nullopt;
    }
    case LLIL_NOT: {
      auto s = eval_llil_ssa_const(ssa_fn, expr.GetSourceExpr<LLIL_NOT>(), depth + 1);
      return s ? std::optional<uint32_t>(~(*s)) : std::nullopt;
    }
    case LLIL_ZX: {
      const auto src = expr.GetSourceExpr<LLIL_ZX>();
      auto s = eval_llil_ssa_const(ssa_fn, src, depth + 1);
      if (!s) return std::nullopt;
      if (src.size == 1) return *s & 0xFFu;
      if (src.size == 2) return *s & 0xFFFFu;
      return *s;
    }
    case LLIL_SX: {
      const auto src = expr.GetSourceExpr<LLIL_SX>();
      auto s = eval_llil_ssa_const(ssa_fn, src, depth + 1);
      if (!s) return std::nullopt;
      if (src.size == 1) return static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(*s & 0xFFu)));
      if (src.size == 2) return static_cast<uint32_t>(static_cast<int32_t>(static_cast<int16_t>(*s & 0xFFFFu)));
      return *s;
    }
    case LLIL_LOW_PART: {
      auto s = eval_llil_ssa_const(ssa_fn, expr.GetSourceExpr<LLIL_LOW_PART>(), depth + 1);
      if (!s) return std::nullopt;
      if (expr.size == 1) return *s & 0xFFu;
      if (expr.size == 2) return *s & 0xFFFFu;
      return *s;
    }
    default:
      return std::nullopt;
  }
}

// Query known GQR value for register REG_GQR0..7 at instruction `instr_idx`:
//   1. First check BN's dataflow value AND direct LLIL SSA def-chain constant evaluation
//      (handles local constant `mtspr GQRk, rX` even before MLIL dataflow has run).
//   2. Fall back to view-level discovered metadata ONLY when `gqr_reg` is provably unmodified
//      since function entry (EntryValue or LLIL SSA version 0), NEVER after a dynamic local
//      `mtspr GQRk, rX` write. Reject the 0xFFFFFFFF conflict sentinel.
std::optional<uint32_t> resolve_gqr_value(BinaryView* view, LowLevelILFunction* llil, uint32_t gqr_reg,
                                          size_t instr_idx) {
  if (gqr_reg < ppc::REG_GQR0 || gqr_reg > ppc::REG_GQR7) return std::nullopt;
  const RegisterValue rv = llil->GetRegisterValueAtInstruction(gqr_reg, instr_idx);
  if (rv.state == ConstantValue || rv.state == ConstantPointerValue) {
    return static_cast<uint32_t>(rv.value);
  }

  bool unmodified_since_entry = (rv.state == EntryValue);
  if (auto ssa_fn = llil->GetSSAForm()) {
    const size_t ssa_idx = llil->GetSSAInstructionIndex(instr_idx);
    if (ssa_idx < ssa_fn->GetInstructionCount()) {
      const auto ssa_instr = ssa_fn->GetInstruction(ssa_idx);
      if (ssa_instr.operation == LLIL_INTRINSIC_SSA) {
        const auto sparams = ssa_instr.GetParameterExprs<LLIL_INTRINSIC_SSA>();
        if (sparams.size() > 0 && sparams[sparams.size() - 1].operation == LLIL_REG_SSA) {
          const auto gexpr = sparams[sparams.size() - 1];
          const SSARegister sreg = gexpr.GetSourceSSARegister<LLIL_REG_SSA>();
          if (sreg.reg == gqr_reg) {
            if (sreg.version == 0) {
              unmodified_since_entry = true;
            } else {
              // Locally modified via mtspr: ONLY specialize if provably constant along SSA def chain!
              return eval_llil_ssa_const(ssa_fn, gexpr, 0);
            }
          }
        }
      }
    }
  } else if (!unmodified_since_entry) {
    bool locally_written = false;
    for (size_t k = 0; k < llil->GetInstructionCount(); ++k) {
      const auto ins = llil->GetInstruction(k);
      if (ins.operation == LLIL_SET_REG && ins.GetDestRegister<LLIL_SET_REG>() == gqr_reg) {
        locally_written = true;
        break;
      }
    }
    unmodified_since_entry = !locally_written;
  }

  if (unmodified_since_entry) {
    const uint32_t idx = gqr_reg - ppc::REG_GQR0;
    const std::string key = "wii.gqr." + std::to_string(idx);
    if (auto md = query_u64_metadata(view, key)) {
      if (*md == 0xFFFFFFFFULL) return std::nullopt;
      return static_cast<uint32_t>(*md);
    }
    if (idx == 0) {
      return 0u;  // Default GC/Wii ABI invariant: GQR0 == 0 (IEEE float32) unless overridden.
    }
  }
  return std::nullopt;
}

ExprId emit_dequantize_load(LowLevelILFunction* dst, ExprId ea, const GqrHalf& h, const ILSourceLocation& loc) {
  ExprId val = 0;
  switch (h.type) {
    case 0u:  // f32
      return dst->FloatConvert(8, dst->Load(4, ea, 0, loc), 0, loc);
    case 4u:  // u8
      val = dst->IntToFloat(8, dst->ZeroExtend(4, dst->Load(1, ea, 0, loc), 0, loc), 0, loc);
      break;
    case 5u:  // u16
      val = dst->IntToFloat(8, dst->ZeroExtend(4, dst->Load(2, ea, 0, loc), 0, loc), 0, loc);
      break;
    case 6u:  // s8
      val = dst->IntToFloat(8, dst->SignExtend(4, dst->Load(1, ea, 0, loc), 0, loc), 0, loc);
      break;
    case 7u:  // s16
      val = dst->IntToFloat(8, dst->SignExtend(4, dst->Load(2, ea, 0, loc), 0, loc), 0, loc);
      break;
    default:
      return dst->FloatConstDouble(0.0, loc);
  }
  if (h.scale != 0) {
    // Load dequantizes by multiplying by 2^(-scale).
    const double factor = std::ldexp(1.0, -static_cast<int>(h.scale));
    val = dst->FloatMult(8, val, dst->FloatConstDouble(factor, loc), 0, loc);
  }
  return val;
}

void emit_quantize_store(LowLevelILFunction* dst, ExprId ea, ExprId fval, const GqrHalf& h,
                         const ILSourceLocation& loc) {
  if (h.type == 0u) {
    dst->AddInstruction(dst->Store(4, ea, dst->FloatConvert(4, fval, 0, loc), 0, loc));
    return;
  }
  ExprId scaled = fval;
  if (h.scale != 0) {
    // Store quantizes by multiplying by 2^(+scale).
    const double factor = std::ldexp(1.0, static_cast<int>(h.scale));
    scaled = dst->FloatMult(8, scaled, dst->FloatConstDouble(factor, loc), 0, loc);
  }
  const uint32_t sz = gqr_elem_size(h.type);
  ExprId iv = dst->FloatToInt(4, scaled, 0, loc);
  dst->AddInstruction(dst->Store(sz, ea, dst->LowPart(sz, iv, 0, loc), 0, loc));
}

struct PsqMatch {
  size_t instr_idx;
  uint32_t intrin_id;
  GqrHalf half;
};

bool try_match_psq(BinaryView* view, LowLevelILFunction* src, size_t i, PsqMatch& out) {
  const auto instr = src->GetInstruction(i);
  if (instr.operation != LLIL_INTRINSIC) return false;
  const uint32_t id = instr.GetIntrinsic<LLIL_INTRINSIC>();
  if (id != ppc::INTRIN_PSQ_LOAD_PAIR && id != ppc::INTRIN_PSQ_LOAD_SINGLE && id != ppc::INTRIN_PSQ_STORE_PAIR &&
      id != ppc::INTRIN_PSQ_STORE_SINGLE) {
    return false;
  }
  const auto params = instr.GetParameterExprs<LLIL_INTRINSIC>();
  if (params.size() == 0) return false;
  const auto gqr_expr = params[params.size() - 1];
  if (gqr_expr.operation != LLIL_REG) return false;
  const uint32_t gqr_reg = gqr_expr.GetSourceRegister<LLIL_REG>();
  const auto gqr_val = resolve_gqr_value(view, src, gqr_reg, i);
  if (!gqr_val) return false;

  const bool is_load = (id == ppc::INTRIN_PSQ_LOAD_PAIR || id == ppc::INTRIN_PSQ_LOAD_SINGLE);
  // GQR[16..31] (high 16 bits in BE, i.e. >> 16) = LD_TYPE/LD_SCALE; GQR[0..15] (low 16 bits) = ST_TYPE/ST_SCALE!
  // Wait: PPC bit 0 is MSB! Per Gekko User's Manual 2.1.2.6:
  //   LD_SCALE = bits 2..7  (value >> 24) & 0x3F
  //   LD_TYPE  = bits 13..15 (value >> 16) & 0x7
  //   ST_SCALE = bits 18..23 (value >> 8) & 0x3F
  //   ST_TYPE  = bits 29..31 (value >> 0) & 0x7
  const uint16_t raw_half = is_load ? static_cast<uint16_t>(*gqr_val >> 16) : static_cast<uint16_t>(*gqr_val & 0xFFFFu);
  const GqrHalf h = decode_gqr_half(raw_half);
  if (!is_valid_gqr_type(h.type)) return false;

  out = PsqMatch{i, id, h};
  return true;
}

void run_specialize_gqr(Ref<AnalysisContext> ctx) {
  if (!ctx) return;
  auto fn = ctx->GetFunction();
  auto view = ctx->GetBinaryView();
  auto src = ctx->GetLowLevelILFunction();
  if (!fn || !view || !src) return;
  auto plat = fn->GetPlatform();
  auto arch = fn->GetArchitecture();
  if (!is_gcwii_platform(plat) || !arch) return;

  std::vector<PsqMatch> matches;
  const size_t icount = src->GetInstructionCount();
  std::vector<int> match_at(icount, -1);
  for (size_t i = 0; i < icount; ++i) {
    PsqMatch m;
    if (try_match_psq(view, src, i, m)) {
      match_at[i] = static_cast<int>(matches.size());
      matches.push_back(m);
    }
  }
  if (matches.empty()) {
    return;
  }

  // Allocate a guaranteed-unused LLIL temp register above any temp already live in `src`.
  uint32_t next_temp_idx = 30u;
  for (size_t i = 0; i < icount; ++i) {
    const auto ins = src->GetInstruction(i);
    if (ins.operation == LLIL_SET_REG) {
      const uint32_t r = ins.GetDestRegister<LLIL_SET_REG>();
      if (LLIL_REG_IS_TEMP(r)) {
        const uint32_t idx = LLIL_GET_TEMP_REG_INDEX(r);
        if (idx >= next_temp_idx) next_temp_idx = idx + 1u;
      }
    }
  }
  const uint32_t ea_tmp = LLIL_TEMP(next_temp_idx);

  Ref<LowLevelILFunction> dst = new LowLevelILFunction(arch, fn);
  dst->PrepareToCopyFunction(src);

  for (const auto& block : src->GetBasicBlocks()) {
    dst->PrepareToCopyBlock(block);
    for (size_t i = block->GetStart(); i < block->GetEnd(); ++i) {
      const auto instr = src->GetInstruction(i);
      dst->SetCurrentAddress(block->GetArchitecture(), instr.address);
      const int midx = (i < match_at.size()) ? match_at[i] : -1;
      if (midx >= 0) {
        const auto& m = matches[midx];
        const ILSourceLocation loc(instr);
        const auto params = instr.GetParameterExprs<LLIL_INTRINSIC>();
        const auto outs = instr.GetOutputRegisterOrFlagList<LLIL_INTRINSIC>();
        const uint32_t stride = gqr_elem_size(m.half.type);

        // Evaluate EA once into a fresh temp register so side-effecting / multi-use EA stays clean.
        dst->AddInstruction(dst->SetRegister(4, ea_tmp, params[0].CopyTo(dst, loc), 0, loc));

        if (m.intrin_id == ppc::INTRIN_PSQ_LOAD_SINGLE && outs.size() >= 1) {
          dst->AddInstruction(dst->SetRegister(
              8, outs[0].GetRegister(), emit_dequantize_load(dst, dst->Register(4, ea_tmp, loc), m.half, loc), 0, loc));
        } else if (m.intrin_id == ppc::INTRIN_PSQ_LOAD_PAIR && outs.size() >= 2) {
          dst->AddInstruction(dst->SetRegister(
              8, outs[0].GetRegister(), emit_dequantize_load(dst, dst->Register(4, ea_tmp, loc), m.half, loc), 0, loc));
          ExprId ea2 = dst->Add(4, dst->Register(4, ea_tmp, loc), dst->Const(4, stride, loc), 0, loc);
          dst->AddInstruction(
              dst->SetRegister(8, outs[1].GetRegister(), emit_dequantize_load(dst, ea2, m.half, loc), 0, loc));
        } else if (m.intrin_id == ppc::INTRIN_PSQ_STORE_SINGLE && params.size() >= 2) {
          emit_quantize_store(dst, dst->Register(4, ea_tmp, loc), params[1].CopyTo(dst, loc), m.half, loc);
        } else if (m.intrin_id == ppc::INTRIN_PSQ_STORE_PAIR && params.size() >= 3) {
          emit_quantize_store(dst, dst->Register(4, ea_tmp, loc), params[1].CopyTo(dst, loc), m.half, loc);
          ExprId ea2 = dst->Add(4, dst->Register(4, ea_tmp, loc), dst->Const(4, stride, loc), 0, loc);
          emit_quantize_store(dst, ea2, params[2].CopyTo(dst, loc), m.half, loc);
        } else {
          dst->AddInstruction(instr.CopyTo(dst));
        }
      } else {
        dst->AddInstruction(instr.CopyTo(dst));
      }
    }
  }

  dst->Finalize();
  dst->GenerateSSAForm();
  ctx->SetLowLevelILFunction(dst);
}

}  // namespace

bool register_gqr_activity(Workflow* fn_wf) {
  if (!fn_wf) return false;
  static const char* kCfg = R"({
    "name": "analysis.wii.specializeGqr",
    "title": "Specialize Paired-Singles GQR Loads/Stores",
    "description": "Rewrites psq_l/psq_st intrinsics with known GQR1..7 quantization formats (local mtspr or OSInitFastCast defaults) into native typed integer/float loads, stores, and fixed-point scaling.",
    "role": "action",
    "eligibility": {
      "predicates": [
        {
          "type": "platform",
          "operator": "in",
          "value": ["gamecube", "wii"]
        }
      ]
    }
  })";
  auto act = fn_wf->RegisterActivity(kCfg, run_specialize_gqr);
  return act && fn_wf->Insert("core.function.generateMediumLevelIL", "analysis.wii.specializeGqr");
}

}  // namespace wii::analysis
