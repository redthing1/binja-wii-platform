#include <cstdint>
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

enum class SledKind {
  None,
  SaveGpr,     // stw rK, -(32-K)*4(r11) ... blr
  RestoreGpr,  // lwz rK, -(32-K)*4(r11) ... blr (or _restgpr_K_x: lwz r0, 4(r11); mtlr r0; mr r1, r11; blr)
  SaveFpr,     // stfd fK, -(32-K)*8(r11) ... blr
  RestoreFpr,  // lfd fK, -(32-K)*8(r11) ... blr
};

struct SledInfo {
  SledKind kind = SledKind::None;
  uint32_t start_reg = 0;       // 14..31
  uint32_t base_reg = 11;       // r11 (standard) or r1 (legacy EABI / _l)
  bool saves_lr = false;        // GCC _savegpr_K_l / _savefpr_K_l (`stw r0, 4(base); blr`)
  bool restores_lr_sp = false;  // GCC _restgpr_K_x / _restfpr_K_x epilogue
};

// Verify directly from target_va that the target is a genuine Metrowerks CodeWarrior or GCC
// out-of-line register save/restore sled (works identically on stripped binaries with zero symbols!).
SledInfo detect_save_restore_sled(BinaryView* view, uint64_t target_va) {
  SledInfo out;
  if (!view || (target_va & 3u) != 0 || !view->IsOffsetExecutable(target_va)) {
    return out;
  }

  // Max sled length: 18 regs (14..31) + 4 epilogue insns = 22 words = 88 bytes.
  uint8_t buf[96]{};
  const size_t n = view->Read(buf, target_va, sizeof(buf));
  if (n < 8) return out;

  const uint32_t w0 = rd_u32_be(buf);
  const uint32_t op0 = w0 >> 26;
  const uint32_t reg0 = (w0 >> 21) & 31u;
  const uint32_t ra0 = (w0 >> 16) & 31u;
  const int16_t disp0 = static_cast<int16_t>(w0 & 0xFFFFu);

  if (ra0 != 11u && ra0 != 1u) {
    return out;
  }

  // Special case: GCC `_restgpr_31_x` / `_restfpr_31_x` (and `r1`-based `_restgpr0_31` / `_restfpr0_31`)
  // starts with interleaved `lwz r0, 4(base)` before `lwz r31, -4(base)` or `lfd f31, -8(base)`,
  // followed by `mtlr r0; [mr r1, r11;] blr`.
  const uint32_t lwz_r0_4 = (32u << 26) | (0u << 21) | (ra0 << 16) | 4u;
  const uint32_t stw_r0_4 = (36u << 26) | (0u << 21) | (ra0 << 16) | 4u;
  const uint32_t mr_r1_base = (31u << 26) | (ra0 << 21) | (1u << 16) | (ra0 << 11) | (444u << 1);
  auto match_mtlr_epilog = [&](size_t at_pos) -> bool {
    if (at_pos + 8u > n || rd_u32_be(buf + at_pos) != 0x7C0803A6u) return false;
    const uint32_t next_w = rd_u32_be(buf + at_pos + 4u);
    if (ra0 == 1u && next_w == 0x4E800020u) return true;  // GCC _restgpr0_K / _restfpr0_K omits `mr r1, r1`
    return at_pos + 12u <= n && next_w == mr_r1_base && rd_u32_be(buf + at_pos + 8u) == 0x4E800020u;
  };
  if (w0 == lwz_r0_4 && n >= 16) {
    const uint32_t w1 = rd_u32_be(buf + 4);
    const uint32_t lwz_r31 = (32u << 26) | (31u << 21) | (ra0 << 16) | static_cast<uint16_t>(-4);
    const uint32_t lfd_f31 = (50u << 26) | (31u << 21) | (ra0 << 16) | static_cast<uint16_t>(-8);
    if ((w1 == lwz_r31 || w1 == lfd_f31) && match_mtlr_epilog(8)) {
      out.kind = (w1 == lwz_r31) ? SledKind::RestoreGpr : SledKind::RestoreFpr;
      out.start_reg = 31u;
      out.base_reg = ra0;
      out.restores_lr_sp = true;
      return out;
    }
    return out;
  }

  if (reg0 < 14u || reg0 > 31u) {
    return out;
  }

  SledKind kind = SledKind::None;
  int32_t stride = 0;
  if (op0 == 36u) {  // stw
    kind = SledKind::SaveGpr;
    stride = 4;
  } else if (op0 == 32u) {  // lwz
    kind = SledKind::RestoreGpr;
    stride = 4;
  } else if (op0 == 54u) {  // stfd
    kind = SledKind::SaveFpr;
    stride = 8;
  } else if (op0 == 50u) {  // lfd
    kind = SledKind::RestoreFpr;
    stride = 8;
  } else {
    return out;
  }

  const int32_t expected_disp0 = -static_cast<int32_t>(32u - reg0) * stride;
  if (disp0 != expected_disp0) {
    return out;
  }

  const uint32_t count = 32u - reg0;
  size_t pos = 0;
  bool saw_interleaved_lwz_r0 = false;

  // Verify registers k = reg0..31 monotonically, allowing GCC's interleaved `lwz r0, 4(base)`
  // right before r31/f31 in `_restgpr_K_x` / `_restfpr_K_x`.
  for (uint32_t k = 0; k < count; ++k) {
    if (pos + 4u > n) return out;
    uint32_t wk = rd_u32_be(buf + pos);
    if (k + 1u == count && (kind == SledKind::RestoreGpr || kind == SledKind::RestoreFpr) && wk == lwz_r0_4) {
      saw_interleaved_lwz_r0 = true;
      pos += 4u;
      if (pos + 4u > n) return out;
      wk = rd_u32_be(buf + pos);
    }
    const uint32_t r = reg0 + k;
    const uint16_t expected_d = static_cast<uint16_t>(-static_cast<int32_t>(32u - r) * stride);
    const uint32_t expected_w = (op0 << 26) | (r << 21) | (ra0 << 16) | expected_d;
    if (wk != expected_w) {
      return out;
    }
    pos += 4u;
  }

  if (pos + 4u > n) return out;
  const uint32_t wt0 = rd_u32_be(buf + pos);

  // Interleaved `_restgpr_K_x` / `_restfpr_K_x` / `_restgpr0_K`: `mtlr r0; [mr r1, base;] blr`
  if (saw_interleaved_lwz_r0) {
    if (match_mtlr_epilog(pos)) {
      out.kind = kind;
      out.start_reg = reg0;
      out.base_reg = ra0;
      out.restores_lr_sp = true;
    }
    return out;
  }

  // Standard MWCC / GCC sled ending in `blr`.
  if (wt0 == 0x4E800020u) {
    out.kind = kind;
    out.start_reg = reg0;
    out.base_reg = ra0;
    return out;
  }

  // GCC `_savegpr_K_l` / `_savefpr_K_l` / `_savegpr0_K`: `stw r0, 4(base); blr`.
  if ((kind == SledKind::SaveGpr || kind == SledKind::SaveFpr) && pos + 8u <= n && wt0 == stw_r0_4 &&
      rd_u32_be(buf + pos + 4u) == 0x4E800020u) {
    out.kind = kind;
    out.start_reg = reg0;
    out.base_reg = ra0;
    out.saves_lr = true;
    return out;
  }

  // Non-interleaved `_restgpr_K_x` / `_restfpr_K_x` / `_restgpr0_K`: `lwz r0, 4(base); mtlr r0; [mr r1, base;] blr`.
  if ((kind == SledKind::RestoreGpr || kind == SledKind::RestoreFpr) && wt0 == lwz_r0_4 &&
      match_mtlr_epilog(pos + 4u)) {
    out.kind = kind;
    out.start_reg = reg0;
    out.base_reg = ra0;
    out.restores_lr_sp = true;
    return out;
  }

  return out;
}

bool extract_const_target(const LowLevelILInstruction& instr, uint64_t& out_target, bool& is_tail) {
  is_tail = false;
  if (instr.operation == LLIL_CALL) {
    const auto dest = instr.GetDestExpr<LLIL_CALL>();
    if (dest.operation == LLIL_CONST_PTR || dest.operation == LLIL_CONST) {
      out_target = static_cast<uint64_t>(dest.GetConstant());
      return true;
    }
  } else if (instr.operation == LLIL_TAILCALL) {
    const auto dest = instr.GetDestExpr<LLIL_TAILCALL>();
    if (dest.operation == LLIL_CONST_PTR || dest.operation == LLIL_CONST) {
      out_target = static_cast<uint64_t>(dest.GetConstant());
      is_tail = true;
      return true;
    }
  } else if (instr.operation == LLIL_JUMP) {
    const auto dest = instr.GetDestExpr<LLIL_JUMP>();
    if (dest.operation == LLIL_CONST_PTR || dest.operation == LLIL_CONST) {
      out_target = static_cast<uint64_t>(dest.GetConstant());
      is_tail = true;
      return true;
    }
  }
  return false;
}

void emit_inlined_sled(LowLevelILFunction* dst, const SledInfo& sled, bool is_tail, const ILSourceLocation& loc) {
  const uint32_t base_bn = ppc::gpr(sled.base_reg);
  auto addr_base = [&](int32_t disp) -> ExprId {
    return dst->Add(4, dst->Register(4, base_bn, loc), dst->Const(4, static_cast<uint32_t>(disp), loc), 0, loc);
  };

  for (uint32_t r = sled.start_reg; r <= 31u; ++r) {
    const int32_t stride = (sled.kind == SledKind::SaveFpr || sled.kind == SledKind::RestoreFpr) ? 8 : 4;
    const int32_t disp = -static_cast<int32_t>(32u - r) * stride;
    if (sled.kind == SledKind::SaveGpr) {
      dst->AddInstruction(dst->Store(4, addr_base(disp), dst->Register(4, ppc::gpr(r), loc), 0, loc));
    } else if (sled.kind == SledKind::RestoreGpr) {
      dst->AddInstruction(dst->SetRegister(4, ppc::gpr(r), dst->Load(4, addr_base(disp), 0, loc), 0, loc));
    } else if (sled.kind == SledKind::SaveFpr) {
      dst->AddInstruction(dst->Store(8, addr_base(disp), dst->Register(8, ppc::fpr(r), loc), 0, loc));
    } else if (sled.kind == SledKind::RestoreFpr) {
      dst->AddInstruction(dst->SetRegister(8, ppc::fpr(r), dst->Load(8, addr_base(disp), 0, loc), 0, loc));
    }
  }

  if (sled.saves_lr) {
    dst->AddInstruction(dst->Store(4, addr_base(4), dst->Register(4, ppc::REG_R0, loc), 0, loc));
  }
  if (sled.restores_lr_sp) {
    dst->AddInstruction(dst->SetRegister(4, ppc::REG_R0, dst->Load(4, addr_base(4), 0, loc), 0, loc));
    dst->AddInstruction(dst->SetRegister(4, ppc::REG_LR, dst->Register(4, ppc::REG_R0, loc), 0, loc));
    if (sled.base_reg != 1u) {
      dst->AddInstruction(dst->SetRegister(4, ppc::REG_R1, dst->Register(4, base_bn, loc), 0, loc));
    }
  }

  if (is_tail || sled.restores_lr_sp) {
    dst->AddInstruction(dst->Return(dst->Register(4, ppc::REG_LR, loc), loc));
  }
}

void run_inline_save_restore(Ref<AnalysisContext> ctx) {
  if (!ctx) return;
  auto fn = ctx->GetFunction();
  auto view = ctx->GetBinaryView();
  auto src = ctx->GetLiftedILFunction();
  if (!fn || !view || !src) return;
  auto plat = fn->GetPlatform();
  auto arch = fn->GetArchitecture();
  if (!is_gcwii_platform(plat) || !arch) return;

  // Don't inline a sled into itself!
  if (detect_save_restore_sled(view, fn->GetStart()).kind != SledKind::None) {
    return;
  }

  // Fast pre-scan: bail out with zero allocation if this function doesn't call any save/restore sled.
  struct Match {
    size_t instr_idx;
    SledInfo sled;
    bool is_tail;
  };
  std::vector<Match> matches;
  const size_t icount = src->GetInstructionCount();
  std::vector<int> match_at(icount, -1);
  for (size_t i = 0; i < icount; ++i) {
    const auto instr = src->GetInstruction(i);
    uint64_t target = 0;
    bool is_tail = false;
    if (!extract_const_target(instr, target, is_tail)) continue;
    const SledInfo sled = detect_save_restore_sled(view, target);
    if (sled.kind != SledKind::None) {
      match_at[i] = static_cast<int>(matches.size());
      matches.push_back(Match{i, sled, is_tail});
    }
  }
  if (matches.empty()) {
    return;
  }

  // Rebuild Lifted IL with every save/restore sled call/tail-jump expanded inline!
  Ref<LowLevelILFunction> dst = new LowLevelILFunction(arch, fn);
  dst->PrepareToCopyFunction(src);

  for (const auto& block : src->GetBasicBlocks()) {
    dst->PrepareToCopyBlock(block);
    for (size_t i = block->GetStart(); i < block->GetEnd(); ++i) {
      const auto instr = src->GetInstruction(i);
      dst->SetCurrentAddress(block->GetArchitecture(), instr.address);
      const int midx = (i < match_at.size()) ? match_at[i] : -1;
      if (midx >= 0) {
        emit_inlined_sled(dst, matches[midx].sled, matches[midx].is_tail, ILSourceLocation(instr));
      } else {
        dst->AddInstruction(instr.CopyTo(dst));
      }
    }
  }

  dst->Finalize();
  ctx->SetLiftedILFunction(dst);
}

}  // namespace

bool register_savegpr_activity(Workflow* fn_wf) {
  if (!fn_wf) return false;
  static const char* kCfg = R"({
    "name": "analysis.wii.inlineSaveRestore",
    "title": "Inline CodeWarrior Save/Restore Sleds",
    "description": "Inlines out-of-line CodeWarrior and GCC _savegpr/_restgpr/_savefpr/_restfpr register save/restore helpers into Lifted IL so stack frames and callee-saved registers resolve cleanly.",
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
  auto act = fn_wf->RegisterActivity(kCfg, run_inline_save_restore);
  return act && fn_wf->InsertAfter("core.function.generateLiftedIL", "analysis.wii.inlineSaveRestore");
}

}  // namespace wii::analysis
