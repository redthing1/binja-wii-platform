#pragma once

#include <cstdint>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "binaryninjaapi.h"

namespace wii::dsp {

enum class DspTriState : uint8_t {
  False = 0,
  True = 1,
  Unknown = 2,
};

// Tracked hardware modal state at a given DSP instruction address.
struct DspModalState {
  DspTriState sxm_40 = DspTriState::True;  // SR.SXM: SET40 (True) vs SET16 (False) vs Unknown
  DspTriState am_m0 = DspTriState::False;  // SR.AM:  M0 x1 (True) vs M2 x2 (False) vs Unknown
  DspTriState su_15 = DspTriState::False;  // SR.SU:  SET15 (True) vs CLR15 (False) vs Unknown
  bool cr_known = false;
  uint8_t cr_page = 0xFFu;                           // Known $cr[0..7] page for LRS/SRS/SRSH folding
  bool wr_linear[4] = {false, false, false, false};  // true ONLY when $wrN is proven == 0xFFFF (linear pointer)
  bool prod_m2_zero = false;                         // true ONLY when $prod.m2 == 0 and $prod is 40-bit sign-extended
  bool ac_fits_s32[2] = {false, false};              // true ONLY when $acX == (int64_t)(int32_t)acc (no SAT16 clamp)

  static DspModalState Unknown() {
    DspModalState m;
    m.sxm_40 = DspTriState::Unknown;
    m.am_m0 = DspTriState::Unknown;
    m.su_15 = DspTriState::Unknown;
    return m;
  }
};

// Hardware loop descriptor for LOOP / LOOPI / BLOOP / BLOOPI.
struct DspLoopDesc {
  uint64_t header_va = 0;      // Address of LOOP/LOOPI/BLOOP/BLOOPI instruction
  uint64_t body_start_va = 0;  // Address of first instruction in loop body
  uint64_t body_last_va = 0;   // Address of last instruction in loop body (inclusive)
  uint64_t after_va = 0;       // Address immediately after body_last_va
  uint8_t depth = 0;           // Nesting depth 0..3 -> synthetic counter DSP_REG_LC0..LC3
  bool count_is_imm = false;
  uint16_t count_imm = 0;
  uint8_t count_reg = 0;
  bool zero_count = false;  // LOOPI #0 / BLOOPI #0 (hardware skips body immediately)
  bool guarded = false;     // IFcc-guarded header or non-dominating shared tail (skip unconditional tail lowering)
};

// Optional inter-procedural callee modal summaries (persistent SR/CR/WR across CALL/CALLR).
struct DspCallSummaries {
  std::unordered_map<uint64_t, DspModalState> callee_exit;
  DspModalState indirect_exit = DspModalState::Unknown();
  bool has_indirect_exit = false;
  // Used only during optimistic fixed-point solving so unvisited internal callees don't poison callers on iter 0.
  const std::unordered_set<uint64_t>* known_funcs = nullptr;
  bool defer_unvisited_calls = false;
};

// Function-level modal & hardware-loop context rebuilt per LiftFunction invocation.
struct DspFnCtx {
  std::unordered_map<uint64_t, DspModalState> modal_at;
  std::vector<DspLoopDesc> loops;
  std::unordered_map<uint64_t, size_t> loop_by_header;
  std::unordered_map<uint64_t, std::vector<size_t>> loops_ending_at;
  std::unordered_set<uint64_t> valid_insn_vas;  // Every decoded instruction start VA across the function's blocks

  // Inter-procedural outputs populated when analyzing a function:
  bool has_exit = false;
  DspModalState exit_state = DspModalState::Unknown();
  std::vector<std::pair<uint64_t, DspModalState>> direct_calls;  // (target_va, state at callsite)
  std::vector<std::pair<uint64_t, DspModalState>> tail_jumps;    // (target_va outside fn, state at jmp)
  std::vector<DspModalState> indirect_calls;                     // state at CALLR / JR sites
};

// Populate DspFnCtx using exact instruction-level CFG dataflow (handles intra-block loops,
// LOOPI #0 / BLOOPI #0 zero-skips, IFcc guards, and inter-procedural CALL summaries cleanly).
void analyze_dsp_function_context(BinaryNinja::BinaryView* view, uint64_t fn_entry_va,
                                  const std::vector<BinaryNinja::Ref<BinaryNinja::BasicBlock>>& blocks, DspFnCtx& out,
                                  const DspModalState* entry_override = nullptr,
                                  const DspCallSummaries* call_summaries = nullptr);

// Query persisted inter-procedural modal state (`wii.dsp_modal`) for a DSP function.
bool query_dsp_fn_modal(BinaryNinja::BinaryView* view, uint64_t fn_entry_va, DspModalState& out_entry,
                        DspCallSummaries& out_summaries);

// Module workflow activity (`analysis.wii.dspModal`): derives steady-state modal defaults from the
// microcode's own reset vector, solves sound inter-procedural fixed-point modal state across all
// discovered gc-dsp functions, persists `wii.dsp_modal` metadata, and reanalyzes affected functions.
void run_dsp_modal_workflow(BinaryNinja::Ref<BinaryNinja::AnalysisContext> ctx);

}  // namespace wii::dsp
