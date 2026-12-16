#include <algorithm>
#include <cstdint>
#include <set>
#include <string>
#include <unordered_map>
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

// Recover Metrowerks CodeWarrior PPC32 jump-table switches ending in `mtctr rX; bctr`.
// Handles both:
//   1. Absolute pointer tables: cmplwi rIdx, N; bgt def; rlwinm rOff, rIdx, 2, 0, 29; lis/addi rTbl; lwzx rT, rTbl,
//   rOff; mtctr rT; bctr
//   2. Relative offset tables:  ... lwzx rT, rTbl, rOff; add rT, rT, rBase; mtctr rT; bctr
// Runs strictly AFTER `core.function.resetIndirectBranchesOnFullUpdate`.
void run_switch_recovery(Ref<AnalysisContext> ctx) {
  if (!ctx) return;
  auto fn = ctx->GetFunction();
  auto view = ctx->GetBinaryView();
  auto llil = ctx->GetLowLevelILFunction();
  if (!fn || !view || !llil) return;
  auto plat = fn->GetPlatform();
  auto arch = fn->GetArchitecture();
  if (!is_gcwii_platform(plat) || !arch) return;

  const uint64_t fn_start = fn->GetStart();
  const auto blocks = fn->GetBasicBlocks();
  if (blocks.empty()) return;

  for (const auto& bb : blocks) {
    if (bb->GetLength() < 8) continue;
    const uint64_t bctr_addr = bb->GetEnd() - 4;
    uint8_t last_bytes[4]{};
    if (view->Read(last_bytes, bctr_addr, 4) != 4) continue;
    // `bctr` = 0x4E800420 (exact unconditional indirect branch to CTR)
    if (rd_u32_be(last_bytes) != 0x4E800420u) continue;

    // Look back up to 24 instructions within this block (and single predecessor if small) for:
    //   - `mtctr rT` (0x7C0903A6 with rS = (w>>21)&31)
    //   - `lwzx rT, rBase, rIdx` (op=31, xo=23) or `add rT, rT, rRel` + `lwzx`
    //   - `rlwinm rIdx, rKey, 2, 0, 29` (shift left by 2)
    //   - `cmplwi crX, rKey, N` (op=10) in this block or immediate predecessor.
    const uint64_t scan_start = (bb->GetStart() + 96 < bb->GetEnd()) ? (bb->GetEnd() - 96) : bb->GetStart();
    const size_t scan_len = static_cast<size_t>(bb->GetEnd() - scan_start);
    DataBuffer code = view->ReadBuffer(scan_start, scan_len);
    if (code.GetLength() < 8) continue;
    const auto* p = static_cast<const uint8_t*>(code.GetData());
    const size_t nwords = code.GetLength() / 4;

    // Step 1: Find `mtctr rT` just before `bctr` (window of 8 instructions for MWCC scheduling).
    int mtctr_idx = -1;
    uint32_t ctr_reg = 0;
    for (int k = static_cast<int>(nwords) - 2; k >= 0 && k >= static_cast<int>(nwords) - 9; --k) {
      const uint32_t w = rd_u32_be(p + k * 4);
      if ((w & 0xFC1FFFFFu) == 0x7C0903A6u) {
        mtctr_idx = k;
        ctr_reg = (w >> 21) & 31u;
        break;
      }
    }
    if (mtctr_idx < 0) continue;

    // Classify which GPR(s) a PPC32 instruction writes (bitmask), covering update-form rA & lmw.
    auto written_gpr_mask = [](uint32_t w) -> uint32_t {
      const uint32_t op = w >> 26;
      const uint32_t rd = (w >> 21) & 31u;
      const uint32_t ra = (w >> 16) & 31u;
      if (op == 46u) {  // lmw rD..r31
        return ~((1u << rd) - 1u);
      }
      if (op == 7u || op == 8u || op == 12u || op == 13u || op == 14u || op == 15u || op == 32u || op == 34u ||
          op == 40u || op == 42u) {
        return 1u << rd;
      }
      if (op == 33u || op == 35u || op == 41u || op == 43u) {
        return (1u << rd) | (1u << ra);  // update-form loads
      }
      if (op == 37u || op == 39u || op == 45u || op == 49u || op == 51u || op == 53u || op == 55u || op == 57u ||
          op == 61u) {
        return 1u << ra;  // update-form stores / FP / PSQ update
      }
      if (op >= 20u && op <= 29u) {
        return 1u << ra;
      }
      if (op == 31u) {
        const uint32_t xo = (w >> 1) & 0x3FFu;
        if (xo == 24u || xo == 26u || xo == 28u || xo == 60u || xo == 124u || xo == 284u || xo == 316u || xo == 412u ||
            xo == 444u || xo == 476u || xo == 536u || xo == 792u || xo == 824u || xo == 922u || xo == 954u) {
          return 1u << ra;
        }
        if (xo == 55u || xo == 119u || xo == 311u || xo == 375u) {
          return (1u << rd) | (1u << ra);
        }
        if (xo == 183u || xo == 247u || xo == 439u || xo == 567u || xo == 631u || xo == 695u || xo == 759u) {
          return 1u << ra;
        }
        if (xo == 0u || xo == 4u || xo == 32u || xo == 54u || xo == 86u || xo == 144u || xo == 146u || xo == 150u ||
            xo == 151u || xo == 210u || xo == 215u || xo == 242u || xo == 246u || xo == 278u || xo == 306u ||
            xo == 407u || xo == 438u || xo == 467u || xo == 470u || xo == 512u || xo == 566u || xo == 598u ||
            xo == 661u || xo == 662u || xo == 663u || xo == 725u || xo == 727u || xo == 854u || xo == 918u ||
            xo == 982u || xo == 983u || xo == 1014u) {
          return 0u;
        }
        return 1u << rd;
      }
      return 0u;
    };

    // Step 2: Match jump-table load feeding `ctr_reg`:
    //   - Optional `add ctr_reg, rA, rB` (relative offset table)
    //   - `lwzx rLoad, rTbl, rOff` (op=31, xo=23) or `lhax rLoad, rTbl, rOff` (op=31, xo=343, 16-bit relative)
    //   - `addis rPtr, rOff, tbl@ha; lwz rLoad, tbl@l(rPtr)` (MWCC/GCC -O2 absolute table!)
    //   - `add rPtr, rTbl, rOff; lwz rLoad, 0(rPtr)`
    uint32_t load_reg = ctr_reg;
    uint32_t rel_base_reg = 0;
    bool is_relative = false;
    uint32_t entry_stride = 4u;  // 4 for lwzx/lwz, 2 for lhax
    int add_idx = -1;
    int load_idx = -1;
    uint32_t tbl_reg = 0;
    uint32_t off_reg = 0;
    uint32_t direct_table_va = 0;
    int32_t folded_disp = 0;

    for (int k = mtctr_idx - 1; k >= 0; --k) {
      const uint32_t w = rd_u32_be(p + k * 4);
      const uint32_t op = w >> 26;
      const uint32_t rd = (w >> 21) & 31u;
      const uint32_t ra = (w >> 16) & 31u;
      const uint32_t rb = (w >> 11) & 31u;
      const uint32_t xo = (w >> 1) & 0x3FFu;

      if (!is_relative && op == 31u && xo == 266u && rd == load_reg) {
        // Check if either operand comes from a preceding lwzx/lhax/lwz without intervening clobber.
        uint32_t clobbered = 0;
        for (int j = k - 1; j >= 0; --j) {
          const uint32_t wj = rd_u32_be(p + j * 4);
          const uint32_t opj = wj >> 26;
          const uint32_t xoj = (wj >> 1) & 0x3FFu;
          const uint32_t ld = (wj >> 21) & 31u;
          if ((opj == 31u && (xoj == 23u || xoj == 343u)) || opj == 32u || opj == 42u) {
            if (ld == ra && (clobbered & (1u << ra)) == 0) {
              load_reg = ra;
              rel_base_reg = rb;
              is_relative = true;
              add_idx = k;
              break;
            }
            if (ld == rb && (clobbered & (1u << rb)) == 0) {
              load_reg = rb;
              rel_base_reg = ra;
              is_relative = true;
              add_idx = k;
              break;
            }
          }
          clobbered |= written_gpr_mask(wj);
        }
        continue;
      }

      if (op == 31u && (xo == 23u || xo == 343u) && rd == load_reg) {  // lwzx / lhax
        load_idx = k;
        tbl_reg = ra;
        off_reg = rb;
        entry_stride = (xo == 343u) ? 2u : 4u;
        break;
      }
      if ((op == 32u || op == 42u) && rd == load_reg && ra != 0) {  // lwz / lha rLoad, disp(rPtr)
        const int32_t disp = static_cast<int16_t>(w & 0xFFFFu);
        // Trace rPtr back to `addis rPtr, rOff, tbl@ha` OR `add rPtr, rTbl, rOff` (with optional folded disp!).
        for (int j = k - 1; j >= 0; --j) {
          const uint32_t wj = rd_u32_be(p + j * 4);
          const uint32_t opj = wj >> 26;
          const uint32_t rdj = (wj >> 21) & 31u;
          const uint32_t raj = (wj >> 16) & 31u;
          const uint32_t rbj = (wj >> 11) & 31u;
          const uint32_t xoj = (wj >> 1) & 0x3FFu;
          if ((written_gpr_mask(wj) & (1u << ra)) == 0) continue;
          if (opj == 15u && rdj == ra && raj != 0) {  // addis rPtr, rOff, tbl@ha
            const uint32_t hi = (wj & 0xFFFFu) << 16;
            direct_table_va = static_cast<uint32_t>(static_cast<int64_t>(hi) + disp);
            off_reg = raj;
            load_idx = j;
            entry_stride = (op == 42u) ? 2u : 4u;
          } else if (opj == 31u && xoj == 266u && rdj == ra) {  // add rPtr, rTbl, rOff + optional disp(rPtr)
            tbl_reg = raj;
            off_reg = rbj;
            folded_disp = disp;
            load_idx = j;
            entry_stride = (op == 42u) ? 2u : 4u;
          }
          break;
        }
        if (load_idx >= 0) break;
      }
      if ((written_gpr_mask(w) & (1u << load_reg)) != 0) {
        break;  // load_reg defined by non-table instruction
      }
    }
    if (load_idx < 0) continue;

    // Step 3: Resolve constant table base via in-flight LLIL, local/predecessor lis+addi/ori scan,
    // or sound dominator + path-clobber proof (handles MWCC loop-hoisted GPRs & stack-spilled table bases!).
    auto is_call_insn = [](uint32_t w) -> bool {
      const uint32_t op = w >> 26;
      if (op == 18u && (w & 1u) != 0) return true;  // bl / bla
      if (op == 16u && (w & 1u) != 0) return true;  // bcl / bcla
      if (op == 19u && (w & 1u) != 0) {
        const uint32_t xo = (w >> 1) & 0x3FFu;
        if (xo == 16u || xo == 528u) return true;  // bclrl / bcctrl
      }
      return false;
    };
    auto is_caller_saved_gpr = [](uint32_t r) -> bool { return r == 0u || (r >= 3u && r <= 12u); };
    auto clobbers_reg = [&](uint32_t w, uint32_t r) -> bool {
      if ((written_gpr_mask(w) & (1u << r)) != 0) return true;
      return is_caller_saved_gpr(r) && is_call_insn(w);
    };

    auto scan_words_for_const = [&](const uint8_t* wp, int start_word_idx, uint32_t& reg_idx, bool& saw_lo,
                                    bool& is_ori, int32_t& lo, bool& saw_hi, uint32_t& hi, uint32_t& direct_li,
                                    int32_t* out_spill_disp = nullptr, int* out_spill_word_idx = nullptr) -> bool {
      for (int k = start_word_idx - 1; k >= 0; --k) {
        const uint32_t w = rd_u32_be(wp + k * 4);
        const uint32_t op = w >> 26;
        const uint32_t rd = (w >> 21) & 31u;
        const uint32_t ra = (w >> 16) & 31u;
        if (is_caller_saved_gpr(reg_idx) && is_call_insn(w)) {
          return false;  // caller-saved reg clobbered across call
        }
        if ((written_gpr_mask(w) & (1u << reg_idx)) == 0) continue;
        if (op == 24u && !saw_lo) {  // ori rA, rS, uimm
          lo = static_cast<int32_t>(w & 0xFFFFu);
          saw_lo = true;
          is_ori = true;
          reg_idx = rd;
        } else if (op == 14u && !saw_lo) {  // addi / li rd, ra, simm
          lo = static_cast<int16_t>(w & 0xFFFFu);
          saw_lo = true;
          if (ra == 0) {
            direct_li = static_cast<uint32_t>(lo);
            return true;
          }
          reg_idx = ra;
        } else if (op == 15u && ra == 0) {  // lis rd, simm
          hi = static_cast<uint32_t>(w & 0xFFFFu) << 16;
          saw_hi = true;
          return true;
        } else if (op == 31u && (((w >> 1) & 0x3FFu) == 444u) && rd == ((w >> 11) & 31u)) {  // mr rA, rS
          reg_idx = rd;
        } else if (op == 32u && rd == reg_idx && ra == 1u && !saw_lo && out_spill_disp) {  // lwz rD, disp(r1)
          const int32_t disp = static_cast<int16_t>(w & 0xFFFFu);
          if (disp >= 0) {
            *out_spill_disp = disp;
            if (out_spill_word_idx) *out_spill_word_idx = k;
          }
          return false;
        } else {
          return false;  // clobbered by non-constant op
        }
      }
      return true;  // reached start of block without clobber; caller may continue into predecessor
    };

    // Verify no instruction in any block strictly on a backward CFG path from `bb` to `def_bb`
    // (including loop back-edges re-entering `bb`) clobbers `tracked_reg`.
    auto path_free_of_reg_clobber = [&](const Ref<BasicBlock>& def_bb, uint32_t tracked_reg) -> bool {
      std::set<uint64_t> visited;
      std::vector<Ref<BasicBlock>> q;
      for (const auto& e : bb->GetIncomingEdges()) {
        if (!e.target) return false;
        if (e.target->GetStart() == def_bb->GetStart()) continue;
        if (visited.insert(e.target->GetStart()).second) q.push_back(e.target);
      }
      size_t head = 0;
      while (head < q.size()) {
        if (visited.size() > 2048u) return false;
        const auto cur = q[head++];
        if (cur->GetLength() > 4096) return false;
        // For `bb` itself on a self-loop back-edge, we also must verify no instruction in the entire
        // block clobbers `tracked_reg` (since `def_bb` precedes the loop!).
        DataBuffer cbuf = view->ReadBuffer(cur->GetStart(), static_cast<size_t>(cur->GetLength()));
        const auto* cp = static_cast<const uint8_t*>(cbuf.GetData());
        const size_t cn = cbuf.GetLength() / 4;
        for (size_t i = 0; i < cn; ++i) {
          if (clobbers_reg(rd_u32_be(cp + i * 4), tracked_reg)) return false;
        }
        const auto ins = cur->GetIncomingEdges();
        if (ins.empty()) return false;  // escaped without passing through def_bb!
        for (const auto& e : ins) {
          if (!e.target) return false;
          if (e.target->GetStart() == def_bb->GetStart()) continue;
          if (visited.insert(e.target->GetStart()).second) q.push_back(e.target);
        }
      }
      return true;
    };

    // Resolve a constant pointer spilled to `[r1 + spill_disp]` in a dominating block (MWCC megaswitches).
    auto resolve_stack_spill_const = [&](int32_t spill_disp, int reload_word_idx) -> uint32_t {
      if (blocks.size() > 4096u) return 0;
      const auto doms = bb->GetDominators();
      auto is_dom_of_bb = [&](uint64_t bstart) {
        for (const auto& d : doms) {
          if (d && d->GetStart() == bstart) return true;
        }
        return false;
      };

      // Check whether instruction `w` writes to (or takes the address of) `[r1 + spill_disp..spill_disp+3]`.
      auto touches_or_addrs_slot = [&](uint32_t w, bool& is_exact_stw, uint32_t& stw_src) -> bool {
        is_exact_stw = false;
        const uint32_t op = w >> 26;
        const uint32_t rs = (w >> 21) & 31u;
        const uint32_t ra = (w >> 16) & 31u;
        if (op == 14u && ra == 1u) {  // addi rD, r1, disp (direct address-taken of spill slot)
          const int32_t d = static_cast<int16_t>(w & 0xFFFFu);
          if (d >= spill_disp - 4 && d < spill_disp + 4) return true;
        }
        if (ra == 1u && (op == 36u || op == 37u || op == 38u || op == 39u || op == 44u || op == 45u || op == 47u ||
                         op == 52u || op == 53u || op == 54u || op == 55u || op == 60u || op == 61u)) {
          const int32_t d = static_cast<int16_t>(w & 0xFFFFu);
          if (op == 36u && d == spill_disp) {  // stw rS, spill_disp(r1)
            is_exact_stw = true;
            stw_src = rs;
            return true;
          }
          // Any overlapping store or stmw (op 47) to r1 invalidates the spill slot.
          if (op == 47u) {
            const int32_t stmw_sz = static_cast<int32_t>(32u - rs) * 4;
            return d < spill_disp + 4 && d + stmw_sz > spill_disp;
          }
          const int32_t st_sz =
              (op == 38u || op == 39u)
                  ? 1
                  : ((op == 44u || op == 45u) ? 2 : ((op == 36u || op == 37u || op == 52u || op == 53u) ? 4 : 8));
          if (d < spill_disp + 4 && d + st_sz > spill_disp) return true;
        }
        // Indexed store using r1 as base (stwx/stbx/sthx/stfsx/stfdx/psq_stx): conservatively reject.
        if (op == 31u && ra == 1u) {
          const uint32_t xo = (w >> 1) & 0x3FFu;
          if (xo == 151u || xo == 183u || xo == 215u || xo == 247u || xo == 407u || xo == 439u || xo == 663u ||
              xo == 695u || xo == 727u || xo == 759u || xo == 983u) {
            return true;
          }
        }
        return false;
      };

      bool have_store = false;
      uint32_t agreed_val = 0;
      Ref<BasicBlock> dom_store_bb;

      for (const auto& b : blocks) {
        if (!b || b->GetLength() < 4 || b->GetLength() > 4096) continue;
        DataBuffer bbuf = view->ReadBuffer(b->GetStart(), static_cast<size_t>(b->GetLength()));
        const auto* bp = static_cast<const uint8_t*>(bbuf.GetData());
        const size_t nw = bbuf.GetLength() / 4;
        for (size_t i = 0; i < nw; ++i) {
          const uint32_t w = rd_u32_be(bp + i * 4);
          // Reject dynamic stack pointer adjustment outside function entry/epilogue blocks.
          if ((written_gpr_mask(w) & (1u << 1)) != 0) {
            const uint32_t wop = w >> 26;
            const bool is_entry_frame = (b->GetStart() == fn_start && ((wop == 37u && ((w >> 16) & 31u) == 1u) ||
                                                                       (wop == 31u && (((w >> 1) & 0x3FFu) == 183u))));
            const bool is_epilog_r1 = (b->GetOutgoingEdges().empty());
            if (!is_entry_frame && !is_epilog_r1) return 0;
          }
          bool is_stw = false;
          uint32_t stw_src = 0;
          if (!touches_or_addrs_slot(w, is_stw, stw_src)) continue;
          if (!is_stw) return 0;  // overlapping store or address-taken of slot!
          // If this stw is inside `bb`, it must appear before the reload.
          if (b->GetStart() == bb->GetStart()) {
            const uint64_t stw_addr = b->GetStart() + i * 4u;
            const uint64_t reload_addr = scan_start + static_cast<uint64_t>(reload_word_idx) * 4u;
            if (stw_addr >= reload_addr) return 0;
          }
          // Resolve `stw_src` back in `b` (and immediate dominator if split).
          uint32_t sr = stw_src;
          bool s_lo = false, s_ori = false, s_hi = false;
          int32_t lo_v = 0;
          uint32_t hi_v = 0, dli_v = 0;
          if (!scan_words_for_const(bp, static_cast<int>(i), sr, s_lo, s_ori, lo_v, s_hi, hi_v, dli_v)) return 0;
          if (!s_hi && dli_v == 0) {
            if (auto idom = b->GetImmediateDominator(); idom && idom->GetLength() >= 4 && idom->GetLength() <= 4096) {
              DataBuffer ibuf = view->ReadBuffer(idom->GetStart(), static_cast<size_t>(idom->GetLength()));
              if (!scan_words_for_const(static_cast<const uint8_t*>(ibuf.GetData()),
                                        static_cast<int>(ibuf.GetLength() / 4), sr, s_lo, s_ori, lo_v, s_hi, hi_v,
                                        dli_v)) {
                return 0;
              }
            }
          }
          uint32_t val = 0;
          if (dli_v != 0) {
            val = dli_v;
          } else if (s_hi) {
            val =
                s_ori ? (hi_v | static_cast<uint32_t>(lo_v)) : static_cast<uint32_t>(static_cast<int64_t>(hi_v) + lo_v);
          } else {
            return 0;
          }
          if (!have_store) {
            agreed_val = val;
            have_store = true;
          } else if (agreed_val != val) {
            return 0;  // conflicting values stored to same spill slot!
          }
          if (is_dom_of_bb(b->GetStart())) dom_store_bb = b;
        }
      }
      return (have_store && dom_store_bb) ? agreed_val : 0u;
    };

    auto resolve_reg_const = [&](uint32_t reg_idx, uint64_t at_addr, int start_idx) -> uint32_t {
      const size_t llil_idx = llil->GetInstructionStart(arch, at_addr);
      if (llil_idx < llil->GetInstructionCount()) {
        const auto rv = llil->GetRegisterValueAtInstruction(ppc::gpr(reg_idx), llil_idx);
        if (rv.state == ConstantValue || rv.state == ConstantPointerValue) {
          return static_cast<uint32_t>(rv.value);
        }
      }
      uint32_t hi = 0;
      int32_t lo = 0;
      bool saw_lo = false;
      bool is_ori = false;
      bool saw_hi = false;
      uint32_t direct_li = 0;
      uint32_t cur_reg = reg_idx;
      int32_t spill_disp = -1;
      int spill_word_idx = -1;
      if (!scan_words_for_const(p, start_idx, cur_reg, saw_lo, is_ori, lo, saw_hi, hi, direct_li, &spill_disp,
                                &spill_word_idx)) {
        if (spill_disp >= 0) {
          return resolve_stack_spill_const(spill_disp, spill_word_idx);
        }
        return 0;
      }
      if (direct_li != 0) return direct_li;
      // If `bb` was longer than our 96-byte tail window, scan `[bb->GetStart(), scan_start)` too!
      if (!saw_hi && scan_start > bb->GetStart() && (scan_start - bb->GetStart()) <= 4096) {
        DataBuffer pfx = view->ReadBuffer(bb->GetStart(), static_cast<size_t>(scan_start - bb->GetStart()));
        int32_t pfx_spill = -1;
        int pfx_spill_idx = -1;
        if (!scan_words_for_const(static_cast<const uint8_t*>(pfx.GetData()), static_cast<int>(pfx.GetLength() / 4),
                                  cur_reg, saw_lo, is_ori, lo, saw_hi, hi, direct_li, &pfx_spill, &pfx_spill_idx)) {
          if (pfx_spill >= 0) {
            return resolve_stack_spill_const(pfx_spill, 0);
          }
          return 0;
        }
        if (direct_li != 0) return direct_li;
      }
      if (!saw_hi) {
        // 1. Check incoming predecessors up to depth 2 (handles hoisted `lis` before 1-2 range guards).
        auto resolve_in_preds = [&](auto&& self, const Ref<BasicBlock>& cur_bb, uint32_t in_reg, bool in_saw_lo,
                                    bool in_is_ori, int32_t in_lo, int depth, uint32_t& out_val) -> bool {
          if (depth <= 0 || !cur_bb) return false;
          const auto in_edges = cur_bb->GetIncomingEdges();
          if (in_edges.empty()) return false;
          bool have_val = false;
          uint32_t agreed = 0;
          for (const auto& edge : in_edges) {
            auto pb = edge.target;
            if (!pb || pb->GetStart() == cur_bb->GetStart() || pb->GetStart() == bb->GetStart() ||
                pb->GetLength() < 4 || pb->GetLength() > 2048) {
              return false;
            }
            DataBuffer pbuf = view->ReadBuffer(pb->GetStart(), static_cast<size_t>(pb->GetLength()));
            if (pbuf.GetLength() < 4) return false;
            uint32_t pr = in_reg;
            bool p_saw_lo = in_saw_lo, p_is_ori = in_is_ori, p_saw_hi = false;
            int32_t p_lo = in_lo;
            uint32_t p_hi = 0, p_dli = 0;
            if (!scan_words_for_const(static_cast<const uint8_t*>(pbuf.GetData()),
                                      static_cast<int>(pbuf.GetLength() / 4), pr, p_saw_lo, p_is_ori, p_lo, p_saw_hi,
                                      p_hi, p_dli)) {
              return false;
            }
            uint32_t val = 0;
            if (p_dli != 0) {
              val = p_dli;
            } else if (p_saw_hi) {
              val = p_is_ori ? (p_hi | static_cast<uint32_t>(p_lo))
                             : static_cast<uint32_t>(static_cast<int64_t>(p_hi) + p_lo);
            } else if (!self(self, pb, pr, p_saw_lo, p_is_ori, p_lo, depth - 1, val)) {
              return false;
            }
            if (!have_val) {
              agreed = val;
              have_val = true;
            } else if (agreed != val) {
              return false;
            }
          }
          if (!have_val) return false;
          out_val = agreed;
          return true;
        };
        uint32_t pred_val = 0;
        if (resolve_in_preds(resolve_in_preds, bb, cur_reg, saw_lo, is_ori, lo, 2, pred_val)) {
          return pred_val;
        }

        // 2. Sound dominator walk + path-clobber check (handles MWCC loop-invariant hoisted table bases!).
        Ref<BasicBlock> dom = bb->GetImmediateDominator();
        for (int hops = 0; hops < 32 && dom; ++hops) {
          if (dom->GetLength() < 4 || dom->GetLength() > 4096) break;
          DataBuffer dbuf = view->ReadBuffer(dom->GetStart(), static_cast<size_t>(dom->GetLength()));
          if (dbuf.GetLength() < 4) break;
          uint32_t dr = cur_reg;
          bool d_saw_lo = saw_lo, d_is_ori = is_ori, d_saw_hi = false;
          int32_t d_lo = lo;
          uint32_t d_hi = 0, d_dli = 0;
          if (!scan_words_for_const(static_cast<const uint8_t*>(dbuf.GetData()), static_cast<int>(dbuf.GetLength() / 4),
                                    dr, d_saw_lo, d_is_ori, d_lo, d_saw_hi, d_hi, d_dli)) {
            break;  // dominator clobbered `cur_reg` with a non-constant
          }
          if (d_dli != 0 || d_saw_hi) {
            if (path_free_of_reg_clobber(dom, cur_reg)) {
              return (d_dli != 0) ? d_dli
                                  : (d_is_ori ? (d_hi | static_cast<uint32_t>(d_lo))
                                              : static_cast<uint32_t>(static_cast<int64_t>(d_hi) + d_lo));
            }
            break;
          }
          // `dom` didn't touch `cur_reg`; keep climbing only if `dr` stayed identical.
          if (dr != cur_reg || d_saw_lo != saw_lo) break;
          Ref<BasicBlock> next_dom = dom->GetImmediateDominator();
          if (!next_dom || next_dom->GetStart() == dom->GetStart()) break;
          dom = next_dom;
        }
        return 0;
      }
      return is_ori ? (hi | static_cast<uint32_t>(lo)) : static_cast<uint32_t>(static_cast<int64_t>(hi) + lo);
    };

    const uint64_t load_addr = scan_start + static_cast<uint64_t>(load_idx) * 4u;
    uint32_t table_va = direct_table_va;
    if (table_va == 0) {
      // On PowerPC lwzx/lhax, rA == 0 means literal 0 (not GPR r0).
      if (tbl_reg != 0) {
        const uint32_t base = resolve_reg_const(tbl_reg, load_addr, load_idx);
        if (base != 0) table_va = static_cast<uint32_t>(static_cast<int64_t>(base) + folded_disp);
      }
      if (table_va == 0 || !view->IsValidOffset(table_va)) {
        std::swap(tbl_reg, off_reg);
        table_va = 0;
        if (tbl_reg != 0) {
          const uint32_t base = resolve_reg_const(tbl_reg, load_addr, load_idx);
          if (base != 0) table_va = static_cast<uint32_t>(static_cast<int64_t>(base) + folded_disp);
        }
      }
    }
    if (table_va == 0 || !view->IsValidOffset(table_va)) continue;

    uint32_t rel_base_va = 0;
    if (is_relative) {
      const int base_idx = (add_idx >= 0) ? add_idx : load_idx;
      const uint64_t add_addr = scan_start + static_cast<uint64_t>(base_idx) * 4u;
      rel_base_va = resolve_reg_const(rel_base_reg, add_addr, base_idx);
      if (rel_base_va == 0) rel_base_va = table_va;
    }

    // Step 4: Trace `off_reg` back through `rlwinm rOff, rKey, shift, mb, me` and `mr` copies
    // to find `key_reg`, then scan this block and up to 2 predecessor hops for the upper-bound check
    // (supporting both `bc` and early-return `bgtlr`/`bgelr`, full scheduled blocks, and skipping
    // signed lower-bound checks!).
    const uint32_t expected_sh = (entry_stride == 2u) ? 1u : 2u;
    uint32_t key_reg = off_reg;
    for (int k = load_idx - 1; k >= 0; --k) {
      const uint32_t w = rd_u32_be(p + k * 4);
      const uint32_t op = w >> 26;
      if (op == 21u) {  // rlwinm rA, rS, SH, MB, ME
        const uint32_t ra = (w >> 16) & 31u;
        const uint32_t rs = (w >> 21) & 31u;
        const uint32_t sh = (w >> 11) & 31u;
        const uint32_t mb = (w >> 6) & 31u;
        const uint32_t me = (w >> 1) & 31u;
        if (ra == key_reg && sh == expected_sh && mb <= me && me <= (31u - expected_sh)) {
          key_reg = rs;
          break;
        }
      } else if (op == 31u && (((w >> 1) & 0x3FFu) == 444u)) {  // mr rA, rS
        const uint32_t rs = (w >> 21) & 31u;
        const uint32_t ra = (w >> 16) & 31u;
        const uint32_t rb = (w >> 11) & 31u;
        if (ra == key_reg && rs == rb) {
          key_reg = rs;
        }
      } else if ((written_gpr_mask(w) & (1u << key_reg)) != 0) {
        break;
      }
    }

    auto writes_crf = [](uint32_t w, uint32_t crf) -> bool {
      const uint32_t op = w >> 26;
      if (op == 10u || op == 11u) return ((w >> 23) & 7u) == crf;
      if (op == 13u || op == 28u || op == 29u) return crf == 0u;                   // addic., andi., andis.
      if (op == 20u || op == 21u || op == 23u) return crf == 0u && (w & 1u) != 0;  // rlwimi., rlwinm., rlwnm.
      if (op == 19u) {
        const uint32_t xo = (w >> 1) & 0x3FFu;
        if (xo == 0u || xo == 33u || xo == 129u || xo == 193u || xo == 225u || xo == 257u || xo == 289u || xo == 417u ||
            xo == 449u) {
          return ((w >> 23) & 7u) == crf;  // mcrf / cr*
        }
      }
      if (op == 31u) {
        const uint32_t xo = (w >> 1) & 0x3FFu;
        if (xo == 0u || xo == 32u || xo == 512u) return ((w >> 23) & 7u) == crf;  // cmp/cmpl/mcrxr
        if (xo == 144u) return ((w >> (12u + (7u - crf))) & 1u) != 0;             // mtcrf CRM
        if (crf == 0u && (w & 1u) != 0) return true;                              // Rc=1 writes CR0
      }
      if (op == 63u) {
        const uint32_t xo = (w >> 1) & 0x3FFu;
        if (xo == 0u || xo == 32u || xo == 64u) return ((w >> 23) & 7u) == crf;  // fcmpu/fcmpo/mcrfs
        if (crf == 1u && (w & 1u) != 0) return true;                             // FP Rc=1 writes CR1
      }
      return false;
    };

    uint32_t bound_entries = 0;
    auto scan_block_for_bound = [&](const Ref<BasicBlock>& b, uint64_t fallthrough_child_start) {
      if (!b || b->GetLength() < 4 || b->GetLength() > 2048) return;
      DataBuffer bbuf = view->ReadBuffer(b->GetStart(), static_cast<size_t>(b->GetLength()));
      const auto* bp = static_cast<const uint8_t*>(bbuf.GetData());
      const size_t nw = bbuf.GetLength() / 4;
      for (int k = static_cast<int>(nw) - 1; k >= 0; --k) {
        const uint32_t w = rd_u32_be(bp + k * 4);
        const uint32_t op = w >> 26;
        const uint32_t ra = (w >> 16) & 31u;
        if ((op == 10u || op == 11u) && (ra == key_reg || ra == off_reg)) {  // cmplwi / cmpwi
          const bool is_signed = (op == 11u);
          const uint32_t crf = (w >> 23) & 7u;
          int32_t raw_imm = is_signed ? static_cast<int16_t>(w & 0xFFFFu) : static_cast<int32_t>(w & 0xFFFFu);
          if (raw_imm <= 0) continue;
          uint32_t imm = static_cast<uint32_t>(raw_imm);
          if (ra == off_reg && off_reg != key_reg) {
            if (imm < entry_stride || (imm & (entry_stride - 1u)) != 0) continue;
            imm /= entry_stride;
          }
          if (imm == 0 || imm > 512u) continue;

          // Scan forward through the rest of the block until crf is clobbered for matching range branch:
          // supports BOTH `bc` (op 16) and `bgtlr`/`bgelr`/`blelr`/`bltlr` (op 19, xo 16)!
          uint32_t count = 0;
          for (size_t j = static_cast<size_t>(k) + 1; j < nw; ++j) {
            const uint32_t br = rd_u32_be(bp + j * 4);
            const uint32_t bop = br >> 26;
            const bool is_bc = (bop == 16u);
            const bool is_bclr = (bop == 19u && (((br >> 1) & 0x3FFu) == 16u) && (br & 1u) == 0);
            if (is_bc || is_bclr) {
              const uint32_t bi_full = (br >> 16) & 31u;
              if ((bi_full >> 2) != crf) continue;
              const uint32_t bo_m = ((br >> 21) & 31u) & 0x1Cu;
              const uint32_t bi = bi_full & 3u;
              if (bo_m != 4u && bo_m != 12u) continue;
              if (bi != 0u && bi != 1u) continue;  // ignore beq/bne/bso

              // Branch condition polarity:
              //   bo_m==12, bi==0 -> blt (key < imm)   | bo_m==4, bi==0 -> bge (key >= imm)
              //   bo_m==12, bi==1 -> bgt (key > imm)   | bo_m==4, bi==1 -> ble (key <= imm)
              const bool is_lt_or_le = (bo_m == 12u && bi == 0u) || (bo_m == 4u && bi == 1u);
              if (is_bclr) {
                // Early-return default guard (`bgtlr` / `bgelr`): taken exits to LR, fallthrough enters switch!
                // Therefore the taken condition MUST be an upper-bound exit (bgt/bge, NOT blt/ble)!
                if (is_lt_or_le) continue;
                count = (bi == 0u) ? imm : (imm + 1u);
                break;
              }
              // For `bc`, check whether the taken target leads toward the switch or away to default.
              int32_t bd = static_cast<int16_t>(br & 0xFFFCu);
              const uint64_t taken_va = (br & 2u) ? static_cast<uint64_t>(static_cast<uint32_t>(bd))
                                                  : ((b->GetStart() + j * 4u + bd) & 0xFFFFFFFFULL);
              const bool taken_is_switch = (fallthrough_child_start != 0 && taken_va == fallthrough_child_start);
              // Upper-bound check requires `taken_is_switch == is_lt_or_le`:
              //   - `bge/bgt default` (taken_is_switch=false, is_lt_or_le=false)
              //   - `blt/ble switch`  (taken_is_switch=true,  is_lt_or_le=true)
              // Reject lower-bound guards (`blt/ble default` or `bge/bgt switch`) for both signed and unsigned!
              if (taken_is_switch != is_lt_or_le) {
                continue;
              }
              // Unsigned/signed upper-bound check:
              //   `bge default` / `blt switch` -> imm entries (0..imm-1)
              //   `bgt default` / `ble switch` -> imm + 1 entries (0..imm)
              count = (bi == 0u) ? imm : (imm + 1u);
              break;
            }
            if (writes_crf(br, crf)) break;
          }
          if (count != 0) {
            bound_entries = count;
            return;
          }
        }
      }
    };

    scan_block_for_bound(bb, 0);
    if (bound_entries == 0) {
      std::set<uint64_t> seen_bb;
      seen_bb.insert(bb->GetStart());
      // Inspect 1-hop and 2-hop predecessors cleanly.
      std::vector<std::pair<Ref<BasicBlock>, uint64_t>> hop1;
      for (const auto& edge : bb->GetIncomingEdges()) {
        if (edge.target && seen_bb.insert(edge.target->GetStart()).second) {
          scan_block_for_bound(edge.target, bb->GetStart());
          if (bound_entries != 0) break;
          hop1.emplace_back(edge.target, bb->GetStart());
        }
      }
      if (bound_entries == 0) {
        for (const auto& [p1, _] : hop1) {
          for (const auto& e2 : p1->GetIncomingEdges()) {
            if (e2.target && seen_bb.insert(e2.target->GetStart()).second) {
              scan_block_for_bound(e2.target, p1->GetStart());
              if (bound_entries != 0) break;
            }
          }
          if (bound_entries != 0) break;
        }
      }
    }
    if (bound_entries < 2 || bound_entries > 512) continue;

    // Step 5: Read jump-table entries and strictly validate every target is executable, plausible,
    // and NOT an unrelated function-pointer dispatch table!
    const size_t tbytes = static_cast<size_t>(bound_entries) * entry_stride;
    DataBuffer tbuf = view->ReadBuffer(table_va, tbytes);
    if (tbuf.GetLength() < tbytes) continue;
    const auto* tp = static_cast<const uint8_t*>(tbuf.GetData());

    auto looks_like_fn_prologue = [&](uint32_t addr) -> bool {
      if (addr == fn_start) return false;
      uint8_t pb[8]{};
      if (view->Read(pb, addr, 8) != 8) return false;
      const uint32_t w0 = rd_u32_be(pb);
      const uint32_t w1 = rd_u32_be(pb + 4);
      // `stwu r1, -N(r1)` followed by `mflr r0` (canonical separate function prologue)
      return (w0 >> 16) == 0x9421u && static_cast<int16_t>(w0 & 0xFFFFu) < 0 && w1 == 0x7C0802A6u;
    };

    std::vector<ArchAndAddr> targets;
    std::set<uint64_t> seen;
    bool valid = true;
    size_t prologue_hits = 0;
    for (uint32_t idx = 0; idx < bound_entries; ++idx) {
      uint32_t tgt = 0;
      if (entry_stride == 2u) {
        const int32_t rel16 = static_cast<int16_t>(rd_u16_be(tp + idx * 2u));
        tgt = static_cast<uint32_t>(static_cast<int64_t>(rel_base_va) + rel16);
      } else {
        const uint32_t raw_ent = rd_u32_be(tp + idx * 4u);
        tgt = is_relative ? static_cast<uint32_t>(rel_base_va + raw_ent) : raw_ent;
      }
      if ((tgt & 3u) != 0 || !view->IsOffsetExecutable(tgt)) {
        valid = false;
        break;
      }
      const uint64_t tgt64 = tgt;
      if (tgt64 + 0x4000ull < fn_start || tgt64 > fn_start + 0x40000ull) {
        valid = false;
        break;
      }
      if (looks_like_fn_prologue(tgt)) ++prologue_hits;
      if (seen.insert(tgt).second) {
        targets.emplace_back(arch, tgt);
      }
    }
    if (!valid || targets.size() < 2 || prologue_hits * 2 >= bound_entries) continue;

    // Respect user-defined indirect branches and avoid redundant updates.
    const auto existing = fn->GetIndirectBranchesAt(arch, bctr_addr);
    bool has_user_branch = false;
    std::set<uint64_t> existing_set;
    for (const auto& ib : existing) {
      if (!ib.autoDefined) {
        has_user_branch = true;
        break;
      }
      existing_set.insert(ib.destAddr);
    }
    if (has_user_branch || existing_set == seen) continue;

    fn->SetAutoIndirectBranches(arch, bctr_addr, targets);
  }
}

}  // namespace

bool register_switch_activity(Workflow* fn_wf) {
  if (!fn_wf) return false;
  static const char* kCfg = R"({
    "name": "analysis.wii.switchRecovery",
    "title": "Recover CodeWarrior PPC32 Jump-Table Switches",
    "description": "Recovers Metrowerks CodeWarrior rlwinm-masked and dense bctr jump tables after resetIndirectBranchesOnFullUpdate.",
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
  auto act = fn_wf->RegisterActivity(kCfg, run_switch_recovery);
  return act && fn_wf->Insert("core.function.generateMediumLevelIL", "analysis.wii.switchRecovery");
}

}  // namespace wii::analysis
