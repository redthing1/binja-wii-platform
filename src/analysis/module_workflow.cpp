#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "analysis/workflows.hpp"
#include "binaryninjaapi.h"
#include "data/gx_db.hpp"
#include "data/ios_db.hpp"
#include "data/sdk_types.hpp"
#include "dsp/context.hpp"
#include "mediumlevelilinstruction.h"
#include "platform/gcwii_platform.hpp"
#include "ppc/registers.hpp"
#include "util.hpp"

namespace wii::analysis {

using namespace BinaryNinja;

namespace {

bool is_ram_addr(uint32_t a) { return (a >= 0x80000000u && a < 0x84000000u) || (a >= 0x90000000u && a < 0x98000000u); }

// ---------------------------------------------------------------------------
// 1. CodeWarrior `extabindex` / `extab` Function & Destructor Discovery
// ---------------------------------------------------------------------------
// Every CodeWarrior C++ binary (even stripped DOLs!) emits a sorted table of 12-byte
// `extabindex` records `{ u32 func_va, u32 func_size, u32 extab_va }` terminated by
// `{ 0, 0, 0 }` (and referenced by `__eti_init_info`). Scanning data sections for
// monotonically increasing 12-byte runs of valid executable function spans recovers
// nearly 100% of C++ functions and exact boundaries with zero false positives!
void discover_extabindex(BinaryView* view, Platform* plat) {
  std::set<uint32_t> discovered_funcs;
  std::set<uint32_t> discovered_dtors;

  auto scan_table = [&](uint64_t start_va, const uint8_t* p, size_t len) {
    size_t i = 0;
    while (i + 36 <= len) {  // require >= 3 consecutive valid 12-byte entries
      uint32_t prev_end = 0;
      size_t run = 0;
      size_t pos = i;
      bool saw_sentinel = false;
      while (pos + 12 <= len) {
        const uint32_t fva = rd_u32_be(p + pos);
        const uint32_t fsz = rd_u32_be(p + pos + 4);
        const uint32_t eva = rd_u32_be(p + pos + 8);
        if (fva == 0 && fsz == 0 && eva == 0) {
          saw_sentinel = true;
          break;  // sentinel terminator
        }
        if ((fva & 3u) != 0 || (fsz & 3u) != 0 || fsz == 0 || fsz > 0x200000u) break;
        if (!is_ram_addr(fva) || !is_ram_addr(fva + fsz - 4u)) break;
        if (!view->IsOffsetExecutable(fva) || !view->IsOffsetExecutable(fva + fsz - 4u)) break;
        if (fva < prev_end) break;  // must be strictly non-overlapping & monotonically sorted!
        if (eva != 0 && (!is_ram_addr(eva) || !view->IsValidOffset(eva) || view->IsOffsetExecutable(eva))) {
          break;
        }
        prev_end = fva + fsz;
        ++run;
        pos += 12;
      }

      if (run >= 3 && (saw_sentinel || pos + 12 > len || run >= 8)) {
        const uint64_t tbl_va = start_va + i;
        if (!view->GetSymbolByAddress(tbl_va)) {
          view->DefineAutoSymbol(
              new Symbol(DataSymbol, "extabindex_" + hex_u32(static_cast<uint32_t>(tbl_va)), tbl_va));
        }
        for (size_t k = 0; k < run; ++k) {
          const uint32_t fva = rd_u32_be(p + i + k * 12);
          const uint32_t eva = rd_u32_be(p + i + k * 12 + 8);
          discovered_funcs.insert(fva);

          // Parse compact CodeWarrior extab action record for C++ destructor function pointers:
          // Skip 8-byte header, advance past 2-byte-aligned PC-range table (terminated by 0x0000),
          // then inspect action entries (0x01/0x02/0x03/0x05 carry a 4-byte dtor VA).
          if (eva != 0) {
            uint8_t eb[256]{};
            const size_t en = view->Read(eb, eva, sizeof(eb));
            if (en >= 16) {
              // Skip PC-range entries (6 bytes each on PPC MWCC) until 2-byte 0x0000 terminator.
              size_t off = 8;
              while (off + 2 <= en && rd_u16_be(eb + off) != 0) {
                off += 6;
              }
              if (off + 2 <= en && rd_u16_be(eb + off) == 0) {
                off += 2;  // past terminator into action table
                for (int steps = 0; steps < 16 && off + 6 <= en; ++steps) {
                  const bool is_end = (eb[off] & 0x80u) != 0;  // EXACTION_ENDBIT
                  const uint8_t act = eb[off] & 0x7Fu;
                  if (act == 0x01u || act == 0x02u || act == 0x03u || act == 0x05u) {
                    const size_t dtor_off = (act == 0x02u) ? (off + 10) : (off + 6);
                    if (dtor_off + 4 <= en) {
                      const uint32_t cand = rd_u32_be(eb + dtor_off);
                      if ((cand & 3u) == 0 && is_ram_addr(cand) && view->IsOffsetExecutable(cand)) {
                        discovered_dtors.insert(cand);
                      }
                      off = dtor_off + 4;
                    } else {
                      break;
                    }
                  } else {
                    break;
                  }
                  if (is_end) break;
                }
              }
            }
          }
        }
        i = pos + (saw_sentinel ? 12 : 0);
        if (i == pos) i += 4;
      } else {
        i += 4;
      }
    }
  };

  for (const auto& sec : view->GetSections()) {
    const std::string& sname = sec->GetName();
    if (sname == "OSGlobals" || sname.rfind(".bss", 0) == 0 || sname == ".extern" || sec->GetType() == "MMIO") {
      continue;
    }
    const auto sem = sec->GetSemantics();
    if (sem == ReadOnlyCodeSectionSemantics || sem == ExternalSectionSemantics) continue;
    const uint64_t slen = sec->GetLength();
    if (slen < 36 || slen > 8u * 1024u * 1024u) continue;
    // Prioritize named extabindex sections or general rodata/data sections.
    DataBuffer buf = view->ReadBuffer(sec->GetStart(), static_cast<size_t>(slen));
    if (buf.GetLength() < 36) continue;
    scan_table(sec->GetStart(), static_cast<const uint8_t*>(buf.GetData()), buf.GetLength());
  }

  for (uint32_t fva : discovered_funcs) {
    if (!view->GetAnalysisFunction(plat, fva)) {
      view->AddFunctionForAnalysis(plat, fva);
    }
  }
  for (uint32_t dva : discovered_dtors) {
    if (!view->GetAnalysisFunction(plat, dva)) {
      view->AddFunctionForAnalysis(plat, dva);
    }
  }
}

// ---------------------------------------------------------------------------
// 2. `.ctors` / `.dtors` Static Constructor Pointer Table Discovery
// ---------------------------------------------------------------------------
void discover_ctors(BinaryView* view, Platform* plat) {
  for (const auto& sec : view->GetSections()) {
    const std::string& n = sec->GetName();
    if (n != ".ctors" && n != ".dtors" && n != ".init_array" && n != ".fini_array") continue;
    const uint64_t slen = sec->GetLength();
    if (slen < 4 || slen > 1024 * 1024) continue;
    DataBuffer buf = view->ReadBuffer(sec->GetStart(), static_cast<size_t>(slen));
    const auto* p = static_cast<const uint8_t*>(buf.GetData());
    for (size_t off = 0; off + 4 <= buf.GetLength(); off += 4) {
      const uint32_t va = rd_u32_be(p + off);
      if (va == 0 || va == 0xFFFFFFFFu) continue;
      if ((va & 3u) == 0 && is_ram_addr(va) && view->IsOffsetExecutable(va)) {
        if (!view->GetAnalysisFunction(plat, va)) {
          view->AddFunctionForAnalysis(plat, va);
        }
      }
    }
  }
}

// ---------------------------------------------------------------------------
// 3. `OSInitFastCast` / Global GQR2..7 Auto-Discovery
// ---------------------------------------------------------------------------
// Dolphin / Revolution SDK's `OSInitFastCast()` sets GQR2..5 to:
//   GQR2 = 0x00040004 (u8)
//   GQR3 = 0x00050005 (u16)
//   GQR4 = 0x00060006 (s8)
//   GQR5 = 0x00070007 (s16)
// Scanning executable segments for small clusters writing constant values to GQR2..5
// discovers fast-cast GQR defaults even in completely stripped retail DOLs!
void step_const_reg_tracking(uint32_t w, uint32_t reg_val[32], bool reg_known[32]) {
  const uint32_t op = w >> 26;
  if (op == 14u) {  // li / addi rD, rA, simm
    const uint32_t rd = (w >> 21) & 31u;
    const uint32_t ra = (w >> 16) & 31u;
    const int32_t simm = static_cast<int16_t>(w & 0xFFFFu);
    if (ra == 0) {
      reg_val[rd] = static_cast<uint32_t>(simm);
      reg_known[rd] = true;
    } else if (reg_known[ra]) {
      reg_val[rd] = static_cast<uint32_t>(static_cast<int64_t>(reg_val[ra]) + simm);
      reg_known[rd] = true;
    } else {
      reg_known[rd] = false;
    }
  } else if (op == 15u) {  // lis / addis rD, rA, simm
    const uint32_t rd = (w >> 21) & 31u;
    const uint32_t ra = (w >> 16) & 31u;
    const uint32_t u = (w & 0xFFFFu) << 16;
    if (ra == 0) {
      reg_val[rd] = u;
      reg_known[rd] = true;
    } else if (reg_known[ra]) {
      reg_val[rd] = reg_val[ra] + u;
      reg_known[rd] = true;
    } else {
      reg_known[rd] = false;
    }
  } else if (op == 24u || op == 25u) {  // ori / oris rA, rS, uimm
    const uint32_t rs = (w >> 21) & 31u;
    const uint32_t ra = (w >> 16) & 31u;
    const uint32_t imm = (op == 25u) ? ((w & 0xFFFFu) << 16) : (w & 0xFFFFu);
    if (reg_known[rs]) {
      reg_val[ra] = reg_val[rs] | imm;
      reg_known[ra] = true;
    } else {
      reg_known[ra] = false;
    }
  } else if (op == 16u || op == 18u || op == 19u) {
    std::memset(reg_known, 0, sizeof(bool) * 32);
  } else if (op >= 20u && op <= 29u) {
    reg_known[(w >> 16) & 31u] = false;
  } else if (op == 7u || op == 8u || op == 12u || op == 13u || op == 32u || op == 33u || op == 34u || op == 35u ||
             op == 40u || op == 41u || op == 42u || op == 43u || op == 46u) {
    reg_known[(w >> 21) & 31u] = false;
    if (op == 33u || op == 35u || op == 41u || op == 43u) {
      reg_known[(w >> 16) & 31u] = false;  // update-form loads also write rA
    }
  } else if (op == 37u || op == 39u || op == 45u || op == 49u || op == 51u || op == 53u || op == 55u || op == 57u ||
             op == 61u) {
    reg_known[(w >> 16) & 31u] = false;  // update-form stores/FP/PSQ write rA
  } else if (op == 31u) {
    const uint32_t xo = (w >> 1) & 0x3FFu;
    if (xo == 467u) return;  // mtspr does not write a GPR
    const uint32_t rd = (w >> 21) & 31u;
    const uint32_t ra = (w >> 16) & 31u;
    if (xo == 444u && rd == ((w >> 11) & 31u)) {  // mr rA, rS
      reg_val[ra] = reg_val[rd];
      reg_known[ra] = reg_known[rd];
    } else if (xo == 24u || xo == 26u || xo == 28u || xo == 60u || xo == 124u || xo == 284u || xo == 316u ||
               xo == 412u || xo == 444u || xo == 476u || xo == 536u || xo == 792u || xo == 824u || xo == 922u ||
               xo == 954u) {
      reg_known[ra] = false;
    } else if (xo == 55u || xo == 119u || xo == 311u || xo == 375u) {
      reg_known[rd] = false;
      reg_known[ra] = false;
    } else if (xo == 183u || xo == 247u || xo == 439u || xo == 567u || xo == 631u || xo == 695u || xo == 759u) {
      reg_known[ra] = false;
    } else if (xo != 0u && xo != 32u && xo != 151u && xo != 215u && xo != 407u && xo != 663u && xo != 727u &&
               xo != 983u) {
      reg_known[rd] = false;
    }
  }
}

void discover_fastcast_gqrs(BinaryView* view) {
  // Don't overwrite already discovered/user GQR metadata.
  if (query_u64_metadata(view, "wii.gqr.2").has_value()) return;

  for (const auto& seg : view->GetSegments()) {
    if (!(seg->GetFlags() & SegmentExecutable)) continue;
    if (seg->GetLength() < 32 || seg->GetLength() > 16u * 1024u * 1024u) continue;
    DataBuffer buf = view->ReadBuffer(seg->GetStart(), static_cast<size_t>(seg->GetLength()));
    const auto* p = static_cast<const uint8_t*>(buf.GetData());
    const size_t nwords = buf.GetLength() / 4;

    uint32_t reg_val[32]{};
    bool reg_known[32]{};

    for (size_t i = 0; i < nwords; ++i) {
      const uint32_t w = rd_u32_be(p + i * 4);
      const uint32_t op = w >> 26;
      if (op == 31u && (((w >> 1) & 0x3FFu) == 467u)) {  // mtspr
        const uint32_t rs = (w >> 21) & 31u;
        const uint32_t spr = ((w >> 16) & 31u) | (((w >> 11) & 31u) << 5);
        if (spr == 914u && reg_known[rs] && reg_val[rs] == 0x00040004u) {
          // Look ahead up to 20 instructions for GQR3=0x00050005, GQR4=0x00060006, GQR5=0x00070007!
          std::map<uint32_t, uint32_t> found_gqrs;
          found_gqrs[2] = 0x00040004u;
          uint32_t rv2[32];
          bool rk2[32];
          std::memcpy(rv2, reg_val, sizeof(rv2));
          std::memcpy(rk2, reg_known, sizeof(rk2));
          for (size_t j = i + 1; j < nwords && j <= i + 20; ++j) {
            const uint32_t wj = rd_u32_be(p + j * 4);
            if (wj == 0x4E800020u) break;  // blr
            const uint32_t opj = wj >> 26;
            if (opj == 31u && (((wj >> 1) & 0x3FFu) == 467u)) {
              const uint32_t s = (wj >> 21) & 31u;
              const uint32_t sprj = ((wj >> 16) & 31u) | (((wj >> 11) & 31u) << 5);
              if (sprj >= 914u && sprj <= 919u && rk2[s]) {
                found_gqrs[sprj - 912u] = rv2[s];
              }
            } else {
              step_const_reg_tracking(wj, rv2, rk2);
            }
          }
          if (found_gqrs.count(3) && found_gqrs[3] == 0x00050005u && found_gqrs.count(4) &&
              found_gqrs[4] == 0x00060006u && found_gqrs.count(5) && found_gqrs[5] == 0x00070007u) {
            for (const auto& [gidx, gval] : found_gqrs) {
              view->StoreMetadata("wii.gqr." + std::to_string(gidx), new Metadata(static_cast<uint64_t>(gval)));
            }
            // Only name the enclosing function `OSInitFastCast` when it is a standalone leaf
            // (not inlined inside `main()` or another larger init routine).
            const uint64_t ins_va = seg->GetStart() + i * 4;
            uint64_t fn_va = 0;
            bool standalone = false;
            const auto enclosing = view->GetAnalysisFunctionsContainingAddress(ins_va);
            if (!enclosing.empty()) {
              fn_va = enclosing.front()->GetStart();
            } else if (i >= 2) {
              // Walk back past the li/oris pair to previous blr/nop/bctr/padding.
              size_t k = i;
              while (k > 0 && k + 8 > i) {
                const uint32_t prev = rd_u32_be(p + (k - 1) * 4);
                if (prev == 0x4E800020u || prev == 0x00000000u || prev == 0x60000000u || prev == 0x4E800420u ||
                    ((prev >> 26) == 18u && (prev & 1u) == 0)) {
                  break;
                }
                --k;
              }
              fn_va = seg->GetStart() + k * 4;
            }
            if (fn_va >= seg->GetStart() && fn_va <= ins_va && (ins_va - fn_va) <= 0x10u) {
              const size_t start_idx = static_cast<size_t>((fn_va - seg->GetStart()) / 4);
              const size_t limit = std::min(nwords, i + 16);
              bool saw_call = false;
              bool saw_blr = false;
              for (size_t k = start_idx; k < limit; ++k) {
                const uint32_t wk = rd_u32_be(p + k * 4);
                if ((wk >> 26) == 18u && (wk & 1u) != 0) {
                  saw_call = true;
                  break;
                }
                if (wk == 0x4E800020u) {
                  saw_blr = true;
                  break;
                }
              }
              standalone = saw_blr && !saw_call;
            }
            if (standalone && fn_va != 0 && !view->GetSymbolByAddress(fn_va)) {
              view->DefineAutoSymbol(new Symbol(FunctionSymbol, "OSInitFastCast", fn_va));
            }
            return;
          }
        }
      } else {
        step_const_reg_tracking(w, reg_val, reg_known);
      }
    }
  }
}

// ---------------------------------------------------------------------------
// 4. Embedded Macronix GC/Wii DSP Microcode Blob Discovery (2-Pass)
// ---------------------------------------------------------------------------
// Gate A: 32-byte aligned in non-executable data, >= 0x80 bytes.
// Gate B: Valid 8-vector DSP exception table at words[0..15] (each 2-word slot is
//         `jmp addr` (0x029F <u16>) or `rti; nop` (0x02FF 0x0000) or `nop; nop`).
// Gate C: At least 1 `jmp` vector pointing inside [0x0010, 0x0FFF], >= 4 active vectors,
//         AND DSP mailbox accesses (`0xFFFC..0xFFFF` / short `lrs`/`srs`/`si`) or IROM calls (`0x80xx`).
bool looks_like_dsp_ucode(const uint8_t* p, size_t avail) {
  if (avail < 0x80) return false;
  int jmp_vectors = 0;
  int rti_vectors = 0;
  for (size_t v = 0; v < 8; ++v) {
    const uint16_t w0 = rd_u16_be(p + v * 4);
    const uint16_t w1 = rd_u16_be(p + v * 4 + 2);
    const bool valid_tgt = (w1 >= 0x0010u && w1 < 0x1000u) || (w1 >= 0x8000u && w1 < 0x9000u);
    if (w0 == 0x029Fu && valid_tgt) {  // jmp target (IRAM or IROM)
      ++jmp_vectors;
    } else if ((w0 == 0x02FFu || w0 == 0x0021u) && (w1 == 0x0000u || w1 == 0x02FFu || w1 == 0x0021u)) {  // rti/halt
      ++rti_vectors;
    } else if (w0 == 0x0000u && (w1 == 0x0000u || w1 == 0x02FFu)) {
      if (v == 0) return false;  // reset vector 0 must be active
      if (w1 == 0x02FFu) ++rti_vectors;
    } else {
      return false;
    }
  }
  if (jmp_vectors < 1 || (jmp_vectors + rti_vectors) < 4) {
    return false;
  }

  // Gate C: Fingerprint DSP mailbox instructions or IROM calls (avoid bare 0xFFFF data false positives).
  const size_t probe_words = std::min<size_t>(avail / 2, 256);
  int dsp_hits = 0;
  for (size_t i = 16; i + 1 < probe_words; ++i) {
    const uint16_t w = rd_u16_be(p + i * 2);
    const uint16_t w_next = rd_u16_be(p + (i + 1) * 2);
    if ((w == 0x02BFu || w == 0x029Fu) && w_next >= 0x8000u && w_next < 0x9000u) {
      dsp_hits += 2;  // call/jmp into DSP IROM!
      ++i;
    } else if (((w & 0xFFC0u) == 0x00C0u || (w & 0xFFE0u) == 0x0080u) && w_next >= 0xFF00u) {
      ++dsp_hits;  // lr / sr / lri IFX MMIO
      ++i;
    } else if ((w & 0xF8FCu) == 0x20FCu || (w & 0xFCFCu) == 0x2CFCu || (w & 0xFEFCu) == 0x28FCu ||
               (w & 0xFFFCu) == 0x16FCu) {
      ++dsp_hits;  // 1-word LRS/SRS/SRSH (@0xFC..0xFF) or SI (@0xFFFC..0xFFFF) mailbox access
    }
  }
  return dsp_hits >= 2;
}

void discover_dsp_ucodes(BinaryView* view) {
  std::vector<Ref<Metadata>> found;
  for (const auto& sec : view->GetSections()) {
    const std::string& sname = sec->GetName();
    if (sname == "OSGlobals" || sname.rfind(".bss", 0) == 0 || sec->GetType() == "MMIO") continue;
    if (sec->GetSemantics() == ReadOnlyCodeSectionSemantics || sec->GetSemantics() == ExternalSectionSemantics) {
      continue;
    }
    const uint64_t slen = sec->GetLength();
    if (slen < 0x80 || slen > 16u * 1024u * 1024u) continue;
    DataBuffer buf = view->ReadBuffer(sec->GetStart(), static_cast<size_t>(slen));
    const auto* p = static_cast<const uint8_t*>(buf.GetData());
    const size_t blen = buf.GetLength();

    for (size_t off = 0; off + 0x80 <= blen; off += 32) {
      if (looks_like_dsp_ucode(p + off, blen - off)) {
        const uint64_t va = sec->GetStart() + off;
        const std::string sname = "dsp_ucode_" + hex_u32(static_cast<uint32_t>(va));
        if (!view->GetSymbolByAddress(va)) {
          view->DefineAutoSymbol(new Symbol(DataSymbol, sname, va));
        }
        if (view->GetCommentForAddress(va).empty()) {
          view->SetCommentForAddress(va, "Embedded Macronix GC/Wii DSP microcode (IRAM vector table)");
        }
        found.push_back(new Metadata(va));
        off += 0x100;  // advance past vector table
      }
    }
  }
  if (!found.empty()) {
    view->StoreMetadata("wii.dsp_ucodes", new Metadata(found));
  }
}

// ---------------------------------------------------------------------------
// 5. Semantic MLIL Annotators: GX WGPipe (`0xCC008000`) & Wii IOS IPC
// ---------------------------------------------------------------------------
void annotate_gx_wgpipe(BinaryView* view, Function* fn, MediumLevelILFunction* mlil) {
  constexpr uint64_t kWgPipeStart = 0xCC008000ULL;
  constexpr uint64_t kWgPipeEnd = 0xCC008020ULL;

  struct WgWrite {
    uint64_t addr;
    size_t width;
    bool is_const;
    uint64_t val;
    int bp_reg_hint;  // >= 0 when dynamic BP payload has a constant top byte (reg << 24 | bits)
  };

  auto extract_bp_reg_hint = [](const MediumLevelILInstruction& expr) -> int {
    const auto v = expr.GetValue();
    if (v.state == ConstantValue || v.state == ConstantPointerValue) {
      return static_cast<int>((static_cast<uint32_t>(v.value) >> 24) & 0xFFu);
    }
    if (expr.operation == MLIL_OR) {
      const auto lv = expr.GetLeftExpr<MLIL_OR>().GetValue();
      const auto rv = expr.GetRightExpr<MLIL_OR>().GetValue();
      if ((lv.state == ConstantValue || lv.state == ConstantPointerValue) && ((lv.value & 0xFF000000ULL) != 0)) {
        return static_cast<int>((static_cast<uint32_t>(lv.value) >> 24) & 0xFFu);
      }
      if ((rv.state == ConstantValue || rv.state == ConstantPointerValue) && ((rv.value & 0xFF000000ULL) != 0)) {
        return static_cast<int>((static_cast<uint32_t>(rv.value) >> 24) & 0xFFu);
      }
    }
    return -1;
  };

  for (const auto& bb : mlil->GetBasicBlocks()) {
    std::vector<WgWrite> writes;
    for (size_t i = bb->GetStart(); i < bb->GetEnd(); ++i) {
      const auto instr = mlil->GetInstruction(i);
      if (instr.operation != MLIL_STORE) continue;
      const auto dst = instr.GetDestExpr<MLIL_STORE>();
      const auto dst_val = dst.GetValue();
      if (dst_val.state != ConstantValue && dst_val.state != ConstantPointerValue) continue;
      const uint64_t da = static_cast<uint64_t>(dst_val.value);
      if (da < kWgPipeStart || da >= kWgPipeEnd) continue;
      const auto src = instr.GetSourceExpr<MLIL_STORE>();
      const auto src_val = src.GetValue();
      const bool is_c = (src_val.state == ConstantValue || src_val.state == ConstantPointerValue);
      const int bp_hint = (instr.size == 4) ? extract_bp_reg_hint(src) : -1;
      writes.push_back(
          WgWrite{instr.address, instr.size, is_c, is_c ? static_cast<uint64_t>(src_val.value) : 0, bp_hint});
    }

    auto consume_bytes = [&](size_t& idx, size_t nbytes) {
      size_t rem = nbytes;
      while (rem > 0 && idx + 1 < writes.size()) {
        ++idx;
        if (writes[idx].width >= rem) break;
        rem -= writes[idx].width;
      }
    };

    // Parse consecutive GX FIFO command writes in this basic block without stream desync!
    for (size_t k = 0; k < writes.size(); ++k) {
      const auto& w = writes[k];
      if (w.width != 1 || !w.is_const) continue;
      const uint8_t op = static_cast<uint8_t>(w.val & 0xFFu);

      if (op == 0x61u && k + 1 < writes.size() && writes[k + 1].width == 4) {
        // GX_LOAD_BP_REG (0x61) + u32 (reg << 24 | val24) — supports both constant and dynamic payloads!
        if (writes[k + 1].is_const) {
          const uint32_t payload = static_cast<uint32_t>(writes[k + 1].val);
          const uint8_t reg = static_cast<uint8_t>(payload >> 24);
          const char* rname = data::gx_bp_reg_name(reg);
          char cmt[128];
          if (rname) {
            std::snprintf(cmt, sizeof(cmt), "GX BP: %s (0x%02X) = 0x%06X", rname, reg, payload & 0xFFFFFFu);
          } else {
            std::snprintf(cmt, sizeof(cmt), "GX BP: reg 0x%02X = 0x%06X", reg, payload & 0xFFFFFFu);
          }
          if (fn->GetCommentForAddress(w.addr).empty()) fn->SetCommentForAddress(w.addr, cmt);
        } else if (writes[k + 1].bp_reg_hint >= 0) {
          const uint8_t reg = static_cast<uint8_t>(writes[k + 1].bp_reg_hint);
          const char* rname = data::gx_bp_reg_name(reg);
          char cmt[128];
          if (rname) {
            std::snprintf(cmt, sizeof(cmt), "GX BP: %s (0x%02X)", rname, reg);
          } else {
            std::snprintf(cmt, sizeof(cmt), "GX BP: reg 0x%02X", reg);
          }
          if (fn->GetCommentForAddress(w.addr).empty()) fn->SetCommentForAddress(w.addr, cmt);
        }
        ++k;
      } else if (op == 0x08u && k + 1 < writes.size() && writes[k + 1].width == 1 && writes[k + 1].is_const) {
        // GX_LOAD_CP_REG (0x08) + u8 reg + u32 val (consume all 5 payload bytes!)
        const uint8_t reg = static_cast<uint8_t>(writes[k + 1].val & 0xFFu);
        const char* rname = data::gx_cp_reg_name(reg);
        char cmt[128];
        if (rname) {
          std::snprintf(cmt, sizeof(cmt), "GX CP: %s (0x%02X)", rname, reg);
        } else {
          std::snprintf(cmt, sizeof(cmt), "GX CP: reg 0x%02X", reg);
        }
        if (fn->GetCommentForAddress(w.addr).empty()) fn->SetCommentForAddress(w.addr, cmt);
        ++k;                  // u8 reg
        consume_bytes(k, 4);  // u32 value
      } else if (op == 0x10u && k + 1 < writes.size()) {
        // GX_LOAD_XF_REG (0x10) + u32 ((cnt-1)<<16 | addr) OR split u16(cnt-1) + u16(addr), then cnt*4 bytes!
        bool got_hdr = false;
        uint16_t xf_addr = 0;
        uint16_t cnt = 0;
        if (writes[k + 1].width == 4 && writes[k + 1].is_const) {
          const uint32_t hdr = static_cast<uint32_t>(writes[k + 1].val);
          xf_addr = static_cast<uint16_t>(hdr & 0xFFFFu);
          cnt = static_cast<uint16_t>(((hdr >> 16) & 0xFu) + 1u);
          ++k;
          got_hdr = true;
        } else if (writes[k + 1].width == 2 && writes[k + 1].is_const && k + 2 < writes.size() &&
                   writes[k + 2].width == 2 && writes[k + 2].is_const) {
          cnt = static_cast<uint16_t>((writes[k + 1].val & 0xFu) + 1u);
          xf_addr = static_cast<uint16_t>(writes[k + 2].val & 0xFFFFu);
          k += 2;
          got_hdr = true;
        }
        if (got_hdr) {
          const std::string rname = data::gx_xf_reg_name(xf_addr);
          char cmt[128];
          std::snprintf(cmt, sizeof(cmt), "GX XF: %s (0x%04X, %u words)", rname.c_str(), xf_addr, cnt);
          if (fn->GetCommentForAddress(w.addr).empty()) fn->SetCommentForAddress(w.addr, cmt);
          consume_bytes(k, static_cast<size_t>(cnt) * 4u);
        }
      } else if (op == 0x20u || op == 0x28u || op == 0x30u || op == 0x38u) {
        // GX_LOAD_INDX_A/B/C/D + u32 (index<<16 | len<<12 | xf_addr)
        const char* cname = data::gx_opcode_name(op);
        if (cname && fn->GetCommentForAddress(w.addr).empty()) {
          fn->SetCommentForAddress(w.addr, std::string("GX: ") + cname);
        }
        consume_bytes(k, 4);
      } else if (op == 0x40u) {
        // GX_CMD_CALL_DL + u32 addr + u32 size
        if (fn->GetCommentForAddress(w.addr).empty()) fn->SetCommentForAddress(w.addr, "GX: GX_CMD_CALL_DL");
        consume_bytes(k, 8);
      } else if (op == 0x48u) {
        if (fn->GetCommentForAddress(w.addr).empty()) fn->SetCommentForAddress(w.addr, "GX: GX_CMD_INVL_VC");
      } else if (op >= 0x80u && op <= 0xBFu) {
        if (const char* pname = data::gx_primitive_name(op)) {
          char cmt[128];
          const uint8_t vat = op & 7u;
          if (k + 1 < writes.size() && writes[k + 1].width == 2 && writes[k + 1].is_const) {
            std::snprintf(cmt, sizeof(cmt), "GX Draw: %s (vat=%u, count=%u)", pname, vat,
                          static_cast<unsigned>(writes[k + 1].val & 0xFFFFu));
            ++k;
          } else {
            std::snprintf(cmt, sizeof(cmt), "GX Draw: %s (vat=%u)", pname, vat);
          }
          if (fn->GetCommentForAddress(w.addr).empty()) fn->SetCommentForAddress(w.addr, cmt);
          // Subsequent writes to WGPipe in this basic block are inline vertex stream attributes.
          break;
        }
      }
    }
  }
  (void) view;
}

std::string read_cstr_from_view(BinaryView* view, uint64_t addr) {
  if (!view || !view->IsValidOffset(addr)) return {};
  char buf[96]{};
  const size_t n = view->Read(buf, addr, sizeof(buf) - 1);
  if (n == 0) return {};
  buf[n] = '\0';
  size_t len = 0;
  while (len < n && buf[len] >= 0x20 && buf[len] < 0x7F) ++len;
  if (len == 0 || buf[len] != '\0') return {};
  return std::string(buf, len);
}

using IosFdEnv = std::map<Variable, std::string>;

// Apply one MLIL instruction's effect on `fd_to_dev` (soundly killing output variables on ALL non-IOS_Open calls).
void step_ios_fd_env(BinaryView* view, const MediumLevelILInstruction& instr, const std::set<uint64_t>& ios_open_addrs,
                     const std::unordered_map<uint64_t, std::string>* global_fds, IosFdEnv& fd_to_dev) {
  if (instr.operation == MLIL_SET_VAR) {
    const auto dest_var = instr.GetDestVariable<MLIL_SET_VAR>();
    const auto src = instr.GetSourceExpr<MLIL_SET_VAR>();
    if (src.operation == MLIL_VAR) {
      auto it = fd_to_dev.find(src.GetSourceVariable<MLIL_VAR>());
      if (it != fd_to_dev.end()) {
        fd_to_dev[dest_var] = it->second;
        return;
      }
    } else if (global_fds && src.operation == MLIL_LOAD) {
      const auto lv = src.GetSourceExpr<MLIL_LOAD>().GetValue();
      if (lv.state == ConstantValue || lv.state == ConstantPointerValue) {
        auto git = global_fds->find(static_cast<uint64_t>(lv.value));
        if (git != global_fds->end() && !git->second.empty()) {
          fd_to_dev[dest_var] = git->second;
          return;
        }
      }
    }
    fd_to_dev.erase(dest_var);
    return;
  }
  if (instr.operation == MLIL_SET_VAR_FIELD) {
    fd_to_dev.erase(instr.GetDestVariable<MLIL_SET_VAR_FIELD>());
    return;
  }
  if (instr.operation == MLIL_SET_VAR_SPLIT) {
    fd_to_dev.erase(instr.GetHighVariable<MLIL_SET_VAR_SPLIT>());
    fd_to_dev.erase(instr.GetLowVariable<MLIL_SET_VAR_SPLIT>());
    return;
  }
  const bool is_call = (instr.operation == MLIL_CALL || instr.operation == MLIL_TAILCALL ||
                        instr.operation == MLIL_CALL_UNTYPED || instr.operation == MLIL_TAILCALL_UNTYPED);
  if (!is_call) return;

  std::string opened_dev;
  const auto dv = instr.GetDestExpr().GetValue();
  if (dv.state == ConstantValue || dv.state == ConstantPointerValue) {
    const uint64_t tgt = static_cast<uint64_t>(dv.value);
    if (ios_open_addrs.count(tgt)) {
      const auto params = instr.GetParameterExprs();
      if (params.size() > 0) {
        const auto pv = params[0].GetValue();
        if (pv.state == ConstantValue || pv.state == ConstantPointerValue) {
          const std::string cand = read_cstr_from_view(view, static_cast<uint64_t>(pv.value));
          if (cand.rfind("/dev/", 0) == 0) opened_dev = cand;
        }
      }
    }
  }
  if (instr.operation == MLIL_CALL || instr.operation == MLIL_CALL_UNTYPED) {
    for (const auto& ov : instr.GetOutputVariables()) {
      if (!opened_dev.empty()) {
        fd_to_dev[ov] = opened_dev;
      } else {
        fd_to_dev.erase(ov);
      }
    }
  }
}

// Sound iterative CFG fixed-point dataflow for IOS fd -> "/dev/..." across branches & loops.
std::unordered_map<uint64_t, IosFdEnv> solve_ios_fd_in_envs(
    BinaryView* view, MediumLevelILFunction* mlil, const std::set<uint64_t>& ios_open_addrs,
    const std::unordered_map<uint64_t, std::string>* global_fds) {
  std::unordered_map<uint64_t, IosFdEnv> in_env;
  const auto all_bbs = mlil->GetBasicBlocks();
  if (all_bbs.empty()) return in_env;

  std::unordered_map<uint64_t, size_t> idx_by_start;
  idx_by_start.reserve(all_bbs.size());
  for (size_t bi = 0; bi < all_bbs.size(); ++bi) {
    if (all_bbs[bi]) idx_by_start[all_bbs[bi]->GetStart()] = bi;
  }

  std::vector<bool> has_in(all_bbs.size(), false);
  std::vector<IosFdEnv> in_vec(all_bbs.size());
  std::vector<bool> in_q(all_bbs.size(), false);
  std::vector<size_t> worklist;
  worklist.reserve(all_bbs.size());

  auto enqueue = [&](size_t bi) {
    if (!in_q[bi]) {
      in_q[bi] = true;
      worklist.push_back(bi);
    }
  };
  for (size_t bi = 0; bi < all_bbs.size(); ++bi) {
    if (!all_bbs[bi]) continue;
    if (bi == 0 || all_bbs[bi]->GetIncomingEdges().empty()) {
      has_in[bi] = true;
      enqueue(bi);
    }
  }

  size_t iters = 0;
  const size_t max_iters = all_bbs.size() * 16u + 64u;
  size_t head = 0;
  while (head < worklist.size() && iters++ < max_iters) {
    const size_t bi = worklist[head++];
    in_q[bi] = false;
    const auto& bb = all_bbs[bi];
    IosFdEnv cur = in_vec[bi];
    for (size_t i = bb->GetStart(); i < bb->GetEnd(); ++i) {
      step_ios_fd_env(view, mlil->GetInstruction(i), ios_open_addrs, global_fds, cur);
    }
    for (const auto& edge : bb->GetOutgoingEdges()) {
      if (!edge.target) continue;
      auto sit = idx_by_start.find(edge.target->GetStart());
      if (sit == idx_by_start.end()) continue;
      const size_t si = sit->second;
      if (!has_in[si]) {
        has_in[si] = true;
        in_vec[si] = cur;
        enqueue(si);
      } else {
        bool changed = false;
        for (auto it = in_vec[si].begin(); it != in_vec[si].end();) {
          auto oit = cur.find(it->first);
          if (oit == cur.end() || oit->second != it->second) {
            it = in_vec[si].erase(it);
            changed = true;
          } else {
            ++it;
          }
        }
        if (changed) enqueue(si);
      }
    }
  }

  for (size_t bi = 0; bi < all_bbs.size(); ++bi) {
    if (all_bbs[bi] && has_in[bi]) {
      in_env.emplace(all_bbs[bi]->GetStart(), std::move(in_vec[bi]));
    }
  }
  return in_env;
}

void collect_global_ios_fds(BinaryView* view, Function* fn, MediumLevelILFunction* mlil,
                            const std::set<uint64_t>& ios_open_addrs,
                            std::unordered_map<uint64_t, std::string>& global_fds) {
  if (!fn || !mlil || ios_open_addrs.empty()) return;
  const auto in_envs = solve_ios_fd_in_envs(view, mlil, ios_open_addrs, nullptr);
  for (const auto& bb : mlil->GetBasicBlocks()) {
    if (!bb) continue;
    auto it_in = in_envs.find(bb->GetStart());
    IosFdEnv local_fd = (it_in != in_envs.end()) ? it_in->second : IosFdEnv{};
    for (size_t i = bb->GetStart(); i < bb->GetEnd(); ++i) {
      const auto instr = mlil->GetInstruction(i);
      if (instr.operation == MLIL_STORE) {
        const auto dv = instr.GetDestExpr<MLIL_STORE>().GetValue();
        const auto s = instr.GetSourceExpr<MLIL_STORE>();
        if ((dv.state == ConstantValue || dv.state == ConstantPointerValue) && s.operation == MLIL_VAR) {
          if (auto it = local_fd.find(s.GetSourceVariable<MLIL_VAR>()); it != local_fd.end()) {
            const uint64_t gaddr = static_cast<uint64_t>(dv.value);
            auto git = global_fds.find(gaddr);
            if (git == global_fds.end()) {
              global_fds.emplace(gaddr, it->second);
            } else if (git->second != it->second) {
              git->second.clear();  // Conflicting devices stored to same global: mark unknown.
            }
          }
        }
      }
      step_ios_fd_env(view, instr, ios_open_addrs, nullptr, local_fd);
    }
  }
}

void annotate_ios_ipc(BinaryView* view, Function* fn, MediumLevelILFunction* mlil,
                      const std::set<uint64_t>& ios_open_addrs, const std::set<uint64_t>& ios_ioctl_addrs,
                      const std::unordered_map<uint64_t, std::string>& global_fds) {
  if (ios_ioctl_addrs.empty()) return;
  const auto in_envs = solve_ios_fd_in_envs(view, mlil, ios_open_addrs, &global_fds);

  for (const auto& bb : mlil->GetBasicBlocks()) {
    if (!bb) continue;
    auto it_in = in_envs.find(bb->GetStart());
    IosFdEnv fd_to_dev = (it_in != in_envs.end()) ? it_in->second : IosFdEnv{};

    // Track single block-local constant-folded stub fd ONLY when IOS_Open returned a constant in this block.
    std::optional<std::pair<int64_t, std::string>> stub_const_fd;

    for (size_t i = bb->GetStart(); i < bb->GetEnd(); ++i) {
      const auto instr = mlil->GetInstruction(i);
      const bool is_call = (instr.operation == MLIL_CALL || instr.operation == MLIL_TAILCALL ||
                            instr.operation == MLIL_CALL_UNTYPED || instr.operation == MLIL_TAILCALL_UNTYPED);
      if (is_call) {
        const auto dv = instr.GetDestExpr().GetValue();
        if (dv.state == ConstantValue || dv.state == ConstantPointerValue) {
          const uint64_t tgt = static_cast<uint64_t>(dv.value);
          const auto params = instr.GetParameterExprs();
          if (ios_open_addrs.count(tgt) && params.size() > 0) {
            stub_const_fd.reset();
            const auto pv = params[0].GetValue();
            if (pv.state == ConstantValue || pv.state == ConstantPointerValue) {
              const std::string cand = read_cstr_from_view(view, static_cast<uint64_t>(pv.value));
              if (cand.rfind("/dev/", 0) == 0 &&
                  (instr.operation == MLIL_CALL || instr.operation == MLIL_CALL_UNTYPED)) {
                auto rv = mlil->GetRegisterValueAfterInstruction(ppc::REG_R3, i);
                if (rv.state != ConstantValue) {
                  if (auto callee = view->GetAnalysisFunction(fn->GetPlatform(), tgt)) {
                    rv = callee->GetRegisterValueAtExit(ppc::REG_R3).GetValue();
                  }
                }
                if (rv.state == ConstantValue && rv.value >= 0) {
                  stub_const_fd.emplace(rv.value, cand);
                }
              }
            }
          } else if (ios_ioctl_addrs.count(tgt) && params.size() >= 2) {
            std::string dev;
            auto p0 = params[0];
            if (p0.operation == MLIL_SX || p0.operation == MLIL_ZX) {
              p0 = p0.GetSourceExpr();
            }
            if (p0.operation == MLIL_VAR) {
              auto it = fd_to_dev.find(p0.GetSourceVariable<MLIL_VAR>());
              if (it != fd_to_dev.end()) dev = it->second;
            } else if (p0.operation == MLIL_LOAD) {
              const auto lv = p0.GetSourceExpr<MLIL_LOAD>().GetValue();
              if (lv.state == ConstantValue || lv.state == ConstantPointerValue) {
                auto git = global_fds.find(static_cast<uint64_t>(lv.value));
                if (git != global_fds.end() && !git->second.empty()) dev = git->second;
              }
            } else if ((p0.operation == MLIL_CONST || p0.operation == MLIL_CONST_PTR) && stub_const_fd.has_value() &&
                       p0.GetConstant() == stub_const_fd->first) {
              dev = stub_const_fd->second;
            }
            const auto cv = params[1].GetValue();
            if (!dev.empty() && (cv.state == ConstantValue || cv.state == ConstantPointerValue)) {
              const uint32_t cmd = static_cast<uint32_t>(cv.value);
              if (const char* cname = data::ios_ioctl_name(dev, cmd)) {
                char cmt[128];
                std::snprintf(cmt, sizeof(cmt), "IOS %s: %s (0x%02X)", dev.c_str(), cname, cmd);
                if (fn->GetCommentForAddress(instr.address).empty()) {
                  fn->SetCommentForAddress(instr.address, cmt);
                }
              }
            }
          }
        }
      }
      step_ios_fd_env(view, instr, ios_open_addrs, &global_fds, fd_to_dev);
    }
  }
}

void run_module_discovery(Ref<AnalysisContext> ctx) {
  if (!ctx) return;
  auto view = ctx->GetBinaryView();
  if (!view) return;
  auto plat = view->GetDefaultPlatform();
  if (!is_gcwii_platform(plat)) return;

  discover_extabindex(view, plat);
  discover_ctors(view, plat);
  discover_fastcast_gqrs(view);
  discover_dsp_ucodes(view);
  data::apply_sdk_prototypes(view, plat->GetName() == platform::kWiiPlatformName);
}

void run_semantic_annotations(Ref<AnalysisContext> ctx) {
  if (!ctx) return;
  auto view = ctx->GetBinaryView();
  if (!view) return;
  auto plat = view->GetDefaultPlatform();
  if (!is_gcwii_platform(plat)) return;
  const bool is_wii = (plat->GetName() == platform::kWiiPlatformName);

  // Re-apply SDK prototypes idempotently so symbols imported after initial load receive prototypes too.
  data::apply_sdk_prototypes(view, is_wii);

  // Target only functions referencing any address in the 32-byte GX WGPipe window (0xCC008000..0xCC00801F).
  std::map<uint64_t, Ref<Function>> gx_funcs;
  for (uint64_t a = 0xCC008000u; a < 0xCC008020u; a += 4u) {
    for (const auto& ref : view->GetCodeReferences(a)) {
      if (ref.func) gx_funcs.try_emplace(ref.func->GetStart(), ref.func);
    }
  }
  for (const auto& [addr, fn] : gx_funcs) {
    (void) addr;
    if (auto mlil = fn->GetMediumLevelIL()) {
      annotate_gx_wgpipe(view, fn, mlil);
    }
  }

  if (is_wii) {
    std::set<uint64_t> ios_open_addrs;
    std::set<uint64_t> ios_ioctl_addrs;
    for (const auto& sym : view->GetSymbolsByName("IOS_Open")) {
      ios_open_addrs.insert(sym->GetAddress());
    }
    for (const char* name : {"IOS_Ioctl", "IOS_Ioctlv", "IOS_IoctlAsync", "IOS_IoctlvAsync"}) {
      for (const auto& sym : view->GetSymbolsByName(name)) {
        ios_ioctl_addrs.insert(sym->GetAddress());
      }
    }
    if (!ios_ioctl_addrs.empty()) {
      std::map<uint64_t, Ref<Function>> open_funcs;
      for (uint64_t a : ios_open_addrs) {
        for (const auto& ref : view->GetCodeReferences(a)) {
          if (ref.func) open_funcs.try_emplace(ref.func->GetStart(), ref.func);
        }
      }
      // Pass 1: discover global fd variables assigned from IOS_Open("/dev/...", ...).
      std::unordered_map<uint64_t, std::string> global_fds;
      for (const auto& [addr, fn] : open_funcs) {
        (void) addr;
        if (auto mlil = fn->GetMediumLevelIL()) {
          collect_global_ios_fds(view, fn, mlil, ios_open_addrs, global_fds);
        }
      }
      // Pass 2: annotate all callers of IOS_Ioctl* using both local & global fd maps.
      std::map<uint64_t, Ref<Function>> ioctl_funcs;
      for (uint64_t a : ios_ioctl_addrs) {
        for (const auto& ref : view->GetCodeReferences(a)) {
          if (ref.func) ioctl_funcs.try_emplace(ref.func->GetStart(), ref.func);
        }
      }
      for (const auto& [addr, fn] : ioctl_funcs) {
        (void) addr;
        if (auto mlil = fn->GetMediumLevelIL()) {
          annotate_ios_ipc(view, fn, mlil, ios_open_addrs, ios_ioctl_addrs, global_fds);
        }
      }
    }
  }
}

}  // namespace

bool register_module_activities(Workflow* mod_wf) {
  if (!mod_wf) return false;

  static const char* kDiscoverCfg = R"({
    "name": "analysis.wii.discover",
    "title": "GC/Wii Structure & FastCast Discovery",
    "description": "Discovers CodeWarrior extabindex/extab functions, .ctors/.dtors, OSInitFastCast GQR defaults, embedded DSP microcode blobs, and SDK prototypes before function lifting.",
    "role": "action",
    "eligibility": {
      "runOnce": true,
      "predicates": [
        {
          "type": "platform",
          "operator": "in",
          "value": ["gamecube", "wii"]
        }
      ]
    }
  })";

  static const char* kAnnotateCfg = R"({
    "name": "analysis.wii.semanticAnnotate",
    "title": "GC/Wii GX WGPipe & Wii IOS IPC Annotator",
    "description": "Annotates GX Write-Gather Pipe (0xCC008000) BP/CP/XF/Draw command sequences and Wii IOS_Open/IOS_Ioctl device calls.",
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

  static const char* kDspModalCfg = R"({
    "name": "analysis.wii.dspModal",
    "title": "GC/Wii Macronix DSP Inter-Procedural Modal Analysis",
    "description": "Derives steady-state SR/CR/WR defaults from the DSP reset vector, propagates modal state across function calls, and discovers BLOOP fallthrough targets.",
    "role": "action",
    "eligibility": {
      "predicates": [
        {
          "type": "platform",
          "operator": "in",
          "value": ["gc-dsp"]
        }
      ]
    }
  })";

  auto a1 = mod_wf->RegisterActivity(kDiscoverCfg, run_module_discovery);
  auto a2 = mod_wf->RegisterActivity(kAnnotateCfg, run_semantic_annotations);
  auto a3 = mod_wf->RegisterActivity(kDspModalCfg, dsp::run_dsp_modal_workflow);
  bool ok = a1 && a2 && a3;
  // Run discovery BEFORE core.module.update so FastCast GQRs, extabindex functions, and SDK
  // prototypes are already present when every function first lifts to LLIL/MLIL/HLIL!
  ok &= mod_wf->Insert("core.module.update", "analysis.wii.discover");
  ok &= mod_wf->Insert("core.module.finishUpdate", "analysis.wii.semanticAnnotate");
  ok &= mod_wf->Insert("core.module.finishUpdate", "analysis.wii.dspModal");
  return ok;
}

bool register_workflows() {
  bool ok = true;

  // Function workflow activities
  if (Ref<Workflow> fn_wf = Workflow::GetOrCreate("core.function.metaAnalysis")) {
    fn_wf = fn_wf->Clone("core.function.metaAnalysis");
    if (fn_wf) {
      ok &= register_savegpr_activity(fn_wf);
      ok &= register_switch_activity(fn_wf);
      ok &= register_gqr_activity(fn_wf);
      ok &= Workflow::RegisterWorkflow(fn_wf);
    } else {
      ok = false;
    }
  } else {
    ok = false;
  }

  // Module workflow activities
  if (Ref<Workflow> mod_wf = Workflow::GetOrCreate("core.module.metaAnalysis")) {
    mod_wf = mod_wf->Clone("core.module.metaAnalysis");
    if (mod_wf) {
      ok &= register_module_activities(mod_wf);
      ok &= Workflow::RegisterWorkflow(mod_wf);
    } else {
      ok = false;
    }
  } else {
    ok = false;
  }

  return ok;
}

}  // namespace wii::analysis
