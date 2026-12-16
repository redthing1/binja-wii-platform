#include <cstdint>
#include <cstring>
#include <string>

#include "loader/common.hpp"
#include "platform/gcwii_platform.hpp"
#include "ppc/architecture.hpp"
#include "util.hpp"

namespace wii::loader {

using namespace BinaryNinja;

namespace {

constexpr uint16_t kEmPpc = 20;
constexpr uint32_t kPtLoad = 1;
constexpr uint32_t kPtDynamic = 2;
constexpr uint32_t kPtInterp = 3;
constexpr uint32_t kPtNote = 4;

// Zero-hijack positive recognizer for GameCube / Wii PPC32 ELFs (.elf, .plf, .o).
// Strictly rejects Linux, *BSD, SVR4 dynamic binaries, and PS3 PPU ELFs.
bool detect_gcwii_elf(BinaryView* view, bool& out_is_wii) {
  out_is_wii = false;
  if (!view) return false;
  Ref<BinaryView> parent = view->GetParentView();
  if (!parent) parent = view;
  if (parent->GetLength() < 52) return false;

  DataBuffer ehdr = parent->ReadBuffer(0, 52);
  if (ehdr.GetLength() < 52) return false;
  const auto* e = static_cast<const uint8_t*>(ehdr.GetData());

  // Require ELF32, Big-Endian, EM_PPC (20), ELFOSABI_NONE (0), ET_EXEC (2) or ET_REL (1).
  if (std::memcmp(e,
                  "\x7F"
                  "ELF",
                  4) != 0)
    return false;
  if (e[4] != 1 || e[5] != 2) return false;  // ELFCLASS32, ELFDATA2MSB
  if (e[7] != 0) return false;               // ELFOSABI_NONE
  const uint16_t e_type = rd_u16_be(e + 16);
  const uint16_t e_machine = rd_u16_be(e + 18);
  if (e_machine != kEmPpc || (e_type != 1 && e_type != 2)) return false;

  const uint32_t e_entry = rd_u32_be(e + 24);
  const uint32_t e_phoff = rd_u32_be(e + 28);
  const uint32_t e_shoff = rd_u32_be(e + 32);
  const uint16_t e_phentsize = rd_u16_be(e + 42);
  const uint16_t e_phnum = rd_u16_be(e + 44);
  const uint16_t e_shentsize = rd_u16_be(e + 46);
  const uint16_t e_shnum = rd_u16_be(e + 48);
  const uint16_t e_shstrndx = rd_u16_be(e + 50);

  // Reject any binary with PT_INTERP, PT_DYNAMIC, or Linux/BSD/GNU notes.
  struct ExecSeg {
    uint32_t offset;
    uint32_t filesz;
  };
  std::vector<ExecSeg> exec_segs;
  bool has_gcwii_load = false;
  bool has_mem2_load = false;
  bool has_linux_kernel_load = false;
  if (e_phoff != 0 && e_phentsize >= 32 && e_phnum > 0 && e_phnum < 256) {
    DataBuffer phs = parent->ReadBuffer(e_phoff, static_cast<size_t>(e_phentsize) * e_phnum);
    if (phs.GetLength() == static_cast<size_t>(e_phentsize) * e_phnum) {
      const auto* ph = static_cast<const uint8_t*>(phs.GetData());
      for (uint16_t i = 0; i < e_phnum; ++i) {
        const uint32_t p_type = rd_u32_be(ph + i * e_phentsize);
        if (p_type == kPtInterp || p_type == kPtDynamic) {
          return false;
        }
        if (p_type == kPtNote) {
          const uint32_t p_off = rd_u32_be(ph + i * e_phentsize + 4);
          const uint32_t p_sz = rd_u32_be(ph + i * e_phentsize + 16);
          if (p_sz >= 12 && p_sz < 4096) {
            DataBuffer nb = parent->ReadBuffer(p_off, p_sz);
            const auto* np = static_cast<const uint8_t*>(nb.GetData());
            const size_t nlen = nb.GetLength();
            // Parse ELF note entries (u32 namesz, u32 descsz, u32 type) so devkitPPC
            // `.note.gnu.build-id` (NT_GNU_BUILD_ID == 3) is NOT mistaken for Linux NT_GNU_ABI_TAG (1)!
            size_t off = 0;
            while (off + 12 <= nlen) {
              const uint32_t namesz = rd_u32_be(np + off);
              const uint32_t descsz = rd_u32_be(np + off + 4);
              const uint32_t ntype = rd_u32_be(np + off + 8);
              const size_t name_off = off + 12;
              const size_t name_aligned = align_up64(namesz, 4);
              const size_t desc_aligned = align_up64(descsz, 4);
              if (namesz > nlen - name_off) break;
              const size_t trimmed = (namesz > 0 && np[name_off + namesz - 1] == 0) ? (namesz - 1) : namesz;
              std::string_view nname(reinterpret_cast<const char*>(np + name_off), trimmed);
              if ((nname == "GNU" && ntype == 1u) || nname == "Linux" || nname == "FreeBSD" || nname == "NetBSD" ||
                  nname == "OpenBSD") {
                return false;
              }
              if (name_aligned + desc_aligned > nlen - name_off) break;
              off = name_off + name_aligned + desc_aligned;
            }
          }
        }
        if (p_type == kPtLoad) {
          const uint32_t p_off = rd_u32_be(ph + i * e_phentsize + 4);
          const uint32_t p_vaddr = rd_u32_be(ph + i * e_phentsize + 8);
          const uint32_t p_filesz = rd_u32_be(ph + i * e_phentsize + 16);
          const uint32_t p_flags = rd_u32_be(ph + i * e_phentsize + 24);
          if (p_vaddr >= 0x80000000u && p_vaddr < 0x84000000u) has_gcwii_load = true;
          if (p_vaddr >= 0x90000000u && p_vaddr < 0x98000000u) {
            has_gcwii_load = true;
            has_mem2_load = true;
          }
          if (p_vaddr >= 0xC0000000u && p_vaddr < 0xC4000000u) has_linux_kernel_load = true;
          if ((p_flags & 1u) != 0 && p_filesz >= 4) {
            exec_segs.push_back(ExecSeg{p_off, p_filesz});
          }
        }
      }
    }
  }

  // Definitive toolchain / section markers (CodeWarrior extab/extabindex, devkitPPC, MWCATS).
  // Support large C++ / `-ffunction-sections` ELFs (up to 65535 sections, incl. SHN_XINDEX).
  bool has_toolchain_marker = false;
  bool has_extab = false;
  bool has_extabindex = false;
  std::vector<ExecSeg> data_segs;
  if (e_shoff != 0 && e_shentsize >= 40) {
    uint32_t shnum = e_shnum;
    uint32_t shstrndx = e_shstrndx;
    if ((shnum == 0 || shstrndx == 0xFFFFu) && static_cast<uint64_t>(e_shoff) + e_shentsize <= parent->GetLength()) {
      DataBuffer sh0 = parent->ReadBuffer(e_shoff, e_shentsize);
      if (sh0.GetLength() == e_shentsize) {
        const auto* s0 = static_cast<const uint8_t*>(sh0.GetData());
        if (shnum == 0) shnum = rd_u32_be(s0 + 20);
        if (shstrndx == 0xFFFFu) shstrndx = rd_u32_be(s0 + 24);
      }
    }
    if (shnum > 0 && shnum < 65536u && shstrndx < shnum) {
      const size_t tbl_bytes = static_cast<size_t>(e_shentsize) * shnum;
      DataBuffer shs = parent->ReadBuffer(e_shoff, tbl_bytes);
      if (shs.GetLength() == tbl_bytes) {
        const auto* sh = static_cast<const uint8_t*>(shs.GetData());
        const uint32_t str_off = rd_u32_be(sh + static_cast<size_t>(shstrndx) * e_shentsize + 16);
        const uint32_t str_sz = rd_u32_be(sh + static_cast<size_t>(shstrndx) * e_shentsize + 20);
        DataBuffer shstr =
            (str_sz > 0 && str_sz < 4u * 1024u * 1024u) ? parent->ReadBuffer(str_off, str_sz) : DataBuffer();
        const auto* sp = static_cast<const char*>(shstr.GetData());
        const size_t slen = shstr.GetLength();

        for (uint32_t i = 0; i < shnum; ++i) {
          const uint32_t name_off = rd_u32_be(sh + static_cast<size_t>(i) * e_shentsize);
          const uint32_t sh_type = rd_u32_be(sh + static_cast<size_t>(i) * e_shentsize + 4);
          const uint32_t sh_off = rd_u32_be(sh + static_cast<size_t>(i) * e_shentsize + 16);
          const uint32_t sh_sz = rd_u32_be(sh + static_cast<size_t>(i) * e_shentsize + 20);
          if (name_off < slen) {
            std::string sname(sp + name_off, strnlen(sp + name_off, slen - name_off));
            if (sh_type == 0x60000000u &&
                (sname.find("MW") != std::string::npos || sname.find("mw") != std::string::npos ||
                 sname.find("Metrowerks") != std::string::npos)) {  // SHT_MWCATS (Metrowerks)
              has_toolchain_marker = true;
            }
            if (sname == "extab" || sname == ".extab") has_extab = true;
            if (sname == "extabindex" || sname == ".extabindex") has_extabindex = true;
            if ((sname == ".rodata" || sname == ".data") && sh_sz > 0 && data_segs.size() < 8) {
              data_segs.push_back(ExecSeg{sh_off, sh_sz});
            }
            if (sname == ".comment" && sh_sz > 0 && sh_sz < 65536) {
              DataBuffer cb = parent->ReadBuffer(sh_off, sh_sz);
              std::string cs(reinterpret_cast<const char*>(cb.GetData()), cb.GetLength());
              if (cs.find("devkitPPC") != std::string::npos || cs.find("Metrowerks") != std::string::npos ||
                  cs.find("CodeWarrior") != std::string::npos) {
                has_toolchain_marker = true;
              }
            }
          }
        }
      }
    }
  }
  if (has_extab && has_extabindex) {
    has_toolchain_marker = true;
  }

  // Scan executable PT_LOAD segments both for Gekko/Broadway hardware-signature detection
  // (when no toolchain marker is present) and for Broadway-only SPR / Hollywood MMIO Wii classification.
  bool has_hw_signature = false;
  const bool entry_in_cached_ram =
      (e_entry >= 0x80000000u && e_entry < 0x84000000u) || (e_entry >= 0x90000000u && e_entry < 0x98000000u);
  const bool linux_only_layout = has_linux_kernel_load && !has_gcwii_load && !entry_in_cached_ram;
  const bool scan_for_hw_signature = !has_toolchain_marker && e_type == 2 && !linux_only_layout &&
                                     (has_gcwii_load || entry_in_cached_ram) && !exec_segs.empty();
  const bool scan_for_wii_hw = has_toolchain_marker && !has_mem2_load && !exec_segs.empty();
  if (scan_for_hw_signature || scan_for_wii_hw) {
    int hits = 0;
    int hw_hits = 0;
    int wii_mmio_hits = 0;
    size_t budget = 512u * 1024u;
    for (const auto& seg : exec_segs) {
      if (budget == 0) break;
      const size_t scan_len = std::min<size_t>(seg.filesz, budget);
      DataBuffer sample = parent->ReadBuffer(seg.offset, scan_len);
      const auto* p = static_cast<const uint8_t*>(sample.GetData());
      budget -= sample.GetLength();
      for (size_t off = 0; off + 4 <= sample.GetLength(); off += 4) {
        const uint32_t w = rd_u32_be(p + off);
        const uint32_t op = w >> 26;
        if (op == 31u && (w & 1u) == 0 && (((w >> 1) & 0x3FFu) == 339u || ((w >> 1) & 0x3FFu) == 467u)) {
          const uint32_t spr = ((w >> 16) & 31u) | (((w >> 11) & 31u) << 5);
          if (spr >= 912u && spr <= 923u) {
            hits += 3;  // GQR0..7, HID2, WPAR, DMA_U/L
            ++hw_hits;
          } else if (spr == 1011u || (spr >= 560u && spr <= 575u)) {
            hits += 3;  // Broadway HID4 / IBAT4..7 / DBAT4..7
            ++hw_hits;
            out_is_wii = true;
          }
        } else if (op == 15u && (((w >> 16) & 31u) == 0)) {
          const uint16_t imm = static_cast<uint16_t>(w & 0xFFFFu);
          if (imm == 0xCC00u) {
            hits += 2;
            ++hw_hits;
          } else if (imm == 0xCD00u || imm == 0xCD80u || imm == 0xCD8Bu) {
            hits += 2;
            ++hw_hits;
            wii_mmio_hits += 2;
          }
        } else if (op == 56u || op == 57u || op == 60u || op == 61u) {
          ++hits;  // psq_l / psq_lu / psq_st / psq_stu (only counts alongside hw_hits!)
        }
      }
    }
    if (wii_mmio_hits >= 4) {
      out_is_wii = true;
    }
    if (scan_for_hw_signature && hw_hits > 0 && hits >= 3) {
      has_hw_signature = true;
    }
  }

  if (!has_toolchain_marker && !has_hw_signature) {
    return false;
  }

  if (has_mem2_load) {
    out_is_wii = true;
  } else if (!out_is_wii) {
    auto has_wii_str = [](std::string_view sv) {
      return sv.find("<< RVL_SDK") != std::string_view::npos || sv.find("/dev/es") != std::string_view::npos ||
             sv.find("/dev/fs") != std::string_view::npos || sv.find("/dev/di") != std::string_view::npos ||
             sv.find("/dev/stm") != std::string_view::npos;
    };
    for (const auto& ds : data_segs) {
      const size_t len = std::min<size_t>(ds.filesz, 4u * 1024u * 1024u);
      DataBuffer buf = parent->ReadBuffer(ds.offset, len);
      if (has_wii_str(std::string_view(reinterpret_cast<const char*>(buf.GetData()), buf.GetLength()))) {
        out_is_wii = true;
        break;
      }
    }
    if (!out_is_wii) {
      const size_t scan_sz = std::min<size_t>(parent->GetLength(), 4u * 1024u * 1024u);
      DataBuffer buf = parent->ReadBuffer(0, scan_sz);
      if (has_wii_str(std::string_view(reinterpret_cast<const char*>(buf.GetData()), buf.GetLength()))) {
        out_is_wii = true;
      }
    }
  }
  return true;
}

Ref<Platform> recognize_gcwii_elf(BinaryView* view, Metadata* /*metadata*/) {
  bool is_wii = false;
  if (!detect_gcwii_elf(view, is_wii)) {
    return nullptr;
  }
  return Platform::GetByName(is_wii ? platform::kWiiPlatformName : platform::kGameCubePlatformName);
}

void finalize_gcwii_elf(BinaryView* view) {
  if (!view || view->GetTypeName() != "ELF") return;
  auto plat = view->GetDefaultPlatform();
  if (!plat) return;
  const std::string pname = plat->GetName();
  if (pname != platform::kGameCubePlatformName && pname != platform::kWiiPlatformName) {
    return;
  }
  const bool is_wii = (pname == platform::kWiiPlatformName);
  const bool is_reopen = view->GetFile() && view->GetFile()->IsBackedByDatabase(view->GetTypeName());

  uint32_t min_ram = 0xFFFFFFFFu;
  for (const auto& seg : view->GetSegments()) {
    if (seg->GetStart() >= 0x80000000u && seg->GetStart() < 0x84000000u) {
      min_ram = std::min<uint32_t>(min_ram, static_cast<uint32_t>(seg->GetStart()));
    }
  }
  platform::apply_hardware_layout(view, is_wii, min_ram, is_reopen);
  if (is_reopen) return;

  // Discover r2 (_SDA2_BASE_) and r13 (_SDA_BASE_) from ELF symbols or __start fallback.
  uint32_t sda_base = 0;
  uint32_t sda2_base = 0;
  for (const auto& sym : view->GetSymbolsByName("_SDA_BASE_")) {
    sda_base = static_cast<uint32_t>(sym->GetAddress());
  }
  for (const auto& sym : view->GetSymbolsByName("_SDA2_BASE_")) {
    sda2_base = static_cast<uint32_t>(sym->GetAddress());
  }
  const uint32_t entry = static_cast<uint32_t>(view->GetEntryPoint());
  if ((sda_base == 0 || sda2_base == 0) && entry != 0) {
    const auto sda = discover_sda_bases(view, entry);
    if (sda2_base == 0) sda2_base = sda.sda2_base;
    if (sda_base == 0) sda_base = sda.sda_base;
  }
  store_gcwii_metadata(view, is_wii, entry, sda2_base, sda_base);
}

}  // namespace

void register_dol_view();
void register_rel_view();
void register_rso_view();
void register_apploader_view();
void register_gcwiiexe_view();

void register_ppc_loaders() {
  register_dol_view();
  register_rel_view();
  register_rso_view();
  register_apploader_view();
  register_gcwiiexe_view();

  if (auto elf = BinaryViewType::GetByName("ELF")) {
    auto gekko = Architecture::GetByName(ppc::kGekkoArchName);
    if (gekko) {
      elf->RegisterPlatformRecognizer(kEmPpc, BigEndian, recognize_gcwii_elf);
    }
  }
  BinaryViewType::RegisterBinaryViewFinalizationEvent(finalize_gcwii_elf);
}

}  // namespace wii::loader
