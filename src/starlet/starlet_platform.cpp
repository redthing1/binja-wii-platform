#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "data/ios_db.hpp"
#include "starlet/starlet.hpp"
#include "util.hpp"

namespace wii::starlet {

using namespace BinaryNinja;

namespace {

constexpr uint16_t kEmArm = 40;
constexpr uint32_t kPtLoad = 1;
constexpr uint32_t kPtDynamic = 2;
constexpr uint32_t kPtInterp = 3;
constexpr uint32_t kPtNote = 4;

class StarletAapcsCallingConvention final : public CallingConvention {
  uint32_t m_r[16]{};

 public:
  explicit StarletAapcsCallingConvention(Architecture* arch) : CallingConvention(arch, "starlet-aapcs") {
    for (uint32_t i = 0; i < 13; ++i) {
      m_r[i] = arch->GetRegisterByName("r" + std::to_string(i));
    }
    m_r[13] = arch->GetStackPointerRegister();
    m_r[14] = arch->GetLinkRegister();
    m_r[15] = arch->GetRegisterByName("pc");
  }

  std::vector<uint32_t> GetCallerSavedRegisters() override {
    return {m_r[0], m_r[1], m_r[2], m_r[3], m_r[12], m_r[14]};
  }
  std::vector<uint32_t> GetCalleeSavedRegisters() override {
    return {m_r[4], m_r[5], m_r[6], m_r[7], m_r[8], m_r[9], m_r[10], m_r[11]};
  }
  std::vector<uint32_t> GetIntegerArgumentRegisters() override { return {m_r[0], m_r[1], m_r[2], m_r[3]}; }
  uint32_t GetIntegerReturnValueRegister() override { return m_r[0]; }
  uint32_t GetHighIntegerReturnValueRegister() override { return m_r[1]; }
  bool IsStackReservedForArgumentRegisters() override { return false; }
};

class StarletSyscallCallingConvention final : public CallingConvention {
  uint32_t m_r[16]{};

 public:
  explicit StarletSyscallCallingConvention(Architecture* arch) : CallingConvention(arch, "starlet-ios-syscall") {
    for (uint32_t i = 0; i < 13; ++i) {
      m_r[i] = arch->GetRegisterByName("r" + std::to_string(i));
    }
    m_r[14] = arch->GetLinkRegister();
  }

  std::vector<uint32_t> GetCallerSavedRegisters() override {
    return {kStarletSyscallReg, m_r[0], m_r[1], m_r[2], m_r[3], m_r[12]};
  }
  std::vector<uint32_t> GetCalleeSavedRegisters() override {
    return {m_r[4], m_r[5], m_r[6], m_r[7], m_r[8], m_r[9], m_r[10], m_r[11], m_r[14]};
  }
  std::vector<uint32_t> GetIntegerArgumentRegisters() override {
    return {kStarletSyscallReg, m_r[0], m_r[1], m_r[2], m_r[3]};
  }
  uint32_t GetIntegerReturnValueRegister() override { return m_r[0]; }
  bool IsEligibleForHeuristics() override { return false; }
};

class StarletPlatform final : public Platform {
 public:
  StarletPlatform(Architecture* arch, const char* name) : Platform(arch, name) {}

  void AdjustTypeParserInput(Ref<TypeParser> /*parser*/, std::vector<std::string>& arguments,
                             std::vector<std::pair<std::string, std::string>>& /*sourceFiles*/) override {
    arguments.emplace_back("--target=armebv5te-none-eabi");
  }
};

struct StarletMmio {
  uint32_t addr;
  const char* name;
  const char* comment;
};

// Key Wii Starlet physical Hollywood MMIO registers:
// - Trusted ACR/IPC/GPIO/OTP/Reset registers live at 0x0D800000 (AHB_TRUSTED_OFFSET = 0x00800000)
// - Peripheral engines (NAND/AES/SHA/USB/SDHC) live at 0x0D010000..0x0D08FFFF (and trusted alias 0x0D810000..)
// - MEM2 DDR controller lives at 0x0D8B4000
constexpr StarletMmio kStarletMmioRegs[] = {
    {0x0D800000u, "HW_IPC_PPCMSG", "IPC PPC -> ARM message"},
    {0x0D800004u, "HW_IPC_PPCCTRL", "IPC PPC control"},
    {0x0D800008u, "HW_IPC_ARMMSG", "IPC ARM -> PPC message"},
    {0x0D80000Cu, "HW_IPC_ARMCTRL", "IPC ARM control"},
    {0x0D800010u, "HW_TIMER", "Starlet 1.898 MHz hardware timer"},
    {0x0D800014u, "HW_ALARM", "Starlet alarm comparator"},
    {0x0D800030u, "HW_PPCIRQFLAG", "PPC Hollywood IRQ flags"},
    {0x0D800034u, "HW_PPCIRQMASK", "PPC Hollywood IRQ mask"},
    {0x0D800038u, "HW_ARMIRQFLAG", "ARM Starlet IRQ flags"},
    {0x0D80003Cu, "HW_ARMIRQMASK", "ARM Starlet IRQ mask"},
    {0x0D800060u, "HW_SRNPROT", "Starlet SRAM / bus access permissions"},
    {0x0D800064u, "HW_AHBPROT", "AHB hardware access permissions"},
    {0x0D800070u, "HW_AIPPROT", "AIP hardware access permissions"},
    {0x0D8000C0u, "HW_GPIOB_OUT", "Broadway GPIO output"},
    {0x0D8000C4u, "HW_GPIOB_DIR", "Broadway GPIO direction"},
    {0x0D8000C8u, "HW_GPIOB_IN", "Broadway GPIO input"},
    {0x0D8000DCu, "HW_GPIO_ENABLE", "Starlet GPIO enable"},
    {0x0D8000E0u, "HW_GPIO_OUT", "Starlet GPIO output"},
    {0x0D8000E4u, "HW_GPIO_DIR", "Starlet GPIO direction"},
    {0x0D8000E8u, "HW_GPIO_IN", "Starlet GPIO input"},
    {0x0D8000FCu, "HW_GPIO_OWNER", "GPIO Starlet/Broadway ownership"},
    {0x0D800194u, "HW_RESETS", "Hollywood subsystem reset control"},
    {0x0D8001ECu, "HW_OTP_CMD", "OTP read command"},
    {0x0D8001F0u, "HW_OTP_DATA", "OTP read data"},
    {0x0D810000u, "NAND_TRUSTED_CTRL", "Trusted NAND flash controller control"},
    {0x0D820000u, "AES_TRUSTED_CTRL", "Trusted hardware AES-128-CBC engine control"},
    {0x0D830000u, "SHA_TRUSTED_CTRL", "Trusted hardware SHA-1 engine control"},
    {0x0D010000u, "NAND_CTRL", "NAND flash controller control"},
    {0x0D010004u, "NAND_CONF", "NAND flash configuration"},
    {0x0D010008u, "NAND_ADDR0", "NAND address low"},
    {0x0D01000Cu, "NAND_ADDR1", "NAND address high"},
    {0x0D010010u, "NAND_DATA", "NAND DMA data buffer"},
    {0x0D010014u, "NAND_ECC", "NAND DMA ECC buffer"},
    {0x0D020000u, "AES_CTRL", "Hardware AES-128-CBC engine control"},
    {0x0D020004u, "AES_SRC", "AES DMA source address"},
    {0x0D020008u, "AES_DEST", "AES DMA dest address"},
    {0x0D02000Cu, "AES_KEY", "AES 128-bit key FIFO"},
    {0x0D020010u, "AES_IV", "AES 128-bit IV FIFO"},
    {0x0D030000u, "SHA_CTRL", "Hardware SHA-1 engine control"},
    {0x0D030004u, "SHA_SRC", "SHA-1 DMA source address"},
    {0x0D030008u, "SHA_H0", "SHA-1 digest word 0"},
    {0x0D040000u, "USB_EHCI_BASE", "Hollywood USB 2.0 EHCI"},
    {0x0D050000u, "USB_OHCI0_BASE", "Hollywood USB 1.1 OHCI0"},
    {0x0D060000u, "USB_OHCI1_BASE", "Hollywood USB 1.1 OHCI1"},
    {0x0D070000u, "SDHC0_BASE", "Hollywood SD slot controller"},
    {0x0D080000u, "SDHC1_BASE", "Hollywood Wi-Fi SDIO controller"},
    {0x0D8B4000u, "MEM2_PROT_BASE", "MEM2 DDR memory controller & protection"},
};

// Zero-hijack strict recognizer for Wii Starlet ARM926EJ-S IOS ELFs.
bool detect_starlet_elf(BinaryView* view) {
  if (!view) return false;
  Ref<BinaryView> raw = view->GetParentView();
  if (!raw) raw = view;
  if (raw->GetLength() < 52) return false;

  DataBuffer ehdr = raw->ReadBuffer(0, 52);
  if (ehdr.GetLength() < 52) return false;
  const auto* e = static_cast<const uint8_t*>(ehdr.GetData());

  // Require ELF32, Big-Endian, EM_ARM (40), ELFOSABI_NONE (0) or ELFOSABI_ARM (0x61), ET_EXEC (2).
  if (std::memcmp(e,
                  "\x7F"
                  "ELF",
                  4) != 0)
    return false;
  if (e[4] != 1 || e[5] != 2 || (e[7] != 0 && e[7] != 0x61)) return false;
  const uint16_t e_type = rd_u16_be(e + 16);
  const uint16_t e_machine = rd_u16_be(e + 18);
  if (e_type != 2u || e_machine != kEmArm) return false;

  const uint32_t e_entry = rd_u32_be(e + 24);
  const uint32_t e_phoff = rd_u32_be(e + 28);
  const uint16_t e_phentsize = rd_u16_be(e + 42);
  const uint16_t e_phnum = rd_u16_be(e + 44);
  if (e_phoff == 0 || e_phentsize < 32 || e_phnum == 0 || e_phnum > 128) return false;

  DataBuffer phs = raw->ReadBuffer(e_phoff, static_cast<size_t>(e_phentsize) * e_phnum);
  if (phs.GetLength() != static_cast<size_t>(e_phentsize) * e_phnum) return false;
  const auto* ph = static_cast<const uint8_t*>(phs.GetData());

  bool has_starlet_addr = false;
  auto is_starlet_va = [](uint32_t a) {
    return (a >= 0x10000000u && a < 0x14000000u) ||  // MEM2 IOS kernel/modules (0x10100000, 0x13600000..0x13FFFFFF)
           (a >= 0x20000000u && a < 0x20800000u) ||  // IOS kernel/modules virtual space
           (a >= 0x0D400000u && a < 0x0D420000u) ||  // Starlet SRAM1 physical alias
           (a >= 0xFFF00000u && a < 0xFFF20000u) ||  // Starlet SRAM1 virtual
           (a >= 0xFFFF0000u);                       // Starlet internal SRAM0
  };
  if (is_starlet_va(e_entry)) has_starlet_addr = true;

  struct ExecSeg {
    uint32_t offset;
    uint32_t filesz;
  };
  std::vector<ExecSeg> exec_segs;
  for (uint16_t i = 0; i < e_phnum; ++i) {
    const uint32_t p_type = rd_u32_be(ph + i * e_phentsize);
    if (p_type == kPtInterp || p_type == kPtDynamic) return false;
    if (p_type == kPtNote) {
      const uint32_t p_off = rd_u32_be(ph + i * e_phentsize + 4);
      const uint32_t p_sz = rd_u32_be(ph + i * e_phentsize + 16);
      if (p_sz >= 12 && p_sz < 4096) {
        DataBuffer nb = raw->ReadBuffer(p_off, p_sz);
        const auto* np = static_cast<const uint8_t*>(nb.GetData());
        size_t pos = 0;
        while (pos + 12 <= nb.GetLength()) {
          const uint32_t namesz = rd_u32_be(np + pos);
          const uint32_t descsz = rd_u32_be(np + pos + 4);
          const uint32_t ntype = rd_u32_be(np + pos + 8);
          pos += 12;
          const size_t name_aligned = align_up64(namesz, 4);
          const size_t desc_aligned = align_up64(descsz, 4);
          if (pos + name_aligned > nb.GetLength()) break;
          std::string nname(reinterpret_cast<const char*>(np + pos),
                            strnlen(reinterpret_cast<const char*>(np + pos), namesz));
          // Reject only OS ABI notes (NT_GNU_ABI_TAG == 1, Linux, BSDs); allow NT_GNU_BUILD_ID == 3.
          if ((nname == "GNU" && ntype == 1u) || nname == "Linux" || nname == "FreeBSD" || nname == "NetBSD" ||
              nname == "OpenBSD") {
            return false;
          }
          if (pos + name_aligned + desc_aligned > nb.GetLength()) break;
          pos += name_aligned + desc_aligned;
        }
      }
    }
    if (p_type == kPtLoad) {
      const uint32_t p_off = rd_u32_be(ph + i * e_phentsize + 4);
      const uint32_t p_vaddr = rd_u32_be(ph + i * e_phentsize + 8);
      const uint32_t p_filesz = rd_u32_be(ph + i * e_phentsize + 16);
      const uint32_t p_flags = rd_u32_be(ph + i * e_phentsize + 24);
      if (is_starlet_va(p_vaddr)) has_starlet_addr = true;
      if ((p_flags & 1u) != 0 && p_filesz >= 4) {
        exec_segs.push_back(ExecSeg{p_off, p_filesz});
      }
    }
  }
  if (!has_starlet_addr || exec_segs.empty()) return false;

  // Positive fingerprint: scan every executable PT_LOAD segment (per-segment slice so large
  // multi-module IOS ELFs don't exhaust budget on early segments) for Starlet IOS syscall traps
  // (`0xE6000010 | (n<<5)`, awarding +4 when paired with `bx lr`) or Hollywood MMIO literals.
  auto is_hollywood_mmio_lit = [](uint32_t w) {
    if ((w & 0xFFFFFC00u) == 0x0D800000u || (w & 0xFFFFFC00u) == 0x0D000000u) return true;
    const uint32_t page = w & 0xFFFF0000u;
    if (page >= 0x0D010000u && page <= 0x0D080000u && (w & 0xFFFu) < 0x200u) return true;
    if (page >= 0x0D810000u && page <= 0x0D880000u && (w & 0xFFFu) < 0x200u) return true;
    return (w & 0xFFFFF000u) == 0x0D8B4000u;
  };
  int hits = 0;
  size_t total_budget = 2u * 1024u * 1024u;
  constexpr size_t kPerSegCap = 256u * 1024u;
  for (const auto& seg : exec_segs) {
    if (total_budget == 0) break;
    const size_t scan_sz = std::min<size_t>({static_cast<size_t>(seg.filesz), kPerSegCap, total_budget});
    DataBuffer sample = raw->ReadBuffer(seg.offset, scan_sz);
    const auto* p = static_cast<const uint8_t*>(sample.GetData());
    total_budget -= sample.GetLength();
    for (size_t off = 0; off + 4 <= sample.GetLength(); off += 4) {
      const uint32_t w = rd_u32_be(p + off);
      if ((w & 0xFFFFF01Fu) == 0xE6000010u && ((w >> 5) & 0x7Fu) <= 0x7Au) {
        if (off + 8 <= sample.GetLength() && rd_u32_be(p + off + 4) == 0xE12FFF1Eu) {
          hits += 4;  // Canonical Starlet IOS syscall stub: `ios_syscall n; bx lr`
        } else {
          hits += 2;
        }
      } else if (is_hollywood_mmio_lit(w)) {
        hits += 2;
      }
      if (hits >= 4) return true;
    }
  }
  return hits >= 4;
}

Ref<Platform> recognize_starlet_elf(BinaryView* view, Metadata* /*metadata*/) {
  if (!detect_starlet_elf(view)) return nullptr;
  return Platform::GetByName(kStarletPlatformName);
}

void finalize_starlet_elf(BinaryView* view) {
  if (!view || view->GetTypeName() != "ELF") return;
  auto plat = view->GetDefaultPlatform();
  if (!is_starlet_platform(plat)) return;
  const bool is_reopen = view->GetFile() && view->GetFile()->IsBackedByDatabase(view->GetTypeName());
  apply_starlet_hardware_layout(view, is_reopen);
}

void register_starlet_syscall_typelib(Architecture* arch, Ref<Platform> plat) {
  Ref<TypeLibrary> tl = new TypeLibrary(arch, "SYSCALLS");
  tl->AddPlatform(plat);

  auto v = Type::VoidType();
  auto i32 = Type::IntegerType(4, true);
  auto u32 = Type::IntegerType(4, false);
  auto u16 = Type::IntegerType(2, false);
  auto u8 = Type::IntegerType(1, false);
  auto pvoid = Type::PointerType(4, v);
  auto cstr = Type::PointerType(4, TypeBuilder::IntegerType(1, true).SetConst(true).Finalize());

  auto add_sc = [&](uint32_t num, Ref<Type> ret, std::vector<FunctionParameter> params, bool noreturn = false) {
    const char* name = data::starlet_syscall_name(num);
    if (!name) return;
    // Leave calling convention unspecified (null) matching stock BN SYSCALLS type libraries so
    // GetSystemCallType() applies cleanly to AAPCS wrapper stubs without shifting args by 1.
    TypeBuilder tb = TypeBuilder::FunctionType(std::move(ret), nullptr, params, false);
    tb.SetPure(Confidence<bool>(false, BN_FULL_CONFIDENCE));
    if (noreturn) tb.SetFunctionCanReturn(Confidence<bool>(false, BN_FULL_CONFIDENCE));
    tb.SetSystemCall(true, num);
    tl->AddNamedObject(QualifiedName(name), tb.Finalize());
  };

  // Core IOS thread, IPC, timer, heap, cache, module & IOSC syscalls (verified against WiiBrew IOS/Syscalls).
  add_sc(0x00, i32,
         {{"entry", pvoid}, {"arg", pvoid}, {"stack", pvoid}, {"stack_size", u32}, {"prio", u32}, {"detached", i32}});
  add_sc(0x01, i32, {{"tid", i32}, {"ret", pvoid}});
  add_sc(0x02, i32, {{"tid", i32}, {"status", i32}});
  add_sc(0x03, i32, {});
  add_sc(0x04, i32, {});
  add_sc(0x05, i32, {{"tid", i32}});
  add_sc(0x06, i32, {{"tid", i32}});
  add_sc(0x07, v, {});
  add_sc(0x08, i32, {{"tid", i32}});
  add_sc(0x09, i32, {{"tid", i32}, {"prio", i32}});
  add_sc(0x0A, i32, {{"buf", pvoid}, {"count", u32}});
  add_sc(0x0B, i32, {{"qid", i32}});
  add_sc(0x0C, i32, {{"qid", i32}, {"msg", u32}, {"flags", u32}});
  add_sc(0x0D, i32, {{"qid", i32}, {"msg", u32}, {"flags", u32}});
  add_sc(0x0E, i32, {{"qid", i32}, {"msg_out", pvoid}, {"flags", u32}});
  add_sc(0x0F, i32, {{"device", i32}, {"qid", i32}, {"msg", u32}});
  add_sc(0x10, i32, {{"device", i32}});
  add_sc(0x11, i32, {{"delay_us", i32}, {"period_us", i32}, {"qid", i32}, {"msg", u32}});
  add_sc(0x12, i32, {{"timer", i32}, {"delay_us", i32}, {"period_us", i32}});
  add_sc(0x13, i32, {{"timer", i32}});
  add_sc(0x14, i32, {{"timer", i32}});
  add_sc(0x15, u32, {});
  add_sc(0x16, i32, {{"ptr", pvoid}, {"size", i32}});
  add_sc(0x17, i32, {{"heap", i32}});
  add_sc(0x18, pvoid, {{"heap", i32}, {"size", u32}});
  add_sc(0x19, pvoid, {{"heap", i32}, {"size", u32}, {"align", u32}});
  add_sc(0x1A, i32, {{"heap", i32}, {"ptr", pvoid}});
  add_sc(0x1B, i32, {{"device", cstr}, {"qid", i32}});
  add_sc(0x1C, i32, {{"device", cstr}, {"mode", i32}});
  add_sc(0x1D, i32, {{"fd", i32}});
  add_sc(0x1E, i32, {{"fd", i32}, {"buf", pvoid}, {"len", u32}});
  add_sc(0x1F, i32, {{"fd", i32}, {"buf", pvoid}, {"len", u32}});
  add_sc(0x20, i32, {{"fd", i32}, {"offset", i32}, {"whence", i32}});
  add_sc(0x21, i32,
         {{"fd", i32}, {"cmd", u32}, {"in_buf", pvoid}, {"in_len", u32}, {"out_buf", pvoid}, {"out_len", u32}});
  add_sc(0x22, i32, {{"fd", i32}, {"cmd", u32}, {"in_cnt", u32}, {"out_cnt", u32}, {"vecs", pvoid}});
  add_sc(0x23, i32, {{"device", cstr}, {"mode", i32}, {"qid", i32}, {"msg", pvoid}});
  add_sc(0x24, i32, {{"fd", i32}, {"qid", i32}, {"msg", pvoid}});
  add_sc(0x25, i32, {{"fd", i32}, {"buf", pvoid}, {"len", u32}, {"qid", i32}, {"msg", pvoid}});
  add_sc(0x26, i32, {{"fd", i32}, {"buf", pvoid}, {"len", u32}, {"qid", i32}, {"msg", pvoid}});
  add_sc(0x27, i32, {{"fd", i32}, {"offset", i32}, {"whence", i32}, {"qid", i32}, {"msg", pvoid}});
  add_sc(0x28, i32,
         {{"fd", i32},
          {"cmd", u32},
          {"in_buf", pvoid},
          {"in_len", u32},
          {"out_buf", pvoid},
          {"out_len", u32},
          {"qid", i32},
          {"msg", pvoid}});
  add_sc(0x29, i32,
         {{"fd", i32}, {"cmd", u32}, {"in_cnt", u32}, {"out_cnt", u32}, {"vecs", pvoid}, {"qid", i32}, {"msg", pvoid}});
  add_sc(0x2A, i32, {{"req", pvoid}, {"result", i32}});
  add_sc(0x2B, i32, {{"pid", u32}, {"uid", u32}});
  add_sc(0x2C, u32, {});
  add_sc(0x2D, i32, {{"pid", u32}, {"gid", u16}});
  add_sc(0x2E, u16, {});
  add_sc(0x2F, i32, {{"ahb_dev", i32}});
  add_sc(0x30, i32, {{"ahb_dev", i32}});
  add_sc(0x31, i32, {});
  add_sc(0x32, i32, {});
  add_sc(0x33, i32, {{"hc", u8}});
  add_sc(0x34, i32, {{"event", i32}});
  add_sc(0x35, i32, {{"pool", u32}});
  add_sc(0x36, pvoid, {{"pool", u32}, {"size", u32}});
  add_sc(0x37, i32, {{"iob", pvoid}});
  add_sc(0x38, v, {{"iob", pvoid}});
  add_sc(0x39, v, {{"iob", pvoid}});
  add_sc(0x3A, pvoid, {{"iob", pvoid}, {"num", u16}});
  add_sc(0x3B, pvoid, {{"iob", pvoid}, {"num", u16}});
  add_sc(0x3C, pvoid, {{"iob", pvoid}, {"num", u16}});
  add_sc(0x3D, i32, {{"iob", pvoid}});
  add_sc(0x3E, pvoid, {{"iob", pvoid}});
  add_sc(0x3F, v, {{"ptr", pvoid}, {"len", u32}});
  add_sc(0x40, v, {{"ptr", pvoid}, {"len", u32}});
  add_sc(0x41, i32, {{"path", cstr}});
  add_sc(0x42, i32, {{"path", cstr}, {"suspend_broadway", u32}, {"version", u32}});
  add_sc(0x43, i32, {{"ios_binary", pvoid}, {"new_version", u32}}, /*noreturn=*/true);
  add_sc(0x44, i32, {});
  add_sc(0x45, i32, {});
  add_sc(0x46, i32, {});
  add_sc(0x47, v, {{"type_out", pvoid}, {"unk_out", pvoid}});
  add_sc(0x48, v, {{"type_out", pvoid}, {"unk_out", pvoid}});
  add_sc(0x49, u32, {});
  add_sc(0x4A, u32, {});
  add_sc(0x4B, v, {{"flags", u32}});
  add_sc(0x4C, i32, {{"version", u32}});
  add_sc(0x4D, u32, {});
  add_sc(0x4E, i32, {{"enable", u32}});
  add_sc(0x4F, pvoid, {{"virt", pvoid}});
  add_sc(0x50, i32, {{"disable", u8}});
  add_sc(0x51, u32, {});
  add_sc(0x52, i32, {{"enable", u8}});
  add_sc(0x53, u8, {});
  add_sc(0x54, i32, {{"enable", u8}});
  add_sc(0x55, u32, {});
  add_sc(0x56, i32, {{"offset", u32}, {"value", u32}});
  add_sc(0x57, i32, {{"offset", u32}, {"value", u32}});
  add_sc(0x58, v, {{"value", u8}});
  add_sc(0x59, i32, {{"rights", pvoid}});
  add_sc(0x5A, i32, {{"path", cstr}});

  // Exact IOSC crypto & process-priority syscalls (0x5B..0x79, including 5..10-arg stack params!)
  add_sc(0x5B, i32, {{"handle_out", pvoid}, {"type", u32}, {"subtype", u32}});
  add_sc(0x5C, i32, {{"handle", u32}});
  add_sc(0x5D, i32,
         {{"imported_handle", u32},
          {"verify_handle", u32},
          {"decrypt_handle", u32},
          {"flag", u32},
          {"sign_buf", pvoid},
          {"iv", pvoid},
          {"key_buf", pvoid}});
  add_sc(0x5E, i32,
         {{"exported_handle", u32},
          {"sign_handle", u32},
          {"encrypt_handle", u32},
          {"flag", u32},
          {"sign_buf", pvoid},
          {"iv", pvoid},
          {"key_buf", pvoid}});
  add_sc(0x5F, i32, {{"pub_key_data", pvoid}, {"exponent", pvoid}, {"pub_handle", u32}});
  add_sc(0x60, i32, {{"pub_key_data", pvoid}, {"exponent", pvoid}, {"pub_handle", u32}});
  add_sc(0x61, i32, {{"private_handle", u32}, {"public_handle", u32}, {"shared_handle", u32}});
  add_sc(0x62, i32, {{"data_handle", u32}, {"value", u32}});
  add_sc(0x63, i32, {{"data_handle", u32}, {"value_out", pvoid}});
  add_sc(0x64, i32, {{"key_size_out", pvoid}, {"handle", u32}});
  add_sc(0x65, i32, {{"sign_size_out", pvoid}, {"handle", i32}});
  add_sc(0x66, i32,
         {{"ctx", pvoid},
          {"data", pvoid},
          {"len", u32},
          {"mode", u32},
          {"hash_out", pvoid},
          {"qid", i32},
          {"reply", pvoid}});
  add_sc(0x67, i32, {{"ctx", pvoid}, {"data", pvoid}, {"len", u32}, {"mode", u32}, {"hash_out", pvoid}});
  add_sc(0x68, i32,
         {{"key_handle", u32},
          {"iv", pvoid},
          {"in_buf", pvoid},
          {"len", u32},
          {"out_buf", pvoid},
          {"qid", i32},
          {"reply", pvoid}});
  add_sc(0x69, i32, {{"key_handle", u32}, {"iv", pvoid}, {"in_buf", pvoid}, {"len", u32}, {"out_buf", pvoid}});
  add_sc(0x6A, i32,
         {{"key_handle", u32},
          {"iv", pvoid},
          {"in_buf", pvoid},
          {"len", u32},
          {"out_buf", pvoid},
          {"qid", i32},
          {"reply", pvoid}});
  add_sc(0x6B, i32, {{"key_handle", u32}, {"iv", pvoid}, {"in_buf", pvoid}, {"len", u32}, {"out_buf", pvoid}});
  add_sc(0x6C, i32, {{"input_data", pvoid}, {"input_size", u32}, {"public_handle", u32}, {"sign_data", pvoid}});
  add_sc(0x6D, i32,
         {{"ctx", pvoid},
          {"input_data", pvoid},
          {"input_size", u32},
          {"custom_data", pvoid},
          {"custom_size", u32},
          {"signer_handle", u32},
          {"chaining_flag", u32},
          {"sign_data", pvoid}});
  add_sc(0x6E, i32,
         {{"ctx", pvoid},
          {"input_data", pvoid},
          {"input_size", u32},
          {"custom_data", pvoid},
          {"custom_size", u32},
          {"signer_handle", u32},
          {"chaining_flag", u32},
          {"sign_data", pvoid},
          {"qid", i32},
          {"reply", pvoid}});
  add_sc(0x6F, i32, {{"cert_data", pvoid}, {"signer_handle", u32}, {"public_handle", u32}});
  add_sc(0x70, i32, {{"cert_out", pvoid}});
  add_sc(0x71, i32, {{"handle", u32}, {"users_mask", u32}});
  add_sc(0x72, i32, {{"handle", u32}, {"users_mask_out", pvoid}});
  add_sc(0x73, i32, {{"out_buf", pvoid}, {"len", u32}});
  add_sc(0x74, i32, {{"handle", u32}});
  add_sc(0x75, i32, {{"hash", pvoid}, {"hash_len", u32}, {"signer_handle", u32}, {"ecc_sig_out", pvoid}});
  add_sc(0x76, i32, {{"private_handle", u32}, {"cert_name", cstr}, {"cert_out", pvoid}});
  add_sc(0x77, i32,
         {{"dest_addr", pvoid}, {"disk_rd_buf", pvoid}, {"h1_index", u32}, {"h2_index", u32}, {"h3_ptr", pvoid}});
  add_sc(0x78, i32, {{"new_priorities", pvoid}, {"num_processes", u32}});
  add_sc(0x79, i32, {{"priorities_out", pvoid}, {"num_processes", u32}});
  add_sc(0x7A, i32, {{"arg0", u32}, {"arg1", u32}, {"arg2", u32}, {"arg3", u32}});

  tl->Finalize();
  tl->Register();
}

}  // namespace

void apply_starlet_hardware_layout(BinaryView* view, bool is_reopen) {
  if (!view) return;
  auto u32 = Type::IntegerType(4, false);

  auto map_region = [&](const char* name, uint32_t start, uint32_t len, uint32_t flags, BNSectionSemantics sem,
                        const char* type_tag) {
    const uint64_t end = static_cast<uint64_t>(start) + len;
    // Carve non-overlapping gaps around any existing ELF PT_LOAD segments inside SRAM/MMIO!
    std::vector<std::pair<uint64_t, uint64_t>> taken;
    for (const auto& seg : view->GetSegments()) {
      if (!seg) continue;
      if (seg->GetStart() < end && seg->GetEnd() > start) {
        taken.emplace_back(std::max<uint64_t>(start, seg->GetStart()), std::min<uint64_t>(end, seg->GetEnd()));
      }
    }
    std::sort(taken.begin(), taken.end());
    uint64_t cur = start;
    size_t piece = 0;
    auto emit_piece = [&](uint64_t s, uint64_t e) {
      if (e <= s) return;
      const std::string sname = (piece == 0) ? std::string(name) : (std::string(name) + "_" + std::to_string(piece));
      view->AddAutoSegment(s, e - s, 0, 0, flags);
      view->AddAutoSection(sname, s, e - s, sem, type_tag);
      ++piece;
    };
    for (const auto& [ts, te] : taken) {
      if (ts > cur) emit_piece(cur, ts);
      if (te > cur) cur = te;
    }
    if (cur < end) emit_piece(cur, end);
  };

  map_region("HOLLYWOOD_STARLET_MMIO", 0x0D000000u, 0x00090000u, SegmentReadable | SegmentWritable,
             ReadWriteDataSectionSemantics, "MMIO");
  map_region("HOLLYWOOD_STARLET_TRUSTED", 0x0D800000u, 0x00090000u, SegmentReadable | SegmentWritable,
             ReadWriteDataSectionSemantics, "MMIO");
  map_region("HOLLYWOOD_MEM2_CTRL", 0x0D8B4000u, 0x00001000u, SegmentReadable | SegmentWritable,
             ReadWriteDataSectionSemantics, "MMIO");
  map_region("STARLET_SRAM1", 0xFFF00000u, 0x00008000u, SegmentReadable | SegmentWritable | SegmentExecutable,
             ReadWriteDataSectionSemantics, "RAM");
  map_region("STARLET_SRAM0", 0xFFFF0000u, 0x00010000u, SegmentReadable | SegmentWritable | SegmentExecutable,
             ReadWriteDataSectionSemantics, "RAM");

  if (is_reopen) return;

  for (const auto& r : kStarletMmioRegs) {
    if (!view->GetSegmentAt(r.addr)) continue;
    if (!view->GetSymbolByAddress(r.addr)) {
      view->DefineAutoSymbol(new Symbol(DataSymbol, r.name, r.addr));
    }
    view->DefineDataVariable(r.addr, u32);
    if (view->GetCommentForAddress(r.addr).empty()) {
      view->SetCommentForAddress(r.addr, r.comment);
    }
  }
}

void register_starlet_platforms_and_elf(Architecture* arm_arch, Architecture* thumb_arch) {
  Ref<CallingConvention> arm_cc = new StarletAapcsCallingConvention(arm_arch);
  Ref<CallingConvention> arm_sc = new StarletSyscallCallingConvention(arm_arch);
  arm_arch->RegisterCallingConvention(arm_cc);
  arm_arch->RegisterCallingConvention(arm_sc);
  arm_arch->SetDefaultCallingConvention(arm_cc);

  Ref<CallingConvention> thumb_cc = new StarletAapcsCallingConvention(thumb_arch);
  Ref<CallingConvention> thumb_sc = new StarletSyscallCallingConvention(thumb_arch);
  thumb_arch->RegisterCallingConvention(thumb_cc);
  thumb_arch->RegisterCallingConvention(thumb_sc);
  thumb_arch->SetDefaultCallingConvention(thumb_cc);

  Ref<Platform> arm_plat = new StarletPlatform(arm_arch, kStarletPlatformName);
  arm_plat->RegisterDefaultCallingConvention(arm_cc);
  arm_plat->RegisterCallingConvention(arm_sc);
  arm_plat->SetSystemCallConvention(arm_sc);

  Ref<Platform> thumb_plat = new StarletPlatform(thumb_arch, kStarletThumbPlatformName);
  thumb_plat->RegisterDefaultCallingConvention(thumb_cc);
  thumb_plat->RegisterCallingConvention(thumb_sc);
  thumb_plat->SetSystemCallConvention(thumb_sc);

  arm_plat->AddRelatedPlatform(thumb_arch, thumb_plat);
  thumb_plat->AddRelatedPlatform(arm_arch, arm_plat);

  Platform::Register("wii-starlet", arm_plat);
  Platform::Register("wii-starlet", thumb_plat);
  register_starlet_syscall_typelib(arm_arch, arm_plat);
  register_starlet_syscall_typelib(thumb_arch, thumb_plat);

  if (auto elf = BinaryViewType::GetByName("ELF")) {
    elf->RegisterPlatformRecognizer(kEmArm, BigEndian, recognize_starlet_elf);
  }
  BinaryViewType::RegisterBinaryViewFinalizationEvent(finalize_starlet_elf);
}

}  // namespace wii::starlet
