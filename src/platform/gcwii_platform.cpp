#include "platform/gcwii_platform.hpp"

#include <algorithm>
#include <cstdint>

#include "abi/mwcc_eabi.hpp"
#include "data/mmio_db.hpp"
#include "data/sdk_types.hpp"

namespace wii::platform {

using namespace BinaryNinja;

GcWiiPlatform::GcWiiPlatform(Architecture* arch, const std::string& name) : Platform(arch, name) {}

void GcWiiPlatform::AdjustTypeParserInput(Ref<TypeParser> /*parser*/, std::vector<std::string>& arguments,
                                          std::vector<std::pair<std::string, std::string>>& /*sourceFiles*/) {
  for (const auto& arg : arguments) {
    if (arg.starts_with("--target=") || arg == "-target") {
      return;
    }
  }
  // Exact 32-bit Big-Endian PowerPC EABI layout for BN's Clang type parser.
  arguments.emplace_back("--target=powerpc-none-eabi");
}

std::pair<Ref<GcWiiPlatform>, Ref<GcWiiPlatform>> register_gcwii_platforms(Architecture* gekko_arch) {
  auto cc = abi::register_mwcc_eabi(gekko_arch);

  Ref<GcWiiPlatform> gc = new GcWiiPlatform(gekko_arch, kGameCubePlatformName);
  gc->RegisterDefaultCallingConvention(cc);
  gc->RegisterCdeclCallingConvention(cc);
  Platform::Register("gamecube", gc);

  Ref<GcWiiPlatform> wii = new GcWiiPlatform(gekko_arch, kWiiPlatformName);
  wii->RegisterDefaultCallingConvention(cc);
  wii->RegisterCdeclCallingConvention(cc);
  Platform::Register("wii", wii);

  return {gc, wii};
}

namespace {

void map_unbacked_region(BinaryView* view, const data::RegionDef& r) {
  const uint64_t r_end = static_cast<uint64_t>(r.vaddr) + r.length;
  for (const auto& seg : view->GetSegments()) {
    if (seg && seg->GetStart() < r_end && seg->GetEnd() > r.vaddr) {
      return;
    }
  }
  uint32_t flags = SegmentReadable;
  if (r.writable) flags |= SegmentWritable;
  if (r.executable) flags |= SegmentExecutable;
  view->AddAutoSegment(r.vaddr, r.length, 0, 0, flags);
  const auto sem = r.executable ? ReadOnlyCodeSectionSemantics : ReadWriteDataSectionSemantics;
  view->AddAutoSection(r.name, r.vaddr, r.length, sem, r.is_mmio ? "MMIO" : "Data");
}

void define_mmio_regs(BinaryView* view, std::span<const data::MmioReg> regs) {
  for (const auto& reg : regs) {
    if (!view->GetSegmentAt(reg.addr)) {
      continue;
    }
    if (!view->GetSymbolByAddress(reg.addr)) {
      view->DefineAutoSymbol(new Symbol(DataSymbol, reg.name, reg.addr));
    }
    Ref<Type> t = Type::IntegerType(reg.size, false);
    view->DefineDataVariable(reg.addr, t);
    if (reg.comment && reg.comment[0] && view->GetCommentForAddress(reg.addr).empty()) {
      view->SetCommentForAddress(reg.addr, reg.comment);
    }
  }
}

void define_os_globals(BinaryView* view, std::span<const data::OsGlobalSym> syms, uint32_t os_end) {
  for (const auto& sym : syms) {
    if (sym.addr >= os_end || !view->GetSegmentAt(sym.addr)) {
      continue;
    }
    if (!view->GetSymbolByAddress(sym.addr)) {
      view->DefineAutoSymbol(new Symbol(sym.is_function ? FunctionSymbol : DataSymbol, sym.name, sym.addr));
    }
    if (!sym.is_function && sym.type_str) {
      Ref<Type> t;
      if (std::string_view(sym.type_str) == "uint32_t") {
        t = Type::IntegerType(4, false);
      } else if (std::string_view(sym.type_str) == "uint16_t") {
        t = Type::IntegerType(2, false);
      } else if (std::string_view(sym.type_str) == "uint8_t") {
        t = Type::IntegerType(1, false);
      } else if (std::string_view(sym.type_str) == "int64_t") {
        t = Type::IntegerType(8, true);
      } else if (std::string_view(sym.type_str) == "void*") {
        t = Type::PointerType(4, Type::VoidType());
      } else if (std::string_view(sym.type_str) == "char[4]") {
        t = Type::ArrayType(Type::IntegerType(1, true), 4);
      } else if (std::string_view(sym.type_str) == "uint32_t[2]") {
        t = Type::ArrayType(Type::IntegerType(4, false), 2);
      } else if (std::string_view(sym.type_str) == "void*[15]") {
        t = Type::ArrayType(Type::PointerType(4, Type::VoidType()), 15);
      } else if (std::string_view(sym.type_str) == "void*[32]") {
        t = Type::ArrayType(Type::PointerType(4, Type::VoidType()), 32);
      } else {
        std::string_view ts(sym.type_str);
        const bool is_ptr = ts.ends_with("*");
        const std::string base_name(is_ptr ? ts.substr(0, ts.size() - 1) : ts);
        if (auto found = view->GetTypeByName(QualifiedName(base_name))) {
          t = is_ptr ? Type::PointerType(4, found) : found;
        }
      }
      if (t && static_cast<uint64_t>(sym.addr) + t->GetWidth() <= os_end) {
        view->DefineDataVariable(sym.addr, t);
      }
    }
    if (sym.comment && sym.comment[0] && view->GetCommentForAddress(sym.addr).empty()) {
      view->SetCommentForAddress(sym.addr, sym.comment);
    }
  }
}

}  // namespace

void apply_hardware_layout(BinaryView* view, bool is_wii, uint32_t min_loaded_ram, bool is_reopen) {
  if (!view) {
    return;
  }

  // Map OSGlobals cleanly below any loaded DOL segment:
  //   GC:  0x80000000..0x80003100 (GC DOLs may load at 0x80003100!)
  //   Wii: 0x80000000..0x800031A0 (all Wii OS globals at 0x80003100..0x8000319F!)
  // Auto-segments/sections are not persisted in .bndb, so always create them; keep OSGlobals
  // non-executable so analysis never treats unbacked zero-filled memory as code.
  const uint32_t desired_end = is_wii ? 0x800031A0u : 0x80003100u;
  const uint32_t os_end =
      (min_loaded_ram >= 0x80000000u && min_loaded_ram < desired_end) ? min_loaded_ram : desired_end;
  if (os_end > 0x80000000u) {
    bool overlaps = false;
    for (const auto& seg : view->GetSegments()) {
      if (seg && seg->GetStart() < os_end && seg->GetEnd() > 0x80000000u) {
        overlaps = true;
        break;
      }
    }
    if (!overlaps) {
      const uint32_t len = os_end - 0x80000000u;
      view->AddAutoSegment(0x80000000u, len, 0, 0, SegmentReadable | SegmentWritable);
      view->AddAutoSection("OSGlobals", 0x80000000u, len, ReadWriteDataSectionSemantics, "Data");
    }
  }

  // Map Flipper (+ Wii Hollywood) MMIO segments.
  const auto regions = is_wii ? data::wii_mmio_regions() : data::gamecube_mmio_regions();
  for (const auto& r : regions) {
    map_unbacked_region(view, r);
  }

  if (is_reopen) {
    return;
  }

  // Install SDK structs first so OS globals (DVDDiskID, OSThread*, OSContext*, WGPipe) get real types!
  data::install_sdk_types(view, is_wii);

  // Define named MMIO registers with exact native bus widths (u16 vs u32).
  define_mmio_regs(view, data::flipper_mmio_regs());
  if (is_wii) {
    define_mmio_regs(view, data::hollywood_mmio_regs());
  }

  // Define typed WGPipe at 0xCC008000.
  if (view->GetSegmentAt(0xCC008000u)) {
    if (!view->GetSymbolByAddress(0xCC008000u)) {
      view->DefineAutoSymbol(new Symbol(DataSymbol, "wgPipe", 0xCC008000u));
    }
    if (auto wg = view->GetTypeByName(QualifiedName("WGPipe"))) {
      view->DefineDataVariable(0xCC008000u, wg);
    }
    if (view->GetCommentForAddress(0xCC008000u).empty()) {
      view->SetCommentForAddress(0xCC008000u, "GX Write-Gather Pipe (32B burst FIFO)");
    }
  }

  // Define OS low-memory globals (bounded strictly within OSGlobals so they never overlap .init).
  define_os_globals(view, data::common_os_globals(), os_end);
  if (is_wii) {
    define_os_globals(view, data::wii_os_globals(), os_end);
  }
}

}  // namespace wii::platform
