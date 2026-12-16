#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include "loader/common.hpp"
#include "platform/gcwii_platform.hpp"
#include "ppc/architecture.hpp"
#include "util.hpp"

namespace wii::loader {

using namespace BinaryNinja;

namespace {

class DolBinaryView final : public BinaryView {
 public:
  explicit DolBinaryView(BinaryView* parent) : BinaryView("GC/Wii DOL", parent->GetFile(), parent) {}

  bool Init() override {
    auto parent = GetParentView();
    if (!parent) return false;
    const size_t fsize = parent->GetLength();
    if (fsize < 0x100) return false;

    DataBuffer full = parent->ReadBuffer(0, fsize);
    if (full.GetLength() != fsize) return false;
    const auto* bytes = static_cast<const uint8_t*>(full.GetData());

    DolImage dol;
    if (!parse_dol_header(bytes, fsize, dol)) {
      return false;
    }

    const bool is_reopen = GetFile() && GetFile()->IsBackedByDatabase(GetTypeName());
    bool is_wii = classify_wii_from_dol(dol, bytes, fsize);
    if (is_reopen) {
      if (auto saved = query_string_metadata(this, "wii.platform")) {
        is_wii = (*saved == platform::kWiiPlatformName);
      }
    }
    auto plat = Platform::GetByName(is_wii ? platform::kWiiPlatformName : platform::kGameCubePlatformName);
    if (!plat) return false;
    SetDefaultArchitecture(plat->GetArchitecture());
    SetDefaultPlatform(plat);
    uint32_t min_ram = 0xFFFFFFFFu;
    std::vector<AddrRange> occupied;
    occupied.reserve(dol.sections.size());

    for (const auto& s : dol.sections) {
      if (s.vaddr >= 0x80000000u && s.vaddr < 0x84000000u) {
        min_ram = std::min(min_ram, s.vaddr);
      }
      occupied.push_back(AddrRange{s.vaddr, s.vaddr + s.size});

      const uint32_t flags = s.is_text ? (SegmentReadable | SegmentExecutable) : (SegmentReadable | SegmentWritable);
      AddAutoSegment(s.vaddr, s.size, s.file_offset, s.size, flags);

      const std::string sec_name =
          s.is_text ? (s.index == 0 ? ".init" : ".text" + (s.index == 1 ? std::string() : std::to_string(s.index)))
                    : (".data" + std::to_string(s.index));
      const auto sem = s.is_text ? ReadOnlyCodeSectionSemantics : ReadWriteDataSectionSemantics;
      AddAutoSection(sec_name, s.vaddr, s.size, sem);
    }

    // CRITICAL: Carve initialized sections out of [bss_addr, bss_addr + bss_size) so .sdata/.sdata2
    // inside the DOL BSS span are NEVER overwritten with zero-filled unbacked segments!
    const auto bss_ranges = carve_bss_intervals(dol.bss_addr, dol.bss_size, occupied);
    for (size_t i = 0; i < bss_ranges.size(); ++i) {
      const auto& r = bss_ranges[i];
      if (r.start >= 0x80000000u && r.start < 0x84000000u) {
        min_ram = std::min(min_ram, r.start);
      }
      const uint32_t len = r.end - r.start;
      AddAutoSegment(r.start, len, 0, 0, SegmentReadable | SegmentWritable);
      const std::string name = (i == 0) ? ".bss" : (".bss" + std::to_string(i));
      AddAutoSection(name, r.start, len, ReadWriteDataSectionSemantics);
    }

    platform::apply_hardware_layout(this, is_wii, min_ram, is_reopen);

    if (!is_reopen) {
      // Discover r2 (_SDA2_BASE_) and r13 (_SDA_BASE_) from __start -> __init_registers.
      const auto sda = discover_sda_bases(this, dol.entry_point);
      store_gcwii_metadata(this, is_wii, dol.entry_point, sda.sda2_base, sda.sda_base);
      if (sda.sda2_base != 0) {
        DefineAutoSymbol(new Symbol(DataSymbol, "_SDA2_BASE_", sda.sda2_base));
      }
      if (sda.sda_base != 0) {
        DefineAutoSymbol(new Symbol(DataSymbol, "_SDA_BASE_", sda.sda_base));
      }

      DefineAutoSymbol(new Symbol(FunctionSymbol, "__start", dol.entry_point));
      AddEntryPointForAnalysis(plat, dol.entry_point);
    }
    return true;
  }

  bool PerformIsExecutable() const override { return true; }
  uint64_t PerformGetEntryPoint() const override {
    return query_u64_metadata(const_cast<DolBinaryView*>(this), "wii.entry").value_or(0);
  }
  BNEndianness PerformGetDefaultEndianness() const override { return BigEndian; }
  size_t PerformGetAddressSize() const override { return 4; }
};

class DolBinaryViewType final : public BinaryViewType {
 public:
  DolBinaryViewType() : BinaryViewType("GC/Wii DOL", "GC/Wii DOL") {}

  Ref<BinaryView> Create(BinaryView* data) override { return new DolBinaryView(data); }

  bool IsTypeValidForData(BinaryView* data) override {
    if (!data) return false;
    const size_t fsize = data->GetLength();
    if (fsize < 0x100) return false;
    DataBuffer hdr = data->ReadBuffer(0, 0x100);
    if (hdr.GetLength() < 0x100) return false;
    DolImage dol;
    return parse_dol_header(static_cast<const uint8_t*>(hdr.GetData()), fsize, dol);
  }

  bool IsDeprecated() override { return false; }
};

}  // namespace

void register_dol_view() { BinaryViewType::Register(new DolBinaryViewType()); }

}  // namespace wii::loader
