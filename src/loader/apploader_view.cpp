#include <cctype>
#include <cstdint>
#include <cstring>

#include "loader/common.hpp"
#include "platform/gcwii_platform.hpp"
#include "util.hpp"

namespace wii::loader {

using namespace BinaryNinja;

namespace {

constexpr uint32_t kApploaderLoadAddr = 0x81200000u;

bool is_valid_apploader(const uint8_t* hdr, size_t file_size, uint32_t& entry, uint32_t& body_size,
                        uint32_t& trailer_size) {
  if (!hdr || file_size < 0x40) return false;
  // Date string at 0x00..0x0A: "YYYY/MM/DD" (e.g. "2001/08/21" or "2008/08/21")
  auto dig = [&](size_t i) { return std::isdigit(static_cast<unsigned char>(hdr[i])) != 0; };
  if (!dig(0) || !dig(1) || !dig(2) || !dig(3) || hdr[4] != '/' || !dig(5) || !dig(6) || hdr[7] != '/' || !dig(8) ||
      !dig(9)) {
    return false;
  }
  entry = rd_u32_be(hdr + 0x10);
  body_size = rd_u32_be(hdr + 0x14);
  trailer_size = rd_u32_be(hdr + 0x18);
  if (body_size < 0x20 || body_size > 0x00400000u || trailer_size > 0x00400000u) {
    return false;
  }
  if (0x20ull + body_size + trailer_size > file_size) {
    return false;
  }
  if ((entry & 3u) != 0 || entry < kApploaderLoadAddr || entry >= kApploaderLoadAddr + body_size) {
    return false;
  }
  return true;
}

class ApploaderBinaryView final : public BinaryView {
 public:
  explicit ApploaderBinaryView(BinaryView* parent) : BinaryView("GC/Wii Apploader", parent->GetFile(), parent) {}

  bool Init() override {
    auto parent = GetParentView();
    if (!parent) return false;
    const size_t fsize = parent->GetLength();
    DataBuffer hdr = parent->ReadBuffer(0, 0x20);
    if (hdr.GetLength() < 0x20) return false;

    uint32_t entry = 0, body_size = 0, trailer_size = 0;
    if (!is_valid_apploader(static_cast<const uint8_t*>(hdr.GetData()), fsize, entry, body_size, trailer_size)) {
      return false;
    }

    const bool is_reopen = GetFile() && GetFile()->IsBackedByDatabase(GetTypeName());
    // Classify Wii if date >= 2006 (respecting persisted platform override on .bndb reopen).
    const char* date = reinterpret_cast<const char*>(hdr.GetData());
    bool is_wii = std::strncmp(date, "2006", 4) >= 0;
    if (is_reopen) {
      if (auto saved = query_string_metadata(this, "wii.platform")) {
        is_wii = (*saved == platform::kWiiPlatformName);
      }
    }
    auto plat = Platform::GetByName(is_wii ? platform::kWiiPlatformName : platform::kGameCubePlatformName);
    if (!plat) return false;
    SetDefaultArchitecture(plat->GetArchitecture());
    SetDefaultPlatform(plat);

    // CRITICAL: The 0x20 header is NOT mapped at 0x81200000 — payload byte 0 (file 0x20) maps there!
    AddAutoSegment(kApploaderLoadAddr, body_size, 0x20, body_size,
                   SegmentReadable | SegmentWritable | SegmentExecutable);
    AddAutoSection(".apploader", kApploaderLoadAddr, body_size, ReadOnlyCodeSectionSemantics);

    if (trailer_size > 0) {
      AddAutoSegment(kApploaderLoadAddr + body_size, trailer_size, 0x20 + body_size, trailer_size,
                     SegmentReadable | SegmentWritable);
      AddAutoSection(".trailer", kApploaderLoadAddr + body_size, trailer_size, ReadWriteDataSectionSemantics);
    }

    platform::apply_hardware_layout(this, is_wii, kApploaderLoadAddr, is_reopen);
    if (!is_reopen) {
      store_gcwii_metadata(this, is_wii, entry, 0, 0);
      DefineAutoSymbol(new Symbol(FunctionSymbol, "apploader_entry", entry));
      AddEntryPointForAnalysis(plat, entry);
    }
    return true;
  }

  bool PerformIsExecutable() const override { return true; }
  uint64_t PerformGetEntryPoint() const override {
    return query_u64_metadata(const_cast<ApploaderBinaryView*>(this), "wii.entry").value_or(kApploaderLoadAddr);
  }
  BNEndianness PerformGetDefaultEndianness() const override { return BigEndian; }
  size_t PerformGetAddressSize() const override { return 4; }
};

class ApploaderBinaryViewType final : public BinaryViewType {
 public:
  ApploaderBinaryViewType() : BinaryViewType("GC/Wii Apploader", "GC/Wii Apploader") {}

  Ref<BinaryView> Create(BinaryView* data) override { return new ApploaderBinaryView(data); }

  bool IsTypeValidForData(BinaryView* data) override {
    if (!data || data->GetLength() < 0x40) return false;
    DataBuffer hdr = data->ReadBuffer(0, 0x20);
    if (hdr.GetLength() < 0x20) return false;
    uint32_t entry = 0, body_size = 0, trailer_size = 0;
    return is_valid_apploader(static_cast<const uint8_t*>(hdr.GetData()), data->GetLength(), entry, body_size,
                              trailer_size);
  }
};

}  // namespace

void register_apploader_view() { BinaryViewType::Register(new ApploaderBinaryViewType()); }

}  // namespace wii::loader
