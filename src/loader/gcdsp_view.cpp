#include <cstdint>
#include <cstring>
#include <string>

#include "binaryninjaapi.h"
#include "dsp/platform.hpp"
#include "dsp/registers.hpp"
#include "util.hpp"

namespace wii::dsp {

using namespace BinaryNinja;

namespace {

// GCDSP v1 32-byte big-endian container format:
//   0x00: char magic[8]        = "GCDSP\0\0\0"
//   0x08: u32 version          = 1
//   0x0C: u32 flags            (bit 0 = Wii)
//   0x10: u32 iram_size        (bytes, <= 0x2000, mapped at iram_load_word << 1)
//   0x14: u32 dram_size        (bytes, <= 0x2000, mapped at 0x100000)
//   0x18: u32 iram_load_word   (default 0)
//   0x1C: u32 entry_word       (default 0)
// Followed immediately by [iram_size bytes of IRAM] then [dram_size bytes of DRAM].
bool parse_gcdsp_hdr(const uint8_t* h, size_t file_size, uint32_t& iram_size, uint32_t& dram_size,
                     uint32_t& iram_load_word, uint32_t& entry_word) {
  if (file_size < 32) return false;
  if (std::memcmp(h, "GCDSP\0\0\0", 8) != 0) return false;
  const uint32_t ver = rd_u32_be(h + 8);
  if (ver != 1u) return false;
  iram_size = rd_u32_be(h + 0x10);
  dram_size = rd_u32_be(h + 0x14);
  iram_load_word = rd_u32_be(h + 0x18);
  entry_word = rd_u32_be(h + 0x1C);
  if (iram_size == 0 || (iram_size & 1u) != 0 || iram_size > 0x2000u) return false;
  if ((dram_size & 1u) != 0 || dram_size > 0x2000u) return false;
  if (iram_load_word >= 0x1000u) return false;
  if (static_cast<uint64_t>(iram_load_word) * 2u + iram_size > 0x2000u) return false;
  if (entry_word < iram_load_word || entry_word >= iram_load_word + (iram_size >> 1)) return false;
  return 32ull + iram_size + dram_size <= file_size;
}

class GcDspBinaryView final : public BinaryView {
 public:
  explicit GcDspBinaryView(BinaryView* parent) : BinaryView("GC/Wii DSP Microcode", parent->GetFile(), parent) {}

  bool Init() override {
    auto parent = GetParentView();
    if (!parent) return false;
    const size_t fsize = parent->GetLength();
    if (fsize < 32) return false;

    DataBuffer hdr = parent->ReadBuffer(0, 32);
    if (hdr.GetLength() < 32) return false;

    uint32_t iram_size = 0, dram_size = 0, iram_load_word = 0, entry_word = 0;
    if (!parse_gcdsp_hdr(static_cast<const uint8_t*>(hdr.GetData()), fsize, iram_size, dram_size, iram_load_word,
                         entry_word)) {
      return false;
    }

    auto plat = Platform::GetByName(kDspPlatformName);
    if (!plat) return false;
    SetDefaultArchitecture(plat->GetArchitecture());
    SetDefaultPlatform(plat);

    const bool is_reopen = GetFile() && GetFile()->IsBackedByDatabase(GetTypeName());
    const uint32_t iram_va = imem_word_to_va(static_cast<uint16_t>(iram_load_word));
    const uint32_t entry_va = imem_word_to_va(static_cast<uint16_t>(entry_word));

    AddAutoSegment(iram_va, iram_size, 32, iram_size, SegmentReadable | SegmentWritable | SegmentExecutable);
    AddAutoSection("IRAM", iram_va, iram_size, ReadOnlyCodeSectionSemantics);

    // Always map the full 4096-word (0x2000-byte) DRAM region; any tail beyond dram_size is zero-filled.
    if (dram_size > 0) {
      AddAutoSegment(kDmemBase, 0x2000, 32 + iram_size, dram_size, SegmentReadable | SegmentWritable);
    } else {
      AddAutoSegment(kDmemBase, 0x2000, 0, 0, SegmentReadable | SegmentWritable);
    }
    AddAutoSection("DRAM", kDmemBase, 0x2000, ReadWriteDataSectionSemantics);

    apply_dsp_hardware_layout(this, is_reopen);

    if (!is_reopen) {
      StoreMetadata("wii.dsp_entry", new Metadata(static_cast<uint64_t>(entry_va)));

      DefineAutoSymbol(new Symbol(FunctionSymbol, "dsp_entry", entry_va));
      AddEntryPointForAnalysis(plat, entry_va);

      // Parse 8-entry exception vector table at word 0x0000..0x000F (if IRAM starts at 0)
      // and add every `jmp target` vector destination for analysis!
      if (iram_load_word == 0 && iram_size >= 4) {
        static constexpr const char* kVecNames[8] = {
            "vec_reset",           "vec_stack_ovf", "vec_irq2", "vec_accel_read_ovf",
            "vec_accel_write_ovf", "vec_accel",     "vec_irq6", "vec_ext_int",
        };
        const size_t vec_bytes = std::min<size_t>(32u, iram_size);
        DataBuffer vecs = parent->ReadBuffer(32, vec_bytes);
        const auto* vp = static_cast<const uint8_t*>(vecs.GetData());
        for (size_t v = 0; v < 8 && v * 4 + 4 <= vecs.GetLength(); ++v) {
          const uint16_t op = rd_u16_be(vp + v * 4);
          const uint16_t tgt_w = rd_u16_be(vp + v * 4 + 2);
          if (op == 0x029Fu && tgt_w < (iram_size >> 1)) {
            const uint32_t tva = imem_word_to_va(tgt_w);
            if (!GetSymbolByAddress(tva)) {
              DefineAutoSymbol(new Symbol(FunctionSymbol, kVecNames[v], tva));
            }
            AddEntryPointForAnalysis(plat, tva);
          }
        }
      }
    }
    return true;
  }

  bool PerformIsExecutable() const override { return true; }
  uint64_t PerformGetEntryPoint() const override {
    return query_u64_metadata(const_cast<GcDspBinaryView*>(this), "wii.dsp_entry").value_or(0);
  }
  BNEndianness PerformGetDefaultEndianness() const override { return BigEndian; }
  size_t PerformGetAddressSize() const override { return 4; }
};

class GcDspBinaryViewType final : public BinaryViewType {
 public:
  GcDspBinaryViewType() : BinaryViewType("GC/Wii DSP Microcode", "GC/Wii DSP Microcode") {}

  Ref<BinaryView> Create(BinaryView* data) override { return new GcDspBinaryView(data); }

  bool IsTypeValidForData(BinaryView* data) override {
    if (!data || data->GetLength() < 32) return false;
    DataBuffer hdr = data->ReadBuffer(0, 32);
    if (hdr.GetLength() < 32) return false;
    uint32_t a = 0, b = 0, c = 0, d = 0;
    return parse_gcdsp_hdr(static_cast<const uint8_t*>(hdr.GetData()), data->GetLength(), a, b, c, d);
  }

  bool IsDeprecated() override { return false; }
};

}  // namespace

void register_gcdsp_view() { BinaryViewType::Register(new GcDspBinaryViewType()); }

}  // namespace wii::dsp
