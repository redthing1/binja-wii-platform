#pragma once

#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>

#include "binaryninjaapi.h"

namespace wii {

inline uint16_t rd_u16_be(const uint8_t* p) { return (static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]); }

inline uint32_t rd_u32_be(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline void wr_u16_be(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
  p[1] = static_cast<uint8_t>(v & 0xFFu);
}

inline void wr_u32_be(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
  p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
  p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
  p[3] = static_cast<uint8_t>(v & 0xFFu);
}

constexpr int32_t sext6(uint32_t v) {
  const uint32_t m = v & 0x3Fu;
  return (m & 0x20u) ? static_cast<int32_t>(m | ~0x3Fu) : static_cast<int32_t>(m);
}

constexpr int32_t sext16(uint32_t v) { return static_cast<int32_t>(static_cast<int16_t>(v & 0xFFFFu)); }

constexpr uint64_t align_up64(uint64_t v, uint64_t a) {
  if (a <= 1u) return v;
  const uint64_t rem = v % a;
  return rem == 0u ? v : v + (a - rem);
}

inline std::string hex_s32(int32_t v) {
  char buf[32];
  if (v < 0) {
    std::snprintf(buf, sizeof(buf), "-0x%x", static_cast<uint32_t>(-static_cast<int64_t>(v)));
  } else {
    std::snprintf(buf, sizeof(buf), "0x%x", static_cast<uint32_t>(v));
  }
  return buf;
}

inline std::string hex_u32(uint32_t v) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "0x%x", v);
  return buf;
}

inline std::string hex_addr(uint64_t v) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
  return buf;
}

inline BNLowLevelILLabel* safe_label_for_addr(BinaryNinja::LowLevelILFunction& il, uint64_t target) {
  BinaryNinja::Ref<BinaryNinja::Architecture> arch = il.GetArchitecture();
  return arch ? il.GetLabelForAddress(arch, target) : nullptr;
}

inline void emit_jump_to_target(BinaryNinja::LowLevelILFunction& il, uint64_t target) {
  if (BNLowLevelILLabel* existing = safe_label_for_addr(il, target)) {
    il.AddInstruction(il.Goto(*existing));
  } else {
    il.AddInstruction(il.Jump(il.ConstPointer(4, target)));
  }
}

inline bool is_gcwii_platform(BinaryNinja::Platform* plat) {
  if (!plat) {
    return false;
  }
  const std::string name = plat->GetName();
  return name == "gamecube" || name == "wii";
}

inline bool is_starlet_platform(BinaryNinja::Platform* plat) {
  if (!plat) {
    return false;
  }
  const std::string name = plat->GetName();
  return name == "wii-starlet" || name == "wii-starlet-thumb";
}

inline std::optional<uint64_t> query_u64_metadata(BinaryNinja::BinaryView* view, const std::string& key) {
  if (!view) {
    return std::nullopt;
  }
  auto meta = view->QueryMetadata(key);
  if (!meta) {
    return std::nullopt;
  }
  if (meta->IsUnsignedInteger()) {
    return meta->GetUnsignedInteger();
  }
  if (meta->IsSignedInteger()) {
    const int64_t v = meta->GetSignedInteger();
    return v >= 0 ? std::optional<uint64_t>(static_cast<uint64_t>(v)) : std::nullopt;
  }
  return std::nullopt;
}

inline std::optional<std::string> query_string_metadata(BinaryNinja::BinaryView* view, const std::string& key) {
  if (!view) return std::nullopt;
  auto meta = view->QueryMetadata(key);
  if (!meta || !meta->IsString()) return std::nullopt;
  return meta->GetString();
}

}  // namespace wii
