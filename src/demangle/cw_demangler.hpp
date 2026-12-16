#pragma once

#include <optional>
#include <string>
#include <string_view>

#include "binaryninjaapi.h"

namespace wii::demangle {

// Pure string demangler (matching cwdemangle + @offset@ / @vbase@offset@ thunks + ptr-to-member-data).
std::optional<std::string> demangle_cw_string(std::string_view mangled);

class CodeWarriorDemangler final : public BinaryNinja::Demangler {
 public:
  CodeWarriorDemangler();

  bool IsMangledString(const std::string& mangledName) override;
  std::optional<Result> Demangle(const std::string& mangledName, const Config& config) override;
};

void register_cw_demangler();

}  // namespace wii::demangle
