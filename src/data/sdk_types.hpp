#pragma once

#include "binaryninjaapi.h"

namespace wii::data {

// C header string defining verified Dolphin SDK & Revolution SDK structs, enums, and prototypes.
const char* sdk_types_source(bool is_wii);

// Populate a BinaryView (or Platform TypeLibrary) with GC/Wii SDK structs, enums, and prototypes.
void install_sdk_types(BinaryNinja::BinaryView* view, bool is_wii);

// Apply known SDK function prototypes (incl. noreturn flags) to matching named symbols in view.
void apply_sdk_prototypes(BinaryNinja::BinaryView* view, bool is_wii);

// Check whether a function name is a known GC/Wii SDK noreturn function (OSPanic, OSFatal, etc.).
bool is_sdk_noreturn_name(const std::string& name);

}  // namespace wii::data
