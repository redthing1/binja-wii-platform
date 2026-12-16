#pragma once

#include <cstdint>
#include <string>

namespace wii::data {

const char* gx_opcode_name(uint8_t op);
const char* gx_primitive_name(uint8_t op);
const char* gx_cp_reg_name(uint8_t reg);
const char* gx_bp_reg_name(uint8_t reg);
std::string gx_xf_reg_name(uint16_t addr);
const char* gx_tex_fmt_name(uint32_t fmt);

// Decode a Gekko/Broadway GQR value into readable form, e.g. "GQR(ld=s16>>4, st=f32)".
std::string format_gqr_value(uint32_t val);

}  // namespace wii::data
