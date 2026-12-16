#include "data/gx_db.hpp"

#include <cstdio>

#include "util.hpp"

namespace wii::data {

const char* gx_opcode_name(uint8_t op) {
  switch (op) {
    case 0x00:
      return "GX_NOP";
    case 0x08:
      return "GX_LOAD_CP_REG";
    case 0x10:
      return "GX_LOAD_XF_REG";
    case 0x20:
      return "GX_LOAD_INDX_A";
    case 0x28:
      return "GX_LOAD_INDX_B";
    case 0x30:
      return "GX_LOAD_INDX_C";
    case 0x38:
      return "GX_LOAD_INDX_D";
    case 0x40:
      return "GX_CMD_CALL_DL";
    case 0x44:
      return "GX_CMD_UNKNOWN_METRICS";
    case 0x48:
      return "GX_CMD_INVL_VC";
    case 0x61:
      return "GX_LOAD_BP_REG";
    default:
      if (op >= 0x80 && op <= 0xBF) {
        return gx_primitive_name(op);
      }
      return nullptr;
  }
}

const char* gx_primitive_name(uint8_t op) {
  switch (op & 0xF8u) {
    case 0x80:
      return "GX_DRAW_QUADS";
    case 0x88:
      return "GX_DRAW_QUADS_2";
    case 0x90:
      return "GX_DRAW_TRIANGLES";
    case 0x98:
      return "GX_DRAW_TRIANGLE_STRIP";
    case 0xA0:
      return "GX_DRAW_TRIANGLE_FAN";
    case 0xA8:
      return "GX_DRAW_LINES";
    case 0xB0:
      return "GX_DRAW_LINE_STRIP";
    case 0xB8:
      return "GX_DRAW_POINTS";
    default:
      return nullptr;
  }
}

const char* gx_cp_reg_name(uint8_t reg) {
  switch (reg) {
    case 0x30:
      return "CP_MATINDEX_A";
    case 0x40:
      return "CP_MATINDEX_B";
    case 0x50:
      return "CP_VCD_LO";
    case 0x60:
      return "CP_VCD_HI";
    case 0x70:
      return "CP_VAT_A0";
    case 0x71:
      return "CP_VAT_A1";
    case 0x72:
      return "CP_VAT_A2";
    case 0x73:
      return "CP_VAT_A3";
    case 0x74:
      return "CP_VAT_A4";
    case 0x75:
      return "CP_VAT_A5";
    case 0x76:
      return "CP_VAT_A6";
    case 0x77:
      return "CP_VAT_A7";
    case 0x80:
      return "CP_VAT_B0";
    case 0x81:
      return "CP_VAT_B1";
    case 0x82:
      return "CP_VAT_B2";
    case 0x83:
      return "CP_VAT_B3";
    case 0x84:
      return "CP_VAT_B4";
    case 0x85:
      return "CP_VAT_B5";
    case 0x86:
      return "CP_VAT_B6";
    case 0x87:
      return "CP_VAT_B7";
    case 0x90:
      return "CP_VAT_C0";
    case 0x91:
      return "CP_VAT_C1";
    case 0x92:
      return "CP_VAT_C2";
    case 0x93:
      return "CP_VAT_C3";
    case 0x94:
      return "CP_VAT_C4";
    case 0x95:
      return "CP_VAT_C5";
    case 0x96:
      return "CP_VAT_C6";
    case 0x97:
      return "CP_VAT_C7";
    default:
      if (reg >= 0xA0 && reg <= 0xAF) return "CP_ARRAY_BASE";
      if (reg >= 0xB0 && reg <= 0xBF) return "CP_ARRAY_STRIDE";
      return nullptr;
  }
}

const char* gx_bp_reg_name(uint8_t reg) {
  switch (reg) {
    case 0x00:
      return "BPMEM_GENMODE";
    case 0x20:
      return "BPMEM_SCISSORTL";
    case 0x21:
      return "BPMEM_SCISSORBR";
    case 0x22:
      return "BPMEM_LINEPTWIDTH";
    case 0x23:
      return "BPMEM_PERF0_TRI";
    case 0x24:
      return "BPMEM_PERF0_QUAD";
    case 0x25:
      return "BPMEM_RAS1_SS0";
    case 0x26:
      return "BPMEM_RAS1_SS1";
    case 0x27:
      return "BPMEM_IREF";
    case 0x28:
      return "BPMEM_TREF0";
    case 0x29:
      return "BPMEM_TREF1";
    case 0x2A:
      return "BPMEM_TREF2";
    case 0x2B:
      return "BPMEM_TREF3";
    case 0x2C:
      return "BPMEM_TREF4";
    case 0x2D:
      return "BPMEM_TREF5";
    case 0x2E:
      return "BPMEM_TREF6";
    case 0x2F:
      return "BPMEM_TREF7";
    case 0x40:
      return "BPMEM_ZMODE";
    case 0x41:
      return "BPMEM_BLENDMODE";
    case 0x42:
      return "BPMEM_CONSTANTALPHA";
    case 0x43:
      return "BPMEM_ZCOMPARE";
    case 0x44:
      return "BPMEM_FIELDMASK";
    case 0x45:
      return "BPMEM_SETDRAWDONE";
    case 0x47:
      return "BPMEM_PE_TOKEN_ID";
    case 0x48:
      return "BPMEM_PE_TOKEN_INT_ID";
    case 0x49:
      return "BPMEM_EFB_TL";
    case 0x4A:
      return "BPMEM_EFB_WH";
    case 0x4B:
      return "BPMEM_EFB_ADDR";
    case 0x4D:
      return "BPMEM_EFB_STRIDE";
    case 0x4E:
      return "BPMEM_COPYYSCALE";
    case 0x4F:
      return "BPMEM_CLEAR_AR";
    case 0x50:
      return "BPMEM_CLEAR_GB";
    case 0x51:
      return "BPMEM_CLEAR_Z";
    case 0x52:
      return "BPMEM_TRIGGER_EFB_COPY";
    case 0x53:
      return "BPMEM_COPYFILTER0";
    case 0x54:
      return "BPMEM_COPYFILTER1";
    case 0x59:
      return "BPMEM_SCISSOROFFSET";
    case 0x64:
      return "BPMEM_LOADTLUT0";
    case 0x65:
      return "BPMEM_LOADTLUT1";
    case 0x66:
      return "BPMEM_TEXINVALIDATE";
    case 0x67:
      return "BPMEM_PERF1";
    case 0x68:
      return "BPMEM_FIELDMODE";
    case 0xEE:
      return "BPMEM_FOGPARAM0";
    case 0xEF:
      return "BPMEM_FOGBMAGNITUDE";
    case 0xF0:
      return "BPMEM_FOGBEXPONENT";
    case 0xF1:
      return "BPMEM_FOGPARAM3";
    case 0xF2:
      return "BPMEM_FOGCOLOR";
    case 0xF3:
      return "BPMEM_ALPHACOMPARE";
    case 0xF4:
      return "BPMEM_BIAS";
    case 0xF5:
      return "BPMEM_ZTEX2";
    case 0xFE:
      return "BPMEM_BP_MASK";
    default:
      if (reg >= 0x80 && reg <= 0x83) return "BPMEM_TX_SETMODE0";
      if (reg >= 0x84 && reg <= 0x87) return "BPMEM_TX_SETMODE1";
      if (reg >= 0x88 && reg <= 0x8B) return "BPMEM_TX_SETIMAGE0";
      if (reg >= 0x8C && reg <= 0x8F) return "BPMEM_TX_SETIMAGE1";
      if (reg >= 0x90 && reg <= 0x93) return "BPMEM_TX_SETIMAGE2";
      if (reg >= 0x94 && reg <= 0x97) return "BPMEM_TX_SETIMAGE3";
      if (reg >= 0x98 && reg <= 0x9B) return "BPMEM_TX_SETTLUT";
      if (reg >= 0xA0 && reg <= 0xA3) return "BPMEM_TX_SETMODE0_4";
      if (reg >= 0xA4 && reg <= 0xA7) return "BPMEM_TX_SETMODE1_4";
      if (reg >= 0xA8 && reg <= 0xAB) return "BPMEM_TX_SETIMAGE0_4";
      if (reg >= 0xAC && reg <= 0xAF) return "BPMEM_TX_SETIMAGE1_4";
      if (reg >= 0xB0 && reg <= 0xB3) return "BPMEM_TX_SETIMAGE2_4";
      if (reg >= 0xB4 && reg <= 0xB7) return "BPMEM_TX_SETIMAGE3_4";
      if (reg >= 0xB8 && reg <= 0xBB) return "BPMEM_TX_SETTLUT_4";
      if (reg >= 0xC0 && reg <= 0xDF) {
        return (reg & 1) ? "BPMEM_TEV_ALPHA_ENV" : "BPMEM_TEV_COLOR_ENV";
      }
      if (reg >= 0xE0 && reg <= 0xE7) return "BPMEM_TEV_REGISTER";
      if (reg >= 0xF6 && reg <= 0xFD) return "BPMEM_TEV_KSEL";
      return nullptr;
  }
}

std::string gx_xf_reg_name(uint16_t addr) {
  if (addr < 0x0100) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "XF_POSMTX_%02X", addr);
    return buf;
  }
  if (addr >= 0x0400 && addr < 0x0460) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "XF_NRMMTX_%02X", addr - 0x0400);
    return buf;
  }
  if (addr >= 0x0500 && addr < 0x0600) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "XF_POSTMTX_%02X", addr - 0x0500);
    return buf;
  }
  if (addr >= 0x0600 && addr < 0x0680) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "XF_LIGHT_%u", static_cast<unsigned>((addr - 0x0600) >> 4));
    return buf;
  }
  switch (addr) {
    case 0x1005:
      return "XF_CLIPDISABLE";
    case 0x1008:
      return "XF_INVTXSPEC";
    case 0x1009:
      return "XF_NUMCOLORS";
    case 0x100A:
      return "XF_AMBIENT0";
    case 0x100B:
      return "XF_AMBIENT1";
    case 0x100C:
      return "XF_MATERIAL0";
    case 0x100D:
      return "XF_MATERIAL1";
    case 0x100E:
      return "XF_COLOR0CNTRL";
    case 0x100F:
      return "XF_COLOR1CNTRL";
    case 0x1010:
      return "XF_ALPHA0CNTRL";
    case 0x1011:
      return "XF_ALPHA1CNTRL";
    case 0x1012:
      return "XF_DUALTEX";
    case 0x1018:
      return "XF_MATINDEX_A";
    case 0x1019:
      return "XF_MATINDEX_B";
    case 0x101A:
      return "XF_VIEWPORT";
    case 0x1020:
      return "XF_PROJECTION";
    case 0x103F:
      return "XF_NUMTEX";
    default:
      if (addr >= 0x1040 && addr <= 0x1047) {
        return "XF_TEX" + std::to_string(addr - 0x1040);
      }
      if (addr >= 0x1050 && addr <= 0x1057) {
        return "XF_DUALMTX" + std::to_string(addr - 0x1050);
      }
      char buf[32];
      std::snprintf(buf, sizeof(buf), "XF_%04X", addr);
      return buf;
  }
}

const char* gx_tex_fmt_name(uint32_t fmt) {
  switch (fmt) {
    case 0x0:
      return "GX_TF_I4";
    case 0x1:
      return "GX_TF_I8";
    case 0x2:
      return "GX_TF_IA4";
    case 0x3:
      return "GX_TF_IA8";
    case 0x4:
      return "GX_TF_RGB565";
    case 0x5:
      return "GX_TF_RGB5A3";
    case 0x6:
      return "GX_TF_RGBA8";
    case 0x8:
      return "GX_TF_CI4";
    case 0x9:
      return "GX_TF_CI8";
    case 0xA:
      return "GX_TF_CI14";
    case 0xE:
      return "GX_TF_CMPR";
    default:
      return "GX_TF_UNK";
  }
}

namespace {

std::string format_gqr_half(uint32_t type, int32_t scale, bool is_load) {
  const char* tname = "unk";
  switch (type & 7u) {
    case 0:
      return "f32";
    case 4:
      tname = "u8";
      break;
    case 5:
      tname = "u16";
      break;
    case 6:
      tname = "s8";
      break;
    case 7:
      tname = "s16";
      break;
    default:
      return "rsv" + std::to_string(type & 7u);
  }
  if (scale == 0) {
    return tname;
  }
  // Load divides by 2^scale (>> scale if pos, << -scale if neg); store multiplies by 2^scale.
  const bool shift_right = is_load ? (scale > 0) : (scale < 0);
  const int32_t mag = scale > 0 ? scale : -scale;
  return std::string(tname) + (shift_right ? ">>" : "<<") + std::to_string(mag);
}

}  // namespace

std::string format_gqr_value(uint32_t val) {
  const uint32_t ld_type = (val >> 16) & 7u;
  const int32_t ld_scale = sext6((val >> 24) & 0x3Fu);
  const uint32_t st_type = val & 7u;
  const int32_t st_scale = sext6((val >> 8) & 0x3Fu);
  return "GQR(ld=" + format_gqr_half(ld_type, ld_scale, true) + ", st=" + format_gqr_half(st_type, st_scale, false) +
         ")";
}

}  // namespace wii::data
