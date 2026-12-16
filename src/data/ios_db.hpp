#pragma once

#include <cstdint>
#include <string_view>

namespace wii::data {

// Lookup standard Wii IOS / ISFS / ES / IOSC / USB negative return codes (0 = IPC_OK).
const char* ios_error_name(int32_t code);

// Lookup Revolution SDK NAND_* return codes (distinct from IPC_*; e.g. -6 = NAND_RESULT_EXISTS).
const char* nand_error_name(int32_t code);

// Lookup named IOCTL / IOCTLV command for a Wii IOS device path (e.g. "/dev/di", "/dev/fs",
// "/dev/es", "/dev/stm/immediate", "/dev/sdio/slot0", "/dev/usb/oh0", "/dev/net/ip/top", ...).
const char* ios_ioctl_name(std::string_view device_path, uint32_t cmd);

// Lookup Wii Starlet ARM9 IOS kernel syscall name (0x00..0x7A).
const char* starlet_syscall_name(uint32_t num);

}  // namespace wii::data
