#include "data/ios_db.hpp"

#include <array>

namespace wii::data {

const char* ios_error_name(int32_t code) {
  switch (code) {
    case 0:
      return "IPC_OK";
    // Core IPC
    case -1:
      return "IPC_EACCES";
    case -2:
      return "IPC_EEXIST";
    case -3:
      return "IPC_STALL";
    case -4:
      return "IPC_EINVAL";
    case -5:
      return "IPC_EMAX";
    case -6:
      return "IPC_ENOENT";
    case -7:
      return "IPC_EQUEUEEMPTY";
    case -8:
      return "IPC_EQUEUEFULL";
    case -9:
      return "IPC_UNKNOWN";
    case -12:
      return "IPC_EIO";
    case -22:
      return "IPC_ENOMEM";
    // ISFS / NAND FS
    case -101:
      return "FS_EINVAL";
    case -102:
      return "FS_EACCESS";
    case -103:
      return "FS_ECORRUPT";
    case -105:
      return "FS_EEXIST";
    case -106:
      return "FS_ENOENT";
    case -107:
      return "FS_ENFILE";
    case -108:
      return "FS_EFBIG";
    case -109:
      return "FS_EFDEXHAUSTED";
    case -110:
      return "FS_ENAMELEN";
    case -111:
      return "FS_EFDOPEN";
    case -114:
      return "FS_EIO";
    case -115:
      return "FS_ENOTEMPTY";
    case -116:
      return "FS_EDIRDEPTH";
    case -118:
      return "FS_EBUSY";
    // ES (Ticket / Title / Signature)
    case -1009:
      return "ES_SHORT_READ";
    case -1010:
      return "ES_EIO";
    case -1012:
      return "ES_INVALID_SIGTYPE";
    case -1016:
      return "ES_FD_EXHAUSTED";
    case -1017:
      return "ES_EINVAL";
    case -1020:
      return "ES_DEVICE_ID_MISMATCH";
    case -1022:
      return "ES_HASH_MISMATCH";
    case -1024:
      return "ES_ENOMEM";
    case -1026:
      return "ES_EACCES";
    case -1027:
      return "ES_UNKNOWN_ISSUER";
    case -1028:
      return "ES_NO_TICKET";
    case -1029:
      return "ES_INVALID_TICKET";
    // IOSC crypto
    case -2000:
      return "IOSC_EACCES";
    case -2001:
      return "IOSC_EEXIST";
    case -2002:
      return "IOSC_EINVAL";
    case -2003:
      return "IOSC_EMAX";
    case -2004:
      return "IOSC_ENOENT";
    case -2005:
      return "IOSC_INVALID_OBJTYPE";
    case -2006:
      return "IOSC_INVALID_RNG";
    case -2007:
      return "IOSC_INVALID_FLAG";
    case -2008:
      return "IOSC_INVALID_FORMAT";
    case -2009:
      return "IOSC_INVALID_VERSION";
    case -2010:
      return "IOSC_INVALID_SIGNER";
    case -2011:
      return "IOSC_FAIL_CHECKVALUE";
    case -2012:
      return "IOSC_FAIL_INTERNAL";
    case -2013:
      return "IOSC_FAIL_ALLOC";
    case -2014:
      return "IOSC_INVALID_SIZE";
    case -2015:
      return "IOSC_INVALID_ADDR";
    case -2016:
      return "IOSC_INVALID_ALIGN";
    // USB
    case -7022:
      return "USB_ECANCELED";
    default:
      return nullptr;
  }
}

const char* ios_ioctl_name(std::string_view dev, uint32_t cmd) {
  if (dev == "/dev/di") {
    switch (cmd) {
      case 0x12:
        return "DI_Inquiry";
      case 0x70:
        return "DI_ReadDiskID";
      case 0x71:
        return "DI_Read";
      case 0x79:
        return "DI_WaitForCoverClose";
      case 0x7A:
        return "DI_GetCoverReg";
      case 0x7E:
        return "DI_NotifyReset";
      case 0x7F:
        return "DI_SetSpinupFlag";
      case 0x80:
        return "DI_ReadDvdPhysical";
      case 0x81:
        return "DI_ReadDvdCopyright";
      case 0x82:
        return "DI_ReadDvdDiscKey";
      case 0x83:
        return "DI_GetLength";
      case 0x85:
        return "DI_GetDimMask";
      case 0x86:
        return "DI_SetCoverInt";
      case 0x88:
        return "DI_GetCoverStatus";
      case 0x8A:
        return "DI_Reset";
      case 0x8B:
        return "DI_OpenPartition";
      case 0x8C:
        return "DI_ClosePartition";
      case 0x8D:
        return "DI_UnencryptedRead";
      case 0x93:
        return "DI_OpenPartitionWithTmdAndTicket";
      case 0x94:
        return "DI_OpenPartitionWithTmdAndTicketView";
      case 0x95:
        return "DI_GetStatusReg";
      case 0x96:
        return "DI_GetControlReg";
      case 0xAB:
        return "DI_Seek";
      case 0xDA:
        return "DI_ReadDiskBca";
      case 0xE0:
        return "DI_RequestError";
      case 0xE3:
        return "DI_StopMotor";
      default:
        return nullptr;
    }
  }
  if (dev == "/dev/fs") {
    switch (cmd) {
      case 1:
        return "FS_Format";
      case 2:
        return "FS_GetStats";
      case 3:
        return "FS_CreateDir";
      case 4:
        return "FS_ReadDir";
      case 5:
        return "FS_SetAttr";
      case 6:
        return "FS_GetAttr";
      case 7:
        return "FS_Delete";
      case 8:
        return "FS_Rename";
      case 9:
        return "FS_CreateFile";
      case 10:
        return "FS_SetFileVerCtrl";
      case 11:
        return "FS_GetFileStats";
      case 12:
        return "FS_GetUsage";
      case 13:
        return "FS_Shutdown";
      default:
        return nullptr;
    }
  }
  if (dev == "/dev/es") {
    switch (cmd) {
      case 0x01:
        return "ES_AddTicket";
      case 0x02:
        return "ES_AddTitleStart";
      case 0x03:
        return "ES_AddContentStart";
      case 0x04:
        return "ES_AddContentData";
      case 0x05:
        return "ES_AddContentFinish";
      case 0x06:
        return "ES_AddTitleFinish";
      case 0x07:
        return "ES_GetDeviceID";
      case 0x08:
        return "ES_Launch";
      case 0x09:
        return "ES_OpenActiveTitleContent";
      case 0x0A:
        return "ES_ReadContent";
      case 0x0B:
        return "ES_CloseContent";
      case 0x0C:
        return "ES_GetOwnedTitleCount";
      case 0x0D:
        return "ES_GetOwnedTitles";
      case 0x0E:
        return "ES_GetTitleCount";
      case 0x0F:
        return "ES_GetTitles";
      case 0x12:
        return "ES_GetTicketViewCount";
      case 0x13:
        return "ES_GetTicketViews";
      case 0x14:
        return "ES_GetTmdViewSize";
      case 0x15:
        return "ES_GetTmdViews";
      case 0x1C:
        return "ES_DIVerify";
      case 0x1D:
        return "ES_GetTitleDir";
      case 0x1E:
        return "ES_GetDeviceCert";
      case 0x20:
        return "ES_GetTitleID";
      case 0x21:
        return "ES_SetUID";
      case 0x24:
        return "ES_OpenContent";
      case 0x25:
        return "ES_LaunchBC";
      case 0x2C:
        return "ES_Encrypt";
      case 0x2D:
        return "ES_Decrypt";
      case 0x2E:
        return "ES_GetBoot2Version";
      case 0x30:
        return "ES_Sign";
      case 0x31:
        return "ES_VerifySign";
      case 0x3B:
        return "ES_DIVerifyWithView";
      default:
        return nullptr;
    }
  }
  if (dev == "/dev/stm/eventhook") {
    return (cmd == 0x1000) ? "STM_EventHook" : nullptr;
  }
  if (dev == "/dev/stm/immediate") {
    switch (cmd) {
      case 0x2001:
        return "STM_HotReset";
      case 0x2003:
        return "STM_Shutdown";
      case 0x2004:
        return "STM_Idle";
      case 0x3001:
        return "STM_GetIdleMode";
      case 0x3002:
        return "STM_ReleaseEH";
      case 0x5001:
        return "STM_VIDimming";
      case 0x6001:
        return "STM_LEDFlash";
      case 0x6002:
        return "STM_LEDMode";
      case 0x7001:
        return "STM_ReadVer";
      default:
        return nullptr;
    }
  }
  if (dev == "/dev/sdio/slot0" || dev == "/dev/sdio/slot1") {
    switch (cmd) {
      case 0x01:
        return "SDIO_WriteHCR";
      case 0x02:
        return "SDIO_ReadHCR";
      case 0x04:
        return "SDIO_ResetCard";
      case 0x06:
        return "SDIO_SetClk";
      case 0x07:
        return "SDIO_SendCmd";
      case 0x0B:
        return "SDIO_GetStatus";
      case 0x0C:
        return "SDIO_GetOCR";
      default:
        return nullptr;
    }
  }
  if (dev.starts_with("/dev/usb/oh0") || dev.starts_with("/dev/usb/oh1")) {
    switch (cmd) {
      case 0:
        return "USB_CtrlMsg";
      case 1:
        return "USB_BlkMsg";
      case 2:
        return "USB_IntrMsg";
      case 5:
        return "USB_Suspend";
      case 6:
        return "USB_Resume";
      case 9:
        return "USB_IsoMsg";
      case 10:
        return "USB_LBlkMsg";
      case 12:
        return "USB_GetDevList";
      case 26:
        return "USB_DevRemovalHook";
      case 27:
        return "USB_DevInsertHook";
      case 29:
        return "USB_ResetDevice";
      default:
        return nullptr;
    }
  }
  if (dev == "/dev/net/ip/top") {
    switch (cmd) {
      case 1:
        return "SO_Accept";
      case 2:
        return "SO_Bind";
      case 3:
        return "SO_Close";
      case 4:
        return "SO_Connect";
      case 11:
        return "SO_Poll";
      case 12:
        return "SO_RecvFrom";
      case 13:
        return "SO_SendTo";
      case 15:
        return "SO_Socket";
      case 17:
        return "SO_GetHostByName";
      case 24:
        return "SO_GetAddrInfo";
      case 31:
        return "SO_Startup";
      default:
        return nullptr;
    }
  }
  if (dev == "/dev/net/ssl") {
    switch (cmd) {
      case 1:
        return "SSL_New";
      case 2:
        return "SSL_Connect";
      case 3:
        return "SSL_DoHandshake";
      case 4:
        return "SSL_Read";
      case 5:
        return "SSL_Write";
      case 6:
        return "SSL_Shutdown";
      case 0x0A:
        return "SSL_SetRootCA";
      default:
        return nullptr;
    }
  }
  if (dev == "/dev/net/ncd/manage") {
    switch (cmd) {
      case 1:
        return "NCD_LockWirelessDriver";
      case 2:
        return "NCD_UnlockWirelessDriver";
      case 3:
        return "NCD_GetIfConfig";
      case 4:
        return "NCD_SetIpConfig";
      case 5:
        return "NCD_ReadConfig";
      case 6:
        return "NCD_WriteConfig";
      case 7:
        return "NCD_GetLinkStatus";
      case 8:
        return "NCD_GetWirelessMacAddress";
      default:
        return nullptr;
    }
  }
  if (dev == "/dev/aes") {
    switch (cmd) {
      case 0:
        return "AES_Copy";
      case 2:
        return "AES_Encrypt";
      case 3:
        return "AES_Decrypt";
      default:
        return nullptr;
    }
  }
  if (dev == "/dev/sha") {
    switch (cmd) {
      case 0:
        return "SHA_Init";
      case 1:
        return "SHA_Contribute";
      case 2:
        return "SHA_Finalize";
      default:
        return nullptr;
    }
  }
  return nullptr;
}

const char* nand_error_name(int32_t code) {
  switch (code) {
    case 0:
      return "NAND_RESULT_OK";
    case -1:
      return "NAND_RESULT_ACCESS";
    case -2:
      return "NAND_RESULT_ALLOC_FAILED";
    case -3:
      return "NAND_RESULT_BUSY";
    case -4:
      return "NAND_RESULT_CORRUPT";
    case -5:
      return "NAND_RESULT_ECC_CRIT";
    case -6:
      return "NAND_RESULT_EXISTS";
    case -8:
      return "NAND_RESULT_INVALID";
    case -9:
      return "NAND_RESULT_MAXBLOCKS";
    case -10:
      return "NAND_RESULT_MAXFD";
    case -11:
      return "NAND_RESULT_MAXFILES";
    case -12:
      return "NAND_RESULT_NOEXISTS";
    case -13:
      return "NAND_RESULT_NOTEMPTY";
    case -14:
      return "NAND_RESULT_OPENFD";
    case -15:
      return "NAND_RESULT_AUTHENTICATION";
    case -16:
      return "NAND_RESULT_MAXDEPTH";
    case -64:
      return "NAND_RESULT_UNKNOWN";
    case -128:
      return "NAND_RESULT_FATAL_ERROR";
    default:
      return nullptr;
  }
}

const char* starlet_syscall_name(uint32_t num) {
  static constexpr std::array<const char*, 0x7B> kSyscalls = {
      /* 0x00 */ "IOS_CreateThread",
      /* 0x01 */ "IOS_JoinThread",
      /* 0x02 */ "IOS_CancelThread",
      /* 0x03 */ "IOS_GetThreadId",
      /* 0x04 */ "IOS_GetProcessId",
      /* 0x05 */ "IOS_StartThread",
      /* 0x06 */ "IOS_SuspendThread",
      /* 0x07 */ "IOS_YieldThread",
      /* 0x08 */ "IOS_GetThreadPriority",
      /* 0x09 */ "IOS_SetThreadPriority",
      /* 0x0A */ "IOS_CreateMessageQueue",
      /* 0x0B */ "IOS_DestroyMessageQueue",
      /* 0x0C */ "IOS_SendMessage",
      /* 0x0D */ "IOS_JamMessage",
      /* 0x0E */ "IOS_ReceiveMessage",
      /* 0x0F */ "IOS_HandleEvent",
      /* 0x10 */ "IOS_UnregisterEventHandler",
      /* 0x11 */ "IOS_CreateTimer",
      /* 0x12 */ "IOS_RestartTimer",
      /* 0x13 */ "IOS_StopTimer",
      /* 0x14 */ "IOS_DestroyTimer",
      /* 0x15 */ "IOS_TimeNow",
      /* 0x16 */ "IOS_CreateHeap",
      /* 0x17 */ "IOS_DestroyHeap",
      /* 0x18 */ "IOS_Alloc",
      /* 0x19 */ "IOS_AllocAligned",
      /* 0x1A */ "IOS_Free",
      /* 0x1B */ "IOS_RegisterResourceManager",
      /* 0x1C */ "IOS_Open",
      /* 0x1D */ "IOS_Close",
      /* 0x1E */ "IOS_Read",
      /* 0x1F */ "IOS_Write",
      /* 0x20 */ "IOS_Seek",
      /* 0x21 */ "IOS_Ioctl",
      /* 0x22 */ "IOS_Ioctlv",
      /* 0x23 */ "IOS_OpenAsync",
      /* 0x24 */ "IOS_CloseAsync",
      /* 0x25 */ "IOS_ReadAsync",
      /* 0x26 */ "IOS_WriteAsync",
      /* 0x27 */ "IOS_SeekAsync",
      /* 0x28 */ "IOS_IoctlAsync",
      /* 0x29 */ "IOS_IoctlvAsync",
      /* 0x2A */ "IOS_ResourceReply",
      /* 0x2B */ "IOS_SetUid",
      /* 0x2C */ "IOS_GetUid",
      /* 0x2D */ "IOS_SetGid",
      /* 0x2E */ "IOS_GetGid",
      /* 0x2F */ "IOS_AhbFlushFrom",
      /* 0x30 */ "IOS_AhbFlushTo",
      /* 0x31 */ "IOS_ClearAndEnableIPCInterrupt",
      /* 0x32 */ "IOS_ClearAndEnableDIInterrupt",
      /* 0x33 */ "IOS_ClearAndEnableSDInterrupt",
      /* 0x34 */ "IOS_ClearAndEnableEvent",
      /* 0x35 */ "IOS_AccessIobPool",
      /* 0x36 */ "IOS_AllocIob",
      /* 0x37 */ "IOS_FreeIob",
      /* 0x38 */ "IOS_LogIobHeader",
      /* 0x39 */ "IOS_LogIobBuffer",
      /* 0x3A */ "IOS_ExtendIob",
      /* 0x3B */ "IOS_PushIob",
      /* 0x3C */ "IOS_PullIob",
      /* 0x3D */ "IOS_VerifyIob",
      /* 0x3E */ "IOS_CloneIob",
      /* 0x3F */ "IOS_DCInvalidateRange",
      /* 0x40 */ "IOS_DCFlushRange",
      /* 0x41 */ "IOS_LaunchPPC",
      /* 0x42 */ "IOS_Boot",
      /* 0x43 */ "IOS_BootNewIOS",
      /* 0x44 */ "IOS_AssertDiReset",
      /* 0x45 */ "IOS_DeassertDiReset",
      /* 0x46 */ "IOS_CheckDiReset",
      /* 0x47 */ "IOS_GetKernelFlavor",
      /* 0x48 */ "IOS_GetUnkFlavor",
      /* 0x49 */ "IOS_GetBootVector",
      /* 0x4A */ "IOS_GetHollywoodId",
      /* 0x4B */ "IOS_KernelDebugPrint",
      /* 0x4C */ "IOS_KernelSetVersion",
      /* 0x4D */ "IOS_KernelGetVersion",
      /* 0x4E */ "IOS_SetDiSpinup",
      /* 0x4F */ "IOS_VirtualToPhysical",
      /* 0x50 */ "IOS_SetDvdVideoMode",
      /* 0x51 */ "IOS_GetDvdVideoMode",
      /* 0x52 */ "IOS_SetEnableAHBPI2DI",
      /* 0x53 */ "IOS_GetEnableAHBPI2DI",
      /* 0x54 */ "IOS_SetAhbProt",
      /* 0x55 */ "IOS_GetBusSpeed",
      /* 0x56 */ "IOS_ACRRegWrite",
      /* 0x57 */ "IOS_DDRRegWrite",
      /* 0x58 */ "IOS_OutputDebugPort",
      /* 0x59 */ "IOS_SetIpcAccessRights",
      /* 0x5A */ "IOS_LaunchRM",
      // IOSC crypto syscalls (standard IOS36+/58/70/80 layout starting at 0x5B)
      /* 0x5B */ "IOSC_CreateObject",
      /* 0x5C */ "IOSC_DeleteObject",
      /* 0x5D */ "IOSC_ImportSecretKey",
      /* 0x5E */ "IOSC_ExportSecretKey",
      /* 0x5F */ "IOSC_ImportPublicKey",
      /* 0x60 */ "IOSC_ExportPublicKey",
      /* 0x61 */ "IOSC_ComputeSharedKey",
      /* 0x62 */ "IOSC_SetData",
      /* 0x63 */ "IOSC_GetData",
      /* 0x64 */ "IOSC_GetKeySize",
      /* 0x65 */ "IOSC_GetSignatureSize",
      /* 0x66 */ "IOSC_GenerateHashAsync",
      /* 0x67 */ "IOSC_GenerateHash",
      /* 0x68 */ "IOSC_EncryptAsync",
      /* 0x69 */ "IOSC_Encrypt",
      /* 0x6A */ "IOSC_DecryptAsync",
      /* 0x6B */ "IOSC_Decrypt",
      /* 0x6C */ "IOSC_VerifyPublicKeySign",
      /* 0x6D */ "IOSC_GenerateBlockMAC",
      /* 0x6E */ "IOSC_GenerateBlockMACAsync",
      /* 0x6F */ "IOSC_ImportCertificate",
      /* 0x70 */ "IOSC_GetDeviceCertificate",
      /* 0x71 */ "IOSC_SetOwnership",
      /* 0x72 */ "IOSC_GetOwnership",
      /* 0x73 */ "IOSC_GenerateRand",
      /* 0x74 */ "IOSC_GenerateKey",
      /* 0x75 */ "IOSC_GeneratePublicKeySign",
      /* 0x76 */ "IOSC_GenerateCertificate",
      /* 0x77 */ "IOSC_CheckDiHashes",
      /* 0x78 */ "IOS_SetProcessPriorities",
      /* 0x79 */ "IOS_GetProcessPriorities",
      /* 0x7A */ "IOS_Syscall7A",
  };
  return (num < kSyscalls.size()) ? kSyscalls[num] : nullptr;
}

}  // namespace wii::data
