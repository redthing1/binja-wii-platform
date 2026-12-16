#include "data/sdk_types.hpp"

#include <unordered_set>

namespace wii::data {

using namespace BinaryNinja;

namespace {

const char* kCommonSdkHeader = R"C(
typedef signed char s8;
typedef unsigned char u8;
typedef signed short s16;
typedef unsigned short u16;
typedef signed int s32;
typedef unsigned int u32;
typedef signed long long s64;
typedef unsigned long long u64;
typedef float f32;
typedef double f64;
typedef int BOOL;
typedef s64 OSTime;
typedef u32 OSTick;
typedef u32 GQRValue;

enum GXTexFmt {
  GX_TF_I4 = 0x0,
  GX_TF_I8 = 0x1,
  GX_TF_IA4 = 0x2,
  GX_TF_IA8 = 0x3,
  GX_TF_RGB565 = 0x4,
  GX_TF_RGB5A3 = 0x5,
  GX_TF_RGBA8 = 0x6,
  GX_TF_CI4 = 0x8,
  GX_TF_CI8 = 0x9,
  GX_TF_CI14 = 0xA,
  GX_TF_CMPR = 0xE
};

enum OSThreadState {
  OS_THREAD_STATE_READY = 1,
  OS_THREAD_STATE_RUNNING = 2,
  OS_THREAD_STATE_WAITING = 4,
  OS_THREAD_STATE_MORIBUND = 8
};

struct OSContext {
  u32 gpr[32];
  u32 cr;
  u32 lr;
  u32 ctr;
  u32 xer;
  f64 fpr[32];
  u32 fpscr_pad;
  u32 fpscr;
  u32 srr0;
  u32 srr1;
  u16 mode;
  u16 state;
  u32 gqr[8];
  u32 psf_pad;
  f64 psf[32];
};

struct OSThread;
struct OSMutex;

struct OSThreadQueue {
  struct OSThread* head;
  struct OSThread* tail;
};

struct OSThreadLink {
  struct OSThread* next;
  struct OSThread* prev;
};

struct OSMutexQueue {
  struct OSMutex* head;
  struct OSMutex* tail;
};

struct OSMutexLink {
  struct OSMutex* next;
  struct OSMutex* prev;
};

struct OSThread {
  struct OSContext context;
  u16 state;
  u16 attr;
  s32 suspend;
  s32 priority;
  s32 base;
  void* val;
  struct OSThreadQueue* queue;
  struct OSThreadLink link;
  struct OSThreadQueue queueJoin;
  struct OSMutex* mutex;
  struct OSMutexQueue queueMutex;
  struct OSThreadLink linkActive;
  u8* stackBase;
  u32* stackEnd;
  s32 error;
  void* specific[2];
};

struct OSMutex {
  struct OSThreadQueue queue;
  struct OSThread* thread;
  s32 count;
  struct OSMutexLink link;
};

struct OSAlarm {
  void* handler;
  u32 tag;
  OSTime fire;
  struct OSAlarm* prev;
  struct OSAlarm* next;
  OSTime period;
  OSTime start;
#ifdef TARGET_WII
  void* userData;
#endif
};

struct OSModuleInfo;
struct OSModuleLink {
  struct OSModuleInfo* next;
  struct OSModuleInfo* prev;
};

struct OSModuleInfo {
  u32 id;
  struct OSModuleLink link;
  u32 numSections;
  u32 sectionInfoOffset;
  u32 nameOffset;
  u32 nameSize;
  u32 version;
};

struct OSModuleHeader {
  struct OSModuleInfo info;
  u32 bssSize;
  u32 relOffset;
  u32 impOffset;
  u32 impSize;
  u8 prologSection;
  u8 epilogSection;
  u8 unresolvedSection;
  u8 bssSection;
  u32 prolog;
  u32 epilog;
  u32 unresolved;
  u32 align;
  u32 bssAlign;
  u32 fixSize;
};

struct ExceptionTableIndex {
  void* function_addr;
  u32 function_size;
  void* extab_addr;
};

struct __eti_init_info {
  struct ExceptionTableIndex* eti_start;
  struct ExceptionTableIndex* eti_end;
  void* code_start;
  u32 code_size;
};

struct DVDDiskID {
  char gameName[4];
  char company[2];
  u8 diskNumber;
  u8 gameVersion;
  u8 streaming;
  u8 streamingBufSize;
  u8 padding[14];
  u32 rvlMagic;
  u32 gcMagic;
};

struct DVDCommandBlock {
  struct DVDCommandBlock* next;
  struct DVDCommandBlock* prev;
  u32 command;
  s32 state;
  u32 offset;
  u32 length;
  void* addr;
  u32 currTransferSize;
  u32 transferredSize;
  struct DVDDiskID* id;
  void* callback;
  void* userData;
};

struct DVDFileInfo {
  struct DVDCommandBlock cb;
  u32 startAddr;
  u32 length;
  void* callback;
};

struct GXColor { u8 r; u8 g; u8 b; u8 a; };
struct GXColorS10 { s16 r; s16 g; s16 b; s16 a; };
struct Vec { f32 x; f32 y; f32 z; };
struct Vec2 { f32 x; f32 y; };
struct Quaternion { f32 x; f32 y; f32 z; f32 w; };
typedef f32 Mtx[3][4];
typedef f32 Mtx33[3][3];
typedef f32 Mtx44[4][4];

struct GXRenderModeObj {
  u32 viTVMode;
  u16 fbWidth;
  u16 efbHeight;
  u16 xfbHeight;
  u16 viXOrigin;
  u16 viYOrigin;
  u16 viWidth;
  u16 viHeight;
  u32 xFBmode;
  u8 field_rendering;
  u8 aa;
  u8 sample_pattern[12][2];
  u8 vfilter[7];
  u8 _pad[3];
};

struct GXTexObj {
  u32 mode0;
  u32 mode1;
  u32 image0;
  u32 image3;
  u32 userData;
  u32 fmt;
  u32 tlutName;
  u16 loadCnt;
  u8 loadFmt;
  u8 flags;
};

struct GXTlutObj {
  u32 tlut;
  u32 loadTlut0;
  u16 numEntries;
  u16 _pad;
};

union WGPipe {
  s8 s8v;
  u8 u8v;
  s16 s16v;
  u16 u16v;
  s32 s32v;
  u32 u32v;
  f32 f32v;
  f64 f64v;
};

struct PADStatus {
  u16 button;
  s8 stickX;
  s8 stickY;
  s8 substickX;
  s8 substickY;
  u8 triggerLeft;
  u8 triggerRight;
  u8 analogA;
  u8 analogB;
  s8 err;
  u8 _pad;
};

struct DSPTaskInfo {
  u32 state;
  u32 priority;
  u32 flags;
  void* iram_mmem_addr;
  u32 iram_length;
  u32 iram_addr;
  void* dram_mmem_addr;
  u32 dram_length;
  u32 dram_addr;
  u16 dsp_init_vector;
  u16 dsp_resume_vector;
  void* init_cb;
  void* res_cb;
  void* done_cb;
  void* req_cb;
  struct DSPTaskInfo* next;
  struct DSPTaskInfo* prev;
  OSTime t_context;
  OSTime t_task;
};

void OSInit(void);
void OSReport(const char* fmt, ...);
void OSPanic(const char* file, int line, const char* msg, ...) __noreturn;
void OSFatal(struct GXColor fg, struct GXColor bg, const char* msg) __noreturn;
void OSHalt(const char* msg, ...) __noreturn;
void PPCHalt(void) __noreturn;
void OSExitThread(void* val) __noreturn;
void OSRestart(u32 resetCode) __noreturn;
void OSLoadContext(struct OSContext* ctx) __noreturn;
void __OSUnhandledException(u8 exc, struct OSContext* ctx, u32 dsisr, u32 dar) __noreturn;
int OSDisableInterrupts(void);
int OSEnableInterrupts(void);
int OSRestoreInterrupts(int level);
OSTime OSGetTime(void);
OSTick OSGetTick(void);
struct OSThread* OSGetCurrentThread(void);
BOOL OSCreateThread(struct OSThread* thread, void* func, void* param, void* stack, u32 stackSize, s32 prio, u16 attr);
s32 OSResumeThread(struct OSThread* thread);
s32 OSSuspendThread(struct OSThread* thread);
void OSSleepThread(struct OSThreadQueue* queue);
void OSWakeupThread(struct OSThreadQueue* queue);
void OSInitMutex(struct OSMutex* mutex);
void OSLockMutex(struct OSMutex* mutex);
void OSUnlockMutex(struct OSMutex* mutex);
void OSCreateAlarm(struct OSAlarm* alarm);
void OSSetAlarm(struct OSAlarm* alarm, OSTime tick, void* handler);
void OSCancelAlarm(struct OSAlarm* alarm);
BOOL OSLink(struct OSModuleInfo* module, void* bss);
BOOL OSUnlink(struct OSModuleInfo* module);
void* OSGetArenaLo(void);
void* OSGetArenaHi(void);
void DCFlushRange(void* addr, u32 nBytes);
void DCInvalidateRange(void* addr, u32 nBytes);
void DCStoreRange(void* addr, u32 nBytes);
void ICInvalidateRange(void* addr, u32 nBytes);
void LCEnable(void);
void LCDisable(void);
void DVDInit(void);
BOOL DVDOpen(const char* fileName, struct DVDFileInfo* fileInfo);
BOOL DVDFastOpen(s32 entrynum, struct DVDFileInfo* fileInfo);
BOOL DVDClose(struct DVDFileInfo* fileInfo);
s32 DVDReadPrio(struct DVDFileInfo* fileInfo, void* addr, s32 length, s32 offset, s32 prio);
s32 DVDConvertPathToEntrynum(const char* pathPtr);
void GXBegin(u8 type, u8 vtxfmt, u16 nverts);
void GXCallDisplayList(void* list, u32 nbytes);
void GXInitTexObj(struct GXTexObj* obj, void* image_ptr, u16 width, u16 height, u32 format, u32 wrap_s, u32 wrap_t, u8 mipmap);
void GXLoadTexObj(struct GXTexObj* obj, u32 id);
void GXCopyDisp(void* dest, u8 clear);
void GXDrawDone(void);
void VIInit(void);
void VIConfigure(const struct GXRenderModeObj* rm);
void VISetNextFrameBuffer(void* fb);
void VIFlush(void);
void VIWaitForRetrace(void);
u32 PADRead(struct PADStatus* status);
struct DSPTaskInfo* DSPAddTask(struct DSPTaskInfo* task);
void OSInitFastCast(void);
void _ExitProcess(void) __noreturn;
void exit(int status) __noreturn;
void abort(void) __noreturn;
void __unexpected(void) __noreturn;
)C";

const char* kWiiExtraHeader = R"C(
typedef s32 IOSResult;

enum IOSErrorCode {
  IPC_OK = 0,
  IPC_EACCES = -1,
  IPC_EEXIST = -2,
  IPC_STALL = -3,
  IPC_EINVAL = -4,
  IPC_EMAX = -5,
  IPC_ENOENT = -6,
  IPC_EQUEUEFULL = -8,
  IPC_UNKNOWN = -9,
  IPC_EIO = -12,
  IPC_ENOMEM = -22,
  FS_EINVAL = -101,
  FS_EACCESS = -102,
  FS_ECORRUPT = -103,
  FS_EEXIST = -105,
  FS_ENOENT = -106,
  FS_ENFILE = -107,
  FS_EFBIG = -108,
  FS_EFDEXHAUSTED = -109,
  FS_ENAMELEN = -110,
  FS_EFDOPEN = -111,
  FS_EIO = -114,
  FS_ENOTEMPTY = -115,
  FS_EDIRDEPTH = -116,
  FS_EBUSY = -118,
  ES_SHORT_READ = -1009,
  ES_EIO = -1010,
  ES_INVALID_SIGTYPE = -1012,
  ES_FD_EXHAUSTED = -1016,
  ES_EINVAL = -1017,
  ES_DEVICE_ID_MISMATCH = -1020,
  ES_HASH_MISMATCH = -1022,
  ES_ENOMEM = -1024,
  ES_EACCES = -1026,
  ES_UNKNOWN_ISSUER = -1027,
  ES_NO_TICKET = -1028,
  ES_INVALID_TICKET = -1029
};

struct DPDObject {
  s16 x;
  s16 y;
  u16 size;
  u8 traceId;
  u8 _pad;
};

struct WPADStatus {
  u16 button;
  s16 accX;
  s16 accY;
  s16 accZ;
  struct DPDObject obj[4];
  u8 dev;
  s8 err;
};

struct NANDFileInfo {
  s32 fileDescriptor;
  s32 origFd;
  char origPath[64];
  char tmpPath[64];
  u8 accType;
  u8 stage;
  u8 mark;
  u8 _pad;
};

struct ioctlv {
  void* data;
  u32 len;
};

struct IPCRequest {
  u32 cmd;
  IOSResult result;
  s32 fd;
  u32 args[5];
};

void OSReturnToMenu(void) __noreturn;
void OSReturnToDataManager(void) __noreturn;
void OSShutdownSystem(void) __noreturn;
void OSRebootSystem(void) __noreturn;
void* OSGetMEM1ArenaLo(void);
void* OSGetMEM1ArenaHi(void);
void* OSGetMEM2ArenaLo(void);
void* OSGetMEM2ArenaHi(void);
IOSResult IOS_Open(const char* path, u32 mode);
IOSResult IOS_Close(s32 fd);
IOSResult IOS_Read(s32 fd, void* buf, u32 len);
IOSResult IOS_Write(s32 fd, const void* buf, u32 len);
IOSResult IOS_Seek(s32 fd, s32 offset, s32 whence);
IOSResult IOS_Ioctl(s32 fd, s32 ioctl, void* inBuf, u32 inLen, void* ioBuf, u32 ioLen);
IOSResult IOS_Ioctlv(s32 fd, s32 ioctl, u32 cntIn, u32 cntIo, struct ioctlv* argv);
IOSResult IOS_OpenAsync(const char* path, u32 mode, void* cb, void* usr);
IOSResult IOS_IoctlAsync(s32 fd, s32 ioctl, void* inBuf, u32 inLen, void* ioBuf, u32 ioLen, void* cb, void* usr);
IOSResult IOS_IoctlvAsync(s32 fd, s32 ioctl, u32 cntIn, u32 cntIo, struct ioctlv* argv, void* cb, void* usr);
typedef s32 NANDResult;
NANDResult NANDOpen(const char* path, struct NANDFileInfo* info, u8 accType);
NANDResult NANDRead(struct NANDFileInfo* info, void* buf, u32 len);
NANDResult NANDWrite(struct NANDFileInfo* info, const void* buf, u32 len);
NANDResult NANDClose(struct NANDFileInfo* info);
IOSResult ISFS_Open(const char* path, u32 mode);
IOSResult ES_LaunchTitle(u64 titleID, const void* view);
void WPADRead(s32 chan, void* status);
)C";

const std::unordered_set<std::string>& noreturn_set() {
  static const std::unordered_set<std::string> kSet = {
      "OSPanic",
      "OSFatal",
      "OSHalt",
      "PPCHalt",
      "OSExitThread",
      "OSRestart",
      "OSLoadContext",
      "__OSUnhandledException",
      "OSReturnToMenu",
      "OSReturnToDataManager",
      "OSShutdownSystem",
      "OSRebootSystem",
      "_ExitProcess",
      "exit",
      "abort",
      "__unexpected",
  };
  return kSet;
}

}  // namespace

const char* sdk_types_source(bool is_wii) {
  static const std::string kWiiCombined =
      std::string("#define TARGET_WII 1\n") + kCommonSdkHeader + "\n" + kWiiExtraHeader;
  return is_wii ? kWiiCombined.c_str() : kCommonSdkHeader;
}

bool is_sdk_noreturn_name(const std::string& name) { return noreturn_set().count(name) != 0; }

void install_sdk_types(BinaryView* view, bool is_wii) {
  if (!view || !view->GetDefaultPlatform()) {
    return;
  }
  // Idempotent guard: skip if OSContext (and IPCRequest on Wii) already present.
  if (view->GetTypeByName(QualifiedName("OSContext")) &&
      (!is_wii || view->GetTypeByName(QualifiedName("IPCRequest")))) {
    return;
  }

  TypeParserResult parsed;
  std::string errors;
  if (!view->ParseTypesFromSource(sdk_types_source(is_wii), {}, {}, parsed, errors)) {
    LogWarn("binja-wii-platform: SDK type parse warnings: %s", errors.c_str());
    return;
  }

  for (const auto& pt : parsed.types) {
    if (!view->GetTypeByName(pt.name)) {
      view->DefineType(Type::GenerateAutoTypeId("gcwii-sdk", pt.name), pt.name, pt.type);
    }
  }
}

void apply_sdk_prototypes(BinaryView* view, bool is_wii) {
  auto plat = view ? view->GetDefaultPlatform() : nullptr;
  if (!view || !plat) {
    return;
  }
  TypeParserResult parsed;
  std::string errors;
  if (!view->ParseTypesFromSource(sdk_types_source(is_wii), {}, {}, parsed, errors)) {
    return;
  }
  for (const auto& pt : parsed.functions) {
    const std::string name = pt.name.GetString();
    auto syms = view->GetSymbolsByName(name);
    for (const auto& sym : syms) {
      const BNSymbolType st = sym->GetType();
      if (st != FunctionSymbol && st != ImportedFunctionSymbol && st != LibraryFunctionSymbol) {
        continue;
      }
      const uint64_t addr = sym->GetAddress();
      if (!view->IsOffsetExecutable(addr)) {
        continue;
      }
      auto fn = view->GetAnalysisFunction(plat, addr);
      if (!fn) {
        fn = view->AddFunctionForAnalysis(plat, addr);
      }
      if (!fn || fn->HasUserType()) {
        continue;
      }
      if (pt.type && pt.type->GetClass() == FunctionTypeClass) {
        TypeBuilder tb = TypeBuilder::FunctionType(pt.type->GetChildType(), plat->GetDefaultCallingConvention(),
                                                   pt.type->GetParameters(), pt.type->HasVariableArguments());
        if (is_sdk_noreturn_name(name)) {
          tb.SetFunctionCanReturn(Confidence<bool>(false, BN_FULL_CONFIDENCE));
        }
        fn->ApplyAutoDiscoveredType(tb.Finalize());
      } else {
        fn->SetAutoType(pt.type);
      }
      if (is_sdk_noreturn_name(name)) {
        fn->SetAutoCanReturn(Confidence<bool>(false, BN_FULL_CONFIDENCE));
      }
    }
  }
}

}  // namespace wii::data
