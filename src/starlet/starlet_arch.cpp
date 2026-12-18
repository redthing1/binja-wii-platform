#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "data/ios_db.hpp"
#include "lowlevelilinstruction.h"
#include "starlet/starlet.hpp"
#include "util.hpp"

#include "armv7.h"
#ifdef restrict
#undef restrict
#endif
#ifdef snprintf
#undef snprintf
#endif
#ifdef inline
#undef inline
#endif

namespace wii::starlet {

using namespace BinaryNinja;

namespace {

inline bool is_ios_syscall_word(uint32_t word, uint32_t& out_num) {
  // Wii IOS kernel syscalls on Starlet ARM926EJ-S use ARM undefined trap encoding:
  //   0xE6000010 | (syscall_num << 5)   (bits [11:5] = syscall 0x00..0x7F)
  if ((word & 0xFFFFF01Fu) == 0xE6000010u) {
    out_num = (word >> 5) & 0x7Fu;
    return true;
  }
  return false;
}

// Pre-register stock armv7eb/thumb2eb block labels alongside wii-starlet-arm/thumb so stock
// ARM/Thumb branch lifting finds intra-function labels natively via il.GetLabelForAddress(m_stock).
void register_stock_block_labels(LowLevelILFunction* il, FunctionLifterContext& context, Architecture* arm_arch,
                                 Architecture* stock_arm, Architecture* thumb_arch, Architecture* stock_thumb) {
  if (!il) return;
  Ref<BinaryView> view = context.GetView();
  for (const auto& bb : context.GetBasicBlocks()) {
    if (!bb || bb->GetLength() == 0) continue;
    Ref<Architecture> ba = bb->GetArchitecture();
    if (!ba) continue;
    BNArchitecture* raw = ba->GetObject();
    Architecture* stock_target = nullptr;
    size_t min_bytes = 2;
    if (arm_arch && raw == arm_arch->GetObject() && stock_arm) {
      stock_target = stock_arm;
      min_bytes = 4;
    } else if (thumb_arch && raw == thumb_arch->GetObject() && stock_thumb) {
      stock_target = stock_thumb;
      min_bytes = 2;
    } else {
      continue;
    }
    // Skip unmapped, unreadable, or truncated blocks: DefaultLiftFunction emits Undefined() without
    // calling GetInstructionLowLevelIL, which would leave a pre-registered stock label unresolved.
    // On Raw BinaryViews (zero segments), rely directly on view->Read().
    if (view) {
      auto seg = view->GetSegmentAt(bb->GetStart());
      if (seg) {
        if (!(seg->GetFlags() & SegmentReadable) || bb->GetStart() + min_bytes > seg->GetEnd()) continue;
      } else if (!view->GetSegments().empty()) {
        continue;
      }
      uint8_t probe[4];
      if (view->Read(probe, bb->GetStart(), min_bytes) < min_bytes) continue;
    }
    il->AddLabelForAddress(stock_target, bb->GetStart());
  }
}

void push_unique_reg(std::vector<uint32_t>& regs, uint32_t reg) {
  if (std::find(regs.begin(), regs.end(), reg) == regs.end()) regs.push_back(reg);
}

// Stock armv7eb/thumb2eb omit PSR (apsr..apsr_nzcv), VFP status (fpsid..fpinst2) from
// GetFullWidthRegisters/GetSystemRegisters, and M-profile special regs (msp..control) on thumb.
// Enumerate them directly via Binary Ninja's armv7.h IDs so BNDB reopen translates every emitted reg.
void append_starlet_special_regs(std::vector<uint32_t>& regs, bool include_m_profile) {
  for (uint32_t r = armv7::REGS_APSR; r <= armv7::REGS_APSR_NZCV; ++r) push_unique_reg(regs, r);
  for (uint32_t r = armv7::REGS_FPSID; r <= armv7::REGS_FPINST2; ++r) push_unique_reg(regs, r);
  if (include_m_profile) {
    for (uint32_t r = armv7::REGS_MSP; r <= armv7::REGS_CONTROL; ++r) push_unique_reg(regs, r);
  }
}

std::vector<uint32_t> build_starlet_system_registers(Architecture* stock, bool include_m_profile) {
  std::vector<uint32_t> regs = stock ? stock->GetSystemRegisters() : std::vector<uint32_t>{};
  append_starlet_special_regs(regs, include_m_profile);
  return regs;
}

std::vector<uint32_t> build_starlet_registers(std::vector<uint32_t> regs, Architecture* stock, uint32_t syscall_info,
                                              bool include_m_profile, bool full_width_only) {
  if (syscall_info != BN_INVALID_REGISTER) push_unique_reg(regs, syscall_info);
  for (uint32_t r : build_starlet_system_registers(stock, include_m_profile)) {
    if (full_width_only && stock) {
      const auto info = stock->GetRegisterInfo(r);
      push_unique_reg(regs, info.size > 0 ? info.fullWidthRegister : r);
    } else {
      push_unique_reg(regs, r);
    }
  }
  push_unique_reg(regs, kStarletSyscallReg);
  return regs;
}

class StarletThumbArchitecture;

class StarletArmArchitecture final : public Architecture {
  Ref<Architecture> m_stock;
  Ref<Architecture> m_thumb;
  Ref<Architecture> m_thumb_stock;
  uint32_t m_syscall_info = BN_INVALID_REGISTER;

 public:
  explicit StarletArmArchitecture(Ref<Architecture> stock_armeb)
      : Architecture(kStarletArmArchName),
        m_stock(std::move(stock_armeb)),
        m_syscall_info(m_stock ? m_stock->GetRegisterByName("syscall_info") : BN_INVALID_REGISTER) {}

  void set_thumb(Ref<Architecture> thumb, Ref<Architecture> thumb_stock) {
    m_thumb = std::move(thumb);
    m_thumb_stock = std::move(thumb_stock);
  }
  Architecture* stock() const { return m_stock; }

  BNEndianness GetEndianness() const override { return BigEndian; }
  size_t GetAddressSize() const override { return 4; }
  size_t GetDefaultIntegerSize() const override { return 4; }
  size_t GetInstructionAlignment() const override { return 4; }
  size_t GetMaxInstructionLength() const override { return 4; }
  uint32_t GetStackPointerRegister() override { return m_stock->GetStackPointerRegister(); }
  uint32_t GetLinkRegister() override { return m_stock->GetLinkRegister(); }

  Ref<Architecture> GetAssociatedArchitectureByAddress(uint64_t& addr) override {
    if (addr & 1ULL) {
      addr &= ~1ULL;
      return m_thumb ? m_thumb : Ref<Architecture>(this);
    }
    return this;
  }

  std::string GetRegisterName(uint32_t reg) override {
    if (reg == kStarletSyscallReg) return "ios_syscall";
    return m_stock->GetRegisterName(reg);
  }
  std::vector<uint32_t> GetAllRegisters() override {
    return build_starlet_registers(m_stock->GetAllRegisters(), m_stock, m_syscall_info, false, false);
  }
  std::vector<uint32_t> GetFullWidthRegisters() override {
    return build_starlet_registers(m_stock->GetFullWidthRegisters(), m_stock, m_syscall_info, false, true);
  }
  BNRegisterInfo GetRegisterInfo(uint32_t reg) override {
    if (reg == kStarletSyscallReg) return {kStarletSyscallReg, 0, 4, NoExtend};
    return m_stock->GetRegisterInfo(reg);
  }
  std::vector<uint32_t> GetSystemRegisters() override { return build_starlet_system_registers(m_stock, false); }

  std::string GetFlagName(uint32_t flag) override { return m_stock->GetFlagName(flag); }
  std::string GetFlagWriteTypeName(uint32_t flags) override { return m_stock->GetFlagWriteTypeName(flags); }
  BNFlagRole GetFlagRole(uint32_t flag, uint32_t semClass) override { return m_stock->GetFlagRole(flag, semClass); }
  std::vector<uint32_t> GetAllFlags() override { return m_stock->GetAllFlags(); }
  std::vector<uint32_t> GetAllFlagWriteTypes() override { return m_stock->GetAllFlagWriteTypes(); }
  std::vector<uint32_t> GetFlagsWrittenByFlagWriteType(uint32_t flags) override {
    return m_stock->GetFlagsWrittenByFlagWriteType(flags);
  }
  std::vector<uint32_t> GetFlagsRequiredForFlagCondition(BNLowLevelILFlagCondition cond, uint32_t semClass) override {
    return m_stock->GetFlagsRequiredForFlagCondition(cond, semClass);
  }
  size_t GetFlagWriteLowLevelIL(BNLowLevelILOperation op, size_t size, uint32_t writeType, uint32_t flag,
                                BNRegisterOrConstant* operands, size_t operandCount, LowLevelILFunction& il) override {
    return m_stock->GetFlagWriteLowLevelIL(op, size, writeType, flag, operands, operandCount, il);
  }
  ExprId GetFlagConditionLowLevelIL(BNLowLevelILFlagCondition cond, uint32_t semClass,
                                    LowLevelILFunction& il) override {
    return m_stock->GetFlagConditionLowLevelIL(cond, semClass, il);
  }

  std::vector<uint32_t> GetAllIntrinsics() override { return m_stock->GetAllIntrinsics(); }
  std::string GetIntrinsicName(uint32_t intrinsic) override { return m_stock->GetIntrinsicName(intrinsic); }
  std::vector<NameAndType> GetIntrinsicInputs(uint32_t intrinsic) override {
    return m_stock->GetIntrinsicInputs(intrinsic);
  }
  std::vector<Confidence<Ref<Type>>> GetIntrinsicOutputs(uint32_t intrinsic) override {
    return m_stock->GetIntrinsicOutputs(intrinsic);
  }

  bool GetInstructionInfo(const uint8_t* data, uint64_t addr, size_t maxLen, InstructionInfo& result) override {
    if (maxLen < 4) return false;
    uint32_t sc_num = 0;
    if (is_ios_syscall_word(rd_u32_be(data), sc_num)) {
      result.length = 4;
      result.AddBranch(SystemCall);
      return true;
    }
    if (!m_stock->GetInstructionInfo(data, addr, maxLen, result)) return false;
    for (size_t i = 0; i < result.branchCount; ++i) {
      if (result.branchArch[i]) {
        if (result.branchArch[i] == m_stock->GetObject()) {
          result.branchArch[i] = GetObject();
        } else if (m_thumb) {
          result.branchArch[i] = m_thumb->GetObject();
        }
      }
    }
    return true;
  }

  bool GetInstructionText(const uint8_t* data, uint64_t addr, size_t& len,
                          std::vector<InstructionTextToken>& result) override {
    if (len < 4) return false;
    uint32_t sc_num = 0;
    if (is_ios_syscall_word(rd_u32_be(data), sc_num)) {
      len = 4;
      char num_buf[16];
      std::snprintf(num_buf, sizeof(num_buf), "0x%02x", sc_num);
      result.emplace_back(InstructionToken, "ios_syscall");
      result.emplace_back(TextToken, " ");
      result.emplace_back(IntegerToken, num_buf, sc_num, 4);
      if (const char* sc_name = data::starlet_syscall_name(sc_num)) {
        result.emplace_back(TextToken, "  ");
        result.emplace_back(AnnotationToken, std::string("; ") + sc_name);
      }
      return true;
    }
    return m_stock->GetInstructionText(data, addr, len, result);
  }

  bool GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len, LowLevelILFunction& il) override {
    if (BNLowLevelILLabel* sl = il.GetLabelForAddress(m_stock, addr)) {
      if (!sl->resolved) il.MarkLabel(*sl);
    }
    if (len < 4) return false;
    uint32_t sc_num = 0;
    if (is_ios_syscall_word(rd_u32_be(data), sc_num)) {
      len = 4;
      il.AddInstruction(il.SetRegister(4, kStarletSyscallReg, il.Const(4, sc_num)));
      il.AddInstruction(il.SystemCall());
      return true;
    }
    return m_stock->GetInstructionLowLevelIL(data, addr, len, il);
  }

  bool LiftFunction(LowLevelILFunction* function, FunctionLifterContext& context) override {
    register_stock_block_labels(function, context, this, m_stock, m_thumb, m_thumb_stock);
    return DefaultLiftFunction(function, context);
  }
};

class StarletThumbArchitecture final : public Architecture {
  Ref<Architecture> m_stock;
  Ref<Architecture> m_arm;
  Ref<Architecture> m_arm_stock;
  uint32_t m_syscall_info = BN_INVALID_REGISTER;

 public:
  StarletThumbArchitecture(Ref<Architecture> stock_thumbeb, Ref<Architecture> arm_arch, Ref<Architecture> stock_armeb)
      : Architecture(kStarletThumbArchName),
        m_stock(std::move(stock_thumbeb)),
        m_arm(std::move(arm_arch)),
        m_arm_stock(std::move(stock_armeb)),
        m_syscall_info(m_stock ? m_stock->GetRegisterByName("syscall_info") : BN_INVALID_REGISTER) {}

  BNEndianness GetEndianness() const override { return BigEndian; }
  size_t GetAddressSize() const override { return 4; }
  size_t GetDefaultIntegerSize() const override { return 4; }
  size_t GetInstructionAlignment() const override { return 2; }
  size_t GetMaxInstructionLength() const override { return m_stock->GetMaxInstructionLength(); }
  uint32_t GetStackPointerRegister() override { return m_stock->GetStackPointerRegister(); }
  uint32_t GetLinkRegister() override { return m_stock->GetLinkRegister(); }

  Ref<Architecture> GetAssociatedArchitectureByAddress(uint64_t& addr) override {
    if (addr & 1ULL) {
      addr &= ~1ULL;
      return this;
    }
    return m_arm ? m_arm : Ref<Architecture>(this);
  }

  std::string GetRegisterName(uint32_t reg) override {
    if (reg == kStarletSyscallReg) return "ios_syscall";
    return m_stock->GetRegisterName(reg);
  }
  std::vector<uint32_t> GetAllRegisters() override {
    return build_starlet_registers(m_stock->GetAllRegisters(), m_stock, m_syscall_info, true, false);
  }
  std::vector<uint32_t> GetFullWidthRegisters() override {
    return build_starlet_registers(m_stock->GetFullWidthRegisters(), m_stock, m_syscall_info, true, true);
  }
  BNRegisterInfo GetRegisterInfo(uint32_t reg) override {
    if (reg == kStarletSyscallReg) return {kStarletSyscallReg, 0, 4, NoExtend};
    return m_stock->GetRegisterInfo(reg);
  }
  std::vector<uint32_t> GetSystemRegisters() override { return build_starlet_system_registers(m_stock, true); }

  std::string GetFlagName(uint32_t flag) override { return m_stock->GetFlagName(flag); }
  std::string GetFlagWriteTypeName(uint32_t flags) override { return m_stock->GetFlagWriteTypeName(flags); }
  BNFlagRole GetFlagRole(uint32_t flag, uint32_t semClass) override { return m_stock->GetFlagRole(flag, semClass); }
  std::vector<uint32_t> GetAllFlags() override { return m_stock->GetAllFlags(); }
  std::vector<uint32_t> GetAllFlagWriteTypes() override { return m_stock->GetAllFlagWriteTypes(); }
  std::vector<uint32_t> GetFlagsWrittenByFlagWriteType(uint32_t flags) override {
    return m_stock->GetFlagsWrittenByFlagWriteType(flags);
  }
  std::vector<uint32_t> GetFlagsRequiredForFlagCondition(BNLowLevelILFlagCondition cond, uint32_t semClass) override {
    return m_stock->GetFlagsRequiredForFlagCondition(cond, semClass);
  }
  size_t GetFlagWriteLowLevelIL(BNLowLevelILOperation op, size_t size, uint32_t writeType, uint32_t flag,
                                BNRegisterOrConstant* operands, size_t operandCount, LowLevelILFunction& il) override {
    return m_stock->GetFlagWriteLowLevelIL(op, size, writeType, flag, operands, operandCount, il);
  }
  ExprId GetFlagConditionLowLevelIL(BNLowLevelILFlagCondition cond, uint32_t semClass,
                                    LowLevelILFunction& il) override {
    return m_stock->GetFlagConditionLowLevelIL(cond, semClass, il);
  }

  std::vector<uint32_t> GetAllIntrinsics() override { return m_stock->GetAllIntrinsics(); }
  std::string GetIntrinsicName(uint32_t intrinsic) override { return m_stock->GetIntrinsicName(intrinsic); }
  std::vector<NameAndType> GetIntrinsicInputs(uint32_t intrinsic) override {
    return m_stock->GetIntrinsicInputs(intrinsic);
  }
  std::vector<Confidence<Ref<Type>>> GetIntrinsicOutputs(uint32_t intrinsic) override {
    return m_stock->GetIntrinsicOutputs(intrinsic);
  }

  bool GetInstructionInfo(const uint8_t* data, uint64_t addr, size_t maxLen, InstructionInfo& result) override {
    if (!m_stock->GetInstructionInfo(data, addr, maxLen, result)) return false;
    for (size_t i = 0; i < result.branchCount; ++i) {
      if (result.branchArch[i]) {
        if (result.branchArch[i] == m_stock->GetObject()) {
          result.branchArch[i] = GetObject();
        } else if (m_arm) {
          result.branchArch[i] = m_arm->GetObject();
        }
      }
    }
    return true;
  }

  bool GetInstructionText(const uint8_t* data, uint64_t addr, size_t& len,
                          std::vector<InstructionTextToken>& result) override {
    return m_stock->GetInstructionText(data, addr, len, result);
  }

  bool GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len, LowLevelILFunction& il) override {
    if (BNLowLevelILLabel* sl = il.GetLabelForAddress(m_stock, addr)) {
      if (!sl->resolved) il.MarkLabel(*sl);
    }
    return m_stock->GetInstructionLowLevelIL(data, addr, len, il);
  }

  bool LiftFunction(LowLevelILFunction* function, FunctionLifterContext& context) override {
    register_stock_block_labels(function, context, m_arm, m_arm_stock, this, m_stock);
    return DefaultLiftFunction(function, context);
  }
};

}  // namespace

// Forward declared from starlet_platform.cpp
void register_starlet_platforms_and_elf(Architecture* arm_arch, Architecture* thumb_arch);

void register_starlet_support() {
  auto stock_arm = Architecture::GetByName("armv7eb");
  auto stock_thumb = Architecture::GetByName("thumb2eb");
  if (!stock_arm || !stock_thumb) {
    return;
  }
  auto* arm_arch = new StarletArmArchitecture(stock_arm);
  auto* thumb_arch = new StarletThumbArchitecture(stock_thumb, arm_arch, stock_arm);
  arm_arch->set_thumb(thumb_arch, stock_thumb);

  Architecture::Register(arm_arch);
  Architecture::Register(thumb_arch);

  register_starlet_platforms_and_elf(arm_arch, thumb_arch);
}

}  // namespace wii::starlet
