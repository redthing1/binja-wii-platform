#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "data/gx_db.hpp"
#include "data/ios_db.hpp"
#include "data/mmio_db.hpp"
#include "data/sdk_types.hpp"
#include "demangle/cw_demangler.hpp"
#include "platform/gcwii_platform.hpp"
#include "ppc/registers.hpp"
#include "test_harness.hpp"
#include "util.hpp"

using namespace BinaryNinja;

TEST_CASE("CodeWarrior demangler handles cwdemangle corpus, thunks, ptr-to-member, and rejects foreign symbols") {
  struct Case {
    const char* mangled;
    const char* expected;
  };
  const std::vector<Case> cases = {
      {"BuildLight__9CGuiLightCFv", "CGuiLight::BuildLight() const"},
      {"__ct__Q24rstl17rmemory_allocatorFv", "rstl::rmemory_allocator::rmemory_allocator()"},
      {"__dt__6CActorFv", "CActor::~CActor()"},
      {"__vt__6CActor", "CActor::__vtable"},
      {"__RTTI__6CActor", "CActor::__RTTI"},
      {"__pl__4CVecFRC4CVec", "CVec::operator+(const CVec&)"},
      {"__opb__9CStateMgrCFv", "CStateMgr::operator bool() const"},
      {"foo___3BarFi", "Bar::foo_(int)"},
      {"Add__3FooFRCPCVPCVUi", "Foo::Add(const volatile unsigned int* const volatile* const&)"},
      {"Mat__4CGeoFPA2_A3_f", "CGeo::Mat(float(*)[2][3])"},
      {"SetCb__4CAppFPFiPf_v", "CApp::SetCb(void (*)(int, float*))"},
      {"Bind__4CAppFM4CFooFPCvPCvi_b", "CApp::Bind(bool (CFoo::*)(int) const)"},
      {"Field__4CAppFM4CFooi", "CApp::Field(int CFoo::*)"},
      {"@LOCAL@Foo__4CBarFv@sInst", "CBar::Foo()::sInst"},
      {"@GUARD@Foo__4CBarFv@sInst", "CBar::Foo()::sInst guard"},
      {"sVal$localstatic0$Foo__4CBarFv", "CBar::Foo()::sVal"},
      {"init$localstatic0$Foo__4CBarFv", "CBar::Foo()::localstatic0 guard"},
      // Virtual & MI thunks (not supported by upstream cwdemangle!)
      {"@4@__dt__6CActorFv", "CActor::~CActor() [thunk, this-4]"},
      {"@12@4@Update__4CFooFf", "CFoo::Update(float) [thunk, vbase-12, this-4]"},
      // Template with nested args & return type (len("single_ptr<10CModelData>") == 24)
      {"Get<10CModelData>__Q24rstl24single_ptr<10CModelData>CFv_P10CModelData",
       "CModelData* rstl::single_ptr<CModelData>::Get<CModelData>() const"},
  };

  for (const auto& c : cases) {
    auto got = wii::demangle::demangle_cw_string(c.mangled);
    CHECK_MSG(got.has_value() && *got == c.expected,
              "mangled=" << c.mangled << " expected=" << c.expected << " got=" << (got ? *got : "<nullopt>"));
  }

  // Negative checks: MUST NOT hijack Itanium, MSVC, Rust, or plain C/runtime symbols!
  auto cw = Demangler::GetByName("CodeWarrior");
  REQUIRE(cw != nullptr);
  const std::vector<std::string> foreign = {
      "_ZN2nn2sf4hipc15SendSyncRequestENS_3svc6HandleEPvm",
      "?foo@Bar@@QAEXH@Z",
      "_RNvCs1234_3foo3bar",
      "__start",
      "__init_registers",
      "__save_gpr",
      "_savegpr_14",
      "_SDA_BASE_",
      "__OSPSInit",
      "OSPanic",
      "plain_c_function",
  };
  for (const auto& sym : foreign) {
    CHECK_MSG(!cw->IsMangledString(sym), "false positive IsMangledString on: " << sym);
  }

  // Verify BN Demangler::DemangleAny produces structured QualifiedName + FunctionType.
  auto plat = Platform::GetByName("wii");
  REQUIRE(plat != nullptr);
  auto res = Demangler::DemangleAny("BuildLight__9CGuiLightCFif", DemanglerConfig::ForPlatform(plat));
  REQUIRE(res.has_value());
  CHECK(res->name.GetString() == "CGuiLight::BuildLight");
  REQUIRE(res->type != nullptr);
  CHECK(res->type->GetClass() == FunctionTypeClass);
  // const method gets implicit `const CGuiLight* this` + int + float = 3 params, 0-confidence return!
  const auto params = res->type->GetParameters();
  CHECK(params.size() == 3);
  CHECK(res->type->GetChildType().GetConfidence() == 0);
}

TEST_CASE("MWCC EABI calling convention: BE r3:r4 64-bit return, SP+8 overflow, odd-pair u64, SDA r2/r13") {
  auto plat = Platform::GetByName("wii");
  REQUIRE(plat != nullptr);
  auto arch = plat->GetArchitecture();
  REQUIRE(arch != nullptr);
  auto cc = plat->GetDefaultCallingConvention();
  REQUIRE(cc != nullptr);
  CHECK(cc->GetName() == "mwcc-eabi");

  // Multi-GP registers r2 + r13
  const auto gps = cc->GetGlobalPointerRegisters();
  REQUIRE(gps.size() == 2);
  CHECK(gps[0] == wii::ppc::REG_R2);
  CHECK(gps[1] == wii::ppc::REG_R13);

  // Verify 64-bit return location is r3 (HIGH, offset 4) : r4 (LOW, offset 0) -> "r3:r4"
  ReturnValue rv;
  rv.type = Type::IntegerType(8, false);
  rv.defaultLocation = true;
  const auto ret_loc = cc->GetReturnValueLocation(nullptr, rv);
  REQUIRE(ret_loc.components.size() == 2);
  CHECK(ret_loc.components[0].variable.storage == static_cast<int64_t>(wii::ppc::REG_R4));
  CHECK(ret_loc.components[0].offset == 0);
  CHECK(ret_loc.components[1].variable.storage == static_cast<int64_t>(wii::ppc::REG_R3));
  CHECK(ret_loc.components[1].offset == 4);

  // Verify parameter locations: (int, u64, f32, int*7 -> overflow at SP+8!)
  std::vector<FunctionParameter> params;
  auto add_p = [&](Ref<Type> t) { params.emplace_back("", t); };
  add_p(Type::IntegerType(4, true));   // r3
  add_p(Type::IntegerType(8, false));  // skips r4 -> r5:r6!
  add_p(Type::FloatType(4));           // f1
  add_p(Type::IntegerType(4, true));   // r7
  add_p(Type::IntegerType(4, true));   // r8
  add_p(Type::IntegerType(4, true));   // r9
  add_p(Type::IntegerType(4, true));   // r10
  add_p(Type::IntegerType(4, true));   // SP + 8!
  const auto locs = cc->GetParameterLocations(nullptr, std::nullopt, params);
  REQUIRE(locs.size() == 8);
  CHECK(locs[0].components[0].variable.storage == static_cast<int64_t>(wii::ppc::REG_R3));
  REQUIRE(locs[1].components.size() == 2);
  CHECK(locs[1].components[0].variable.storage == static_cast<int64_t>(wii::ppc::REG_R6));
  CHECK(locs[1].components[1].variable.storage == static_cast<int64_t>(wii::ppc::REG_R5));
  CHECK(locs[2].components[0].variable.storage == static_cast<int64_t>(wii::ppc::REG_F0 + 1));
  CHECK(locs[7].components[0].variable.type == StackVariableSourceType);
  CHECK(locs[7].components[0].variable.storage == 8);
}

TEST_CASE("GameCube/Wii hardware layout, MMIO widths, and SDK struct sizes via powerpc-none-eabi") {
  auto plat = Platform::GetByName("wii");
  REQUIRE(plat != nullptr);
  Ref<BinaryData> raw = new BinaryData(new FileMetadata(), DataBuffer(0x1000));
  Ref<BinaryView> bv = BinaryViewType::GetByName("Mapped")->Create(raw);
  REQUIRE(bv != nullptr);
  bv->SetDefaultPlatform(plat);
  wii::platform::apply_hardware_layout(bv, true, 0x80004000);

  // Verify critical hardware register addresses & native widths
  auto check_var = [&](uint32_t addr, const char* name, size_t expected_width) {
    auto sym = bv->GetSymbolByAddress(addr);
    REQUIRE(sym != nullptr);
    CHECK_MSG(sym->GetShortName() == name, "at " << wii::hex_u32(addr) << " got " << sym->GetShortName());
    DataVariable dv;
    REQUIRE(bv->GetDataVariableAtAddress(addr, dv));
    CHECK_MSG(dv.type.GetValue()->GetWidth() == expected_width, name << " width=" << dv.type.GetValue()->GetWidth());
  };
  check_var(0xCC001010, "PE_BBOX_LEFT", 2);
  check_var(0xCC002004, "VI_HTR0_HI", 2);
  check_var(0xCC002006, "VI_HTR0_LO", 2);
  check_var(0xCC002014, "VI_BBOI_HI", 2);
  check_var(0xCC002018, "VI_BBEI_HI", 2);
  check_var(0xCC003000, "PI_INTSR", 4);
  check_var(0xCD000000, "HW_IPC_PPCMSG", 4);
  check_var(0xCD8B420A, "MEM_PROT_DDR", 2);
  check_var(0x80003140, "OSIOSVersion", 4);

  auto perf_sym = bv->GetSymbolByAddress(0x80000F00);
  REQUIRE(perf_sym != nullptr);
  CHECK(perf_sym->GetShortName() == "PerformanceMonitorHandler");

  // Verify SDK struct layouts compiled under --target=powerpc-none-eabi
  auto check_size = [&](const char* name, size_t expected) {
    auto t = bv->GetTypeByName(QualifiedName(name));
    REQUIRE(t != nullptr);
    CHECK_MSG(t->GetWidth() == expected, name << " size=" << t->GetWidth() << " expected=" << expected);
  };
  check_size("OSContext", 0x2C8);
  check_size("OSThread", 0x318);
  check_size("OSMutex", 0x18);
  check_size("OSModuleHeader", 0x4C);
  check_size("DVDDiskID", 0x20);
  check_size("DVDCommandBlock", 0x30);
  check_size("DVDFileInfo", 0x3C);
  check_size("GXRenderModeObj", 0x3C);
  check_size("GXTexObj", 0x20);
  check_size("PADStatus", 0x0C);
  check_size("DSPTaskInfo", 0x50);
  check_size("NANDFileInfo", 0x8C);
  check_size("IPCRequest", 0x20);

  // Verify GQR & IOS formatting helpers
  CHECK(wii::data::format_gqr_value(0x00000000) == "GQR(ld=f32, st=f32)");
  CHECK(wii::data::format_gqr_value(0x04070000) == "GQR(ld=s16>>4, st=f32)");
  CHECK(wii::data::format_gqr_value(0x00040004) == "GQR(ld=u8, st=u8)");
  CHECK(std::string(wii::data::ios_error_name(-6)) == "IPC_ENOENT");
  CHECK(std::string(wii::data::ios_ioctl_name("/dev/di", 0x8B)) == "DI_OpenPartition");

  // Additional platform, ABI, and demangler checks:
  // 1. OSGlobals must NOT be executable (prevents bogus code discovery in unbacked low RAM).
  auto os_seg = bv->GetSegmentAt(0x80000000u);
  REQUIRE(os_seg != nullptr);
  CHECK((os_seg->GetFlags() & SegmentExecutable) == 0);

  // 2. CodeWarrior demangler recognizes __init__* and preserves const on Q-qualified types,
  //    and rejects malformed `P_`, empty `foo__F`, trailing garbage on `op<type>`, and bare `@` prefixes.
  auto cw = Demangler::GetByName("CodeWarrior");
  REQUIRE(cw != nullptr);
  CHECK(cw->IsMangledString("__init__foo__3BarFv"));
  CHECK(!cw->IsMangledString("@123"));
  CHECK(!cw->IsMangledString("@LOCAL@plain"));
  CHECK(cw->IsMangledString("@4@Update__6CActorFv"));
  CHECK(!wii::demangle::demangle_cw_string("f__FP_").has_value());
  CHECK(!wii::demangle::demangle_cw_string("foo__F").has_value());
  CHECK(!wii::demangle::demangle_cw_string("__opiGARBAGE__5ClassFv").has_value());

  auto qres = cw->Demangle("f__FPCQ23foo3Bar", Demangler::Config{});
  REQUIRE(qres.has_value() && qres->type != nullptr);
  REQUIRE(qres->type->GetParameters().size() == 1);
  auto p0t = qres->type->GetParameters()[0].type.GetValue();
  REQUIRE(p0t != nullptr && p0t->GetClass() == PointerTypeClass);
  CHECK(p0t->GetChildType().GetValue()->IsConst());

  // 3. Destructor has hidden CW PPC EABI `int flags` param (this + flags = 2 params);
  //    constructor has 1 param (this); ambiguous non-const class method returns type == nullptr
  //    so static vs instance methods never shift register arguments.
  auto dtor_res = Demangler::DemangleAny("__dt__6CActorFv", DemanglerConfig::ForPlatform(plat));
  REQUIRE(dtor_res.has_value() && dtor_res->type != nullptr);
  CHECK(dtor_res->name.GetString() == "CActor::~CActor");
  CHECK(dtor_res->type->GetParameters().size() == 2);

  auto ctor_res = Demangler::DemangleAny("__ct__6CActorFv", DemanglerConfig::ForPlatform(plat));
  REQUIRE(ctor_res.has_value() && ctor_res->type != nullptr);
  CHECK(ctor_res->type->GetParameters().size() == 1);

  auto ambig_res = Demangler::DemangleAny("Update__6CActorFf", DemanglerConfig::ForPlatform(plat));
  REQUIRE(ambig_res.has_value());
  CHECK(ambig_res->name.GetString() == "CActor::Update");
  CHECK(ambig_res->type == nullptr);

  // 4. Const array parameter `CA10_i` preserves const on array element type.
  auto arr_res = cw->Demangle("Foo__FCA10_i", Demangler::Config{});
  REQUIRE(arr_res.has_value() && arr_res->type != nullptr);
  REQUIRE(arr_res->type->GetParameters().size() == 1);
  auto at = arr_res->type->GetParameters()[0].type.GetValue();
  REQUIRE(at != nullptr && at->GetClass() == ArrayTypeClass);
  CHECK(at->GetChildType().GetValue()->IsConst());

  // 5. MWCC EABI treats ArrayTypeClass & unresolved Struct NTR arguments as indirect, right-justifies BE
  //    sub-word stack args, and keeps GQR0/r2/r13 callee-saved while GQR1..7 are volatile.
  auto cc = plat->GetDefaultCallingConvention();
  REQUIRE(cc != nullptr);
  auto arr_ty = Type::ArrayType(Type::IntegerType(4, true), 2);
  CHECK(cc->IsNonRegisterArgumentIndirect(nullptr, arr_ty));
  const auto alocs = cc->GetParameterLocations(nullptr, std::nullopt, {{"a", arr_ty}});
  REQUIRE(alocs.size() == 1);
  CHECK(alocs[0].indirect);

  auto unres_ntr =
      NamedTypeReference::GenerateAutoDemangledTypeReference(StructNamedTypeClass, QualifiedName("OpaqueS"));
  auto unres_ty = Type::NamedType(unres_ntr, 0);
  CHECK(cc->IsNonRegisterArgumentIndirect(nullptr, unres_ty));

  std::vector<FunctionParameter> nine_params;
  for (int i = 0; i < 8; ++i) nine_params.push_back({"p" + std::to_string(i), Type::IntegerType(4, false)});
  nine_params.push_back({"b8", Type::IntegerType(1, false)});
  const auto stack_locs = cc->GetParameterLocations(nullptr, std::nullopt, nine_params);
  REQUIRE(stack_locs.size() == 9 && stack_locs[8].components.size() == 1);
  CHECK(stack_locs[8].components[0].variable.type == StackVariableSourceType &&
        stack_locs[8].components[0].variable.storage == 11);  // SP+8 + (4-1) BE!

  const auto saved = cc->GetCalleeSavedRegisters();
  auto has_reg = [&](uint32_t r) { return std::find(saved.begin(), saved.end(), r) != saved.end(); };
  CHECK(has_reg(wii::ppc::REG_R2) && has_reg(wii::ppc::REG_R13) && has_reg(wii::ppc::REG_GQR0));
  CHECK(!has_reg(wii::ppc::REG_GQR1) && !has_reg(wii::ppc::REG_GQR2) && !has_reg(wii::ppc::REG_GQR7));

  // 6. Extended demangler checks: DoS cap, $localstatic$, __ in ident, V/CV, 12B PTMF, RF, 'r', __op, ctor*:
  CHECK(!wii::demangle::demangle_cw_string("f__F" + std::string(5000, 'P') + "i").has_value());
  CHECK(!wii::demangle::demangle_cw_string("f__FA0_i").has_value());
  CHECK(!wii::demangle::demangle_cw_string("f__FA9999999999999999999_i").has_value());
  CHECK(!wii::demangle::demangle_cw_string("f__Fvi").has_value());
  CHECK(!wii::demangle::demangle_cw_string("f__Fei").has_value());
  CHECK(!wii::demangle::demangle_cw_string("f__FUPi").has_value());

  auto ls_res = cw->Demangle("$localstatic0$__ct__4CFooFv", Demangler::Config{});
  REQUIRE(ls_res.has_value());
  CHECK(ls_res->name.GetString() == "CFoo::CFoo::localstatic0");
  CHECK(ls_res->type == nullptr);

  auto ct_res = cw->Demangle("__ct__4CFooFv", Demangler::Config{});
  REQUIRE(ct_res.has_value() && ct_res->type != nullptr);
  CHECK(ct_res->name.GetString() == "CFoo::CFoo");
  CHECK(ct_res->type->GetChildType().GetValue()->GetClass() == PointerTypeClass);  // ctor returns CFoo*

  auto dunder_res = cw->Demangle("my__func__Fi", Demangler::Config{});
  REQUIRE(dunder_res.has_value());
  CHECK(dunder_res->name.GetString() == "my__func");

  auto cv_res = cw->Demangle("Poll__4CRegCFv", Demangler::Config{});
  auto v_res = cw->Demangle("PollV__4CRegVFv", Demangler::Config{});
  auto cv2_res = cw->Demangle("PollCV__4CRegCVFv", Demangler::Config{});
  REQUIRE(cv_res.has_value() && v_res.has_value() && cv2_res.has_value());
  REQUIRE(v_res->type != nullptr && cv2_res->type != nullptr);
  CHECK(v_res->type->GetParameters().size() == 1 && cv2_res->type->GetParameters().size() == 1);

  auto ptmf_res = cw->Demangle("SetCb__FM4CFooFPCvPvi_v", Demangler::Config{});
  REQUIRE(ptmf_res.has_value() && ptmf_res->type != nullptr);
  REQUIRE(ptmf_res->type->GetParameters().size() == 1);
  CHECK(ptmf_res->type->GetParameters()[0].type.GetValue()->GetWidth() == 12);

  auto pptmf_res = cw->Demangle("SetCbP__FPM4CFooFPCvPCVvi_v", Demangler::Config{});
  REQUIRE(pptmf_res.has_value() && pptmf_res->type != nullptr);
  REQUIRE(pptmf_res->type->GetParameters().size() == 1);
  auto pptmf_ty = pptmf_res->type->GetParameters()[0].type.GetValue();
  CHECK(pptmf_ty->GetClass() == PointerTypeClass && pptmf_ty->GetChildType().GetValue()->GetWidth() == 12);

  auto rf_res = cw->Demangle("TakeFnRef__FRFii_v", Demangler::Config{});
  REQUIRE(rf_res.has_value() && rf_res->type != nullptr);
  auto ld_res = cw->Demangle("TakeLD__Fr", Demangler::Config{});
  REQUIRE(ld_res.has_value() && ld_res->type != nullptr);

  auto op_res = cw->Demangle("__opi__4CFooCFv", Demangler::Config{});
  REQUIRE(op_res.has_value() && op_res->type != nullptr);
  CHECK(op_res->name.GetString() == "CFoo::operator int");
  CHECK(op_res->type->GetChildType().GetValue()->GetClass() == IntegerTypeClass);

  auto open_res = cw->Demangle("__open__4CFooFv", Demangler::Config{});
  REQUIRE(open_res.has_value());
  CHECK(open_res->name.GetString() == "CFoo::__open");

  // 7. Wii Hollywood trusted MMIO (0xCD800064), Wii OSAlarm (0x30), and distinct NANDResult vs IOSResult!
  auto ahb_sym = bv->GetSymbolByAddress(0xCD800064u);
  REQUIRE(ahb_sym != nullptr);
  CHECK(ahb_sym->GetShortName() == "HW_AHBPROT");
  check_size("OSAlarm", 0x30);
  CHECK(std::string(wii::data::nand_error_name(-6)) == "NAND_RESULT_EXISTS");
  CHECK(std::string(wii::data::ios_error_name(-6)) == "IPC_ENOENT");

  // 8. CustomLocationSource stack width, PassByValueLocationSource >8B stack allocation.
  {
    std::vector<FunctionParameter> custom_params;
    for (int i = 0; i < 8; ++i) custom_params.push_back({"p" + std::to_string(i), Type::IntegerType(4, false)});
    FunctionParameter cp{"s64", Type::IntegerType(8, false)};
    cp.locationSource = CustomLocationSource;
    cp.location = ValueLocation(Variable(StackVariableSourceType, 0, 8));  // comp.size unset -> uses 8B param type!
    custom_params.push_back(cp);
    custom_params.push_back({"next", Type::IntegerType(4, false)});
    const auto clocs = cc->GetParameterLocations(nullptr, std::nullopt, custom_params);
    REQUIRE(clocs.size() == 10 && clocs[9].components.size() == 1);
    CHECK(clocs[9].components[0].variable.type == StackVariableSourceType &&
          clocs[9].components[0].variable.storage == 16);

    StructureBuilder big_sb;
    big_sb.AddMember(Type::IntegerType(8, false), "a");
    big_sb.AddMember(Type::IntegerType(8, false), "b");
    auto big_ty = Type::StructureType(big_sb.Finalize());
    FunctionParameter pbv0{"big", big_ty};
    pbv0.locationSource = PassByValueLocationSource;
    std::vector<FunctionParameter> pbv_params = {pbv0};
    for (int i = 0; i < 8; ++i) pbv_params.push_back({"g" + std::to_string(i), Type::IntegerType(4, false)});
    pbv_params.push_back({"after", Type::IntegerType(4, false)});
    const auto plocs = cc->GetParameterLocations(nullptr, std::nullopt, pbv_params);
    REQUIRE(plocs.size() == 10 && !plocs[0].indirect);
    CHECK(plocs[0].components[0].variable.type == StackVariableSourceType &&
          plocs[0].components[0].variable.storage == 8);
    CHECK(plocs[9].components[0].variable.type == StackVariableSourceType &&
          plocs[9].components[0].variable.storage == 24);
  }

  // 9. Demangler edge cases: __init__*, localstatic/thunk exclusivity, __op* free vs member, malformed rejections.
  {
    auto i1 = cw->Demangle("__init__Fv", Demangler::Config{});
    auto i2 = cw->Demangle("__init__4CFooFv", Demangler::Config{});
    auto i3 = cw->Demangle("__init__foo<i>__3BarFv", Demangler::Config{});
    REQUIRE(i1.has_value() && i2.has_value() && i3.has_value());
    CHECK(i1->name.GetString() == "__init");
    CHECK(i2->name.GetString() == "CFoo::__init");
    CHECK(i3->name.GetString() == "Bar::__init__foo<int>");

    CHECK(!cw->Demangle("$localstaticGARBAGE$__ct__4CFooFv", Demangler::Config{}).has_value());
    CHECK(!cw->Demangle("@4@@LOCAL@foo__Fv@x", Demangler::Config{}).has_value());

    // Free __op* functions stay plain identifiers; member identifiers starting with __op stay plain identifiers.
    auto op_free = cw->Demangle("__ops__Fv", Demangler::Config{});
    auto op_open_file = cw->Demangle("__openFile__4CFooFv", Demangler::Config{});
    auto op_num = cw->Demangle("__op1__4CFooFv", Demangler::Config{});
    auto op_t = cw->Demangle("__opt__4CFooFv", Demangler::Config{});
    auto op_e = cw->Demangle("__ope__4CFooFv", Demangler::Config{});
    auto op_tmpl = cw->Demangle("__open<i>__4CFooFv", Demangler::Config{});
    REQUIRE(op_free.has_value() && op_open_file.has_value() && op_num.has_value() && op_t.has_value() &&
            op_e.has_value() && op_tmpl.has_value());
    CHECK(op_free->name.GetString() == "__ops");
    CHECK(op_open_file->name.GetString() == "CFoo::__openFile");
    CHECK(op_num->name.GetString() == "CFoo::__op1");
    CHECK(op_t->name.GetString() == "CFoo::__opt");
    CHECK(op_e->name.GetString() == "CFoo::__ope");
    CHECK(op_tmpl->name.GetString() == "CFoo::__open<int>");

    // Malformed qualifiers, void/varargs positions, empty template bases, stray '>', data symbol modifiers.
    for (const char* bad : {"f__FCCi", "f__FVVi", "f__FUSi", "f__FSUi", "f__FUf", "f__Fiv", "f__Fiei", "f__F_v",
                            "<i__Fv", "f>__Fv", "val__4CFooC", "val__4CFooV", "val__4CFoo_i"}) {
      CHECK_MSG(!wii::demangle::demangle_cw_string(bad).has_value(), "malformed CW symbol accepted: " << bad);
    }
  }

  // 10. __OSInterruptTable (128B void*[32]) and NCD/IP IOS IOCTL tables.
  DataVariable dv_intr;
  REQUIRE(bv->GetDataVariableAtAddress(0x80003040u, dv_intr));
  REQUIRE(dv_intr.type.GetValue() != nullptr);
  CHECK(dv_intr.type.GetValue()->GetWidth() == 128u);

  CHECK(std::string(wii::data::ios_ioctl_name("/dev/net/ncd/manage", 3)) == "NCD_GetIfConfig");
  CHECK(std::string(wii::data::ios_ioctl_name("/dev/net/ncd/manage", 4)) == "NCD_SetIpConfig");
  CHECK(std::string(wii::data::ios_ioctl_name("/dev/net/ncd/manage", 5)) == "NCD_ReadConfig");
  CHECK(std::string(wii::data::ios_ioctl_name("/dev/net/ncd/manage", 6)) == "NCD_WriteConfig");
  CHECK(std::string(wii::data::ios_ioctl_name("/dev/net/ncd/manage", 7)) == "NCD_GetLinkStatus");
  CHECK(std::string(wii::data::ios_ioctl_name("/dev/net/ncd/manage", 8)) == "NCD_GetWirelessMacAddress");
  CHECK(std::string(wii::data::ios_ioctl_name("/dev/net/ip/top", 31)) == "SO_Startup");
}
