cmake_minimum_required(VERSION 3.20)
project(binja_wii_platform VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")

option(WII_SANITIZE "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

find_path(BN_API_PATH NAMES binaryninjaapi.h HINTS "$ENV{BN_API_PATH}" REQUIRED)

set(HEADLESS ON CACHE BOOL "Build without Binary Ninja UI support")
add_subdirectory("${BN_API_PATH}" "${CMAKE_BINARY_DIR}/api" EXCLUDE_FROM_ALL)
get_target_property(_bn_api_incs binaryninjaapi INTERFACE_INCLUDE_DIRECTORIES)
if(_bn_api_incs)
  set_target_properties(binaryninjaapi PROPERTIES INTERFACE_SYSTEM_INCLUDE_DIRECTORIES "${_bn_api_incs}")
endif()

add_library(wii_compile_opts INTERFACE)
if(MSVC)
  target_compile_options(wii_compile_opts INTERFACE /W4 /WX)
else()
  target_compile_options(wii_compile_opts INTERFACE -Wall -Wextra -Werror)
endif()

if(WII_SANITIZE)
  if(MSVC)
    target_compile_options(wii_compile_opts INTERFACE /fsanitize=address)
  else()
    target_compile_options(wii_compile_opts INTERFACE -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(wii_compile_opts INTERFACE -fsanitize=address,undefined)
  endif()
endif()

file(GLOB ppc_decode_sources CONFIGURE_DEPENDS lib/third_party/ppc_decode/*.c)
add_library(ppc_decode STATIC ${ppc_decode_sources})
target_include_directories(ppc_decode SYSTEM PUBLIC lib/third_party/ppc_decode)
set_target_properties(ppc_decode PROPERTIES
  POSITION_INDEPENDENT_CODE ON
  C_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
)

if(WII_SANITIZE)
  foreach(_asan_dep IN ITEMS ppc_decode binaryninjaapi binaryninjabase fmt)
    if(TARGET "${_asan_dep}")
      if(MSVC)
        target_compile_options("${_asan_dep}" PRIVATE /fsanitize=address)
      else()
        target_compile_options("${_asan_dep}" PRIVATE -fsanitize=address -fno-omit-frame-pointer)
      endif()
    endif()
  endforeach()
endif()

add_library(wii_backend STATIC
  src/ppc/spr_table.cpp
  src/ppc/architecture.cpp
  src/ppc/lift_core.cpp
  src/ppc/lift_fp.cpp
  src/ppc/reloc.cpp
  src/abi/mwcc_eabi.cpp
  src/demangle/cw_demangler.cpp
  src/data/mmio_db.cpp
  src/data/gx_db.cpp
  src/data/ios_db.cpp
  src/data/sdk_types.cpp
  src/platform/gcwii_platform.cpp
  src/loader/common.cpp
  src/loader/dol_view.cpp
  src/loader/rel_view.cpp
  src/loader/rso_view.cpp
  src/loader/apploader_view.cpp
  src/loader/gcwiiexe_view.cpp
  src/loader/elf_recognizer.cpp
  src/analysis/savegpr_workflow.cpp
  src/analysis/gqr_workflow.cpp
  src/analysis/switch_workflow.cpp
  src/analysis/module_workflow.cpp
  src/render/renderers.cpp
  src/dsp/decode.cpp
  src/dsp/context.cpp
  src/dsp/architecture.cpp
  src/dsp/lift.cpp
  src/dsp/platform.cpp
  src/loader/gcdsp_view.cpp
  src/starlet/starlet_arch.cpp
  src/starlet/starlet_platform.cpp
)
target_include_directories(wii_backend PUBLIC src)
target_include_directories(wii_backend SYSTEM PRIVATE "${BN_API_PATH}/arch/armv7/armv7_disasm")
target_link_libraries(wii_backend PUBLIC binaryninjaapi ppc_decode PRIVATE wii_compile_opts)
set_target_properties(wii_backend PROPERTIES
  POSITION_INDEPENDENT_CODE ON
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
)

add_library(binja_wii_platform SHARED src/plugin.cpp)
target_link_libraries(binja_wii_platform PRIVATE wii_backend wii_compile_opts)
set_target_properties(binja_wii_platform PROPERTIES
  PREFIX ""
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
)
bn_install_plugin(binja_wii_platform)

include(CTest)
if(BUILD_TESTING)
  add_executable(wii_platform_test
    test/test_main.cpp
    test/test_ppc.cpp
    test/test_abi_demangle.cpp
    test/test_loaders.cpp
    test/test_analysis_render.cpp
    test/test_dsp.cpp
    test/test_starlet.cpp
    src/plugin.cpp
  )
  target_include_directories(wii_platform_test PRIVATE test)
  target_link_libraries(wii_platform_test PRIVATE wii_backend wii_compile_opts)
  set_target_properties(wii_platform_test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test"
  )
  get_filename_component(bn_runtime_dir "${CORE_LIBRARY}" DIRECTORY)
  add_test(NAME wii_platform COMMAND wii_platform_test "${bn_runtime_dir}/plugins")
endif()

find_program(CLANG_FORMAT NAMES clang-format clang-format-23 clang-format-22 clang-format-21)
if(CLANG_FORMAT)
  file(GLOB_RECURSE format_sources CONFIGURE_DEPENDS src/*.cpp src/*.hpp test/*.cpp test/*.hpp)
  add_custom_target(binja_wii_platform-format
    COMMAND "${CLANG_FORMAT}" -i ${format_sources}
    VERBATIM
  )
endif()
