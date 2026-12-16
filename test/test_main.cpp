#include <iostream>
#include <string>

#include "binaryninjaapi.h"
#include "test_harness.hpp"

extern "C" bool CorePluginInit();

TEST_CASE("ppc-gekko architecture registers cleanly") {
  REQUIRE(BinaryNinja::Architecture::GetByName("ppc-gekko") != nullptr);
}

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "usage: wii_platform_test <bundled-plugin-directory> [filter]\n";
    return 2;
  }
  BinaryNinja::SetBundledPluginDirectory(argv[1]);
  if (!BinaryNinja::InitPlugins(false) || !CorePluginInit()) {
    std::cerr << "failed to initialize Binary Ninja or Wii Platform\n";
    return 1;
  }
  std::string filter = (argc >= 3) ? argv[2] : "";
  const int rc = wii::test::run_all(filter);
  BNShutdown();
  return rc;
}
