# GameCube / Wii Platform for Binary Ninja

Native Nintendo GameCube and Wii support for Binary Ninja: Gekko/Broadway PowerPC (`ppc-gekko`), Macronix 16-bit DSP (`gc-dsp`), and Wii Starlet ARM926EJ-S (`wii-starlet`), plus direct executable and microcode loaders.

| Target | Platform(s) | Support |
| --- | --- | --- |
| Gekko / Broadway | `gamecube`, `wii` | Self-contained 750CXe/750CL PPC32 (`ppc-gekko`) with all 37 Paired Singles and `dcbz_l`, MWCC EABI (`r2`/`r13` SDA, `gqr0`–`gqr7`), CodeWarrior demangler, Flipper/Hollywood MMIO & SDK types, `extabindex`/GQR/`_savegpr`/switch/GX/IOS workflows. |
| Macronix DSP | `gc-dsp` | Self-contained 16-bit Harvard DSP (`gc-dsp`), parallel main + extension opcodes, circular addressing, hardware `LOOP`/`BLOOP` lowering, and IFX/IROM/DROM layout. |
| Wii Starlet | `wii-starlet`, `wii-starlet-thumb` | Big-endian ARM926EJ-S (`wii-starlet-arm`/`wii-starlet-thumb`), IOS `0xE6000010` syscall lifting, Hollywood physical MMIO, and IOS ELF recognition. |

Sources live under [src](src), with headless tests in [test](test).

## Build and install

Requires CMake 3.20+, Ninja, a C++20 compiler, and Binary Ninja with its matching `binaryninja-api` checkout (tested with 6.0.10905):

```sh
git clone https://github.com/Vector35/binaryninja-api.git ../binaryninja-api
git -C ../binaryninja-api checkout 775c3b5eed8598217b20e1087afe7aa092a9b4b1
git -C ../binaryninja-api submodule update --init vendor/fmt

cmake -G Ninja -B build-release -DCMAKE_BUILD_TYPE=Release \
  -DBN_API_PATH=../binaryninja-api -DBN_INSTALL_DIR=/path/to/binaryninja
cmake --build build-release --parallel
ctest --test-dir build-release --output-on-failure
cmake --install build-release
```

Set `BN_USER_PLUGINS_DIR` at configure time to choose an install directory, or `-DWII_SANITIZE=ON` for ASan/UBSan test builds. `ppc-gekko` and `gc-dsp` are self-contained; `wii-starlet` requires the stock `arch_armv7` plugin.

## Loading

`.dol`, `.rel` (raw or Yaz0-compressed), `.rso`, `apploader.img`, `.gcdsp`, `.gcwii`, and GameCube/Wii/IOS ELFs open directly in Binary Ninja. Disc extraction (ISO/GCM/RVZ/WIA/WBFS/CISO/GCZ/NKit/TGC/WAD), archive unpacking, and bundle prep live in [binja_gameroms_plugin](https://github.com/redthing1/binja_gameroms_plugin); view metadata and container formats are documented in [doc/loader-api.md](doc/loader-api.md).

## References

- [binaryninja-api](https://github.com/Vector35/binaryninja-api)
- [Dolphin](https://github.com/dolphin-emu/dolphin)
- [decomp-toolkit](https://github.com/encounter/decomp-toolkit)
- [WiiBrew](https://wiibrew.org/) and [YAGCD](https://www.gc-forever.com/yagcd/)
- [devkitPro / libogc](https://github.com/devkitPro/libogc)
