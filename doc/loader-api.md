# Loader metadata and container formats

The plugin registers `BinaryViewType`s for `GC/Wii DOL`, `GC/Wii REL`, `Wii RSO`, `GC/Wii Apploader`, `GC/Wii Bundle` (`GCWIIEXE`), and `GC/Wii DSP Microcode` (`GCDSP`), plus `ELF` platform recognizers and finalizers for GameCube/Wii ELFs (`gamecube`/`wii`) and Wii Starlet IOS ELFs (`wii-starlet`).

## View metadata

Loaders, workflows, and external tooling read and write view metadata under the `wii.*` namespace:

| Key | Type | Meaning |
| --- | --- | --- |
| `wii.platform` | `string` | Active PPC platform (`"gamecube"` or `"wii"`). |
| `wii.entry` | `uint64` | Entry point virtual address (DOL `__start`, REL `_prolog`, RSO `_prolog`, or Apploader entry point). |
| `wii.sda_base` | `uint64` | Small Data Area base (`_SDA_BASE_`), seeded into `r13` by the MWCC calling convention for constant pointer folding. |
| `wii.sda2_base` | `uint64` | Small Data Area 2 base (`_SDA2_BASE_`), seeded into `r2` by the MWCC calling convention. |
| `wii.gqr.0`–`wii.gqr.7` | `uint64` | 32-bit GQR configuration registers discovered from `OSInitFastCast` (or supplied by a loader), used for quantized paired-single load/store scaling and `GqrConstantRenderer`. |
| `wii.dsp_ucodes` | `array<uint64>` | Virtual addresses of candidate Macronix DSP microcode blobs detected inside loaded data sections. |
| `wii.dsp_entry` | `uint64` | Byte virtual address of the DSP microcode entry point (`entry_word << 1`). |

## `GCWIIEXE` container format

Multi-module GameCube/Wii bundles (main DOL + `.rel`/`.rso`/`.sel` modules + optional symbol maps) use a big-endian binary format recognized by the `GC/Wii Bundle` view.

Header (32 bytes at offset `0x00`):

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0x00` | 8 | `magic` | `"GCWIIEXE"` |
| `0x08` | 4 | `version` | `1` |
| `0x0C` | 4 | `flags` | Bit 0: `1` = Wii, `0` = GameCube |
| `0x10` | 4 | `num_modules` | Number of module entries (`1..4096`) |
| `0x14` | 4 | `num_symbols` | Number of symbol entries |
| `0x18` | 4 | `strtab_off` | File offset of NUL-terminated string table |
| `0x1C` | 4 | `strtab_size` | Byte size of string table |

Module entry (24 bytes each starting at `0x20`):

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0x00` | 4 | `kind` | `1` = DOL, `2` = REL, `3` = RSO, `4` = SEL, `5` = Apploader |
| `0x04` | 4 | `name_off` | Offset in string table |
| `0x08` | 4 | `payload_off` | File offset of raw module payload |
| `0x0C` | 4 | `payload_size` | Byte length of payload |
| `0x10` | 4 | `base_addr` | Load address override (`0` = auto-place within ±32 MiB REL24 reach) |
| `0x14` | 4 | `module_id` | REL module ID override (`0` = use REL header ID) |

Symbol entry (16 bytes each immediately following the module table):

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0x00` | 4 | `addr` | Symbol virtual address |
| `0x04` | 4 | `size` | Symbol byte size (`0` if unknown) |
| `0x08` | 4 | `name_off` | Offset in string table |
| `0x0C` | 4 | `kind` | `0` = function, `1` = data, `2` = label |

## `GCDSP` container format

Standalone Macronix DSP microprograms use a 32-byte big-endian header recognized by the `GC/Wii DSP Microcode` view:

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0x00` | 8 | `magic` | `"GCDSP\0\0\0"` |
| `0x08` | 4 | `version` | `1` |
| `0x0C` | 4 | `flags` | Bit 0: `1` = Wii, `0` = GameCube |
| `0x10` | 4 | `iram_size` | IRAM byte length (even, `2..0x2000`, `iram_load_word * 2 + iram_size <= 0x2000`) |
| `0x14` | 4 | `dram_size` | Optional DRAM byte length (even, `0..0x2000`) |
| `0x18` | 4 | `iram_load_word` | 16-bit IRAM word load address (`< 0x1000`, mapped at `iram_load_word << 1`) |
| `0x1C` | 4 | `entry_word` | 16-bit IRAM word entry address (`iram_load_word <= entry_word < iram_load_word + iram_size / 2`, entry at `entry_word << 1`) |

IRAM bytes begin at offset `0x20`, followed immediately by `dram_size` DRAM bytes mapped at `0x100000`.
