# PowerPC decoder tables

Vendored from [Vector35 binaryninja-api](https://github.com/Vector35/binaryninja-api/tree/c80c24039896692425713e0b08c0f4b6a9e8f142/arch/powerpc/decode).

Local fixes in `operands.c` and `mnemonic.c`:
- `ps_cmpo0`/`ps_cmpo1`/`ps_cmpu0`/`ps_cmpu1`: emit explicit `crfD` (`PushCRFD`) matching IBM 750CL syntax.
- `psq_lx`/`psq_stx`: use `PushRAor0` so `rA == 0` decodes as literal `0`.
- `bcl 20, 31` / 750CL `y`-bit branch hints, `tlbie`, `eciwx`/`ecowx`, and `lswi`: match 750CL PEM32 operand/mnemonic rules.
