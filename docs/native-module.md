# Native Module Guide

See [`../native/README.md`](../native/README.md) for building `native/libox.so` / `ox.dll`.

## Common Flags

- `--native-lib PATH`: link artifact against the built native module.
- `--native-secret PATH`: explicit secret key file (or `auto` to generate).
- `--native-guard`: enable tracer, DR-register, hook, and code-integrity checks.
- `--native-embed`: bundle the native binary into a single Lua output file.
- `--native-sealed`: seal `.text`/`.rodata`/`.data` (ELF segments, Mach-O segments, or PE sections on Windows) at build time.
- `--native-mut`: per-build tamper-fold multipliers (`native/ox_mut.h`).
- `--native-runtime`: embed the VM interpreter inside the native module.
- `--native-payload`: embed the payload inside the native module.
- `--native-num`: execute proven numeric loop regions in C.

Native flags require `--dialect lua51` (LuaJIT FFI).
