# Native Module Guide

The native module (`native/ox.c`) is an optional C module built per
project so the payload decryption key never ships inside the Lua
artifact. It needs `--dialect lua51` (LuaJIT FFI hosts only). Building it
is covered in [`getting-started.md`](getting-started.md) step 3 and
[`../native/README.md`](../native/README.md); this page is the flag
reference.

## The minimal set

```sh
luajit tools/luaprotect.lua app.lua -o dist/app.lua --preset max \
  --native-lib native/libox.so --native-guard --native-sealed
```

- `--native-lib PATH` — link the artifact against the built module
  (`native/libox.so` on Linux, `libox.dylib` on macOS, `native\ox.dll`
  on Windows).
- `--native-guard` — tracer, DR-register, hook and code-integrity checks
  inside the module.
- `--native-sealed` — seal `.text`/`.rodata`/`.data` (ELF segments,
  Mach-O segments, or PE sections on Windows) at build time. Sealing a
  linked file is a moving target: the builder compiles the module as
  part of the build, so `--native-sealed` needs `--native-cc "your
  rebuild command"` (for example `make native-force`, or
  `native\build-windows.bat` / `sh native/build-windows.sh`). It compiles
  twice — once to seal, once to embed the seal — and a missing
  `ox_secret.h` is generated from `--native-secret` first.
- `--native-embed` — pack the compiled module into the single Lua output
  file. Without it the `.so`/`.dll` must sit next to the artifact at run
  time.
- `--native-embed-sign` — authenticate the embedded blob with Ed25519 (needs
  `--native-embed`; refused without it). The signature covers the **packed**
  blob together with the base64 alphabet and the exact packed length that
  decide what it decodes to, so the loader verifies it *before* the LZSS
  reader touches the blob: a flipped byte anywhere in the blob is refused as
  `native module signature mismatch`, whatever it would have decoded to, and
  the module bytes are covered transitively. Damage that keeps the text
  well-formed is caught by the signature, not by the decoder; a blob cut short
  in a way that no longer parses as a Lua literal fails to load at all. The
  verifier is inlined (sha256/ed25519), so the artifact carries no dependency
  on the module for it.
- `--native-secret PATH` — explicit secret key file, or `auto` to
  generate one. (The key is generated once per project, not per build.)

## Advanced flags

- `--native-mut` — per-build tamper-fold multipliers (`native/ox_mut.h`).
- `--native-runtime` — embed the VM interpreter inside the native module.
- `--native-payload` — embed the payload inside the native module.
- `--native-num` — execute proven numeric loop regions in C. See
  [`native-num.md`](native-num.md).
- `--native-hide-offsets` — encrypt the module offsets the loader uses,
  so a static scan finds neither the blob layout nor the module path.

`--native-bundle` and `--native-loader` are mutually exclusive with
`--native-embed`; the builder refuses the combination instead of building
something that cannot load.

## Notes

- **One secret per project.** The module is compiled from
  `native/secret.key`. When an activation server is involved, its
  `secret.key` is the same 32 bytes — copied as a file, never re-generated
  independently. Generation is deterministic: the same secret always
  produces the same `ox_secret.h`. See [`server.md`](server.md).
- **Cross-OS builds.** A module built for one OS does not load on another.
  A Linux/macOS build machine can still produce the Windows DLL with
  MinGW (`sh native/build-windows.sh`, see
  [`../native/README.md`](../native/README.md)). The builder warns rather
  than refuses when the target module cannot load locally; a module that
  loads but answers the gate wrong still refuses activation.
- Flags require LuaJIT hosts: `--dialect lua51` only.
