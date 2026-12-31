# Native Module (`native/ox.c`)

Optional C hardening module built per project so the payload decryption key never ships inside the Lua artifact.

## Build

Linux / macOS:

```sh
make native-secret   # generate native/secret.key
make native          # build native/libox.so (or .dylib on macOS) for LuaJIT FFI
make native-lua      # build native/ox.so (luaopen_ox) for Lua 5.2/5.3/5.4 (set LUA_INC)
                       # note: the builder refuses --native-lib on every non-lua51
                       # dialect (the emitted native path is FFI-only), so the
                       # adapter is not wired to artifacts today
make native-force    # rebuild without regenerating secret.key
make native-lua-named  # adapter built against native/ox_names.h: the Lua fields
                       # become lp<hex> aliases too (draw the header first,
                       # `luajit tools/native.lua names`)
```

`make native` and `make native-named` build the *shipped* module: the test
entry points (`ox_test_*`, `ox_selftest_*`, `ox_lease_lapsed_plain`) are
compiled out unless `OX_TEST=1` (`make native OX_TEST=1` for a module you
poke at by hand), and the builder refuses a `--native-cc` that carries
`-DOX_TEST`. `OX_NAMES=1` on the Windows scripts and `make native-named`
compile the per-build export-name map in (`native/ox_names.h`); both are
described in [`../docs/native-module.md`](../docs/native-module.md).

Windows: run `native\build-windows.bat` (finds Visual Studio or MinGW by
itself; builds `native\ox.dll`).

Cross-build (Windows DLL from Linux/macOS, no Windows machine needed):

```sh
sudo apt install gcc-mingw-w64-x86-64    # Debian/Ubuntu; brew install mingw-w64 on macOS
sh native/build-windows.sh               # builds native/ox.dll with MinGW-w64
```

`build-windows.sh` mirrors the .bat: it generates `secret.key` when
missing, regenerates `ox_secret.h` from it, and compile+strips with the
same flags. When the builder runs the compile itself (`--native-cc`), it
also writes a missing `ox_secret.h` from `--native-secret` first, so a
bare compiler invocation works too.

The secret is one file per project: `native/secret.key` is the module's
key, and an activation server's `secret.key` must be the same 32 bytes
(copied, not re-generated). Generation is deterministic, so regenerating
the header from the same secret cannot drift.

## Capabilities

- **Key derivation**: keeps the master secret inside the binary.
- **Guards (`--native-guard`)**: tracer detection (`ptrace`/`PT_DENY_ATTACH`/sysctl), DR registers, prologue hooks, module integrity.
- **Sealing (`--native-sealed`)**: digests `.text`/`.rodata`/`.data` (or Mach-O segments on macOS, PE sections on Windows).
- **Activation & online payload**: Ed25519 lease verification and `LPP1` payload mounting.
- **Per-build mutation (`--native-mut`)**: custom `ox_mut.h` tamper-fold multipliers included before stock fallbacks.

See [`../docs/native-module.md`](../docs/native-module.md) for flags and [`../docs/getting-started.md`](../docs/getting-started.md) for the full build walkthrough.
