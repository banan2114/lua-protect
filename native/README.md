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
```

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
