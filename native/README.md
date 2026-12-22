# Native Module (`native/ox.c`)

Optional C hardening module built per project so the payload decryption key never ships inside the Lua artifact.

## Build

```sh
make native-secret   # generate native/secret.key
make native          # build native/libox.so (or .dylib on macOS) for LuaJIT FFI
make native-lua      # build native/ox.so (luaopen_ox) for Lua 5.2/5.3/5.4 (set LUA_INC)
make native-force    # rebuild without regenerating secret.key
```

On Windows, run `native\build-windows.bat`.

## Capabilities

- **Key derivation**: keeps the master secret inside the binary.
- **Guards (`--native-guard`)**: tracer detection (`ptrace`/`PT_DENY_ATTACH`/sysctl), DR registers, prologue hooks, module integrity.
- **Sealing (`--native-sealed`)**: digests `.text`/`.rodata`/`.data` (or Mach-O segments on macOS).
- **Activation & online payload**: Ed25519 lease verification and `LPP1` payload mounting.
- **Per-build mutation (`--native-mut`)**: custom `ox_mut.h` tamper-fold multipliers included before stock fallbacks.

See [`../docs/native-module.md`](../docs/native-module.md) for full details.
