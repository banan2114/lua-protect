# Lazy Runtime

VM builds hide the interpreter inside an encrypted runtime chunk decoded at load time.

- **Sliced runtime** (`lua51` default): splits the runtime into encoded blocks decoded on demand.
- **Pure-Lua dialects** (`lua52`, `lua53`, `luau`, `cfxlua`): sliced runtime is disabled so the loader works without LuaJIT-specific `loadstring`/FFI assumptions.
- Instructions are decoded lazily through a small frame window (at most 2 plaintext frames live at once).
## Lazy decryption (secure tier, phase 3a)

The secure tier (`--preset max`, `--secure-online`, `--pure-online`) additionally ships its constants un-decoded and keys each prototype with a mix folded from its own constants; see `docs/api.md`, "Lazy decryption". A static read of the artifact finds masked markers and aliased fields, never plaintext number or wide-integer constants; a prototype opens when the program first calls it (non-native), or through the ordered `ox_step` walk (native, constants still lazy).
