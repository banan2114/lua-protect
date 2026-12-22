# Lazy Runtime

VM builds hide the interpreter inside an encrypted runtime chunk decoded at load time.

- **Sliced runtime** (`lua51` default): splits the runtime into encoded blocks decoded on demand.
- **Pure-Lua dialects** (`lua52`, `lua53`, `luau`, `cfxlua`): sliced runtime is disabled so the loader works without LuaJIT-specific `loadstring`/FFI assumptions.
- Instructions are decoded lazily through a small frame window (at most 2 plaintext frames live at once).
