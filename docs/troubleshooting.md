# Troubleshooting

Common build and runtime errors:

- **`damaged payload` / `bad payload`**: Artifact was modified, run with a mismatched `native/libox.so` secret, or loaded with a gated native module without a valid lease. Rebuild with `make native-force` if you removed an activation header.
- **`unsupported platform`**: `libs.antidebug` was invoked off Windows x64. This is expected on Linux/macOS.
- **`dialect ... rejects ...`**: Non-LuaJIT dialects (`lua52`, `lua53`, `luau`, `cfxlua`) only support pure-Lua VM builds; remove `native_*`, `online-payload`, `payload_stages > 1`, `selective`, or `dynamic_compiler`.
- **`attempt to assign to const variable`**: In `--dialect cfxlua`, `<const>` and `<close>` locals cannot be reassigned (Lua 5.4 semantics).
- **`variable '...' got a non-closable value`**: In `--dialect cfxlua`, a `<close>` local received a non-`nil` value whose metatable has no `__close` field.
- **`unknown dialect`**: Valid values are `lua51`, `lua52`, `lua53`, `luau`, `cfxlua`.
