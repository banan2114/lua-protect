# Troubleshooting

Common build and runtime errors:

- **`damaged payload` / `bad payload`**: Artifact was modified, run with a mismatched `native/libox.so` secret, or loaded with a gated native module without a valid lease. Rebuild with `make native-force` if you removed an activation header.
- **`unsupported platform`**: `libs.antidebug` was invoked off Windows x64. This is expected on Linux/macOS.
- **`dialect ... rejects ...`**: Non-LuaJIT dialects (`lua52`, `lua53`, `luau`, `cfxlua`) only support pure-Lua VM builds; remove `native_*`, `payload_stages > 1`, `selective`, or `dynamic_compiler`. `--online-payload` is the exception: on a dialect host it runs in pure Lua, but then it needs `--activate-sign-key` (the lease signature is verified against the issuer public key; there is no module secret for the HMAC).
- **`attempt to assign to const variable`**: In `--dialect cfxlua`, `<const>` and `<close>` locals cannot be reassigned (Lua 5.4 semantics).
- **`variable '...' got a non-closable value`**: In `--dialect cfxlua`, a `<close>` local received a non-`nil` value whose metatable has no `__close` field.
- **`unknown dialect`**: Valid values are `auto`, `lua51`, `lua52`, `lua53`, `luau`, `cfxlua`. Omitting `--dialect` (or passing `auto`) detects obvious dialect signs from the source and falls back to `lua51`; pin the dialect explicitly if the automatic choice surprises you (`info.dialect_reason` and the CLI summary name the sign that matched).
- **`dialect auto-detected as ...`**: Informational warning printed when detection picked a non-`lua51` dialect. Pass that `--dialect` value to pin it, or `--dialect lua51` to override.
