# Lua VM (`tools/luavm`)

Custom register/stack bytecode VM compiler and emitter supporting five Lua dialects. Dialect auto-detection (`tools/dialect.lua`) lives in the builder: `protect()`/the CLI default to `auto` and resolve one dialect for both compile and emit; `vm.compile` itself takes an explicit dialect (or the `lua51` default).

## Supported Dialects

- **`lua51`** (default): LuaJIT / Lua 5.1, full feature set including FFI, native module, online payload, nested stages, selective VM, and dynamic compiler.
- **`lua52`**: Lua 5.2 (`goto`/labels, arithmetic decoders, `unpack`/`getfenv`/`setfenv` shims, `coroutine.running()` ismain handling, sliced runtime off).
- **`lua53`**: `lua52` + native bitwise operators (`& | ~ << >>`), `//` (`IDIV`), `0b...` literals (decimalized at build time), tag-7 integer/float preservation.
- **`luau`**: Luau (type erasure, string interpolation, `continue`, `if`-expressions, compound assignments, `0b...`, `bit32` shims).
- **`cfxlua`**: `lua53` + full Lua 5.4 `<const>`/`<close>` semantics (compile-time const check, declaration closability check, reverse-order closing on block exit/`return`/`break`/`continue`/`goto`/error unwind/`TAILCALL`) + backtick joaat hashes.

## Payload Framing Defaults

- `payload_frames`: default 1
- `payload_frame_bytes`: default 16384

## Key Files

- `tools/luavm/compiler.lua` — lexer, parser, and bytecode compiler.
- `tools/luavm.lua` — emitter, opcode shuffle, frame encoder, and runtime generator.
- `tools/luavm/superops.lua` — fused superinstructions.
- `tools/luavm/numeric.lua` — numeric loop region extractor.
