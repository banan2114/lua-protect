# Roadmap

## Completed

- Custom Lua 5.1 bytecode VM with shuffled opcodes, position-rotated IDs, fused superinstructions, live decoys, and scattered-key dispatch (comparison tree in `balanced`, threaded-code handlers in `max`).
- Windowed frame payload encoding, masked string constants, and multi-stage nested loaders (`--payload-stages`).
- Optional native C module (`native/ox.c`): Ed25519 lease verification, HWID binding, sealed `.text`/`.rodata`/`.data`, anti-debug and anti-reader sensors.
- Online payload delivery and reference activation server (`tools/server.lua`).
- Selective / except VM mode (`--vm selective|except`).
- Dialects: `lua51` (LuaJIT), `lua52`, `lua53`, `luau` (Roblox), and `cfxlua` (Lua 5.4 / FiveM FXServer, full `<const>`/`<close>` semantics, `0b...` decimalization).
- Static GitHub Pages site (`site/index.html`) with interactive CLI builder.

## Open / Future Ideas

- Add `concurrency` group to `.github/workflows/ci.yml` to avoid queuing duplicate macOS jobs on `push` + `pull_request`.
- Optional live Lua 5.2 / 5.3 CI binaries for dedicated dialect test suites.
- Optional pure-Lua online payload / licensing path for non-LuaJIT dialects (`luau`, `lua52`, `lua53`, `cfxlua`).
- Ongoing fuzzing and red-team passes against `max` builds.
