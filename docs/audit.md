# Security & Design Audit Summary

This document summarizes the key architectural decisions, honest limits, and verified properties of `lua-protect`.

## Core Properties

- **VM hardening**: per-build opcode shuffle, position-rotated IDs, fused superinstructions, live decoys, and a per-build dispatcher family (phase 1d): the seed picks (in `max`) between a scattered-key comparison tree, a threaded handler table (`--dispatch table`) and a flat chain (`--dispatch chain`), so no max build's shape is its preset's shape; `balanced` pins the tree, so balanced builds stay byte-identical to the pre-1d ones.
- **Windowed payload**: chained frame encoding keeps at most 2 plaintext frames in memory at once.
- **Native module**: keeps the master secret out of the Lua file, verifies Ed25519 leases, and folds tamper verdicts into key material (`g_tamper == 0` on clean hosts).
- **Dialect coverage**: `lua51` (LuaJIT, full stack), `lua52`, `lua53`, `luau`, and `cfxlua` (Lua 5.4, full `<const>`/`<close>` semantics).

## Known Limits

- Pure-Lua builds without `--native-lib` carry their own decoder key; a hostile host can run the decoder directly.
- Non-LuaJIT dialects run the pure-Lua VM: `native_*`, `payload_stages > 1`, `selective` (`--vm selective`/`except`), `--vm off`, and `dynamic_compiler` are refused at build time. `online-payload` is not in that list — without a module the artifact fetches, verifies and mounts the blob itself, which requires `--activate-sign-key` (see [`activation.md`](activation.md), "Pure-Lua online delivery").
- VM execution on tight loops is hundreds of times slower than native LuaJIT; use `--preset fast` or `--vm selective` for hot code.
- `libs.antidebug` targets Windows x64 only.
