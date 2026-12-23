# Security & Design Audit Summary

This document summarizes the key architectural decisions, honest limits, and verified properties of `lua-protect`.

## Core Properties

- **VM hardening**: per-build opcode shuffle, position-rotated IDs, fused superinstructions, live decoys, and scattered-key dispatch — a balanced comparison tree in the `balanced` preset, threaded-code handler functions tail-calling the next fetch in `max` (`--dispatch ret`), so maximum builds carry no central switch to pattern-match.
- **Windowed payload**: chained frame encoding keeps at most 2 plaintext frames in memory at once.
- **Native module**: keeps the master secret out of the Lua file, verifies Ed25519 leases, and folds tamper verdicts into key material (`g_tamper == 0` on clean hosts).
- **Dialect coverage**: `lua51` (LuaJIT, full stack), `lua52`, `lua53`, `luau`, and `cfxlua` (Lua 5.4, full `<const>`/`<close>` semantics).

## Known Limits

- Pure-Lua builds without `--native-lib` carry their own decoder key; a hostile host can run the decoder directly.
- Non-LuaJIT dialects do not support `native_*`, `online-payload`, `payload_stages > 1`, `selective`, or `dynamic_compiler`.
- VM execution on tight loops is hundreds of times slower than native LuaJIT; use `--preset fast` or `--vm selective` for hot code.
- `libs.antidebug` targets Windows x64 only.
