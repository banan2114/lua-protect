# Roadmap

## Completed

- Custom Lua 5.1 bytecode VM with shuffled opcodes, position-rotated IDs, fused superinstructions, live decoys, and a per-build dispatcher family (scattered-key comparison tree / threaded handler table / flat chain; `max` picks from the build seed, `balanced` pins the tree).
- Windowed frame payload encoding, masked string constants, and multi-stage nested loaders (`--payload-stages`).
- Optional native C module (`native/ox.c`): Ed25519 lease verification, HWID binding, sealed `.text`/`.rodata`/`.data`, anti-debug and anti-reader sensors, key-perturbing sensor folds, and tamper telemetry (`LPREP1` reports, server-side aggregation and build revocation).
- Online payload delivery and reference activation server (`tools/server.lua`), including the pure-Lua online payload for dialect hosts (`--dialect luau|lua52|lua53|cfxlua --online-payload` without `--native-lib`: the lease signature is verified in pure Lua against the issuer key, and the cached lease+blob is re-verified on every offline start).
- Selective / except VM mode (`--vm selective|except`).
- Dialects: `lua51` (LuaJIT), `lua52`, `lua53`, `luau` (Roblox), and `cfxlua` (Lua 5.4 / FiveM FXServer, full `<const>`/`<close>` semantics, `0b...` decimalization), with live Lua 5.2.4/5.3.6 interpreters built in CI and per-dialect differential suites.
- Anti-automation decoy layers (`--ai-decoys`, `--live-decoys`, `--ai-game`, `--ai-vm`, `--ai-flood`, `--provenance`, and `--honeypot` canary tags the activation server logs and refuses).
- Static GitHub Pages site (`site/`) documenting every topic in `docs/`, with an interactive CLI builder.
- Per-ref concurrency group in `ci.yml`: a fresh push supersedes the queued PR run instead of duplicating it.
- Performance gate (`tools/perf.lua`, run in CI): VM speed ratio and artifact size budgeted for both `balanced` and `max`+table (threaded handler-table dispatch).
- Per-function VM tiers (`--@vm(secure|fast|none)`, phase 2a): attach a tier to one function definition at a time — `secure` (max-equivalent per-proto knobs: block shuffle forced on, build-global fusion catalogue as drawn), `fast` (fusion ON, block shuffle OFF for the proto), `none` (the function is lifted out of the VM with the `--vm except` splice; the rest of the chunk is still virtualized). Nested definitions inherit the parent tier and may switch back and forth. META, the dispatch family and decoy synthesis remain build-global, and attribute-free builds are byte-identical to the previous builder (sha256-verified).
- VM TRANSFORM (phase 2b): the `--@vm(none)` half is no longer near-plain source — the plain-half build forces the four source-level passes (`cff`, `opaque_predicates`, `proxify`, `split_strings`) on when the option is unset, as the compensating protection for host-speed execution. An explicit `--no-cff` (and friends) is respected; the forcing is scoped to the none splice, and attribute-free and `--vm except`/`selective` builds are byte-identical. None-tier corpus tests run the CFF-sensitive shapes (nested loops, break, return-from-inside-loop, early returns, varargs, closures, tail calls, method/dotted defs) across presets and seeds.

## Open / Future Ideas

- Fix the macOS CI native build: the `libox` compile step fails on the macOS runner, leaving the native suite at 24/94 there while Linux and Windows are green.
- Ongoing fuzzing and red-team passes against `max` builds.
