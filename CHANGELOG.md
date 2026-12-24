# Changelog

All notable changes to `lua-protect` are summarized here.

## Unreleased

- **Sealed + embedded modules now embed the sealed bytes (PR #138)**: `--native-sealed` ran after `--native-embed` had captured the module, so the shipped copy was compiled against a stale `ox_text.h` from an earlier build (its digests described that build's module) and refused itself at startup with "damaged payload" for any key — while the sealed file left on disk was fine. The seal now runs (as `run_pending_seal`) before both embed captures — deferred, after the runtime rebuild, and plain — and once more at the old place for non-embed builds. Regression test replays the reported combination twice in one directory (the second build inherits the first's seal header) and checks the artifact answers `ok` to the right key and `invalid key` to a wrong one.
- **PE seal: export-directory stamp blanked too (PR #137)**: GNU ld also stamps the export directory's `TimeDateStamp` (inside `.edata`) with the link time — the next two-link failure after the debug stamps, at file offset `0xb404` in a MinGW build. `pe_data_zero_ranges` now returns that range (and no longer requires a debug directory to exist), and `ox_data_seal_check` collects it identically. Verified against a real MinGW `ox.dll`: exactly one range, `0xb404 +4`; import descriptors there carry zero timestamps.
- **Secret header is deterministic, so a regenerated header cannot move the seal (PR #136)**: `native/build-windows.bat` regenerates `ox_secret.h` on every run, and the secret shares (ROT/MUL/A/B/C) were drawn fresh each call — so the seal's two links compiled different inlined constants in `ox_secret_init` and the text digest moved between them ("executable segment byte 7536", its first byte, confirmed against a real MinGW `ox.dll`). The share pad and the consts salt are now keystreams mixed from the secret itself (`seal_mask_bytes` domains `OXSH`..`OXSJ`, `OXCS`); regeneration is byte-identical, and a foreign secret still unmasks nothing. The two tests that asserted per-call randomness now assert determinism.
- **PE seal: linker stamps blanked like the Mach-O UUID (PR #135)**: a MinGW PE link stamps the debug directory per link (entry `TimeDateStamp`, CodeView RSDS GUID), so the two seal passes seconds apart hashed differently and the build refused its own module. The data digest now zeroes those ranges on both sides (`pe_data_zero_ranges` in `tools/native.lua`, mirrored in `ox_data_seal_check`), and a genuine second-link mismatch names the first differing byte instead of just "non-deterministic build?".
- **`--native-sealed` now seals PE modules (PR #134)**: the seal walker only understood ELF64 and Mach-O 64, so a Windows build failed with "no executable segment this builder can read" after compiling the module twice. `tools/native.lua` now parses PE sections with the same selection the runtime makes (first executable section, every non-executable section with file bytes), and `ox.c` gained the PE twin of the data seal check (previously a stub returning ok) — slot offsets translate RVA→raw through the section table. Synthetic-PE unit test in `tests/native.lua`; the Windows runtime path itself is exercised by building with `native\build-windows.bat` as the `--native-cc` command.
- **Site builder: the bind toggle says what it binds to (PR #133)**: `--bind-auto` gates the payload on the non-standard globals the script dereferences (scanned from the source), so a standard-library-only script has nothing to bind and the build refuses with a pointer to `--bind-roots`/`--bind-probe`. The builder label ("Bind to the host globals your script uses") and the host-binding docs now say exactly that; the old "probes the build host" wording was wrong.
- **Site builder: a sealed build carries its rebuild command (PR #132)**: the "Tamper-seal the native binary" toggle now emits `--native-sealed --native-cc "make native"` — sealing digests a linked module, so the builder recompiles it (twice) and a sealed build without `--native-cc` is refused. The native-module docs page says the same, with `native\build-windows.bat` as the Windows rebuild command.
- **Site command builder: human-readable options, Online + Anti-AI groups (PR #131)**: builder toggles now carry plain-language names ("Disguise the output as ordinary Lua code" instead of a bare `--stego shape`, with the actual flag kept as a dim tag), and two new groups join the presets: online delivery (`--online-payload --activate-sign-key`) and anti-AI decoys (`--ai-game`, `--ai-vm`, `--honeypot`, `--provenance`). The flag counts quoted in README/site docs were re-verified against the `--help all` list (116 flags).

## 0.5.0 — 2026-12-23

- **Pure-Lua online payload for dialect hosts (PR #129)**: `--online-payload` now works on `--dialect luau|lua52|lua53|cfxlua` builds without `--native-lib`. The artifact fetches the lease+blob from the activation endpoint, verifies the Ed25519ph lease signature in pure Lua against the issuer public key (the SHA-512/Ed25519 verify bodies ride along as artifact text with arithmetic bit primitives, so no `bit`/`bit32` is assumed), parses the LPP1 blob itself and slices frames from it. `--activate-sign-key` is required on this path (an unsigned lease is refused — there is no HMAC secret to check); the cache is the usual lease+blob pair, re-verified on every offline start, with no sealed run budget. Covered by `tests/online-pure.lua` (serve / offline-cached / deny / forged / bad-signature / unsigned per dialect, plus `max`+ret).
- **Live Lua 5.2/5.3 binaries in CI (PR #129)**: the Linux job builds Lua 5.2.4 and 5.3.6 from the official lua.org releases as hard steps (same contract as the Luau/Lua 5.4 steps — a failed fetch fails the job) and exports `LUA52_BIN`/`LUA53_BIN`; new `tests/lua52.lua`/`tests/lua53.lua` differential suites run originals and artifacts under both.
- **Fixed: dialect builds no longer embed the dynamic compiler by default (PR #129)**: an unspecified `dynamic_compiler` on a `luau`/`lua52`/`lua53`/`cfxlua` build leaked through as the emitter's default-on, so whether the artifact's `load` worked hinged on the host interpreter build's `loadstring` compat macro (the stock lua.org 5.2.4 generic build enables it; mirror builds do not). Explicit `dynamic_compiler = true` was already rejected on dialect hosts; unspecified now deterministically means off, and `load`/`loadstring`/`loadfile` in dialect artifacts answer `nil, "dynamic compilation disabled"`.
- **Site documentation completed (PR #129)**: `site/docs.html` now covers every topic in `docs/` — anti-AI layers, anti-reader sensors, cover module, host binding, lazy runtime, native numeric regions, oracle, key-perturbing sensors, output shape, static signatures, tamper telemetry and selective VM each got a page (new Anti-Analysis nav group), and the activation/limits pages now describe the pure-Lua online payload on dialect hosts.
- **Perf gate covers `max`+ret (PR #130)**: `tools/perf.lua` now budgets the `max` preset's threaded-code dispatch (VM ratio and artifact size) next to `balanced`, so a dispatch regression in the protection-first preset fails CI instead of shipping silently. `roadmap.md` refreshed: shipped items moved to Completed, the macOS native CI failure noted as open.
- **Presets pin the dispatch mode**: `balanced` ships the comparison tree (`dispatch = "tree"`), `max` ships threaded-code dispatch (`dispatch = "ret"` — per-slot handler functions tail-calling the fetch step, no central switch to pattern-match). Max is the protection-first preset and accepts the speed cost on call-heavy code; an explicit `--dispatch` still wins over the preset. The example `dist/app.max.lua` was rebuilt accordingly.

## 0.4.0 — 2026-12-23

- **Dialect autodetection (`--dialect auto`, PR #118–#119)**:
  - The dialect is detected by default from obvious signs in the source (Luau types/interpolation/`continue`, CfxLua `<const>`/backtick hashes, Lua 5.3 `//`/`0b...`, `\u{...}` escapes), file names (`*.luau`, `fxmanifest.lua`), or unmistakable host APIs. Anything ambiguous stays `lua51`, an explicit `--dialect` always wins, and `info.dialect_reason` reports a detection.
- **Native module for Lua 5.2/5.3/5.4 (PR #116–#118)**:
  - `native/ox_lua.c` is a Lua C API adapter (`luaopen_ox`, `ox_open()`): `--native-lib` now works for `lua52`/`lua53`/`cfxlua` builds through a loader shim. Luau still cannot use `native_lib`.
- **Anti-automatic-reader hardening (PR #120–#123)**, all opt-in and byte-identical when off:
  - Live decoy prototypes run once after the chunk in `max` builds, dead-code themes rotate per build, and `--provenance` prepends a printable ownership line with its build record.
  - `--ai-game` prepends a never-called attract-mode game decoy module.
  - Dynamic decoys are shaped by the built artifact's own runtime names (not the source), with an `audit` paperwork kind, `--ai-flood` parser load (0..20000), and `--ai-decoys` up to 128.
  - `--honeypot` plants a per-build break-glass canary tag in the decoy paperwork and reports it as `info.honeypot_tag`. The activation server recognises registered canary tags (`ACTIVATION_HONEYPOT_TAGS`), logs the hit in its store and refuses it exactly like a denied machine — no lease, no queue entry, no oracle. The server's Python test suite now runs in CI.
  - `--ai-vm` prepends a never-called decoy bytecode VM module (own opcode table, generated program) that tests execute to prove it really interprets.
- **RET/threaded-code dispatch (`--dispatch ret`, PR #124)**:
  - Per-slot handler functions keyed by the same scattered slot keys as the comparison tree; the fetch step tail-calls the handler and each handler tail-calls the fetch step, so there is no central switch to pattern-match. Opt-in — `tree` stays the default in every preset. On LuaJIT it measures comparable to the tree on loop-heavy code and slower when small functions are called constantly (handlers are built per invocation).
  - Fixed the CLI `need_choice` helper, which rejected every value: `--dispatch`, `--dialect`, `--dirt` and `--line-numbers` all exited 2 before this.
- **Site & docs (PR #125–#126)**:
  - The GitHub Pages site and its documentation pages are adapted for phones: drawer navigation on narrow screens, horizontally scrolling tables and code tabs, coarse-pointer touch targets.
  - The site documents `--dispatch ret` and the corrected CLI flag count (116).
- **CI**: the `ci` workflow has a per-ref concurrency group — a fresh push to a PR branch supersedes the queued run instead of duplicating it; runs on `main` are never cancelled.
- **Documentation & GitHub Pages**:
  - Added static GitHub Pages site (`site/index.html` + `.github/workflows/pages.yml`) with an interactive CLI command builder, before/after code inspector, dialect matrix, and honest limits.
  - Replaced `docs/kak-zapustit.md` with concise English `docs/getting-started.md`.
  - Translated all code comments, configs, `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `roadmap.md`, and `docs/*` to English.
- **Lua 5.2 & Lua 5.3 dialects (`--dialect lua52`, `--dialect lua53`)** (PR #110):
  - `lua52`: `goto`/labels, arithmetic decoders, `unpack`/`getfenv`/`setfenv` shims, `coroutine.running()` ismain handling, sliced runtime disabled.
  - `lua53`: `lua52` + native bitwise ops, `//` (`IDIV`), `0b...` literals (decimalized at build time), tag-7 integer/float preservation.
  - Fixed unused `local lua53` in `parse()` (`luacheck W211`).
- **CfxLua / Lua 5.4 dialect (`--dialect cfxlua`)** (PR #109):
  - Full `<const>`/`<close>` semantics: compile-time const assignment error, declaration closability check, reverse-order closing across block exit, `return`, `break`, `continue`, `goto`, error unwind, and `TAILCALL`.
  - Bitwise ops, `//`, `\u{...}`, backtick joaat hashes, tag-7 integer/float preservation, and `0b...` decimalization.
  - Fixed `OX_TAMPER_* redefined` warnings in `native/ox.c` by moving `#include "ox_mut.h"` above fallback defines.
- **Luau dialect (`--dialect luau`)** (PR #108):
  - Type erasure, string interpolation, `continue`, `if`-expressions, compound assignments, `0b...`, and `bit32` shims.

## Earlier Releases

- **MBA spellings**: algebraic identities in emitted Lua runtime arithmetic.
- **macOS native port**: `PT_DENY_ATTACH`, sysctl `P_TRACED`, dyld image enumeration, Mach-O segment sealing, `IOPlatformUUID` HWID.
- **Nested payload stages (`--payload-stages`)**: framed multi-stage loader with near 1.0x overhead per level.
- **Online payload delivery & reference activation server (`tools/server.lua`)**: `LPP1` blobs, Ed25519-signed leases, `LPREP1` tamper telemetry.
- **Selective VM mode (`--vm selective|except`)**, **signed build marks (`--mark-key`)**, **numeric regions (`--native-num`)**, and **sealed `.rodata`/`.data`**.
