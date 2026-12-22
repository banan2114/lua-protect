# Changelog

All notable changes to `lua-protect` are summarized here.

## Unreleased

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
