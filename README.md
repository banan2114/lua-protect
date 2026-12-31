<p align="center"><img src="images/lua-protect-grunge-banner-text.jpg" alt="lua-protect"></p>

# lua-protect

[![CI](https://github.com/banan2114/lua-protect/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/banan2114/lua-protect/actions/workflows/ci.yml)
[![semgrep](https://github.com/banan2114/lua-protect/actions/workflows/semgrep.yml/badge.svg?branch=main)](https://github.com/banan2114/lua-protect/actions/workflows/semgrep.yml)
[![release](https://img.shields.io/github/v/release/banan2114/lua-protect)](https://github.com/banan2114/lua-protect/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![LuaJIT 2.1+](https://img.shields.io/badge/LuaJIT-2.1%2B-black.svg)](https://luajit.org)

Lua code protection: compiles scripts into a custom per-build bytecode VM, hides
the interpreter inside the payload, and optionally keeps decryption keys inside
a native C module. Includes `libs/*` anti-debugging checks for Windows x64 hosts.
The output is a regular Lua file; `loadfile`/`require`/`dofile` and arguments
stay unchanged. See [`CHANGELOG.md`](CHANGELOG.md) for release history.

## Requirements

- LuaJIT 2.1+ (`ffi`, `jit.util`) for the builder tools. Generated artifacts
  are plain Lua 5.1 by default (tested on LuaJIT 2.1 in CI across 3 OSes).
  Dialect auto-detection is on by default (`--dialect auto`): obvious signs only
  (Luau/CfxLua/Lua 5.2–5.3 syntax, `*.luau` / `fxmanifest.lua` names, unmistakable
  host APIs); anything ambiguous stays `lua51`, and an explicit `--dialect` always
  wins. Other supported dialects (VM mode, pure Lua without FFI/`loadstring`):
  - `--dialect lua52`: Lua 5.2 (`goto`/labels, arithmetic decoders, shims).
  - `--dialect lua53`: Lua 5.3 (bitwise ops, `//`, `0b...`, integer/float preservation).
  - `--dialect luau`: Luau (type erasure, interpolation, `continue`, `if`-expr, compound assign).
  - `--dialect cfxlua`: Lua 5.4 / FiveM FXServer (full `<const>`/`<close>` semantics, `//`, bitwise ops, backtick joaat hashes).
- Windows x64 is required only for `libs.*`; other OSes return `unsupported platform`.
- `cc` or MSVC is required only for the optional native module `native/ox.c` (Linux, macOS, Windows).

## Installation

From a checkout, only LuaJIT is needed:

```sh
git clone https://github.com/banan2114/lua-protect && cd lua-protect
make test
```

Or install as a rock (`luaprotect` on PATH):

```sh
luarocks make lua-protect-1.0.0-1.rockspec
```

The native module is not bundled in the rock — its secret belongs to your project:
`make native` on POSIX, `native\build-windows.bat` on Windows.

## Quick Start

```sh
luajit tools/luaprotect.lua examples/protected-app/app.lua -o /tmp/app.lua --preset balanced
luajit /tmp/app.lua ALPHA-2026

luajit tools/luaprotect.lua game/script.lua -o dist/script.lua --preset max
# with native key (no key stored in the artifact):
make native-secret && make native
luajit tools/luaprotect.lua game/script.lua -o dist/script.lua --preset max \
    --native-lib native/libox.so --native-guard
```

Flag reference by group: `--help`, `--help native`, `--help all` (all 137 flags).
CLI exit codes: 0 — built, 1 — build failed, 2 — invalid command line.

## Presets

| Preset | VM | Strings | Junk | Use case |
|---|---|---|---|---|
| `fast` | off | cache | 0 | hot code; renaming and string encryption |
| `balanced` | auto | lazy | 8 | default |
| `max` | auto | inline | 24 | load-once code or maximum hiding |

`--vm auto` virtualizes everything the VM supports (including `goto`).
Unsupported syntax fails the build rather than silently falling back; use
`--allow-fallback` to permit fallback.

### Selective VM mode

```lua
-- luaprotect: vm
local function license_ok(key) return LICENSE[key] ~= nil end  -- virtualized
local function hot(n) local s = 0 for i = 1, n do s = s + i end return s end  -- stays Lua
```

```sh
luajit tools/luaprotect.lua game.lua -o dist/game.lua --vm selective   # only marked functions
luajit tools/luaprotect.lua game.lua -o dist/game.lua --vm except      # all except marked
luajit tools/luaprotect.lua game.lua -o dist/game.lua --vm selective --vm-fns license_ok,checksum
```

See [`docs/vm-select.md`](docs/vm-select.md) for boundary rules and measurements.

## Commonly Used Flags

- `--bind-strings` — per-run word (heap address + wall clock) threaded through the VM string decode; on by default in `max` (`--no-bind-strings` opts out), off in `fast`/`balanced`. A consistency link / speed bump, **not** a secret: the word is `r+t` (predictable-ish; the effective space is small enough that an offline sweep is feasible). Lua-side decoder only (`--native-strings` is not covered). See [`docs/api.md`](docs/api.md).
- `--stateful-decode` — chain pad over the load-time strings (pool + load-time constants): the decode pad is a position-indexed chain folded from the same per-run word, so a replay that reimplements the position pad alone gets garbage. On by default in `max` (`--no-stateful-decode` opts out); off in `fast`/`balanced`; composes with `--bind-strings` (chained, bind first). Lua-side decoder only (`--native-strings` is not covered); dynamically mounted (dynamic-compiler) constants are outside the chain. A consistency link / replay barrier, **not** a secret. See [`docs/api.md`](docs/api.md).
- `--bind-auto` / `--bind-probe EXPR --bind-expect V` — bind payload opening to the host environment; `--precheck name,name...` re-evaluates marked functions at startup and folds their returns into the payload key; `--tamper-probes name,name...` folds observed host-behaviour probes into the same key; `--deser-vm` ships the payload's program description as a serialized program a tiny stack machine executes at load (all secure tier, VM only; see [`docs/api.md`](docs/api.md)). `--bind-digest` adds a per-slice fingerprint of the runtime's own compiled functions, so a foreign LuaJIT (or a patched host) either runs as the target host it was built on or refuses loudly / dies as `damaged payload` — never a clean run on the wrong host (lua51, hidden runtime, VM mode only; on by default in `max` where those conditions hold, `--no-bind-digest` opts out, off in `fast`/`balanced`; rebuild on each target host).
- `--anti-emulator` — checks against foreign Lua runtimes and sandboxes; run `luajit tools/hostcheck.lua` before shipping.
- `--native-lib PATH` — keep keys inside `.so`/`.dll`; `--native-embed` packs it into one file, `--native-guard` adds tracer/DR/hook/HMAC checks, `--native-sealed` seals the code digest.
- `--license @token.hex`, `--activate-url URL` — token or lease activation; `--activate-sign-key` enables Ed25519-signed leases. `--secure-online` is the end-to-end encrypted mode (LPACT2): the payload never leaves the server in the clear.
- `--cover off|light|full` — wraps the loader in a benign client module (enabled by default in VM builds).
- `--stego shape` — formats the artifact as ordinary-looking Lua.
- `--ai-decoys N` — decoy build manifests and marks ([`docs/anti-ai.md`](docs/anti-ai.md)).
- `--seed N` — reproducible build (same input + seed = identical bytes).

See `--help <group>` and [`docs/api.md`](docs/api.md) for the full list.

## Host Layer: `libs.protect`

```lua
local protect = require("libs.protect")
protect.configure({ crash_on_detect = true, verbose = false })
if protect.run() then -- payload end
```

Checks include PEB, tracers, hardware breakpoints, RWX regions, native function
prologues, and bytecode self-integrity. Use `protect.loop()` for periodic
watchdog checks (see `dummy.lua`).

## Tests

```sh
make test     # all test suites
make fuzz     # flag-combination matrix
make perf     # VM speed and artifact size budgets (run in CI)
make examples # verify demo dist/ artifacts match byte-for-byte
make lint     # luacheck
```

`tests/corpus.lua` is the dialect corpus: sample programs per surface, built with
their dialect and -- when the reference interpreter is on the box -- run, with the
artifact's output compared against the plain run. Point it at the interpreters
with `LUA54_BIN` / `LUAU_BIN` (`LUA54_BIN=/path/to/lua5.4 make test`); without one
its cases skip with a printed reason, and CI installs both. The suite's header and
`docs/api.md` carry the ledger of live-host results (Garry's Mod, Roblox) and the
catalogue of constructs the builder cannot honour yet.

CI runs on Linux, macOS, and Windows (LuaJIT 2.1). Pushing a `v*` tag builds
release archives and notes from `CHANGELOG.md`.

## Honest Limits

- The VM is hundreds of times slower than LuaJIT on hot loops: use `balanced`/`max`
  for initialization and handlers, not per-frame loops. Non-tail recursion is capped at 1000 calls.
- Luau **generalized iteration** (`for _, v in t do`) is lowered: a bare table
  iterates pairs-equivalently (`next`-based, honoring a `__iter` metatable), a
  bare function keeps the generic-for protocol, anything else refuses with an
  iterate-over message. `pairs`/`ipairs` work as always. Other dialects keep the
  PUC generic-for protocol (a bare table faults at the iterator call, as PUC
  does). `tests/corpus.lua` runs the generalized forms plain-against-artifact, so
  a regression in the lowering fails a differential rather than a note.
- A native module key can still be invoked by anyone who loads the module: it
  protects against static file reading, not a live attacker inside the process.
- Anti-emulator and host binding block foreign runtimes, not running the file as-is.
- A false positive in `libs.*` crashes the host process; in production consider
  `crash_on_detect = false` with reason logging.
- Keep true secrets on your server.
- **Embedded and offline payloads are obfuscation, not anti-piracy.** Anything
  compiled into the artifact, or leased and cached on the machine, can be
  recovered by whoever controls that machine. The secure online mode
  (`--secure-online`, LPACT2) is the only one that keeps keys off the machine:
  see [`docs/activation.md`](docs/activation.md).

See [`docs/audit.md`](docs/audit.md) for measurements and rationale, and
[`docs/support.md`](docs/support.md) for which hosts and dialects run what —
including the combinations that build but cannot run.

## Documentation

- [`docs/getting-started.md`](docs/getting-started.md) — step-by-step setup: server, build, activation.
- [`docs/api.md`](docs/api.md) — builder API and `info` fields.
- [`docs/native-module.md`](docs/native-module.md), [`native/README.md`](native/README.md) — native module.
- [`docs/activation.md`](docs/activation.md) — activation protocol and leases.
- [`docs/server.md`](docs/server.md) — activation server in five minutes: one interactive script (`sudo sh server/setup.sh`) or `server.lua init` → `doctor` → `run` by hand.
- [`docs/host-binding.md`](docs/host-binding.md) — host binding.
- [`docs/vm-select.md`](docs/vm-select.md) — selective/except VM mode.
- [`docs/anti-reader.md`](docs/anti-reader.md), [`docs/anti-ai.md`](docs/anti-ai.md), [`docs/attribution.md`](docs/attribution.md) — anti-reader, anti-AI, signed build marks.
- [`docs/shape.md`](docs/shape.md), [`docs/signatures.md`](docs/signatures.md), [`docs/cover.md`](docs/cover.md) — output shape, static signatures, cover module.
- [`docs/troubleshooting.md`](docs/troubleshooting.md) — troubleshooting error messages.
- [`docs/support.md`](docs/support.md) — support matrix: hosts, dialects, features, and what is only contract-tested.
- [`docs/sensors.md`](docs/sensors.md) — sensors that perturb keys.
- [`tools/luavm/README.md`](tools/luavm/README.md) — supported Lua dialect subsets.
- [`examples/protected-app/`](examples/protected-app/README.md) — demo artifacts and `check.lua`.
- [`docs/audit.md`](docs/audit.md) — measurements, defects, dead ends.
- [`docs/comparison.md`](docs/comparison.md) — v4 evaluation scores beside other Lua protectors, with the rubric that produced them and what the numbers do not say.
- [`roadmap.md`](roadmap.md) — remaining work.
- [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`LICENSE`](LICENSE).

Relative links between documentation files are verified by `make docs`.
