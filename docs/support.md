# Support Matrix

What runs where, what this repository actually checks, and how to find out for
*your* host before you ship a build to it.

Two different questions get mixed up in "is this supported": which hosts can run
an artifact at all, and which features a build for that host may use. They have
different answers, so they are separate tables below.

## What "supported" means here

| level | meaning | how you can check it |
| --- | --- | --- |
| **verified in CI** | every push runs it on Linux, macOS and Windows | the `linux / macos / windows` legs of `ci.yml` |
| **recorded live** | someone ran it on the real host and the result is in the ledger with a date | `docs/api.md`, "The corpus is also a ledger"; `tests/corpus.lua` |
| **contract only** | the artifact's contract is documented and shape-tested; nothing has been run on that host | the row says so, and nothing else in the repo claims otherwise |
| **refused / unsupported** | the build or the host stops it, on purpose or by limitation | the error is quoted next to the row |

A green CI leg means the *shape* is right on that class of host. It is not a
statement about a specific game engine, executor, or an eleven-month-old client
build. Where only the shape is known, that is what the tables say.

## Building

The builder itself needs **LuaJIT 2.1+** on Linux, macOS or Windows (`make test`,
`make lint` and `make docs` in [`CONTRIBUTING.md`](../CONTRIBUTING.md)). PUC Lua
cannot run the builder tools. The *artifacts* it emits need nothing from the
builder: they are Lua source plus data, loaded by whatever string compiler the
host exposes.

## Hosts that can run an artifact

| host | loader used | VM builds | hidden runtime | native module | evidence |
| --- | --- | --- | --- | --- | --- |
| LuaJIT 2.1 (Lua 5.1) | `loadstring` | yes | yes | yes (`--native-lib`, FFI) | CI, all three legs |
| Lua 5.2 / 5.3 | `load` | yes | yes on a stock interpreter | no | CI differentials (5.2 and 5.3 built from source in CI; set `LUA52_BIN`/`LUA53_BIN` locally or those cases skip with a reason) |
| Lua 5.4 (`--dialect cfxlua` or plain) | `load` | yes | yes on a stock interpreter | no | CI differentials |
| Luau CLI (`--dialect luau`) | `load` | yes | yes on the stock CLI | no | CI differentials |
| Garry's Mod (GLua) | `CompileString` | yes | yes | no | **recorded live 2026-12-31**: `max` (anti-debug on, `--no-bind-digest`) 9/9 exact on the server and client realms, no errors; `balanced` 9/9 both realms since 2026-12-29; the 2026-12-29 guard false positive is fixed (#222, #223) |
| Roblox | `load` | visible only | **refused** | no | **live ledger**: visible builds 9/9, both presets; Potassium executor recorded live 2026-12-31: `max` (anti-debug on, visible Luau build) 9/9 after #223 (`balanced` 9/9 before it) |
| FiveM / FXServer (`--dialect cfxlua`) | `load` | expected yes | expected yes | no | **contract only**: the dialect is differential-tested against Lua 5.4, never run on an FXServer |
| Executors (UNC `request`) | `load` | Potassium recorded live 2026-12-31 (visible Luau build); every other executor contract only | contract only | no | **Potassium recorded live 2026-12-31** (see the ledger: `max`, anti-debug on, visible Luau build, 9/9 after #223); every other executor remains **contract only** |
| CS2 + Metamod Lua (LuaJIT 2.1.1797059345) | `loadstring` / `load` | yes | yes | not recorded | **recorded live 2026-12-31**: `max` (anti-debug on, `--no-bind-digest`) and `balanced`, 9/9 exact; probe: no `debug` library (the guard is inert), `string.dump` stock, no `CompileString` |

"Hidden runtime: refused" is a property of the host, not of the build: a hidden
build resolves every builtin at the call site and needs a route to the standard
library through the host's global table. Roblox's `_G` is a shared bag with
neither the library nor `getfenv`, so the artifact refuses at its entry guard.
The full rule, and the shapes the repository builds its matrix from, are in
[`docs/api.md`](api.md), "Hosts a built artifact needs"; the Roblox consequence
is spelled out in [`docs/activation.md`](activation.md), "Host wiring recipes".

## Features per dialect

`lua51` is LuaJIT. The other four dialects run the same pure-Lua VM, so the VM
itself is the same code; what differs is everything that needs FFI or a
`loadstring`-shaped compiler.

| feature | `lua51` | `lua52` | `lua53` | `luau` | `cfxlua` |
| --- | --- | --- | --- | --- | --- |
| VM payload (`--vm auto\|on`) | yes | yes | yes | yes | yes |
| source mode (`--vm off`) | yes | no | no | no | no |
| `--vm selective` / `--vm except` | yes | no | no | no | no |
| `native_*`, including `--native-lib` | yes | no | no | no | no |
| `--payload-stages` > 1 | yes | no | no | no | no |
| dynamic compiler (`dynamic_compiler`) | yes | no | no | no | no |
| `--online-payload` | module only | pure Lua | pure Lua | pure Lua | pure Lua |
| in-process POST (`--activate-transport ffi`, no callback present) | yes | no (no FFI) | no (no FFI) | no (no FFI) | no (no FFI) |

The refusals are build-time errors that name the reason, for example:

```
luaprotect: dialect 'luau' cannot use payload_stages > 1: stages load through loadstring
luaprotect: dialect 'luau' needs VM mode: source mode has no dialect parser
luaprotect: dialect 'luau' cannot use --vm selective: the source splitter is a Lua 5.1 lexer/parser
luaprotect: dialect 'lua53' cannot use native_lib: unavailable on a dialect host (ffi/loadstring paths)
luaprotect: online_payload needs native_lib: the fetched blob is mounted and decoded by the module
luaprotect: dialect 'luau' cannot use online_payload without activate_sign_key: the pure-Lua path
verifies the lease signature against the issuer public key
```

The `native_*` row is refused for **every** non-`lua51` dialect at option
resolution, `--native-lib` included: the emitted native path is FFI end to end and
a dialect host has no FFI, so the build stops instead of producing an artifact that
dies on load. Expect-error tests pin the refusal for `lua52`, `lua53`, `cfxlua`
and `luau`.

`--activate-transport host` works everywhere: it is only the `_G.__lp_activate`
callback. The default `ffi` tries that callback first on every host, so a dialect
build works when one is installed; what a dialect host lacks is the in-process POST
that `ffi` falls back to, and `curl` needs `io.popen`, which sandboxed hosts rarely
have. [`docs/activation.md`](activation.md), "Transport", has the order.

`--online-payload` is the one row where the dialect host is *not* the weaker one:
without a module the artifact fetches, verifies and mounts the blob itself, which
is why it needs `--activate-sign-key` (there is no module secret for the lease
HMAC). On `lua51` the same option needs the module — the pure-Lua mount exists
only on the dialect hosts. Both paths are covered by `tests/online-pure.lua` and
`tests/online.lua`, and the transport contract is [`docs/activation.md`](activation.md).

## Operating systems

| piece | Linux | macOS | Windows |
| --- | --- | --- | --- |
| builder, tests, lint | CI | CI | CI |
| artifacts (VM payload) | any host with Lua | any host with Lua | any host with Lua |
| native module (`native/ox.c`) | `.so`, built here | `.dylib` | `.dll` (cross-buildable from Linux/macOS) |
| `libs.protect` / `libs.antidebug` host layer | not supported | not supported | **x64 only** |

`libs.*` answering `unsupported platform` off Windows x64 is expected behaviour,
not a bug (see [`SECURITY.md`](../SECURITY.md)). Windows artifact behaviour —
anti-debug, `--native-embed` — is the half of the test suite that CI on Linux
cannot cover by construction; the Windows CI leg runs the suites it can, and a
bug report from a Windows host is worth more than one from a Linux host here.

## Known gaps

These are defects or limits, not features, and they are listed so nobody
discovers them mid-release:

- **GMod online builds are unsupported**: `http.Fetch` is asynchronous and the
  transport contract is synchronous. Local (non-online) GMod builds are not
  affected.
- **Executors other than Potassium are contract only** (Potassium is recorded
  live 2026-12-31, `Luau / Roblox (Potassium executor)` in the ledger), and
  things a plain interpreter does not do are unmeasured there, including
  whether the hidden runtime can reach a standard library through an
  executor's global table.
- **The dialect catalogue**: constructs the builder cannot honour are catalogued
  per surface, with the build outcome, in [`docs/api.md`](api.md) and the suite
  header of [`tests/corpus.lua`](../tests/corpus.lua).

## Checking a host before shipping

```sh
luajit tools/hostcheck.lua            # the live environment: what the artifact will find here
luajit tests/hoststubs.lua            # the matrix: GMOD/GLua, Luau, `_G` bags, bare globals
luajit tools/luaprotect.lua -i out.lua   # what a build actually contains (dialect, preset, tier)
```

`hostcheck.lua` answers for the machine it runs on. A Roblox or GMod host cannot
run it — there the ledger and the stubs matrix are the evidence you have, and the
honest answer for a new host is "not yet recorded".

## Reporting

- **Something broke, crashed, or misbehaved** → the *Bug report* issue template.
- **An artifact built fine but ran (or did not) on a specific host** → the
  *Compatibility / host report* template. A row that reproduces gets added to the
  ledger above with its date and outcome, so the next person inherits it.
- **A protection bypass, a false positive, a key leak, or a builder bug on
  untrusted input** → **not** a public issue: [`SECURITY.md`](../SECURITY.md).
