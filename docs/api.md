# Builder API (`tools/luaprotect.lua`)

## Programmatic Usage

```lua
local luaprotect = require("tools.luaprotect")
local artifact, info = luaprotect.protect(source, {
    preset = "balanced",     -- "fast" | "balanced" | "max"
    dialect = "lua51",       -- "lua51" | "lua52" | "lua53" | "luau" | "cfxlua"
    seed = 42,               -- deterministic build seed
})
```

`protect(source, options)` returns `(artifact_string, info_table)` on success or raises an error describing the invalid option or syntax failure.

## Common Options

- `preset`: `"fast"` (source mode, LuaJIT only), `"balanced"` (default VM, pins the scattered-key tree), `"max"` (full VM + obfuscation, per-build dispatcher — protection first, speed second).
- `dialect`: `"auto"` (default when omitted), `"lua51"`, `"lua52"`, `"lua53"`, `"luau"`, `"cfxlua"`. `"auto"` detects the dialect from obvious signs in the source (see `tools/dialect.lua`): Luau syntax (type annotations, interpolation, `continue`, compound assignment, digit separators), CfxLua syntax (`<const>`/`<close>`, backtick hashes), Lua 5.3 syntax the `lua51` pipeline rejects (`//`, `0b...`), `\u{...}` escapes, a `.luau`/`fxmanifest.lua` file name, or an unmistakable host API (`Instance.new`, `Citizen.`, ...). Anything ambiguous stays `"lua51"` — including bitwise operators and `goto`, which the `lua51` pipeline already builds — and an explicit dialect always wins over detection.
- `vm`: `"auto"` | `"off"` | `"selective"` | `"except"`.
- `dispatch`: `"tree"` (balanced comparison tree over scattered slot keys; what `balanced` pins) | `"auto"` (seed choice — the build seed picks the family per build; what `max` pins) | `"table"` (threaded code: per-slot handler functions keyed the same way, fetch tail-calls the handler and each handler tail-calls the fetch step — no central switch to pattern-match; `"ret"` is accepted as an alias) | `"chain"` (flat 1..N chain, for measurements). An explicit `dispatch` always wins over the preset, and a forced family emits exactly what selecting it built before `auto` existed. Balanced builds are byte-identical to the pre-1d builder; `max` builds re-roll per seed.
- `payload_frames`: default 1 (number of chained payload frames).
- `payload_frame_bytes`: default 16384 (target bytes per frame).
- `payload_stages`: `1..8` (nested stage loaders, LuaJIT only).
- `native_lib`: path to built `libox.so` / `ox.dll` (LuaJIT only).
- `native_guard`, `native_embed`, `native_sealed`: native module hardening flags.
- `anti_emulator`, `bind_auto`: host environment checks.
- `bind_strings`: `--bind-strings` / `--no-bind-strings` (default on in `max` only; off in `fast`/`balanced`). One per-run word is drawn at VM startup — `tostring({}):match("0x(%x+)")` plus `os.time()`, added inside a guarded `pcall` — and threaded into the VM factory as a trailing `__EK` parameter; the load re-key adds it as a pad to the pool bytes and the constant-table strings, and every read path subtracts it again. The pad arithmetic is exact at any drawn magnitude. What it is: a consistency link and a speed bump — the packed bytes do not decode without rerunning the startup re-key. What it is NOT: a secret — the word is `r+t` (a heap address plus wall time), its effective space is small enough that an offline sweep is feasible. Do not rely on it to keep the packed strings confidential against a motivated attacker; see “Bind-strings: what the pad is (and is not)” below. `fast`/`balanced`/`--no-bind-strings` builds are byte-identical to builds without the flag.
- `stateful_decode`: `--stateful-decode` / `--no-stateful-decode` (on by default in `max`, where the build reaches the VM; off in `fast`/`balanced`, and off silently on a `--vm off` max build unless asked for). Adds a second, chained pad over the load-time strings on top of whatever `--bind-strings` does: at VM startup the runtime walks the pool bytes and then the load-time constant bytes in order, advancing a 48271-chain from the same per-run word and storing the top byte of every position's state in an in-memory table; every fetch subtracts the chain pad in addition to the bind pad. The chain is a pure function of the position and the per-run word, but evaluating it out of order requires replaying the whole prefix — a replay that opens one constant alone, or reuses the decoder as a gadget, gets garbage. Composes with `--bind-strings` as a chain (bind first, then the stateful pad; both subtract bind first). Does not cover: the native (C) `ox_vstr` reader, and dynamically mounted (dynamic-compiler / append) constants, whose offsets are not known at load — those keep whatever bind pad applies, and are documented as outside this layer. Same seed → byte-identical artifacts; builds without the flag are byte-identical to builds without it. `--no-stateful-decode` opts a `max` build out; an explicit `stateful_decode = false` does the same from Lua.
- `bind_digest`: `--bind-digest` / `--no-bind-digest` (on by default in `max`, and only where every condition holds: `lua51`, hidden runtime, full VM mode, no native loader/runtime/payload, no online builds, `payload_stages <= 1`; off in `fast`/`balanced`, and off silently on a `max` build that any of those conditions excludes). The artifact fingerprints each runtime slice's compiled function at build time and compares the host's dump at startup: a matching host runs exactly as an unflagged build, a foreign LuaJIT is refused loudly by name, and a missing, constant or tampered dump poisons the payload key so the run ends as the ordinary `damaged payload`. lua51 only — rebuild on each target host. See `--help vm` and the CHANGELOG entry for the measured refusal matrix. On GLua (GMod) hosts the digest fingerprint cannot match a stock-LuaJIT build, so a max build for GMod is built with `--no-bind-digest` (the refusal there is the documented foreign-host behaviour).
- `anti_debug`: refuse an installed **Lua debugger hook**, tolerate an engine's **C hook** (see "Anti-debug" below); on by default in `max`, off elsewhere. `--anti-debug` / `--no-anti-debug`.
- `stego`: `"shape"` to format the artifact as ordinary-looking Lua.
- `cover`: `"off"` | `"light"` | `"full"` (client cover module before loader).
- `ai_decoys`: number of decoy build manifests/marks (0..128; the head manifest's symbol map is built from the artifact's own runtime names).
- `ai_game`: also prepend the never-called attract-mode tetris decoy module (`--ai-game` / `--no-ai-game`; `docs/anti-ai.md`).
- `ai_flood`: number of unused asset-index entries to prepend as parser/context load (0..20000, default 0; `--ai-flood`).
- `ai_vm`: also prepend the never-called decoy bytecode VM module (`--ai-vm` / `--no-ai-vm`; `docs/anti-ai.md`).
- `honeypot`: plant a break-glass canary tag in the decoy paperwork (`--honeypot` / `--no-honeypot`); the tag is reported back as `info.honeypot_tag` for registration as `ACTIVATION_HONEYPOT_TAGS` on the server (`docs/anti-ai.md`, `server/README.md`).
- `provenance`: one printable ownership line (<=160 bytes) prepended to the artifact with its build record; `--provenance` on the CLI.
- `live_decoys`: run decoy prototypes once after the chunk (default: on in `max` VM builds, off elsewhere; `--no-live-decoys` opts out).
- `inline`: small-function inlining (`tools/inline.lua`), opt-in, off by default; `--inline` / `--no-inline` on the CLI. VM builds inline at compile time; `--vm off` builds and the NONE half of attributed builds inline the AST and print it back. See “Small-function inlining” below.
- `unroll`: numeric-for unrolling (`tools/unroll.lua`), opt-in, off by default; `--unroll` / `--no-unroll` on the CLI. VM builds unroll at compile time; `--vm off` builds and the NONE half of attributed builds unroll the AST and print it back. See “Numeric-for unrolling” below.
- `mba`: mixed boolean-arithmetic rewriting (`tools/mba.lua`), opt-in, off by default; `--mba` / `--no-mba` on the CLI. VM builds rewrite at compile time (after inline and unroll); `--vm off` builds and the NONE half of attributed builds rewrite the AST and print it back. See “Mixed boolean-arithmetic rewriting” below.
- `pdb`: collect a debug map while the build runs and return it as `info.pdb` (see "Debug map" below). Off by default; the artifact is byte-for-byte the build without it. `entry`: the source path recorded in the map (the CLI sets it to the input it was given). `docs/pdb.md`.
- `pdb_footer`: opt-in runtime footer. On an uncaught VM error the artifact appends `at [proto N, pc M, fp F]` (the build's own mark), which is what lets `explain` resolve the exact `line:col`. Off by default and **the only option in this list that changes the artifact's bytes**; the map is identical with it on or off. Same refusals as `pdb` except that `payload_stages > 1` and `--@vm` tiers are allowed. `docs/pdb.md` §6.

## Hosts a built artifact needs

A built artifact is data to Lua: it is loaded by a host-provided loader and it resolves every builtin it uses from the host at run time.

- **Loader** — `loadstring` on `lua51`, `load` on `lua52`/`lua53`/`luau`/`cfxlua`, or `CompileString(src, identifier, handleErrors)` on Garry's Mod (the one string compiler GLua exposes; used when neither `loadstring` nor `load` exists). On the VM path a missing compiler is only fatal **on the path that compiles at run time** — payload stages, the embedded dynamic compiler, and run-time mounts refuse at that point; a plain bytecode payload (the interpreter is in the module) never compiles anything and needs none (a GLua host with no string compiler at all runs such an artifact — `tests/hoststubs.lua` pins it). `--vm off` builds check at startup.
- **Hidden builds (VM)** name no builtin in plain text. The builtins the body uses are bound at the invocation site, resolved through two routes: (1) `_G` directly (Lua 5.1, where `_G` is the globals table; fresh Luau CLIs, whose `_G` carries the stdlib; GLua, where `_G` *is* the globals table), and (2) the chunk's own environment, captured in a prologue through a `getfenv` looked up in `_G` under a byte-assembled key (`"getfenv"` spelled as escapes, never as an identifier). `unpack` accepts `table.unpack` as a fallback. `bit`/`bit32`, `debug` and the string compilers are optional — arithmetic mod-2^32 twins substitute for the bit libraries. `error` additionally carries a faulting closure as its last resort so a host with no reachable `error` still refuses rather than faulting mid-dispatcher.
- If neither route resolves anything there is no host to bind to — typically an `_G` that is a plain shared bag table carrying nothing (a `setfenv`'d custom environment; Luau hosts where `_G` is disjoint from the script environment) with no `getfenv` reachable anywhere. The build then refuses at the up-front guard — the first statement of the entry body — with `protected chunk needs its host` (or faults with `attempt to call a nil value` when even `error` is unresolvable). No half-initialized VM ever runs. This is deliberate, and it is the one host shape the hidden tier cannot serve.
- **Visible builds** resolve builtins by their plain names against the chunk environment, so they run wherever the base library is reachable under its usual names.
- Verify on the target before shipping: `luajit tools/hostcheck.lua` for the live environment, and `tests/hoststubs.lua` for the matrix this repository builds against — GLua (with and without `CompileString`/`bit`), `_G` bags carrying only `getfenv`, `_G` bags carrying the whole stdlib, GLua-shaped `_G`-is-the-globals-table, Roblox-shaped empty-bag `_G`, absent `_G`, and bare hosts. Hidden builds pass the first five and refuse deterministically on the last three; visible builds pass everywhere except the bare host, where they report the same documented message.

## Anti-debug: `--anti-debug` (the hook guard)

The guard exists to stop a Lua debugger from watching the payload run. A stock GLua install, however, carries its own **ambient debug hook** (engine, or an addon that was born a C function) — and on 2026-12-29 that shape made every `max` build refuse on exactly the hosts they are meant for: the guard refused on any non-nil `debug.gethook()`, ambient hook or mobdebug alike.

- **What it checks.** When `--anti-debug` is on, a foreign hook trips the build. The check runs in the loader (before the payload decodes), and in the runtime both at entry and on a sampled path (every 32 VM calls, plus the 8192-instruction step guard); an undetected hook is never fatal to honest hosts because the check discriminates by **shape, not host**.
- **The discriminator.** `debug.gethook()` answers `(hook, mask, count)`. The hook is classified with `debug.getinfo(hook, "S").what`:
  - `'C'` — a C function set with `lua_sethook`-style machinery: **tolerated**. This is the engine shape (GLua's ambient hook, and any C/C++ hook a host installs). The artifact runs clean.
  - `'Lua'` (or anything else) — a Lua closure, the mobdebug family (`mobdebug`, ZeroBrane, Decoda, GMod lua-debugger addons): **refused** with `instrumentation detected`, in the loader before the payload is decoded, at entry, and on the sampled in-loop guard.
  - **unclassifiable** — no `debug.getinfo` reachable, or it cannot answer: **refused**, exactly as before the discriminator existed. The guard never fails open: what cannot be classified is treated as instrumentation, never waved through.
- **No host-specific allowlists.** The shape check (`debug.getinfo(hook, "S").what == "C"`) is the same discrimination the build already uses for `pcall`/`loadstring`/`error` (a C builtin is not a Lua wrapper). Nothing names GLua, an engine, or a host family; the test suite pins the shapes, not a host (`tests/hoststubs.lua`: hook shaped nil / C / Lua-at-entry / Lua-installed-after-entry / unclassifiable / erroring, on both the hidden loader layout and the visible single-chunk layout — 10 shapes). The one **internal** exception is the loader's own `__ld`: on a GLua host there is no `loadstring`/`load`, so the loader wraps `CompileString` in a Lua adapter closure — the adapter is our code, not host instrumentation, and is marked in the loader state (`__ld_adapter`); only the two `__ld` checks (the `getinfo(__ld).what ~= "C"` refusal and the `string.dump(__ld)` primitive check) tolerate exactly that adapter. `pcall`/`error`/`string.char`/`table.concat`/`bit.band` remain subject to the full force of the guard. `tests/gmod.lua` pins the GLua-shaped host end to end.
- **What it does not see.** A native debugger (x64dbg/gdb, a LuaJIT FFI hook installed from C, a DLL patched into the process) installs nothing in Lua and trips nothing here; a C hook that is really a debugger wearing a C implementation also passes — the guard cannot tell a debugging engine hook from an ambient engine hook, and does not pretend to. A *Lua* hook an addon installs for reasons unrelated to debugging also refuses, by design: from inside the VM a Lua hook is indistinguishable from a Lua debugger's hook, and that is the honest limit of the signal. `--anti-debug` is not an anti-native-tamper story; see `native_guard`/`--native-sealed` for that tier.
- **Refusal shape.** The guard raises `instrumentation detected` with level 0 through the build's normal error channel; on the entry path the message carries the build's error prefix. Nothing names the mechanism inside the payload.
- Off by default outside `max`; `--no-anti-debug` opts out everywhere. Composes with `--payload-stages`, `--secure-online`/`--pure-online` (the loader check runs there too) and `--native-*` (the reader taint path is separate and unchanged).

## Bind-strings: what the pad is (and is not)

`--bind-strings` draws one word at VM startup — `tostring({}):match("0x(%x+)")` plus `os.time()`, added inside a guarded `pcall` so a hostile clock cannot fault the artifact — and threads it into the VM factory as a trailing `__EK` parameter. The load re-key adds it as a pad to the pool bytes and the constant-table strings; every read path subtracts it again: the STR handler (cached and transient variants), the key-carrying superinstruction inline pool decoder (the `GTABKS` family), the lazy `__getconst` readers (through `__spdecode`), and the dynamic-mount append twin. Builds without the flag emit none of this, and `fast`/`balanced` (and `max --no-bind-strings`) with the flag off are byte-identical to builds without it (cmp-verified against a worktree of `main`).

**Exact arithmetic.** The drawn magnitude (~1.4e14) exceeds 2^53, so the pad folds the word before multiplying: `word % 2147483647` (exact, one operation) times a Park-Miller constant (48271, far below 2^23; products stay below ~1.04e14, exact at any drawn magnitude). An earlier build multiplied the raw word by a 2^31.4 multiplier; the product rounded past 2^53 down to a multiple of 2^26, and `(word*2654435761 + j*97 + 104729) % 2147483647 % 256` came out **0 for every byte** beyond word ≈ 4.34e8 — the load re-key was the identity and the file bytes decoded as-is (internal ticket §A). `tests/bind_strings.lua` pins the drawn-magnitude cases (1e9, 1.2e14, 1.4e14): the re-key changes the bytes, decoding with word±1 / 1 / 1e9 / 4.34e8 yields mojibake, the exact word round-trips — for both the pool path and the constants path.

**What it is.** A consistency link and a speed bump. The packed pool and constants in the file do not decode without rerunning the startup re-key, so a static carve that lifts the packed bytes and replays them gets nonsense; the two loader fallbacks differ by design (`__ek or 0` at load against `__ek or 1` at fetch), so a replay that also skips the draw falls into the mismatch.

**What it is not.** A per-run secret. The word is `r + t` — a page-aligned heap address and wall time. The address term carries little entropy and the time term is enumerable, so the effective space is small enough that an offline sweep is feasible with ordinary hardware; an attacker who implements the short pad and sweeps that space decodes the packed strings offline. Number constants are untouched; the native (C) `ox_vstr` reader is not covered (a stderr notice says so at build time). `--bind-strings` must not be read — or sold — as a barrier against a motivated attacker; it is a check that the artifact only works through its own startup path, and a speed bump for naive replays.

**Defaults and cost.** On by default in `max` (`--no-bind-strings` opts out); off in `fast` and `balanced`. Composes with `--bind-digest`. Measured on the perf sample: no decode overhead with the default string cache; about +1–2% wall time with `--string-cache 0` (every fetch re-decodes). Same seed → byte-identical artifacts.

## Stateful decode (`--stateful-decode`, on by default in `max`)

The `--bind-strings` pad is a pure function of the byte position and the per-run word: an attacker who learns the word (it is drawn inside the hidden loader, but it is not a secret — see above) can open any position independently, and a replay tool that reimplements the pad needs no other machinery. `--stateful-decode` adds a second layer to the same domain:

- **Load-time chain pass.** At VM startup — after the `--bind-strings` re-key, before any constant or pool byte is read — the runtime walks the pool bytes (positions 1..np) and then the load-time constant strings in index order (positions continue), advancing `s ← (s*48271 + position) mod 2^31-1` from the per-run word (`s == 0` becomes 1). For every position it stores the top byte of `s` in an in-memory string, and re-masks the stored byte with that top byte. The constants' `__sdco` table records the constant-byte count before each constant; `__sdn` keeps np.
- **Every fetch subtracts the chain pad** in addition to anything it already subtracted: the STR pool bodies (cached and transient), the `__spdecode` reader (lazy and eager, decoy mode included), and the key-carrying superinstruction inline decoder (`GTABKS` family). The dynamically mounted (append-twin) constants are NOT on the chain — their offsets are not known at load — and are bind-only; both sides (mask and unmask) leave them alone, so the builds stay consistent.
- **What it is.** A replay barrier for gadget-style reuse: the decoder can no longer be lifted and pointed at one constant. The chain is a pure function of the position and the per-run word — as it must be, because decoding is random-access — so it adds one `O(n)` pass at startup, roughly `4n` bytes of in-memory state, and one table lookup per fetched byte beyond whatever the bind pad costs.
- **What it is not.** New secrecy. The chain is derivable from the same per-run word with the same weakness `--bind-strings` already documents (heap address + wall clock; offline sweep feasible). An attacker who runs the artifact in-process, or who emulates the public startup pass with the word, decodes everything the bind pad opens. Number constants are untouched; the native (C) reader is not covered; the load-time chain cannot cover dynamically mounted constants. It must be read as a consistency/replay check, never as confidentiality.
- **Composition with `--bind-strings`.** Chained: the bind pad masks first at load, the chain pad re-masks on top; fetches subtract in the same order. `--stateful-decode` alone (no `--bind-strings`) emits the same machinery minus the bind pad. On by default in the `max` preset (which also turns `--bind-strings` on, so `max` builds get the chain); `--no-stateful-decode` opts out, and `fast`/`balanced` stay off unless the flag is passed.
- **Scope and consistency.** STR cached + transient, `__spdecode` lazy/eager/decoy readers, superinstruction inline decoder, hidden and visible loaders, string cache on and off, `--bind-digest` combinations: all apply the chain pad to exactly the bytes the startup pass re-masked. Dynamically mounted constants are outside the chain by construction, in both directions.

## Lazy decryption (gated builds, phase 3a)

Gated builds — `--preset max`, `--secure-online`, `--pure-online` — do not decode their constants at load time:

- **Constants materialize on first read.** Number and wide-integer constants ship in the payload as masked markers with per-build-aliased field names; the masked bytes and the marker tables are all a loader ever assembles. Reading the constant — the first `CONST`/`GETG`/`REF` operand that needs it — unmasks it in place and caches the plaintext; strings already behaved this way. An unread constant is never decoded, at load or later — including by the live-decoy startup pass: it runs decoy prototypes with real values but decodes their CONST reads without populating the constant cache (a transient mode in the lazy readers, emitted only in gated builds with live decoys), so the constants of the copied prototypes stay encoded until the program itself reads them.
- **Prototype records carry a factory mix.** Each prototype's records are keyed, in addition to the per-position keystream, with a mix folded from the constants that prototype references: the interned constant ids, the pool descriptor ids and the numeric fingerprints of their plaintext (a 5381-fold over `%.17g` / digit spellings — deterministic, independent of the build seed once the seed is spent). The seed alone does not open a prototype; it takes the constants themselves, which is the same factory pattern the runtime-mounted chunks use.
- **Non-native gated builds decode prototypes independently.** No chain, no step machine: any prototype opens when the program first calls it.
- **Native builds (`max` + `--native-*`) keep `ox_step` load-bearing.** Records are additionally wrapped under the module's key chain, and prototypes decode in ascending id order through the same `__chain_to` walk the chain build uses — so calling a high-numbered prototype pulls its predecessors along, and deleting the `ox_step` call leaves ciphertext behind (the decode-on-first-use property for those prototypes is traded for the patch-out-the-call integrity promise). Constants stay lazy in native builds.
- **Runtime-mounted chunks fold the same factory mix.** The embedded compiler keys the records of a chunk it loads with a mix folded from that chunk's own constants (`__F_mix`), so a mounted chunk is opened by its contents, not by the build seed.

Two preset semantics change with phase 3a, deliberately:

- `max` no longer enables `proto_chain` by default. The chain forces ascending-id decode, which contradicts independent per-prototype decode.
- `--proto-chain` with the secure tier is a hard build-time error naming the option. `balanced` and the other non-secure tiers keep `proto_chain` available and unchanged.

Non-gated builds are byte-identical to the pre-3a builder at the same seed and options (verified at seeds 7/1002); gated artifacts change bytes as designed. Limits to know: in native builds prototypes with id ≤ the requested one decode eagerly on first touch; the dynamic-compiler path builds its wide-integer cdata eagerly at runtime-compile time (the lazy constant path covers the build-time payload); the fold binds the *fingerprint* of the referenced constants, so it refuses to open a prototype whose constants were substituted wholesale, but it is not a signature over the program.

## Precheck: the host must produce the same answers (`--precheck`, phase 3b)

Gated builds (`--preset max`, `--secure-online`, `--pure-online`) can name plain Lua 5.1 functions that the host must compute the same way at startup as the builder did at build time. Their return values are digested at build time and folded into the payload key — exactly where the `--bind-probe` and anti-emulator folds land, and exactly as silently:

```
luaprotect app.lua -o app.lua --preset max --precheck stamp,tag
```

`--precheck a,b,c` names functions in option order. They ride the same option channel as `--bind-probe`; they are not an attribute and do not interact with `--@vm(...)` per-function tiers (a function may carry both).

**Why this shape.** The fold lives in the payload key, which only the VM loader derives, so a name list on the option channel is the whole feature: the secure tier, the fold site and the silence are all shared with the existing host-binding machinery. An attribute would entangle the declaration with per-function tier resolution for no gain.

**Capture (build time).** The builder lexes the source, finds each named function's definition (`local function a`, `function a`, `local a = function()`, `a = function()` — plain, non-method definitions only), anonymizes it into a self-contained chunk and evaluates it twice, in two independent sandboxed environments holding only a fixed, platform-stable subset of the standard library: `math` (exact operations only: floor, ceil, abs, min, max, fmod, modf, pi, huge), `string` (sub, upper, lower, byte, len, char, rep, reverse, find, match, gmatch, gsub, format), `table` (concat, insert, remove, sort, unpack) and the base library (tostring, tonumber, type, select, pairs, ipairs, next, pcall, error, assert, rawequal, rawget, rawset, setmetatable, getmetatable, unpack). No `os`, `io`, `debug`, `ffi`, `package`, `jit`, `coroutine`, `load` or `math.random`; missing keys raise, they do not read as nil. Any capture failure — a free reference, a host global, an enclosing-scope dependency, a non-finite number, a table/function return, a variadic parameter, non-determinism between the two passes — is a loud build error naming the function, never a silent skip. Marked functions are called with zero arguments; fixed parameter lists are legal (parameters are nil on both sides). A marked function may reference an earlier marked function by name (option order is the binding order); referencing a later one or itself is refused loudly.

**Canonicalization** (identical on both sides). A return tuple canonicalizes as, concatenated left to right: nil → `n|`, false/true → `b0|`/`b1|`, a finite number → `d` + `%.17g` + `|`, a string → `s` + length + `:` + verbatim + `|`. Tuple arity comes from `select('#', ...)`. It is once per marked function, salted by option index, and digested with the same FNV-style fold `h = (h*131 + byte) % 2147483647` from `2166136261 + salt` with `salt = (floor(seed)*2654435761 + i*40503) % 1000003` (i = 1-based option position). The digests sum into the payload key; the loader folds each digest into `__rd` after the anti-emulator checks, so the frames open only in a host that recomputes every marked answer bit-for-bit.

**Runtime.** The marked functions are inlined into the hidden loader as self-contained copies in an environment built from the same whitelist, evaluated in option order before the key is used. Every step is pcall-wrapped and every failure degrades to a wrong digest — never to an error: a host that cannot reproduce the build-time answers gets exactly what a damaged payload gets (`damaged payload`), with no message naming the mechanism and no plaintext materialized.

**Scope (refused loudly everywhere else).** The secure tier only (`--preset max`, `--secure-online`, `--pure-online`); VM mode only; `--vm selective`/`except` refused; Lua 5.1 dialect only; the hidden runtime required (`--no-hide-runtime` refused); `--allow-fallback` does not degrade it to source mode.

**Composition.** `--precheck` is orthogonal to `--@vm(secure|fast|none)` and to `--native-*`: tiers decide how a function is compiled, the option decides which host answers fold into the key. Marking a function the tiers would keep in source changes nothing about the capture — the copies are evaluated by the host, not the VM.

**Cost** (honest numbers, this machine, LuaJIT 2.1.0-beta3, 68 KB max-preset artifact, 3 marked functions): cold loadstring + decode of a full artifact went from ~9.3 ms to ~10.0 ms per load (+0.6 ms); warm re-runs of the compiled chunk went from ~7.4 ms to ~7.9 ms (+0.4 ms). The delta is the one-time strict-environment build, the marked calls and their digests; it does not scale with payload size.

**What this is not.** Not a signature, not a licence check and not access control: it is a fold into the payload key. A host that computes the same numbers opens the payload regardless of intent; a host that cannot — mock or fake stdlib, a wrong platform, a patched loader — gets garbage. There is no "precheck failed" signal anywhere, by design. And because a fold is arithmetic, it is not a substitute for the module-held key in `--native-*` builds.

Non-`--precheck` builds are byte-identical to the pre-3b builder at the same seed and options (verified at seeds 7 and 1002 in both `balanced` and `max`, plus `max` + `--bind-probe`).

## Anti-tamper probes: the host must behave like a host (`--tamper-probes`, phase 3c)

Gated builds (`--preset max`, `--secure-online`, `--pure-online`) can name host-behaviour probes that the loader evaluates at startup. What the host actually observes is folded into the payload key — exactly where `--bind-probe`, the anti-emulator checks and `--precheck` land, and exactly as silently:

```
luaprotect app.lua -o app.lua --preset max --tamper-probes islclosure,debug-info
```

**Why predicates, not captured values.** Raw host answers (clock readings, addresses) differ between the builder's host and every target host, so folding them would refuse every honest host. Each probe reduces to a canonical boolean whose honest outcome is known at build time: the builder folds `true`, the loader folds what it observes — the anti-emulator pattern, applied to named probes. Clock probes fold monotonicity/type predicates, never raw readings. **Every step is pcall-wrapped and every failure degrades to a wrong digest — never to an error.** A host whose observed answers differ gets exactly what a damaged payload gets (`damaged payload`), with no message naming the mechanism and no observable branch.

**The probe menu and per-dialect availability** (asserted at build time; a probe the user asked for is never silently skipped — either it runs, or the build refuses loudly for that dialect):

| probe | lua51 | lua52 | lua53 | luau | cfxlua |
|---|---|---|---|---|---|
| `islclosure` | refused | refused | refused | refused | yes |
| `debug-info` | yes¹ | yes¹ | yes¹ | yes² | yes¹ |
| `getfenv-roundtrip` | yes | refused | refused | refused | yes |
| `identity` | yes | yes | yes | yes | yes |
| `clock` | yes | yes | yes | yes | yes |

¹ Shape check of `debug.getinfo` (called with `'S'`): `what` must be a string, `linedefined` a number, `short_src` a string — the 5.x shapes all agree here.
² Existence/type of `debug.info` only. The Luau call shape is host-version dependent, so calling it could false-refuse honest hosts whose signature differs; a host without `debug.info` fails the type check.

`lua51` (the reference host) supports the full menu except `islclosure` (an extension of FiveM/GMod, not of 5.1). The other dialects support the named, smaller sets above; choosing the dialect is opting into its set, and asking for a probe outside it is a loud build-time refusal naming the probe, the option and the dialect. Any other `--dialect` value refuses the same way.

**The probes:**

- `islclosure` (cfxlua): the `islclosure` primitive must exist, be a function, answer `true` for a Lua closure and `false` for a number. Constant-truthy primitives fail the `== true`/`== false` comparisons.
- `debug-info`: the debug library's info accessor must exist and answer with the expected shape (see table).
- `getfenv-roundtrip` (lua51/cfxlua): `setfenv(f, t)` then `getfenv(f)` must return the very table `t`. A no-op `setfenv` or a fresh-table `getfenv` breaks the equality.
- `identity`: repeated global reads resolve to the same object (`rawequal(string, string)`, `rawequal(table, table)`, `rawequal(math.floor, math.floor)`, `rawequal(type, type)`, `rawequal(tostring, tostring)`), `pcall` stays a function, and `math.pi` brackets the true constant — no raw value is folded.
- `clock`: `os.clock` exists, answers a number and does not run backwards over a tight loop. Only the monotonicity predicate is folded; a frozen clock still passes (`t1 >= t0`), a backwards clock does not. The loop exists to give a coarse clock a chance to advance; its size carries no information.

**Fold site and order.** The probes fold into the same payload-key assembly line as the other folds — `payload_key = (payload_key_base + runtime_sum + bind_offset + emu_offset + precheck_offset + probes_offset) % 2147483647` — after the anti-emulator checks and after the `--precheck` fold, before the key is used. Each probe digests `tostring(observed)` as `true`/`false`/`?` (`?` covers a probe that errored or returned a non-boolean), with the same FNV-style fold `h = (h*131 + byte) % 2147483647` from `2166136261 + salt` and `salt = (floor(seed)*2654435761 + i*40503) % 1000003` (i = 1-based option order); the per-probe digests sum into `probes_offset`, which the builder precomputes (no host evaluation at build time — every honest answer is the predicate's `true`), so emitting needs no new loader locals.

**No new plaintext surface.** Probe chunks travel through the same hidden `__ld(...)` envelope the rest of the loader uses, and every host identifier a probe reads is assembled from byte escapes at load (`string.char(105,115,...)`), so no probe name, no host identifier and no mechanism name ever appears in the artifact as text (verified: the artifact contains none of them, including escaped forms). stderr never names anything either: this mechanism has no error of its own.

**Not the same as `--anti-tamper`.** `--anti-tamper` is a runtime integrity check that *refuses loudly* with a message; `--tamper-probes` poisons the payload key and refuses with the generic `damaged payload` surface. The two have separate names, separate docs and separate code paths; keep them that way.

**Scope (refused loudly everywhere else).** The secure tier only (`--preset max`, `--secure-online`, `--pure-online`); VM mode only (`--vm off`/`selective`/`except` refused); the hidden runtime required (`--no-hide-runtime` refused); no source-level mode. `--allow-fallback` does not degrade it. Unknown probe names, empty entries, duplicates and invalid names are all build-time errors.

**Composition.** Orthogonal to `--precheck` (both folds land in the same key), `--@vm(...)` tiers (a tier decides how a function is compiled; the flag decides what the host must behave like), `--native-*`, `--anti-emulator` and `--bind-probe` — each contributes its own term on the same assembly line.

**Cost** (honest numbers, this machine, LuaJIT 2.1.0-beta3, ~68 KB max-preset artifact, all four lua51 probes, means over 3 runs): cold loadstring + run went from ~9.8 ms to ~10.1 ms (+0.3 ms); warm in-memory runs from ~9.9 ms to ~10.4 ms (+0.5 ms). Run-to-run noise on this box is ±0.5 ms; the delta is the one-time probe evaluations at load and does not scale with payload size. (An earlier build with a 200 000-iteration clock loop measured +0.8/+1.2 ms — the loop size changes nothing about the predicate, so it is now 2 000 iterations.)

**What this is not.** Not a signature, not a licence check, not access control and not a sandbox: it is an arithmetic fold into the payload key. A host that behaves like an honest host passes regardless of intent; a host that does not — mock or fake primitives, a patched loader — gets garbage. There is no "probe failed" signal anywhere, by design. It is not a substitute for the module-held key in `--native-*` builds.

Non-`--tamper-probes` builds are byte-identical to the pre-3c builder at the same seed and options (verified: `plain`, `balanced` at seeds 7 and 1002, `max` at seeds 7 and 1002, `max` + `--bind-probe` seed 7, and `max` + `--precheck` seed 7 with probes off — all sha256-identical to `main`).

## Deserializer VM: the payload's program description is data (`--deser-vm`, phase 3d)

Gated builds (`--preset max`, `--secure-online`, `--pure-online`) can deliver the program description as a serialized program that a tiny stack machine executes at load time, instead of the direct, shape-specialized byte parser usually embedded in the loader:

```
  local function __deser_vm(s, p) -- straight-line loop, generic ops
    local op = s:byte(p) ...
```

**What it is.** The direct path embeds a static, hand-written grammar for its own binary format — one sequentially-coded reader per field in fixed order, plus the per-prototype successor-chain reconstruction inline. `--deser-vm` replaces that parser with a generic machine (`__deser_vm`): ten instructions total, a value stack, a table-frame stack and a string pool carried inside the payload itself. After the frame chain opens (an unchanged step), the payload holds a pool of strings plus a flat program that pushes the same values the direct parser would read, in the same order, and seals the same tables: constants, prototypes, the compiler and append sources, the opcode map, the virtualised pool (`vpool`/`vdesc`) — and one trailing successor-chain seed per prototype at the end. `__unpack_payload` runs the machine, checks the arities, then rebuilds each prototype's successor chain with the same LCG the builder used (identical arithmetic, identical result) and applies it to `protos`. What the tables feed downstream is byte-for-byte the same structure the direct path builds — nothing downstream knows which path built them.

**The seam.** The cut is inside `__unpack_payload`, at the format boundary — everything before it (frame chain, key schedule, the `--precheck`/`--tamper-probes` folds that gate it) and everything after it (constants and phase-3a laziness, records, decoys, dispatch, the execution loop, the named-`damaged payload` surfaces) is shared, untouched code. The program format (LPD) and the machine are one new unit: pool first, then straight-line ops; the pool is interned once and every record references it by index, which also deduplicates the names (the pre-3d synthetic names hashed identically in the direct format but stored verbatim twice there).

**3a laziness survives.** The machine pushes `{__mkconst(raw, i)}` style tables for string constants (op `MKC` wraps the masked-constant construction the direct path does); `GETCONST_LUA_LAZY`/`GETCONST_NATIVE_LAZY` pick them up exactly as before, so an unread constant is never decoded — verified by the same suite the direct path runs. Number constants ride the `nummask` spelling in gated builds (the `--dialect lua53/cfxlua` tag-7 channel) and `PUSHI` carries the builder's `next_seed` trailing values positionally.

**Dispatch `auto`/`tree`/`table`/`chain` is unchanged.** The dispatch variants consume the rebuilt successor chains exactly as they do on the direct path; verified end-to-end for all four modes with `--deser-vm` on.

**Composition (verified).** Off by default; opt-in. Composes with `--payload-stages 1`, `--anti-debug`, `--anti-emulator` (all profiles), `--live-decoys`, `--junk-protos`, `--dynamic-compiler`, `--dispatch auto|tree|table|chain` and the 3b/3c folds (`--precheck`, `--tamper-probes`, together and singly) — the folds land before the payload opens, the deser machine runs after; tested end-to-end. Refused loudly (the error names `--deser-vm`) everywhere else: the non-secure tier (`--preset fast|balanced`); `--vm off`, `--vm selective`, `--vm except`; `--no-hide-runtime`; `--payload-stages` greater than 1 (the unpack expects the frames it was given, one pass, and refuses rather than silently drop stages); the whole `--native-*` family (the native boundary is untested with the deser loader and refuses rather than break).

**Honest attacker-learns analysis.** The deser program is data inside the frame-verified payload; an attacker reads it only after the same folds that gate the direct format have opened it. Information-wise, nothing new appears: the same constants, names, records and sources are there in both formats — the LPD program is a serialization of the same tables, not an additional disclosure, and it contains no comparisons or branches beyond "this table gets built next". What changes is shape: the machine is small, generic and uniform, which is *easier* to recognize than the bespoke parser — but recognizing the mechanism is not recovering the program (the frames have opened by then; the attacker has the plaintext tables either way). No name of the mechanism appears in the artifact (the loader text names nothing, the program is ciphertext until the frames open), and there is no new primitive, oracle or decision branch for an attacker to exploit. If a future review finds a cheaper fold-breaking oracle on this path that does not exist in the direct path, that review wins — this analysis covers the payload bytes, not the frame chain, which is unchanged.

**Cost** (honest numbers, this machine, LuaJIT 2.1.0-beta3, `max`, seed 4242, single-shot wall clock for `loadfile` + run): a small artifact (236 B source) went OFF 60 571 B → ON 63 028 B (**+4%** — the sign and size of the delta is source-dependent: the pool interns shared names, which wins on name-heavy sources, and loses to the unrolled `PUSHSTR`/`PUSHI`/`SETI` expansion on record-heavy ones); wall 13.4 ms → 13.7 ms (parity). A large artifact (~4 KB source, 40 functions) went OFF 72 180 B → ON 88 447 B (**+22.6%**); wall 92.3 ms → 102.4 ms (+11%, within one-shot noise). There is no steady-state dispatch cost: the unpack happens once at load. (Phase-4 performance work is out of scope for this phase; the size knob — packing records without per-field `PUSHI` position encoding — is the known follow-up, and it is not silently accepted.)

**Off-state identity.** With `--deser-vm` unset, artifacts are byte-identical to `main` at the same seed and options (sha256-verified for `balanced`, `max`, `max` + `--precheck`, `max` + `--tamper-probes`, `max` + both folds, and `max` + `--junk-protos`, seed 4242).

**What this is not.** Not encryption, not access control, not a sandbox — an obfuscation-grade reorganization of the unpacker. Same threat model as everything else in this tool (raise the static-analysis cost and defeat automated dumps; the file plus unbounded time always recovers the program); it adds no secrecy beyond the existing frame chain and folds, and it does not yet compose with the native boundary — it is refused there rather than shipped unverified.

## Per-function VM tiers (`--@vm(secure|fast|none)`, phases 2a–2b)

A line comment `--@vm(secure|fast|none)` on the line immediately preceding a supported function-definition statement attaches the tier to **that function only**:

```lua
--@vm(secure)
local function activate(key)
    -- ...runs with the max-equivalent per-proto knobs
end

--@vm(fast)
local function hot(n)
    -- ...balanced VM for this subtree, shuffle off
end

--@vm(secure)
local function outer(x)
    local function inner(y)      -- inherits secure
        return y * 2
    end
    --@vm(fast)
    local function nested(z)     -- switches to fast
        --@vm(secure)
        local function deep(w)   -- switches back to secure
            return w + 1
        end
        return deep(z)
    end
    return inner(x) + nested(x)
end

--@vm(none)
local function build_menu()      -- host speed, outside the VM entirely
    return { "New", "Open", "Quit" }
end
```

### Attachment forms (fixed)

- `local function f(...)` — top level or nested, any depth.
- `function a.b(...)` / `function obj:m(...)` — dotted and method forms.
- `name = function(...)` — including `local name = function(...)`, dotted paths (`t.x = function(...)`), and heads where the `function` keyword starts on a later line than the statement:

```lua
--@vm(secure)
t.x =
    function(...) end
```

The attribute must be on the line immediately above the **statement**; nothing may come between. Nested definitions **inherit** the parent tier unless they carry their own attribute, and may switch back and forth (secure → fast → secure, any number of levels). Each attribute names exactly one definition; two supported definitions on the line an attribute points at are ambiguous and refused.

### What is not supported (loud build error, never silently ignored)

- Anonymous callbacks passed as arguments (`f(function() ... end)`) and function values in table constructor fields (`{ cb = function() ... end }`) — out of scope.
- Any other attachment shape: `return function() ... end`, bracket targets (`t["k"] = function(...) end`), multi-target assignment (`local a, b = function(...) end`).
- An attribute on any other line than the one directly above the statement, a trailing comment carrying the directive (`local function f() --@vm(fast)`), a second attribute above the same definition, or an unknown/malformed tier. All are hard build errors.
- `--@vm(none)` **nested** inside a function that stays in the VM — a nested subtree cannot leave the proto tree. Move the attribute to the outermost function, make the enclosing subtree `--@vm(none)` too, or split the inner one out.
- `--@vm(secure|fast)` nested **inside** a top-level `--@vm(none)` — the plain half is one source build and cannot host VM tiers.
- `--@vm` anywhere in `--dialect luau|lua52|lua53|cfxlua` sources (attributes are Lua 5.1 syntax and dialect sources never reach the VM), with `--vm off`, with `--preset fast`, or combined with `--vm selective|except` (two split mechanisms cannot describe one chunk). The literal string `--@vm` outside strings and long comments is reserved syntax everywhere, including in prose comments — a build containing it is refused, not built.
- `--@vm` inside a string or long comment is data, not an attribute — in a build that reaches the VM. There the source is tokenized: the occurrence is skipped, and when it is the only one `resolve` finds no attributes and the build takes the attribute-free path. A build that never reaches the VM (`--vm off`, `--preset fast`, `--dialect luau|lua52|lua53|cfxlua`, `--vm selective|except`) refuses it on the bare text before any tokenizing — that gate is a plain search for `--@vm` — so there an occurrence inside a string or in prose is a hard build error, not data.

### Tier semantics

- **`secure`** — the function compiles with the max-equivalent per-proto knobs that exist today: the block shuffle is forced on for that proto (it overrides `--no-shuffle-blocks`), and the fusion catalogue (build-global) is used as drawn. **META and the dispatch family remain build-global in 2a: a secure-tier function in a non-secure build does NOT get META.** In a `max` (or `secure_online`/`pure_online`) build the secure function is covered like every other proto. Decoy synthesis (`junk_protos`/`live_decoys`), string virtualization, numeric regions and every other build-global pass are likewise *not* re-scoped per proto. `--no-superops` empties the fusion catalogue for the whole build, secure tier included.
- **`fast`** — the balanced VM for that subtree with fusion ON and the block shuffle OFF for that proto (overriding the build default). Decoys stay build-global — they are copies of whole prototypes and there is no per-proto decoy pass.
- **`none`** — the lifted function gets the full source-level pipeline as its compensating protection (phase 2b): **the four source-level passes (`cff`, `opaque_predicates`, `proxify`, `split_strings`) are forced on in the none half**, on top of the ordinary source build (rename, numbers, lazy strings). The function itself is lifted out of the VM with the `--vm except` machinery: the host half is a plain prologue holding the marked functions; the VM half is the rest of the chunk, with mentions re-pointed at the host table. Consequences, identical to `--vm except`:
  - Top level only (`local function`, `function a.b`, `name = function` at chunk scope). Nested `none` inside a top-level `none` definition stays plain with the rest of it.
  - A lifted function **may not read chunk locals** — they now live in the VM half. Pass them as arguments or use globals; the build is refused with the offending local named otherwise. (The same check is conservative for nested closures: a nested closure may capture the outer function's locals, but may not mention its own parameters — pass values explicitly or keep the helper inside the function.)
  - A dotted or method definition (`function a.b`, `function obj:m`) is emitted verbatim in the prologue, which runs **before any chunk statement**: the base table cannot be one the chunk creates — it has to exist when the artifact loads (a host-provided global works; a table the same chunk creates does not).
  - The host half runs before the VM half; `return` and `...` keep their meaning in the VM tail.
  - See **TRANSFORM (phase 2b)** below for what the forced passes buy and the nil-vs-`false` rule.

### TRANSFORM (phase 2b): what the none half receives

The `none` tier is the host-speed escape hatch with the protection moved in, not removed. The plain-half build forces the four source-level passes **on** when they are unset — they are opt-in flags everywhere else in the builder:

- **`cff`** wraps every function body and the chunk in a seeded state machine (`while` + shuffled-decoy `if/elseif`), so the none half reads as a dispatcher, not as linear code.
- **`opaque_predicates`** prepends always-true/always-false branches that frustrate CFG analysis.
- **`proxify`** wraps `local x = <literal>` initializers in a table-backed proxy call with a seed-derived key.
- **`split_strings`** splits long string literals into concatenated fragments before string encryption (the "вынос констант" half: with `mangle_numbers` and string virtualization, which already run in source builds, string literals and number constants in the none half are rewritten or encrypted rather than singled out for clear text; anything a rewriter cannot recognize stays as it would in any source build).

**The nil-vs-explicit-`false` rule.** An *unset* option (nil) is forced on **for the none half only**. An *explicit* `false` — `--no-cff` and friends, or `{ cff = false }` — is respected, exactly as a user would expect: you can take one pass back out of the none half without touching anything else. An explicit `true` behaves as before. The forcing is scoped to the `none` splice (`protect_tiers`): nothing is forced in attribute-free builds, in plain `--vm except`/`--vm selective` builds (their plain half is unchanged), or in the VM half. `resolved` is restored to its incoming value after the plain-half build returns, so the rest of the build sees exactly the user's options. `--vm off`, `--preset fast`, dialect sources and combined `selective`/`except` modes remain refused with `--@vm` as they were in 2a.

**Attribute-free builds are byte-identical** to the previous builder at the same seed and options (`balanced`/`max`/`fast`, sha256-verified, and `make examples` leaves `dist/` untouched). Tiered builds necessarily differ from 2a artifacts: the none half carries these passes now.

**Guidance — which tier, when.** This is the house rule for `--@vm` placement:

- **Tick handlers, per-frame work, hot inner loops** → `--@vm(none)`. VM dispatch costs hundreds of times a native call; code whose cost profile is dominated by call frequency or loop overhead belongs at host speed with the source pipeline around it, not under the interpreter. `none` with 2b is the right default for that code — it is no longer plain-text-with-renames, it is flattened, proxified and split source.
- **Warm code that enters rarely enough that VM speed is invisible** → `--@vm(fast)`: the balanced VM with fusion ON and the block shuffle OFF, for functions you want virtualized but not paying shuffle cost.
- **Crypto verification, licence checks, activation and lease paths — anything entered on the order of once per run, or as rarely as an hourly refresh** → `--@vm(secure)` (in `max`/`secure_online`/`pure_online` builds it gets META like every proto; in non-secure builds it is the max per-proto knobs minus META). The whole point of the VM's cost is that the attacker pays it, not you, on code you enter once.
- The intended shape of a client: `none` on the frame loop and the hot paths, `fast` on warm helpers, `secure` on the license and signature checks. If in doubt, measure with `tools/perf.lua` and put the tier on the checks that gate access, not on the loop that draws the frame.

### Byte identity

Builds whose source contains no `--@vm` are byte-identical to the pre-2a builder at the same seed and options (`balanced`/`max`/`fast`, verified by sha256 and by `make examples` leaving `dist/` untouched).

### `info` fields

Attributed builds report `info.tiers`: a list of `{ line, tier, name }` for every recognized attribute, in file order of attachment. Attribute-free builds carry no `tiers` field.

## Small-function inlining (`--inline`, phase 4a)

`--inline` is an opt-in, off-by-default source-level pass (no preset implies
it, and it never silently changes a build) that rewrites small local-function
call sites to the callee's body before the backend sees them. In VM builds it
runs inside the VM compiler on its AST; in `--vm off` builds and in the source
half of tiered builds it parses the (Lua 5.1) program, rewrites, and prints
it back. `protect()` reports what it did as `info.inline_stats`.

What inlines. A candidate is a local function (or `local name = function`)
whose body fits a budget (default 600 nodes / 120 statements), has no
observable side channels, and whose returns are either uniform-arity value
lists or a single `return e` arm ("forwarder"). Examples that inline:
`local function add(a, b) return a + b end`, multi-return producers used in
multi position, varargs forwarders (`return ...` and `return f(...)`), and
nested candidates inside other candidates (outer-first capture is avoided by
expanding innermost first).

How it stays correct. Where the callee reads an upvalue, the write site's
current binding is read once into a fresh local at the call site and the
callee's reads are rewritten to that copy — a captured value is a value, not
a re-read of an aliased local. Evaluation order is preserved by hoisting in
front of the statement: the head binding, a discard binding for args past the
parameters, then the capture reads, then the body. A call in the trailing
slot of a varargs forwarder expands to the values of that call at run time.
Multi-returning calls in single-value slots keep the first value; the rest
are bound and discarded. Statements the expansion cannot express are never
synthesized — the candidate is refused instead and counted.

What refuses (correctness over coverage). Mixed return arities, dynamic
returns, fall-through with values, a return inside a loop, `goto`/`label` at
any depth, `<close>` at depth 0, `continue` at depth 0, a captured upvalue the
candidate mutates, a body that calls `getfenv`/`setfenv`/`error` at its top level (they
read or replace the calling frame, or throw past the expansion site), varargs
in a non-final slot of the return list of a forwarder,
varargs in any leading binding, method calls (`obj:m(...)`), calls through
non-local callees, call sites whose argument list mentions a shadowed
binding, and the per-call-site copy budget. Every refusal is counted in
`info.inline_stats.skipped_*` and `info.inline_stats.refused_*`; the pass
never miscompiles by refusing.

Known limits. `apply_to_source` (the `--vm off` and NONE-half path) is Lua
5.1 only — other dialects are refused with a build error naming the dialect;
VM builds run the pass for every dialect but the pass is only tested on
`lua51`, and an unknown shape is a loud error, not a silent pass-through.
The expand-into-Table path covers the trailing array field only (the field
Lua itself treats as multi-returning). Bench: `tools/bench.lua --inline`
reports a `bal+inl` row next to the preset rows.

### `info` fields

Builds made with `inline = true` report `info.inline_stats`: a table with
`candidates`, `inlined`, `removed_defs`, `refused` (plus `refused_*` per refusal
reason), `skipped` (plus `skipped_*` per skip reason — `skipped_refused`,
`skipped_vararg`, `skipped_forward`, …) and `copies`. Builds without the
option carry no `inline_stats` field.

The same pipeline note as the unroll section applies: on the VM path the
inliner compiles the post-mutate/dirt program (see Numeric-for unrolling,
`info` fields), so author bodies whose literals the number mangler
expanded often exceed the default 60-node budget and are refused (*too
many AST nodes*), and the calls that do inline are typically the dirt
helper calls — the NONE half reports the author text instead (at seed 7,
balanced: the VM half of a `--@vm(none)` build reports
`candidates=5, inlined=3, refused=2`, the NONE half `candidates=0`).

## Numeric-for unrolling (`--unroll`, phase 4b)

`--unroll` is an opt-in, off-by-default pass (no preset implies it, and it
never silently changes a build) that rewrites Lua
numeric `for` loops whose trip count is a compile-time constant, by a proven
factor or entirely, before the backend sees them. In VM builds it runs inside
the VM compiler on its AST; in `--vm off` builds and in the source half of
tiered builds it parses the (Lua 5.1) program, rewrites, and prints it back.
`protect()` reports what it did as `info.unroll_stats`.

Which loops qualify. The initial value, the limit and the step must be
compile-time constants the pass can prove: a numeric literal (optionally
through parentheses or a leading unary `-`/`+`), or the exact sum the compiler
produces for one of those. Bounds must be integer-valued numbers with an
absolute value below 2^52, and the step must be nonzero (a zero step loops
forever in Lua 5.1 — the loop is kept exactly as written, not rewritten).
Everything else — named bounds, call results, float steps, out-of-range
literals — is skipped and counted, not guessed at.

How it rewrites. A trip count of zero does not run and is eliminated. Trip
counts at or below `max_full_trip` (default 8, and N × body nodes ≤
`max_full_nodes`, default 160) are eliminated outright: the body is emitted
N times, once per iteration value, with no loop left behind. Larger trip
counts keep a strided main loop — `for i = init, init + (q - 1)·factor·step,
factor·step` — with `factor` (default 4) body copies inside, one fresh loop
local per copy, and a short trailing epilogue loop (a plain numeric `for`,
fewer than `factor` iterations) covering the remainder; negative steps unroll
symmetrically, descending the same way the loop itself does. All trip
arithmetic uses corrected floor division on exactly-representable integers,
so the generated bounds are exact — including the `0 ≤ r < factor` epilogue.

How it stays correct. Lua evaluates init/limit/step once, before the loop;
they must be constants here, so dropping or duplicating that evaluation is
unobservable. The loop variable is a fresh local per iteration in Lua, and
every unrolled copy rebinds it the same way: a fresh `__lp_un_i_*` local
inside the copy's own `do ... end` block, so (a) reads and writes of the loop
variable inside the body — assignments included — only ever touch that
copy's local, never the next copy's, and (b) a closure captured inside the
body captures this copy's cell, exactly as Lua's per-iteration fresh cell
behaves. Locals declared by the body do not leak past the copy (`do ...
end` scope). `return` inside the body is unaffected by duplication. `break`
is handled, not ignored: on the elimination path the whole region is wrapped
in `repeat ... until true` only when the body contains a break, which
re-homes copied depth-0 breaks to the nearest enclosing loop exactly as the
original loop was (Lua 5.1 allows `break` only as the last statement of a
block, and the copies keep that position). On the kept-loop (factor) path a
break would bind to the strided main loop while the epilogue still ran —
demonstrated, so ANY `break` in the body refuses the loop there (counted as
`refused_break`) and the original loop is kept. `goto` or a label anywhere
in the body is refused (a copied label duplicates a label); Luau `continue`
anywhere is refused (it cannot be re-homed to the next unrolled copy).

Tier boundaries (2a/2b). The pass runs on one AST at a time, once per build
half, so it can never unroll across a `--@vm` boundary. The NONE (plain) half
is unrolled at source level (`info.plain_unroll_stats` reports it); the VM
half is unrolled inside the VM compile (`info.unroll_stats` reports it). A
loop whose body calls a `--@vm`-attributed callee is NOT refused: at unroll
time the callee is an ordinary call, and duplicating the call site preserves
the order of every effect, so the attribution and the semantics are both
kept. Attributed callees stay attributed. `--inline` (phase 4a) runs before
`--unroll`; the order is fixed, in both build paths, and unroll never
re-triggers inline.

Bench. `tools/bench.lua --unroll` reports `bal+unr` and `max+unr` rows next
to the preset rows (seed 7, balanced/max, this tree): on the 1e6-trip `loop`
case the max artifact ran ≈2125 ms → ≈1416 ms (≈33% faster; the balanced one
is parity within run-to-run noise) and the artifact shrank 63 788 B →
57 608 B (max) and 56 874 B → 48 015 B (balanced, −15.6%); the 100k-call
case is parity within a few percent in both presets, where dispatch cost,
not loop branches, dominates. Where the pass does not pay, it does not win;
default stays off. Dirt-decoy loops inserted by the source-level decoy pass
are also unrolled on opt-in builds (they are constant-bound too; the
transform is semantics-preserving and the stats report it).

Limits (defaults, overridable with `unroll = { limits = { ... } }`).
`max_full_trip` 8; `factor` 4; `max_body_nodes` 40 (factor path body cap);
`max_full_nodes` 160 (total cap for elimination); `max_trip` 10 000 000
(hard cap on the statically known trip count); `max_fresh_locals` 32 (the
copies' rebinding locals). Candidates beyond the caps are refused and
counted, never miscompiled.

Known limits. The `--vm off` and NONE-half path is Lua 5.1 only — other
dialects are refused with a build error naming the dialect; VM builds run
the pass for every dialect but only `lua51` is tested. Bounds and step must
be integer-valued below 2^52 in magnitude; fractional bounds keep their
original loop. The epilogue is a small extra loop (fewer than `factor`
iterations) rather than straight-line copies. `make test` runs
`tests/unroll.lua` (63 tests) through both pipelines, plus the differential
suite with `--unroll` (`luajit tests/differential.lua --unroll`).

### `info` fields

Builds made with `unroll = true` report `info.unroll_stats`: a table with
`loops`, `candidates`, `unrolled`, `eliminated`, `refused` (plus
`refused_trip`, `refused_size`, `refused_goto`, `refused_label`,
`refused_continue`, `refused_break`), and `skipped` (plus
`skipped_nonconstant`, `skipped_non_integer`, `skipped_bounds_too_large`,
`skipped_zero_step`). Attributed (`--@vm`) builds additionally report
`info.plain_unroll_stats` with the same shape for the source half and
`info.plain_inline_stats` for its inline counterpart. Builds without the
option carry no `unroll_stats` field.

One thing to know before reading those numbers: on the VM path the pass
does not compile your text. Every integer literal in the author source is
expanded into an arithmetic expression by the number mangler before the
pass runs (`numbers.mutate`, `tools/luaobfuscator.lua:716`), and then the
dirt prelude is inserted (constant-trip decoy loops; `light` = 3), so by
the time the unroller sees the program, author bounds like
`for i = 1, 1000000` are no longer provable constants — they land in
`skipped_nonconstant` — and the loops that do unroll are typically the
dirt decoy helpers. The stats are truthful for the post-mutate/dirt
program that actually enters the VM, which is what ships in the artifact;
nothing is swapped, dropped or doubled. The plain (NONE) half is a source
build (`flow = false`), which skips both steps, so
`info.plain_unroll_stats` describes the author text (at defaults it
reports `loops=1, unrolled=1`). At seed 7 (balanced, inline+unroll): the
VM half of a `--@vm(none)` build reports `loops=4, unrolled=3,
skipped_nonconstant=1`, the NONE half `loops=1, unrolled=1`.

## Mixed boolean-arithmetic rewriting (`--mba`, phase 4d)

`--mba` is an opt-in, off-by-default pass (no preset implies it, and it
never silently changes a build) that rewrites arithmetic and bitwise
expressions whose operands are provably integer-valued and in signed int32
range into exact-double-safe mixed boolean-arithmetic (MBA) identities —
bxors and bands multiplied into arithmetic — before the backend sees them.
In VM builds it runs inside the VM compiler on its AST, after inline and
unroll (the order is fixed, in both build paths, and mba never re-triggers
either); in `--vm off` builds and in the source half of tiered builds it
parses the (Lua 5.1) program, rewrites the AST and prints it back with the
minimal printer (a shebang survives). `protect()` reports what it did as
`info.mba_stats`.

Which operands qualify (type I). An operand is provably int32 only if it is
an integer-valued literal in `[-2^31, 2^31 - 1]` (numeric literal,
optionally through parentheses or a leading unary `-`/`+`); a tree of
`+,-,*,%,^,/` whose leaves are all such constants, folded with exact double
arithmetic and re-checked against the range (used only to prove the
operand; the folded tree stays in the output); a `bit.*` call
(`bxor`/`bor`/`band`/`bnot`) or the dialect-native `& | ~` operator and
unary `~` on type-I operands; `math.floor`/`math.ceil` applied to a type-I
operand (only in passages where `math` cannot mean something else — see
below); `Unary -`/`+` on a constant-valued type-I operand (non-constant
negation is refused: `-(-2^31)` is not int32); or a parenthesis wrapper
around any of those. Everything else is refused and counted, never guessed
at.

The identities (all exact for signed-int32 operands under two's-complement
bit arithmetic, with every intermediate below 2^53, so the double assembly
never rounds):

    add:  a + b      ==  bxor(a, b) + 2 * band(a, b)
    sub:  a - b      ==  bxor(a, b) - 2 * band(bnot(a), b)
    bxor: bxor(a,b)  ==  a + b - 2 * band(a, b)
    band: band(a,b)  ==  bor(a, b) - bxor(a, b)
    bor:  bor(a,b)   ==  (a + b + bxor(a, b)) / 2
    bnot: bnot(a)    ==  -a - 1

All six were verified exhaustively on `[-512, 512]^2`, on a 51-point int32
edge set crossed pairwise (the boundaries `0, ±1, ±2^k, ±(2^k - 1)`, int32
min/max, negatives), and on 3,000,000 random int32 pairs, in doubles, with
these exact expressions; the same sign-extension argument keeps them exact
under 64-bit bitwise semantics (lua53/luau/cfxlua) at any width ≥ 32 for
int32-range operands. They are sound *for the operand range admitted and
for nothing else* — the pass admits nothing it cannot bound.

Shadowing gates (admission, not emission). A chunk that binds or assigns
`bit` anywhere could bind a table whose `band` returns floats, and one that
binds or assigns `math` could bind a float-returning `floor`; a shadowed
identity would corrupt the fold. When `bit` is bound or assigned anywhere in
the chunk, bit-call candidates are refused outright (counted as
`skipped_shadow`) and `bit.*` admission is silenced everywhere (those
refusals land in `skipped_operand`); likewise `math.floor`/`math.ceil` when
`math` is. Raw-operator and arithmetic candidates carry no such dependency
and are unaffected. Emission never references either global. The bnot
formula `-a - 1` needs no bit table and applies regardless.

Evaluation order and side effects. Every non-literal admitted operand is
hoisted, in left-to-right order, into a fresh `local __lp_mba_*` binding
inserted before the enclosing statement (plain literal subtrees are left
inline); function bodies are hoist arenas. Because the rewritten formulas
mention their operands more than once, a candidate whose admitted operand is
not a compile-time constant may only cross *pure* ground: once an impure
event (a call, an index with a possible metamethod, a read or write of a
global; locals and upvalues are raw) has been seen earlier in the statement,
every candidate needing a hoist is refused (`skipped_order`). An operand
that is a bare local read does *not* cross freely either — the impurity may
write it through an upvalue. The bnot formula evaluates its operand exactly
once, in place, so it is exempt from the order gate entirely.

One rewrite per candidate, topmost first. The rewritten node's children are
emitted atomically (hoisted once or left inline) and are never recursively
rewritten; sibling subtrees outside a rewritten candidate are. Refusals are
the soundness boundary and every refused candidate is counted:
`skipped_operand` (not provably int32), `skipped_magnitude` (integer-valued
const outside int32), `skipped_dialect` (the plain Lua 5.1 source half can
spell no bitwise operator — everything except bnot is refused there),
`skipped_shadow` (shadowed `bit` — see above), `skipped_order` (impurity
precedes and an operand is not a compile-time constant), `skipped_unsupported`
(an int32-range `<<`/`>>` shift has no exact identity here and is counted,
never approximated) and `skipped_budget` (the per-`apply` rewrite budget ran
out; `limits.max_rewrites`, default 512). `stats.targets` counts the
candidates found and equals `applied` plus the `skipped_*` counters.

Dialect support. The VM half emits the bitwise identities for every dialect
(the operators become opcodes and the runtime carries the bit handlers;
`uses_bits` is set when anything was rewritten). lua53/luau/cfxlua also own
the operators natively, so the identities print fine natively. The plain
Lua 5.1 source half can spell none of them, so every rewrite except bnot is
refused there and counted as `skipped_dialect`; bnot (`-a - 1`) is pure
arithmetic and prints fine. The plain path is Lua 5.1 only, like the rest of
the source half (other dialects are a build error naming the dialect).

Tier boundaries (2a/2b). The pass runs on one AST at a time, once per build
half, so it can never rewrite across a `--@vm` boundary; the NONE half
reports through `info.plain_mba_stats`, the VM half through `info.mba_stats`.
Dirt-decoy loops inserted by the decoy pass are constant-bound and their
constants are admitted on opt-in builds, so the stats describe the
post-mutate/dirt program the VM compiles, exactly as for unroll.

Bench. `tools/bench.lua --mba` reports `bal+mba` and `max+mba` rows next to
the preset rows (seed 7, balanced/max, this tree); they are print-only, and
the baseline is untouched. On this tree the `loop` row is parity with the
preset rows (56 874 B / 63 788 B), the `calls` row prints 59 696 B / 61 461 B
and the `mixed` row prints 61 784 B / 54 440 B — larger than plain `balanced`
(47 401 B) and `max` (51 246 B), because the VM half rewrites the dirt
program's constant arithmetic into bitwise form, which is larger by design.
Times are single-shot wall clock on a shared machine and are noise at this
magnitude; no row wins broadly, so no preset implies `--mba` and the default
stays off. MBA is an opacity transform like the rest of the pass family: it
is semantics-preserving, not a vulnerability claim, and stacks with inline
and unroll rather than replacing either.

Known limits. Nightly-of-note: the pass rewrites only what it can bound, so
it fires rarely on author code without bit operations (most admitted
candidates on the VM half are dirt-program constants); shifts are never
rewritten; shadowing silences the whole admission class conservatively; the
plain Lua 5.1 half re-prints what it parsed, which normalizes cosmetic
spacing and parentheses even when it applies nothing.

### `info` fields

Builds made with `mba = true` report `info.mba_stats`: a table with
`targets`, `applied` (plus `applied_add`, `applied_sub`, `applied_bxor`,
`applied_band`, `applied_bor`, `applied_bnot`) and `skipped` (plus
`skipped_operand`, `skipped_magnitude`, `skipped_dialect`, `skipped_shadow`,
`skipped_order`, `skipped_unsupported`, `skipped_budget`);
`targets == applied + applied-skip sum` holds by construction. Attributed
(`--@vm`) builds additionally report `info.plain_mba_stats` with the same
shape for the source half. Builds without the option carry no `mba_stats`
field. Limits (defaults, overridable with `mba = { limits = { ... } }`):
`max_rewrites` 512. `make test` runs `tests/mba.lua` (66 tests) through
both pipelines, plus the differential suite with `--mba`
(`luajit tests/differential.lua --mba`).

## Debug map (`--pdb`)

`--pdb` is a second output of the build, never a field of the artifact
(`docs/pdb.md` is the specification and the data model):

```sh
luajit tools/luaprotect.lua src/app.lua -o dist/app.lua --pdb
# writes dist/app.lua and dist/app.lua.pdb.json
```

- The map is `{version: 1, fp, source_mark, built_at, entry, options, protos}`
  where `protos.<id>.pc.<token>` is a sparse `{file, line, col}` and
  `protos.<id>.locals` / `upvalues` are the names the artifact stores as
  `(stripped)`. One entry per prototype, keyed the way the runtime numbers it.
- **The artifact does not change.** Same source, same seed, same options ⇒ the
  same bytes with and without `--pdb`; the map is collected on the side
  (`vm.pdb_begin`/`vm.pdb_take` in `tools/luavm.lua`) and turned into the
  document by `protect()` (`info.pdb`), which still writes no files. `built_at`
  is re-stamped by the CLI, so two writes of one build differ only in that
  field.
- **Columns are the compiler's.** The builder's source pass preserves line
  numbers but can change a line's length, so `col` points at the same token in
  the line the VM compiled, not necessarily at the same byte of the file on
  disk (`docs/pdb.md` §2 measures the §5 fixture: byte 15 there, byte 21 in the
  author's file).
- **Refused, naming `--pdb`**, where the map would describe something the
  runtime does not do: `vm = "off"` / `--preset fast`, any dialect other than
  `lua51`, `--vm selective` / `--vm except`, and `--payload-stages N` with
  `N > 1`. The CLI also refuses `--pdb` without `-o` (exit `2`, before the
  build) and a build that fell back to source obfuscation (exit `1`, no empty
  file). `--@vm` tiers are allowed; the map covers the VM half only.
- `protos.<id>.name` is the name the syntax gave the definition (`local
  function f`, `function a.b.c`, `function a:b`); the chunk and anonymous
  closures carry no `name` key at all, and none is invented. The helpers the
  source pass injects are real `local function __x` definitions, so they are
  named the way the compiled text names them.
- `--pdb` is listed in `--help` (the `debug` group).

### Runtime footer (`--pdb-footer`)

```
luajit tools/luaprotect.lua src/app.lua -o dist/app.lua --pdb --pdb-footer
```

An artifact built with `--pdb-footer` appends one line to an **uncaught** VM
error — the pc the error was raised at, and the build's mark, which is what
makes the paste resolvable against one map and no other:

```
luajit: app.lua:5: attempt to index a nil value
at [proto 7, pc 3, fp 1cb3a8adee74]
```

- The artifact is the only thing that changes: the map is byte-identical with
  and without the flag, and a build without the flag is byte-identical to the
  builder before the flag existed. This is the one exception to the "PDB never
  touches the artifact" rule, which is why it is a separate opt-in.
- It prints **no names**, no locals and no source text — `docs/pdb.md` §3's rule
  applies to the artifact too.
- Errors the program catches with `pcall` are untouched: the append happens
  where the error leaves the VM.
- Cost: the runtime writes `__frame.pc` once per executed instruction in that
  build (the frames in a `--line-numbers proto` build otherwise carry the entry
  pc only). The reported line does not move: `proto` mode stores the definition
  line for every pc.
- Refused, naming `--pdb-footer`: `vm = "off"` / `--preset fast`, any dialect
  other than `lua51`, and `--vm selective` / `--vm except`. Unlike `pdb`,
  `payload_stages > 1` is allowed (the footer prints what the runtime knows; a
  map still needs one stage), and `--@vm` tiers are allowed — a crash inside a
  `--@vm(none)` function reports the VM call site, because the host half has no
  pcs.
- **Upload is opt-in and cannot fail the build.** `luajit tools/activate.lua
  admin pdb-post --file <out>.pdb.json` reads the map, takes the `fp` from the
  map itself (a file whose `fp` is not 12 lowercase hex digits is refused
  before anything is sent), and posts the bytes unchanged to
  `POST /admin/pdb/<fp>` through the admin plumbing `status`/`approve` use.
  `tools/protect.sh` does this after an `LP_PDB=1` (or `--pdb`) build, and
  `sh manage.sh`'s Protection flows ask once per build (default no, `LP_PDB`
  answers for scripts). No token, no server or a bad token prints a warning and
  a line in the summary and the build still succeeds: the artifact is the
  deliverable, the map stays at `<out>.pdb.json`, and re-running `pdb-post` is
  the retry. Without the opt-in no map is written and nothing is sent.

## Static recoverability, measured (phase 5, item 17)

`tests/lifter.lua` takes a build apart with nothing but the artifact's bytes and
the published format -- no host, no `loadstring`, no execution of the artifact --
and records what comes back, per preset at seed 7. The numbers are a committed
baseline, and the suite fails by name when one of them grows: more of a build
must not become statically readable without the PR that moved the number saying
why (`luajit tests/lifter.lua --update` rewrites the baseline in place; never
bump it to turn a red gate green).

| what a static reader gets (seed 7) | `balanced` | `max` |
| --- | --- | --- |
| payload instructions recovered | 0 of 336 | 0 of 336 |
| payload constants recovered | 0 of 5 | 0 of 5 |
| payload identifiers / opcode names recovered | 0 / 0 | 0 / 0 |
| frames opened | 0 of 2 | 0 of 2 |
| base64 alphabet readable in the text | no -- 9 alphabet-sized pieces, best unmasking 0 of 65 symbols in 6 156 tries | no -- 9 pieces, best 0 of 65 in 6 543 tries |
| frame texts located | 2, 31 720 base64 symbols | 2, 30 515 base64 symbols |
| distinct arithmetic literals located | 388 | 431 |

Structure leaks, content does not. A reader can state the artifact's size, that
the payload travels in frames, how many, and how big each frame's text is; it can
evaluate every arithmetic literal the emitter spells its numbers with; it can see
that the base64 alphabet is present as nine 8-symbol pieces, and it can attack
them with the same transforms the format documents (every visible number as a
xorshift key, every single-byte key, the index mask): the best any transform
does is 0 of the 65 symbols an alphabet needs, where a real alphabet lands above
56. It cannot read the alphabet, and therefore cannot decode a single frame byte -- and the frame keys
fold a runtime digest on top of a per-build base, so a readable alphabet alone
would still not open a frame. Both barriers are measured separately: the suite
writes its own artifact in the same documented format, and that one -- plaintext
alphabet, key as a literal -- is lifted to 100% of its instructions, constants,
names and opcode names; with the key folded into an unknown runtime digest, the
same artifact opens 0 frames while the alphabet stage still succeeds.

Scope, stated rather than implied: this measures **static** recoverability only.
What a *runtime* attacker gets -- a fake or lying host, a payload asked to run in
a restricted environment -- is a different question, measured by
`tests/mockenv.lua` (see `docs/activation.md`). Neither number predicts the
other, and neither is a claim about a determined reader with a debugger attached
to a real host.

## The corpus, and what the world said (phase 5, item 16)

`tests/corpus.lua` is the build-side half of the dialect corpus: sample programs
shaped like the code each surface actually runs, built with the dialect that
surface needs, and -- when the reference interpreter is installed -- *run*, with
the artifact's output compared against the plain run of the same source. A sample
that only builds proves nothing about semantics; the differential is the test.
Samples carry the expected numbers too, so an edit that silently changes what a
sample computes fails by name instead of moving both sides of the comparison
together.

| sample | surface | what it exercises |
| --- | --- | --- |
| `cfx.vector.guarded` | CfxLua / FiveM client | `vector3` and `Citizen.CreateThread` guarded, so the sample also runs where the host is absent |
| `cfx.hash.dispatch` | CfxLua / FiveM command table | backtick joaat hashes as table keys, `` `ABC` `` case folding, `math.type` on a hash |
| `cfx.resource.consts` | CfxLua / FiveM resource | `<const>` limits, a `<close>` value whose `__close` fires, `//`, `%`, `&`, `\|`, `>>` |
| `luau.module.typed` | Luau / Roblox module | a typed module API, compound assignment, `continue`, generalized iteration over a typed record list |
| `luau.loop.tasks` | Luau / Roblox task loop | `continue`, if-expressions, interpolation, generalized iteration over a bare list |
| `luau.iter.generalized` | Luau / Roblox iteration | generalized iteration in every form the surface uses: bare list, keyed table (aggregated, so key order cannot matter), bare member, iterator function, `__iter`, and the refusal a non-iterable gets |

`export type` (what a Roblox module opens with) is covered build-side, so it does
not need an interpreter to be checked. `LUA54_BIN` / `LUAU_BIN` point the suite at
the reference binaries; a missing binary skips its cases with a printed reason,
the same rule the dialect suites follow -- except on Linux CI, where the workflow
installs both in hard steps and a missing one is a failure by name, so the corpus
cannot go green with its differentials skipped.

The corpus is also a ledger. Results from outside this checkout are recorded with
their date, outcome and one line of lesson, so the next reader inherits the
finding instead of re-deriving it:

| id | surface | outcome | lesson |
| --- | --- | --- | --- |
| `live-gmod-2026-12-28` | GLua / Garry's Mod | blocked | the VM loader needs `loadstring`, which GMod's sandbox does not expose; the host compiles through `CompileString`, so routing the loader through it is a loader change, not a build option |
| `live-roblox-2026-12-28` | Luau / Roblox | pending | a Luau interpreter is not a Roblox host: "verified on Roblox" means something ran it there |
| `live-gmod-2026-12-29` | GLua / Garry's Mod | pass, with a known false positive | the loader fix landed live: `balanced` printed all nine `[LPTEST]` lines exact on the server *and* client realms with no errors, and `max` printed the same nine on both realms and then raised `[ERROR] instrumentation detected` at `gmod-canary-max.lua:147` -- the anti-debug hook guard tripping on the ambient GLua debug hook, ticketed to the guard. The payload was right and the guard was wrong, so it is recorded as a known false positive rather than a pass; a guard that inspects debug hooks has to expect the host to have one installed already |
| `live-roblox-2026-12-29` | Luau / Roblox | pass | visible builds, both presets: all nine lines exact with no errors (`roblox-canary-balanced:143`, `roblox-canary-max:159`). Hidden builds refuse on Roblox by design (the hoststubs matrix), and Luau has no `debug.gethook`, so the `max` guard is inert there rather than armed -- a hidden build is refused outright instead of being half-guarded |
| `live-gmod-2026-12-31` | GLua / Garry's Mod | pass | the first max run refused with `instrumentation detected`: the loader guard was tripping on the host's own CompileString adapter (GLua has no loadstring/load); bind-digest lives on a forked beta3 build, so the run used `--no-bind-digest`. After #222 (and the same class of guard hardened in #223): max with anti-debug on, `--no-bind-digest`, on a live GMod host (build 2026.12.11) -- all nine `[LPTEST]` lines exact on the server realm and the client realm, no errors. The host's own compile adapter is not instrumentation: a guard downstream of CompileString has to expect the host's compile path |
| `live-roblox-potassium-2026-12-31` | Luau / Roblox (Potassium executor) | pass | balanced was 9/9 exact before the fix; max refused `instrumentation detected` before #223. The probe found Potassium's `debug.getinfo` is a polyfill without a `what` field for C functions (`debug.info` says `[C]`). After #223: max, anti-debug on, visible Luau build -- all nine lines exact. A missing what field is not evidence: the guard trips only on a positive non-"C" string |
| `live-cs2-metamod-2026-12-31` | LuaJIT / CS2 Metamod | pass | `max` with `--no-bind-digest` and anti-debug on, and `balanced`: all nine lines exact. Probe: loadstring/load present, `string.dump` behaves as stock, no debug library at all (the guard is inert), no `CompileString`. With no debug library the hook guard is inert, not armed -- absence of the library is a clean pass, not a gap |

The nine `[LPTEST]` lines those verdicts are measured against are recorded verbatim
in the suite (`CANARY_LINES`), so "9/9 exact" means those nine strings in that
order and nothing else; an entry that claims them has to point at them. Entries are
appended, never rewritten -- v1 stays under v2 -- and the ledger test fails if a
later entry is dated before an earlier one, if a `pass` carries a finding, or if a
match is claimed against a transcript of its own.

And it catalogues what the builder cannot honour, per surface, with today's
outcome rather than a shrug -- GMod has no dialect at all (`&&`, `||`, `!`, `!=`,
`/* */`, `//` comments and `#pragma` are refused loudly; `continue` builds, but as
the **Luau** dialect, because it is one of the Luau signs auto-detection looks
for, so such a file becomes a Luau artifact that wants `bit32` and a Luau host --
the reason a `glua` dialect has to exist instead of being approximated by
detection). A catalogue entry is not permanent: the one gap the corpus itself
found -- Luau **generalized iteration** (`for _, v in t do`), pinned on
2026-12-28 as "builds, then dies with `attempt to call a table value`" -- left the
table when the compiler learned to lower it (2026-12-29) and became
`luau.iter.generalized`, a value-exact differential: the plain run and the
artifact are compared line for line, so the fix is what is being held in place.
The lowering itself: a single bare expression that is not a call gets a run-time
normalization -- a table iterates pairs-equivalently (`next`-based), honoring a
`__iter` metatable when one is present; a function keeps the generic-for triple
protocol; any other value refuses with `attempt to iterate over a X value`. Calls
and multi-expression iterator triples keep the generic-for path exactly as before
(the discriminator is syntactic, at compile time: single `Call` expression =
generic-for, any other single expression = normalized). lua51/lua52/lua53/cfxlua
do not carry Luau's generalized-iteration semantics and keep the PUC generic-for
protocol: a bare table there faults at the iterator call, exactly as PUC/CfxLua
do.

## `info` Fields

Contains resolved build metadata: `preset`, `dialect`, `dialect_reason` (why auto-detection chose a non-`lua51` dialect; absent for the `lua51` default and for explicit choices), `seed`, `vm_used`, `size_in`, `size_out`, and optional payload/stage digests. Attributed builds report `info.tiers` (see the tiers section above).
Builds made with `inline = true` report `info.inline_stats` (see the inlining
section above).
Builds made with `pdb = true` report `info.pdb`, the §2 document above (and
`info.pdb_map` never survives: it is the collector's raw state and is removed
by `protect()`).

Run `luajit tools/luaprotect.lua --help all` for the complete list of CLI flags.
