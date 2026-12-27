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
- `stego`: `"shape"` to format the artifact as ordinary-looking Lua.
- `cover`: `"off"` | `"light"` | `"full"` (client cover module before loader).
- `ai_decoys`: number of decoy build manifests/marks (0..128; the head manifest's symbol map is built from the artifact's own runtime names).
- `ai_game`: also prepend the never-called attract-mode tetris decoy module (`--ai-game` / `--no-ai-game`; `docs/anti-ai.md`).
- `ai_flood`: number of unused asset-index entries to prepend as parser/context load (0..20000, default 0; `--ai-flood`).
- `ai_vm`: also prepend the never-called decoy bytecode VM module (`--ai-vm` / `--no-ai-vm`; `docs/anti-ai.md`).
- `honeypot`: plant a break-glass canary tag in the decoy paperwork (`--honeypot` / `--no-honeypot`); the tag is reported back as `info.honeypot_tag` for registration as `ACTIVATION_HONEYPOT_TAGS` on the server (`docs/anti-ai.md`, `server/README.md`).
- `provenance`: one printable ownership line (<=160 bytes) prepended to the artifact with its build record; `--provenance` on the CLI.
- `live_decoys`: run decoy prototypes once after the chunk (default: on in `max` VM builds, off elsewhere; `--no-live-decoys` opts out).
- `pdb`: collect a debug map while the build runs and return it as `info.pdb` (see "Debug map" below). Off by default; the artifact is byte-for-byte the build without it. `entry`: the source path recorded in the map (the CLI sets it to the input it was given). `docs/pdb.md`.

## Per-function VM tiers (`--@vm(secure|fast|none)`, phase 2a)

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
- **`none`** — the existing source-obfuscation pipeline for that subtree. **In 2a, `none` is pre-TRANSFORM**: the function is lifted out of the VM entirely with the `--vm except` machinery. The host half is a plain prologue holding the marked functions; the VM half is the rest of the chunk, with mentions re-pointed at the host table. Consequences, identical to `--vm except`:
  - Top level only (`local function`, `function a.b`, `name = function` at chunk scope). Nested `none` inside a top-level `none` definition stays plain with the rest of it.
  - A lifted function **may not read chunk locals** — they now live in the VM half. Pass them as arguments or use globals; the build is refused with the offending local named otherwise.
  - The host half runs before the VM half; `return` and `...` keep their meaning in the VM tail.
  - TRANSFORM (phase 2b) is the designed replacement for hand-splicing; `none` in 2a is the pre-TRANSFORM behavior and is documented as such.

### Byte identity

Builds whose source contains no `--@vm` are byte-identical to the pre-2a builder at the same seed and options (`balanced`/`max`/`fast`, verified by sha256 and by `make examples` leaving `dist/` untouched).

### `info` fields

Attributed builds report `info.tiers`: a list of `{ line, tier, name }` for every recognized attribute, in file order of attachment. Attribute-free builds carry no `tiers` field.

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

## `info` Fields

Contains resolved build metadata: `preset`, `dialect`, `dialect_reason` (why auto-detection chose a non-`lua51` dialect; absent for the `lua51` default and for explicit choices), `seed`, `vm_used`, `size_in`, `size_out`, and optional payload/stage digests. Attributed builds report `info.tiers` (see the tiers section above).
Builds made with `pdb = true` report `info.pdb`, the §2 document above (and
`info.pdb_map` never survives: it is the collector's raw state and is removed
by `protect()`).

Run `luajit tools/luaprotect.lua --help all` for the complete list of CLI flags.
