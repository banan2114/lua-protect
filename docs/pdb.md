# PDB: debug symbols for protected builds (spec)

**Status: implemented, end to end.** `--pdb` collects the map while the build
runs and the CLI writes it beside the artifact; `tools/activate.lua admin
pdb-post` uploads it; `POST`/`GET /admin/pdb/<fp>` (plus `pdb-get`) serve it;
`tools/pdb.lua` and `manage.sh explain` turn a pasted traceback into a
source position, and `--pdb-footer` (opt-in) is the runtime half that prints
the pc. The footer is the only part of the feature that changes an artifact's
bytes, and only when the build asks for it. Roadmap:
`VM-Improvement-Plan.md` §5. Every section below states what exists today; the
last section lists what is explicitly out of scope.

The problem it solves: a release artifact carries no names. `tools/luavm.lua`
only keeps local/upvalue names when it is told to (`__debug_symbols`); a
release build writes `(stripped)` into `__F_local_names` and `__F_up`. The
error text keeps less than that: `__vm_error` prints `name:line: message`, and
with the default `--line-numbers proto` the line is the function's
*definition* line, not the statement that failed (`--line-numbers none` gives
`0`). So a crash in the field looks like

```
load_config:34: attempt to index a nil value
```

Line 34 is where the function was *defined*, not the statement that ran, and
a release build has no names to add: neither the line inside the function nor
the local that was nil. The customer, the operator and the developer are left
guessing. The
artifact must not carry the answer — a PDB does: a map kept **on the
server**, bound to one build, never packed into what ships.

## 1. Debug / release split

| | release (default) | debug (`--pdb`) |
|---|---|---|
| PDB produced | no | yes, at build time |
| Where it is written | nowhere | `<output>.pdb.json`, next to the artifact |
| PDB on the server | no file at all | `server-data/pdb/<fp>.json`, served by `POST`/`GET /admin/pdb/<fp>` (§6) |
| PDB in the artifact | **never** | **never** |
| Local/upvalue names in the artifact | `(stripped)` | `(stripped)` |
| Who uploads it | — | the build flow, during the build: `manage.sh`'s Protection screens or `tools/protect.sh` directly, both through `activate.lua admin pdb-post` (§6) |

- **Release is the default** and stays exactly as today: no file is written,
  nothing is uploaded, the artifact is byte-for-byte what it is now. A
  release build can be explained only as far as §5 allows (function name and
  line that the runtime already reports) — no variable names.
- **Debug** adds one side output: `--pdb` writes the map to
  `<output>.pdb.json` (the CLI owns `-o`, so it owns the name; `protect()`
  itself still does no file I/O). Uploading it to the server that the build is
  activated against, at the moment the
  artifact is built — the same screen that already asks for the URL and the
  preset, whichever entry you came in by (`sh manage.sh` → Protection, or
  `sh tools/protect.sh app.lua` directly; the screens are the same). The file is `0600`, owned by whoever owns `server-data/` (the
  `lua-protect` service user once `setup.sh` has run), and it is the only
  artifact of the process that names the program. `activate.lua admin
  pdb-post` uploads it (§6); until that upload succeeds the file beside the
  artifact is the only copy, and it is created with the builder's umask.
- **The artifact never contains the PDB in either mode.** Debug does not
  change the payload, the symbols or the error strings: it is the same
  artifact, plus a file on the server. A build made without `--pdb` cannot be
  explained later, and a PDB cannot be extracted from a shipped file.

## 2. Data model

One file per build, keyed by the build fingerprint the artifact already has
for activation (`build_marks().build` in `tools/luaprotect.lua`, the
`%08x%04x` mark; the seed-independent `source` mark is recorded too, so an
entry can be found again after a rebuild of the same file):

```
server-data/pdb/<fp>.json
```

```json
{
  "version": 1,
  "fp": "1f3a9c2b0c41",
  "source_mark": "9a71f0c3",
  "built_at": 1766707200,
  "entry": "src/app.lua",
  "options": {"preset": "max", "dialect": "lua51", "stages": 1, "seed": 4211},
  "protos": {
    "12": {
      "name": "load_config",
      "defined": {"file": "src/app.lua", "line": 34},
      "stage": 1,
      "pc": {
        "87": {"file": "src/app.lua", "line": 42, "col": 11}
      },
      "locals": {"3": "config", "4": "path"},
      "upvalues": {"1": "DEFAULTS"}
    }
  }
}
```

Fields:

- `fp` — the build mark; `source_mark` — the seed-independent mark of the
  same source. Lookup uses `fp`, falls back to `source_mark`.
- `protos.<id>` — the VM prototype id, as the runtime numbers it
  (`__F_id` in the generated payload). `name` and `defined` come from the
  compile step; `stage` is the payload stage the prototype ships in
  (`--payload-stages`; `1` when stages are not used), so a pc inside a
  nested stage is not attributed to the wrong copy.
- `pc.<n>` — the program counter inside that prototype, mapped to the
  **original** `file:line:col`. Only pcs that differ from `defined` need an
  entry; anything missing reads as `defined`.
- `locals` / `upvalues` — slot index → the name the compiler had, which the
  artifact stores as `(stripped)`. This is what turns "a nil value" into
  "local `config` at slot 3".

The key is therefore the triple **(artifact, proto, pc)** → file, line,
column, function, stage, names. Everything in a PDB is derived from a build
the operator already has; nothing is invented at explain time.

### What the implemented map actually records

The rules below are what `--pdb` does today; where §6 predicted something
different, this section is what the code does and §6 says why it changed.

- **`protos.<id>`** is the prototype's 1-based position in the program. The
  runtime numbers prototypes `__F_id = base + pi` with `base = #__protos`, which
  is `0` for the program the loader mounts first — so for a single-payload
  build the map's key *is* `__F_id`. Decoy prototypes (`--junk-protos`,
  `live_decoys`) are appended after the real ones and take ids above them; they
  never appear in the map. `stage` is `1`: a `--payload-stages` build is
  refused, because there the id is only assigned when a stage mounts.
- **`pc.<n>` is the token, not the compiler's pc.** Instructions are fused,
  moved into numeric regions, shuffled into blocks and (in a `sec`-tier build)
  interleaved with `META` records before they are numbered; the number the
  dispatcher uses — and the one `__frame.pc` will report — is the slot the
  record lands on. The map is keyed by that slot.
- **Sparse.** An entry is written only where the instruction's line differs
  from `defined.line`; a pc on the definition line reads as `defined`.
- **`col`** is 1-based and points at the first byte of the node that owns the
  instruction (for `config.retries` that is the `c` of `config`). It is left
  out where a rewrite could not trace the slot back to one node — an injected
  `META`, the shuffler's synthetic fallthrough `JMP` — rather than guessed.
- **Line numbers are the author's; columns are the compiler's.** The builder
  runs a source pass (identifier rename, constant folding, whitespace
  normalization) before the VM compiler sees the chunk. That pass preserves
  **lines** exactly — the §5 fixture goes in 43 lines and comes out 43 lines —
  but it changes the length of individual lines. A column therefore refers to
  the line as the compiler saw it. Measured on the §5 fixture, `config` sits at
  byte **21** of the author's line 37 and at byte **15** of the line the
  compiler saw (`    local retries = config.retries` becomes
  `local retries=config.retries`). §5 is corrected below.
- **`name` is the definition's name, or absent.** The parser lifts it from the
  syntax — `local function f` and `function a.b.c` / `function a:b` (the map says
  `c` / `b`) — onto the node, `compile_function` copies it onto the proto and
  the collector records it; nothing serialises it, so the artifact keeps the
  bytes it had. The chunk pseudo-function and anonymous closures (`x =
  function() end` is an assignment, not a definition) carry no `name` key and
  none is invented. The helpers the source pass injects are `local function
  __x` in the compiled text, so they carry those generated names. A named
  definition is what a debugger shows; the runtime message names only the
  chunk.
- **`locals` / `upvalues`** are every name the compiler had: parameters
  included (they are slots 1..n), and the helpers the source pass injects
  (`__drift28` and friends) included — they are real locals of the chunk that
  was compiled, and a pc can crash inside one. Slot numbers and upvalue
  indices are the artifact's own (`__F_slots`, `__F_up`).

## 3. Lookup UX (`manage.sh`)

One item on the main screen, next to Doctor and Clean:

```
Protection > Server / Doctor / Clean / **Explain an error** / Quit
```

The menu item pastes the report — the error line, plus the traceback if there
is one, an empty line to finish — and prints the source location. The engine
behind it is `tools/pdb.lua`, which is a command of its own as well:

```
luajit tools/pdb.lua explain [--text FILE] [--fp FP] [--map PATH] [--dir DIR]
                             [--local] [--url URL] [--token TOKEN]
```

- `--text FILE` the report; `-` or nothing reads stdin. `--fp` supplies the
  build mark when the pasted text does not carry one (`LP_BUILD_MARK=1
  <artifact>` prints it). `--map PATH` reads one map file (the
  `<artifact>.pdb.json` the build wrote) instead of a directory.
- `--dir DIR` where the maps live; the manager passes `server-data/pdb`, the
  default here is the same. `--local` never asks the server.
- `--url` / `--token` default to `$LP_ADMIN_URL` / `$ACTIVATION_ADMIN_TOKEN`,
  the same two the `admin` commands use.

### What it prints

A report with the §6 footer, whose pc the map has:

```
$ luajit tools/pdb.lua explain --text crash.txt --map dist/app.max.lua.pdb.json
build 1f3a9c2b0c41   entry src/app.lua
  built with preset max, seed 4211, dialect lua51
  proto 12   load_config          stage 1
  pc 87              -> src/app.lua:42:11
  function           load_config   defined at src/app.lua:34
  locals             slot 1 = path   slot 2 = config   slot 3 = DEFAULTS
  upvalues           DEFAULTS
  value          the nil value is local 'config' (slot 2 of load_config)
```

The same report from a build that did **not** ask for `--pdb-footer` — the
shape every artifact produces by default, because the footer is opt-in (§6):

```
  proto 12   load_config          stage 1
  function           load_config   defined at src/app.lua:34

  statement      not determined: the runtime prints the function's definition
                 line, and this report carries no pc. Not a guess -- the
                 map's candidate source lines are 35, 37, 42 (12 mapped pcs;
                 every other pc is on the definition line).
                 A report carrying [proto N, pc M, fp F] pins the exact one.
  locals             slot 1 = path   slot 2 = config   slot 3 = DEFAULTS
  upvalues           DEFAULTS
  value          the error names no variable: the locals above are the
                 prototype's, and without the pc nothing says which one was nil.
```

That is the whole honesty rule: the runtime names the chunk and the function's
*definition* line, so without a pc the answer is the prototype, its locals and
the candidate lines — never one of them picked. `(local 'config')` in the
message, when the runtime manages to print one, is matched against the map's
`locals` and named with its slot; `(field 'x')`/`(global 'x')` are reported as
named but un-slotted, since the map holds no field names.

### Exit codes

| code | meaning |
|---|---|
| `0` | a location was printed: the pc's `file:line:col`, or the prototype's definition line |
| `1` | the map was found and the report explained, but no single location is determined: a loader refusal, a refusal by name, or a definition line several prototypes share |
| `2` | no map for that build: `no pdb for build <fp>`, where it looked, and the server's own answer when it asked |
| `3` | the text is not a crash report, names no build mark, or carries an `LPREP1` line (whose `build=` is a module salt, not the 12-hex mark) |

`2` is also what a tool problem exits with — an unreadable `--text`, a `--map`
that is not a map, a `--map` built for another fingerprint, a bad option —
since none of those is an answer about the crash. The difference is in the
message, not the number: `no pdb for build <fp>` is about the build, `the pdb
at <path> is for build <fp>, not <fp>` is about the file that was named.

Whatever the shell put in front of the message is stripped, never mistaken for
the file name: `luajit:`, `lua5.1:`, `/usr/bin/luajit:`,
`/opt/homebrew/bin/lua5.4:`, `C:\LuaJIT\luajit.exe:`, a quoted
`"C:\Program Files\LuaJIT\luajit.exe":`, a relative or `~`-relative path, and
`ERROR:`. The rule that keeps a real source line intact is the line number: a
program prefix ends at a colon followed by whitespace and never ends in
`:number`, while `app.lua:34:` has the number right after its colon — so a paste
with no prefix, a Windows source path (`C:\work\app.lua:34:`) and a path with a
space in it (`my app/app.lua:34:`) all still parse as the file they name.

Exit `2` is deliberate: a build made without `--pdb` has no map at all, and the
message says so and names the command that uploads one. Nothing is ever
fabricated to avoid an exit code — a refusal such as `damaged payload` is a
loader refusal, not an application error, and it prints no source line.

The command is read-only: it never starts the server, never writes to
`server-data/`, and never touches an artifact.

### Getting the map onto the machine

The manager looks in `server-data/pdb/<fp>.json` first and asks the admin API
(`GET /admin/pdb/<fp>`, §6) only when that misses. On a support laptop there is
no server, so the map comes to the map — or the operator goes to it:

```
# on the server: pull one map into the local server-data/pdb/, where the
# manager looks first. The fp is validated here, before anything is sent.
luajit tools/activate.lua admin pdb-get --fp 1f3a9c2b0c41 \
    --out server-data/pdb/1f3a9c2b0c41.json

# or on the server box itself, with no copy at all:
ssh server 'cd /srv/lua-protect && sh manage.sh explain'
```

`pdb-get` is the read side of the `pdb-post` route and reuses its curl + bearer
plumbing: `--fp` must be 12 lowercase hex digits (refused locally, exit `2`,
nothing sent), `--out` writes the bytes and without it they go to stdout, and a
server with no such map exits non-zero with `no pdb for build <fp>` plus the
server's own `{"error": ...}`.

## 4. MVP: the Lua VM only

The first cut covers prototypes compiled by `tools/luavm.lua` and run by the
VM: `protos`/`pc` come straight from the frame (`__frame.proto`,
`__frame.pc`, `__F_lines`, `__F_linedefined`), which is where the mapping is
cheapest and most useful. `fast`/source-only builds, the native module and
the sensors are out of scope (§6).

## 5. Acceptance example

The case that motivated the spec — a nil index in a release build:

`src/app.lua`:

```lua
34  local function load_config(path)
35      local config = read_json(path)
36      local defaults = {retries = 3}
37      local retries = config.retries             -- config is nil here
38      defaults.retries = retries
39      return defaults
40  end
```

Build and run (measured on the fixture as written above, `--seed 4211`):

```sh
luajit tools/luaprotect.lua src/app.lua -o dist/app.lua --pdb
lua dist/app.lua                                # crashes on line 37
```

The release artifact reports

```
luajit: app.lua:34: attempt to index a nil value
```

— the definition line of the function, and nothing about statement 37 or the
local `config` that was nil (a release build stores its names as `(stripped)`).
The name in front of the line is the **chunk** name the build embedded, not the
function name; this document used to print `load_config:34`.

With `--pdb` the map beside the artifact answers the part the runtime cannot:

```
dist/app.lua.pdb.json   fp 5e0327b7edcd   proto 7   defined src/app.lua:34
  pc 21, 34                  ->  src/app.lua:37:15
  pc 38                      ->  src/app.lua:37:1
  locals         slot 2 = config     <- the value being indexed here
  locals         slot 1 = path       slot 3 = defaults   slot 4 = retries
  upvalues       read_json, __drift28
```

Three corrections against the numbers this section used to carry, each measured
rather than chosen:

- The column is **15**, not 23. Columns are the compiler's, and the builder's
  source pass rewrites `    local retries = config.retries` into
  `local retries=config.retries` before compiling it: `config` starts at byte
  15 there and at byte 21 in the file above. The *line* is unchanged (the pass
  preserves lines), and 15 still points at the `c` of `config` in the line that
  was compiled. §2's rule ("the first byte of the owning node") is what was
  measured; the number in this section was the thing that was wrong.
- `config` is **slot 2**, not 3. Slots come from the compiler: `path` is 1
  (the parameter), `config` 2, `defaults` 3, `retries` 4.
- The error line says the chunk name (`app.lua:34`), not `load_config`, and
  `--line-numbers exact` on the same source says `app.lua:37` — the line the
  map points at. Without a footer `manage.sh explain` resolves the pair to the
  prototype: `load_config`, its locals with `config` at slot 2, the candidate
  lines 34..40, and the plain statement that the statement is not determined.

With `--pdb-footer` the pc comes from the artifact, on the line after the error
and nowhere else (measured on the same body as lines 1..12 of the fixture in
`tests/pdb.lua`, `--preset max --seed 4211` — the section's numbers come from
that copy, which has no 33-line prefix, so its mark is a different 12 hex
digits):

```
luajit: app.lua:5: attempt to index a nil value
at [proto 7, pc 3, fp 1cb3a8adee74]
```

`explain` on that paste and `app.lua.pdb.json` renders `app.lua:8:15` —
`config` at slot 2, the pc's own column in the line the compiler saw — and no
longer says the statement is not determined. The pair is the same map either
way: the footer changes the artifact's bytes, never the map (§6).

Acceptance for the first implementation: this pair (artifact + PDB) must render
`src/app.lua:37` and `config`; the same artifact with **no** PDB must render
only what the runtime already says — which it does, unchanged to the byte.

## 6. What is built, and what is not

### Build side — implemented (`--pdb`)

The map is collected while the build runs and written beside the artifact; the
artifact itself does not change. What each piece needs, and where it comes from
(line numbers as of this change):

| needed | how | where |
|---|---|---|
| proto id | the prototype's 1-based position, which is `__F_id` (`base+pi`) while the program is what the loader mounts first | `tools/luavm/compiler.lua` `new_proto` (763); `tools/luavm.lua` `__F_id=base+pi` (725) |
| definition line | `p.linedefined`, clamped the way the artifact clamps it (`--line-numbers none` stores 0) | compiler `compile_function`; runtime `__F_linedefined` |
| line per pc | `p.lines[pc]` after every rewrite that can move an instruction | compiler `emit` (768-774), `ctx.col` (886, 1003); read back in the record loop |
| column | `p.cols[pc]`, carried beside the line | compiler `new_proto` (763), `emit` (773), `emit_at` (779) — the terminal instruction of `Index`/`Binary`/`Unary`/`Call` takes the position of the node that owns it, not of the last child emitted |
| slot → name | `p.local_names` and `p.params`, read **before** the artifact's copy is replaced by `(stripped)` | compiler `define` (789); collected at `pdb_entry` (`tools/luavm.lua` 1693) |
| upvalue names | `proto.upvalues[i].name`, read the same way | `pdb_entry` (1693) |
| per-proto stage | always `1`: staged payloads are refused (below) | `pdb_entry` (1693) |

The steps, as implemented:

1. **The column exists.** Every AST node that carries `line = X.line` now also
   carries `col = X.col`, `ctx.col` follows `ctx.line`, and `emit` appends to
   the parallel `p.cols`. The rule is §6's: 1-based, the first byte of the node
   that owns the instruction. `p.cols` is parallel and `pack_payload` does not
   serialise it, so the artifact does not change. (Measured: the rule yields the
   `config` token, not §5's old byte 23 — §5 is corrected, the compiler is not.)
2. **Names are copied before the strip.** `pdb_entry` reads `proto.local_names`
   and `proto.upvalues` in the record loop, a few lines above the point where
   the artifact's own copies become `(stripped)`. `__debug_symbols` is
   untouched: it is a different option with a different promise (names *in the
   artifact*) and it changes bytes.
3. **The pc is mapped where the pipeline numbers it.** The runtime pc is the
   token a record lands on. The map is built by carrying one integer per
   instruction — the source pc it stands for — through every rewrite:
   the fusion (`superops.fuse` keeps `lines[unit.first]`, so handing it a shadow
   array of pc ids returns exactly the preimage of each fused slot, without a
   second call that would draw from the build's RNG), the numeric regions, the
   block shuffle's own `new_pc`, and `place_meta`'s insertions (`META` inherits
   the pc of the instruction it covers). `pdb_entry` then records
   `token → {line, col}` from the post-rewrite `proto.lines` plus that origin,
   and drops the column when the origin is gone or no longer on the same line.
4. **Stage.** `stage` is `1` and `--payload-stages N` with `N > 1` is refused:
   the id is only assigned when a stage mounts (`base = #__protos`), so a map
   written at build time would name ids the runtime never uses.
5. **Plumbing.** `build()` arms the collector (`vm.pdb_begin()`) before the
   obfuscator and takes the result (`vm.pdb_take()`) after it, so `--pdb` is not
   an option the artifact can see; `protect_impl` carries the result to
   `info.pdb_map`, and `M.protect` turns it into the §2 document as `info.pdb`
   (`pdb_document`, `tools/luaprotect.lua` 3697). `protect()` still does no file
   I/O: `M.cli` writes `<out>.pdb.json` and re-stamps `built_at`, so two writes
   of one build differ only in that field. `fp` is the mark the artifact itself
   carries (`info.ai_mark`, i.e. `build_marks().build` unless `--ai-mark`
   relabels the build), and `source_mark` is `build_marks().source`.
6. **Hard rule: `--pdb` does not change artifact bytes.** No new field in
   `pack_payload`, no `__debug_symbols`, no `line_numbers` coercion, no footer.
   The runtime footer is a **separate opt-in** (`--pdb-footer`) and the only
   part of this feature allowed to change an artifact at all; a `--pdb` map is
   byte-identical whether the footer was built into that artifact or not (the
   `built_at` stamp the CLI rewrites on every write aside).

### Runtime footer — implemented (`--pdb-footer`, opt-in, off by default)

`--pdb-footer` makes the artifact append one line to an **uncaught** VM error:

```
at [proto N, pc M, fp F]
```

`N` and `M` are the proto id and the runtime pc the error was raised at, `F` is
the build's own 12-hex mark — the same `fp` the map is keyed by — so a paste can
never be resolved against a different build. Nothing else is printed: no names,
no locals, no source text (§3's rule holds for the artifact as well). Errors the
program catches (`pcall`) never reach the point where the footer is appended, so
a build that handles its own errors behaves exactly as before.

Where it lives, and why there:

| piece | how | where |
|---|---|---|
| the pc at the raise | `__frame.pc` is written per instruction (`__frame.pc=pc`) and the innermost `__run` records `{__proto.__F_id, __frame.pc}` the first time it sees a failure | `tools/luavm.lua` `emitted_line_tracking`, the `__run` error branch |
| the mark | `pdb_footer_fp`, resolved by `protect_impl` from `marks_for(...)` before the build — the same value `LP_BUILD_MARK=1` prints and the map stores as `fp` | `tools/luaprotect.lua` `marks_for`, `obfuscate_options` |
| the append | the VM's outer entry piece appends the line to the error string immediately before `__host_error(err, 0)`, i.e. only when the error leaves the VM | `tools/luavm.lua` the `return function(...)` entry piece |
| the respellings | the whole footer is spelled as an expression, not a constant literal, so the loader's `bind_calls` rewrite and the opcode-alias sweep in `finish_slice` have nothing to rename | — |

Two consequences worth stating, because they are the cost of the feature:

- **A footer build writes `__frame.pc` per instruction.** With the default
  `--line-numbers proto` the frame's pc is normally set once at entry, so this is
  one table write per executed instruction in every VM build that asks for a
  footer. Lines are untouched: `--line-numbers proto` still stores the
  definition line for every pc, so the error's own line does not move.
- **The footer is the only byte-changing part.** Footer-off builds (including
  every `--pdb` build) are byte-identical to the builder before the flag existed
  (`cmp`, seeds 7/99/4211, `fast`/`balanced`/`max`/`--vm on`/`--layers 2`).

Applies and refuses like `--pdb`, with two deliberate differences:

- `--@vm` tiers **are allowed**: only the VM half has frames, so the footer
  reports positions in the VM half — the same half the map covers (§6 above).
  A crash *inside* a `--@vm(none)` function still prints a footer, because the
  error passes through the VM before it leaves the chunk: the pc then names the
  **call site** in the VM half (the last VM frame), not the statement inside the
  host function — measured on a `--@vm(none)` fixture whose nil index is on
  line 2: the footer's pc resolved to the call on line 6. The error's own line
  already names the plain function's line, and the two together are the honest
  answer; the map cannot do better, because the host half has no pcs.
- `--payload-stages N`, `N > 1` **is allowed** (unlike the map): the footer
  prints what the runtime knows. Explain accuracy for such a build still comes
  from the stage-1 map, so a build that needs both the footer and a map stays on
  one stage.
- Refused: `vm = "off"` (a source build has no VM frame), any dialect other than
  `lua51`, and `--vm selective`/`--vm except` (the host half raises its own
  errors, so a footer on the pair would name a VM position for a line the VM did
  not run). Each message names `--pdb-footer`, not `--pdb`.

Refused on purpose, each message naming `--pdb` and the build that would have
produced nothing usable:

- `vm = "off"` (which is what `--preset fast` pins) — a source build has no VM
  prototypes to map.
- any dialect other than `lua51` — dialect sources are compiled to source.
- `--vm selective` / `--vm except` — two halves built and glued separately; one
  map for the pair would attribute the host half's pcs to the virtualized one.
- `--payload-stages N`, `N > 1` — see step 4.
- the CLI without `-o` (exit code `2`) — the map is named after the artifact and
  stdout has no name; the refusal comes before the build, so nothing is written.
- a build that falls back to source obfuscation produces no map at all, and the
  CLI says so and exits `1` instead of writing an empty file.

`--pdb` combined with `--@vm` tiers **is** allowed. The map then covers the VM
half only: functions lifted out by `--@vm(none)` are host code, do not appear in
`protos`, and the manager has nothing to look up for a pc in them.

Acceptance — what is checked, and where:

1. **The §5 pair.** `tests/luaprotect.lua` ("pdb: the §5 build maps the indexing
   pc to line 37 and keeps `config`") builds the fixture at lines 34..40 with
   `pdb = true`, asserts a pc of the `load_config` proto resolves to line 37
   with a column, that the local named `config` is in the map with the slot the
   compiler gave it, and that the artifact still reports line 34 while an
   `--line-numbers exact` build reports line 37. The lookup itself is
   `tests/pdb.lua`: it builds a fixture with `--pdb`, crashes it, and explains
   the captured paste, so §3's rendering is the tool's own output rather than a
   sketch. The pc row is covered twice: from a **real** footer (`--pdb
   --pdb-footer`, the crash's own stderr, asserted to the exact `line:col` and
   to the map's `fp`) and from synthetic pastes, which is how the shapes a
   person actually sends — an interpreter path, a wrapped line — stay covered.
2. **Byte identity with `--pdb` on and off.** Same test, plus `tests/luavm.lua`
   ("pdb: sparse map keyed by runtime pc, and the artifact does not move") at
   the emitter. Measured by hand as well: `balanced` and `max` at seeds 4211 and
   7 are byte-identical with and without `--pdb`, and `balanced`/`max`/`fast`
   builds without it are byte-identical to the builder before this change.
3. **No source text in the JSON.** The CLI test plants a canary string literal
   in the source and greps it out of both the map and the artifact; the map
   carries identifiers, numbers and the entry path, nothing else.
4. **The map agrees with the runtime.** The emitter test asserts, per proto,
   `#pcs <= #code`, every `locals` slot `<= __F_slots` (`proto.slots`), every
   `upvalues` index `<= #__F_up` (`#proto.upvalues`), and
   `defined.line == __F_linedefined`. It also asserts that no pc repeats the
   definition line — the sparse rule is what keeps the file small.
5. **The existing suites do not move.** `tests/luavm.lua` and
   `tests/luaprotect.lua` pass unchanged, and `make examples` leaves `dist/`
   untouched.

- **Runtime footer — implemented (opt-in, `--pdb-footer`, off by default)**:
  on an uncaught error, append `at [proto N, pc M, fp F]` to the message; see
  the section above for the emit point, the refusals and the cost. Without it
  the operator has to guess the pc from the line, and the mapping is only as
  good as that guess. It is the one place where a debug build's artifact does
  differ from a release one — and it still carries no names.
- **Upload — implemented (server side)**: `POST /admin/pdb/<fp>` on the
  existing admin socket (`127.0.0.1:8081`, `ACTIVATION_ADMIN` plus the
  bearer token, the same guard as `/admin/status`). `fp` must be 12
  lowercase hex digits (`400` otherwise -- that also makes `../`, an
  uppercase mark and the 16-hex activation fingerprint unrepresentable); the
  body must be a JSON object with `"version": 1` and `"fp"` equal to the
  path (`400`, nothing written, if not); 16 MiB cap (`413`, nothing read
  past the header); stored at `<data dir>/pdb/<fp>.json` mode `0600`,
  atomic temp + fsync + rename like the store writes; overwriting the same
  fingerprint replaces it. A server with no `ACTIVATION_STORE` has no data
  directory and answers `409`. `--purge-data` removes the whole data
  directory, `pdb/` included -- it is `rm -rf "$DATA"` in
  `server/uninstall.sh`, so there is no separate purge path to add.
- **Fetch — implemented (server side)**: `GET /admin/pdb/<fp>`, same guard
  and the same fingerprint rule, `200` with the stored bytes
  (`application/json`) or `404` when there is none. There is deliberately no
  listing endpoint. The client half is `activate admin pdb-get --fp <fp>
  [--out FILE]`: the same pre-flight fingerprint rule as `pdb-post` (refused
  locally, exit `2`, nothing sent), the bytes saved to `--out` or printed to
  stdout, and a non-zero exit naming the build when the server has none.
- **Upload — implemented (build side)**: `luajit tools/activate.lua admin
  pdb-post --file <out>.pdb.json` reads the map, takes `fp` from the map's own
  `"fp"`, refuses locally -- exit `2`, nothing sent -- when the file is not a
  map or its `fp` is not 12 lowercase hex digits, and posts the bytes
  unchanged to the
  server's `POST /admin/pdb/<fp>` through the same curl + bearer plumbing as
  `status`/`approve` (so the url, the token and the error mapping are the ones
  those commands already use). `tools/protect.sh` turns it on with `LP_PDB=1`
  (or `--pdb`), builds with `--pdb` and uploads what the build wrote;
  `LP_ADMIN_URL` points the upload at another admin base URL. `sh manage.sh`'s
  Protection flows ask once per build, default no, `LP_PDB` answering for
  scripts. A failed upload (no token, no server, bad token) is a loud warning
  and a line in the summary, never a failed build: the artifact is the
  deliverable and the map stays at `<out>.pdb.json`. An upload failure is not
  retried and nothing is queued: the map sits next to the artifact, and
  `pdb-post --file` is the retry.
- **Nothing in the first cut is missing.** The server half, the build half, the
  upload, the fetch (`pdb-get`), the lookup (`manage.sh explain`,
  `tools/pdb.lua`) and the runtime footer are in place. Everything the lookup
  prints for an artifact built *without* `--pdb-footer` is the prototype and its
  locals, marked as such (§3) — that is the artifact's choice, not a gap in the
  tool.
- **Natural next targets** after the Lua VM: the native module (MSVC `.pdb`
  for Windows and DWARF for ELF are already produced by the build, and
  `native/ox.c` notes the PDB path in its crash text), and `--payload-stages`
  beyond the first stage.

**Explicitly not in scope, ever, for this feature:** shipping a PDB inside
an artifact, embedding symbol names in a release payload, or storing
anything in the PDB that the operator did not build (no source text, only
positions and names).
