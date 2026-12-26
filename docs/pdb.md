# PDB: debug symbols for protected builds (spec)

**Status: the server half is implemented (§6, upload/fetch); the compiler
side, the manager's upload call and `explain` itself are still specification.**
Roadmap: `VM-Improvement-Plan.md` §5. Every section below states what exists
today and what the feature needs; the last section lists what is explicitly
out of scope for the first cut.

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
| PDB on the server | no file at all | `server-data/pdb/<fp>.json` |
| PDB in the artifact | **never** | **never** |
| Local/upvalue names in the artifact | `(stripped)` | `(stripped)` |
| Who uploads it | — | the build flow, during the build: `manage.sh`'s Protection screens or `tools/protect.sh` directly |

- **Release is the default** and stays exactly as today: no file is written,
  nothing is uploaded, the artifact is byte-for-byte what it is now. A
  release build can be explained only as far as §5 allows (function name and
  line that the runtime already reports) — no variable names.
- **Debug** adds one side output: the build flow writes the PDB and uploads
  it to the server that the build is activated against, at the moment the
  artifact is built — the same screen that already asks for the URL and the
  preset, whichever entry you came in by (`sh manage.sh` → Protection, or
  `sh tools/protect.sh app.lua` directly; the screens are the same). The file is `0600`, owned by whoever owns `server-data/` (the
  `lua-protect` service user once `setup.sh` has run), and it is the only
  artifact of the process that names the program.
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

## 3. Lookup UX (`manage.sh`)

One new item on the main screen, next to Doctor and Clean:

```
Protection > Build / Server / Doctor / Clean / **Explain an error** / Quit
```

Flow: paste the error (the line, plus the stack if there is one), blank line
to finish. The parser takes whatever identifiers it finds — the function and
line the runtime prints, and `proto`/`pc` once the runtime footer of §6
exists. Then:

```
$ sh manage.sh explain
Paste the error line(s), then an empty line:
  load_config:34: attempt to index a nil value (field 'config')
  at [proto 12, pc 87, fp 1f3a9c2b0c41]     <- the §6 footer
>
dist/app.max.lua    fp 1f3a9c2b0c41    stage 1    proto 12
  pc 87                       ->  src/app.lua:42:11
  function       load_config   (defined at src/app.lua:34)
  locals         slot 3 = config     <- the value being indexed here
  upvalues       DEFAULTS
```

The `at [proto N, pc M, fp F]` line is the §6 runtime footer, and it is what
makes the pc exact. Without it the parser has only the function and its
definition line: the PDB can then name the function and its locals, and must
say plainly that the statement is a guess over that prototype rather than
pointing at one pc.

Exit codes: `0` explained, `2` no PDB for that fingerprint (the build was
made in release mode, or the file was never uploaded — say which), `3` the
input was not an error line. The command is read-only: it never starts the
server, never writes to `server-data/`.

If the PDB is not in the local `server-data/pdb/`, the manager asks the
server (`GET /admin/pdb/<fp>`, admin-authenticated — that route exists, §6);
the first cut of the command reads the local file only.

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

Build and run:

```sh
sh manage.sh protect src/app.lua --pdb          # --pdb does not exist yet (§6)
lua dist/app.max.lua                            # crashes on line 37
```

Today the operator sees `load_config:34: attempt to index a nil value` — the
definition line of the function and nothing about statement 37 or the local
`config` that was nil (a release build stores its names as `(stripped)`).

With the MVP the same paste into `sh manage.sh explain` renders:

```
dist/app.max.lua    fp 1f3a9c2b0c41    stage 1    proto 12
  pc 87                       ->  src/app.lua:37:23
  function       load_config   (defined at src/app.lua:34)
  locals         slot 3 = config     <- the value being indexed here
```

Acceptance for the first implementation: this exact pair (artifact + PDB,
error including the §6 footer) must render `src/app.lua:37` and `config`, and
the same artifact with **no** PDB must render only what the runtime already
says, with exit code `2` and no traceback guessing.

## 6. What has to be built (future work)

- **Compiler side — plan, design only, not implemented** (`--pdb` does not
  exist). The map is collected while the build runs and written beside the
  artifact; the artifact itself must not change (the hard rule below).

  What the PDB needs, and where it does or does not exist today:

  | needed | today | where |
  |---|---|---|
  | proto id | stage-local `pi`, 1-based order of `program.protos`; the runtime's `__F_id` is `base+pi`, i.e. it also counts what was mounted before | `tools/luavm/compiler.lua` `new_proto` (762-766); `tools/luavm.lua` `__append_program` `base=#__protos` (680) and `__F_id=base+pi` (725) |
  | definition line | `p.linedefined` / `p.lastlinedefined` | compiler `compile_function` (858); serialised at 206-207 in `pack_payload`; runtime `__F_linedefined` |
  | line per pc | `p.lines[pc]`, written by the emitter | compiler `emit` (`p.lines[#p.lines+1]=ctx.line or 1`, 768-771), `ctx.line=node.line` (872); read back at 2790-2797 |
  | **column** | **no.** The lexer keeps a column on every token (`add(kind, value, l, c)`, 69; `<eof>` at 326), but no AST node keeps it — nodes are built `line=t.line` only (470, 484, 497, 506, 512-532) and `emit` stores just `ctx.line` | — |
  | slot → name | yes while compiling (`define`, 775-778 → `p.local_names`, params via `p.params`), then replaced by `(stripped)` for release | compiler 776; stripped at `tools/luavm.lua` 2887-2893 |
  | upvalue names | yes (`proto.upvalues[i].name`), stripped the same way | stripped at `tools/luavm.lua` 2887; serialised 190-196 |
  | per-proto **stage** | **no field anywhere**: the art format has no place for it, and the mount numbers prototypes per payload | `pack_payload` 136-315, proto record 165-210 (no stage); `__append_program` 680 |

  Steps, in the order they have to happen:

  1. **Keep the column.** In `tools/luavm/compiler.lua`, put `col = t.col` on
     the AST nodes the emitter turns into instructions and carry it beside the
     line: `ctx.col = node.col or ctx.col` next to 872, and
     `p.cols[#p.cols+1]=ctx.col` in `emit` (768-771). `p.cols` is a parallel
     array, so `pack_payload` does not serialise it and the artifact does
     not change. (Rule: 1-based, the first byte of the node that owns the
     instruction. §5's `37:23` predates this rule — the first implementation
     measures against it, and if the rule yields the `config` token instead,
     the number in §5 is what gets corrected, in the same audited change, not
     the compiler bent to hit an offset.)
  2. **Copy the names before the strip.** In the emit loop, after the
     per-proto rewrites and before 2887 replaces `local_names`/upvalue names
     with `(stripped)`, copy them into the map. Do not switch
     `__debug_symbols` on for this: that is a different option with a
     different promise (names *in the artifact*), and it changes bytes.
  3. **Map the pc where the permutation happens, not in the compiler.** The
     pc the runtime sees is not the compiler's pc: instructions are fused
     (`tools/luavm/superops.lua:431`, pc-preserving by construction), then
     meta instructions are inserted (`place_meta`, `tools/luavm.lua:1676`,
     called at 2752 — this *shifts* every later pc), then blocks are shuffled
     (`shuffled_proto`, 2134: the `new_pc` table is built at 2190-2195, read
     by `remap` 2208-2213, the new order appended at 2215-2218, with synthetic
     fallthrough `JMP`s at 2232). Compose the inverse of all three in the
     emit loop (`for pi,original_proto in ipairs(program.protos)`, 2747) and
     record `pc → {line, col}` from the post-rewrite `proto.lines` plus the
     carried `p.cols`, together with `slots`/`params` counts so the JSON can be
     checked against `__F_slots`/`__F_params`.
  4. **Stage.** With `--payload-stages N` the same program is mounted N times,
     each mount shifting `base` by `#program.protos` (680/725), so `pi` is
     stable across stages and the raw `__F_id` is not. The map writes
     `stage = 1` unless stages are on, where the mount index is known.
  5. **Plumbing.** `M.protect` already returns `(output, info)`
     (`tools/luaprotect.lua`, option parsing at 4387-4480, `info` built at
     1389-1400); the map goes in as `info.pdb` and `M.cli` writes it next to
     the artifact (`<out>.pdb.json`), which is the same sidecar channel as the
     `--native-names` header (2778-2786) — the builder stays without output
     I/O of its own and tests can inspect `info.pdb` without touching disk.
     `M.build_marks(seed, source, mode)` (1745-1773) already yields the 12-hex
     `fp` the server keys on, and it is exported, so `tools/protect.sh` names
     the file `<fp>.json` and POSTs it to `/admin/pdb/<fp>` with the admin
     token it already holds. The alternative — `protect()` writing the file
     itself — was rejected: `protect()` is pure today and the CLI owns `-o`,
     so a path option would put file layout into the part that is tested
     without a filesystem.
  6. **Hard rule: `--pdb` must not change artifact bytes in the MVP.** No new
     field in `pack_payload`, no `__debug_symbols`, no `line_numbers`
     coercion, no footer. Same source, same seed, same options ⇒ the same
     bytes, with the map as a second output of the build. The runtime footer
     (the next bullet) is a **later, separate opt-in** and the only part of
     this feature allowed to change an artifact at all.

  Acceptance the implementation must pass (the first three are the ones that
  decide whether the feature is honest):

  1. **The §5 pair.** Artifact + PDB from `src/app.lua`, the pasted error, and
     `sh manage.sh explain` rendering `src/app.lua:37` and `local 3 = config`;
     and the same artifact with **no** PDB rendering only what the runtime
     already says, exit code `2`, no traceback guessing.
  2. **Release byte-identity with `--pdb` on and off.** The same source and
     options built twice, once with `--pdb`: the artifact bytes are identical
     (`cmp`), and the run without `--pdb` leaves no `*.pdb.json` behind.
  3. **No source text in the JSON.** A build whose source contains a canary
     string and a comment must produce a PDB that contains neither: only
     identifiers, numeric positions and file paths — no string constants, no
     statements.
  4. **The map agrees with the runtime.** For every proto, `#pc` entries stay
     below `#code`, every `locals` slot is below `__F_slots`, every
     `upvalues` index is below `#__F_up`, and the `defined.line` equals
     `__F_linedefined` for a `--line-numbers proto` build — the map cannot be
     off by one and still explain anything.
  5. **The existing suites do not move.** `tests/luavm.lua`,
     `tests/luaprotect.lua`, the golden example bytes and the perf budget pass
     unchanged with `--pdb` absent from the command line, which is every
     command line that exists today.
- **Runtime footer** (opt-in, debug builds only): on an uncaught error,
  append `at [proto N, pc M, fp F]` to the message. Without it the operator
  has to guess the pc from the line, and the mapping is only as good as that
  guess. This is the one place where a debug build's artifact does differ
  from a release one — and it still carries no names.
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
  listing endpoint.
- **Not implemented yet, and this is what the feature still needs**: the
  compiler side (the plan above — `--pdb` does not exist), the manager's
  upload call from the build screen (`tools/protect.sh` / `sh manage.sh`,
  which needs the file from step 5 above to exist first), and the
  `sh manage.sh explain` command itself. The server half is in place; those
  three are the rest, in that order.
- **Natural next targets** after the Lua VM: the native module (MSVC `.pdb`
  for Windows and DWARF for ELF are already produced by the build, and
  `native/ox.c` notes the PDB path in its crash text), and `--payload-stages`
  beyond the first stage.

**Explicitly not in scope, ever, for this feature:** shipping a PDB inside
an artifact, embedding symbol names in a release payload, or storing
anything in the PDB that the operator did not build (no source text, only
positions and names).
