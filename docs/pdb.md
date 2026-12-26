# PDB: debug symbols for protected builds (spec)

**Status: specification only — nothing in this document is implemented yet.**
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
server (`GET /pdb/<fp>`, admin-authenticated) — that is §6 work; the first
cut reads the local file only.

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

- **Compiler side** (`tools/luavm.lua`, `tools/luaprotect.lua`): emit the
  map while compiling — proto ids as they are assigned, pc → source
  position, slot → name, stage index — and write it only when `--pdb` is
  given. Today `proto.lines` carries lines but not columns, and there is no
  per-proto `stage` in the packed payload; both need a compile-time change,
  not a runtime one.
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
  compiler emitting the map (`--pdb` does not exist), the manager's upload
  call from the build screen (`tools/protect.sh` / `sh manage.sh`), and the
  `sh manage.sh explain` command itself. The server half is in place; those
  three are the rest.
- **Natural next targets** after the Lua VM: the native module (MSVC `.pdb`
  for Windows and DWARF for ELF are already produced by the build, and
  `native/ox.c` notes the PDB path in its crash text), and `--payload-stages`
  beyond the first stage.

**Explicitly not in scope, ever, for this feature:** shipping a PDB inside
an artifact, embedding symbol names in a release payload, or storing
anything in the PDB that the operator did not build (no source text, only
positions and names).
