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

## `info` Fields

Contains resolved build metadata: `preset`, `dialect`, `dialect_reason` (why auto-detection chose a non-`lua51` dialect; absent for the `lua51` default and for explicit choices), `seed`, `vm_used`, `size_in`, `size_out`, and optional payload/stage digests.

Run `luajit tools/luaprotect.lua --help all` for the complete list of CLI flags.
