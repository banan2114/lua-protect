# Native Module Guide

The native module (`native/ox.c`) is an optional C module built per
project so the payload decryption key never ships inside the Lua
artifact. It needs `--dialect lua51` (LuaJIT FFI hosts only). Building it
is covered in [`getting-started.md`](getting-started.md) step 3 and
[`../native/README.md`](../native/README.md); this page is the flag
reference.

## The minimal set

```sh
luajit tools/luaprotect.lua app.lua -o dist/app.lua --preset max \
  --native-lib native/libox.so --native-guard --native-sealed
```

- `--native-lib PATH` — link the artifact against the built module
  (`native/libox.so` on Linux, `libox.dylib` on macOS, `native\ox.dll`
  on Windows).
- `--native-guard` — tracer, DR-register, hook and code-integrity checks
  inside the module.
- `--native-sealed` — seal `.text`/`.rodata`/`.data` (ELF segments,
  Mach-O segments, or PE sections on Windows) at build time. Sealing a
  linked file is a moving target: the builder compiles the module as
  part of the build, so `--native-sealed` needs `--native-cc "your
  rebuild command"` (for example `make native-force`, or
  `native\build-windows.bat` / `sh native/build-windows.sh`). It compiles
  twice — once to seal, once to embed the seal — and a missing
  `ox_secret.h` is generated from `--native-secret` first.
- `--native-embed` — pack the compiled module into the single Lua output
  file. Without it the `.so`/`.dll` must sit next to the artifact at run
  time.
- `--native-embed-sign` — authenticate the embedded blob with Ed25519 (needs
  `--native-embed`; refused without it). The signature covers the **packed**
  blob together with the base64 alphabet and the exact packed length that
  decide what it decodes to, so the loader verifies it *before* the LZSS
  reader touches the blob: a flipped byte anywhere in the blob is refused as
  `native module signature mismatch`, whatever it would have decoded to, and
  the module bytes are covered transitively. Damage that keeps the text
  well-formed is caught by the signature, not by the decoder; a blob cut short
  in a way that no longer parses as a Lua literal fails to load at all. The
  verifier is inlined (sha256/ed25519), so the artifact carries no dependency
  on the module for it.
- `--native-secret PATH` — explicit secret key file, or `auto` to
  generate one. (The key is generated once per project, not per build.)

## Advanced flags

- `--native-mut` — per-build tamper-fold multipliers (`native/ox_mut.h`).
- `--native-runtime` — embed the VM interpreter inside the native module.
- `--native-payload` — embed the payload inside the native module.
- `--native-num` — execute proven numeric loop regions in C. See
  [`native-num.md`](native-num.md).
- `--native-hide-offsets` — encrypt the module offsets the loader uses,
  so a static scan finds neither the blob layout nor the module path.

`--native-bundle` and `--native-loader` are mutually exclusive with
`--native-embed`; the builder refuses the combination instead of building
something that cannot load.

## Export names (`--native-names`)

A module built with `--native-names` exports one drawn alias per entry
point instead of `ox_open`/`ox_step`/..., so `nm -D` on the `.so` (or the PE
export table of a `.dll`) and a `strings` pass show `lp<hex>` and nothing a
signature can match on. Two builds have no export in common.

**The map covers the whole shipped surface**: every `OX_API` in
`native/ox.c` -- including the five `ox_secure_*` calls a `--secure-online`
build makes, which used to keep their real names -- except two documented
exceptions:

| symbol | why it stays plain |
|---|---|
| `ox_abi` | the version handshake: `native module mismatch` from a renamed module is worth more than hiding one name |
| `luaopen_ox` | the adapter's entry point; the Lua loader and `package.loadlib()` look it up by name. Compiled only into `native-lua*` builds |

**What it buys, and what it does not.** This is an anti-static measure: it
removes the export table as the shortest description of what the module is
and what API to call, and it stops a signature from matching two builds of
the same product. It is not confidentiality. A live process can still dump
a module, and the artifact and the module have to agree on the mapping at
run time, so the mapping is there to be found by anyone who already has both
files and a debugger.

### Drawing and pairing

```sh
luajit tools/native.lua names                  # -> native/ox_names.h
luajit tools/native.lua names --out x.h --map x.lua   # header + the same map as Lua
```

- `--native-names` draws a fresh map, writes `native/ox_names.h` (or
  `--native-names-header PATH`), compiles the artifact against it and
  rebuilds the module with `-DOX_HAS_NAMES` (`--native-cc` is required).
  This is the `make native-named` path.
- `--native-names-from PATH` reads a map that already exists and rebuilds
  nothing: no compiler is needed on the machine that emits the artifact.
  This is how a module built elsewhere pairs -- `build-win.bat` builds the
  DLL first and then passes `native\ox_names.h` here. It is also the only
  form that combines with `--native-embed`, because the module is already
  final when the artifact captures it.

The pairing is enforced, not assumed:

- a build whose map misses a call it makes stops with
  `native_names: the export map does not cover ox_guard -- this build calls it`
  (the flag names itself, so the fix is in the message);
- a map that is not a generated header, or one without `ox_open` (the symbol
  the loader probes), is refused when it is read;
- a module that answers `ox_abi` but not the name the map gives it is refused
  at build time when it loads locally, and at run time as
  `native module mismatch` otherwise -- never a silent fall back to plain
  names, and never a nil call three steps later.

Keep the header with the module. It is not a source file: it describes one
compile and is regenerated per build. Do not commit it.

### The adapter (`native-lua*`)

`native/ox_lua.c` registers its Lua fields under the names it was compiled
with:

- `make native-lua` (plain): `open`, `check`, `beat`, ... -- what every
  existing adapter build has.
- `make native-lua-named` (`-DOX_HAS_NAMES`, needs `native/ox_names.h`): the
  fields become the same `lp<hex>` aliases, so `pairs()` on the table shows
  `abi` plus aliases and nothing else.

`abi` keeps its name in both, for the same reason `ox_abi` does, and
`luaopen_ox` keeps its name because the loader convention is the only way to
load the file at all. Scoping note: the builder refuses `--native-lib` on
every non-`lua51` dialect, so the adapter is not wired to artifacts today --
the named build is what a paired adapter would need, and the artifact's
adapter path already asks for the map's field name (so it cannot silently
accept a plain adapter) if that ever changes.

### Windows

`native\build-windows.bat` and `native/build-windows.sh` understand the same
two switches:

- `OX_NAMES` (any non-empty value, `build-win.bat` sets it by default):
  draws `ox_names.h` **once** -- the header is kept across runs so the DLL and
  the artifact built beside it stay paired -- and compiles both arch lines with
  `-DOX_HAS_NAMES` (`/DOX_HAS_NAMES` for MSVC). `OX_NAMES=new` redraws it,
  `OX_NAMES=0` in `build-win.bat` turns names off.
- `OX_TEST` is refused: these scripts build the module that ships.

## Test-only entry points (`-DOX_TEST`)

`ox_test_tamper`, `ox_test_key`, `ox_test_api_mask`, the five
`ox_selftest_*` primitives and `ox_lease_lapsed_plain` exist so the test suite
can read the module's key material and force sensor verdicts. They are
compiled only with `-DOX_TEST` (`-DOX_TEST_SENSORS` and `-DOX_SELFTEST=1` are
still accepted and resolve to the same switch), and **every shipped build
leaves them out**: `make native`, `make native-named`, both Windows scripts
and the `--native-cc` rebuild do not define the flag, and the builder refuses
a `--native-cc` whose command carries `-DOX_TEST`. A release module therefore
does not export them at all -- stronger than renaming, because there is
nothing left to find. `tests/native.lua` and `tests/secure_online.lua` compile
their own modules with the flag.

## What the module does to itself

Phase A of the hardening work is not one switch but four, and they answer four
different questions a reader might ask of the `.so`/`.dll`. All four are driven
by the builder; a plain `make native` gets none of them and is the module that
was there before.

- **Its own text (`--native-literals`).** The strings that used to sit in
  `.rodata` -- the MachineGuid path, `/etc/machine-id`, `/dev/urandom`, the
  `LP2-*` separators, the activation and wrap labels, the `bcrypt.dll` and
  `advapi32.dll` names -- are not in the binary any more. The builder reads
  `native/ox.c`, finds the `OX_LIT(name, id, "text")` sites, and writes
  `native/ox_literals.inc`: one masked blob, a per-literal offset and length,
  and a per-build keystream seeded from the module secret times a constant. A
  site decodes into a stack buffer of the function that asked
  (`char buf[OX_LIT_MAX + 1]`) and the plaintext dies at the end of the call.
  There is no writable table, no lazily filled cache and no global pointer to
  the decoded text: the only copy that ever exists is on the caller's stack.
  That matters for the hot separators (`HKDF` info strings are rebuilt for
  every unwrap) as much as for the cold paths. Without the header every site
  falls back to its literal: the plain build decodes nothing, ships the same
  text it always did, and answers exactly what the masked one answers -- it is
  not the same file, though. Phase A also took three names out of the export
  table and two names out of the Windows import table, so "no header" means the
  literal path, not the old binary. What is promised is the behaviour and the
  text, and `tests/native.lua` compares the two builds on `ox_abi`, `ox_guard`
  and `ox_hwid` rather than on a checksum.

  The table is keyed to the module secret, so a table left next to `ox.c` is
  only valid for the secret in `ox_secret.h`. Any build that compiles `ox.c`
  redraws one that is on disk (the `Makefile`, `build-windows.sh`,
  `build-windows.bat`) instead of trusting its timestamp, and a builder run that
  does not ask for literals removes it -- a table drawn for another secret
  produces a module that loads, passes `ox_abi` and `ox_guard`, and then quietly
  reports the wrong hardware id.
- **The export table (`--native-names`, and this round's audit).** An export
  list is a table of contents: 36 speaking names told a reader which function
  to open first. The audit walked every name against the runtime templates,
  the `native/ox_lua.c` adapter, the internal C calls and the tests; the ones
  with no shipped caller were deleted (`ox_close`, `ox_taint_reason`) or moved
  under `-DOX_TEST` (`ox_secret_state`), and the shipped module now exports
  **33** names. `ox_num_stat` stays on purpose: `tests/numeric.lua` loads the
  module the Makefile builds, not a `-DOX_TEST` copy, and cutting the name
  would mean the number path is never read the way a user reads it. With
  `--native-names` the rest become `lp<hex12>` per build anyway; the audit is
  about the names that survive that rename with a caller behind them.
- **What it asks the host for (`Phase A, A3`).** The import table was the other
  table of contents -- `BCryptGenRandom` and `RegGetValueA` in a loader dump
  say "randomness" and "registry" before one instruction is decoded. Both are
  resolved at run time now: `LoadLibraryA` on a name that comes out of the
  literal table, then a walk of that module's export directory comparing
  FNV-1a hashes (`0x87ee904c` for `BCryptGenRandom`, `0x57949ea7` for
  `RegGetValueA`, with `0xc05622f1`, advapi32's `SystemFunction036`, as the
  randomness fallback). The hashes are checked against the four names
  `ox_api_load()` already resolves (`0x694a8c81` `IsDebuggerPresent` and the
  three others), which is what makes the new pair trustworthy without linking
  against them. A host that cannot answer loses the strong hwid material or
  the RNG -- the same two outcomes the direct calls had on failure -- never a
  wrong key. On Linux the module imports nothing but `libc` (`open`, `read`,
  `close`, `memmove`, `__memcpy_chk`, `__stack_chk_fail`) and no new name
  joined that list.
- **Its own shape (`--native-junk`).** The junk header supplies random bytes
  and a seed mixed with the module secret; two rebuilds from one key are not
  the same file. Phase A also puts small `_OX_JUNK()` blocks into the
  functions Phase B will virtualise -- the constant-time compare in the seal
  path, the keystream unwrap, the hwid and lease arithmetic -- so the next
  stage starts from code whose instruction selection already differs per build.
  The blocks are neutral by construction: they stir the same volatile sink the
  junk table stirs and nothing reads it, a condition that reads the same byte
  twice can never be taken, and the only thing they change in behaviour is the
  guard's scan stride (`48 + seed % 32`). Without the header both macros are
  `((void)0)` and the functions are the plain ones.

- **Its own decisions (`--native-vm`, Phase B).** The checks a reader wants to
  find are branches, and a branch is easy to read: `for i in 0..31: bad |=
  a[i]^b[i]`, then `if bad return -1` -- a patcher needs one look, not one
  afternoon. With `--native-vm` three of those decisions are no longer C. They
  are programs for a small register machine (`oxvm`) that is part of the module:
  21 opcodes (load-immediate, move, add/sub/xor/and/multiply, shift/rotate,
  byte load and store, compare, five branches, decrement-and-branch, halt), eight
  32-bit registers, and buffers the C wrapper marshals in. `native/ox_vm.inc`
  carries the programs; the interpreter is in `ox.c` and has no strings, no call
  graph and nothing that names what it is deciding.

  What is virtualised:

  - **the seal and guard tag compare** -- every `ox_text_seal_check` /
    `ox_data_seal_check` site, 32 bytes each, in all four places a digest is
    compared;
  - **the frame decision of `unpack_core`** -- "did this frame authenticate?",
    once per frame, on the two numbers the C digest produced;
  - **the lease decision of `lease2_verify`** -- "is this lease lapsed?", the
    compare that decides whether an activation runs at all.

  What is not, and why: the **per-byte keystream of `unpack_core`** was written
  for the machine first and measured at **4.3-5.2x** the C time on the unpack
  path -- the interpreter spends about 1.5 ns per instruction and that loop is
  21 of them per byte -- which is over the budget Phase B was given. The block
  boundary moved instead of the number: the machine runs the *decision* per
  frame, C runs the arithmetic that feeds it, and the unpack path is back to
  **0.99-1.04x** (both measurements are in the PR). `ox_secure_unwrap` has no
  keystream block of its own -- its 32 bytes come from HMAC-SHA256 -- so there
  was nothing shared to move, and HMAC/SHA stay C.

  Three things make the programs this build's alone. Every opcode *byte* is a
  permutation of the canonical alphabet drawn from the module secret, so one
  listing assembles to different bytes in two builds and the module's own
  disassembly starts with arbitrary mnemonics. The program blob is masked with
  the numeric table's keystream (FNV-1a over the secret, mixed, one xorshift32
  word per four bytes), so a copy of the header without the key decodes to
  noise. And the header carries a **pairing word** -- a 32-bit function of the
  secret, deliberately not the mask state -- that the module checks before it
  decodes a single byte: a header drawn for another secret is a fault on every
  call rather than a coincidence. A fault is never an answer that says "clean":
  the seal compare reads it as "different", the frame decision as "not
  authenticated", the lease decision as "lapsed".

  There is no fallback path. The builder passes `-DOX_VM` for every build it was
  asked to harden, and `ox.c` fails to compile when the macro is set and the
  header is missing (`#error`, the same rule `--native-names` learned), so a
  missing header cannot silently ship the C cores. A plain `make native` with no
  header on disk still builds the ordinary module. The header is keyed by the
  secret: the builder rewrites it on every run, starts from a build that does not
  want it by deleting a leftover one, and the `Makefile`, `build-windows.sh` and
  `build-windows.bat` redraw it before every compile that touches `ox.c`.

  **B4, one more slice per call.** In a sealed build (`--native-sealed`) the
  guard already re-hashed one 256-byte slice of `.text` every sixteen calls;
  with Phase B it re-verifies one slice on *every* call, using the same seed,
  stride and round-robin the cadence check uses, so the whole segment is swept
  sixteen times sooner. A disagreement is deliberately **not** a new refusal:
  it folds into `g_tamper` through the existing `ox_tamper_*` sensors, and the
  punishment is what `g_tamper` already means everywhere -- every key derived
  after that point is wrong, so the artifact decodes into garbage. A refusal
  there would be one more branch to find and switch off; a poisoned key is not
  a branch at all. A clean process reaches none of it: the slice matches,
  nothing is folded, `ox_guard` answers exactly what it answered before, and
  the tamper tests under `OX_TEST` are unchanged.

  **The cost.** The machine runs only decisions, so what it costs is a fixed
  sum per frame -- about a hundred nanoseconds, mostly the pairing check and the
  decode of the program -- and nothing per byte: 1.00x on a single-frame payload,
  1.01x with 1 KB frames, 1.04x with 256 B frames, measured on unpacked frames
  with the harness in the PR (which prints its own noise floor, plain against
  plain, beside every row). Smaller frames are not something the builder emits
  (`payload_frame_bytes` is 16 KB by default and 1 KB in the preset), and even at
  64 B the fixed cost is 1.12x -- a fifth of the phase's 2x budget. The
  once-per-process seal check pays a few hundred instructions more. In exchange the `.so` no longer contains the
  compare that says "tampered" or the branch that says "expired": it contains
  an interpreter and a masked blob, and the blob is different in every build.

**The ceiling.** None of this is encryption of code, and it is not meant to
be. A local binary is readable by whoever runs it: the decoder is in the file,
the masked table is in the file, and a debugger holding the process while
`ox_unpack` runs will see the separator it rebuilds. What the four mechanisms
buy is that the file no longer hands over a map -- no list of the strings to
search for, no export named after the interesting function, no import that says
"randomness" or "registry" -- and that no two builds agree on what they look
like, so a hash, a YARA rule or an AV signature written for one module does not
match the next. The price of the analysis goes up; the answer stays reachable.
Phase B (the interpreter in front of three of the module's decisions) does not
change that ceiling, and it is not supposed to: the interpreter is in the file,
the program blob is in the file, and a debugger holding the process while a
program runs sees it decide. What it removes is the shape -- the compare and
the branch a reader used to find by looking for the loop -- and it leaves a
machine that has to be understood before the loop can be read out of it. A VM
is a cost, not a boundary.

## Notes

- **One secret per project.** The module is compiled from
  `native/secret.key`. When an activation server is involved, its
  `secret.key` is the same 32 bytes — copied as a file, never re-generated
  independently. Generation is deterministic: the same secret always
  produces the same `ox_secret.h`. See [`server.md`](server.md).
- **Cross-OS builds.** A module built for one OS does not load on another.
  A Linux/macOS build machine can still produce the Windows DLL with
  MinGW (`sh native/build-windows.sh`, see
  [`../native/README.md`](../native/README.md)). The builder warns rather
  than refuses when the target module cannot load locally; a module that
  loads but answers the gate wrong still refuses activation.
- Flags require LuaJIT hosts: `--dialect lua51` only.
