# Global
- План на 0.3 и аудит текущего состояния —
  [`docs/audit-2026-12-02.md`](docs/audit-2026-12-02.md): не собирать программу
  целиком, диспетчер в C, гигиена модуля, память, эксплуатация лицензий.
  `goto` в VM — сделано (П4). Свежие замеры и найденное —
  [`docs/audit-2026-12-03.md`](docs/audit-2026-12-03.md).
- ~~Add safe libraries load (LoadLibraryA)~~ — сделано: `libs/lua.lua` резолвит
  символы через `ffi.load` + `safe_get` с канарейской проверкой static-сборок
- ~~CI: smoke-тесты на Linux + Windows (VM)~~ — сделано: `.github/workflows/ci.yml`
  гоняет наборы на `ubuntu-latest`, `macos-latest` и `windows-latest`. Windows-нога
  проверяет то, ради чего она есть: host layer (`tests/libs.lua` — PEB,
  `GetThreadContext`, снапшоты потоков на настоящей системе), сборщик и сборку
  модуля через MSVC. Плюс отдельная джоба собирает и запускает rock и примеры.
- ~~Сервер лицензий: активация/отзыв~~ — сделано (2026-12): опциональная
  онлайн-активация `--activate-url` (лиз на срок, привязка к машине и к сборке,
  кэш с грейсом, контракт в `docs/activation.md`); отзыв = не выдавать новый
  лиз. Осталось у эксплуатации: база `hwid`, лимиты машин, окно nonce
- Порт `native/ox.c` на macOS: файл сейчас Windows + Linux (ключ вне дампа через
  `prctl`/`SYS_prctl`), а на arm64 macOS `syscall()` не работает — нужен
  `mach_vm`/`ptrace` путь. Пока macOS-джоба CI гоняет сборщик, VM и примеры,
  а `--native-*` на macOS не поддерживается (Makefile уже умеет `-dynamiclib`,
  чтобы порт начался с одного места). Открыто.
- Покрыть Windows-специфичные пути (PEB, `GetThreadContext`) unit-тестами **в VM**
  (то есть на Linux, через эмуляцию структур): пока открыто. На реальном Windows
  они покрыты `tests/libs.lua`, поэтому регрессию поймает CI, а не эта задача

# Antidebug
- ~~Add VEH check (Create VEH, int3, check if been called)~~ — сделано (2026-11):
  `antidebug.veh_trap()` — vectored handler `First=1` на код исключения `0xE0000001`
  + `RaiseException` (не int3: штатно пробрасываемый исключением first-chance не
  ломается, а «тихий» отладчик детектится). ЭКСПЕРИМЕНТ: `veh_check = false` по
  умолчанию, на реальном Windows не проверялось.
- ~~KUSER_SHARED_DATA~~ — сделано: `check_kuser_shared_data()` (NtGlobalFlag через shared page)
- ~~SystemKernelDebuggerInformation~~ — сделано: `check_kernel_debugger()` (NtQuerySystemInformation, class 35)
- ~~VirtualQuery~~ — сделано: `antidebug.scan_rwx_memory()` (обход адресного пространства,
  приватные committed RWX/RWC; на `LUAJIT_SECURITY_MCODE=0` отключать через `rwx_check = false`)
- ~~Self-integrity~~ — сделано для байткода собственных модулей: `libs/integrity.lua`
  (нормализованные string.dump; волатильный бит PROTO_CLCOUNT маскируется). Хэш
  `.text` нативных библиотек — по-прежнему открыто (нужна целевая таблица хэшей)
- ~~SuspendThread / GetThreadContext (все потоки)~~ — сделано:
  `antidebug.check_thread_contexts()` (Toolhelp-снапшот, suspend → DR → resume;
  текущий поток не трогаем)

# Lua
- Improve hook detection (follow addresses)

# VM virtualizer (experimental, separate from protection runtime)
- ~~Source-to-custom-bytecode VM~~ — сделано: `tools/luavm.lua` +
  `tools/luavm/compiler.lua`; standalone Lua 5.1-compatible runner.
- ~~Tables and indexed assignment~~ — конструкторы, чтение/запись `t[k]` и `t.x`.
- ~~Functions/closures~~ — named/anonymous functions, recursion, shared upvalues,
  method declarations/calls.
- ~~Control flow~~ — numeric/generic `for`, `repeat/until`, existing if/while/do/break.
- ~~Varargs and multiple returns~~ — including nil slots and tail-expression expansion.
- ~~Differential tests~~ — curated LuaJIT-vs-VM corpus in `tests/luavm.lua`.
- ~~VM hardening/encoding~~ — randomized numeric opcode mapping, packed byte stream,
  lazy string-constant decoding, source-line mapping, decode cache and optional
  instruction budget.
- ~~Runtime edge handling~~ — `load`/`loadstring`/`loadfile` dynamically compile
  back into the VM; VM-aware `getfenv`/`setfenv`, selected debug inspection APIs,
  coroutine frame stacks; ordinary FFI CData pass-through smoke coverage.
- ~~Selective virtualization~~ — сделано: `--vm selective` / `--vm except`, метки
  `-- luaprotect: vm` / `-- luaprotect: plain` и `--vm-fns`; граница функций,
  мост для захваченных локальных, отказ вместо тихой подмены (`docs/vm-select.md`).
- Expand differential/fuzz corpus and debug-hook mapping for Lua 5.1 edge semantics;
  remaining limitations are listed in `tools/luavm/README.md`.

# Release hardening (2026-11)
- ~~No eager plaintext string cache~~ — `string_mode = "lazy"` (default):
  decrypt once on first use, memoize; `inline` decrypts per use, `cache`
  keeps the old eager startup decode.
- ~~No fixed generator signatures~~ — random helper identifiers (no `__obf_`
  prefix), randomized VM error prefix, embedded compiler chunk name; generator
  banner removed.
- ~~Opaque payload~~ — constants, prototypes, opcode map and the embedded
  compiler are packed into one literal (varint + stream scramble + base64 with a
  per-seed alphabet + digest). Release text has no proto tables and no compiler
  source; a modified literal fails with `damaged payload`.
- ~~Runtime polymorphism~~ — VM runtime and embedded compiler are renamed by the
  scope-aware pass before release (`rename_runtime`, default on), with a
  verify-before-embed step for the compiler.
- ~~Adaptive dynamic compiler~~ — embedded only when the input mentions
  `load`/`loadstring`/`loadfile`, so most builds stay small and carry no
  readable compiler source.
- ~~One-shot builder~~ — `tools/luaprotect.lua`: presets `fast/balanced/max`,
  VM `auto|on|off`, `loadstring` validation of the artifact, reproducible
  `--seed`. Откат к source-сборке с 2026-11 — только явный `--allow-fallback`:
  тихий откат отдавал другой продукт под тем же именем.
- ~~Tests/CI~~ — `tests/luaprotect.lua` в `make test` и в CI; там же
  дифференциальный стенд `tests/differential.lua` (156 программ против хоста).
- ~~Schema aliases~~ — prototype field names are randomized per build and the
  dynamic-code append factory lives inside the payload, so the release does not
  describe the prototype schema at all.
- ~~Hidden interpreter~~ — the VM itself ships as its own packed payload; the
  artifact is a ~1.5 KB loader plus two opaque literals. `--no-hide-runtime`
  keeps a readable VM for hosts without `loadstring`.
- ~~Build-specific instruction format~~ — operand tags, stream-key multipliers
  and opcode numbering come from the build RNG, so a decoder written for one
  release does not read another.
- ~~Compression~~ — both payloads run through LZSS before scrambling and base64;
  text (the runtime) shrinks to ~30%, so artifacts got roughly twice smaller.
- ~~Cross-bound integrity~~ — the program key is derived from the runtime blob
  digest and both digests are keyed, so patching one blob and disabling the
  loader check yields garbage instead of a working script.
- ~~Control-flow flattening~~ — every proto stores its instructions in a
  seed-dependent Fisher–Yates order, branch targets are rewritten into storage
  tokens, and the runtime follows a per-proto `next` table instead of falling
  through linearly; offsets, line numbers and error lines follow the tokens too.
- ~~Lazy decoding window~~ — instructions are decoded on demand with a 64-entry
  window per proto and eviction; the packed instruction stream is replaced by a
  decoded buffer and the packed copy is dropped, so a memory dump yields a
  window instead of a whole proto.
- ~~Per-proto opcode shift and slot dispatch~~ — stored opcode bytes are shifted
  per proto, and dispatch switches on a slot index built at load time from the
  payload, so the release text carries no numeric opcodes at all.
- ~~In-memory hygiene~~ — string constants stay masked in the decoded payload and
  are revealed one at a time on first use; the encoded payload blob is dropped
  from the runtime locals after unpacking.
- ~~Opt-in anti-instrumentation~~ — `--anti-debug` refuses to start when
  `debug.gethook()` reports an installed hook, and when `loadstring`/`load`,
  `pcall`, `string.char`, `table.concat` or `bit.*` are Lua wrappers rather than
  C functions. The primitive check does not trust `debug.getinfo`: `string.dump`
  only works on Lua closures, so a wrapper is visible directly (if the host has
  no `string.dump`, the signal is skipped instead of false-positiving). The hook
  check runs on every proto entry, the primitive check once at start and every
  65536 instructions. Off by default: sandboxes and profilers install hooks or
  wrap loaders themselves, and that would turn into false positives.
- Open: a native module for key material and checks — see
  [`docs/native-module.md`](docs/native-module.md). Cheap Lua-level hardening
  (this item) raises the cost from minutes to tens of minutes; it does not make
  the code unreadable, and the roadmap keeps that claim honest.
- ~~Line mapping~~ — `line_numbers = "proto"` by default: every instruction of a
  proto points at the proto's declaration line, so errors still name the
  function but the per-line layout of the source is gone. `exact`/`none` opt out.
- ~~Loader-side instrumentation check~~ — the loader refuses to hand the decoded
  runtime to a hooked or wrapped `loadstring` before the call, not after.
- Open: source-level control-flow flattening for the fallback path, hook
  detection that survives hooks being cleared right after startup. Payload
  encryption is deliberately not sold as a crypto boundary: the keys ship
  inside the file, and a hostile host can always run our decoder for us.

Round 15 added `--cover` (docs/cover.md): a drawn client-settings module above the
loader, so the first impression of an artifact is a normal game file rather than a
packed blob. It was also the round where the "wrap everything in a byte array and
loadstring" idea was measured and dropped: x4.0 the size, faster to parse than the
text it replaces, zero extra steps for a reader who already has the file, and the
classic dropper shape for AV. The interesting part was making the cover not a
signature of itself: fixed text under ~50 bytes per line, a drawn name in every
line, long literals hoisted into drawn locals -- first version shared 105 bytes
with every other build and the signature test said so.


## Backlog (not done yet, highest value first)

### Priority 2 — makes unpacking less useful

- ~~Shard the program payload~~ — the payload is cut into chained frames:
  `key[i] = H(plaintext[i-1])`, each frame LZSS-packed and stream-scrambled on
  its own, so unpacking is sequential and a partial extraction is useless.
  `--payload-frame-bytes N` (default 16384) sets the budget and
  `--payload-frames N` (default 1) the minimum. Since П1 the frames are also
  decoded one at a time: the runtime never holds the program as plaintext, only
  the window of at most two frames the parser is walking. With
  `--native-payload` the module also hands over one frame at a time
  (`ox_frames()` + `ox_frame(i)`), so neither the plaintext nor the whole
  ciphertext is ever a single string in Lua.
- ~~Mask numeric constants~~ — numbers are written as masked decimal text with
  the same per-index mask as strings instead of a plain varint.
- ~~Handler polymorphism~~ — every instruction has several equivalent bodies
  (operand order, split locals, alternative formulations) and the body is picked
  per build, so handler text is not a stable signature.
- ~~Dead opcodes~~ — the slot table carries ~22% decoys whose bodies are copies
  of random live handlers; their ids take part in the per-proto shift and the
  slot map, but no instruction stream encodes them.
- ~~Run the loader itself through the obfuscator~~ — the loader no longer reads
  as code: its statements are emitted as a shuffled state machine (`while true do
  if <secret number> ...`) with unreachable decoy branches, branch order and
  state numbers are drawn per build, locals are renamed, and every integer
  literal (keys, sizes, digests) is rewritten as arithmetic. Its short literals
  are encrypted by the same ChaCha pass as the rest of the artifact. Cost: about
  +1.7 KB and ~0.8 ms of startup; `--plain-loader` keeps the linear form for
  debugging the builder itself. Not covered: general source-level
  control-flow flattening of the runtime source (it is already hidden inside the
  payload, see below).
- [x] Per-prototype keys: a native build encrypts every prototype's code with
  `step_mix(step_base, id)`, and `ox_step()` hands the key out one prototype at
  a time while re-running the anti-debug guard. The base is derived from the
  module secret, so deleting the call leaves ciphertext instead of a working
  build. `ox_step()` is a state machine now: the buffer carries the token from
  the previous call in and the key out, only the expected id is answered and
  each id is answered once, so pulling a single prototype out (or replaying one
  step) returns a key from another base and the records decode to garbage. The
  runtime therefore walks prototypes in id order, and such builds keep the
  decoded code (`--code-cache` cannot evict a prototype whose key is spent).
  Honest limit: a script that walks 1..N in order still collects every key --
  what is closed is selective extraction and replay, not a full dump. ABI
  0x0002000B.
- [x] Per-position opcode rotation: the stored opcode byte is
  `id − delta − token·pk (mod nops)` with `pk` derived from `delta` and the
  prototype id and never stored, so one recovered table decodes one position
  only. The test proves it by squaring the rotation back and watching the build
  break.
- [x] Anti-instrumentation in the guard: `/proc/self/maps` scan for Frida-style
  agents (they detach the tracer, so `TracerPid` stays 0) and
  `PR_SET_DUMPABLE(0)` after the first clean check, which closes same-uid
  ptrace, `process_vm_readv` and core dumps.
- [x] Decoys and junk in the instruction stream: every prototype carries a few
  unreachable records past its last real instruction, the build adds
  unreachable prototypes (`--junk-protos`, 6% by default, at most 16) holding a
  re-encoded copy of real code under their own id and mask, and the arity byte
  is shifted by a per-build constant. A linear disassembler therefore reports
  extra instructions and the wrong operand count; recovering the program needs
  the reachable-token set and the constant of that particular build. Cost: +4%
  to the artifact, no measurable slowdown.
- [x] Superinstructions: the dominant runs of primitives collapse into one
  opcode (`GTABL`, `GTABLLS`, `GTABK`, `CALLP`, `EQBR..GEBR`, `ADDLL`), so a
  recovered stream no longer reads as one-operation-per-instruction and a
  branch carries no boolean. A per-build random subset (55-92% per group)
  means the instruction set of one release does not describe the next, and
  unused superinstructions sit in the dispatch chain as decoys.
- [x] Stateful operands: the carry register `__cr`. A read becomes `LDCR
  slot` (no stack effect) plus `GTABCR key`, and the consumer can sit up to
  three instructions away -- the base object is interpreter state, neither
  an operand nor a stack slot, so a stack-only decompiler loses the data
  flow. Hoisting is refused across branches and across anything that could
  change the value or the register.
- [x] Dirt inside the payload (`--dirt off|light|heavy`): junk and constant
  entanglement injected into the program *before* compilation, so a lift has to
  deal with it. Small numeric helpers, chained to each other so nothing is an
  unreferenced function, plus `(L + __z)` sites where `__z = a(k) - b(k)` for two
  helpers that compute the same value by different routes (checked by running
  both at build time; a disagreeing pair is dropped). Deleting a helper turns
  numbers into `nil` arithmetic, so the junk cannot simply be cut out. Cost:
  +5.7% artifact for `light`, +12.8% for `heavy` on the demo app; every helper is
  real VM code, so it also costs payload instructions. What it does not do: a
  reader who is willing to execute the helpers learns `__z == 0` and folds them,
  so this buys analysis work, not secrecy — the same honest caveat as the rest.
- [x] Dispatcher tree (D): the switch is a balanced comparison tree over wide
  slot keys instead of a flat `== 1`, `== 2`, ... chain. The keys come from the
  load-time map (stride 7..41 plus a seed offset, nothing extra drawn from the
  RNG), so the constants in the artifact are neither contiguous nor in slot
  order, and the handler bodies appear shuffled. ~log2(nops) comparisons per
  instruction instead of ~nops/2: 6.7 s vs 7.9 s on a 160k-iteration loop
  (-15%), +3.5% artifact. `--dispatch chain` keeps the old shape for
  measurements. What it does not do: there is no computed jump (Lua has no
  indirect branch outside `goto`, which plain 5.1 lacks), so this is cost
  against pattern matching, not against a determined reader.
- [x] Native loader (`--native-loader`): base64 decode, xor descrambling, the
  frame digest chain and LZSS move into `ox_unpack()`. The artifact keeps no
  algorithm to read — a static analyst gets numbers, an alphabet and calls into
  a binary — and the C decoder is both smaller (~1 KB less text) and faster
  (~1 ms less on a 90 KB artifact). `ox_unpack` refuses to decode until
  `ox_guard()` passed, so deleting the anti-debug call leaves no interpreter
  text at all. Embedded modules keep the base64 helper they need to unpack
  themselves; nothing else does.
- [x] Interpreter in the module (`--native-runtime`): the VM text itself moves
  out of the artifact. The builder writes `native/ox_rt.inc` (packed blob, frame
  sizes, digests, alphabet, salt) and the module hands the text back through
  `ox_runtime()`; its key is `KDF(secret, salt)` and never leaves the binary.
  `ox_runtime` returns the poison code until `ox_guard()` passed, so a patched
  guard leaves even the size hidden. The artifact keeps the program payload and
  the calls only: demo 57 114 -> 27 957 B (-51%), start 10.95 -> 8.48 ms, and no
  base64/LZSS decoder for the runtime remains in the text. Honest limit: this is
  the interpreter *text* in a binary, not a C VM — dumping the module gives it
  back (that is what M5 would change).
- [x] Virtualised strings: literals leave the constant table for a masked pool
  with packed `(offset, length, selector)` descriptors and decoy ids, and the
  `STR` handler rebuilds the bytes inside the dispatcher, so there is no
  decoder function to wrap, log or read an upvalue from. `--string-cache N`
  (default 64, `0` = nothing survives the instruction) bounds what a post-run
  dump can read; `--vm-strings const` keeps the old layout for comparison.
  Cost: +8% artifact (the pool loses cross-literal prefixes, so LZSS cannot
  shrink it), up to 2x on literal-per-iteration loops with a zero cache.
  Dynamic chunks still build constants through `addconst`: their text comes
  from `compiler_source` at runtime, so a pool there would hide nothing.
- [x] Split `__F_offsets` + code into per-instruction records so a dump cannot
  reconstruct even the current proto by concatenation: each instruction is its
  own masked record, the offsets table is gone, and the junk tail is glued to a
  random record. Cost: +6% artifact, worst case (151 tiny functions) ~1.1x. 

### Priority 3 — bigger projects

- [x] Chained payload layers (`--layers`, 3 by default): the packed runtime is
  cut into N parts, each part's key is derived from the previous part's
  plaintext digest, so parts decode in order only and editing one breaks the
  rest.
- [ ] True nested stages (stage N carries stage N+1 as text, each layer alive
  only while it runs). Implemented and rejected: re-encoding the inner blob at
  every level costs 1.6x per level (47 KB -> 103 -> 147 -> 221). Revisit only
  if a cheaper encoding for nested layers shows up.
- [x] Periodic self-hash of the decoded runtime, in slices
  (`--self-hash N`, default 131072 instructions in `max`, 0 disables): the
  dispatch loop dumps its own bytecode (`string.dump`, stripped), remembers one
  digest per slice of eight, and re-dumps one slice at a time, so a patched
  handler is caught within eight checks instead of never. The dump is ~6 KB and
  the check costs one dump plus one small digest: no measurable slowdown at
  131072 (+0.5%, inside the noise), up to ~9% at 65536 on a loop benchmark.
  Cost: +47 bytes of artifact. A host without `string.dump` disables the check
  instead of failing, and the test flips a byte in the dump of a live build and
  expects it to die with `instrumentation detected`.
- [x] Cross-keys between prototypes (`--proto-chain`, on in `max`): prototype
  i is sealed under a key derived from prototype i-1's plaintext, and the next
  key is the digest of the records just decrypted, so the runtime can only move
  forward (`__chain_to` opens 1..N-1 before N) and a skipped link dies with
  `damaged payload` instead of decoding garbage. One dumped prototype no longer
  opens its neighbours, decoys (`--junk-protos`) take part in the chain, and
  dynamic prototypes stay outside it. Cost: +745 B (+1.7%) on the loop
  benchmark, no measurable startup cost. Tests patch the walk out and expect a
  failure, and patch the chain base and expect a failure.
- [x] License ticket folded into the payload key (`HMAC(secret, "OXTK"+token)`):
  deleting the `ox_check` call now yields a wrong key, so a licence is no
  longer a removable `if`. Offline lease (`make native EXPIRES=...`) ships
  with it. Server-side revocation/activation is still M5.
- [x] Activation transport no longer leaks or breaks: the `curl` transport used
  to write the request body (it carries the hwid) next to the lease and to build
  its command line with Lua quoting, and -- the reason the leak was invisible --
  its emitted loader did not compile, so the VM build fell back to a 2 KB source
  artifact **without the gate** and said nothing. Now: the body goes to an
  `os.tmpname()` file (POSIX `mkstemp`, 0600) outside `$HOME` and is removed on
  every path, the lease cache is written through `os.rename`, `activate_url` is
  checked at build time (no whitespace/quotes/`$`/backtick), `activate_url`
  without VM mode is an error, and a VM fallback with a lease or token gate is an
  error instead of an ungated artifact. `tests/activation.lua` 12 → 17, first
  end-to-end coverage of the curl branch with a stand-in `curl` in `PATH`.
- [x] Replay window in the reference server and a build-time warning for a dead
  cache path: `tools/activate.lua handle --nonce-log P [--nonce-window S]`
  remembers accepted nonces (one line each, atomic rewrite, single writer) and
  answers `LPACT1 error=replay`, so a captured request/reply pair buys not even
  the one run it used to; `protect` now returns `info.warnings` and the CLI
  prints them, the first user being a cache directory that cannot be written.
- [x] A stale module is a build error, not a run-time surprise: the builder asks
  the module's `ox_abi()` and refuses another ABI with both numbers (a
  `native\ox.dll` kept from an older checkout used to package fine and die on the
  target with `native module mismatch` -- that is how the first real Windows run
  ended). Same for the gate: a gated `native/libox.so` in a plain build warns and
  names `make native-force`, and a `--native-cc` command that produces an ungated
  module is refused. `build-win.bat` now always rebuilds the DLL.
- [x] Windows embed branch ran for the first time on a real machine (single-file
  artifact with `--native-embed` starts and restarts); `%TEMP%` leftovers and
  MSVC-vs-MinGW remain manual checks.
- [x] Constant-time MAC compare measured, not added: LuaJIT interns strings up to
  40 bytes and hashes a fresh string over all its bytes, so `==` on a 32-byte
  MAC is a pointer/hash compare with no early-exit signal (160 000 comparisons:
  mismatch at byte 1 vs byte 32 differ by 1.10x, inside run-to-run noise). A
  byte loop would only be slower; the C side keeps its own comparison.
- [x] Static signature test (`tools/signatures.lua`, `docs/signatures.md`): build
  a matrix of releases and measure what a defender sees without running
  anything. Numbers: 72.6% of a demo/max release is opaque literals, 27.4% is
  loader text; no literal of 8+ bytes survives two different seeds; no tool name
  or error text is readable; two seeds share 0.6–0.8% of 32-byte windows and one
  111-byte run (the string decoder's body, in the clear). What still fires:
  ChaCha constants, `2147483647`, `5381`, `65521`, base32 runs, the
  `while true do` loader shape, `string.dump` in `max` (all of these were
  live at the time; the constants below are gone now).
- [x] The offline cache has a budget (`--activate-offline N`): a cached lease
  starts the artifact at most N times without the server, where "offline" used
  to mean "as often as the user launches it until the lease plus grace runs
  out" (a month of grace = a month of unlimited starts). The count lives in the
  cache file and is sealed by the module -- 16 bytes of
  `HMAC(activation key, lease ‖ epoch ‖ runs)` -- so editing it back to zero
  yields a refused cache (−12), not a free start; the cap itself is compiled in
  (`OX_OFFLINE_LIMIT`), and the builder refuses a module that was not rebuilt
  with the numbers it asks for (that also covers the grace, which could be
  silently absent before). ABI `0x0002000F`. `tests/activation.lua` 21 → 25.
- [x] A build that would silently degrade is now an error, and a fuzzer walks the
  flag matrix (`make fuzz`, 22 builds, ~5 s): `vm auto` without `--allow-fallback`
  refuses to turn a `goto` into an 8 KB source artifact, `--activate-cache`/
  `--activate-transport` without `--activate-url` are refused instead of ignored,
  and each combination is checked as a product (mode matches the flags, output
  matches the source, impossible flags stop the build). Re-introducing either
  historical bug (the unbalanced curl loader, a stale module) fails it in seconds.
- [ ] Review of the 2026-12 proposal list (`docs/proposals-2026-12.md`): five of
  the six items are already done or misdescribe the tree (per-build polymorphism
  is in place -- two builds of one script share 0.31% of 32-byte windows -- and
  the VM text is not in the artifact with `--native-runtime`), one is real and
  demonstrated: a fresh process with only the module and two numbers taken from
  the artifact replayed **every** `ox_step` key without running the artifact.
  The follow-up -- releasing key `N+1` only on evidence that prototype `N`
  executed (`ox_beat`) -- was prototyped and measured on 2026-11-29 and is
  **closed as impossible in that form**: a strict gate breaks honest builds of 60
  prototypes (`bad bytecode operand`, decoding happens at start-up before the
  first beat), a loose one (128 steps) hands all 65 keys to a harness that beats
  once, and the strict variant is bypassed by `ox_beat(os.time())` before each
  step. A key must be deterministic, so a gate can only refuse; whatever a build
  does, a harness repeats. `docs/oracle.md` has the table and the commands. The
  replacement is to stop handing keys out at all; cdef trimming is done
  (`docs/audit.md`, round 5: 13 -> 6 declarations, -2 870 B on a plain build) and
  so is payload in the module (`docs/audit.md`, round 6: `--native-payload`,
  `--native-runtime --native-loader` 129 627 -> 18 810 B on a 300-function
  program, artifact size no longer follows program size; the dynamic path --
  `docs/oracle.md` -- is unchanged and says so). The module itself was next: the
  build key used to sit in the `.so` as a plain `OX_SECRET[32]` (a `grep` away,
  and it opens every artifact of that key); it is now three shares combined at
  load, wiped, and locked out of core dumps, and `--native-secret auto` gives
  every build its own key and module, so a leaked module opens one artifact
  (`docs/audit.md`, round 7: 25/25 -> 0/25 eight-byte chunks, ABI `0x00020012`).
  The file itself was next, and the two cheap halves are done (`docs/audit.md`,
  round 8): `-fvisibility=hidden -s` leaves **no** symbols at all (106 -> 0,
  55 776 -> 51 448 B) and `--native-names` draws the export table per build
  (`lp` + 12 hex, compiled in through `native/ox_names.h`), so the module names
  27 -> **1** `ox_*` (`ox_abi`, the handshake) and the artifact 6 -> 1; a module
  with the wrong map still answers the clean `native module mismatch`. The
  talking strings followed (`docs/audit.md`, round 9): the signing labels, the
  token magic, the anti-debug needle list and `TracerPid:` are stored XORed with
  a per-build byte and decoded once into a private buffer, so `strings` prints
  none of them (14 -> 0) at +947 B of content and +2% on `ox_guard`; the format
  and the HMAC labels did not change. Build-time junk closed the last cheap item
  (`docs/audit.md`, round 10): two builds used to produce a byte-identical
  `.text` (0 differing bytes), and `--native-junk` puts a per-build table and a
  per-build guard stride in, so the same measurement reads 6 943 differing bytes.
  The key functions followed (`docs/audit.md`, round 11): `ox_kdf()` and
  `signing_key()` are flattened into state machines whose five state numbers are
  drawn per build (`native/ox_hard.h`), so `.text` 12 209 -> 12 609 B (+3.3%),
  `ox_open` 172 -> 222 instructions with 13 compares against those numbers where
  there were none, two builds differ in 6 009 of 26 824 bytes, and 64 salts give
  the same words as the straight-line KDF; cost +0.09 us (+4%) on `ox_open`, and
  the `volatile` state is what stops `-O2` from folding the machine back (+16 B
  and no dispatcher without it). MBA was measured first and dropped: +64 B for
  320 exprs per block, folded back at `-O1`/`-O0`, nothing hidden. Live decoys
  followed (`docs/audit.md`, round 12): the decoy prototypes were dead in both
  traces (3 of 11 ids decoded or run), and the two defects found on the way
  explain it -- in chain builds they were sealed twice and decrypted to garbage,
  without the chain their opcodes were rotated for the source's id (`while true
  do end` came out a `for` loop). Both fixed; `--live-decoys` walks the decoys
  after the chunk returns, sandboxed and under an instruction cap (without it a
  copied infinite loop hangs the artifact): 11 of 11 ids now execute, +0.6% size,
  no measurable run-time. Open: interleaving the decoy ids with the real ones
  (needs re-encoding every prototype), lazy handler delivery, random per-build
  code paths (rejected for now: unverifiable branching in the crypto).
  Identification followed (`docs/audit.md`, round 13), and it started with a
  measurement rather than a guess: a 20-line byte scan of a stock module named
  the algorithm in ten seconds ("expand 32-byte k", SHA-256's `K`, its IV -- one
  hit each), and `-s` left `.comment` behind with the GCC version in it.
  `--native-constants` masks those three tables with a keystream from the secret
  and a per-build salt and rebuilds them once at startup: 4 hits -> **0**,
  `.text` 12 209 -> 14 641 B, 0.25 us once per process. The linker hygiene went
  in next (`-fno-ident`, no unwind tables, no build-id, `objcopy -R .comment`):
  26 824 -> 26 552 B, no `.comment`, no build-id, 2 268 B of unwind tables gone.
  The guard now covers the whole executable segment instead of six prologues
  (HMAC-SHA256 per 256-byte slice, one slice per 16 calls): a byte patched in
  `machine_id()+128` is caught on call 831, for +1 872 B of `.text` and
  +0.2..0.4 us per guard call. Dead ends, measured and written down instead of
  shipped: a `ret`-based dispatch trick (`lea/ push/ ret`, an eternal self-jump,
  and CET breaks it anyway), junk bytes in `.text` (recursive disassembly starts
  at the exports), and "make it unreversible" as such (the module must answer).
  Open: the digest baked at build time (a second link pass), so a patch that is
  in the file before the first guard call stops being part of the baseline.
  Round 14 closed both of those (`docs/audit.md`, round 14). The import table was
  the last thing describing the module out loud -- `fopen fgets sscanf prctl
  mlock madvise gethostname strstr strtol clock`, i.e. "reads /proc, marks
  itself undumpable, locks the key page, derives an id from the host name": all
  of it now goes through the `syscall` instruction (x86-64/aarch64), /proc is
  parsed by hand, the page size comes from auxv and the clocks from
  clock_gettime, so behavioural imports went 13 -> 2 (memcpy, memmove), readable
  strings 103 -> 89, file 26 552 -> 26 424 B at no run-time cost. And
  `--native-sealed` links the module twice and bakes the HMAC of its executable
  segment into native/ox_text.h: 137.5 us for 20 480 B once per process, +1 200 B
  of code, +4 KB of file from page rounding, artifact start 11.8 -> 12.0 ms. The
  test patches machine_id()+128 in the file and the guard answers -5, which is
  exactly the patch the runtime baseline used to accept. Still open: .rodata and
  .data are outside the seal, and whoever holds the secret can recompute it.
- [x] Reader detection (`--anti-reader`): the artifact wraps `string.dump`,
  `debug.getupvalue/setupvalue/getlocal/setlocal/getinfo`, `debug.sethook` and
  `jit.util.funcbc/funcinfo`; pointing any of them at the runtime raises the
  standard `damaged payload` and calls `ox_taint()`, which poisons the payload
  key stickily in the module (`ox_open`/`ox_step` answer with a wrong key
  afterwards, ABI `0x00020010`). A host that hooked a primitive *before* the
  artifact started is refused before the payload opens (stock primitives are C
  functions); a wrapper removed to get it out of the way is caught by a re-check
  every 512 instructions and on every prototype decode. Ordinary introspection
  (`debug.getinfo(1,'S')`, `debug.traceback`) still works -- tested, because a
  false refusal is worse than a missed reader. Cost: +1 334 B (+2.4%) and
  run-time inside the noise band of a 3M-iteration loop. `docs/anti-reader.md`
  states the limits plainly: a dump already taken cannot be recalled, a
  primitive the host captured before load is invisible, and the removal of the
  Lua hook code itself is only caught by `--self-hash` where that applies.
- [x] A reused seed no longer makes two releases relatives: the source digest is
  mixed into the obfuscator's cosmetic seed (`source_digest` → generated names,
  junk blocks) and the compiled program's fingerprint shifts the VM emitter RNG
  and all three renamer seeds. Same seed, different program: shared text went
  from 6 148 B to **111 B** and shared 32-byte windows from 18.5% to **0.8%** —
  the same residue two different seeds leave. The same source and seed still
  produces byte-identical output; `tests/signatures.lua` guards both.
- [x] The string decoder is no longer a template: it cannot move into a blob
  (it opens the blobs), so its *text* is generated per build instead -- local
  names, the order of the quarter-rounds, the loop shapes, statement layout and
  the ChaCha sigma words (written as per-build expressions, never as
  `0x61707865`) all come from the seed. Two builds went from 111 B of shared
  text to 60-63 B (and 0.8% to 0.1% of shared 32-byte windows); the residue is
  the VM loader skeleton. `chacha constant` fires 0/14 instead of 14/14, only
  three numbers survive every build, size +0.7%. Correctness was checked by
  building and running 300 seeds against a reference output (empty string,
  ASCII, quotes/newlines, 300 bytes = five blocks).
- [x] Algorithm constants are no longer literals: `spell_constants` walks the
  finished artifact and rewrites every number token that equals a build-invariant
  constant (`2147483647`, `5381`, `65521`, `2654435761`) into per-build
  arithmetic, skipping strings and comments; junk blocks keep the modulus in one
  local instead of repeating it 91 times. All three signatures went 14/14 to
  0/14 and no number is common to every build any more; size +0.4%. LuaJIT folds
  the expressions at load, so the bytecode is unchanged (a bytecode dump still
  shows the folded value -- this buys resistance to text rules, not to `-bl`).
  The measuring tool got honest too: numeric rules run on code with strings
  stripped and on token boundaries, so `5381` inside a base32 blob no longer
  counts as a constant in the code.
- [x] String literals are rebuilt inside the native module (`ox_vstr`,
  `--native-strings`, on by default with `--native-lib`): the `STR` handler hands
  the module `(pool, offset, length, selector)` and gets the bytes back, so the
  dumper recipe -- wrap `string.char`/`table.concat`, run the artifact, read the
  literals -- sees only the artifact's own error text. Constant-table strings go
  through the same call (`off = 0`, `sel = key`). Scope: the virtualised pool
  only -- the debug layout `--vm-strings const` keeps literals in the payload as
  plain text (the hook finds them before any rebuild). Test wraps both functions
  and demands an empty capture, with a
  `--no-native-strings` control build that must leak. Cost: +0.8% artifact (a
  2.3 KB demo goes 50 135 -> 50 533 B); a literal rebuilt every iteration
  (`--string-cache 0`) measured -11% on one micro-benchmark and +9% on another,
  i.e. no systematic cost, and the default cache shows none (0.357 vs 0.358 s). Honest limits: the pool mask is public (this moves where
  the string is built, not the key), the literal still exists in memory after
  first use, and `ffi.string` can be wrapped instead.
- [x] The string decoder's cipher is drawn per build (`--string-cipher
  auto|chacha|xtea`): half the releases get XTEA-CTR (tools/xtea.lua, 32 rounds,
  64-bit blocks, the per-literal nonce folded into the key), the other half keep
  ChaCha with a per-build round count (16/20/24) and per-build state constants.
  A script that pulls the eight key words out of the file and runs ChaCha20 now
  opens half the releases; the other half has to be identified as a different
  primitive in renamed text first. The test builds and runs both variants over
  12 seeds each; over 40 seeds the draw is 20/20. The XTEA text is smaller: the
  demo app goes 48 912 -> 48 489 B and a small source artifact 3 093 -> 2 720 B.
  Honest scope: the primitive still sits in the artifact, so this is resistance
  to canned scripts and to signatures, not cipher strength.
- [x] The outer decoder's key no longer sits in a source build: `--vm off` accepts
  `--native-lib` and gets its eight key words from `ox_strkey(salt, i)` -- a
  ChaCha block over the module's secret with the counter taken from the salt tail
  and the `STRK` label (a domain apart from `ox_kdf`). The salt is random per
  build, so the same code in two releases decrypts with different keys, and the
  words lifted from one artifact open nothing in the other. The bootstrap that
  fetches them (`require("ffi")`, `cdef`, `load`, `ox_guard`, `ox_strkey`, the
  salt) is assembled from `string.char` bytes: any quoted literal in it would
  have to be decrypted by the very key that is absent from the file. The module
  is looked up next to the artifact, then by name, then relative to `.`. Tests
  check that no key word is recoverable from the text in any of the shapes the
  plain build used (wrapped arithmetic, hex, decimals), that two salts give two
  unrelated artifacts, and that a build without the module refuses to run. Cost:
  a 1.2-1.5 KB bootstrap (demo source build 7 267 -> 8 758 B, +21%). Honest scope:
  the symbol names still appear (they are in the module's export table anyway),
  and `--native-loader`/`--native-guard`/`--native-embed`/`--license` still need
  VM mode.
- [x] `--vm-strings const` is declared debug-only instead of pretending to be a
  release layout: the help says so, the CLI warns after the build that literals
  travel in the payload as plain constants, and `info.vm_strings` exposes the
  choice to build scripts. A test checks both the field and the warning text.
  (The artifact text does not contain the literal even then -- the payload is
  packed -- so the warning is about what unpacking it gives you.)
- [ ] Signatures follow-up: the base32-run shape is gone (see above),
  `while true do` is not; next in measured effect is `string.dump` via a
  computed name.
- [x] Literal coding is mixed (`--string-literal auto|esc|raw|split|mixed`,
  tools/literals.lua): four ways to write the same ciphertext bytes, two drawn
  per build, the second one on about a third of the literals -- all print bytes
  verbatim, the rest as `\ddd`, the same bytes in chunks joined with `..`. The
  decoder does not change; a `\ddd` extractor no longer recovers the table and
  two releases do not share its shape. Cost: +1.1% over six VM builds of the
  demo (277 121 -> 280 194 B); source builds sometimes shrink (a printable byte
  is one character instead of four). The piece count is bounded, not the piece
  length: LuaJIT counts a syntax level per `..` and gives up long before 300.
  Lua 5.1 syntax only -- `\xNN` is not used, because a host that is not LuaJIT
  would read it as four characters. Honest scope: this defeats canned
  extractors, not a debugger.
- [x] Base32 text is no longer upper case: the encoder lowers a letter into
  every run (once 4..8 characters pass without a lower-case one), and both
  decoders -- the Lua one and `ox_unpack()` in C -- look symbols up without
  case. That kills the `[A-Z2-9]{16}` rule (14/14 -> 0/14) at zero size cost.
  Honest counterpart: the text is still base32, and a case-insensitive rule
  matched it 14/14 -- that row is in the report so the state is not oversold.
  An alphabet whose symbols differ only in case is rejected instead of decoded
  into garbage.
- [x] The separator that closes that honest counterpart: the encoder drops a
  punctuation character (`-`, `_`, `.`, `~`, `+`, `/`; one per build) into the
  text every 8..12 symbols and names it as the alphabet's 33rd character. Both
  decoders skip it -- `__b32` in the runtime and `ox_unpack()` in C, which now
  accepts a 32 or a 33 character alphabet and rejects 34. The `16+` alphanumeric
  rule, any case, reads 0/14 (was 14/14) and the cost is +10.8% (demo, `max`,
  seed 11: 50 797 -> 56 268 B). ABI 0x0002000A.
- [x] `loadstring`, `load`, `getfenv` and `setfenv` are read from the
  environment under names assembled from bytes, and `getfenv(1)`/`getfenv(0)`
  became `_G`: the identifiers are gone from the text, so the `getfenv` rule
  (14/14) and a `loadstring` rule both read 0/14. The anti-wrapper checks still
  work because the values are the same functions.
- [x] `ox_beat` compares two clocks: the caller's `os.time()` and `clock()`
  (CPU seconds) inside the module. A rollback beyond 5 seconds between beats
  poisons the key (the old limit was five minutes, enough to walk around a lease
  check), and so does two seconds of CPU time with the wall clock standing still
  -- freezing one counter does not freeze the other. Tested by burning 2.6 s of
  CPU with a fixed `now`, plus a control that a moving clock is not punished.
- [x] Windows: after the first clean guard the PE headers of the host image are
  erased (`VirtualProtect` -> zeros over `e_lfanew + sizeof(IMAGE_NT_HEADERS)`
  in the first page -> restore -> `FlushInstructionCache`), so a memory dump no
  longer carries the DOS header, the section table, the import directory or the
  PDB path. The on-disk file is untouched, and our own module is left alone
  because symbols resolve lazily. Built but not run in CI: no Windows runner.
- [x] `goto`/labels in the VM compiler: labels are scoped per block (visible in
  the block and inward, never sideways), a forward jump that would enter the
  scope of a local is refused with a message, and an unanswered `goto` is an
  error. `goto` stays an ordinary name everywhere else (`goto = 5`,
  `t:goto(x)`), so scripts written before 5.2 keep building. A stray `;`
  (`Empty`) no longer trips the compiler either.
- [ ] Probe the host for foreign readers of the runtime (hook on `string.dump`
  and `debug.getupvalue` installed by the artifact itself, restored right away).
- [x] Paperwork decoys for automated readers (`--ai-decoys`, `tools/ai.lua`,
  [`docs/anti-ai.md`](docs/anti-ai.md)): the artifact opens with fake
  documentation in comments, kinds rotating between `build manifest`,
  `release notes`, `qa report`, `changelog` and `licence terms`. Each block
  contradicts itself numerically -- two toolchains and two stamps, two different
  `tests N passed` totals, two versions of the same product in one release note,
  two seat counts with a renewal before the expiry it renews -- and the vendors
  are invented studios from a fixed list (a fake NDA attributed to a real company
  is not a decoy). Plus dead functions with protection-shaped names
  (`_7f2a_verify_signature_4c53`, `_drm_handshake_…`) that are never called, with
  a per-build tag in the name because `local function verify_signature_` is
  exactly one 32-byte shared window. The head block carries three marks in
  zero-width characters: `build` (12 hex from source length, source bytes, seed
  and mode), `batch` (6 hex, per rebuild) and `source` (8 hex fingerprint of the
  file, written XOR a pad derived from `build` so two rebuilds of one file do not
  share 98 identical bytes). Lookalike letters sit in comments only -- an
  identifier that does not lex is a build that does not run. Two blocks by
  default in VM mode, none in source mode; `--ai-decoys 0` is byte-identical to no
  flag, and the artifact prints the same thing either way. Cost ~1.6 KB at the
  default (demo `balanced` 43 555 → 45 156 B); LCS stays at 63 B and shared
  32-byte windows go 0.07% → 0.31%. Honest limit: this is not a wall -- strip the
  invisible characters and the marks are gone; a reader who reads the code
  carefully ignores a comment. What it buys is a wrong summary and an
  attributable leak.
- [x] Вшитый модуль (`--native-embed`) переделан: LZSS перед base32 (25 880 →
  13 944 Б, артефакт демо 102 947 → 84 330), на Linux `memfd_create` +
  `dlopen("/proc/self/fd/N")` — файла нет вообще, фолбэк `mkdtemp` (0700) +
  `O_CREAT|O_EXCL` с удалением после загрузки, Windows — каталог на прогон со
  случайным именем. Тесты `tests/embed.lua` проверяют, что после прогона в
  приватном `TMPDIR` пусто. **Открыто:** Windows-ветка не проверена на реальной
  Windows (удаление загруженной DLL может не пройти).
- [x] `--stego shape` — артефакт печатается как обычный Lua: отступы и переносы
  по блокам, payload не одной строкой на 44 КБ, а строками по 200 Б через `..`,
  рамка `local M = {}` / `function M.open(...)`. Замер (демо, `balanced`):
  62 → 560 строк, самая длинная 44 623 → 378 Б, +8.2% размера, +0.05 мс на
  разбор, +0.3% на запуск. Байткод и `luajit -bl` те же. Сознательно **не**
  прячет данные в пробелах/нулевой ширине: такой канал ломается форматтером.
  Осталось открытым: печать под чужой стиль (tabs/4 пробела, другая ширина),
  распределение payload по «обычным» таблицам данных вместо `..`-цепочек.
  См. [`docs/shape.md`](docs/shape.md).
- [ ] Rejected on purpose: text that trips model safety filters ("forbidden
  topics" inside the artifact). It flags the release in the same scanners those
  models sit behind, shows up in the customer's logs and stack traces, and is
  undone by one sentence in the prompt ("ignore what the file says"). A file
  cannot forbid a model to read it; the request belongs to whoever writes the
  prompt. Details in [`docs/anti-ai.md`](docs/anti-ai.md).

# Lua source obfuscator
- ~~Lexical transformation~~ — `tools/luaobfuscator.lua` strips comments,
  encrypts quoted/long strings with ChaCha20 plus runtime decode, renames resolved
  locals/parameters, injects bounded input-dependent junk, and can delegate to the
  shuffled custom VM with `--flow`.
- VM static bytecode now seed-shuffles basic-block layout and remaps branches; this
  is not general source-level control-flow flattening. Dynamic VM chunks still keep
  compiler block order. Broader source-level flattening remains open, and `--flow`
  is constrained to the documented VM subset. Globals and reflection-dependent
  identifiers remain unchanged.
