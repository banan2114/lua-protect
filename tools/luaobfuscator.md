# Lua obfuscator for LuaJIT

`tools/luaobfuscator.lua` is a token-aware source transformer. It strips comments
and redundant whitespace while keeping token boundaries intact. Its CLI enables
scope-aware local/parameter renaming, per-literal ChaCha20 string encryption,
and input-dependent arithmetic/control-flow junk by default. For a complete
release build (VM + fallback + validation) use `tools/luaprotect.lua` instead.

```sh
luajit tools/luaobfuscator.lua input.lua -o output.lua \
  --seed 12345 --junk 12 --flow
```

Options:

- `--seed N` makes generated key material, nonces, junk, and VM opcode mapping
  reproducible. The deterministic key also incorporates the generated source,
  but a fixed seed is still not a secret. Without it, encryption gets a fresh
  256-bit key and per-literal nonces from the OS CSPRNG.
- `--junk N` inserts `N` decoy blocks (`0`–`100`; default `8`). They run a small
  local state machine whose branch path depends on the chunk's first argument;
  generated values never escape the junk scope. These blocks land in the
  *wrapper*, next to the payload — see `--dirt` for junk that gets compiled in.
- `--dirt off|light|heavy` (VM/`--flow` mode only) injects junk into the program
  itself, before it is compiled, so it becomes instructions in the payload
  rather than text a reader can throw away without looking. Two things go in:
  small numeric helpers, chained so none of them is an unreferenced function,
  and entanglement — a share of the integer literals becomes `(L + __z)`, where
  `__z` is `a(k) - b(k)` for two helpers that compute the same value by
  different routes. `__z` is zero, so behaviour is unchanged, but the reader has
  to run or prove both helpers before knowing that, and deleting either one
  turns a number into a call to `nil`. Each pair is executed at build time and
  dropped if the two routes ever disagree, so entanglement cannot change
  behaviour. Cost on the demo app: +5.7% artifact for `light` (one pair, two
  helpers, eight sites), +12.8% for `heavy` (three pairs, four helpers,
  twenty-four sites). Default is `light` whenever the VM runs; `off` keeps the
  old output byte for byte.
- `--no-rename-locals` disables lexical renaming (enabled by default in the CLI).
  The renamer resolves local declarations, parameters, loop variables, shadowing,
  and upvalue references; it leaves globals, labels, table keys, field names, and
  implicit `self` in colon-method declarations unchanged. Debug APIs such as
  `debug.getlocal` report renamed identifiers.
  `--flow` already removes source-level locals into VM slots, so this pass is
  skipped there.
- `--no-encrypt-strings` disables encryption. By default, both quoted and
  long-bracket string literals are encrypted with ChaCha20 and a per-literal
  nonce.
- `--string-mode lazy|inline|cache` (default `lazy`). `lazy` decrypts each
  literal on first use and memoizes it: no startup pass over every string and
  almost no overhead after the first use. `inline` decrypts at every use site
  and keeps no plaintext cache at all — the strongest static resistance, but
  costly in string-heavy loops. `cache` decrypts every literal at startup and
  keeps the plaintext cache (old behavior; fastest, largest exposure window).
  The library-level option is `string_mode`. In `--flow` builds, literals
  larger than `max_encrypt_bytes` (default 4096) stay unencrypted; they are
  generic runtime payload such as the embedded compiler, and escaping them
  costs four bytes per input byte.
- Generated helper identifiers are random per build and carry no fixed prefix
  (`__obf_*` used to be a free signature). Fixed-seed builds are reproducible;
  unseeded ones use fresh names, key and nonces.
- `--flow` compiles the source to the custom bytecode VM instead of leaving it as
  ordinary Lua source. Opcode IDs are seed-shuffled, static basic blocks are
  reordered per proto with branch targets remapped, and control flow runs through
  the VM dispatcher. `--no-shuffle-blocks` disables basic-block reordering. This
  mode accepts only the documented VM subset in [`luavm/README.md`](luavm/README.md);
  unsupported syntax is rejected with a location rather than silently passed
  through. VM local/upvalue names are stripped by default; use `--debug-symbols`
  only when debug name reporting is needed.
- Safe integer literals are rewritten to seed-dependent equivalent arithmetic
  expressions by default; `--no-mangle-numbers` disables this pass. This is a
  syntax-level mask, not a rewrite of arbitrary expressions or a security boundary.
- `--no-dynamic-compiler` (with `--flow`) omits the embedded dynamic compiler and
  VM loader assembler. Direct VM-global calls to `load`, `loadstring`, and
  `loadfile` then return `nil, "dynamic compilation disabled"`; access to host
  loaders through `_G`/`rawget` is not virtualized. Dynamic compilation is enabled
  by default.
- `--max-steps N` passes an instruction budget to the VM and is meaningful only
  with `--flow`.

Without `--flow`, the minifier accepts LuaJIT source tokens, including its
bitwise operators. The optional renamer only changes statically resolved locals;
globals and dynamically accessed names are preserved. If the renamer encounters
syntax it cannot safely parse, it stops with a location; use
`--no-rename-locals` for source that needs only token-aware minification.

## Security limits

The string cipher avoids readable plaintext literals in the static output, but
the decoder and key are part of that output. An analyst who controls the client
can extract the key, reimplement the decoder, hook `string.char`, or dump
decrypted strings at runtime. `inline` mode removes the single-startup-cache
shortcut and raises the cost; it does not make strings secret. ChaCha20 here is
not authenticated encryption, so tampering with the ciphertext is not detected.
Deterministic `--seed` mode also reproduces the key and nonces. This is
obfuscation, not secret storage, cryptographic protection of a client-side
secret, or a sandbox. Junk blocks add analysis noise only; they are not a
security boundary.

Tests:

```sh
luajit tests/luaobfuscator.lua
```
