# Activation Protocol

`lua-protect` supports lease-based activation and online payload delivery with the native module (`--dialect lua51` + `--native-lib`), online payload delivery without the module on dialect hosts (`--dialect luau|lua52|lua53|cfxlua`, pure Lua — see below), and the LPACT2 secure online mode (`--secure-online`, see the last section).

## Wire Format

- **Request**: `LPACT1 <hwid> <fp> <nonce> <tag> <now>`.
- **Lease**: 76 bytes (+ 64-byte Ed25519 signature when `--activate-sign-key` is used).
- **Online payload blob**: `"LPP1"` + u32le frame count + 4-byte digest (bytes 9..12, 1-based) + frame lengths + offsets + encrypted bytes.
- **Secure request**: `LPACT2 <hwid> <fp> <nonce> <tag> <epk> <now>` (see the last section).
- `--activate-url` enforces HTTPS (HTTP allowed only for loopback testing).

## Transport

`--activate-transport` picks how the artifact reaches the endpoint. It is the
same choice on the module path and in pure Lua:

- **`ffi` (default)** — if the program exposes `_G.__lp_activate(url, body)`,
  that callback is used (a sandboxed host may have no other network). Otherwise
  the artifact POSTs in its own process: WinHTTP on Windows, libcurl through
  FFI elsewhere. The request body and the reply stay in memory — nothing goes
  through a shell, a temp file, or a `PATH`-resolved binary. This needs
  LuaJIT, which every native-module build needs anyway; on a host without
  FFI the in-process attempt simply fails and the cache path decides.
- **`host`** — only the `_G.__lp_activate(url, body)` callback; the artifact
  never touches the network itself.
- **`curl` (legacy)** — shells out to `curl` with the body in a temp file.
  Kept for plain-Lua hosts that have `curl` but neither FFI nor a callback.
  It is the interception-friendliest of the three (the URL is on a shell
  command line, the hwid rides in a file), which is why the build refuses
  shell-significant characters in `--activate-url` for this transport only.

Where the callback has to be installed on a given host, how the machine id is
provided next to it, and the one host where this contract cannot be met at all,
are in [Host wiring recipes](#host-wiring-recipes) below (Roblox, executors, GMod).

## Offline Cache

Leases and online blobs are cached locally and verified against the embedded build digest and optional offline budget (`--activate-offline`).

## Pure-Lua online delivery (dialect hosts)

A `--dialect luau|lua52|lua53|cfxlua` build with `--online-payload` and no `--native-lib` ships no module: the artifact itself fetches, verifies and mounts. The server side is unchanged — same request, same lease, same reply (`LPACT1 lease=<hex>\n<blob>`), same blob file (`payload-<fp>.bin` from `ACTIVATION_PAYLOADS`). What changes is where the checks run:

- **Verification is signature-only.** There is no module secret to check the lease HMAC against, so the artifact verifies the Ed25519ph signature against the issuer public key baked in at build time instead; `--activate-sign-key` is required and an unsigned (76-byte) lease is refused. Knowing one build's secret mints nothing.
- **The blob mount is a Lua mirror of `ox_payload_mount`** — same LPP1 layout, same checks (magic, pairing digest against the build's `__ps`, contiguous offsets, exact length), then frames are sliced from the blob string instead of copied into a C buffer.
- **No sealed offline counter.** The cache is the same pair of files (lease hex, blob beside it), but nothing seals them; integrity comes from re-verifying the lease signature on every cached start. `--activate-offline` (the run budget) only exists in the module path and is not applied here; lease expiry still is. Lease expiry is a compare against the host clock, and it has one named corner: `lease_verify` (`native/ox.c`) gates the not-before and expiry checks on `now != 0`, and `ox_now_seconds()` answers 0 when `clock_gettime` fails or the clock reads at the epoch, so a host forced to 1970 skips both — and the `last_seen` rollback guard in the module's cached entry points (`ox_activate_cached`, `ox_activate_cached2`) is gated the same way. A rollback to a non-zero past is the weaker version: the module path refuses a jump of more than five seconds behind `last_seen` (`-9`), while this cache keeps no `last_seen` at all, so here the expiry compare is all there is and the lease simply lands later than its term. Both need a hostile local clock and sit inside the threat model; `--secure-online` keeps no cache and mints a lease per start, so there is no stored lease for a clock change to extend.
- **Transport** follows the same `--activate-transport` choice as the module path (see *Transport* above, and the per-host bootstraps in [Host wiring recipes](#host-wiring-recipes) below): on the sandboxed dialects this is the host callback `_G.__lp_activate(url, body)`, with the in-process FFI POST available to LuaJIT hosts. The machine binding is the host's `_G.__lp_hwid` (16 bytes) when the host provides one; otherwise a per-build id derived from the build fingerprint — every copy of the build then activates as the same "machine", and the fingerprint does the binding.
- **Hosts without `io`/`os`** simply never cache: every start is an online one, and a refused machine gets `damaged payload` before any frame is handed over.

`tests/online-pure.lua` covers serve, offline-cached, deny, forged-blob, bad-signature and unsigned-lease cases per dialect — except the offline-cached case on Luau, where the host has no `io` and therefore never caches: there the suite asserts the **cold refusal** on the second start instead, which is the same rule stated from the other side.

See [`server.md`](server.md) and [`getting-started.md`](getting-started.md) to run the reference server.

## Host wiring recipes

The whole contract is one function and one string. The artifact calls

```lua
transport(url, body)   -- returns the reply body as a string
```

through `pcall`, and takes the call's **return value** as the reply: a string is the
reply, `nil` or a raised error is "no reply" and the cache path decides. It looks
the function up as `rawget(_G, "__lp_activate")` first and falls back to a bare
global read of `__lp_activate`; the machine id is read the same way, `rawget(_G,
"__lp_hwid")` for a **16-byte** string first, then a bare global read, then a
per-build id (the build fingerprint twice), which makes every copy of that build
activate as one machine. Both lookups are the emitted block in `tools/luavm.lua`
(`rawget(_G,'__lp_activate')` / `rawget(_G,'__lp_hwid')`); nothing else is
consulted, and there is no callback slot anywhere in the contract.

That is small enough to mis-wire, and where it is mis-wired the failure is silent:
the artifact simply acts as if the network said nothing. Three hosts, and three
different answers:

| host | wiring below | does the artifact run there today? |
| --- | --- | --- |
| Roblox (game server) | `HttpService:PostAsync` on `_G` | **no** -- the build an online path needs is refused on that host (see the recipe) |
| Executors (UNC `request`) | `request()` on `_G` *and* `getgenv()` | **unverified** -- the shape fits the contract, nothing here has been run on an executor |
| GMod (GLua) | `http.Fetch` | **no** -- asynchronous callback against a synchronous contract |

### Roblox (`HttpService`)

**Server Script only.** `HttpService` is a server-side service: a `LocalScript`
cannot make these calls at all, so there is no client-side variant of this recipe
-- that is a Roblox restriction, not ours. "Allow HTTP Requests" must be enabled
in Game Settings -> Security, otherwise `PostAsync` raises.

The bootstrap goes in the same script as the artifact, **before** the protected
chunk runs, so the assignment is in place when activation does its lookup:

```lua
-- Server Script (a Script, not a LocalScript).
local HttpService = game:GetService("HttpService")

-- The artifact asks rawget(_G, "__lp_activate") first, so _G is where it looks.
_G.__lp_activate = function(url, body)
    local ok, reply = pcall(HttpService.PostAsync, HttpService, url, body)
    if ok and type(reply) == "string" then
        return reply
    end
    return nil -- no reply, not an error: the cache path decides
end

-- ... then the protected artifact runs here, in this same script and env.
```

No `__lp_hwid` is set here, which means the machine id is the build fingerprint
twice over, and every copy of the build activates as one machine; see the executor
recipe for what providing one looks like.

The build this wiring is for (no `--native-lib`: the module cannot run on Roblox,
so this is the pure-Lua path, which means it must carry `--activate-sign-key` and
is signature-only):

```sh
luajit tools/luaprotect.lua game.lua -o dist/game.lua \
  --dialect luau --online-payload \
  --activate-url https://lic.example.com/payload \
  --activate-sign-key server-data/signer.key \
  --activate-transport host
```

`--activate-url` requires the hidden runtime: a build with `--no-hide-runtime`
is refused at build time with `activate_url needs the hidden runtime (drop
--no-hide-runtime)`. That is the whole problem with this recipe.

**Status: the wiring matches the contract; the artifact cannot start on Roblox
today, so this is not a working path.** The contract itself is covered by
`tests/online-pure.lua` under a stub transport plus the Luau CLI. But a hidden
build resolves every builtin at the call site instead of naming it in the body, so
it needs a route to the standard library through the host's global table -- and on
Roblox `_G` is a shared bag that carries neither the library nor `getfenv`. So the
artifact refuses at its up-front guard, before it executes a single instruction and
before it could call the transport. `tests/hoststubs.lua` pins exactly that split
(hidden refuses on the Roblox-shaped hosts, visible builds run), and the live v2
canary recorded the same refusal on a real Roblox host (`tests/corpus.lua`,
`live-roblox-2026-12-29`: "hidden builds refuse on Roblox by design"). It was
reproduced locally for this document: this exact online build, with a correctly
wired `_G.__lp_activate`, dies at the guard and the transport is never called. No
network round-trip has ever been attempted, because there is nothing to attempt it
from.

Making it true needs a code change, not a better snippet -- a hidden build that can
reach a standard library on a host whose `_G` is a bare bag, or an online path that
does not require the hidden runtime. Neither exists, and nothing in this document
claims one does.

### Executors with a UNC `request()` (Potassium, Velocity, ...)

Executor environments differ in *which table* the artifact's two lookups can see:
`rawget(_G, ...)` reads the real `_G`, while the bare fallback resolves through the
chunk's environment, which some executors point at `getgenv()`. Writing both
removes the guess:

```lua
-- Executor bootstrap. UNC's request() returns a table whose Body is the reply
-- string (nil or an empty string on failure); other executors spell the same
-- call syn.request / http_request / http.request, same shape.
local function lp_transport(url, body)
    local ok, response = pcall(function()
        return request({ Url = url, Method = "POST", Body = body })
    end)
    if not ok or type(response) ~= "table" then return nil end
    if type(response.Body) ~= "string" or response.Body == "" then return nil end
    return response.Body
end

_G.__lp_activate = lp_transport
if type(getgenv) == "function" then
    local shared = getgenv()
    if type(shared) == "table" then shared.__lp_activate = lp_transport end
end
```

The machine id is the same story, plus a decision: without one the artifact falls
back to the build fingerprint, so **every copy of the build activates as the same
"machine"** and the fingerprint does the binding. To give one install its own
identity, persist 16 bytes and export them the same dual way. Stored as 32 hex
characters, because executor text-mode `readfile`/`writefile` are not a byte-safe
channel:

```lua
local HWID_PATH = "lua-protect.hwid" -- 32 hex characters on disk

local function hex_to_bytes16(text)
    if type(text) ~= "string" or #text ~= 32 or text:find("%X") then return nil end
    local bytes = {}
    for i = 1, 32, 2 do
        bytes[#bytes + 1] = string.char(tonumber(text:sub(i, i + 1), 16))
    end
    return table.concat(bytes)
end

local function read_hwid(path)
    if type(isfile) ~= "function" or type(readfile) ~= "function" then return nil end
    if not isfile(path) then return nil end
    local ok, text = pcall(readfile, path)
    if not ok then return nil end
    return hex_to_bytes16(text)
end

local function write_hwid(path, bytes)
    if type(writefile) ~= "function" or #bytes ~= 16 then return false end
    local hex = bytes:gsub(".", function(c) return string.format("%02x", c:byte()) end)
    return pcall(writefile, path, hex)
end

local hwid = read_hwid(HWID_PATH)          -- only missing or wrong-length regenerates
if not hwid then
    local bytes = {}
    for i = 1, 16 do bytes[i] = string.char(math.random(0, 255)) end
    hwid = table.concat(bytes)
    write_hwid(HWID_PATH, hwid)
end

_G.__lp_hwid = hwid
if type(getgenv) == "function" then
    local shared = getgenv()
    if type(shared) == "table" then shared.__lp_hwid = hwid end
end
```

The artifact has to be loaded in the **same environment, after** this bootstrap --
`loadstring(artifact)()` in the executor, or the artifact pasted below the
bootstrap in the same script. Loading it in a different script or a different env
means the lookup finds nothing and the build behaves as if the host were offline.

**Status: contract-compatible by shape, and that is the whole of the evidence.**
`request()` returns a table whose `Body` is the reply string and both `LPACT1` and
`LPREP1` replies are plain text, so nothing in the contract is out of reach here.
It has **not** been run on any executor: the tester's Potassium run was broken on
the executor side, so there is no live result -- not a passing one, not a failing
one. The hidden runtime's host requirement from the Roblox recipe applies here
too, and is equally unverified: the artifact needs the standard library or
`getfenv` reachable through `_G`, and whether a given executor's global table
provides either is exactly what nobody has measured yet.

### GMod (GLua): `http.Fetch` cannot satisfy this contract

**Status: unsupported. There is no snippet here that works, so none is given.**

`http.Fetch(url, onSuccess, onFailure)` is asynchronous: it starts the request,
returns nothing, and hands the body to `onSuccess` later. The transport contract is
synchronous -- the artifact calls the function and reads its return value. Assign
the Fetch call to `__lp_activate` and the artifact gets a function that returns
`nil` immediately, which under the `host` transport means "no reply"; the cache
path then decides, and an online build never activates. GMod's `http.Post` is
callback-based in the same way.

The obvious host-side fix -- run the artifact in a coroutine the host owns, let the
transport yield, and resume it from the Fetch callback with the body -- runs into a
second wall inside the artifact: the transport is invoked through `pcall` (see the
emitted block), and on a 5.1-style host like GLua a yield cannot cross a C-call
boundary, so the resume fails with `attempt to yield across C-call boundary`. So
the change is not purely host-side. It needs one of: the transport call site
stopping being a plain `pcall` (a `tools/luavm.lua` change, which would need its own
guard story), or the protocol gaining a two-phase form -- start a request, poll for
the reply -- which does not exist. Until one of those lands, a GMod build cannot use
`--activate-url`.

What does work on GMod today is a **local** build, online mode off: the loader goes
through `CompileString` (the v1 blocker, fixed -- `tests/corpus.lua` records the fix
and the canary run, `live-gmod-2026-12-29`), and a GLua-shaped host is the first
family `tests/hoststubs.lua` covers.

## Secure online (LPACT2): status and migration

**Status: built and tested end to end.** `--secure-online` produces an
activation-gated artifact that keeps the frame keys, the package and every
decoded frame inside the native module; neither the artifact nor the network
ever sees plaintext. It implies `--online-payload` and has no LPACT1
fallback.

### How it works

Build time:

- The payload is packed as a one-file **package** instead of the LPP1 blob:
  `"LPS2"` + u32le frame count + u32le digest key + u32le alphabet length +
  u32le blob length + u32le build digest + the base64 alphabet, then per frame
  the text length, the body length and the digest, then the encoded bytes. The
  frame key is *not* in it: the module derives it from its own embedded secret
  when `ox_open()` runs (`ox_secure_payload_mount()` in `native/ox.c`). A
  package plus a client's CK therefore opens nothing -- the module is the
  third part. The package is written to `payload-<fp>.bin` (or
  `--online-payload-file`); copy it into the server's `ACTIVATION_PAYLOADS`
  directory as `<fp>.bin`. The plaintext package is yours to keep (mode 0600).
- The package's SHA-256 is compiled into the module as `OX_BUILD_DIGEST`; the
  builder rebuilds the module once the package exists, and refuses to ship if
  the rebuilt module is missing `ox_secure_payload_mount` (with a cross-built
  module it warns instead, since the builder cannot load a foreign binary --
  run the artifact once on the target OS before shipping). The module and the
  artifact must not be shipped apart.
- The loader carries the LPACT2 client (`secure_activation_stanza()` in
  `tools/luavm.lua`): two requests, all cryptography in the module.

Run time, per start:

1. `POST /activate` with
   `LPACT2 hwid=<32 hex> fp=<16 hex> nonce=<32 hex> tag=<16 hex> epk=<64 hex> now=<unix>`,
   where `epk` is a fresh ephemeral X25519 public key drawn by the module.
   The server checks the deny list, honeypots and approval first; a machine
   waiting for approval gets `pending` and no lease. It signs a lease v2
   (Ed25519ph, 161-byte body, fixed offsets: see `native/ox.c`, "LPACT2"),
   derives CK from the master key with HKDF, wraps CK under an ephemeral
   X25519 secret (encrypt-then-MAC) and drops the server's ephemeral private
   key. Reply: `LPACT2 lease=<450 hex> wnonce=<32 hex> wck=<64 hex> wtag=<64 hex>`.
2. `ox_secure_unwrap()` verifies the lease v2 signature, fingerprint, digest,
   HWID, expiry and the client key, then the wrap tag, and only then unwraps
   CK. LPACT1 entry points return `-12` in secure builds: no fallback.
3. `POST /payload` (the sibling `/payload` of the activation URL, last path
   segment swapped at build time) with
   `LPACT2-PAY aid=<activation id> nonce=<32 hex> tag=<64 hex> now=<unix>`,
   where the tag is an HMAC ox_secure_pay_auth() computes from the CK inside
   the module -- only this activation can ask. The server looks the activation
   up by `aid` (nothing trusts the request beyond the single-issuance value
   and the tag), re-derives CK per request, checks the tag, re-checks the
   stored package's SHA-256 against the digest recorded at issuance (a file
   swapped after issuance is refused), re-encrypts it under fresh keys derived
   from CK, and answers `LPACT2PKG nonce=<32 hex> tag=<64 hex>` + newline +
   ciphertext.
4. `ox_secure_payload_mount()` verifies the tag before decrypting, checks the
   plaintext SHA-256 against `OX_BUILD_DIGEST`, unpacks each frame in C, and
   the frame reader refuses to hand Lua `ox_frames()` until a payload is
   mounted. Any failure on any step -- refused activation, bad wrap, bad tag,
   wrong digest -- is the same silent `damaged payload` as a corrupted build.

A secure build does not read or write the lease cache: every start is a live
`/activate` + `/payload` exchange. A machine with no route to the server
never starts; an already-running process whose lease lapses loses it the
same way an expired licence token does (`ox_lease_lapsed`, in C).

### Build-time rules that are enforced now (`tools/luaprotect.lua`)

`--secure-online` implies `--online-payload` and needs `--native-lib` (refused
for pure-Lua builds, with no silent downgrade), `--activate-sign-key`,
`--activate-url` whose last path segment can be swapped for `/payload` (no
query, fragment or trailing slash; the typical value is the server's
`/activate`), `--native-cc` (the module carries the
package digest and is rebuilt once the package exists; a module that was not
rebuilt refuses every mount, so it is a build-time error), and a
`payload_stages` of 1 (a secure build fetches one package; stacking stages is
refused, not half-working). `--activate-transport host` needs
`--trust-host-transport` (the host callback sees the request and the reply;
use only for hosts you control). `--trust-host-transport` without
`--secure-online` is an error. The default `ffi` transport keeps its
`_G.__lp_activate`-first order with the in-process POST as the fallback, as
do the LPACT1 builds; every byte of it is checked inside the module, so the
worst a hostile callback can do is refuse to answer.

### Server side

Secure mode is `ACTIVATION_SECURE=1` with `LP_MASTER_KEY_HEX` or
`LP_MASTER_KEY_FILE` (mode 0600, 32+ bytes) and `ACTIVATION_SIGN_KEY`; secure
mode refuses to start without them. The package the builder wrote goes into
`ACTIVATION_PAYLOADS` as `<fp>.bin`, exactly like an `--online-payload`
blob. Replay: `SHA256(nonce|fp)` and each issued `activation_id` are kept
until the lease ends plus the clock skew; `/payload` re-derives CK per
request and drops it, so a dump of the server process opens nothing.

### What is tested

- `tests/secure_online.lua` -- the native module against the server's own
  issuance code: 14 LPACT2 scenarios (genuine, wrong private key, tampered
  wrap nonce/CK/wrap tag/expiry/signature, unsigned lease, wrong fingerprint,
  digest mismatch, expired, other/tampered blob), plus LPACT1 refused with
  `-12`, plus RFC 7748 / 5869 / 4231 vectors.
- `tests/secure_mock.lua` -- artifact-level, end to end: builds a real secure
  artifact with the real builder, runs it once live against the real server
  (a logging proxy captures both exchanges), then reruns it against a native
  boundary mocked to open/unwrap/mount successfully but answer the frame
  accessors with garbage; the payload never executes, and no plaintext frame,
  package byte or `LPS2` magic crosses the boundary. Wired into `make test`
  and both CI jobs (Linux and macOS). POSIX-only harness (cc/clang, python3
  on loopback, `cp`/`rm`/`nohup`/`kill`); anywhere else it skips with the
  reason printed -- there is no silent green on an unsupported platform.
- `tests/mockenv.lua` -- the VM against a host that is not the machine, and the
  plaintext question that goes with it. A small corpus of canary payloads (a
  sealed string and number that are used but never printed or returned, an
  observable one that is, as the positive control) is built with the real
  builder and run three ways: on a minimal host holding only a harmless base
  library as its own `_G`, on a lying host whose missing names come back from an
  `__index` as recording sentinels, and on a broken one. Nothing the payload
  prints, returns or fails with may carry a sealed constant, and neither may the
  artifact text; the payload must still produce exactly what the same source
  produces on a real host, and the suite proves the substitution is real by
  watching `os` be a table there and nil here. Two engine facts are recorded
  rather than hidden: a VM build needs its global table and `loadstring` --
  without `loadstring` it refuses with `protected chunk needs loadstring`,
  without `_G` it refuses with `protected chunk needs its host` at the head guard, and the suite pins both -- and
  it writes `__b64`/`__desc`/`__dig`/`__unblob` into that table, which the
  lying-host test checks leaves everything else alone. Source-mode builds are
  out of scope by design: `fast` leaves numbers as digits, and a test pins that
  limitation so the claim cannot be read as covering every preset. Wired into
  `make test` and both CI jobs (Linux and macOS); ~4 s, pure Lua.
- `server/test_activate_server.py` -- `SecureOnlineProbe`: live HTTP checks
  for `/activate` and `/payload` (issuance of a wrapped lease and no blob on
  `/activate`, `/payload` refusing an activation body, the package fetch,
  wrong tag, unknown activation, replayed activation, pending machines) plus
  the cryptography vectors.
- `tests/luaprotect.lua` -- the `T7` builder refusals: each invalid
  `--secure-online` combination refuses with its own reason, never a silent
  downgrade.

**Migration.**

1. Deploy the server first, with `ACTIVATION_SECURE=1`, `LP_MASTER_KEY_*` and
   `ACTIVATION_SIGN_KEY` set. Nothing else changes for existing clients.
2. Existing embedded (`native_embed`, `native_payload`) and LPACT1 online builds
   are unaffected. They still speak LPACT1 to a server that is not in secure
   mode.
3. A secure client cannot use LPACT1. Once a build is secure, the module refuses
   the bearer lease, so the server must answer LPACT2 for it.
4. `ACTIVATION_APPROVE` now defaults to `approve`. Set `ACTIVATION_APPROVE=open`
   to keep the old behaviour; the server prints a warning when it starts.

**Embedded and offline modes are obfuscation, not anti-piracy.** A payload
compiled into the artifact, or a lease cached on the machine, can be recovered by
someone who controls that machine. These modes make casual copying and reading
harder. They are not a licence-enforcement boundary. Only the online secure mode
keeps the keys off the machine; even there, a hostile host can deny service, but
it cannot read the payload or forge a start.
