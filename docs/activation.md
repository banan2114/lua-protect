# Activation Protocol

`lua-protect` supports lease-based activation and online payload delivery with the native module (`--dialect lua51` + `--native-lib`), and online payload delivery without the module on dialect hosts (`--dialect luau|lua52|lua53|cfxlua`, pure Lua — see below).

## Wire Format

- **Request**: `LPACT1 <hwid> <fp> <nonce> <tag> <now>`.
- **Lease**: 76 bytes (+ 64-byte Ed25519 signature when `--activate-sign-key` is used).
- **Online payload blob**: `"LPP1"` + u32le frame count + 4-byte digest (bytes 9..12, 1-based) + frame lengths + offsets + encrypted bytes.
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

## Offline Cache

Leases and online blobs are cached locally and verified against the embedded build digest and optional offline budget (`--activate-offline`).

## Pure-Lua online delivery (dialect hosts)

A `--dialect luau|lua52|lua53|cfxlua` build with `--online-payload` and no `--native-lib` ships no module: the artifact itself fetches, verifies and mounts. The server side is unchanged — same request, same lease, same reply (`LPACT1 lease=<hex>\n<blob>`), same blob file (`payload-<fp>.bin` from `ACTIVATION_PAYLOADS`). What changes is where the checks run:

- **Verification is signature-only.** There is no module secret to check the lease HMAC against, so the artifact verifies the Ed25519ph signature against the issuer public key baked in at build time instead; `--activate-sign-key` is required and an unsigned (76-byte) lease is refused. Knowing one build's secret mints nothing.
- **The blob mount is a Lua mirror of `ox_payload_mount`** — same LPP1 layout, same checks (magic, pairing digest against the build's `__ps`, contiguous offsets, exact length), then frames are sliced from the blob string instead of copied into a C buffer.
- **No sealed offline counter.** The cache is the same pair of files (lease hex, blob beside it), but nothing seals them; integrity comes from re-verifying the lease signature on every cached start. `--activate-offline` (the run budget) only exists in the module path and is not applied here; lease expiry still is.
- **Transport** follows the same `--activate-transport` choice as the module path (see *Transport* above): on the sandboxed dialects this is the host callback `_G.__lp_activate(url, body)`, with the in-process FFI POST available to LuaJIT hosts. The machine binding is the host's `_G.__lp_hwid` (16 bytes) when the host provides one; otherwise a per-build id derived from the build fingerprint — every copy of the build then activates as the same "machine", and the fingerprint does the binding.
- **Hosts without `io`/`os`** simply never cache: every start is an online one, and a refused machine gets `damaged payload` before any frame is handed over.

`tests/online-pure.lua` covers serve, offline-cached, deny, forged-blob, bad-signature and unsigned-lease cases per dialect.

See [`server.md`](server.md) and [`getting-started.md`](getting-started.md) to run the reference server.
