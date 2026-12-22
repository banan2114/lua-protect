# Activation Protocol

`lua-protect` supports lease-based activation and online payload delivery with the native module (`--dialect lua51` + `--native-lib`).

## Wire Format

- **Request**: `LPACT1 <hwid> <fp> <nonce> <tag> <now>`.
- **Lease**: 76 bytes (+ 64-byte Ed25519 signature when `--activate-sign-key` is used).
- **Online payload blob**: `"LPP1"` + u32le frame count + 4-byte digest (bytes 9..12, 1-based) + frame lengths + offsets + encrypted bytes.
- `--activate-url` enforces HTTPS (HTTP allowed only for loopback testing).

## Offline Cache

Leases and online blobs are cached locally and verified against the embedded build digest and optional offline budget (`--activate-offline`).

See [`server.md`](server.md) and [`getting-started.md`](getting-started.md) to run the reference server.
