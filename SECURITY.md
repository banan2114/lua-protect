# Security Policy

`lua-protect` raises the cost of reverse-engineering Lua code, so "broken" covers both crashes and unintended bypasses.

## What counts as a vulnerability

- A protection bypass that is not a documented limit: e.g., an artifact executes a tampered payload, a check can be disabled with a single documented line, or a key is recoverable from an artifact in a mode where the key must stay inside the native module.
- False positives: `libs.*` or a guard falsely accuses a clean process of debugging.
- Crashes or hangs in the host caused by the library, including Windows paths.
- Leakage of keys, `secret.key`, or HWID outside the process (dumps, temp files, logs, command-line arguments).
- Builder bugs that execute or corrupt untrusted input: template injection, parser out-of-bounds, RCE via `--native-lib` or `--activate-url`.

## What is NOT a vulnerability

As documented in `README.md` and `docs/audit.md`:

- Payload encryption is not a cryptographic boundary: in pure-Lua builds the key travels with the artifact, and a hostile host can run the decoder itself.
- `libs.*` targets Windows x64; returning `unsupported platform` on other OSes is expected behavior.
- An artifact can still be analyzed by a human with a debugger. The goal is to protect time and enable attribution, not to make code mathematically unreadable.

## What is not a security report

A build that did not run on a particular engine, interpreter version or executor
is a compatibility question: use the *Compatibility / host report* template, and
check [`docs/support.md`](docs/support.md) for what is already known about that
host. The same goes for a feature that does not exist yet.

A guard that fires on a **clean** process is different — that is a false positive
and belongs here.

## Reporting a vulnerability

Report privately via **Security → Advisories → Report a vulnerability** in this repository. Do not open a public issue before receiving a reply.

Helpful details to include:

- Version (`luaprotect --version` or commit), OS, and LuaJIT version;
- Build flags and `--seed` if you built the artifact; do **not** send third-party code you are trying to unpack;
- A minimal script reproducing the issue, plus expected vs actual behavior.

Expect a response within a week. The `main` branch is actively maintained; behavioral security fixes receive an advisory and patch release.
