# Activation Server

Built-in reference server (`tools/server.lua` and `server/activate_server.py`) for issuing signed leases and serving online payloads.
Standard library Python 3.10+, no dependencies.

## Quick Start

On a Linux box the whole setup is one interactive script -- it asks for the
hostname/IP, ports, lease length and approval mode, then creates the keys
and config (through `tools/server.lua`), installs Caddy with a TLS
certificate in front, writes the systemd unit and verifies both health
endpoints:

```sh
sudo sh server/setup.sh
```

It prints the finished `--activate-url` and the matching build command.
Before installing or writing anything it inventories the ports it needs
(80 for Caddy's redirects/ACME, the outside HTTPS port, the backend
port), names whoever already listens there, refuses to step on a
non-Caddy process on :80, and suggests the next free port elsewhere.
The manual way below does the same steps by hand and is unchanged:

```sh
make server-init     # creates keys and server-data/config.env
make server-doctor   # validates configuration and prints fixes
make server-run      # starts the server (foreground; Ctrl-C stops)
make server-status   # queries health and admin summary
```

`init` creates `server-data/` with `secret.key`, `signer.key`, `config.env`,
`revoked.txt` and an admin token. Every knob lives in `config.env`
(`ACTIVATION_HOST`, `ACTIVATION_PORT`, `ACTIVATION_DAYS`, `ACTIVATION_APPROVE`,
`ACTIVATION_ADMIN_PORT`, ...) -- edit it and restart the server.

Defaults worth knowing before you go to production:

- The backend port (8080 from `init`) speaks **plain HTTP** and binds
  `0.0.0.0` unless you change `ACTIVATION_HOST`. Put it on loopback behind
  a TLS terminator (the setup script's Caddy, or your nginx): the lease is
  a bearer token, and the builder refuses non-loopback `http://` URLs.
- The admin API (default port 8081) is loopback-only by design and wants
  the bearer token from `config.env`; it is never reachable from outside.

## Building against this server

Three things must line up, or every lease is refused:

1. **Same secret.** `server-data/secret.key` is the same 32 bytes the
   native module was built with (`--native-secret` at build time). Copy
   the file between machines; do not let two tools generate two secrets.
2. **Same signer.** Pass this server's `signer.key` as
   `--activate-sign-key` when building, so leases come back Ed25519-signed
   and a leaked module secret alone cannot mint new ones.
3. **Rebuilt module.** `--activate-url` needs `--native-cc` (your module
   rebuild command): the gate is compiled into the module, so a module
   built before the URL existed does not have it.

A bare IP address is not enough for the public URL: Caddy serves IP
addresses with its own internal CA certificate (`issuer: local` in its
journal), which clients refuse -- the first lease request fails TLS
verification even though Caddy looks healthy. Point a real domain at the
server, or use a wildcard-DNS name such as `1.2.3.4.nip.io` (the setup
script offers it automatically when the host answer is an IP literal).
The first Let's Encrypt issuance for a new name validates over inbound
port 80, so that port must reach Caddy from the internet -- the setup
script opens it in ufw; provider firewalls are yours to open.

On Linux/macOS/Windows (Git Bash), `sh tools/protect.sh app.lua` (or
`make protect`) runs exactly the steps below for you -- secret alignment,
module rebuild, artifact build -- asking only for the script, URL and
preset. The module normally ships beside the output as a second file;
with `--embed` (the default on Windows) it is packed into the single
output file instead. By hand:

```sh
luajit tools/luaprotect.lua app.lua -o dist/app.lua --preset max \
  --native-lib native/libox.so --native-secret native/secret.key \
  --native-cc "make native-force" \
  --activate-url https://lic.example.com/activate \
  --activate-sign-key server-data/signer.key
```

No transport flag needed: the artifact POSTs in-process (WinHTTP on
Windows, libcurl elsewhere; a host `_G.__lp_activate` callback, when the
program provides one, is tried first). First run writes the lease cache
beside the user profile; later starts work offline until the lease (and
`--activate-grace`, if set) runs out. See
[`getting-started.md`](getting-started.md) step 5 for the Windows/cross
variant and [`activation.md`](activation.md) for transports.

## Day to day

```sh
luajit tools/server.lua status            # health + machines + summary
luajit tools/server.lua approve --hwid HEX  # let a waiting machine activate (approve mode)
luajit tools/server.lua approve --hwid HEX --days 30  # ...for 30 days only (a subscription)
luajit tools/server.lua deny --hwid HEX     # refuse a machine for good
luajit tools/server.lua revoke --fp HEX     # pull every lease of a build
luajit tools/server.lua unrevoke --fp HEX   # hand a revoked build its leases back
```

**Subscriptions.** `approve --days N` grants the machine N days instead of
forever. The end is stored on the server, every lease minted for that machine
is capped at the end (asking again just before it lapses does not buy a fresh
full-length lease), and the first start after the end answers
`error=expired`. Renew by running the same approve again: renewing early
stacks onto the current end, renewing late starts from today. A plain
`approve` (no `--days`) is the old forever grant and clears a timed one.
`status` lists subscriptions and the machines already past their end. Note the
offline limit: a lease already cached on the customer's machine stays usable
until it expires (plus the build's `--activate-grace`, if any) -- the
subscription end is enforced when the artifact next talks to the server.

On Windows, `server\start-windows.bat` runs the same server and
`server\smoke.ps1` verifies it signs leases with the expected key.

## Rolling back

`sudo sh server/uninstall.sh` undoes `setup.sh`: it stops and removes the
`lua-protect-activate` service, deletes only our marked block from the
Caddyfile (backed up first, Caddy restarted after), removes that host's
certificates from Caddy's storage and closes its firewall port. It is
idempotent -- re-running reports what is already gone.

`server-data/` is **kept** by default, deliberately: it holds the keys every
already-built artifact activates against, and a domain move does not need it
gone -- re-running `setup.sh` on the new domain patches the same data dir.
Two flags widen the cleanup, each behind its own confirmation:

- `--purge-data` deletes `server-data/` entirely. Existing builds and
  subscriptions stop working; there is no undo.
- `--purge-caddy` also removes the Caddy package, `/etc/caddy`, Caddy's
  whole certificate storage, the apt repository `setup.sh` added and the
  port-80 rule. It refuses while the Caddyfile still serves other sites.

`--yes` skips the confirmations; the flags still scope what is removed.

## Deep reference

[`../server/README.md`](../server/README.md) covers Docker, the systemd
unit by hand, nginx/Caddy examples, every `ACTIVATION_*` knob, the machine
quota, approvals and revocation. The wire format is in
[`activation.md`](activation.md).
