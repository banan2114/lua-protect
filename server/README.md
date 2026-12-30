# Activation backend

> Quickstart (one config file, no env assembly): [`docs/server.md`](../docs/server.md) — `luajit tools/server.lua init`, `doctor`, `run`. This file is the deep reference behind it.


A small HTTP service that issues leases for `--activate-url`. Standard library
Python 3.10+, no dependencies, one file.

```
POST /activate   body: LPACT1 hwid=… fp=… nonce=… tag=… now=…
                 reply: LPACT1 lease=<152 hex, 280 with a signer key>  (200)
                 or:    LPACT1 error=<reason>       (403)
POST /payload    the same request and the same checks (it is how a launcher
                 build gets its blob); reply: the lease line, a newline, then
                 the blob -- or error=unavailable (403) when this server holds
                 no blob for that build
GET  /health     "ok"
```

Anything else answers `404`; both POST routes are rate-limited (`429`) before
they parse anything. With `ACTIVATION_SECURE=1` both POST routes take
the LPACT2 form instead (`LPACT2 …` on `/activate`, `LPACT2-PAY …` on
`/payload`, answered `LPACT2PKG nonce=… tag=…` plus the package); the
secure-mode section of `docs/activation.md` has the exchange.

The wire format is the one in [`docs/activation.md`](../docs/activation.md) and
the lease is byte-for-byte what `ox_activate()` verifies in the native module.
`tools/activate.lua` stays the reference for the format; this service adds the
four things it does not do: a machine quota, replay defence that survives a
restart, a clock of its own, and a secret that lives outside the repo.

## Run it with Docker

```sh
# The same 32 bytes the module was built with (native/secret.key).
cp native/secret.key server/secret.key
# The container runs as uid 10001: chmod 600 alone locks it out.
chown 10001:10001 server/secret.key
chmod 600 server/secret.key

docker compose -f server/docker-compose.yml up -d --build
curl -s http://127.0.0.1:8080/health      # ok
```

`store.json` is created on the first request; there is nothing to prepare. The
file lives in the `activate-data` volume, not in `server/`, so do not look for
it on the host. `chown 10001` matters: without it the container restarts with
`cannot read ACTIVATION_SECRET …: Permission denied`, because `chmod 600`
closes the file for the uid inside the container as well.

**8080 is nginx's on most boxes.** If something already listens there, the
service does not take the port over -- pick another one on the host side only:

```sh
echo 'ACTIVATION_BIND_PORT=8081' > server/.env   # compose reads it
docker compose -f server/docker-compose.yml up -d
curl -s http://127.0.0.1:8081/health
```

The container keeps listening on 8080 internally; only the host port moves. A
port that is already taken is reported at once
(`activate: cannot listen on …: Address already in use`) with that same hint,
not as a traceback.

The service is bound to `127.0.0.1` on the host on purpose: **put a TLS
terminator in front** (nginx, Caddy, a cloud load balancer). The contract is
plain HTTP and the lease is a bearer token.

## Run it without Docker

```sh
ACTIVATION_SECRET=native/secret.key \
ACTIVATION_STORE=/var/lib/licence/store.json \
ACTIVATION_HOST=127.0.0.1 ACTIVATION_PORT=18080 \
python3 server/activate_server.py
```

`ACTIVATION_HOST` defaults to `0.0.0.0` (the container case). For a service
behind nginx on the same host, bind `127.0.0.1` and let nginx proxy to the port
you chose; the port does not have to be 8080 and usually should not be.

### Behind nginx on the same host

nginx most likely owns 8080 already, so do not fight it: bind the service to a
private port and proxy the public path to it. This is also where TLS belongs.

```nginx
# /etc/nginx/sites-enabled/licence
location = /activate {
    proxy_pass http://127.0.0.1:18080;
    proxy_set_header X-Real-IP $remote_addr;
    client_max_body_size 8k;          # a request is one short line
    limit_except POST { deny all; }
}

location = /health {
    proxy_pass http://127.0.0.1:18080;
    access_log off;
}
```

with the service started as

```sh
ACTIVATION_HOST=127.0.0.1 ACTIVATION_PORT=18080 \
ACTIVATION_SECRET=/etc/lua-protect/secret.key \
ACTIVATION_STORE=/var/lib/licence/store.json \
python3 server/activate_server.py
```

and the artifact built with `--activate-url "https://lic.example.com/activate"`.
The path is `/activate` exactly; `/health` is for the proxy or a monitor, not for
the module.

### Keep it running: systemd

A shell started over ssh dies with the session. On a normal Linux box the unit
below keeps the service up, restarts it after a crash, and puts the secret and
the store where a non-root user can read only what it needs:

```ini
# /etc/systemd/system/lua-protect-activate.service
[Unit]
Description=lua-protect activation backend
After=network-online.target

[Service]
Type=simple
User=lua-protect
Group=lua-protect
Environment=ACTIVATION_HOST=127.0.0.1
Environment=ACTIVATION_PORT=18080
Environment=ACTIVATION_SECRET=/etc/lua-protect/secret.key
Environment=ACTIVATION_STORE=/var/lib/lua-protect/store.json
Environment=ACTIVATION_DAYS=1
ExecStart=/usr/bin/python3 /opt/lua-protect/server/activate_server.py
Restart=on-failure
RestartSec=2

# The process needs one secret and one JSON file, nothing else.
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/lua-protect

[Install]
WantedBy=multi-user.target
```

```sh
sudo install -d -o lua-protect -g lua-protect /etc/lua-protect /var/lib/lua-protect
sudo install -m 0600 -o lua-protect -g lua-protect native/secret.key /etc/lua-protect/secret.key
sudo systemctl daemon-reload && sudo systemctl enable --now lua-protect-activate
systemctl status lua-protect-activate --no-pager
curl -s http://127.0.0.1:18080/health      # ok
```

`ExecStart` is the same command line as above; the unit only adds the restart
and the sandbox. `ACTIVATION_SECRET` must be readable by `User=` -- a key in
root's home is not, and the service exits with `set ACTIVATION_SECRET` rather
than starting half-configured.

### Rolling back (`server/uninstall.sh`)

```sh
sudo sh server/uninstall.sh                  # service, Caddy block, certs, firewall port
sudo sh server/uninstall.sh --purge-caddy    # ...plus the Caddy package and its storage
sudo sh server/uninstall.sh --purge-data     # ...plus server-data/ itself (keys gone)
```

The default rollback stops and removes the `lua-protect-activate` unit,
deletes only the marked lua-protect block from the Caddyfile (a
`.bak-uninstall-*` copy is kept, then Caddy restarts), deletes that host's
certificates from Caddy's storage (`/var/lib/caddy/.local/share/caddy/...`)
and closes the outside HTTPS port in ufw. Other sites in the same Caddyfile
are untouched, and a malformed block (no closing `}` of its own before the
next site) stops the run instead of eating the neighbour.

`server-data/` is kept unless `--purge-data` is given: it holds the secret
every built artifact activates against, so moving to a new domain does not
need it deleted -- re-running `setup.sh` patches the same data dir.
`--purge-caddy` removes the `caddy` apt package, `/etc/caddy`, the whole
certificate storage, the apt source/keyring `setup.sh` added and the port
80 rule; it refuses while the Caddyfile still serves other sites. Every
flag is behind its own confirmation (`--yes` skips them), and re-running
the script is safe.

## What the store keeps on disk

`ACTIVATION_STORE` points at a snapshot and its two neighbours, in the same
directory:

| file | what it holds | written |
|---|---|---|
| `store.json` | nonces, `machines`, `approvals`, `denied`, `revoked`, `requests`, `honeypots` | batched: at most `FLUSH_SECONDS` (0.25 s) or `FLUSH_EVENTS` (256) after a change, and straight away on an admin decision and on a clean stop |
| `store.json.nonces` | one line per accepted nonce since the last snapshot | append + `fsync` before the reply goes out |
| `store.json.bak` | the previous snapshot, byte for byte | with every save (`_save`) |

**Why two kinds of write.** An accepted nonce has to survive the process --
that is what stops a captured request line from being replayed -- so it costs
one small fsynced append, and the cost of an activation does not follow the
size of the store. Counters, the request log and honeypot hits are operator
bookkeeping: they ride the batch, because rewriting 2 MB of history under the
lock to record that one machine asked again is what made a 10k-machine store
cost tens of milliseconds per activation. `python3 server/bench_store.py`
prints both prices on your disk.

**What a crash may cost.** The nonces are safe: they are on disk before the
reply. Everything else can trail memory by up to the batch above -- a `SIGKILL`
or a power cut loses the requests/counters of the last quarter second, never an
approval, a denial or a revocation (those are written at once). A clean stop
(`SIGTERM` handled as `KeyboardInterrupt`, `docker stop`) flushes the batch, so
the window closes to zero there.

**Corruption, in both files.** A file that exists but cannot be read stops the
start with a `activate: store … is unreadable` line, keeps a byte-for-byte copy
at `store.json.corrupt-<unix time>` and never starts empty over it. Every save
leaves the previous generation in `store.json.bak`, so "restore it from the
backup" is a real answer. The log has the same rule with one exception: only
its **last** line can be half-written (a crash in the middle of an append), so
a torn tail is dropped and the file is truncated back to the last whole record;
an unreadable line anywhere else is corruption, with the copy-and-stop rule
above. There is no `.bak` of an append-only file -- the way out, printed in the
error, is to delete the log: the snapshot is untouched, and the cost is the
nonces accepted since the last snapshot (those request lines could be replayed
once, which is the risk you are choosing).

**Migration.** Nothing to do. A `store.json` written by an older server loads
as it always did -- the snapshot format did not change -- and the log appears
on the first accepted activation. Dropping `store.json.nonces` by hand is
always safe in the same way (you give up the replay window), and the file
shrinks to nothing on the next save anyway.

## Approving machines (the operator's side)

By default every machine that has never been seen becomes a **request** for the
operator (`ACTIVATION_APPROVE=approve`, the default). Nothing is leased, and no
key is handed out, until you approve it. Only `ACTIVATION_APPROVE=open` lets the
service decide by itself (a good HMAC, inside the quota, not on the deny list);
that is an explicit opt-in and the server prints a warning when it starts:

```
artifact  → POST /activate   →  403 LPACT1 error=pending
                                 (and the machine is logged)
operator  → POST /admin/approve, or the CLI below
artifact  → POST /activate   →  200 LPACT1 lease=…
```

That is the "send me your machine id, I will let you in" flow. Approve and the
next start works; deny and every start gets `error=denied`; revoke the build and
even approved machines get `error=revoked`.

### Timed approvals (subscriptions)

`approve --days N` grants the machine N days instead of forever -- the
per-machine subscription. The end (`now + N days`, or the current end plus
N days when the machine still has time left, so an early renewal stacks
rather than wasting paid days) is stored in `store.json` under `approvals`
as a map `hwid -> expiry` (0 = forever; an old store with a bare list of ids
loads as forever grants). Two things enforce it:

- every lease minted for the machine is capped at the subscription end, so
  re-asking just before the end cannot stretch it by a full lease length;
- after the end, the machine gets `403 LPACT1 error=expired` -- in approve
  mode, and in open mode too (a timed grant is a refusal with a date on it;
  open mode must not quietly un-expire it). A machine that was never given a
  timed grant is unaffected.

Renew with the same `approve --days N`. A plain `approve` (no `--days`) is
the forever grant again and clears the timer. `/admin/status` carries
`subscriptions` (every approved machine with its end) and `expired` (the
renewal queue); the CLIs print both. The offline caveat is the usual one: a
lease already cached on the customer machine runs until it expires (plus
the build's `--activate-grace`, if set) -- the end bites at the next online
start, which is also when a capped lease is minted.

### The admin CLI

```sh
export ACTIVATION_ADMIN_TOKEN=…          # the one the service runs with

luajit tools/activate.lua admin status
luajit tools/activate.lua admin requests
luajit tools/activate.lua admin approve --hwid <32 hex>
luajit tools/activate.lua admin approve --hwid <32 hex> --days 30   # subscription: 30 days
luajit tools/activate.lua admin approve --hwid <32 hex> --force   # pre-approve
luajit tools/activate.lua admin deny    --hwid <32 hex>
luajit tools/activate.lua admin revoke  --fp <16 hex>
luajit tools/activate.lua admin unrevoke --fp <16 hex>
```

`--url` defaults to `http://127.0.0.1:8081`. `approve` without `--force` only
accepts an id that is in the request log (the queue); `--force` lets you
pre-approve a customer who has not run the build yet. `--days N` (whole days)
makes the grant a subscription ending N days from now (or from its current
end, when renewed early); the answer names the end as `expires` (`null`
without `--days`).

Or plain `curl`, if you prefer:

```sh
curl -H "Authorization: Bearer $ACTIVATION_ADMIN_TOKEN" http://127.0.0.1:8081/admin/status
curl -X POST -H "Authorization: Bearer $ACTIVATION_ADMIN_TOKEN" \
     -d '{"hwid":"ab…","force":true}' http://127.0.0.1:8081/admin/approve
```

| method | path | what |
|---|---|---|
| GET | `/admin/status` | counters, pending ids, revoked builds, mode, subscriptions + expired, `max_connections` and `shed_connections` (how many connections the cap turned away) |
| GET | `/admin/requests` | every machine that ever asked, with first/last time |
| POST | `/admin/approve` | `{"hwid": …, "force": false, "days": 30}` — let the machine in; `days` makes it a subscription (answer: `expires`) |
| POST | `/admin/deny` | `{"hwid": …}` — refuse it from now on |
| POST | `/admin/revoke` | `{"fp": …}` — pull the build for everyone |
| POST | `/admin/unrevoke` | `{"fp": …}` — undo a pull |
| POST | `/admin/pdb/<fp>` | store one build's symbol map — `fp` is the 12-hex build mark, the body is the PDB JSON, 16 MiB cap (`413` above it, `409` when the server has no data directory) |
| GET | `/admin/pdb/<fp>` | that build's symbol map, as stored (`application/json`); `404` if there is none |

Anything else answers `404` with `{"error": "not found"}` — every route above
goes through the same locks first, so an unknown path is only reachable once
the loopback bind, the peer address, the `Host` header and the token have all
passed.

The PDB routes are the server half of [`docs/pdb.md`](../docs/pdb.md): files
live in `server-data/pdb/<fp>.json`, mode `0600`, written atomically, and
`--purge-data` takes them with the rest of the data directory. There is
deliberately no listing route — a directory of every build's symbols is not
something this API hands out. The uploader is the build flow, opt-in on both
paths: `LP_PDB=1 sh tools/protect.sh` (or `--pdb`) and the `sh manage.sh`
Protection screen's one question (default no) post the map with
`luajit tools/activate.lua admin pdb-post --file <out>.pdb.json`; the reader
is the future `explain` command.

### Why the admin API cannot be reached from the internet

Three independent locks, each of which alone would be enough for a mistake but
not for a determined one:

1. **The socket is bound to a loopback address**, not `0.0.0.0`. The server
   rebinds explicitly (`LoopbackServer.server_bind`) because Python's
   `HTTPServer` otherwise binds `0.0.0.0` for a plain IPv4 host — the address in
   the environment said `127.0.0.1` while the port was on every interface.
2. **The peer address is re-checked per request**, so a forward that does reach
   the socket (an SSH tunnel from another host, a container bridge) is refused.
3. **The `Host` header must be loopback too**, so a reverse proxy that
   terminates outside and forwards in is refused even when it connects from
   `127.0.0.1` — that is exactly the shape that must not reach an admin token.
4. A **bearer token**, compared in constant time, because loopback is shared by
   every account on the machine.

The process refuses to start if the token is missing, shorter than 16
characters, or if `ACTIVATION_ADMIN_HOST` is not a loopback address. In
`docker-compose.yml` the admin port is published as `127.0.0.1:8081` only; with
`ACTIVATION_ADMIN` unset nothing listens there at all.

**The honest part:** an admin API over plain HTTP on loopback is still a
bearer token in the clear on that host. If the box is multi-user, tunnel it
(`ssh -L 8081:127.0.0.1:8081 host`) rather than exposing the port.

### Pulling a build without a restart

The one action that cannot wait for a deploy. Put fingerprints in a file:

```sh
echo 1122334455667788 >> /var/lib/licence/revoke.txt     # ACTIVATION_REVOKE_FILE
```

The file is watched once a second; the next request for that build gets
`error=revoked`. Fingerprints from the file and from `POST /admin/revoke` are a
union: either source can pull a build, neither can quietly undo the other.

## Build an artifact against it

```sh
luajit tools/luaprotect.lua app.lua -o dist/app.lua --preset max \
    --native-lib native/libox.so --native-secret native/secret.key \
    --native-cc "make native-force" \
    --activate-url "https://lic.example.com/activate" \
    --activate-cache /var/tmp/app.lease
```

`--native-cc` is not optional: `--activate-url` writes `native/ox_build.inc` and
the module has to be rebuilt with the gate compiled in. `make native-force`
rather than `make native` because the header is new, not changed.

Then run the artifact with the module next to it. First start talks to the
server and writes the cache; later starts use the cache and do not need the
network until the lease expires.

## Windows

No Docker needed, and nothing to pip install: the service is standard library
only, so a machine with just Python runs it.

```bat
rem once: Python 3.10+ from python.org, tick "Add python.exe to PATH"
copy native\secret.key server\secret.key
server\start-windows.bat
```

`start-windows.bat` finds the key, sets the port and the store, and refuses with
a readable message when Python or the key is missing.

### Check that it works, without LuaJIT

```powershell
powershell -ExecutionPolicy Bypass -File server\smoke.ps1
```

It computes the same machine id the module does on Windows
(the first 16 bytes of `sha256(MachineGuid)`), sends a real request, and checks the answer:
76 bytes, `LA1`, this machine's hwid inside, the nonce echoed, and the MAC
recomputed with the key from `native\secret.key`. Then it sends the same line
again and expects a refusal. If all that passes, the service is signing with the
right key -- which is the only way a wrong setup fails.

### Check the whole thing, with the module

This is the part that needs the module, so it needs a Windows LuaJIT
(`luajit.org`, unpack `luajit.exe` + `lua51.dll`):

```bat
:: 1. the module, from a Windows toolchain (MSVC or MinGW, see native\README.md)
native\build-windows.bat

:: 2. the artifact, pointed at the local service; the server's signer.key
::    makes leases Ed25519-signed (and --native-cc is required with --native-sealed)
luajit tools\luaprotect.lua app.lua -o dist\app.lua --preset max ^
    --native-lib native\ox.dll --native-secret native\secret.key ^
    --activate-url "http://127.0.0.1:8080/activate" ^
    --activate-sign-key server-data\signer.key

:: 3. the module has to sit next to the artifact at run time
copy native\ox.dll dist\
luajit dist\app.lua
```

Expect the program's output, and `%USERPROFILE%\.lua-protect-<fp>.lease` to
appear. Kill the service and run again: it still starts from that cache. Delete
the cache with the service still down and it fails with `damaged payload` --
that is the gate working, not a bug.

Plain `http://` is accepted for loopback only (`127.0.0.1`, `localhost`,
`::1`); a real host needs `https://`, and the build refuses the rest.

No transport flag is needed on Windows: the default (`ffi`) POSTs in-process
through WinHTTP, which ships with the OS -- no `curl.exe`, no temp file with
the request on disk, no shell command line for anyone to read, and nothing
resolved through `PATH`. It needs LuaJIT, which the module already needs. If
your program runs inside a host that provides `_G.__lp_activate(url, body)`,
the artifact uses that callback first and only falls back to WinHTTP when it
does not answer. `--activate-transport curl` remains as a legacy option; the
`host` transport needs only the callback, set by your program before the
artifact loads.

### What is different from Linux

- the machine id comes from `MachineGuid` in the registry, not
  `/etc/machine-id` -- the module computes it, `tools\hwid.lua --lib native\ox.dll`
  prints it, and that is what your backend sees in the request;
- `ox.dll` must sit next to the artifact (or in `PATH`), because
  the loader looks beside the file first;
- a module built with `--native-names` exports `lp<hex>` and only answers the
  artifact built in the same run -- rebuild it (`native\\build-windows.bat`) before any other
  build.

## Settings

| variable | default | what it does |
|---|---|---|
| `ACTIVATION_SECRET` | — | path to the 32-byte key, required |
| `ACTIVATION_HOST` | `0.0.0.0` | listen address; `127.0.0.1` behind a local proxy |
| `ACTIVATION_PORT` | `8080` | listen port; pick a free one if 8080 is taken |
| `ACTIVATION_DAYS` | `1` | lease length |
| `ACTIVATION_MAX_MACHINES` | `0` | how many distinct machines get leases; `0` = unlimited |
| `ACTIVATION_SKEW` | `900` | how far the artifact's clock may be off before the request is refused |
| `ACTIVATION_NONCE_WINDOW` | lease length | seconds a used nonce is remembered; shorter than the lease is raised to it |
| `ACTIVATION_RATE` | `5` | accepted requests per second per client address (`0` = off) |
| `ACTIVATION_BURST` | `20` | how many may arrive at once |
| `ACTIVATION_MAX_CONNECTIONS` | `128` | live sockets at once; past the cap a connection is answered `503` and closed without a thread. A socket also has a 10-second header timeout, so a client that opens one and stalls cannot hold a slot |
| `ACTIVATION_DENY_FP` | — | revoked build fingerprints, comma separated 16-hex; their requests get `error=revoked` |
| `ACTIVATION_HONEYPOT_TAGS` | — | canary tags planted by `--honeypot` builds (16-hex, comma separated); presenting one is logged under `honeypots` in `/admin/status` and refused like a denial, never leased |
| `ACTIVATION_STORE` | — | JSON file for nonces and machines; unset = memory only. Two files live beside it: `.nonces` (the fsynced append log) and `.bak` (the previous snapshot) -- see "What the store keeps on disk" |
| `ACTIVATION_APPROVE` | `approve` | every new machine waits for the operator (see above). `open` is opt-in: machines activate on their own, and the server prints a warning at startup |
| `ACTIVATION_SECURE` | off | `1` turns on secure mode (LPACT2). It refuses to start without `LP_MASTER_KEY_HEX` or `LP_MASTER_KEY_FILE` (32+ bytes) and without `ACTIVATION_SIGN_KEY` |
| `LP_MASTER_KEY_HEX` / `LP_MASTER_KEY_FILE` | — | the server master key, from which each activation's CK is derived. Never commit it. The file must be mode 0600 |
| `ACTIVATION_ADMIN` | off | `1` turns the admin API on; needs `ACTIVATION_ADMIN_TOKEN` |
| `ACTIVATION_ADMIN_TOKEN` | — | bearer token for the admin API, 16+ characters |
| `ACTIVATION_ADMIN_HOST` | `127.0.0.1` | must be loopback; anything else is refused at startup |
| `ACTIVATION_ADMIN_PORT` | `8081` | admin port |
| `ACTIVATION_REVOKE_FILE` | — | one build fingerprint per line, watched once a second |
| `ACTIVATION_SIGN_KEY` | — | Ed25519 issuer seed (32 raw bytes or 64 hex); when set, replies are 140-byte signed leases. Must match the `--activate-sign-key` the builds were made with, or they refuse every lease with −2 |

## What it does and does not do

**Does**

- verifies the request is well-formed and refuses anything else with `error=`;
- refuses a replayed nonce, across restarts if `ACTIVATION_STORE` is set;
- counts distinct machines, so a leaked build cannot be started on a hundred boxes
  when a limit is set;
- ignores the artifact's clock for the lease lifetime (uses its own), keeping the
  request clock only as a sanity check;
- never logs the body or the lease, only the peer and the status.

**Does not**

- **TLS.** Terminate it in front. A lease over plain HTTP is a bearer token anyone
  on the path can copy for one run.
- **A database.** Nonces and machines are a JSON file under one lock. That is fine
  for one process; several replicas need a shared store with the same two
  operations (`seen(nonce)`, `machines(hwid)`) -- the contract does not change.
- **Accounts.** There is no notion of a user, a product or a subscription: one
  secret, one quota. Add your own table keyed by `hwid` if you need per-customer
  rules.
- **Revocation UI.** To revoke, stop issuing: delete the machine from the store or
  let the lease expire (at most `ACTIVATION_DAYS` plus the artifact's grace).

### Cross-build the Windows module on Linux

No Windows machine needed for the build itself: MinGW-w64 cross-compiles
`ox.dll`, and the builder treats a module it cannot load (a PE on a Linux
builder) as "cannot tell" -- the ABI, gate and key probes become warnings
instead of checks. Seal and embed work the same way: both operate on the
file bytes, never on a loaded image. The one thing a cross-build cannot do
is prove itself: run the artifact once on Windows before shipping.

`native/build-windows.sh` is the Linux/macOS counterpart of
`native/build-windows.bat`: it generates `secret.key` when missing (with a
warning -- it must match the server's key), regenerates `ox_secret.h` from
it, and compiles with the same MinGW line (`-static-libgcc` keeps libgcc out
of the imports, the `--build-id`/`.comment` removals keep the toolchain's
name out of the image). `CC`, `STRIP`, `LUAJIT` and `EXPIRES` env vars
override the defaults.

```sh
sudo apt install gcc-mingw-w64-x86-64   # or: brew install mingw-w64

luajit tools/luaprotect.lua app.lua -o dist/app.lua --preset max \
    --native-lib native/ox.dll --native-secret native/secret.key \
    --native-cc "sh native/build-windows.sh" \
    --activate-url "https://lic.example.com/activate" ...
```

`--activate-url` still writes `native/ox_build.inc` next to `ox.c` and the
same command rebuilds the module with the gate compiled in; with
`--native-sealed` the builder links twice through the same command and
zero-pads the PE stamps exactly as it does for a native MinGW build. A bare
compiler invocation as `--native-cc` works too: the builder generates a
missing `ox_secret.h` from `--native-secret` before any rebuild -- it is a
deterministic function of the secret, so writing it cannot move a seal.

## Tests

```sh
python3 server/test_activate_server.py
```

The suite covers the lease layout byte by byte, the MAC against an independent
HMAC, request parsing, the replay window, the quota, a restart, the store's
fail-closed load and its one-generation backup, the approval queue and timed
subscriptions, honeypot hits, the batched writer and its replay log (torn
tail, unreadable line, a kill between an accept and the next snapshot, an old
store loading without one), and -- when the module is built -- the server's
lease checked by `tools/activate.lua verify`, which applies the module's own
rules. So a lease that would fail on a customer's machine fails here first.
