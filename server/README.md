# Activation backend

A small HTTP service that issues leases for `--activate-url`. Standard library
Python 3.10+, no dependencies, one file.

```
POST /activate   body: LPACT1 hwid=… fp=… nonce=… tag=… now=…
                 reply: LPACT1 lease=<152 hex>      (200)
                 or:    LPACT1 error=<reason>       (403)
GET  /health     "ok"
```

The wire format is the one in [`docs/activation.md`](../docs/activation.md) and
the lease is byte-for-byte what `ox_activate()` verifies in the native module.
`tools/activate.lua` stays the reference for the format; this service adds the
four things it does not do: a machine quota, replay defence that survives a
restart, a clock of its own, and a secret that lives outside the repo.

## Run it with Docker

```sh
# The same 32 bytes the module was built with (native/secret.key).
cp native/secret.key server/secret.key
echo '{}' > server/store.json

docker compose -f server/docker-compose.yml up -d --build
curl -s http://127.0.0.1:8080/health      # ok
```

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

## Build an artifact against it

```sh
luajit tools/luaprotect.lua app.lua -o dist/app.lua --preset max \
    --native-lib native/libox.so --native-secret native/secret.key \
    --native-cc "make native-force" \
    --activate-url "https://lic.example.com/activate" \
    --activate-transport curl \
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

:: 2. the artifact, pointed at the local service
luajit tools\luaprotect.lua app.lua -o dist\app.lua --preset max ^
    --native-lib native\ox.dll --native-secret native\secret.key ^
    --activate-url "http://127.0.0.1:8080/activate" ^
    --activate-transport curl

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

`--activate-transport curl` is the one to use on Windows: `curl.exe` ships with
Windows 10 and later. The `host` transport needs `_G.__lp_activate` set by your
program before the artifact loads.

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
| `ACTIVATION_DENY_FP` | — | revoked build fingerprints, comma separated 16-hex; their requests get `error=revoked` |
| `ACTIVATION_STORE` | — | JSON file for nonces and machines; unset = memory only |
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

## Tests

```sh
python3 server/test_activate_server.py
```

Eighteen tests: the lease layout byte by byte, the MAC against an independent
HMAC, request parsing, the replay window, the quota, a restart, a corrupt store,
and -- when the module is built -- the server's lease checked by
`tools/activate.lua verify`, which applies the module's own rules. So a lease
that would fail on a customer's machine fails here first.
