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

The service listens on `127.0.0.1:8080` on the host on purpose: **put a TLS
terminator in front** (nginx, Caddy, a cloud load balancer). The contract is
plain HTTP and the lease is a bearer token.

## Run it without Docker

```sh
ACTIVATION_SECRET=native/secret.key ACTIVATION_PORT=8080 \
ACTIVATION_STORE=/var/lib/licence/store.json \
python3 server/activate_server.py
```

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

## Settings

| variable | default | what it does |
|---|---|---|
| `ACTIVATION_SECRET` | — | path to the 32-byte key, required |
| `ACTIVATION_PORT` | `8080` | listen port |
| `ACTIVATION_DAYS` | `1` | lease length |
| `ACTIVATION_MAX_MACHINES` | `0` | how many distinct machines get leases; `0` = unlimited |
| `ACTIVATION_SKEW` | `900` | how far the artifact's clock may be off before the request is refused |
| `ACTIVATION_NONCE_WINDOW` | `600` | seconds a used nonce is remembered (replay defence) |
| `ACTIVATION_STORE` | — | JSON file for nonces and machines; unset = memory only |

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
