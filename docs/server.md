# Activation Server

Built-in reference server (`tools/server.lua` and `server/activate_server.py`) for issuing signed leases and serving online payloads.

## Quick Start

```sh
make server-init     # creates keys and server-data/config.env
make server-doctor   # validates configuration and prints fixes
make server-run      # starts the server
make server-status   # queries health and admin summary
```

Admin commands via `luajit tools/server.lua`:
`init | doctor | run | status | approve | deny | revoke | unrevoke`.

See [`activation.md`](activation.md) for the wire protocol.
