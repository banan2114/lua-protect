# Activation Server

Built-in reference server (`tools/server.lua` and `server/activate_server.py`) for issuing signed leases and serving online payloads.

## Quick Start

On a Linux box the whole setup is one interactive script -- it asks for the
hostname/IP, ports, lease length and approval mode, then creates the keys
and config (through `tools/server.lua`), installs Caddy with a TLS
certificate in front, writes the systemd unit and verifies both health
endpoints:

```sh
sudo sh server/setup.sh
```

The manual way below does the same steps by hand and is unchanged:

```sh
make server-init     # creates keys and server-data/config.env
make server-doctor   # validates configuration and prints fixes
make server-run      # starts the server
make server-status   # queries health and admin summary
```

Admin commands via `luajit tools/server.lua`:
`init | doctor | run | status | approve | deny | revoke | unrevoke`.

See [`activation.md`](activation.md) for the wire protocol.
