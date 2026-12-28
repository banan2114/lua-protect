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
(the HTTP port -- 80 by default --, the outside HTTPS port, the backend
port) and names whoever already listens there. It never stops a process
it did not start: a non-Caddy owner of :80 (xray, a panel, an older web
server) is reported, the next free port from 8880 is offered, and the
answer goes into the Caddyfile as the global `http_port` option and into
ufw instead of 80.

Two rules keep a re-run safe. First, the Caddyfile is read -- and refused
-- before `server-data/config.env` is rewritten: a run that is going to
complain about a port or a site block has changed nothing on disk. Second,
what the previous run answered is the default at every prompt (lease
length, approve mode, and the outside/backend ports), so Enter on a re-run
keeps a paid-for lease length and a certificate that already exists
instead of quietly resetting them. The manual way below does the same
steps by hand and is unchanged:

```sh
make server-init     # creates keys and server-data/config.env
make server-doctor   # validates configuration and prints fixes
make server-run      # starts the server (foreground; Ctrl-C stops)
make server-status   # queries health and admin summary
```

`init` creates `server-data/` with `secret.key`, `signer.key`, `config.env`,
`revoked.txt` and an admin token. Every knob lives in `config.env`
(`ACTIVATION_HOST`, `ACTIVATION_PORT`, `ACTIVATION_DAYS`, `ACTIVATION_APPROVE`,
`ACTIVATION_ADMIN_PORT`, ...) -- edit it and restart the server. It has to be
a real file: `setup.sh` refuses to write `config.env` through a symlink
instead of following it somewhere else.

Defaults worth knowing before you go to production:

- The backend port (8080 from `init`) speaks **plain HTTP** and binds
  `0.0.0.0` unless you change `ACTIVATION_HOST`. Put it on loopback behind
  a TLS terminator (the setup script's Caddy, or your nginx): the lease is
  a bearer token, and the builder refuses non-loopback `http://` URLs.
- The admin API (default port 8081) is loopback-only by design and wants
  the bearer token from `config.env`; it is never reachable from outside.
  Besides the operator verbs it serves the build-symbol store at
  `/admin/pdb/<fp>` (upload `POST`, fetch `GET`, 12-hex build mark, 0600
  files under `server-data/pdb/`) -- see [`pdb.md`](pdb.md).

### The service runs as `lua-protect`, not root

The backend is the one process on the box that holds the signing key and
mints the leases: give it root and a bug in a request parser is a root bug.
So `setup.sh` creates a system account and the systemd unit drops to it:

```sh
id lua-protect || useradd --system --no-create-home --shell /usr/sbin/nologin lua-protect
```

and the unit carries the same user plus systemd's own sandbox:

```ini
User=lua-protect
Group=lua-protect
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
ReadWritePaths=/opt/lua-protect/server-data
ProtectKernelTunables=true
ProtectControlGroups=true
CapabilityBoundingSet=
```

`ProtectSystem=strict` makes the whole filesystem read-only to the service
and `ReadWritePaths` opens exactly one directory again: `server-data/`
(`$DATA`), which holds the keys, `store.json`, its `.bak` and its `.nonces`
log. Everything else -- the checkout itself -- is read-only, which is all a
lease signer needs. `ProtectHome=read-only` rather than `true` is deliberate: `true`
would hide `/home` completely, and a checkout under a home directory would
stop being readable. `CapabilityBoundingSet=` is empty because the backend
listens on a high port (18080 by default); binding a port below 1024 would
need `CAP_NET_BIND_SERVICE` back.

`server-data/` belongs to `lua-protect:lua-protect`: `setup.sh` runs
`chown -R` on every run, so an installation made by an older version of the
script (where the service ran as root and wrote root-owned files) migrates
by simply re-running it. Root keeps read access, so the admin commands and
`doctor` still work from your shell.

Keep the repository **outside `/home`** -- `/opt/lua-protect` is what this
documentation assumes. A checkout under a home directory stays readable
(that is why `ProtectHome` is `read-only` and not `true`), and nesting a
`ReadWritePaths=` entry inside that read-only `/home` is the documented
mechanism for keeping its `server-data/` writable -- it is expected to work.
It is **not live-verified on a real systemd by this project's tests**, so
treat it as unproven rather than guaranteed. If the service cannot write its
store, the journal says so (`journalctl -u lua-protect-activate -n 30`); move
the checkout to `/opt/lua-protect` and re-run `setup.sh`. `setup.sh` warns
when it sees that layout, for exactly that reason -- the warning is not a
refusal, and a checkout the service user cannot read at all is the only
layout whose run stops.

**The checkout has to be readable by that user.** Before writing or
starting the unit, `setup.sh` asks the service user itself:

```sh
runuser -u lua-protect -- test -x /opt/lua-protect
runuser -u lua-protect -- test -r /opt/lua-protect/tools/server.lua
runuser -u lua-protect -- test -x /usr/local/bin/luajit
```

A repository under `/root`, or under a `$HOME` whose mode is `700`, fails
that probe and the run stops there:

```
ERROR: lua-protect cannot reach this checkout (first failure: /root/lua-protect).
ERROR: checkout is not reachable by lua-protect -- move it to /opt/lua-protect and re-run
```

The fix is to move the repository, not to open up your home directory:

```sh
mv /root/lua-protect /opt/lua-protect
cd /opt/lua-protect && sudo sh server/setup.sh
```

Re-running also migrates an existing unit: if it already points at this
checkout but has none of the lines above, the script copies it to
`<unit>.bak.<unix time>` and inserts the missing keys after `[Service]`
once each. `WorkingDirectory` and `ExecStart` are never touched, and a key
that is already there with a different value (say `User=otheruser`) is left
alone and reported, because the operator's choice outranks ours — though a
different user usually cannot write `server-data/` and the service will
then fail to keep its store.

To roll back to a root service: stop it, restore the unit from the
`.bak.<unix time>` copy (or delete the `User=`, `Group=` and the sandbox
lines by hand), `systemctl daemon-reload`, then `chown -R root:root
server-data` so root owns what it writes again, and start it. The
no-systemd fallback (`nohup`, for boxes without systemd) does not switch
users at all -- there is no unit there to do it; it is for test/local use
only, because those processes die on reboot or crash and nothing restarts
them.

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

### When port 80 belongs to something else

Caddy's automatic HTTPS listens on :80 for two things: `http://` ->
`https://` redirects, and the ACME **HTTP-01** challenge that proves the
name for the first certificate. On a box that already runs xray, a panel
or another web server, :80 is taken and the setup script will not touch
that process (no `fuser -k`, no `kill`).

```
Port 80 is already in use (owned by xray) -- this script will not stop it.
Caddy HTTP port (outside) [8880]:
```

Accept the suggestion (anything free at or above 8880) and the script:

- backs the Caddyfile up once, before it changes anything in it, and
  restores exactly that copy if Caddy then rejects the result;
- removes the Debian package's stock placeholder site -- the untouched
  `:80 { root * /usr/share/caddy; file_server }` -- because Caddy cannot
  hold :80 for it while its HTTP port is something else. "Untouched" is
  decided by dpkg first: the file's md5 against the checksum dpkg recorded
  for `/etc/caddy/Caddyfile` (`dpkg-query -W -f='${Conffiles}' caddy`), so
  a package revision whose placeholder reads differently is still
  recognised. Only when there is no record (a box without dpkg, a Caddy
  installed by hand, a file this script already edited) does the known
  text decide. Neither matching means the `:80` site is **yours**: the
  script names it, says what to do and stops without touching the file
  (nothing at all is written in that case, `config.env` included). A
  missing `dpkg-query` is not an error -- it just leaves the text test;
- writes `http_port <port>` into the Caddyfile's global options block --
  that block has to be the first block in the file and there can be only
  one, so the script keeps its own marked copy on top, or adds the line
  inside a global block you wrote yourself; an `http_port` already set
  there to a different value stops the run instead of being overridden.
  The block is matched with trailing spaces and CRs ignored (a Caddyfile
  edited on Windows or in a panel still counts), and a directive you added
  inside the script's own block -- `email`, `acme_ca` -- is carried over
  to the next run instead of being dropped with it;
- opens that port in ufw instead of 80;
- validates the answer: a number 1-65535 that differs from the outside
  HTTPS port and the backend port, otherwise it stops (leading zeros are
  dropped first, so `080` is port 80, not a new port);
- on a re-run with :80 still taken, keeps the port it wrote last time
  instead of asking again (`previous run's port 8880 reused`) -- as long
  as that port is still free or Caddy's own. A port someone else grabbed
  in the meantime is not reused; the question comes back.

Once the file is complete the script runs `caddy validate` on it -- Caddy's
own parser, no service touched. That happens **after** `config.env` has been
written (the conflict pre-checks above run before either), so a rejected
Caddyfile is restored from the backup while `config.env` keeps the answers
you just gave: fix what Caddy objected to and re-run, and the same answers
are offered as the defaults. Only then is Caddy restarted; a file Caddy
rejects is put back from the backup and the run stops with the parser's
message. The backend is handled the same way: a re-run that finds the
service already running **restarts** it (a plain `enable --now` on a running
unit does nothing, so a changed lease length or approve mode would never be
picked up), and starts it only when it was not running. A backend that
answers `/health` on the port you are about to reuse is checked first: if it
is the script's own unit, that is said (`that is the previous run's service;
it will be restarted with the new settings.`) and nothing is asked and
nothing is killed. Only an unknown process on that port prompts, and the
prompt's default keeps it running -- the run then says the service will not
be able to bind until it stops.

Be clear about what that costs, because the fallback is narrower than it
looks: **HTTP-01 cannot work without :80**, and **TLS-ALPN-01 does not use
your HTTPS port**. Let's Encrypt validates `tls-alpn-01` on **:443**, always
-- the port is fixed by the ACME spec, not read from the site block -- so a
Caddy serving `https://host:9443` cannot answer the challenge there. With :80
taken *and* :443 taken (often the same reason), issuance fails with
`remote error: tls: internal error` and **no certificate is issued at all**.
That is a live finding from 2026-12-26, not a hypothetical: the site came up
on 9443 and never got a certificate.

What actually works, best first:

- **Free :80** -- HTTP-01 and the redirects work again; this is the normal
  answer, and the one the script is built around.
- **Free :443, with the site reachable there** -- TLS-ALPN-01 works only if
  the outside HTTPS port *is* 443 (answer `443` at the prompt) and that port
  is open in ufw and in your provider's firewall.
- **DNS-01** -- a DNS provider plugin in a custom Caddy build; works even
  with every port closed, and is the way to get a wildcard certificate.
- **Your own certificate** -- `tls /path/cert.pem /path/key.pem` in the
  site block, or a certificate from a CA you control.
- **`tls internal`** -- only as a caveat: Caddy's local CA signs it, so
  every client has to trust that CA. Fine for a private fleet, useless for
  builds you hand to anyone else.

If issuance fails in that setup, the health check at the end says so; the
fix is to free :80 (stop or move that service) and re-run `setup.sh` --
it rewrites its own `http_port` line, so Caddy goes back to 80 and
HTTP-01 works again -- or to serve the site on :443 for TLS-ALPN-01.
Provider firewalls are yours to open either way: the script only opens the
local ufw.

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

### If the store file cannot be read

`ACTIVATION_STORE` holds the deny/revoke lists, the approvals and the replay
window -- the only state a restart cannot rebuild. A missing file starts
empty (first run, or no `ACTIVATION_STORE` at all). A file that exists but
cannot be read is fatal on purpose: starting empty would forget every
`deny`/`revoke` (a revoked build would lease again) and the replay window.

"Read" is strict: every field has to be the shape the server writes, and a
field of the wrong one is refused like bad JSON. It used to be coerced
instead -- `denied` written as a single string loaded as a set of one-character
entries, so no fingerprint matched and revoked builds leased again, and an
approval value that could not be read was quietly dropped. The one older
shape still accepted is the pre-subscription bare list of approved ids (it
reads as forever grants).

```sh
$ python3 server/activate_server.py
activate: FATAL: the store /var/lib/licence/store.json is unreadable: not valid JSON: Expecting value: line 1 column 9 (char 8)
activate: FATAL: a byte-for-byte copy is at /var/lib/licence/store.json.corrupt-1766620800 -- the original was not touched
activate: FATAL: refusing to start empty: that forgets the deny/revoke lists and the replay window, so a revoked build would lease again.
activate: restore it from /var/lib/licence/store.json.bak, or delete the broken file to start empty on purpose.
$ echo $?
1
```

The broken file is copied to `<store>.corrupt-<unix time>` before the
refusal (the original is left exactly where it is), so there is something to
inspect or hand to a bug report. Repeated starts do not pile up identical
copies: a start that finds an existing copy with byte-identical content
reuses it and writes nothing, so a restart loop on one broken file leaves one
copy -- a file whose bytes changed in between (a different truncation) still
gets its own. Two ways out:

- **Restore the backup.** Every save keeps one generation in
  `<store>.bak` -- the exact bytes the previous save wrote -- so
  `mv store.json.bak store.json` brings back the last known-good state
  (losing only the writes since then) and the server starts on it.
- **Start empty, deliberately.** `rm store.json` (and the `.corrupt-*` copy
  if you do not want it) and start again: the store is rebuilt from nothing,
  every machine is un-decided again, and previously revoked builds are valid
  once more unless you re-add them.

Writes are `tmp` + fsync + `os.replace` with the directory fsynced, and the
backup is written the same way, so a torn file means the disk, a full
filesystem, or an editor -- not a normal shutdown. `--purge-data` in
`server/uninstall.sh` removes the whole data directory, store included.

That covers the snapshot. The nonces accepted since the last snapshot live in
`<store>.nonces`, one JSON line each, appended and fsynced before the reply
goes out -- an activation costs one small append rather than a rewrite of the
whole file, which is what makes a 10k-machine store cheap to run
(`python3 server/bench_store.py` prints the difference). The snapshot is then
written on a batch (0.25 s or 256 changes) instead of on every change, so a
`SIGKILL` may lose the last quarter second of `requests`/`honeypots`/counter
updates -- never a nonce (on disk before the reply), an approval, a denial or
a revocation (written at once), and never anything at all on a clean stop,
which flushes. The log is truncated whenever a snapshot absorbs it. It has no
backup, because an append-only file has no previous generation: only its last
line can be torn by a crash, and that tail is dropped and truncated off. An
unreadable line *before* the tail refuses the start with the same copy kept,
and the way out -- printed in the message -- is `rm store.json.nonces`: the
snapshot is untouched and the cost is the replay window since it was written.

**One backend process per store.** The server is supported as a single
process, and that is what `setup.sh` installs: one unit, one port, one
`store.json`. The lock that keeps the quota and the replay window consistent
is in memory, in one process -- it is not a file lock, so two instances
pointed at the same `store.json` will race: each one loads, decides and saves
the whole file, so one instance's `deny`/`approve`/seen-nonce can be
overwritten by the other's next save (lost updates), no snapshot absorbs the
other's log, and their replay windows drift apart, which is the one thing that
list exists to prevent. Run a second instance only with its own `--dir` and its
own store. Scaling past one
process is a shared store with the same two operations, not a second writer:
see the `Store` docstring in `server/activate_server.py` for the contract
(`seen(nonce)` answers "this nonce was accepted before", `machines(hwid)`
answers "how many leases has this machine ever had" -- the quota counts
distinct machines for the life of the store, and only an admin `deny` takes
one back).

On Windows, `server\start-windows.bat` runs the same server and
`server\smoke.ps1` verifies it signs leases with the expected key.

## Rolling back

`sudo sh server/uninstall.sh` undoes `setup.sh`: it stops and removes the
`lua-protect-activate` service, deletes our marked block **and our
`http_port` option** from the Caddyfile (backed up first, Caddy restarted
after), removes that host's certificates from Caddy's storage and closes its
firewall port. Both markings go on a plain run, because the `http_port`
option exists only for the site block: left behind it would move Caddy's
HTTP listener for whatever is served next. An `http_port` you set yourself
is left alone. It is idempotent -- re-running reports what is already gone.

With `--purge-caddy` the firewall rule for Caddy's plain-HTTP port is closed
too, and that is the port `setup.sh` actually chose: 80, or the custom
`http_port` it writes when `:80` already belonged to something else. The
port is resolved in the inventory, before any edit, in this order: our
`http_port` line in the Caddyfile, then `server-data/http_port` -- one line
`setup.sh` writes next to `config.env` on every run -- then 80. The state
file is what makes a **later** purge close the right port: a plain uninstall
removes our `http_port` line, and without that file the second run could only
assume 80 and would close somebody else's port while leaving Caddy's open.
An installation made before the file existed has no such record and still
falls back to 80; purge in the same run as the install, or re-run
`setup.sh` once to write it.

The purge is guarded by a whitelist over what is **left** once our markings
are taken out: blank lines, comments and the Debian package's untouched
stock `:80` placeholder. Anything else -- another site block, a braceless
address, an `import`, a snippet, **a global options block of your own**, a
second global block -- stops the run before `/etc/caddy` is touched, and
the file is listed so you can see what holds it. A global block used to be
allowed through; it is not any more, because it can hold an `email`, a
`storage` backend or an `import` that `rm -rf /etc/caddy` would destroy.
The stock placeholder still does not count on purpose: `setup.sh` leaves it
in place when :80 is free, and it serves nothing of yours.

Our own markings are discounted only in the exact shape `setup.sh` writes
them -- the marker line, the site line for *this* host and HTTPS port, one
`reverse_proxy 127.0.0.1:<port>` and the closing brace, plus the marked
`http_port` block as `{ http_port <port> }`. Anything added to them (a
second address, another directive, an extra brace) means the purge cannot
prove the block is ours, so it refuses; a plain uninstall still removes
whatever carries our marker, which is a small edit to a file it backs up
first.

Two more things refuse the purge, because `/etc/caddy` is deleted
wholesale: a file or directory in `/etc/caddy` other than the `Caddyfile`
and the backups this uninstall made (`Caddyfile.bak*`, including the
`Caddyfile.bak-uninstall-*` copies), and a Caddy that is not running from
that file -- a `caddy.service` whose `ExecStart` points `--config`
somewhere else, or an enabled/running `caddy-api.service`, where Caddy is
driven through its admin API instead.

An installation made without systemd (the `nohup` path) has no unit, so the
uninstall stops the processes by their command lines instead: the backend
(`activate_server.py`) and the Caddy started with `caddy run --config
<the Caddyfile>`. A Caddy that belongs to a systemd unit or runs another
config file is left alone.

`server-data/` is **kept** by default, deliberately: it holds the keys every
already-built artifact activates against, and a domain move does not need it
gone -- re-running `setup.sh` on the new domain patches the same data dir.
Two flags widen the cleanup, each behind its own confirmation:

- `--purge-data` deletes `server-data/` entirely. Existing builds and
  subscriptions stop working; there is no undo.
- `--purge-caddy` also removes the Caddy package, `/etc/caddy`, Caddy's
  whole certificate storage, the apt repository `setup.sh` added and the
  firewall rule for Caddy's HTTP port (80, or the custom one). It refuses
  while the Caddyfile still serves anything but us, while `/etc/caddy`
  holds a file this uninstall did not create, and while Caddy runs from
  another config -- see the whitelist above (the untouched stock site does
  not count).

`--yes` skips the confirmations; the flags still scope what is removed.

## Deep reference

[`../server/README.md`](../server/README.md) covers Docker, the systemd
unit by hand, nginx/Caddy examples, every `ACTIVATION_*` knob, the machine
quota, approvals and revocation. The wire format is in
[`activation.md`](activation.md).
