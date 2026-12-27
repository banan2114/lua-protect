# Getting Started

A step-by-step path from an empty machine to a protected script. There are
three levels, and each builds on the previous one:

1. **Plain VM protection** — no C compiler, no server. Five minutes.
2. **Native module** — the decryption key lives in a compiled `.so`/`.dll`
   instead of in the Lua file.
3. **Activation server** — the artifact asks your server for a lease before
   it will run, and works offline from a cached lease between checks.

Everything below is also reachable through the one front door,
`manage.sh` in the repository root: launch it with no arguments
(`sh manage.sh`, `./manage.sh`) and it becomes a small CLI -- a colored
banner (big ANSI-shadow block letters in a blood-red gradient on
wide terminals, a compact figlet on narrower ones), centered in the window, a header showing the LuaJIT version and
whether your server answers, then a menu you drive with the arrow keys
(up/down or
`j`/`k`, Enter to select, `q`, Esc or Ctrl-D to quit; the list wraps
around and typing a digit jumps straight to that item). Like nano, the
menu draws on the alternate screen, so nothing lands in your scrollback
and your shell screen comes back exactly as it was when you leave --
menu actions run inside that same buffer, so the screen never flips to
your shell and back. The items follow the workflow -- `Protection >`,
`Server >`, then Doctor, Clean and Explain an error -- and the
menu loops back after each
action. Without a usable terminal (pipes, `TERM=dumb`, or a window
smaller than 72x22) it automatically falls back to the classic
numbered prompt, quit with `0`/`q`; `LP_MENU=numbers` forces that form, `LP_MENU=arrows` asks for
the arrow form. Resizing the window while the arrow menu is open repaints
the block for the new size (and switches to the numbered form below
72x22). Every step below is also a
subcommand of it (`sh manage.sh protect app.lua`, `sh manage.sh clean`,
`sh manage.sh server-setup`, `sh manage.sh approve --hwid HEX --days 30`,
`sh manage.sh explain`,
`sh manage.sh protect --online|--lease|--offline [script] [--target windows|host]`)
for scripting. The top level is short: `Protection >` (Online Mode --
real protection, the code lives on the server and needs internet every
run; Lease only -- the server checks the license once and the app runs
offline until it expires; Offline -- no server at all, just hides the
code), `Server >` (status, approving a machine, running the server,
setup, revoking a build), Doctor, Clean and Explain an error (paste a crash
report from a `--pdb` build, get the source line back -- read-only, and the
only one of them that needs no build). Each protection flow asks
for exactly two things -- which `.lua` file to build, and which computer
the app will run on: a `Build for: Windows` / `This computer` screen,
with `Build for: Windows` first and selected by default (Enter means
Windows; `this` or `host` means this computer). From the CLI the same
choice is `--target windows|host` on the flow; with no flag the default
is Windows. The flow decides the rest
from `server-data/config.env` (creating it with defaults when missing)
and writes the result to `dist/<name>-<target>/` (e.g.
`dist/app-windows/`, `dist/app-linux/`, `dist/app-macos/`) with a
`RUN.txt` that names the module file(s) to keep next to the artifact.
If `server-data/config.env` has no `ACTIVATION_URL`, the guided Online
and Lease builds use the global IPv4 of this computer when there is
one (saved to the config); otherwise Online on a terminal asks for the
domain (Enter = auto-detect), everything else falls back to loopback.
Plain-http detected addresses are built only via the explicit
`--allow-insecure-http` opt-in (with a warning); for the internet, use
Server setup with a domain.
The steps
spell the underlying commands out because that
is where the details live; `manage.sh` only delegates to them.

## 0. Install the tools

You need `git` and LuaJIT 2.1+ on the build machine:

```sh
sudo apt install luajit git        # Debian / Ubuntu
brew install luajit git            # macOS
```

Windows: download LuaJIT from [luajit.org](https://luajit.org), unzip it
anywhere, and put that folder on your `PATH` (or call the full path to
`luajit.exe` everywhere below). Check:

```sh
luajit -v   # LuaJIT 2.1.x
```

Two more tools, only for the later levels:

- a C compiler, for the native module (level 2): `sudo apt install build-essential`
  on Linux, `xcode-select --install` on macOS. On Windows,
  `native\build-windows.bat` finds Visual Studio or MinGW by itself
  (or `winget install -e --id BrechtSanders.WinLibs.POSIX.UCRT`).
- Python 3.10+, for the activation server (level 3): `python3 --version`.

## 1. Clone and check

```sh
git clone https://github.com/banan2114/lua-protect && cd lua-protect
luajit tests/smoke.lua   # quick sanity check, a few seconds
make test                # optional: the full suite (minutes)
```

Builds collect garbage (`dist/`, the compiled module and generated headers
in `native/`, editor backups like `app.lua.save`). `make clean`
(`sh tools/clean.sh`, `--dry-run` to preview) removes exactly that --
regenerable outputs only: it never touches `server-data/` (keys and
subscriptions), tracked files, or unrecognized files of yours. Do not
substitute `git clean -fdx`: that one *would* eat `server-data/`.

## 2. Protect a script (no native module)

```sh
luajit tools/luaprotect.lua app.lua -o dist/app.lua --preset balanced
luajit tools/luaprotect.lua app.lua -o dist/app.max.lua --preset max

luajit dist/app.lua      # runs exactly like the original
```

`balanced` is the everyday choice; `max` hides more and costs more speed.
The preset table is in the [README](../README.md#presets).

Other Lua dialects are detected automatically from obvious signs (Luau
types/interpolation/`continue`, CfxLua `<const>`/backtick hashes, Lua 5.3
`//`, `*.luau`/`fxmanifest.lua` names); anything ambiguous stays `lua51`
(LuaJIT). Pin `--dialect` whenever the target is not obvious from the
source:

```sh
luajit tools/luaprotect.lua app.lua -o dist/app.52.lua   --dialect lua52 --preset max
luajit tools/luaprotect.lua app.lua -o dist/app.53.lua   --dialect lua53 --preset max
luajit tools/luaprotect.lua app.lua -o dist/app.luau.lua --dialect luau  --preset max
luajit tools/luaprotect.lua app.lua -o dist/app.54.lua   --dialect cfxlua --preset max
```

## 3. Native module (key outside the artifact)

The payload key now lives inside a compiled module, so a static read of
the `.lua` file gives an attacker nothing to decrypt with. LuaJIT hosts
only (`--dialect lua51`). Build the module once per project:

```sh
make native-secret   # Linux/macOS: generate native/secret.key
make native          # build native/libox.so (or .dylib on macOS)
```

```bat
native\build-windows.bat   rem Windows: builds native\ox.dll, finds MSVC or MinGW
```

No Windows machine handy? A Linux/macOS box can cross-compile the Windows
DLL with MinGW (`sudo apt install gcc-mingw-w64-x86-64`); the build
command in step 5 uses `--native-cc "sh native/build-windows.sh"` for that.

Then protect with the module:

```sh
luajit tools/luaprotect.lua app.lua -o dist/app.lua --preset max \
  --native-lib native/libox.so --native-guard --native-sealed
```

At run time the module must sit next to the artifact — or add
`--native-embed` and it travels inside the single `.lua` file. A module
built for one OS does not load on another; cross-building (above) is the
way to produce a Windows DLL from Linux. Details:
[`native-module.md`](native-module.md) and [`../native/README.md`](../native/README.md).

## 4. Activation server (optional, but needed for leases)

The server issues signed leases; a gated artifact refuses to run without
one (a cached lease covers the offline gaps). Server side is one Python
file, standard library only.

**Fastest way (Linux)** — one interactive script asks a few questions
(hostname/IP, ports, lease length, approval mode), then installs Caddy
with a TLS certificate, writes the systemd unit, starts everything and
verifies both health endpoints:

```sh
sudo sh server/setup.sh
```

**Manual way** — the same pieces by hand, on any OS with Python 3.10+:

```sh
make server-init     # creates keys and server-data/config.env
make server-doctor   # validates configuration and prints fixes
make server-run      # starts the server (foreground; Ctrl-C stops)
make server-status   # queries health and admin summary
```

On Windows: `server\start-windows.bat`, and
`powershell -ExecutionPolicy Bypass -File server\smoke.ps1` proves the
server signs leases with the right key (it does not prove a module
accepts them — only a real run does).

Three rules that bite everyone the first time:

- **Signed builds carry their own module secret.** With
  `server-data/signer.key` present (the normal setup), `protect.sh` mints
  a fresh random module secret for every artifact -- the module is then
  built with that, not with `server-data/secret.key` -- and leases are
  verified by their Ed25519 signature alone, so reversing one build's
  secret out of its DLL teaches nothing about any other build. Only
  unsigned (HMAC-only) builds still need the module secret to equal the
  server's: there, mismatch = every lease refused.
- **The public URL must be `https://`** (the builder refuses plain `http://`
  except on loopback). The server speaks plain HTTP on purpose; put a TLS
  terminator in front (the setup script's Caddy, or your own
  nginx/Caddy/LB). Loopback `http://127.0.0.1:...` is fine for local tests.
  A bare IP is not enough either: Caddy serves IPs with its own internal
  CA certificate, which clients refuse -- use a domain, or the
  `<ip>.nip.io` wildcard-DNS name the setup script offers for IP answers.
- **`--native-cc` is not optional in step 5**: it rebuilds the module with
  the activation gate compiled in.

Full reference: [`server.md`](server.md) and [`../server/README.md`](../server/README.md).
To remove the whole setup again (service, Caddy block and certificates --
e.g. before moving to another domain), see "Rolling back" in
[`server.md`](server.md): `sudo sh server/uninstall.sh`.

## 5. Build with activation, then run it

On Linux/macOS/Windows (Git Bash or MSYS2 `sh`) the whole step is one
interactive helper -- it asks for the script, the activation URL and the
preset, sets the module secret (fresh per build for signed leases,
aligned with `server-data/secret.key` for unsigned ones), rebuilds
the module and builds the artifact:

```sh
sh tools/protect.sh app.lua        # or: make protect
```

Every question has a working default, so pressing Enter through the
helper builds a ready artifact: it guesses the script (`app.lua`, then
`main.lua`, then the only root-level `*.lua`), defaults the activation
URL to the public one `server/setup.sh` saved in `server-data/config.env`
as `ACTIVATION_URL` (a bare `host[:port]` is accepted too -- `https://`
and `/activate` are added for you), and packs the module into the single
output file by default: one `.lua` to hand over, nothing beside it (on
Windows the loader unpacks the DLL under `%TEMP%` at start). Embed needs
a VM preset (`balanced` or `max`, not `fast`); answer no at its prompt
(or pass `--no-embed`) for the old two-file layout, module copied beside
the output.

On Windows the build scripts also compile a 32-bit twin (`native/ox32.dll`)
when a 32-bit compiler is at hand (`i686-w64-mingw32-gcc`, a multilib
`gcc -m32`, or MSVC via `vcvarsall x86`), and the helper embeds both: the
loader picks by host bitness, because most Windows LuaJITs are 32-bit and
refuse an x64 DLL outright. Cross-building from a Linux or macOS host is
`--target windows` on the helper (the guided Protection flows pass it
whenever Windows is the picked target, which is the default): it drives
`native/build-windows.sh` for both DLLs, installs the
MinGW-w64 cross compilers with `apt-get` when run as root on
Debian/Ubuntu, and refuses to ship a 64-bit-only artifact when the twin
cannot be built -- a Windows-host build without the flag keeps the
warn-and-continue behavior. If the loader
still cannot load the module, the error carries the OS reason after the
colon -- a bitness mismatch reads `%1 is not a valid Win32 application`,
and a freshly extracted DLL that antivirus quarantined in `%TEMP%` reads
as not found.

(Answers can be preset -- `LP_URL=... LP_YES=1 sh tools/protect.sh app.lua`
-- which is also how it is tested.) The long command it runs for you, and
the Windows variant, are below; nothing changes if you type them yourself:

```sh
luajit tools/luaprotect.lua app.lua -o dist/app.lua --preset max \
  --native-lib native/libox.so --native-secret native/secret.key \
  --native-cc "make native-force" \
  --activate-url https://lic.example.com/activate \
  --activate-sign-key server-data/signer.key
```

Windows variant (module built for Windows, from either OS;
`tools/protect.sh --target windows` runs exactly this command, building
both modules first) -- with `--native-embed` this is the one-file form:
`dist/app.lua` alone is the whole delivery, no `ox.dll` beside it (drop
`--native-embed` if your host wants the DLLs as separate files: both
ship beside the artifact and the loader picks by host bitness):

```sh
luajit tools/luaprotect.lua app.lua -o dist/app.lua --preset max \
  --native-lib native/ox.dll --native-lib32 native/ox32.dll \
  --native-secret native/secret.key \
  --native-cc "sh native/build-windows.sh" \
  --activate-url https://lic.example.com/activate \
  --activate-sign-key server-data/signer.key --native-embed
```

(`--native-secret` and `--activate-sign-key` point at the files on this
build machine; copy them from the server if the build happens elsewhere.
On Windows the cc command is `native\build-windows.bat` instead; the
helper takes the `.sh` form because it runs under `sh`.)

No transport flag needed: the artifact POSTs in-process (WinHTTP on
Windows, libcurl on Linux/macOS; a host-provided `_G.__lp_activate`
callback is tried first). First run talks to the server and writes the
lease cache (`~/.lua-protect-<fp>.lease`, `%USERPROFILE%\.lua-protect-<fp>.lease`
on Windows). Later starts use the cache until the lease (plus
`--activate-grace`, if set) runs out. Delete the cache while the server
is down and the artifact fails with `damaged payload` — that is the gate
working, not a broken build.

If approval mode is on, the first machine waits: approve it with
`luajit tools/server.lua approve --hwid <hex>` (see `luajit tools/server.lua status`).
Add `--days 30` to approve for 30 days only -- a subscription the server
enforces by capping the lease and answering `error=expired` afterwards;
approve again to renew.
Pull a build's leases back with `revoke --fp <fp>` (the build prints `fp`).

## 6. Where to go next

- [`native-module.md`](native-module.md) — module flags in detail.
- [`server.md`](server.md) — server knobs and day-to-day admin commands.
- [`activation.md`](activation.md) — the wire protocol, transports, offline cache.
- [`api.md`](api.md) — builder API and the `info` result.
- [`troubleshooting.md`](troubleshooting.md) — what each error message means.
