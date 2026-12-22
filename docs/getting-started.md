# Getting Started

Step-by-step guide to protecting a Lua script with `lua-protect`.

## 1. Plain VM protection (no native module)

Requires LuaJIT 2.1+ on the build machine.

```sh
git clone https://github.com/banan2114/lua-protect && cd lua-protect
make test

# Default (LuaJIT / Lua 5.1)
luajit tools/luaprotect.lua app.lua -o dist/app.lua --preset balanced

# Maximum VM hiding
luajit tools/luaprotect.lua app.lua -o dist/app.max.lua --preset max

# Other Lua dialects: detected automatically from obvious signs (Luau types /
# interpolation / `continue`, CfxLua `<const>` / backtick hashes, Lua 5.3 `//`,
# `*.luau` / `fxmanifest.lua` names); plain Lua 5.1 stays lua51.
# Pin --dialect explicitly whenever the target is not obvious from the source.
# Other Lua dialects (pure Lua VM output)
luajit tools/luaprotect.lua app.lua -o dist/app.52.lua   --dialect lua52 --preset max
luajit tools/luaprotect.lua app.lua -o dist/app.53.lua   --dialect lua53 --preset max
luajit tools/luaprotect.lua app.lua -o dist/app.luau.lua --dialect luau  --preset max
luajit tools/luaprotect.lua app.lua -o dist/app.54.lua   --dialect cfxlua --preset max
```

Run the output exactly like the original script:

```sh
luajit dist/app.lua
```

## 2. Native module (key outside the artifact)

LuaJIT hosts only (`--dialect lua51`). Requires `cc` (Linux/macOS) or MSVC (Windows).

```sh
make native-secret
make native

luajit tools/luaprotect.lua app.lua -o dist/app.lua --preset max \
  --native-lib native/libox.so --native-guard --native-sealed
```

To bundle the `.so`/`.dll` into a single Lua file, add `--native-embed`.

## 3. Activation server (leases & online payload)

```sh
make server-init     # creates keys and server-data/config.env
make server-doctor   # checks configuration
make server-run      # starts the server
```

Then build with `--activate-url http://127.0.0.1:8080/activate` and `--activate-sign-key server-data/issuer.pub`.
See [`server.md`](server.md) and [`activation.md`](activation.md) for the full protocol.
