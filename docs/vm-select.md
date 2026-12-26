# Selective VM Mode (`--vm selective | except`)

Virtualize only security-critical functions while keeping hot loops in native LuaJIT:

```lua
-- luaprotect: vm
local function check_license(k) return VALID[k] == true end
local function hot(n) local s = 0 for i = 1, n do s = s + i end return s end
```

```sh
luajit tools/luaprotect.lua app.lua -o dist/app.lua --vm selective
luajit tools/luaprotect.lua app.lua -o dist/app.lua --vm except
luajit tools/luaprotect.lua app.lua -o dist/app.lua --vm selective --vm-fns check_license
```

- Read-only chunk locals are bridged across the boundary; reassigned locals are rejected with the variable name.
- Available for `--dialect lua51` only.
- Cannot be combined with `--@vm` attributes (`--vm selective|except` and the per-function tiers are two split mechanisms for one chunk); the literal `--@vm` is reserved — see `docs/api.md` (Per-function VM tiers).
