-- Integration tests for built artifacts under host-environment shapes.
--
-- The VM's hidden builds resolve every builtin at the call site instead of
-- naming one in the body, so how (and whether) an artifact can run depends on
-- what its host's environment looks like. This suite builds one `return 40+2`
-- artifact per dialect (lua51, luau) per build kind (visible, hidden) and runs
-- it under stub environments that model the documented host families:
--
--   gmod / gmod_bit / gmod_no_compile
--       GLua-shaped: `_G` IS the global table, getfenv/setfenv present,
--       optionally a `bit` library and a CompileString. Hidden builds PASS.
--   bag_getfenv_only / bag_stdlib
--       `_G` is a "bag" distinct from the chunk environment. The loader's
--       argument route resolves through the bag's `getfenv` (route 2) or
--       through stdlib values carried by the bag itself (route 1).
--       Hidden builds PASS.
--   roblox / roblox_no_bit32 / roblox_no_g
--       `_G` is a bag carrying NOTHING (or is absent), while the real
--       environment does have the stdlib. A hidden artifact can name no
--       builtin, so there is no route from the artifact to the stdlib:
--       hidden builds REFUSE at the up-front guard, visibly and with no
--       instruction executed, instead of faulting at a random dereference.
--       Visible builds still run (they name the builtins, the usual way).
--   bare
--       A host with no `_G` and no `getfenv` at all: both kinds refuse.
--       The visible build refuses with the documented message; the hidden
--       build cannot raise a message (it has no `error` at all) and faults
--       with "attempt to call a nil value" at the guard/fallback line.
--
-- The refusal messages are checked loosely (both accepted) so a future
-- version that can carry a message out of a fully dead host still passes.

if not (loadstring and setfenv) then
    print("skip: hoststubs requires Lua 5.1 semantics (loadstring/setfenv)")
    os.exit(0)
end

local vm = require("tools.luavm")

local total, failed = 0, 0
local function check(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then
        print("ok   - " .. name)
    else
        failed = failed + 1
        print("FAIL - " .. name .. ": " .. tostring(err))
    end
end

local source = "return 40 + 2"
local builds = {}
for _, dialect in ipairs({ "lua51", "luau" }) do
    for _, hide in ipairs({ false, true }) do
        builds[dialect .. (hide and "-hidden" or "-visible")] = vm.emit(
            vm.compile(source), "host.lua",
            { seed = 78, dialect = dialect, hide_runtime = hide })
    end
end

local stub_bit32 = rawget(_G, "bit32")
local real_loadstring = loadstring

local function base_env(extra)
    local env = {
        print = print, tostring = tostring, tonumber = tonumber, type = type,
        pcall = pcall, error = error, assert = assert, select = select,
        pairs = pairs, ipairs = ipairs, next = next, rawequal = rawequal,
        getmetatable = getmetatable, setmetatable = setmetatable,
        rawget = rawget, rawset = rawset,
        table = table, string = string, math = math,
        coroutine = coroutine, unpack = unpack,
    }
    for k, v in pairs(extra or {}) do env[k] = v end
    return env
end

local compile_adapter = function(s, name, handleErrors)
    local f, e = real_loadstring(s, name)
    if f then return f end
    if handleErrors == false then return nil, e end
    error(e, 0)
end

local bit_synth = stub_bit32 and {
    band = stub_bit32.band, bor = stub_bit32.bor, bxor = stub_bit32.bxor,
    bnot = stub_bit32.bnot, lshift = stub_bit32.lshift,
    rshift = stub_bit32.rshift, arshift = stub_bit32.arshift,
    rol = stub_bit32.lrotate, ror = stub_bit32.rrotate,
    bswap = stub_bit32.byteswap,
    tobit = function(v) return stub_bit32.band(v, 4294967295) end,
} or nil

local shapes = {}
shapes.gmod = function()
    local env = base_env({
        os = { clock = os.clock, time = os.time },
        getfenv = getfenv, setfenv = setfenv,
        CompileString = compile_adapter,
    })
    env._G = env
    return env
end
shapes.gmod_bit = function()
    local env = base_env({
        os = { clock = os.clock, time = os.time },
        getfenv = getfenv, setfenv = setfenv,
        bit = bit_synth,
        CompileString = compile_adapter,
    })
    env._G = env
    return env
end
shapes.gmod_no_compile = function()
    local env = base_env({
        os = { clock = os.clock, time = os.time },
        getfenv = getfenv, setfenv = setfenv,
    })
    env._G = env
    return env
end
shapes.bag_getfenv_only = function()
    local env = base_env({
        os = { clock = os.clock, time = os.time },
        getfenv = getfenv, setfenv = setfenv,
    })
    env._G = { getfenv = getfenv } -- bag carrying ONLY getfenv: route 2 alone
    return env
end
shapes.bag_stdlib = function()
    local env = base_env({
        os = { clock = os.clock, time = os.time, date = os.date, difftime = os.difftime },
        getfenv = getfenv, setfenv = setfenv,
        bit32 = stub_bit32,
    })
    local bag = {}
    for k, v in pairs(env) do bag[k] = v end
    bag._G = bag
    env._G = bag
    return env
end
shapes.roblox = function()
    local env = base_env({
        bit32 = stub_bit32,
        os = { clock = os.clock, time = os.time, date = os.date, difftime = os.difftime },
        getfenv = getfenv, setfenv = setfenv,
    })
    env._G = {} -- Roblox: _G is a shared bag, NOT the global table
    return env
end
shapes.roblox_no_bit32 = function()
    local env = base_env({
        os = { clock = os.clock, time = os.time, date = os.date },
        getfenv = getfenv, setfenv = setfenv,
    })
    env._G = {}
    return env
end
shapes.roblox_no_g = function()
    return base_env({
        bit32 = stub_bit32,
        os = { clock = os.clock, time = os.time, date = os.date },
        getfenv = getfenv, setfenv = setfenv,
    })
end
shapes.bare = function()
    return base_env({ os = { clock = os.clock, time = os.time } })
end

local function run_in(artifact, make_env)
    local chunk, lerr = loadstring(artifact, "@hoststubs")
    assert(chunk, lerr)
    setfenv(chunk, make_env())
    return pcall(chunk)
end

local function refusal_class(err)
    if type(err) ~= "string" then return false end
    return err:find("protected chunk needs its host", 1, true) ~= nil
        or err:find("attempt to call a nil value", 1, true) ~= nil
end

local visible_pass = { gmod = true, gmod_bit = true, gmod_no_compile = true,
    bag_getfenv_only = true, bag_stdlib = true,
    roblox = true, roblox_no_bit32 = true, roblox_no_g = true }
local hidden_pass = { gmod = true, gmod_bit = true, gmod_no_compile = true,
    bag_getfenv_only = true, bag_stdlib = true }
-- Which shapes each build kind refuses on.
local visible_refuse = { bare = true }
local hidden_refuse = { roblox = true, roblox_no_bit32 = true, roblox_no_g = true, bare = true }

for name, artifact in pairs(builds) do
    local hidden = name:find("hidden", 1, true) ~= nil
    local pass_set = hidden and hidden_pass or visible_pass
    local refuse_set = hidden and hidden_refuse or visible_refuse
    for shape, make in pairs(shapes) do
        check(name .. " on " .. shape, function()
            local ok, err = run_in(artifact, make)
            if pass_set[shape] then
                assert(ok, "expected a pass, got: " .. tostring(err))
                assert(err == 42, "expected 42, got: " .. tostring(err))
            else
                assert(refuse_set[shape], "unclassified expectation for shape " .. shape)
                assert(not ok, "expected a refusal, ran to " .. tostring(err))
                assert(refusal_class(err),
                    "refusal did not come from the documented channel: " .. tostring(err))
            end
        end)
    end
end


-- Anti-debug builds under hook-shaped hosts.
-- A stock GMod install runs with an AMBIENT debug hook (engine or addon); a
-- guard that refuses on any non-nil debug.gethook() would refuse every honest
-- host. The discriminator pins shape, not host: an engine hook is a C
-- function (what debug.getinfo reports as 'C'), a debugger hook (mobdebug &
-- friends) is a Lua closure. These shapes pin that matrix. Two build layouts
-- are covered:
--   hidden (the max-preset layout) -- the loader's own hook check runs first,
--     before any payload is decoded; the inner runtime chunk compiles with the
--     host's global environment (Lua 5.1 default), so the stubbed env sees only
--     the loader's call. That is the boundary between what embedding games can
--     stub and what they cannot, and it is pinned here on purpose.
--   visible single chunk -- the runtime guard code is in the same chunk, so
--     the stubbed env sees both the entry check (first gethook call) and the
--     in-loop sampled guard (second gethook call), and they are pinned apart.
local anti_hidden = vm.emit(
    vm.compile("return 40 + 2"), "anti-hidden.lua",
    { seed = 79, dialect = "lua51", anti_debug = true })
local anti_visible = vm.emit(
    vm.compile("return 40 + 2"), "anti-visible.lua",
    { seed = 79, dialect = "lua51", anti_debug = true,
      hide_runtime = false, rename_runtime = false })

local real_getinfo = debug.getinfo
local c_hook = tostring -- a C function; the engine shape (lua_sethook)
local lua_hook = function() end -- a Lua closure; the mobdebug shape

local function hook_env(make_debug)
    local env = base_env({
        os = { clock = os.clock, time = os.time },
        getfenv = getfenv, setfenv = setfenv,
        debug = make_debug(),
    })
    env._G = env
    return env
end

-- Hidden (max-preset) layout: the loader's hook check is the first thing a
-- foreign hook trips over, before the payload is decoded or the runtime chunk
-- is compiled.
check("anti-debug hidden build / no hook runs clean", function()
    local ok, err = run_in(anti_hidden, function()
        return hook_env(function()
            return { gethook = function() return nil end, getinfo = real_getinfo }
        end)
    end)
    assert(ok and err == 42, "no hook should run, got: " .. tostring(err))
end)

check("anti-debug hidden build / C hook (engine shape) runs clean", function()
    local ok, err = run_in(anti_hidden, function()
        return hook_env(function()
            return { gethook = function() return c_hook end, getinfo = real_getinfo }
        end)
    end)
    assert(ok and err == 42, "a C hook must be tolerated, got: " .. tostring(err))
end)

check("anti-debug hidden build / Lua hook (mobdebug shape) is refused before any payload runs", function()
    local calls = 0
    local ok, err = run_in(anti_hidden, function()
        return hook_env(function()
            return { gethook = function() calls = calls + 1 return lua_hook end, getinfo = real_getinfo }
        end)
    end)
    assert(not ok and tostring(err):find("instrumentation detected", 1, true),
        "a Lua hook must be refused, got: " .. tostring(err))
    assert(calls == 1, "the loader's check must trip on the first gethook call, got " .. calls)
end)

-- Visible single-chunk layout: no loader in between, so both the entry check
-- and the in-loop sampled guard are observable from the stubbed env.
check("anti-debug single chunk / no hook runs clean", function()
    local ok, err = run_in(anti_visible, function()
        return hook_env(function()
            return { gethook = function() return nil end, getinfo = real_getinfo }
        end)
    end)
    assert(ok and err == 42, "no hook should run, got: " .. tostring(err))
end)

check("anti-debug single chunk / C hook (engine shape) runs clean", function()
    local calls = 0
    local ok, err = run_in(anti_visible, function()
        return hook_env(function()
            return { gethook = function() calls = calls + 1 return c_hook end, getinfo = real_getinfo }
        end)
    end)
    assert(ok and err == 42, "a C hook must be tolerated, got: " .. tostring(err))
    assert(calls >= 2, "both the entry check and the sampled guard must have run, got " .. calls)
end)

check("anti-debug single chunk / Lua hook is refused at entry", function()
    local calls = 0
    local ok, err = run_in(anti_visible, function()
        return hook_env(function()
            return { gethook = function() calls = calls + 1 return lua_hook end, getinfo = real_getinfo }
        end)
    end)
    assert(not ok and tostring(err):find("instrumentation detected", 1, true),
        "a Lua hook must be refused, got: " .. tostring(err))
    assert(calls == 1, "the entry guard must trip on the first gethook call, got " .. calls)
end)

-- The entry check sees nil; the hook is a Lua closure from the second call
-- on. Only the in-loop sampled guard (the second gethook call) can refuse.
check("anti-debug single chunk / Lua hook installed after entry is caught by the sampled guard", function()
    local calls = 0
    local ok, err = run_in(anti_visible, function()
        return hook_env(function()
            return { gethook = function()
                calls = calls + 1
                if calls == 1 then return nil end
                return lua_hook
            end, getinfo = real_getinfo }
        end)
    end)
    assert(not ok and tostring(err):find("instrumentation detected", 1, true),
        "a hook installed after entry must still be refused, got: " .. tostring(err))
    assert(calls == 2, "the sampled guard must refuse, got " .. calls .. " gethook call(s)")
end)

-- Unclassifiable: no debug.getinfo to say what the hook is. Refused,
-- exactly as before the discriminator existed -- the guard never fails open.
check("anti-debug single chunk / hook with no getinfo to classify it is refused", function()
    local ok, err = run_in(anti_visible, function()
        return hook_env(function()
            return { gethook = function() return c_hook end } -- no getinfo at all
        end)
    end)
    assert(not ok and tostring(err):find("instrumentation detected", 1, true),
        "an unclassifiable hook must be refused, got: " .. tostring(err))
end)

check("anti-debug loader / hook with no getinfo to classify it is refused", function()
    local ok, err = run_in(anti_hidden, function()
        return hook_env(function()
            return { gethook = function() return c_hook end } -- no getinfo at all
        end)
    end)
    assert(not ok and tostring(err):find("instrumentation detected", 1, true),
        "an unclassifiable hook must be refused, got: " .. tostring(err))
end)

-- A broken debug library reports no hook rather than a foreign one: the
-- pre-fix behavior, kept on purpose.
check("anti-debug single chunk / gethook that errors is not detected", function()
    local ok, err = run_in(anti_visible, function()
        return hook_env(function()
            return { gethook = function() error("boom") end, getinfo = real_getinfo }
        end)
    end)
    assert(ok and err == 42, "an erroring gethook must not refuse, got: " .. tostring(err))
end)

print(string.format("\n%d/%d host-stub checks passed", total - failed, total))
os.exit(failed == 0 and 0 or 1)
