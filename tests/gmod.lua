-- Regression: a Garry's Mod-shaped host (no loadstring/load; CompileString is
-- the only string compiler, and a C function) must be able to run a hidden
-- --anti-debug artifact.
--
-- History: the loader wraps CompileString in a Lua closure and stores it in
-- __ld. The anti-debug guard then saw a Lua closure in __ld (getinfo(__ld)
-- answer `Lua`, string.dump(__ld) succeeding) and refused the artifact on a
-- perfectly clean GLua host: "instrumentation detected" before any payload
-- ran. The loader now marks that adapter (__ld_adapter) and the two __ld
-- checks in the loader guard tolerate exactly it; every other check (pcall,
-- error, string.char, table.concat, bit.band) still applies to the adapter
-- full force, because a host may wrap those in Lua.
--
-- What the fake host here is and is not: it is the mockenv idea (one table
-- that is its own _G, the artifact resolves everything through it), with
-- loadstring/load/loadfile missing on purpose and CompileString provided as
-- the only string compiler -- the exact situation that tripped the guard.
-- GLua's CompileString is a C entry; no C function with that exact contract
-- (compile now, chunk on success, nil + message when handleErrors is false)
-- is reachable from Lua on this tree's LuaJIT (its loadstring/load is 5.2
-- compat and demands a string `mode` as argument 3), so the stand-in below is
-- a Lua closure speaking the same contract. The artifact cannot tell the
-- difference: the anti-debug guard looks at __ld (the adapter closure our
-- loader builds), never at __cs, which is all this regression pins. The
-- oracle is the same source on the real host.
--
-- History, take two: some embedders (Potassium et al.) provide a
-- `debug.getinfo` polyfill whose answer has NO `what` field (`debug.info`
-- reports [C] instead). The guard read `.what ~= 'C'` as instrumentation
-- and refused every clean host in that shape. The guard now refuses only
-- when `what` is a string that is not 'C'; hooks (__foreign_hook / the
-- loader's gethook classification) keep the stronger presence-based check.
-- `potassium_env` below pins that shape: the polyfill is consulted (a
-- counter proves it) and a max --anti-debug artifact runs to the oracle.
package.path = "./?.lua;" .. package.path

local protect = require("tools.luaprotect")

local passed, failed = 0, 0
local function test(name, fn)
    local ok, err = pcall(fn)
    if ok then
        passed = passed + 1
        print("ok   - " .. name)
    else
        failed = failed + 1
        print("FAIL - " .. name .. ": " .. tostring(err))
    end
end

local SOURCE = table.concat({
    "local total = 0",
    "for i = 1, 1000 do total = total + (i % 7) end",
    'print("GMOD-ORACLE-1a2b3c", total)',
    'return "GMOD-ORACLE-1a2b3c", total',
}, "\n")

local function oracle()
    local out = {}
    local env = setmetatable({}, { __index = _G })
    env.print = function(...)
        local parts = { n = select("#", ...) }
        for i = 1, parts.n do parts[i] = tostring((select(i, ...))) end
        out[#out + 1] = table.concat(parts, "\t")
    end
    local chunk = assert(loadstring(SOURCE, "=oracle"))
    setfenv(chunk, env)
    local r1, r2 = chunk()
    return { out = table.concat(out, "\n"), r1 = r1, r2 = r2 }
end

-- The GLua-shaped host: its own _G, a recording print, everything the VM
-- loader needs EXCEPT loadstring/load/loadfile; CompileString is a C
-- function (loadstring stands in for it). No `load`, no `loadstring`, no
-- `loadfile` anywhere.
local function gmod_env()
    local out = {}
    local env = {
        print = function(...)
            local parts = { n = select("#", ...) }
            for i = 1, parts.n do parts[i] = tostring((select(i, ...))) end
            out[#out + 1] = table.concat(parts, "\t")
        end,
        assert = assert, bit = bit, debug = debug, error = error,
        getmetatable = getmetatable, ipairs = ipairs, math = math,
        next = next, pairs = pairs, pcall = pcall, rawequal = rawequal,
        rawget = rawget, rawset = rawset, select = select,
        setmetatable = setmetatable, string = string, table = table,
        tonumber = tonumber, tostring = tostring, type = type,
        unpack = unpack, xpcall = xpcall,
        -- GLua's CompileString(src, identifier, handleErrors): compile now,
        -- return the chunk, or nil + message when handleErrors is false.
        -- Stands in for the host's C entry; see the header comment.
        CompileString = function(src, chunkname, handleErrors)
            local chunk, err = loadstring(src, chunkname or "chunk")
            if chunk then return chunk end
            if handleErrors == false then return nil, err end
            error(err, 2)
        end,
    }
    env._G = env
    return env, out
end

-- A Potassium-style host: the real stdlib plus loadstring/load as C
-- builtins, but `debug.getinfo` is a polyfill whose answer has no `what`
-- field (Potassium reports [C] via `debug.info` instead). `shim.calls`
-- counts the polyfill invocations so the test can prove the guard path
-- really went through it (a suite that never consults the polyfill would
-- prove nothing). gethook stays the real one: no hook installed, nil
-- answer -- the hook signal is out of scope for this fix, by design.
local function potassium_env()
    local env, out = gmod_env()
    env.loadstring = loadstring
    env.load = load
    local real_debug = debug
    local shim = { calls = 0 }
    local proxy = {}
    for k, v in pairs(real_debug) do proxy[k] = v end
    proxy.getinfo = function(...)
        shim.calls = shim.calls + 1
        local info = real_debug.getinfo(...)
        if type(info) == "table" then
            local copy = {}
            for k, v in pairs(info) do copy[k] = v end
            copy.what = nil -- the polyfill has no `what`; nil is not 'C'
            return copy
        end
        return info
    end
    env.debug = proxy
    return env, out, shim
end

local function run_in_env(artifact, env)
    local chunk, err = loadstring(artifact, "=artifact")
    if not chunk then return { ok = false, err = "load: " .. tostring(err) } end
    setfenv(chunk, env)
    local ok, r1, r2 = pcall(chunk)
    return {
        ok = ok,
        r1 = ok and r1 or nil,
        r2 = ok and r2 or nil,
        err = (not ok) and tostring(r1) or nil,
    }
end

local function build(opts)
    local text, info_or_err = protect.protect(SOURCE, opts)
    if not text then error("build failed: " .. tostring(info_or_err), 2) end
    return text
end

local want = oracle()
print("oracle: out=" .. want.out .. " r1=" .. tostring(want.r1) .. " r2=" .. tostring(want.r2))

test("a GLua host runs a hidden --anti-debug max artifact and gets the oracle result", function()
    local artifact = build({ preset = "max", seed = 7 }) -- anti_debug defaults on for max
    local env, out = gmod_env()
    local result = run_in_env(artifact, env)
    assert(result.ok, "artifact refused to run: " .. tostring(result.err))
    -- The anti-debug guard must not trip on our own CompileString adapter.
    assert(tostring(result.err) ~= "instrumentation detected",
        "guard tripped on the adapter (the regression)")
    assert(result.r1 == want.r1, "wrong r1: " .. tostring(result.r1))
    assert(result.r2 == want.r2, "wrong r2: " .. tostring(result.r2))
    assert(table.concat(out, "\n") == want.out, "printed output differs from the oracle")
end)

test("the same GLua host without --anti-debug runs the artifact (control)", function()
    local artifact = build({ preset = "max", seed = 7, anti_debug = false })
    local env, out = gmod_env()
    local result = run_in_env(artifact, env)
    assert(result.ok, "artifact refused to run: " .. tostring(result.err))
    assert(result.r1 == want.r1 and result.r2 == want.r2, "wrong result")
    assert(table.concat(out, "\n") == want.out, "printed output differs from the oracle")
end)

test("a GLua host with no compiler at all is refused loudly, with no payload leak", function()
    local artifact = build({ preset = "max", seed = 7 })
    local env = gmod_env()
    env.CompileString = nil
    local result = run_in_env(artifact, env)
    assert(not result.ok, "the artifact ran without any compiler")
    assert(tostring(result.err):find("protected chunk needs loadstring", 1, true),
        "refusal message changed or leaked: " .. tostring(result.err))
end)

test("a host that wraps pcall in Lua is still refused (loyalty control)", function()
    local artifact = build({ preset = "max", seed = 7 })
    local env = gmod_env()
    local real_pcall = pcall
    env.pcall = function(...) return real_pcall(...) end -- Lua closure, stranded on purpose
    local result = run_in_env(artifact, env)
    assert(not result.ok, "a Lua-wrapped pcall went undetected")
    assert(tostring(result.err):find("instrumentation detected", 1, true),
        "wrong refusal: " .. tostring(result.err))
end)

test("a host that wraps error in Lua is still refused (loyalty control)", function()
    -- error identity is deliberately NOT part of the loader guard (only pcall
    -- is); a host that wraps error in Lua is caught one layer out, by the
    -- runtime's self-hash: the frames no longer authenticate and the payload
    -- is refused as damaged. Fail-closed either way, and the payload never
    -- runs: that is what this control pins.
    local artifact = build({ preset = "max", seed = 7 })
    local env, out = gmod_env()
    local real_error = error
    env.error = function(...) return real_error(...) end
    local result = run_in_env(artifact, env)
    assert(not result.ok, "a Lua-wrapped error went undetected")
    local printed = table.concat(out, "\n")
    assert(not printed:find("GMOD-ORACLE-1a2b3c", 1, true),
        "the payload ran despite the wrapper: " .. printed)
    assert(result.r1 == nil and result.r2 == nil, "the payload returned values despite the wrapper")
end)

test("the GLua host really lacks loadstring/load/loadfile (the suite is not a no-op)", function()
    local env = gmod_env()
    assert(env.loadstring == nil, "loadstring leaked into the fake host")
    assert(env.load == nil, "load leaked into the fake host")
    assert(env.loadfile == nil, "loadfile leaked into the fake host")
    assert(type(env.CompileString) == "function", "CompileString missing")
end)

test("the CompileString stand-in speaks the GLua contract (chunk, or nil + message)", function()
    local env = gmod_env()
    local chunk = env.CompileString("return 1", "x", false)
    assert(type(chunk) == "function", "no chunk returned for a good source")
    local c, err = env.CompileString("this is not lua!!", "x", false)
    assert(c == nil and type(err) == "string", "compile error did not come back as nil + message")
end)

test("a Potassium-style host (getinfo without `what`) runs a max --anti-debug artifact", function()
    local artifact = build({ preset = "max", seed = 7 }) -- anti_debug on by default
    local env, out, shim = potassium_env()
    local result = run_in_env(artifact, env)
    assert(result.ok, "artifact refused to run: " .. tostring(result.err))
    assert(shim.calls > 0, "the getinfo polyfill was never consulted -- suite is a no-op")
    assert(result.r1 == want.r1 and result.r2 == want.r2, "wrong result")
    assert(table.concat(out, "\n") == want.out, "printed output differs from the oracle")
end)

test("the Potassium-style host still discriminates a C loadstring from a Lua one", function()
    -- The polyfill answers nil for everything, so the getinfo checks
    -- tolerate both shapes; what keeps the control meaningful is the
    -- dump check, which does NOT go through getinfo: a Lua closure where
    -- a C primitive is expected still faults string.dump and refuses.
    local artifact = build({ preset = "max", seed = 7 })
    local env, out = potassium_env()
    local real_pcall = pcall
    env.pcall = function(...) return real_pcall(...) end -- Lua closure over a C primitive
    local result = run_in_env(artifact, env)
    assert(not result.ok, "a Lua-wrapped pcall went undetected")
    local printed = table.concat(out, "\n")
    assert(not printed:find("GMOD-ORACLE-1a2b3c", 1, true),
        "the payload ran despite the wrapper: " .. printed)
end)

print(string.format("gmod: %d passed, %d failed", passed, failed))
os.exit(failed == 0 and 0 or 1)
