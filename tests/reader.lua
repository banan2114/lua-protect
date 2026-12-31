-- Reader detection (--anti-reader): what a dump tool touches and what happens
-- to the run that is being read.
--
-- The layering under test:
--   1. the environment was hooked *before* the artifact started (string.dump or
--      a debug primitive is a Lua wrapper, not the C function it is in a stock
--      host) -- the payload never opens;
--   2. the sandbox points one of them at the runtime -- the call is refused and
--      the key is poisoned, so the run ends as "damaged payload";
--   3. our wrapper is replaced to get it out of the way -- noticed at the next
--      check.
-- And the other half, which matters just as much: ordinary introspection from
-- inside the sandbox (debug.getinfo, debug.getupvalue on a host function) still
-- works and is not reported.

package.path = "./?.lua;" .. package.path

local native = require("tools.native")
local luaprotect = require("tools.luaprotect")

local passed, failed, skipped = 0, 0, 0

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

local function skip(name, why)
    skipped = skipped + 1
    print("skip - " .. name .. " (" .. why .. ")")
end

local function sh(command)
    local result = os.execute(command)
    return result == 0 or result == true
end

local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-reader"
sh("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")

local function read_file(path)
    local file = io.open(path, "rb")
    if not file then return nil end
    local data = file:read("*a")
    file:close()
    return data
end

local function write_file(path, data)
    local file, err = io.open(path, "wb")
    assert(file, err)
    file:write(data)
    file:close()
end

local INTERP = arg and arg[-1] or "luajit"

-- One runner for every case: an optional prelude (the "host" that may be
-- hooked before the artifact starts) and then the artifact itself.
local RUNNER = DIR .. "/runner.lua"
write_file(RUNNER, table.concat({
    "local prelude, target = ...\n",
    "if prelude and prelude ~= '' then dofile(prelude) end\n",
    "assert(loadfile(target))()\n",
}))

local function run(target, prelude)
    local pipe = io.popen("'" .. INTERP .. "' '" .. RUNNER .. "' '" ..
        (prelude or "") .. "' '" .. target .. "' 2>&1")
    local output = pipe:read("*a")
    pipe:close()
    return (output:gsub("%s+$", ""))
end

local function have_compiler()
    return sh("cc --version >/dev/null 2>&1") or sh("gcc --version >/dev/null 2>&1")
end
local COMPILER = have_compiler() and (sh("cc --version >/dev/null 2>&1") and "cc" or "gcc") or nil

local SECRET_PATH = DIR .. "/secret.key"
local SECRET = native.write_secret(SECRET_PATH)
assert(SECRET and #SECRET == 32, "could not write a secret")

local LIB = DIR .. "/libox.so"
local function build_module()
    local work = DIR .. "/build"
    sh("mkdir -p '" .. work .. "'")
    write_file(work .. "/ox_secret.h", native.header(SECRET))
    write_file(work .. "/ox.c", read_file("native/ox.c"))
    os.remove(work .. "/ox_build.inc")
    os.remove(work .. "/ox_rt.inc")
    assert(sh(COMPILER .. " -O2 -fPIC -shared -o '" .. LIB .. "' '" .. work .. "/ox.c'"),
        "compiler failed for " .. LIB)
end

local function build(source, options)
    local merged = {
        preset = "max", seed = 4242,
        native_lib = LIB, native_secret = SECRET_PATH,
    }
    for key, value in pairs(options or {}) do merged[key] = value end
    return luaprotect.protect(source, merged)
end

-- The program under test: enough calls and enough steps that a detection has
-- somewhere to land, and one line per behaviour so a partial run is visible.
local PROGRAM = table.concat({
    "local s = 0 for i = 1, 300 do s = s + i end",
    "print('ran', s)",
    "",
}, "\n")

if not (COMPILER and jit and jit.os == "Linux") then
    skip("the reader detection", "needs a C compiler on Linux")
    print(string.format("\n%d/%d reader tests passed, %d skipped", passed, passed + failed, skipped))
    os.exit(0)
end

build_module()

-- The max preset defaults --bind-digest on since the default flip, and the
-- digest refuses a host whose dump hook it cannot trust *before* the reader
-- detection gets its turn. These rows are about the anti-reader path, so the
-- digest is pinned off here; the refusal the default produces on this same
-- hooked host is pinned in the test after them.
local CLEAN = DIR .. "/clean.lua"
write_file(CLEAN, assert(build(PROGRAM, { anti_reader = true, bind_digest = false })))
local PLAIN = DIR .. "/plain.lua"
write_file(PLAIN, assert(build(PROGRAM, {})))

local REFERENCE = run(PLAIN)
assert(REFERENCE:find("ran\t45150", 1, true), "the plain artifact does not run: " .. REFERENCE)

test("a clean host runs the artifact unchanged", function()
    local out = run(CLEAN)
    assert(out == REFERENCE, "the reader detection changed the output: " .. out)
end)

test("ordinary introspection is not reported", function()
    local source = table.concat({
        "local info = debug.getinfo(1, 'S')",
        "print('what', type(info), info and info.what)",
        "print('up', debug.getupvalue(print, 1))",
        "local s = 0 for i = 1, 300 do s = s + i end",
        "print('ran', s)",
        "",
    }, "\n")
    local path = DIR .. "/introspect.lua"
    write_file(path, assert(build(source, { anti_reader = true })))
    local out = run(path)
    assert(out:find("ran\t45150", 1, true), "legitimate introspection stopped the run: " .. out)
    assert(out:find("what\ttable\tmain", 1, true), "debug.getinfo lost its answer: " .. out)
end)

test("a host hooked before the artifact is refused", function()
    -- The dumper everybody writes first: wrap string.dump, then load the chunk
    -- and keep what it dumps. The stock string.dump is a C function; a Lua
    -- closure in its place is the signal.
    local prelude = DIR .. "/hooked-dump.lua"
    write_file(prelude, table.concat({
        "local orig = string.dump\n",
        "string.dump = function(f) return orig(f) end\n",
    }))
    local out = run(CLEAN, prelude)
    assert(not out:find("ran", 1, true), "the artifact ran under a pre-hooked string.dump: " .. out)
    assert(out:find("payload", 1, true), "it died without saying why: " .. out)
end)

test("max default: a pre-hooked dump host is refused by the digest, by name", function()
    -- Same hooked host as above, but on the artifact the max preset builds
    -- today (digest on). The layered refusal is the point: the digest answers
    -- first and names its flag instead of dying quietly.
    local path = DIR .. "/digest-clean.lua"
    write_file(path, assert(build(PROGRAM, { anti_reader = true })))
    local prelude = DIR .. "/hooked-dump-digest.lua"
    write_file(prelude, table.concat({
        "local orig = string.dump\n",
        "string.dump = function(f) return orig(f) end\n",
    }))
    local out = run(path, prelude)
    assert(not out:find("ran", 1, true), "the artifact ran under a pre-hooked string.dump: " .. out)
    assert(out:find("bind digest", 1, true), "the defaulted digest did not answer: " .. out)
end)

test("a host that hooked a debug reader is refused", function()
    local prelude = DIR .. "/hooked-debug.lua"
    write_file(prelude, table.concat({
        "local orig = debug.getupvalue\n",
        "debug.getupvalue = function(f, n) return orig(f, n) end\n",
    }))
    local out = run(CLEAN, prelude)
    assert(not out:find("ran", 1, true), "the artifact ran under a hooked debug.getupvalue: " .. out)
end)

test("a debug hook installed from inside the sandbox stops the run", function()
    local source = table.concat({
        "debug.sethook(function() end, '', 1)",
        "local s = 0 for i = 1, 300 do s = s + i end",
        "print('ran', s)",
        "",
    }, "\n")
    local path = DIR .. "/sethook.lua"
    write_file(path, assert(build(source, { anti_reader = true })))
    local out = run(path)
    assert(not out:find("ran", 1, true), "a tracer ran to the end of the program: " .. out)
    assert(out:find("damaged payload", 1, true), "wrong failure: " .. out)
end)

test("dumping a virtualized function stops the run", function()
    local source = table.concat({
        "local f = function() return 1 end",
        "print('dump', #string.dump(f))",
        "local s = 0 for i = 1, 300 do s = s + i end",
        "print('ran', s)",
        "",
    }, "\n")
    local path = DIR .. "/dumpfn.lua"
    write_file(path, assert(build(source, { anti_reader = true })))
    local out = run(path)
    assert(not out:find("ran", 1, true), "a dumped program kept running: " .. out)
    assert(out:find("damaged payload", 1, true), "wrong failure: " .. out)
end)

test("replacing a wrapper is noticed", function()
    -- What a patch inside the sandbox can do: put the global back the way it
    -- was, then dump at leisure. The wrappers are re-checked, and a replaced
    -- one takes the key with it.
    local source = table.concat({
        "string.dump = function() return '' end",
        "local s = 0 for i = 1, 3000 do s = s + i end",
        "print('ran', s)",
        "",
    }, "\n")
    local path = DIR .. "/replace.lua"
    write_file(path, assert(build(source, { anti_reader = true })))
    local out = run(path)
    assert(not out:find("ran", 1, true), "a replaced wrapper was ignored: " .. out)
    assert(out:find("damaged payload", 1, true), "wrong failure: " .. out)
end)

test("a chaining wrapper installed mid-run is polled out", function()
    -- Not a replacement — a wrapper around ours, which is how a reader keeps
    -- the original answers flowing. The poll compares slot identity at every
    -- check, so the chain is refused at the next one.
    local source = table.concat({
        "local keep = string.dump",
        "string.dump = function(f) return keep(f) end",
        "local s = 0 for i = 1, 3000 do s = s + i end",
        "print('ran', s)",
        "",
    }, "\n")
    local path = DIR .. "/chain.lua"
    write_file(path, assert(build(source, { anti_reader = true })))
    local out = run(path)
    assert(not out:find("ran", 1, true), "a chained wrapper was ignored: " .. out)
    assert(out:find("damaged payload", 1, true), "wrong failure: " .. out)
end)

test("a line hook that dumps is refused", function()
    -- Foreign code already tracing the process and dumping as it goes: the
    -- canary swap in the poll fires on the poll's own lines, and the run stops.
    local prelude = DIR .. "/linehook.lua"
    write_file(prelude, table.concat({
        "local orig = string.dump\n",
        "debug.sethook(function() pcall(orig, print) end, '', 1)\n",
    }))
    local out = run(CLEAN, prelude)
    assert(not out:find("ran", 1, true), "the artifact ran under a dumping line hook: " .. out)
end)

test("the detection is not there when it is not asked for", function()
    -- The control for the previous test: same program, no --anti-reader.
    local source = table.concat({
        "local f = function() return 1 end",
        "print('dump', #string.dump(f) > 0)",
        "local s = 0 for i = 1, 300 do s = s + i end",
        "print('ran', s)",
        "",
    }, "\n")
    local path = DIR .. "/control.lua"
    write_file(path, assert(build(source, {})))
    local out = run(path)
    assert(out:find("ran\t45150", 1, true), "the control build did not run: " .. out)
end)

test("anti_reader needs the module and the VM", function()
    local ok, err = pcall(luaprotect.protect, "return 1", { preset = "max", anti_reader = true })
    assert(not ok and tostring(err):find("native_lib", 1, true),
        "anti_reader without a module was accepted: " .. tostring(err))
    ok, err = pcall(luaprotect.protect, "return 1", {
        preset = "max", vm = "off", anti_reader = true,
        native_lib = LIB, native_secret = SECRET_PATH })
    assert(not ok and tostring(err):find("VM mode", 1, true),
        "anti_reader without VM was accepted: " .. tostring(err))
end)

print(string.format("\n%d/%d reader tests passed, %d skipped", passed, passed + failed, skipped))
if failed > 0 then os.exit(1) end
