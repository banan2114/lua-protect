-- Lua 5.2 dialect (--dialect lua52): goto/labels, the bit32 library,
-- table.pack/unpack, load() with mode and environment, and the two-value
-- coroutine.running() main-thread answer, all lowered to (or carried by)
-- the pure-Lua VM and checked against a real Lua 5.2 interpreter.
--
-- Without a binary (LUA52_BIN env or `lua5.2` on PATH) the differential
-- cases skip; CI builds Lua 5.2.4 from source on the Linux job, so a
-- missing binary there is a loud failure, not a silent pass. Validation
-- cases need no binary.
package.path = "./?.lua;" .. package.path

local protect = require("tools.luaprotect")
local vm = require("tools.luavm")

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

local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-lua52"
os.execute("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")

local function write_file(path, data)
    local file = assert(io.open(path, "wb"))
    file:write(data)
    file:close()
end

local function find_lua52()
    local candidates = { os.getenv("LUA52_BIN"), "lua5.2", "lua52" }
    for _, bin in ipairs(candidates) do
        if bin then
            local probe = DIR .. "/probe.lua"
            write_file(probe, "print(_VERSION)\n")
            local pipe = io.popen("'" .. bin .. "' '" .. probe .. "' 2>&1")
            local text = pipe and (pipe:read("*a") or "") or ""
            if pipe then pipe:close() end
            if text:match("^Lua 5%.2") then return bin end
        end
    end
    return nil
end

local LUA52_BIN = find_lua52()
local have_lua52 = LUA52_BIN ~= nil

local function run_lua52(path)
    local pipe = io.popen("'" .. LUA52_BIN .. "' '" .. path .. "' 2>&1")
    local text = pipe and (pipe:read("*a") or "") or ""
    if pipe then pipe:close() end
    return text
end

local function normalize(text)
    text = text:gsub("\r\n", "\n")
    text = text:gsub("0x[0-9a-fA-F]+", "0xADDR")
    return text
end

local counter = 0
local function build_artifact(source, opts)
    opts.preset = opts.preset or "balanced"
    opts.seed = opts.seed or 7
    opts.dialect = "lua52"
    counter = counter + 1
    opts.name = "case" .. counter .. ".lua"
    local artifact = protect.protect(source, opts)
    local path = DIR .. "/case" .. counter .. ".art.lua"
    write_file(path, artifact)
    return path
end

local function differential(name, source, variants)
    if not have_lua52 then
        skip(name, "no lua5.2 binary (set LUA52_BIN)")
        return
    end
    test(name, function()
        local src_path = DIR .. "/case" .. counter .. ".lua"
        write_file(src_path, source)
        local expected = normalize(run_lua52(src_path))
        for _, opts in ipairs(variants) do
            local art_path = build_artifact(source, opts)
            local got = normalize(run_lua52(art_path))
            assert(got == expected,
                "output differs (preset " .. tostring(opts.preset or "balanced") .. "):\n" ..
                "-- original --\n" .. expected .. "-- artifact --\n" .. got)
        end
    end)
end

-- goto/labels: forward jump, backward loop, continue-pattern, jump out
-- of a nested block.
differential("goto and labels", [==[
local n = 0
do n = n + 1 goto skip n = n + 100 end
::skip::
n = n + 1
local s = 0
for i = 1, 10 do
    if i % 2 == 0 then goto next end
    s = s + i
    ::next::
end
local k = 0
::again::
k = k + 1
if k < 3 then goto again end
do
    do goto deep end
    n = n + 1000
    ::deep::
end
print("goto", n, s, k)
]==], {
    { preset = "balanced" },
    { preset = "max" },
})

-- bit32: the 5.2 library the host provides; the VM must carry calls to it
-- (and the arithmetic around them) without disturbing the values. Numbers
-- dump via %u-style formatting, which is how the artifact's own helpers
-- also see them.
differential("bit32 library", [==[
print("band", bit32.band(0xFF, 0x0F), bit32.band(0x12345678, 0xFF))
print("bor", bit32.bor(0xF0, 0x0F), bit32.bor(0x100, 0x1))
print("bxor", bit32.bxor(0xFF, 0x0F), bit32.bxor(0x12345678, 0xFFFFFFFF))
print("bnot", string.format("%u", bit32.bnot(0)))
print("shl", bit32.lshift(1, 31), bit32.lshift(3, 4))
print("shr", bit32.rshift(0x80000000, 31), bit32.rshift(255, 4))
print("arshr", bit32.arshift(0x80000000, 7), bit32.arshift(-16, 2))
print("extract", bit32.extract(0x12345678, 8, 8), bit32.extract(0x12345678, 0, 4))
print("replace", string.format("%x", bit32.replace(0x12345678, 0xAB, 16, 8)))
print("btest", bit32.btest(0xF0, 0x0F), bit32.btest(0xF0, 0x80))
print("rotate", bit32.lrotate(0x12345678, 8), bit32.rrotate(0x12345678, 8))
]==], {
    { preset = "balanced" },
    { preset = "max" },
})

-- table.pack/unpack keep nils and the count. (The global unpack does
-- not exist in Lua 5.2.4, so it is not part of this case.)
differential("table pack and unpack", [==[
local t = table.pack(1, nil, 3, nil, 5)
print("pack", t.n, t[1], t[2], t[3], t[5], #t)
print("unpack", table.unpack(t, 2, 4))
local u = table.pack(table.unpack({7, 8, 9}))
print("repack", u.n, u[3])
]==], {
    { preset = "balanced" },
    { preset = "max" },
})

-- The grammar accepts a bare table in a generic-for, and PUC semantics fault at
-- the iterator call (Luau's generalized-iteration lowering is luau-only).
differential("bare table in generic-for keeps PUC semantics", [==[
local t = { 10, 20 }
local ok, err = pcall(function()
    for k, v in t do print("unreachable", k, v) end
end)
print("bare table", ok, tostring(err):match("attempt to call a %a+"))
local seq = {}
for k, v in next, t do seq[#seq + 1] = k .. v end
print("triple form", table.concat(seq, ","))
]==], {
    { preset = "balanced" },
    { preset = "max" },
})

-- load() is shimmed by the VM: dynamic compilation is refused for this
-- dialect (see the validation cases below), so the artifact answers
-- nil plus the shim's message instead of compiling -- the mode check
-- still runs first. (loadstring is not bound in a 5.2 environment and
-- is deliberately not exercised here.)
if have_lua52 then
    test("load is shimmed without a dynamic compiler", function()
        local art_path = build_artifact([==[
local env = { x = 41 }
local f, err = load("return x + 1", "chunk", "t", env)
print("load", f, err)
local g, err2 = load("return 1", "chunk", "b", env)
print("mode-b", g, err2)
]==], {})
        local got = normalize(run_lua52(art_path))
        local want = "load\tnil\tdynamic compilation disabled\n" ..
            "mode-b\tnil\tdynamic compilation disabled\n"
        assert(got == want, "unexpected load shim output:\n" .. got)
    end)
end

-- coroutine.running() on the main thread returns (thread, true) in 5.2.
differential("coroutine.running on main", [==[
local co, ismain = coroutine.running()
print("main", co == coroutine.running(), ismain)
local inner = coroutine.create(function()
    local c2, m2 = coroutine.running()
    return c2 == coroutine.running(), m2
end)
print("inner", coroutine.resume(inner))
local co2 = coroutine.wrap(function(a, b) return a + b, coroutine.yield(a * 2) end)
print("wrap", co2(3, 4), co2(10))
]==], {
    { preset = "balanced" },
    { preset = "max" },
})

-- Numbers: formatting, division by zero, float printing.
differential("number formatting", [==[
print("nums", 1 / 3, 2 ^ 0.5, 0.1)
print("div0", 1 / 0, -1 / 0, 0 / 0)
print("fmt", string.format("%d %x %05d %.2f %e", 255, 255, 42, 3.14159, 12345.678))
print("floor", math.floor(-2.5), math.max(1, 2, 3), math.abs(-7))
]==], {
    { preset = "balanced" },
})

-- A plain 5.1-shaped program under the lua52 dialect: nothing about the
-- additions may disturb the core language.
differential("plain program regression", [==[
local t = {}
for i = 1, 5 do t[i] = i * i end
print("tab", table.concat(t, ","))
local function counter() local n = 0 return function() n = n + 1 return n end end
local c = counter()
print("closure", c(), c(), c())
local s = 0
for i = 1, 10 do if i % 2 == 0 then s = s + i end end
print("sum", s)
local Vec = {}
Vec.__index = Vec
function Vec.new(x, y) return setmetatable({x = x, y = y}, Vec) end
function Vec:len2() return self.x * self.x + self.y * self.y end
print("vec", Vec.new(3, 4):len2())
local function fib(n) if n < 2 then return n end return fib(n-1) + fib(n-2) end
print("fib", fib(12))
]==], {
    { preset = "balanced" },
    { preset = "max" },
})

-- Validation: shapes a Lua 5.2 host cannot run are refused at build time.
local function expect_error(name, opts)
    test(name, function()
        local ok, err = pcall(protect.protect, "print(1)", opts)
        assert(not ok, "build unexpectedly succeeded")
        assert(tostring(err):find("lua52", 1, true),
            "error does not name the dialect restriction: " .. tostring(err))
    end)
end

expect_error("lua52 rejects source mode (fast preset)",
    { preset = "fast", dialect = "lua52", seed = 1 })
expect_error("lua52 rejects native_lib",
    { preset = "balanced", dialect = "lua52", seed = 1, native_lib = "native/libox.so" })
expect_error("lua52 rejects native_runtime",
    { preset = "balanced", dialect = "lua52", seed = 1, native_runtime = true })
expect_error("lua52 rejects dynamic_compiler",
    { preset = "balanced", dialect = "lua52", seed = 1, dynamic_compiler = true })
expect_error("lua52 rejects payload_stages > 1",
    { preset = "balanced", dialect = "lua52", seed = 1, payload_stages = 2 })
expect_error("lua52 rejects --vm selective",
    { preset = "balanced", dialect = "lua52", seed = 1, vm = "selective" })
expect_error("lua52 rejects bind_auto",
    { preset = "balanced", dialect = "lua52", seed = 1, bind_auto = true })

test("lua51 and lua53 dialects still compile", function()
    assert(vm.compile("local x = 1 print(x)"), "plain compile broke")
    assert(vm.compile("local x = 1 print(x)", "lua51"), "explicit lua51 compile broke")
    assert(vm.compile("local x = 7//2 print(x)", "lua53"), "explicit lua53 compile broke")
end)

print(string.format("%d/%d lua52 dialect tests passed, %d skipped",
    passed, passed + failed, skipped))
os.exit(failed == 0 and 0 or 1)
