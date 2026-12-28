-- Phase 4a: --inline small-function inlining. The same corpus runs through
-- the source pipeline (--vm off builds, apply_to_source) and the VM pipeline
-- (vm.compile with the inline flag); both must produce the same behaviour.
-- Off-state builds must be byte-identical to builds without the flag.
local protect = require("tools.luaprotect")
local vm = require("tools.luavm")
local inline = require("tools.inline")
local total, failed = 0, 0

local function test(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

local CORPUS = {
    { name = "simple candidate", source = [[
        local function add(a, b) return a + b end
        local total = 0
        for i = 1, 100 do total = total + add(i, 3) end
        return total
    ]], expected = 5350 },
    { name = "multi-return in args", source = [[
        local function pair() return 10, 20 end
        local function sum(a, b, c) return a + b + c end
        return sum(1, pair())
    ]], expected = 31 },
    { name = "multi-return in table", source = [[
        local function pair() return 10, 20 end
        local t = {1, pair()}
        return t[2] + t[3]
    ]], expected = 30 },
    { name = "multi-return in statement position", source = [[
        local log = {}
        local function both(a, b) log[#log+1] = a; log[#log+1] = b return a, b end
        both(1, 2)
        return log[1] + log[2]
    ]], expected = 3 },
    { name = "varargs forwarder through multi", source = [[
        local function three() return 7, 8, 9 end
        local function wrap(...) return ... end
        local a, b, c = wrap(1, three())
        return a + b + c
    ]], expected = 16 },
    { name = "varargs table constructor", source = [[
        local function wrap(...) return ... end
        local t = {wrap(1, 2, 3)}
        return t[1] + t[2] + t[3]
    ]], expected = 6 },
    { name = "nested candidate calls", source = [[
        local function mul2(x) return x * 2 end
        local function quad(x) return mul2(mul2(x)) end
        return quad(5)
    ]], expected = 20 },
    { name = "upvalue capture read snapshots at the site", source = [[
        local base = 100
        local function addbase(x) return x + base end
        base = 200
        return addbase(1)
    ]], expected = 201 },
    { name = "shadowed binding refuses", source = [[
        local base = 100
        local function get() return base end
        local base = 200
        return get()
    ]], expected = 200 },
    { name = "captured upvalue mutation refuses", source = [[
        local count = 0
        local function bump() count = count + 1; return count end
        local r1, r2 = bump(), bump()
        return r1 * 10 + r2 + count
    ]], expected = (1 * 10 + 2 + 2) },
    { name = "goto candidate refused", source = [[
        local function g(n)
            local i = 0
            ::top::
            i = i + 1
            if i < n then goto top end
            return i
        end
        return g(5)
    ]], expected = 5 },
    { name = "method call is not a candidate target", source = [[
        local obj = { v = 21 }
        function obj.double(self) return self.v * 2 end
        return obj:double()
    ]], expected = 42 },
    { name = "vararg misplacement refuses", source = [[
        local function bad(a, ...) return a, ..., a end
        local ok = pcall(function() return bad(1, 2, 3) end)
        return ok and 1 or 0
    ]], expected = 1 },
}

for _, case in ipairs(CORPUS) do
    test("printer path: " .. case.name, function()
        local text, stats = inline.apply_to_source(case.source)
        local chunk, err = loadstring(text, "@inline-test")
        assert(chunk, err)
        local value = chunk()
        assert(value == case.expected,
            "expected " .. tostring(case.expected) .. ", got " .. tostring(value))
        assert(type(stats) == "table", "apply_to_source returned no stats")
    end)
    test("vm path: " .. case.name, function()
        local program = vm.compile(case.source, "lua51", true)
        local out = vm.emit(program, "inline-test.lua", { seed = 11 })
        local chunk, err = loadstring(out)
        assert(chunk, err)
        local value = chunk()
        assert(value == case.expected,
            "expected " .. tostring(case.expected) .. ", got " .. tostring(value))
        assert(type(program.inline_stats) == "table", "vm build reported no inline_stats")
    end)
end

test("stats: obvious candidate is inlined and counted", function()
    local text, stats = inline.apply_to_source(
        "local function add(a, b) return a + b end\nreturn add(1, 2)")
    assert(stats.inlined == 1, "expected 1 inlined, got " .. tostring(stats.inlined))
    assert(stats.candidates == 1, "expected 1 candidate, got " .. tostring(stats.candidates))
    assert(text:find("add", 1, true) == nil or text:find("local function add", 1, true) == nil,
        "dead definition was not removed")
end)

test("apply_to_source is Lua 5.1 only", function()
    local ok = pcall(function()
        inline.apply_to_source("local x: number = 1", { dialect = "luau" })
    end)
    assert(not ok, "a Luau dialect parsed by the Lua 5.1 front end")
end)

test("off state: inline=false is byte-identical to inline absent", function()
    local src = [[
        local function sq(x) return x * x end
        local total = 0
        for i = 1, 50 do total = total + sq(i) end
        return total
    ]]
    local a = protect.protect(src, { preset = "balanced", seed = 7 })
    local b = protect.protect(src, { preset = "balanced", seed = 7, inline = false })
    assert(a == b, "inline=false changed the artifact bytes")
end)

test("vm off + inline build runs and reports stats", function()
    local src = [[
        local function sq(x) return x * x end
        local total = 0
        for i = 1, 100 do total = total + sq(i) end
        return total
    ]]
    local text, info = protect.protect(src, { vm = "off", inline = true, seed = 3 })
    local chunk, err = loadstring(text, "@inline-off-build")
    assert(chunk, err)
    assert(chunk() == 338350, "wrong total")
    assert(type(info) == "table" and type(info.inline_stats) == "table",
        "the build report carries no inline_stats")
    assert(info.inline_stats.inlined == 1, "expected 1 inlined, got " ..
        tostring(info.inline_stats and info.inline_stats.inlined))
end)

test("pinning: VM-half inline stats describe the post-mutate/dirt program (seed 7)", function()
    -- Same pipeline order as the unroll pinning test: on the VM path, the
    -- inliner compiles what the builder produced (numbers.mutate expands
    -- every author literal first, then dirt inserts its decoy helpers),
    -- so it inlines the decoy helper calls and refuses the author body,
    -- whose literals the mangler expanded past the 60-node default budget.
    -- The NONE half is a plain source build and reports the author text.
    local src = [[
local function target()
    local s = 0
    for i = 1, 1000000 do s = s + i % 7 end
    return s
end
--@vm(none)
local function lifted()
    local s = 0
    for i = 1, 100 do s = s + i end
    return s
end
return target() + lifted()
]]
    local out, info = protect.protect(src, { preset = "balanced", seed = 7, inline = true, anti_debug = false })
    assert(type(info) == "table" and type(info.inline_stats) == "table"
        and type(info.plain_inline_stats) == "table", "tiered build lost a half's stats")
    -- VM half: 4 dirt functions + the author's target; __drift33 refuses
    -- (dynamic-arity return), target refuses (too many AST nodes, post-mutate).
    assert(info.inline_stats.candidates == 5,
        "VM candidates: expected 5, got " .. tostring(info.inline_stats.candidates))
    assert(info.inline_stats.inlined == 3,
        "VM inlined: expected 3 (dirt helpers), got " .. tostring(info.inline_stats.inlined))
    assert(info.inline_stats.refused == 2,
        "VM refused: expected 2, got " .. tostring(info.inline_stats.refused))
    -- NONE half: plain source build, no candidates.
    assert(info.plain_inline_stats.candidates == 0,
        "NONE candidates: expected 0, got " .. tostring(info.plain_inline_stats.candidates))
    assert(loadstring(out) ~= nil, "the pinning artifact does not load")
end)

print(string.format("\n%d/%d inline tests passed", total - failed, total))
if failed > 0 then os.exit(1) end
