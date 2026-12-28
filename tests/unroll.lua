-- Phase 4b: --unroll numeric-for unrolling. The same corpus runs through
-- the source pipeline (--vm off builds, apply_to_source) and the VM pipeline
-- (vm.compile with the unroll flag); both must produce the same behaviour.
-- Off-state builds must be byte-identical to builds without the flag.
local protect = require("tools.luaprotect")
local vm = require("tools.luavm")
local unroll = require("tools.unroll")
local total, failed = 0, 0

local function test(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

local CORPUS = {
    { name = "literal bounds ascending", source = [[
        local s = 0
        for i = 1, 5 do s = s + i end
        return s
    ]], expected = 15 },
    { name = "literal bounds descending negative step", source = [[
        local s = 0
        for i = 20, 2, -3 do s = s + i end
        return s
    ]], expected = 77 },
    { name = "step not one, factor path", source = [[
        local s = 0
        for i = 1, 100, 3 do s = s + i % 10 end
        return s
    ]], expected = nil },
    { name = "trip count zero, body never runs", source = [[
        local s = 0
        for i = 10, 1 do s = 99 end
        return s
    ]], expected = 0 },
    { name = "trip count one", source = [[
        local s = 0
        for i = 42, 42 do s = s + 1 end
        return s
    ]], expected = 1 },
    { name = "trip count two", source = [[
        local s = 0
        for i = 3, 4 do s = s + i end
        return s
    ]], expected = 7 },
    { name = "return in body", source = [[
        local function f()
            for i = 1, 10 do
                if i == 4 then return i * 10 end
            end
            return -1
        end
        return f()
    ]], expected = 40 },
    { name = "nested numeric fors", source = [[
        local s = 0
        for i = 1, 3 do
            for j = 1, 3 do
                s = s + i * 10 + j
            end
        end
        return s
    ]], expected = 198 },
    { name = "loop variable assigned in body", source = [[
        local t = {}
        for i = 1, 4 do
            t[#t + 1] = i
            i = 100
        end
        return t[1] + t[2] + t[3] + t[4]
    ]], expected = 10 },
    { name = "loop variable captured by closure", source = [[
        local fs = {}
        for i = 1, 4 do fs[i] = function() return i end end
        local s = 0
        for j = 1, 4 do s = s + fs[j]() end
        return s
    ]], expected = 10 },
    { name = "closure captured after loop variable assignment", source = [[
        local fs = {}
        for i = 1, 4 do
            i = i * 2
            fs[i] = function() return i end
        end
        local s = 0
        for _, f in pairs(fs) do s = s + f() end
        return s
    ]], expected = 20 },
    { name = "inner local shadows the loop variable", source = [[
        local s = 0
        for i = 1, 3 do
            do local i = 100 s = s + i end
            s = s + i
        end
        return s
    ]], expected = 306 },
    { name = "label in body is refused, behaviour kept", source = [[
        local s = 0
        for i = 1, 5 do
            ::done:: s = s + i
        end
        return s
    ]], expected = 15 },
    { name = "factor path keeps negative-step direction", source = [[
        local s = 0
        for i = 9, -40, -2 do s = s + i end
        return s
    ]], expected = -375 },
    { name = "factor epilogue covers partial groups", source = [[
        local s = 0
        for i = 1, 26 do s = s + i end
        return s
    ]], expected = 351 },
    { name = "exactly at the full-unroll limit", source = [[
        local s = 0
        for i = 1, 8 do s = s + i * i end
        return s
    ]], expected = 204 },
    { name = "just past the full-unroll limit", source = [[
        local s = 0
        for i = 1, 9 do s = s + i * i end
        return s
    ]], expected = 285 },
    { name = "full elimination with break re-homes to the wrapper", source = [[
        local s = 0
        for i = 1, 5 do
            if i == 3 then break end
            s = s + i
        end
        return s
    ]], expected = 3 },
    { name = "factor path with break refuses and keeps the loop", source = [[
        local s = 0
        for i = 1, 10 do
            if i == 4 then break end
            s = s + i
        end
        return s
    ]], expected = 6 },
    { name = "unary minus bounds", source = [[
        local s = 0
        for i = -3, 3 do s = s + math.abs(i) end
        return s
    ]], expected = 12 },
    { name = "parenthesised bounds", source = [[
        local s = 0
        for i = (1), (6) do s = s + i end
        return s
    ]], expected = 21 },
    { name = "non-constant bounds kept untouched", source = [[
        local n = tonumber("5")
        local s = 0
        for i = 1, n do s = s + i end
        return s
    ]], expected = 15 },
    { name = "non-integer bounds kept untouched", source = [[
        local s = 0
        for i = 1, 10, 2.5 do s = s + 1 end
        return s
    ]], expected = 4 },
    { name = "for in loop is never unrolled", source = [[
        local s = 0
        for _, v in ipairs({10, 20, 30}) do s = s + v end
        return s
    ]], expected = 60 },
}

for _, case in ipairs(CORPUS) do
    test("printer path: " .. case.name, function()
        local text, stats = unroll.apply_to_source(case.source)
        local chunk, err = loadstring(text, "@unroll-test")
        assert(chunk, err)
        local value = chunk()
        if case.expected ~= nil then
            assert(value == case.expected,
                "expected " .. tostring(case.expected) .. ", got " .. tostring(value))
        end
        assert(type(stats) == "table", "apply_to_source returned no stats")
    end)
    test("vm path: " .. case.name, function()
        local program = vm.compile(case.source, "lua51", false, true)
        assert(type(program.unroll_stats) == "table", "vm build reported no unroll_stats")
        local out = vm.emit(program, "unroll-test.lua", { seed = 11 })
        local chunk, err = loadstring(out)
        assert(chunk, err)
        local value = chunk()
        if case.expected ~= nil then
            assert(value == case.expected,
                "expected " .. tostring(case.expected) .. ", got " .. tostring(value))
        end
    end)
end

test("stats: unrolled counts and the artifact keeps the value", function()
    local _, stats = unroll.apply_to_source(
        "local s = 0\nfor i = 1, 5 do s = s + i end\nreturn s")
    assert(stats.unrolled == 1, "expected 1 unrolled, got " .. tostring(stats.unrolled))
    assert(stats.candidates == 1, "expected 1 candidate, got " .. tostring(stats.candidates))
    assert(stats.loops == 1, "expected 1 loop seen, got " .. tostring(stats.loops))
end)

test("stats: zero trip is eliminated, not unrolled", function()
    local text, stats = unroll.apply_to_source(
        "local s = 0\nfor i = 10, 1 do s = 99 end\nreturn s")
    assert(stats.eliminated == 1, "expected 1 elimination, got " .. tostring(stats.eliminated))
    assert(stats.unrolled == 0, "expected 0 unrolled, got " .. tostring(stats.unrolled))
    assert(text:find("for i", 1, true) == nil, "eliminated loop still present")
end)

test("stats: huge trip count is refused at the default cap", function()
    -- The default max_trip is 10^7; computing the refusal must not need to
    -- run the loop, so this test does not execute the artifact.
    local _, stats = unroll.apply_to_source(
        "local s = 0\nfor i = 1, 20000000 do s = s + 1 end\nreturn s")
    assert(stats.refused == 1 and stats.refused_trip == 1,
        "expected refused_trip=1, got " .. tostring(stats.refused_trip))
    assert(stats.unrolled == 0)
end)

test("limits override: small trip cap refuses and the loop still runs", function()
    local text, stats = unroll.apply_to_source(
        "local s = 0\nfor i = 1, 10 do s = s + i end\nreturn s",
        { limits = { max_trip = 4 } })
    assert(stats.refused_trip == 1, "expected refused_trip=1, got " .. tostring(stats.refused_trip))
    local chunk = assert(loadstring(text))
    assert(chunk() == 55, "kept loop gave the wrong total")
end)

test("stats: break in the factor path is refused", function()
    local _, stats = unroll.apply_to_source(
        "local s = 0\nfor i = 1, 25 do if i == 3 then break end s = s + i end\nreturn s")
    assert(stats.refused == 1 and stats.refused_break == 1,
        "expected refused_break=1, got " .. tostring(stats.refused_break))
end)

test("stats: goto in body is refused", function()
    local _, stats = unroll.apply_to_source(
        "local s = 0\nfor i = 1, 5 do if i == 2 then goto skip end s = s + i\n    ::skip:: end\nreturn s")
    assert(stats.refused == 1 and stats.refused_goto == 1,
        "expected refused_goto=1, got " .. tostring(stats.refused_goto))
end)

test("stats: label in body is refused", function()
    local _, stats = unroll.apply_to_source(
        "local s = 0\nfor i = 1, 5 do ::done:: s = s + i end\nreturn s")
    assert(stats.refused == 1 and stats.refused_label == 1,
        "expected refused_label=1, got " .. tostring(stats.refused_label))
end)

test("stats: non-constant bounds are skipped, not refused", function()
    local _, stats = unroll.apply_to_source(
        "local n = tonumber(\"3\")\nlocal s = 0\nfor i = 1, n do s = s + 1 end\nreturn s")
    assert(stats.skipped == 1 and stats.skipped_nonconstant == 1,
        "expected skipped_nonconstant=1, got " .. tostring(stats.skipped_nonconstant))
    assert(stats.refused == 0)
end)

test("stats: zero step is skipped, never unrolled", function()
    -- Lua 5.1 loops forever on a zero step; the artifact must keep the
    -- loop unchanged. Do not execute the chunk.
    local text, stats = unroll.apply_to_source(
        "local s = 0\nfor i = 1, 3, 0 do end\nreturn s")
    assert(stats.skipped == 1 and stats.skipped_zero_step == 1,
        "expected skipped_zero_step=1, got " .. tostring(stats.skipped_zero_step))
    assert(text:find("for i = 1, 3, 0", 1, true) ~= nil, "zero-step loop was rewritten")
end)

test("apply_to_source is Lua 5.1 only", function()
    local ok = pcall(function()
        unroll.apply_to_source("local x: number = 1", { dialect = "luau" })
    end)
    assert(not ok, "a Luau dialect parsed by the Lua 5.1 front end")
end)

test("vm off + unroll build runs and reports stats", function()
    local src = [[
        local function sq(x) return x * x end
        local total = 0
        for i = 1, 20 do total = total + sq(i) end
        return total
    ]]
    local text, info = protect.protect(src, { vm = "off", unroll = true, seed = 3 })
    local chunk, err = loadstring(text, "@unroll-off-build")
    assert(chunk, err)
    assert(chunk() == 2870, "wrong total")
    assert(type(info) == "table" and type(info.unroll_stats) == "table",
        "the build report carries no unroll_stats")
    assert(info.unroll_stats.unrolled >= 1, "expected at least 1 unrolled loop")
end)

test("off state: unroll=false is byte-identical to unroll absent", function()
    local src = [[
        local function sq(x) return x * x end
        local total = 0
        for i = 1, 50 do total = total + sq(i) end
        return total
    ]]
    local a = protect.protect(src, { preset = "balanced", seed = 7 })
    local b = protect.protect(src, { preset = "balanced", seed = 7, unroll = false })
    assert(a == b, "unroll=false changed the artifact bytes")
end)

test("inline runs before unroll, composition stays correct", function()
    local src = [[
        local function add(a, b) return a + b end
        local s = 0
        for i = 1, 100 do s = add(s, i) end
        return s
    ]]
    local program = vm.compile(src, "lua51", true, true)
    assert(program.inline_stats and program.inline_stats.inlined >= 1,
        "inline did not run")
    assert(program.unroll_stats and program.unroll_stats.unrolled >= 1,
        "unroll did not run")
    local out = vm.emit(program, "inline-then-unroll.lua", { seed = 7 })
    local chunk = assert(loadstring(out))
    assert(chunk() == 5050, "composition gave the wrong total")
end)

test("tiered build: both halves unroll without crossing the boundary", function()
    local src = [[
--@vm(none)
local function plain_loop()
    local s = 0
    for i = 1, 6 do s = s + i end
    return s
end
local function vm_side()
    local s = 0
    for i = 1, 7 do s = s + i end
    return s
end
return plain_loop() + vm_side()
]]
    local out, info = protect.protect(src, { preset = "balanced", seed = 7, unroll = true, anti_debug = false })
    local chunk, err = loadstring(out)
    assert(chunk, err)
    assert(chunk() == 49, "tiered artifact gave the wrong total")
    assert(type(info) == "table", "tiered build returned no info")
    assert(info.mode == "vm", "tiered build did not take the tier path")
    assert(info.plain_unroll_stats and info.plain_unroll_stats.unrolled >= 1,
        "the NONE half reported no unrolled loop")
end)

test("pinning: VM-half stats describe the post-mutate/dirt program (seed 7)", function()
    -- The builder's VM half compiles the author source AFTER numbers.mutate
    -- expands every literal and dirt inserts its prelude, while the NONE
    -- half is a plain source build (flow=false skips both steps). These
    -- exact numbers pin that pipeline order; they are the truthful counts
    -- for the program that ships, not a bug.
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
    local out, info = protect.protect(src, { preset = "balanced", seed = 7, unroll = true, anti_debug = false })
    assert(type(info) == "table" and type(info.unroll_stats) == "table"
        and type(info.plain_unroll_stats) == "table", "tiered build lost a half's stats")
    -- VM half: 1 author loop (its bound is arithmetic after numbers.mutate,
    -- so it is skipped, not unrolled) + 3 constant-trip dirt decoy loops.
    assert(info.unroll_stats.loops == 4,
        "VM loops: expected 4 (1 author + 3 dirt), got " .. tostring(info.unroll_stats.loops))
    assert(info.unroll_stats.unrolled == 3,
        "VM unrolled: expected 3 (the dirt helpers), got " .. tostring(info.unroll_stats.unrolled))
    assert(info.unroll_stats.skipped_nonconstant == 1,
        "VM skipped_nonconstant: expected 1 (the author loop), got " .. tostring(info.unroll_stats.skipped_nonconstant))
    -- NONE half: a plain source build; the pass sees the author text.
    assert(info.plain_unroll_stats.loops == 1,
        "NONE loops: expected 1, got " .. tostring(info.plain_unroll_stats.loops))
    assert(info.plain_unroll_stats.unrolled == 1,
        "NONE unrolled: expected 1, got " .. tostring(info.plain_unroll_stats.unrolled))
    assert(loadstring(out) ~= nil, "the pinning artifact does not load")
    -- dirt off: the VM half sees the author loop alone; numbers.mutate has
    -- already expanded its bound, so it is skipped -- still not unrolled.
    local _, info2 = protect.protect(src, { preset = "balanced", seed = 7, unroll = true, anti_debug = false, dirt = "off" })
    assert(type(info2) == "table" and type(info2.unroll_stats) == "table",
        "dirt-off build lost VM stats")
    assert(info2.unroll_stats.loops == 1,
        "dirt-off VM loops: expected 1, got " .. tostring(info2.unroll_stats.loops))
    assert(info2.unroll_stats.unrolled == 0,
        "dirt-off VM unrolled: expected 0, got " .. tostring(info2.unroll_stats.unrolled))
    assert(info2.unroll_stats.skipped_nonconstant == 1,
        "dirt-off VM skipped_nonconstant: expected 1, got " .. tostring(info2.unroll_stats.skipped_nonconstant))
end)

print(string.format("\n%d/%d unroll tests passed", total - failed, total))
if failed > 0 then os.exit(1) end
