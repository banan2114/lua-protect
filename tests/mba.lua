-- Phase 4d: --mba mixed boolean-arithmetic rewriting. The same corpus runs
-- through the source pipeline (--vm off builds, apply_to_source) and the VM
-- pipeline (vm.compile with the mba flag); both must produce the same
-- behaviour. Off-state builds must be byte-identical to builds without the
-- flag.
--
-- Values are checked against LuaJIT's bit library, which is also what the
-- VM's opcodes implement (int32 two's complement).
local protect = require("tools.luaprotect")
local vm = require("tools.luavm")
local mba = require("tools.mba")
local total, failed = 0, 0

local function test(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

local bit = require("bit")

local CORPUS = {
    { name = "add consts", source = "return 10 + 20", expected = 30 },
    { name = "sub consts", source = "return 1000 - 7", expected = 993 },
    { name = "add of bit calls", source = [[
        local a, b = 100, 200
        return bit.band(a, b) + bit.band(255, 15)
    ]], expected = bit.band(100, 200) + bit.band(255, 15) },
    { name = "bit-call operand mixed with plain add", source = [[
        local a, b = 0xF0F0, 0x0FF0
        return bit.band(a, b) + bit.bxor(a, b)
    ]], expected = bit.band(0xF0F0, 0x0FF0) + bit.bxor(0xF0F0, 0x0FF0) },
    { name = "sub of bit calls", source = "return bit.bor(100, 7) - bit.band(38, 12)",
      expected = bit.bor(100, 7) - bit.band(38, 12) },
    { name = "bxor consts", source = "return bit.bxor(170, 204)", expected = bit.bxor(170, 204) },
    { name = "band consts", source = "return bit.band(170, 204)", expected = bit.band(170, 204) },
    { name = "bor consts", source = "return bit.bor(170, 204)", expected = bit.bor(170, 204) },
    { name = "bnot consts", source = "return bit.bnot(5)", expected = bit.bnot(5) },
    { name = "bnot int32 min", source = "return bit.bnot(-2147483648)", expected = bit.bnot(-2147483648) },
    { name = "bnot int32 max", source = "return bit.bnot(2147483647)", expected = bit.bnot(2147483647) },
    { name = "negative consts", source = "return bit.band(-170, 204) + bit.bor(-1000, 77)",
      expected = bit.band(-170, 204) + bit.bor(-1000, 77) },
    { name = "bnot over a call", source = "return bit.bnot(bit.band(255, 122))",
      expected = bit.bnot(bit.band(255, 122)) },
    { name = "const tree operand", source = "return bit.band((2 + 3) * 4, 3)", expected = bit.band(20, 3) },
    { name = "floor of a bit call", source = "return math.floor(bit.band(7, 6)) + bit.band(2, 3)",
      expected = 6 + 2 },
    { name = "table fields", source = [[
        local t = { bit.band(1, 2), bit.bor(3, 4) }
        return t[1] + t[2]
    ]], expected = 7 },
    { name = "nested bit-call operands", source = "return bit.band(bit.bor(3, 4), bit.bxor(15, 3))",
      expected = 4 },
    { name = "value preserved across mixed signs", source = "return bit.band(bit.bxor(12345, 6789), bit.bor(-42, 1000))",
      expected = bit.band(bit.bxor(12345, 6789), bit.bor(-42, 1000)) },
    { name = "shifts keep their semantics", source = "return bit.lshift(1, 4) + bit.rshift(256, 2)",
      expected = 80 },
    { name = "loop variable atoms are not int32", source = [[
        local s = 0
        for i = 1, 10 do s = s + i end
        return s
    ]], expected = 55 },
    { name = "for-in atoms are not int32", source = [[
        local s = 0
        for _, v in ipairs({10, 20, 30}) do s = s + v end
        return s
    ]], expected = 60 },
    { name = "function with bit ops", source = [[
        local function f(x)
            return bit.band(x, 65535) + bit.bxor(x, 99)
        end
        return f(12345)
    ]], expected = bit.band(12345, 65535) + bit.bxor(12345, 99) },
}

for _, case in ipairs(CORPUS) do
    test("printer path: " .. case.name, function()
        local text, stats = mba.apply_to_source(case.source, nil)
        local chunk, err = loadstring(text, "@mba-test")
        assert(chunk, err)
        local value = chunk()
        if case.expected ~= nil then
            assert(value == case.expected,
                "expected " .. tostring(case.expected) .. ", got " .. tostring(value))
        end
        assert(type(stats) == "table", "apply_to_source returned no stats")
    end)
    test("vm path: " .. case.name, function()
        local program = vm.compile(case.source, "lua51", false, false, true)
        assert(type(program.mba_stats) == "table", "vm build reported no mba_stats")
        local out = vm.emit(program, "mba-test.lua", { seed = 11 })
        local chunk, err = loadstring(out)
        assert(chunk, err)
        local value = chunk()
        if case.expected ~= nil then
            assert(value == case.expected,
                "expected " .. tostring(case.expected) .. ", got " .. tostring(value))
        end
    end)
end

local function stat_line(stats)
    local flat = {}
    for k, v in pairs(stats) do
        if v ~= 0 then flat[#flat + 1] = k .. "=" .. v end
    end
    table.sort(flat)
    return table.concat(flat, " ")
end

test("stats: targets equals applied plus every skip reason", function()
    local program = vm.compile([[
        local a, b = 9, 7
        return a + b + bit.band(1, 2)
    ]], "lua51", false, false, true)
    local s = program.mba_stats
    assert(s.applied + s.skipped_operand + s.skipped_magnitude + s.skipped_dialect
        + s.skipped_order + s.skipped_unsupported + s.skipped_budget + s.skipped_shadow
        == s.targets,
        "invariant broken: " .. stat_line(s))
end)

test("stats: the add identity applies to bit-call operands", function()
    local program = vm.compile([[
        local a, b = 9, 7
        return bit.band(a, b) + bit.bor(a, b)
    ]], "lua51", false, false, true)
    local s = program.mba_stats
    assert(s.applied_add == 1, "expected 1 applied_add, got " .. stat_line(s))
    assert(s.applied_band == 0 and s.applied_bor == 0,
        "children of a rewritten candidate were rewritten: " .. stat_line(s))
end)

test("stats: the sub identity applies", function()
    local program = vm.compile("return 1000 - 7", "lua51", false, false, true)
    local s = program.mba_stats
    assert(s.applied_sub == 1, "expected 1 applied_sub, got " .. stat_line(s))
end)

test("stats: bxor/bor/band/bnot identities apply", function()
    local _, sx = mba.apply_to_source("return bit.bxor(170, 204)", { native_bits = true })
    local _, so = mba.apply_to_source("return bit.bor(170, 204)", { native_bits = true })
    local _, sd = mba.apply_to_source("return bit.band(170, 204)", { native_bits = true })
    local _, sn = mba.apply_to_source("return bit.bnot(5)", { native_bits = true })
    assert(sx.applied_bxor == 1, "bxor not applied: " .. stat_line(sx))
    assert(so.applied_bor == 1, "bor not applied: " .. stat_line(so))
    assert(sd.applied_band == 1, "band not applied: " .. stat_line(sd))
    assert(sn.applied_bnot == 1, "bnot not applied: " .. stat_line(sn))
end)

test("refusals: non-int32 operand is skipped and counted", function()
    local program = vm.compile([[
        local function f(x)
            return x + 1
        end
        return f(1)
    ]], "lua51", false, false, true)
    local s = program.mba_stats
    assert(s.applied == 0, "a parameter is not int32; nothing may be applied: " .. stat_line(s))
    assert(s.skipped_operand == 1, "expected skipped_operand=1, got " .. stat_line(s))
end)

test("refusals: an out-of-int32 constant is skipped as magnitude", function()
    local program = vm.compile("return bit.band(2147483648, 1)", "lua51", false, false, true)
    local s = program.mba_stats
    assert(s.skipped_magnitude == 1, "expected skipped_magnitude=1, got " .. stat_line(s))
    assert(s.applied == 0, "nothing may be applied: " .. stat_line(s))
end)

test("refusals: shifts are counted unsupported, never approximated", function()
    -- On the plain path with native bits there is no constant folding to
    -- hide them: both shifts have provably-int32 operands, so both are
    -- refused as candidates and counted. (The VM path folds constant
    -- bit calls before the pass sees them.)
    local _, s = mba.apply_to_source(
        "local a = bit.lshift(1, 4)\nlocal b = bit.rshift(256, 2)\nreturn a - b",
        { native_bits = true })
    assert(s.skipped_unsupported == 2, "expected skipped_unsupported=2, got " .. stat_line(s))
end)

test("refusals: a variadic bit call is skipped and counted", function()
    local program = vm.compile("return bit.band(1, 2, 3)", "lua51", false, false, true)
    local s = program.mba_stats
    assert(s.skipped_operand == 1, "expected skipped_operand=1, got " .. stat_line(s))
    assert(s.applied == 0, "nothing may be applied: " .. stat_line(s))
end)

test("order gate: a non-constant candidate after an impurity is refused", function()
    -- The index on t[f()] poisons the statement; the band candidate below
    -- carries a non-constant admitted operand (a bit-call tree), so it must
    -- be refused and counted. The program still computes exactly what it
    -- said.
    local src = [[
        local t = { x = 3 }
        local s = t.x + bit.band(bit.bxor(2, 1), 3)
        return s
    ]]
    local program = vm.compile(src, "lua51", false, false, true)
    local out = vm.emit(program, "mba-order-test.lua", { seed = 11 })
    local chunk, err = loadstring(out)
    assert(chunk, err)
    assert(chunk() == 3 + bit.band(bit.bxor(2, 1), 3), "the refused candidate changed the value")
    local s = program.mba_stats
    assert(s.skipped_order == 1, "expected skipped_order=1, got " .. stat_line(s))
end)

test("order gate: a constant candidate crosses the impurity freely", function()
    -- Same shape, but the band operands are literals: nothing hoists, so
    -- the impurity before it does not matter.
    local src = [[
        local t = { x = 3 }
        local s = t.x + bit.band(6, 3)
        return s
    ]]
    local program = vm.compile(src, "lua51", false, false, true)
    local s = program.mba_stats
    assert(s.applied_band == 1, "expected applied_band=1, got " .. stat_line(s))
end)

test("shadowed bit: a defined program is never rewritten", function()
    -- bit is bound in the chunk, so its band could mean anything; the pass
    -- must leave it alone and say so.
    local src = [[
        local bit = { band = function(a, b) return a * 10 + b end }
        return bit.band(1, 2)
    ]]
    local program = vm.compile(src, "lua51", false, false, true)
    assert(program.mba_stats.skipped_shadow == 1,
        "expected skipped_shadow=1, got " .. stat_line(program.mba_stats))
    assert(program.mba_stats.applied == 0, "shadowed bit was rewritten anyway")
    local out = vm.emit(program, "mba-shadow-test.lua", { seed = 11 })
    local chunk = assert(loadstring(out))
    assert(chunk() == 12, "the shadowed band must be the author's function")
end)

test("shadowed math: a fake floor is never admitted", function()
    local src = [[
        local math = { floor = function(x) return x + 0.5 end }
        return math.floor(3) + bit.band(6, 3)
    ]]
    local program = vm.compile(src, "lua51", false, false, true)
    local applied = program.mba_stats.applied_add
    assert(applied == 0, "the fake floor was admitted into the add identity")
    local out = vm.emit(program, "mba-mathshadow-test.lua", { seed = 11 })
    local chunk = assert(loadstring(out))
    assert(chunk() == 5.5, "the fake floor changed the value")
end)

test("budget: the rewrite budget is honoured and counted", function()
    local _, stats = mba.apply_to_source([[
        local a = bit.band(6, 3)
        local b = bit.bor(5, 9)
        return a + b
    ]], { limits = { max_rewrites = 1 }, native_bits = true })
    assert(stats.applied == 1, "expected exactly 1 application, got " .. stat_line(stats))
    assert(stats.skipped_budget >= 1, "expected skipped_budget>=1, got " .. stat_line(stats))
end)

test("printer path on lua51: only bnot is printable", function()
    local _, stats = mba.apply_to_source("return bit.band(6, 3)", nil)
    assert(stats.applied == 0 and stats.skipped_dialect == 1,
        "expected skipped_dialect=1, got " .. stat_line(stats))
    local _, stats2 = mba.apply_to_source("return bit.bnot(6)", nil)
    assert(stats2.applied_bnot == 1, "bnot must still apply, got " .. stat_line(stats2))
end)

test("printer path keeps values exact", function()
    local text = (mba.apply_to_source("return bit.bnot(5) + bit.band(6, 3)", nil))
    local chunk = assert(loadstring(text, "@mba-printer-test"))
    -- the bnot rewrote to -5 - 1 = -6; the band is untouched (2)
    assert(chunk() == -6 + 2, "the printer path changed the value")
end)

test("shadowed bit on the plain path: bnot is not rewritten either", function()
    local _, stats = mba.apply_to_source([[
        local bit = { bnot = function(x) return 1234 end }
        return bit.bnot(6)
    ]], nil)
    assert(stats.skipped_shadow == 1 and stats.applied == 0,
        "expected skipped_shadow=1, got " .. stat_line(stats))
end)

test("uses_bits is set only when the rewrite introduced bitwise ops", function()
    local program = vm.compile("return bit.bor(2, 1) + bit.bxor(8, 4)", "lua51", false, false, true)
    assert(program.uses_bits, "the rewritten program must carry the bit handlers")
    local program_off = vm.compile("local s = 0 for i = 1, 10 do s = s + i end return s",
        "lua51", false, false, true)
    assert(not program_off.uses_bits, "an inert mba build must not carry the bit handlers")
end)

test("composition: inline, unroll, mba all run, order fixed, values exact", function()
    local src = [[
        local function add(a, b) return a + b end
        local s = 0
        for i = 1, 10 do s = add(s, i) end
        return s + bit.band(6, 3)
    ]]
    local out, info = protect.protect(src, { preset = "balanced", seed = 7,
        anti_debug = false, inline = true, unroll = true, mba = true })
    assert(type(info.inline_stats) == "table", "inline stats missing")
    assert(type(info.unroll_stats) == "table", "unroll stats missing")
    assert(type(info.mba_stats) == "table", "mba stats missing")
    local chunk, err = loadstring(out)
    assert(chunk, err)
    assert(chunk() == 55 + 2, "the composed build changed the value")
end)

test("stats plumbing: protect() carries mba_stats on the VM path", function()
    local out, info = protect.protect([[return bit.bor(2, 1)]], { preset = "balanced",
        seed = 7, anti_debug = false, mba = true })
    assert(type(info.mba_stats) == "table", "the build report lost mba_stats")
    assert(loadstring(out) ~= nil, "the built artifact does not load")
end)

test("off state: mba=false is byte-identical to mba absent", function()
    local src = [[
        local function sq(x) return x * x end
        local total = 0
        for i = 1, 50 do total = total + sq(i) end
        return total
    ]]
    for _, spec in ipairs({ { preset = "balanced" }, { preset = "max" }, { vm = "off" } }) do
        local label = spec.preset or spec.vm
        local seed = 7
        local a = protect.protect(src, { preset = spec.preset, vm = spec.vm, seed = seed })
        local b = protect.protect(src, { preset = spec.preset, vm = spec.vm, seed = seed, mba = false })
        assert(a == b, label .. ": mba=false changed the artifact bytes")
    end
end)

test("true build on the VM path is byte-identical when the pass is inert", function()
    -- A program with no provably-int32 candidate admits nothing, so opting
    -- in changes no bytes on the VM path at balanced/max seed 7 (verified
    -- for this fixed source; it is a property of this tree, not a rule).
    local src = [[
        local s = 0
        for i = 1, 1000 do s = s + i % 7 end
        return s
    ]]
    for _, preset in ipairs({ "balanced", "max" }) do
        local a = protect.protect(src, { preset = preset, seed = 7, anti_debug = false })
        local b = protect.protect(src, { preset = preset, seed = 7, anti_debug = false, mba = true })
        assert(a == b, preset .. ": an inert mba build changed the artifact bytes")
    end
end)

test("tiered build: both halves report their own stats, values exact", function()
    local src = [[
local function target()
    local s = bit.band(6, 3) + bit.bor(8, 16)
    return s
end
--@vm(none)
local function lifted()
    local t = bit.bnot(2)
    return t
end
return target() + lifted()
]]
    local out, info = protect.protect(src, { preset = "balanced", seed = 7, anti_debug = false, mba = true })
    assert(type(info) == "table", "tiered build returned no info")
    assert(type(info.mba_stats) == "table", "the VM half reported no mba_stats")
    assert(type(info.plain_mba_stats) == "table", "the NONE half reported no mba_stats")
    -- The NONE half re-prints author text; on lua51 only the bnot
    -- formula is printable, so it applied exactly that one.
    local pf = {}
    for k, v in pairs(info.plain_mba_stats) do
        if v ~= 0 then pf[#pf + 1] = k .. "=" .. v end
    end
    assert(info.plain_mba_stats.applied_bnot == 1,
        "the NONE half (author text) applied nothing printable: " .. table.concat(pf, " "))
    local chunk, err = loadstring(out)
    assert(chunk, err)
    -- target(): band(6,3)=2 + bor(8,16)=24 -> 26; lifted(): bnot(2) = -3
    assert(chunk() == 23, "the tiered artifact gave the wrong total")
end)

print(string.format("\n%d/%d mba tests passed", total - failed, total))
if failed > 0 then os.exit(1) end
