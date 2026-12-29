-- Lua 5.3 dialect (--dialect lua53): integer division and native bitwise
-- operators with true 5.3 integer semantics, integer/float typing through
-- the VM, binary literals, goto, the utf8 library, and table.unpack
-- (the global unpack does not exist in 5.3), checked against a real
-- Lua 5.3 interpreter.
--
-- Without a binary (LUA53_BIN env or `lua5.3` on PATH) the differential
-- cases skip; CI builds Lua 5.3.6 from source on the Linux job, so a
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

local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-lua53"
os.execute("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")

local function write_file(path, data)
    local file = assert(io.open(path, "wb"))
    file:write(data)
    file:close()
end

local function find_lua53()
    local candidates = { os.getenv("LUA53_BIN"), "lua5.3", "lua53" }
    for _, bin in ipairs(candidates) do
        if bin then
            local probe = DIR .. "/probe.lua"
            write_file(probe, "print(_VERSION)\n")
            local pipe = io.popen("'" .. bin .. "' '" .. probe .. "' 2>&1")
            local text = pipe and (pipe:read("*a") or "") or ""
            if pipe then pipe:close() end
            if text:match("^Lua 5%.3") then return bin end
        end
    end
    return nil
end

local LUA53_BIN = find_lua53()
local have_lua53 = LUA53_BIN ~= nil

local function run_lua53(path)
    local pipe = io.popen("'" .. LUA53_BIN .. "' '" .. path .. "' 2>&1")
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
    opts.dialect = "lua53"
    counter = counter + 1
    opts.name = "case" .. counter .. ".lua"
    local artifact = protect.protect(source, opts)
    local path = DIR .. "/case" .. counter .. ".art.lua"
    write_file(path, artifact)
    return path
end

local function differential(name, source, variants)
    if not have_lua53 then
        skip(name, "no lua5.3 binary (set LUA53_BIN)")
        return
    end
    test(name, function()
        local src_path = DIR .. "/case" .. counter .. ".lua"
        write_file(src_path, source)
        local expected = normalize(run_lua53(src_path))
        for _, opts in ipairs(variants) do
            local art_path = build_artifact(source, opts)
            local got = normalize(run_lua53(art_path))
            assert(got == expected,
                "output differs (preset " .. tostring(opts.preset or "balanced") .. "):\n" ..
                "-- original --\n" .. expected .. "-- artifact --\n" .. got)
        end
    end)
end

-- Integer division and native bitwise operators with 5.3 semantics:
-- floor division on negative operands, float promotion on // with a
-- float operand, shift counts past the width, arithmetic right shift.
differential("bitwise and integer division", [==[
local function fib(n) if n < 2 then return n end return fib(n-1) + fib(n-2) end
print("fib", fib(12))
print("idiv", 7//2, -7//2, 7//-2, -7//-2, 100//7)
print("mod", 7%3, -7%3, 7.5//2, 7.5%2)
print("bits", 0xFF & 0x0F, 0xF0 | 0x0F, 0xFF ~ 0x0F, ~0, ~255)
print("prec", 1+2<<3, 2*3//4, 1|2&3, 8>>1+1, 1<<2+1, 10-4//2)
print("shifts", 1<<62, -1>>1, -8>>1, 255>>8, 1<<64, 5>>64)
print("types", math.type(7//2), math.type(7/2), math.type(2*3), math.type(1<<40))
print("float", 7/2, 1.5*2)
local x = 0x80000000
print("bignum", x, x >> 31, x & 0xFFFFFFFF)
]==], {
    { preset = "balanced" },
    { preset = "max" },
})

-- Integer/float typing through the VM: literals that overflow become
-- floats, arithmetic wraps on integers, tostring keeps the ".0".
differential("integer and float typing", [==[
print("types", math.type(3), math.type(3.0), math.type(3//1), math.type(3.0//1))
print("tostr", tostring(3), tostring(3.0), tostring(1e20))
print("mixed", 1 + 2.0, 4 / 2, 4 // 2, math.type(4 / 2), math.type(4 // 2))
print("overflow", 9223372036854775807 + 1, -9223372036854775807 - 2)
print("biglit", 9223372036854775808, math.type(9223372036854775808))
print("fmt", string.format("%d %d %x", 3.0, 255, 255))
print("cmp", 1 == 1.0, 1 < 1.5, 0x10 == 16.0)
local i = 5
for k = 1, 3 do i = i // 2 end
print("loop", i, math.type(i))
]==], {
    { preset = "balanced" },
    { preset = "max" },
})

-- Binary literals: decimalized at build time by the compiler. Stock
-- Lua 5.3 refuses them ("malformed number"), so there is no original to
-- diff against -- the artifact (plain 5.3 source) must produce the
-- decimalized integers, like the cfxlua suite checks for 5.4.
if have_lua53 then
    test("binary literals decimalize for lua 5.3", function()
        local art_path = build_artifact([==[
print("bin", 0b1010, 0B1111)
print("mix", 0b1_0000, 0xff, 0X10)
print("type", math.type(0b101), 0b101 + 1)
]==], {})
        local got = normalize(run_lua53(art_path))
        local want = "bin\t10\t15\nmix\t16\t255\t16\ntype\tinteger\t6\n"
        assert(got == want, "unexpected binary literal output:\n" .. got)
    end)
end

-- goto/labels under 5.3.
differential("goto and labels", [==[
local s = 0
for i = 1, 10 do
    if i % 3 == 0 then goto next end
    s = s + i
    ::next::
end
local n = 0
::again::
n = n + 1
if n < 4 then goto again end
print("goto", s, n)
]==], {
    { preset = "balanced" },
    { preset = "max" },
})

-- utf8 library and table.unpack; the global unpack does not exist in 5.3.
differential("utf8 and table.unpack", [==[
local s = "a\xE2\x98\x83b" -- a, SNOWMAN, b
print("len", utf8.len(s))
print("char", utf8.char(0x2603) == "\xE2\x98\x83")
local p1, p2 = utf8.codepoint(s, 2, 2)
print("cp", string.format("%x", p1), p2)
print("off", utf8.offset(s, 2), utf8.offset(s, -1))
print("unpack", table.unpack({10, 20, 30}, 2, 3))
print("global", unpack == nil)
]==], {
    { preset = "balanced" },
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

-- coroutine.running() returns one value on the main thread in 5.3.
differential("coroutine.running on main", [==[
print("count", select("#", coroutine.running()))
print("same", coroutine.running() == coroutine.running())
local co = coroutine.create(function()
    print("inner", select("#", coroutine.running()))
    coroutine.yield("y")
    return "done"
end)
print("resume", coroutine.resume(co))
print("resume2", coroutine.resume(co))
]==], {
    { preset = "balanced" },
    { preset = "max" },
})

-- A plain 5.1-shaped program under the lua53 dialect.
differential("plain program regression", [==[
local t = {}
for i = 1, 5 do t[i] = i * i end
print("tab", table.concat(t, ","))
local function counter() local n = 0 return function() n = n + 1 return n end end
local c = counter()
print("closure", c(), c(), c())
local s = 0
for i = 1, 10 do if i % 2 == 0 then s = s + i end end
print("sum", s, math.type(s))
local Vec = {}
Vec.__index = Vec
function Vec.new(x, y) return setmetatable({x = x, y = y}, Vec) end
function Vec:len2() return self.x * self.x + self.y * self.y end
print("vec", Vec.new(3, 4):len2())
]==], {
    { preset = "balanced" },
    { preset = "max" },
})

-- Validation: shapes a Lua 5.3 host cannot run are refused at build time.
local function expect_error(name, opts)
    test(name, function()
        local ok, err = pcall(protect.protect, "print(1)", opts)
        assert(not ok, "build unexpectedly succeeded")
        assert(tostring(err):find("lua53", 1, true),
            "error does not name the dialect restriction: " .. tostring(err))
    end)
end

expect_error("lua53 rejects source mode (fast preset)",
    { preset = "fast", dialect = "lua53", seed = 1 })
expect_error("lua53 rejects native_lib",
    { preset = "balanced", dialect = "lua53", seed = 1, native_lib = "native/libox.so" })
expect_error("lua53 rejects native_runtime",
    { preset = "balanced", dialect = "lua53", seed = 1, native_runtime = true })
expect_error("lua53 rejects dynamic_compiler",
    { preset = "balanced", dialect = "lua53", seed = 1, dynamic_compiler = true })
expect_error("lua53 rejects payload_stages > 1",
    { preset = "balanced", dialect = "lua53", seed = 1, payload_stages = 2 })
expect_error("lua53 rejects --vm selective",
    { preset = "balanced", dialect = "lua53", seed = 1, vm = "selective" })
expect_error("lua53 rejects bind_auto",
    { preset = "balanced", dialect = "lua53", seed = 1, bind_auto = true })

test("lua51 and lua52 dialects still compile", function()
    assert(vm.compile("local x = 1 print(x)"), "plain compile broke")
    assert(vm.compile("local x = 1 print(x)", "lua51"), "explicit lua51 compile broke")
    assert(vm.compile("goto x ::x:: print(1)", "lua52"), "explicit lua52 compile broke")
end)

print(string.format("%d/%d lua53 dialect tests passed, %d skipped",
    passed, passed + failed, skipped))
os.exit(failed == 0 and 0 or 1)
