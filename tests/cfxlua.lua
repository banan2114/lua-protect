-- CfxLua dialect (--dialect cfxlua): Lua 5.4 syntax lowered to the VM --
-- bitwise operators and `//` (true 5.4 integer semantics in the artifact),
-- `<const>`/`<close>` attributes parsed, backtick hashes folded to their
-- joaat value at build time.
--
-- The differential cases run the ORIGINAL under a real Lua 5.4 binary and
-- the protected artifact under the same binary. Vanilla 5.4 has no backtick
-- hashes (that is a CfxLua extension), so the hash case instead compares
-- the artifact's output against joaat values computed here with LuaJIT's
-- bit library -- a second implementation, so a bug in either shows.
-- Without a binary (LUA54_BIN env or `lua5.4` on PATH) the differential
-- cases skip; CI builds Lua 5.4.6+ from source, so a missing binary there
-- is a loud failure, not a silent pass. Validation cases need no binary.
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

local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-cfxlua"
os.execute("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")

local function write_file(path, data)
    local file = assert(io.open(path, "wb"))
    file:write(data)
    file:close()
end

local function find_lua54()
    local candidates = { os.getenv("LUA54_BIN"), "lua5.4", "lua54" }
    for _, bin in ipairs(candidates) do
        if bin then
            local probe = DIR .. "/probe.lua"
            write_file(probe, "print(_VERSION)\n")
            local pipe = io.popen("'" .. bin .. "' '" .. probe .. "' 2>&1")
            local text = pipe and (pipe:read("*a") or "") or ""
            if pipe then pipe:close() end
            if text:find("5%.4") then return bin end
        end
    end
    return nil
end

local LUA54_BIN = find_lua54()
local have_lua54 = LUA54_BIN ~= nil

local function run_lua54(path)
    local pipe = io.popen("'" .. LUA54_BIN .. "' '" .. path .. "' 2>&1")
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
    opts.dialect = "cfxlua"
    counter = counter + 1
    opts.name = "case" .. counter .. ".lua"
    local artifact = protect.protect(source, opts)
    -- the artifact contract: plain Lua 5.4 the host parser accepts
    local path = DIR .. "/case" .. counter .. ".art.lua"
    write_file(path, artifact)
    return path
end

local function differential(name, source, variants)
    if not have_lua54 then
        skip(name, "no lua5.4 binary (set LUA54_BIN)")
        return
    end
    test(name, function()
        local src_path = DIR .. "/case" .. counter .. ".lua"
        write_file(src_path, source)
        local expected = normalize(run_lua54(src_path))
        for _, opts in ipairs(variants) do
            local art_path = build_artifact(source, opts)
            local got = normalize(run_lua54(art_path))
            assert(got == expected,
                "output differs (preset " .. tostring(opts.preset or "balanced") .. "):\n" ..
                "-- original --\n" .. expected .. "-- artifact --\n" .. got)
        end
    end)
end

-- Reference joaat (Jenkins one-at-a-time, case-insensitive), LuaJIT bit
-- flavour: deliberately a different implementation route from the
-- compiler's arithmetic one, signed 32-bit like GetHashKey.
local function joaat(s)
    local h = 0
    for i = 1, #s:lower() do
        h = bit.band(h + s:lower():byte(i), 0xFFFFFFFF)
        h = bit.band(h + bit.lshift(h, 10), 0xFFFFFFFF)
        h = bit.bxor(h, bit.rshift(h, 6))
    end
    h = bit.band(h + bit.lshift(h, 3), 0xFFFFFFFF)
    h = bit.bxor(h, bit.rshift(h, 11))
    return bit.band(h + bit.lshift(h, 15), 0xFFFFFFFF)
end

local function hash_case(name, words)
    if not have_lua54 then
        skip(name, "no lua5.4 binary (set LUA54_BIN)")
        return
    end
    test(name, function()
        local lines = {}
        for _, w in ipairs(words) do lines[#lines + 1] = "print(`" .. w .. "`)" end
        lines[#lines + 1] = "print(`ABC` == `abc`, `` == 0, math.type(`x`))"
        local source = table.concat(lines, "\n") .. "\n"
        local expected = {}
        for _, w in ipairs(words) do expected[#expected + 1] = tostring(joaat(w)) end
        expected[#expected + 1] = "true\ttrue\tinteger"
        local art_path = build_artifact(source, {})
        local got = normalize(run_lua54(art_path))
        local want = table.concat(expected, "\n") .. "\n"
        assert(got == want, "hash output differs:\n-- joaat --\n" .. want .. "-- artifact --\n" .. got)
    end)
end

hash_case("backtick hashes are joaat", { "abc", "ABC", "test", "WEAPON_PISTOL", "shape", "" })

-- Bitwise ops and floor division with true 5.4 semantics, precedence,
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

-- integer/float typing through the VM, closures, tables.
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
    { preset = "balanced", string_cipher = "xtea" },
    { preset = "balanced", string_cipher = "chacha" },
})

-- Attributes (<const>/<close>): full Lua 5.4 semantics.
differential("local attributes", [==[
local x <const> = 41
local y <const>, z = x + 1, 9
local f <close> = setmetatable({ n = 5 }, { __close = function() end })
print("attrs", x, y, z, f.n)
]==], { { preset = "balanced" } })

differential("close semantics", [==[
local log = {}
local function rec(tag)
    return setmetatable({ tag = tag }, {
        __close = function(self, err)
            log[#log + 1] = self.tag .. ":" .. (err == nil and "nil" or tostring(err))
        end
    })
end

-- 1. reverse order + nested scope
do
    local a <close> = rec("a")
    do
        local b <close> = rec("b")
        local c <close> = rec("c")
    end
    log[#log + 1] = "mid"
end

-- 2. return evaluates values BEFORE close
local function f_ret()
    local r <close> = rec("r")
    return (function() log[#log + 1] = "eval"; return 7 end)()
end
print("ret", f_ret())

-- 3. loop iteration + break
for i = 1, 3 do
    local l <close> = rec("l" .. i)
    if i == 2 then break end
end

-- 4. goto out of scope
do
    local g1 <close> = rec("g1")
    do
        local g2 <close> = rec("g2")
        goto out
    end
end
::out::
log[#log + 1] = "after-goto"

-- 5. error unwind threads the error object; outer closes with nil after pcall
local err_obj = { code = 99 }
local ok, e = pcall(function()
    local u1 <close> = rec("u1")
    local u2 <close> = rec("u2")
    error(err_obj)
end)
print("pcall", ok, e == err_obj)

-- 6. __close error on normal exit still runs remaining closers with that error
local ok2, e2 = pcall(function()
    local n1 <close> = rec("n1")
    local n2 <close> = setmetatable({}, {
        __close = function() log[#log + 1] = "n2-boom"; error("boom", 0) end
    })
end)
print("normal-err", ok2, e2)

-- 7. __close error during unwind replaces the original error
local ok3, e3 = pcall(function()
    local w1 <close> = rec("w1")
    local w2 <close> = setmetatable({}, {
        __close = function(_, err) log[#log + 1] = "w2:" .. tostring(err); error("replace", 0) end
    })
    error("orig", 0)
end)
print("unwind-err", ok3, e3)

-- 8. nil value is a no-op
do
    local z <close> = nil
    log[#log + 1] = "after-nil"
end

-- 9. tail-call: callee body runs before caller's <close>
local function callee()
    log[#log + 1] = "callee"
    return 42
end
local function caller()
    local t <close> = rec("t")
    return callee()
end
print("tail", caller())

print(table.concat(log, " "))
]==], { { preset = "balanced" }, { preset = "max" } })

if have_lua54 then
    test("binary literals decimalize for lua 5.4", function()
        local art_path = build_artifact("print(0b1010, 0B1111_0000, math.type(0b101))\n", {})
        local got = normalize(run_lua54(art_path))
        assert(got == "10\t240\tinteger\n", "unexpected binary literal output: " .. got)
    end)
end

if have_lua54 then
    test("close non-closable value fails at declaration", function()
        local art_path = build_artifact("local f <close> = 5\nprint(f)\n", {})
        local ok, out = pcall(run_lua54, art_path)
        assert(not ok or tostring(out):find("non%-closable", 1) ~= nil,
            "expected non-closable error, got: " .. tostring(out))
    end)
end

test("const and close assignment rejected at compile time", function()
    local compiler = require("tools.luavm.compiler")
    local ok1, err1 = pcall(compiler.compile, "local x <const> = 1\nx = 2\n", "cfxlua")
    assert(not ok1 and tostring(err1):find("const variable 'x'", 1, true),
        "expected const assign error, got: " .. tostring(err1))
    local ok2, err2 = pcall(compiler.compile, "local f <close> = nil\nf = nil\n", "cfxlua")
    assert(not ok2 and tostring(err2):find("const variable 'f'", 1, true),
        "expected close assign error, got: " .. tostring(err2))
end)

-- 5.4 surface: \u escapes, string.format with integers, goto, numeric
-- for with integer bounds staying integer.
differential("lua 5.4 surface", [==[
print("uni", "☃A")
print("fmt", string.format("%d %x %05d", 255, 255, 42))
local s = 0
for i = 1, 5 do s = s + i end
print("sum", s, math.type(s))
local n = 0
::again::
n = n + 1
if n < 3 then goto again end
print("goto", n)
print("hex", 0xFF, 0x10p2)
]==], { { preset = "balanced" } })

-- A plain 5.1-shaped program under the cfxlua dialect: nothing about the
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
]==], { { preset = "balanced" } })

-- Validation: shapes a CfxLua host cannot run are refused at build time.
local function expect_error(name, source, opts)
    test(name, function()
        local ok, err = pcall(protect.protect, source, opts)
        assert(not ok, "build unexpectedly succeeded")
        assert(tostring(err):find("cfxlua", 1, true),
            "error does not name the dialect restriction: " .. tostring(err))
    end)
end

expect_error("cfxlua rejects source mode (fast preset)",
    "print(1)", { preset = "fast", dialect = "cfxlua", seed = 1 })
expect_error("cfxlua rejects native_lib",
    "print(1)", { preset = "balanced", dialect = "cfxlua", seed = 1, native_lib = "native/libox.so" })
expect_error("cfxlua rejects native_runtime",
    "print(1)", { preset = "balanced", dialect = "cfxlua", seed = 1, native_runtime = true })
expect_error("cfxlua rejects dynamic_compiler",
    "print(1)", { preset = "balanced", dialect = "cfxlua", seed = 1, dynamic_compiler = true })
expect_error("cfxlua rejects payload_stages > 1",
    "print(1)", { preset = "balanced", dialect = "cfxlua", seed = 1, payload_stages = 2 })
expect_error("cfxlua rejects --vm selective",
    "print(1)", { preset = "balanced", dialect = "cfxlua", seed = 1, vm = "selective" })
expect_error("cfxlua rejects bind_auto",
    "print(GetHashKey('x'))", { preset = "balanced", dialect = "cfxlua", seed = 1, bind_auto = true })

test("unknown dialect rejected by protect and compiler", function()
    local ok = pcall(protect.protect, "print(1)",
        { preset = "balanced", dialect = "cobol", seed = 1 })
    assert(not ok, "protect accepted dialect 'cobol'")
    local ok2 = pcall(vm.compile, "print(1)", "cobol")
    assert(not ok2, "compiler accepted dialect 'cobol'")
end)

test("lua51 and luau dialects still compile", function()
    assert(vm.compile("local x = 1 print(x)"), "plain compile broke")
    assert(vm.compile("local x = 1 print(x)", "lua51"), "explicit lua51 compile broke")
    assert(vm.compile("local x: number = 1 print(x)", "luau"), "luau compile broke")
end)

print(string.format("%d/%d cfxlua dialect tests passed, %d skipped",
    passed, passed + failed, skipped))
os.exit(failed == 0 and 0 or 1)
