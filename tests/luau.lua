-- Luau dialect (--dialect luau): the VM compiler parses Luau (type
-- annotations erased, compound assignment and string interpolation lowered,
-- `continue`, if-expressions) and the artifact is plain Lua that a Luau
-- host runs (bit32 shim, no ffi/loadstring paths).
--
-- The differential cases run the ORIGINAL under a real Luau binary and the
-- protected artifact under the same binary, byte for byte (addresses
-- normalized). Without a binary (LUAU_BIN env or `luau` on PATH) those cases
-- skip; CI downloads the official release, so a missing binary there is a
-- loud failure, not a silent pass. The validation cases need no binary.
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

local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-luau"
os.execute("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")

local function write_file(path, data)
    local file = assert(io.open(path, "wb"))
    file:write(data)
    file:close()
end

local LUAU_BIN = os.getenv("LUAU_BIN") or "luau"

local function run_luau(path)
    local pipe = io.popen("'" .. LUAU_BIN .. "' '" .. path .. "' 2>&1")
    local text = pipe and (pipe:read("*a") or "") or ""
    if pipe then pipe:close() end
    return text
end

-- table addresses and CRLF line endings are the only sanctioned differences
local function normalize(text)
    text = text:gsub("\r\n", "\n")
    text = text:gsub("0x[0-9a-fA-F]+", "0xADDR")
    return text
end

local have_luau = false
do
    local probe = DIR .. "/probe.lua"
    write_file(probe, 'print("luau-probe-ok")\n')
    if normalize(run_luau(probe)):find("luau%-probe%-ok") then have_luau = true end
end

local counter = 0
local function differential(name, source, variants)
    if not have_luau then
        skip(name, "no luau binary (set LUAU_BIN)")
        return
    end
    counter = counter + 1
    local src_path = DIR .. "/case" .. counter .. ".lua"
    write_file(src_path, source)
    local expected = normalize(run_luau(src_path))
    for _, opts in ipairs(variants) do
        opts.preset = opts.preset or "balanced"
        opts.seed = opts.seed or 7
        opts.dialect = "luau"
        opts.name = "case" .. counter .. ".lua"
        local artifact = protect.protect(source, opts)
        -- the artifact contract: plain Lua the host parser accepts
        assert(loadstring(artifact), "artifact does not load as plain Lua")
        local art_path = DIR .. "/case" .. counter .. ".art.lua"
        write_file(art_path, artifact)
        local got = normalize(run_luau(art_path))
        assert(got == expected,
            "output differs (preset " .. tostring(opts.preset) .. "):\n-- original --\n" ..
            expected .. "-- artifact --\n" .. got)
    end
    passed = passed + 1
    print("ok   - " .. name)
end

-- Everything at once: aliases, generics, casts, compound-once, interpolation,
-- all four loop kinds with continue, if-expressions, closures over loop vars.
differential("kitchen sink", [==[
type Vec = { x: number, y: number }
export type Pair<T, U> = { first: T, second: U }
local function fib(n: number): number
    if n < 2 then return n end
    return fib(n - 1) + fib(n - 2)
end
print("fib", fib(12))
local v: Vec = { x = 1_000, y = 0b1010 }
print("vec", v.x, v.y)
local p: Pair<string, number> = { first = "a", second = 7 }
print("pair", p.first, p.second)
local cnt = 0
local t = { k1 = 0, k2 = 0 }
local function idx(): string cnt += 1; return "k" .. cnt end
t[idx()] += 5
t[idx()] += 2
print("compound once", cnt, t.k1, t.k2)
local s = 10
s += 5; s -= 3; s *= 2; s /= 4; s %= 4; s ^= 3
print("compound ops", s)
local name: string = "world"
print(`hello {name} n={1 + 2} nested={`in{1 + 1}ner`} tbl={ {1,2} }`)
print("plain braces {not interp} and {nil}")
for i = 1, 6 do
    if i % 2 == 0 then continue end
    print("odd", i)
end
local acc = 0
for w in ipairs({ 5, 6, 7 }) do acc += w end
print("forin compound", acc)
local j = 0
while j < 5 do
    j += 1
    if j == 3 then continue end
    print("while", j)
end
local r = 0
repeat
    r += 1
    if r < 4 then continue end
    print("repeat done at", r)
until r >= 5
local function classify(n: number): string
    return if n > 10 then "big" elseif n > 3 then "mid" else "small"
end
print("ifexpr", classify(20), classify(5), classify(1))
local closure_for = {}
for i = 1, 3 do closure_for[i] = function() return i end end
print("closures", closure_for[1](), closure_for[2](), closure_for[3]())
local function id<T>(x: T): T return x end
print("generic", id(42), id("s"))
local function chk(x: typeof(5)): number return x * 2 end
print("typeof", chk(21))
local evens: {number} = {}
for i = 1, 8 do if i % 2 == 0 then table.insert(evens, i) continue end end
print("evens", table.concat(evens, ","))
local casted = (5 :: number) + (2 :: number)
print("cast", casted)
local big = 1_000_000 + 0xFF_FF
print("underscores", big)
print(`multi\nline {1 + 1}\nbacktick`)
]==], {
    { preset = "balanced" },
    { preset = "max" },
    { preset = "balanced", string_cipher = "xtea" },
    { preset = "balanced", string_cipher = "chacha" },
})

-- Interpolation edges: nesting, escapes, non-string values, calls, and the
-- reminder that plain quotes never interpolate.
differential("interpolation edges", [==[
local who = "lox"
local n = 3
print(`a{who}b`)
print(`nested {`inner{who}`}`)
print(`esc \{not interp\} \\`)
print(`vals {true} {nil} {1.5} {n + 1}`)
print("quotes {who} no interp")
local function f(x) return x * 2 end
print(`call {f(21)}`)
print(`empty parts {""} done`)
]==], { { preset = "balanced" } })

-- Types in every slot the grammar allows should vanish without a trace.
differential("types erased", [==[
type Handler = (number, string) -> boolean
type Shape = { kind: string, [string]: any }
type Maybe = number?
type Both = { a: number } & { b: number }
type StrOrNum = string | number
local function apply(fn: Handler, x: number): boolean return fn(x, "s") end
print(apply(function(a: number, b: string): boolean return a > 0 end, 5))
local sizes: {{n: number}} = { { n = 1 }, { n = 2 } }
local total = 0
for _, s in ipairs(sizes) do total += s.n end
print("total", total)
local function sum(...: number): number
    local acc = 0
    for i = 1, select("#", ...) do acc += select(i, ...) end
    return acc
end
print("sum", sum(1, 2, 3, 4))
local v: StrOrNum = 42
print("union", v :: number)
local both: Both = { a = 1, b = 2 }
local maybe: Maybe = nil
print("both", both.a + both.b, maybe == nil)
local m: {[string]: number} = { a = 1, b = 2 }
local msum = 0
for k: string, val: number in pairs(m) do msum += val end
print("mapsum", msum)
local shape: Shape = { kind = "box", w = 9 }
print("shape", shape.kind, shape.w)
]==], { { preset = "balanced" } })

-- `continue` in a repeat must reach the until condition (skip it and this
-- hangs), and compound assignment must see the upvalue, not a fresh local.
differential("continue reaches until", [==[
local log = {}
local i = 0
repeat
    i += 1
    if i % 2 == 0 then continue end
    log[#log + 1] = i
until i >= 7
print(table.concat(log, ","))
local function counter()
    local n: number = 0
    local inc = function() n += 10 end
    local get = function(): number return n end
    inc()
    return get, inc
end
local get, inc = counter()
inc()
print("counter", get())
]==], { { preset = "balanced" } })

-- If-expressions nested as call arguments, table fields and each other.
differential("if expressions nested", [==[
local function grade(n)
    return if n >= 90 then "A" elseif n >= 50 then "B" else "C"
end
local t = { g = grade(73), h = if true then 1 else 2 }
print(t.g, t.h)
print(if 1 < 2 then if 3 < 4 then "deep" else "x" else "y")
local x = if false then 1 else if false then 2 else 3
print("x", x)
]==], { { preset = "balanced" } })

-- Typed variadics, string.number-ish Roblox idioms and method calls survive.
differential("methods and self", [==[
local Vec = {}
Vec.__index = Vec
function Vec.new(x: number, y: number)
    return setmetatable({ x = x, y = y }, Vec)
end
function Vec:len2(): number
    return self.x * self.x + self.y * self.y
end
function Vec:scale(k: number)
    self.x *= k
    self.y *= k
    return self
end
local v = Vec.new(3, 4):scale(2)
print("len2", v:len2(), v.x, v.y)
]==], { { preset = "balanced" } })

-- Generalized iteration: a single bare expression that is not a call
-- normalizes at run time -- a function keeps the generic-for protocol, a
-- table iterates pairs-equivalently (next-based) honoring a __iter
-- metamethod, anything else refuses with an iterate-over message. Calls and
-- multi-expression triples keep the generic-for path.
differential("generalized iteration", [==[
local t = { 3, -1, 4, 0, 5 }
local total, kept = 0, 0
for _, v in t do
    if v <= 0 then continue end
    total += v
    kept += 1
end
print("bare table", total, kept)

local seq = {}
for k, v in ipairs({ "a", "b", "c" }) do seq[#seq + 1] = k .. v end
print("call path", table.concat(seq, ","))

local make_gen = function()
    local i = 0
    return function()
        i += 1
        if i > 2 then return nil end
        return i, i * 10
    end
end
local barefn = make_gen()
local fnout = {}
for k, v in barefn do fnout[#fnout + 1] = k .. v end
print("bare function", table.concat(fnout, ","))

local iter_t = setmetatable({ 7, 8, 9 }, { __iter = function(self)
    local i = 0
    local function it(state, ctrl)
        i += 1
        local v = state[i]
        if v == nil then return nil end
        return i, v + 100
    end
    return it, self, nil
end })
local iter_out = {}
for _, v in iter_t do iter_out[#iter_out + 1] = tostring(v) end
print("__iter honoured", table.concat(iter_out, ","))

local idx_t = { items = { 40, 2 } }
local idx_total = 0
for _, v in idx_t.items do idx_total += v end
print("bare member", idx_total)

local oknum, errnum = pcall(function() for _, v in 42 do end end)
local okstr, errstr = pcall(function() for _, v in "abc" do end end)
print("bare number", oknum, tostring(errnum):match("attempt to iterate over a %a+ value"))
print("bare string", okstr, tostring(errstr):match("attempt to iterate over a %a+ value"))

local closure_t = { 10, 20, 30 }
local make = {}
for _, v in closure_t do make[#make + 1] = function() return v end end
print("fresh cells", make[1](), make[2](), make[3]())

local multi = {}
for k, v in next, { 5, 6 } do multi[#multi + 1] = k .. v end
print("triple form", table.concat(multi, ","))
]==], { { preset = "balanced" }, { preset = "max" } })

-- Validation: shapes a Luau host cannot run are refused at build time.
local function expect_error(name, source, opts)
    test(name, function()
        local ok, err = pcall(protect.protect, source, opts)
        assert(not ok, "build unexpectedly succeeded")
        assert(tostring(err):find("luau", 1, true),
            "error does not name the dialect restriction: " .. tostring(err))
    end)
end

expect_error("luau rejects source mode (fast preset)",
    "print(1)", { preset = "fast", dialect = "luau", seed = 1 })
expect_error("luau rejects native_lib",
    "print(1)", { preset = "balanced", dialect = "luau", seed = 1, native_lib = "native/libox.so" })
expect_error("luau rejects dynamic_compiler",
    "print(1)", { preset = "balanced", dialect = "luau", seed = 1, dynamic_compiler = true })
expect_error("luau rejects payload_stages > 1",
    "print(1)", { preset = "balanced", dialect = "luau", seed = 1, payload_stages = 2 })
expect_error("luau rejects --vm selective",
    "print(1)", { preset = "balanced", dialect = "luau", seed = 1, vm = "selective" })
expect_error("luau rejects bind_auto",
    "print(game.Name)", { preset = "balanced", dialect = "luau", seed = 1, bind_auto = true })

test("unknown dialect rejected by protect and compiler", function()
    local ok = pcall(protect.protect, "print(1)",
        { preset = "balanced", dialect = "cobol", seed = 1 })
    assert(not ok, "protect accepted dialect 'cobol'")
    local ok2 = pcall(vm.compile, "print(1)", "cobol")
    assert(not ok2, "compiler accepted dialect 'cobol'")
end)

test("lua51 is the default dialect and still compiles", function()
    local program = vm.compile("local x = 1 print(x)")
    assert(program, "plain compile broke")
    local program2 = vm.compile("local x = 1 print(x)", "lua51")
    assert(program2, "explicit lua51 compile broke")
end)

print(string.format("%d/%d luau dialect tests passed, %d skipped",
    passed, passed + failed, skipped))
os.exit(failed == 0 and 0 or 1)
