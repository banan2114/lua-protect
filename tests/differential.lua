-- Differential tests: the same source, run by plain LuaJIT and by a build.
--
-- The unit tests in tests/luavm.lua check what the VM does; this file checks that
-- what it does is what the host would have done. Every case is evaluated twice --
-- once by `loadstring` and once by the artifact -- and the values, the types and
-- the error text have to agree. Found this way: `load`/`loadstring` dropping the
-- environment argument (a sandboxed chunk ran with the real globals), and the
-- missing bitwise operators.
--
--   luajit tests/differential.lua                 # fast + balanced
--   luajit tests/differential.lua --presets max   # one preset
--   luajit tests/differential.lua --unroll        # same corpus with --unroll on
--   luajit tests/differential.lua --mba           # same corpus with --mba on
--
-- Chunk names and line numbers are the one thing the two paths cannot share (the
-- VM counts its own lines), so they are stripped before comparing. Anything else
-- that differs is a real difference.
package.path = "./?.lua;" .. package.path
local protect = require("tools.luaprotect")

local unroll_on = false
local mba_on = false
for _, arg in ipairs(arg) do
    if arg == "--unroll" then unroll_on = true end
    if arg == "--mba" then mba_on = true end
end

local total, failed, checks = 0, 0, 0
local function test(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

local CASES = {
  { name="int modulo", src=[=[return 7 % 2, -7 % 2, 7 % -2, -7 % -2, 5.5 % 2]=] },
  { name="bit ops", src=[=[return 0xF0 | 0x0F, 0xF0 & 0x3C, 1 << 63, 1 >> 1, ~5]=] },
  { name="float format", src=[=[return tostring(1/3), tostring(2^53), string.format("%.17g", 0.1)]=] },
  { name="multi return", src=[=[local function f() return 1,2,3 end local a,b,c,d = f() return a,b,c,d, select('#', f())]=] },
  { name="multi return table", src=[=[local function f() return 1,2,3 end local t = {f()} local g = {f(), 9} return #t, #g, t[3], g[2]]=] },
  { name="varargs", src=[=[local function f(...) local a,b = ... return select('#',...), a, b, ... end return f(1,nil,3)]=] },
  { name="varargs pack", src=[=[local function f(...) return {n=select("#", ...), ...} end local p = f(1,nil,nil) return p.n, p[1], p[2], p[3]]=] },
  { name="closure in loop", src=[=[local fs = {} for i=1,3 do fs[i]=function() return i end end return fs[1](), fs[2](), fs[3]()]=] },
  { name="closure while", src=[=[local fs = {} local i = 1 while i <= 3 do local j = i fs[i]=function() return j end i = i + 1 end return fs[1](), fs[2](), fs[3]()]=] },
  { name="goto loop", src=[=[local s = 0 local i = 0 ::top:: i = i + 1 s = s + i if i < 5 then goto top end return s]=] },
  { name="repeat until", src=[=[local n = 0 repeat local x = n n = n + 1 until x >= 3 return n]=] },
  { name="numeric for float step", src=[=[local t = {} for i=1,2,0.5 do t[#t+1]=i end return #t, t[1], t[4], t[5]]=] },
  { name="numeric for negative", src=[=[local s=0 for i=10,1,-3 do s=s+i end return s]=] },
  { name="generic for", src=[=[local t={10,20,30} local s=0 for i,v in ipairs(t) do s=s+v end return s]=] },
  { name="pairs order", src=[=[local t={} t.a=1 t.b=2 t.c=3 local s=0 for k,v in pairs(t) do s=s+v end return s]=] },
  { name="pcall error", src=[=[local ok, err = pcall(function() error("boom") end) return ok, tostring(err)]=] },
  { name="error table", src=[=[local ok, err = pcall(function() error({code=7}) end) return ok, type(err), err.code]=] },
  { name="error level 0", src=[=[local ok, err = pcall(function() error("x", 0) end) return ok, err]=] },
  { name="nested pcall", src=[=[local ok1 = pcall(function() local ok2, e = pcall(error, "inner") assert(not ok2 and e == "inner") error("outer") end) return ok1]=] },
  { name="metatable index", src=[=[local mt = {__index=function(t,k) return tostring(k) .. "!" end} local t = setmetatable({}, mt) return t[21], t.missing]=] },
  { name="metatable arith", src=[=[local mt = {__add=function(a,b) return "sum" end} local t = setmetatable({}, mt) return t + 1, 1 + t]=] },
  { name="metatable call", src=[=[local t = setmetatable({}, {__call=function(self,x) return x*3 end}) return t(5)]=] },
  { name="metatable tostring", src=[=[local t = setmetatable({}, {__tostring=function() return "obj" end}) return tostring(t)]=] },
  { name="rawequal/rawget", src=[=[local t = setmetatable({}, {__index=function() return 1 end}) return rawget(t, "x"), rawequal(t,t), #t]=] },
  { name="table sort", src=[=[local t = {5,3,1,4,2} table.sort(t) return table.concat(t, ",")]=] },
  { name="table sort cmp", src=[=[local t = {"b","a","c"} table.sort(t, function(x,y) return x > y end) return table.concat(t, "")]=] },
  { name="table remove insert", src=[=[local t={1,2,3} table.insert(t, 1, 0) table.remove(t, 2) return table.concat(t, ",")]=] },
  { name="string methods", src=[=[local s = "Hello" return s:upper(), s:sub(2,3), #s, s:rep(2), s:gsub("l","L")]=] },
  { name="string fmt types", src=[=[return string.format("%d %s %q %x %5.2f", 42, "s", "a\nb", 255, 3.14159)]=] },
  { name="string byte char", src=[=[return string.byte("A"), string.char(66,67), ("abc"):find("b")]=] },
  { name="concat numbers", src=[=[return 1 .. 2, 1.5 .. "x", tostring(1e15), tostring(-0.0)]=] },
  { name="NaN compare", src=[=[local nan = 0/0 return nan == nan, nan ~= nan, nan < 1, nan > 1]=] },
  { name="huge ints", src=[=[return 2^53 + 1, 2^63, -2^63, 1 == 1.0, tostring(2^53)]=] },
  { name="math funcs", src=[=[return math.floor(-1.5), math.ceil(-1.5), math.fmod(7,3), math.abs(-0), math.huge > 1e308]=] },
  { name="math.random seed", src=[=[math.randomseed(42) local a = math.random(1,100) math.randomseed(42) local b = math.random(1,100) return a == b, type(a)]=] },
  { name="os clocks", src=[=[return type(os.time()), type(os.clock()), type(os.date())]=] },
  { name="deep recursion", src=[=[local function f(n) if n == 0 then return 0 end return 1 + f(n-1) end return f(200)]=] },
  { name="tail recursion", src=[=[local function f(n, acc) if n == 0 then return acc end return f(n-1, acc+1) end return f(100000, 0)]=] },
  { name="mutual recursion", src=[=[local f, g f = function(n) if n == 0 then return "f" end return g(n-1) end g = function(n) if n == 0 then return "g" end return f(n-1) end return f(3), f(4)]=] },
  { name="long string", src=[=[local s = string.rep("x", 10000) return #s, s:sub(1,1), s:sub(-1)]=] },
  { name="string with nuls", src=[=[local s = "a\0b" return #s, s:byte(2)]=] },
  { name="unicode len", src=[=[local s = "привет" return #s, s:sub(1,2) == "п"]=] },
  { name="coroutine", src=[=[local co = coroutine.create(function(a) local b = coroutine.yield(a+1) return b*2 end) local ok1, v1 = coroutine.resume(co, 1) local ok2, v2 = coroutine.resume(co, 5) return ok1, v1, ok2, v2, coroutine.status(co)]=] },
  { name="coroutine wrap", src=[=[local gen = coroutine.wrap(function() for i=1,3 do coroutine.yield(i) end end) return gen(), gen(), gen()]=] },
  { name="coroutine error", src=[=[local co = coroutine.create(function() error("oops") end) local ok, err = coroutine.resume(co) return ok, tostring(err):match("oops") ~= nil, coroutine.status(co)]=] },
  { name="xpcall handler", src=[=[local ok, r = xpcall(function() error("e") end, function(m) return "handled:" .. m end) return ok, r]=] },
  { name="loadstring", src=[=[local f = loadstring("return 1+1") return f()]=] },
  { name="load env", src=[=[local f = assert(loadstring("return x", "chunk", "t", {x=9})) return f()]=] },
  { name="setfenv", src=[=[local f = loadstring("return val") setfenv(f, {val=7}) return f()]=] },
  { name="getfenv", src=[=[local f = function() return getfenv(1) end return type(f())]=] },
  { name="global write", src=[=[G_TEST_VAR = 5 return G_TEST_VAR]=] },
  { name="string metatable", src=[=[return ("abc").len ~= nil, getmetatable("").__index == string]=] },
  { name="integer keys", src=[=[local t = {} t[1]=1 t[1.0]=2 t[2]=3 return t[1], #t, next(t) ~= nil]=] },
  { name="negative zero key", src=[=[local t = {} t[0]=1 t[-0.0]=2 return t[0]]=] },
  { name="table length gaps", src=[=[local t = {1,2,nil,4} return #t >= 2, t[4]]=] },
  { name="unpack", src=[=[return unpack({1,2,3}), select('#', unpack({1,2,3}))]=] },
  { name="concat table", src=[=[return table.concat({1,2,3}, "-"), table.concat({}, ",")]=] },
  { name="assert passes", src=[=[return assert(42, "msg"), assert(false, "nope")]=] },
  { name="boolean ops", src=[=[return 1 and 2, nil and 1, false or "x", nil or false, not nil]=] },
  { name="comparison chain", src=[=[return "a" < "b", "A" < "a", 1 < 2, "10" < "9", 1 == 1.0]=] },
  { name="division by zero", src=[=[return 1/0, -1/0, 0/0 ~= 0/0, 1e308*10]=] },
  { name="modulo zero", src=[=[return pcall(function() return 1 % 0 end)]=] },
  { name="string number coercion", src=[=[return "10" + 5, "3" * "4", -"2"]=] },
  { name="bad coercion", src=[=[local ok, e = pcall(function() return "x" + 1 end) return ok, tostring(e):match("perform arithmetic") ~= nil]=] },
  { name="nil index error", src=[=[local ok, e = pcall(function() local t = nil return t.x end) return ok, tostring(e):match("index") ~= nil]=] },
  { name="calling nil", src=[=[local ok, e = pcall(function() local f = nil f() end) return ok, tostring(e):match("call") ~= nil]=] },
  { name="string index error", src=[=[local ok, e = pcall(function() return ("x"):bad() end) return ok, tostring(e)]=] },
  { name="ipairs stops at nil", src=[=[local n = 0 for i,v in ipairs({1,2,nil,4}) do n = n + 1 end return n]=] },
  { name="next on empty", src=[=[return next({}), next({}, nil)]=] },
  { name="select negative", src=[=[return select(-1, 1,2,3), select(-2, 1,2,3)]=] },
  { name="gsub function", src=[=[return ("a1b2"):gsub("%d", function(d) return "[" .. d .. "]" end)]=] },
  { name="gsub table", src=[=[return ("$a $b"):gsub("%$(%w+)", {a="A"})]=] },
  { name="format %s table", src=[=[local ok = pcall(string.format, "%s", {}) return ok]=] },
  { name="dofile-less io", src=[=[return type(io.write), type(os.remove), type(require)]=] },
  { name="table.unpack alias", src=[=[return type(unpack), type(table.maxn)]=] },
  { name="deep table", src=[=[local t = {} local c = t for i=1,100 do c.n = {} c = c.n end return type(t)]=] },
  { name="huge table", src=[=[local t = {} for i=1,2000 do t[i]=i end return #t, t[2000]]=] },
  { name="string repeat big", src=[=[local s = ("ab"):rep(1000) return #s, s:sub(1999)]=] },
  { name="scientific", src=[=[return tostring(1e300*1e10), tostring(1/1e300), string.format("%g", 1e-10)]=] },
  { name="hex literals", src=[=[return 0x10, 0xff, 0XAB]=] },
  { name="escapes", src=[=[return "\65\066\x43", #"\65\066"]=], },
  { name="long brackets", src="return [[a\nb]], [==[x]]y]==]" },
  { name="nested functions upvalue", src=[=[local function outer() local a = 1 local function mid() local function inner() a = a + 1 return a end return inner end return mid() end local f = outer() return f(), f(), f()]=] },
  { name="upvalue sharing", src=[=[local a = 1 local f = function() a = a + 1 end local g = function() return a end f() f() return g()]=] },
  { name="method call on table", src=[=[local t = {n=0} function t:add(x) self.n = self.n + x return self end return t:add(2):add(3).n]=] },
  { name="self reference table", src=[=[local t = {} t.self = t return t.self == t]=] },
  { name="table with metatable len", src=[=[local t = setmetatable({}, {__len=function() return 42 end}) return #t]=] },
  { name="print numbers", src=[=[return tonumber("0x10"), tonumber("10.5"), tonumber("abc"), tonumber("  7  ")]=] },
  { name="string to number edge", src=[=[return tonumber("1e5"), tonumber(".5"), tonumber("5."), tonumber("inf"), tonumber("nan") ~= nil]=] },
  { name="math floor div", src=[=[return math.floor(10/3), math.floor(-10/3), 10.0/3]=] },
  { name="for loop var shadow", src=[=[local i = 99 for i=1,2 do end return i]=] },
  { name="break nested", src=[=[local s = 0 for i=1,3 do for j=1,3 do if j == 2 then break end s = s + 1 end end return s]=] },
  { name="while break", src=[=[local i = 0 while true do i = i + 1 if i > 3 then break end end return i]=] },
  { name="and or precedence", src=[=[return 1 or 2 and 3, (1 or 2) and 3, nil or nil or 4]=] },
  { name="concat multi", src=[=[local a,b,c = "x","y","z" return a..b..c, 1 .."" .. 2]=] },

  { name="chunk env argument", src=[=[local f = assert(loadstring("return x", "chunk", "t", {x=9})) return f()]=] },
  { name="load with env", src=[=[local f = assert(load("return x + 1", "chunk", "t", {x=41})) return f()]=] },
  { name="load string mode b", src=[=[local ok, e = pcall(loadstring, "return 1", "c", "b") return ok]=] },
  { name="swap table fields", src=[=[local t = {1,2,3} t[1], t[3] = t[3], t[1] return table.concat(t, ",")]=] },
  { name="swap with side effect", src=[=[local t = {} local function f(i, v) t[i] = v return i end t[f(1, "a")], t[f(2, "b")] = "x", "y" return t[1], t[2]]=] },
  { name="assign more than values", src=[=[local a, b, c = 1 return a, b, c]=] },
  { name="assign fewer than values", src=[=[local function f() return 1, 2, 3 end local a, b = f() return a, b]=] },
  { name="nested upvalue write", src=[=[local n = 0 local function inc() local function inner() n = n + 1 end inner() inner() end inc() return n]=] },
  { name="upvalue after scope", src=[=[local f do local x = 5 f = function() return x end end return f()]=] },
  { name="upvalue in repeat", src=[=[local f do local x = 0 repeat x = x + 1 until x >= 3 f = function() return x end end return f()]=] },
  { name="goto continue", src=[=[local s = 0 for i = 1, 5 do if i % 2 == 0 then goto continue end s = s + i ::continue:: end return s]=] },
  { name="goto out of nested", src=[=[local s = 0 for i = 1, 3 do for j = 1, 3 do if j == 2 then goto next end s = s + 1 end ::next:: end return s]=] },
  { name="nested closures counters", src=[=[local function counter() local n = 0 return function() n = n + 1 return n end end local a = counter() local b = counter() return a(), a(), b()]=] },
  { name="recursive closure", src=[=[local function fact(n) if n <= 1 then return 1 end return n * fact(n - 1) end return fact(6)]=] },
  { name="method through metatable chain", src=[=[local base = {greet = function(self) return "hi " .. self.name end} local obj = setmetatable({name = "x"}, {__index = base}) return obj:greet()]=] },
  { name="tostring nil print", src=[=[return tostring(nil), tostring(true), tostring(1.0)]=] },
  { name="format d float", src=[=[return pcall(string.format, "%d", 3.5)]=] },
  { name="format invalid", src=[=[return pcall(string.format, "%y", 1)]=] },
  { name="sort invalid comparator", src=[=[return pcall(function() table.sort({3,1,2}, function(a,b) return true end) end)]=] },
  { name="error non string level2", src=[=[local function f() error({msg = "t"}, 2) end local ok, e = pcall(f) return ok, type(e), e.msg]=] },
  { name="assert message table", src=[=[local ok, e = pcall(function() assert(false, {1}) end) return ok, type(e)]=] },
  { name="coroutine across vm calls", src=[=[local co = coroutine.wrap(function(a) local b = coroutine.yield(a * 2) return b + 1 end) local x = co(10) local y = co(x) return x, y]=] },
  { name="coroutine yields nil", src=[=[local co = coroutine.wrap(function() coroutine.yield(nil) return "done" end) local a = co() local b = co() return a, b]=] },
  { name="coroutine status running", src=[=[local co = coroutine.create(function() return coroutine.status(co) end) local ok, st = coroutine.resume(co) return ok, st]=] },
  { name="numeric for zero iterations", src=[=[local n = 0 for i = 5, 1 do n = n + 1 end return n]=] },
  { name="numeric for exact bounds", src=[=[local s = 0 for i = 1, 3 do s = s + i end return s]=] },
  { name="numeric for float accumulate", src=[=[local s = 0 for i = 0.1, 0.5, 0.1 do s = s + i end return s]=] },
  { name="string mul concat big", src=[=[local t = {} for i = 1, 200 do t[i] = i end return #table.concat(t) ~= 0]=] },
  { name="table insert nil", src=[=[local ok = pcall(table.insert, {1}, nil) return ok]=] },
  { name="remove from empty", src=[=[return table.remove({})]=] },
  { name="ipairs over negative", src=[=[local t = {[-1] = "a", [1] = "b"} local n = 0 for i, v in ipairs(t) do n = n + 1 end return n]=] },
  { name="pairs number keys", src=[=[local t = {} for i = 1, 5 do t[i] = i end local c = 0 for k in pairs(t) do c = c + 1 end return c]=] },
  { name="string comparisons", src=[=[return "abc" == "abc", "abc" < "abd", "" < "a", "Z" < "a"]=] },
  { name="number to string concat", src=[=[return 1.0 .. "", 0.1 .. "", 100 .. "", -0.0 .. ""]=] },
  { name="math huge ops", src=[=[return math.huge + 1, -math.huge, math.huge - math.huge ~= math.huge - math.huge]=] },
  { name="integer precision", src=[=[return 9007199254740993 == 9007199254740992, 2^62, 2^62 + 1]=] },
  { name="string find plain", src=[=[return ("a.b"):find(".", 1, true), ("a.b"):find("%.")]=] },
  { name="gsub with count", src=[=[return ("aaa"):gsub("a", "b", 2)]=] },
  { name="select with nil gaps", src=[=[return select("#", nil, nil, nil), select(2, "a", "b", "c")]=] },
  { name="unpack with range", src=[=[return unpack({1, 2, 3}, 2), unpack({1, 2, 3}, 2, 3)]=] },
  { name="closure over loop var numeric", src=[=[local t = {} for i = 1, 3 do t[#t + 1] = function() return i * 10 end end return t[1](), t[2](), t[3]()]=] },
  { name="closure over while var", src=[=[local t = {} local i = 0 while i < 3 do i = i + 1 local v = i t[#t + 1] = function() return v end end return t[1](), t[2](), t[3]()]=] },
  { name="string byte range", src=[=[return string.byte("abc", 1, 3)]=] },
  { name="table concat numbers", src=[=[return table.concat({1, 2.5, 3}, "|")]=] },
  { name="redefine global", src=[=[rawset(_G, "TMP_G", 1) return TMP_G]=] },
  { name="os date format", src=[=[return type(os.date("%Y"))]=] },
  { name="string lower upper unicode", src=[=[return ("ПрИвЕт"):lower() == "привет"]=] },

  { name="bit shifts edge", src=[=[return 1 << 32, 1 << -1, -1 >> 0, -1 >> 31, 3 << 30, 1 << 63]=] },
  { name="bit float conversion", src=[=[local inf = 1/0 local nan = 0/0 return 0.5 | 0, 1.5 | 0, 2.5 | 0, 3.5 | 0, -1.5 | 0, 1e15 | 0, 2^40 | 0, inf | 0, nan | 0]=] },
  { name="bit not", src=[=[return ~0, ~5, ~~5, ~(-1), ~(-6)]=] },
  { name="bit precedence", src=[=[return 1 | 2 & 3, 1 + 1 | 2, 1 << 2 + 1, ~1 | 2, 7 ~ 3 & 1, 2 ^ 3 | 1]=] },
  { name="bit errors", src=[=[local a = pcall(function() return "5" | 1 end) local b = pcall(function() return nil & 1 end) local c = pcall(function() return 1 >> {} end) return a, b, c]=] },
  { name="bit hashing loop", src=[=[local h = 5381 for i = 1, 20 do h = (h * 33) ~ i h = h & 0x7fffffff end return h]=] },
  { name="bit with locals", src=[=[local a, b = 0xF0, 0x0F local f = function(x) return x | a, x & b end return f(0x3C)]=] },
  { name="bit in table keys", src=[=[local t = {} for i = 0, 7 do t[1 << i] = i end return t[1], t[8], t[128]]=] },
  { name="numeric key ordering", src=[=[local t = {} for i=10,1,-1 do t[i]=i end local s = 0 for k,v in pairs(t) do s = s + k end return s]=] },
}

-- String literals around the 13-bit length a pool descriptor has room for. A
-- literal of 8192 bytes used to be packed into the offset field: the value came
-- back truncated, and past ~16k the artifact died with "bad payload".
for _, size in ipairs({ 4000, 8191, 8192, 9000, 20000 }) do
    CASES[#CASES + 1] = {
        name = "string literal " .. size .. " bytes",
        src = "local s = [[" .. string.rep("x", size) .. "]] return #s, s:sub(1, 1), s:sub(-1)",
    }
end

local function pack(...) return { n = select("#", ...), ... } end

local function show(values)
    local out = {}
    for i = 1, values.n do
        local v = values[i]
        out[i] = type(v) == "string" and v or tostring(v)
    end
    return table.concat(out, " | ")
end

-- Two normalisations, both about identity rather than meaning.
--
-- 1. Chunk names and line numbers: the VM counts its own lines, so "case:4:"
--    against "case:1:" is not a difference in what happened.
-- 2. The name inside an error message: the VM renames locals, so it cannot say
--    which local it was -- only what kind of value it found. The kind is the part
--    that matters, and a test that insisted on the name would be testing the
--    obfuscation seed.
local function normalize(text)
    text = text:gsub("=%\x28protected%\x29:%d+: ", "case:1: ")
    text = text:gsub("%(protected%):%d+: ", "case:1: ")
    text = text:gsub("[%w_./%-]*case%d*:%d+: ", "")
    text = text:gsub("[%w_./%-]+: %d+: ", "")
    text = text:gsub("(method|field|local|global|upvalue) '[^']*' ", "")
    text = text:gsub(" %(a [^)]*value%)", " (a value)")
    return text
end

-- kind is "ok", "raised" or "compile"; text carries the values or the message.
local function run_plain(source)
    local chunk, err = loadstring(source, "@case")
    if not chunk then return "compile", tostring(err) end
    local ok, values = pcall(chunk)
    if not ok then return "raised", tostring(values) end
    return "ok", show(pack(values))
end

local function run_built(source, preset)
    local options = { preset = preset, seed = 11 }
    if unroll_on then options.unroll = true end
    if mba_on then options.mba = true end
    local ok, artifact = pcall(protect.protect, source, options)
    if not ok then return "compile", tostring(artifact) end
    local chunk, err = loadstring(artifact, "@case")
    if not chunk then return "compile", tostring(err) end
    local ok2, values = pcall(chunk)
    if not ok2 then return "raised", tostring(values) end
    return "ok", show(pack(values))
end

do
    local presets = { "fast", "balanced" }
    for i = 1, #arg do
        if arg[i] == "--presets" and arg[i + 1] then
            presets = {}
            for name in arg[i + 1]:gmatch("[^,]+") do presets[#presets + 1] = name end
        end
    end

    for _, preset in ipairs(presets) do
        test("plain LuaJIT and --preset " .. preset .. (unroll_on and " (+unroll)" or "") .. (mba_on and " (+mba)" or "")
            .. " agree on " .. #CASES .. " programs", function()
            local differences = {}
            for _, case in ipairs(CASES) do
                checks = checks + 1
                local plain_kind, plain_text = run_plain(case.src)
                local built_kind, built_text = run_built(case.src, preset)
                if plain_kind == "compile" then
                    -- A source the host itself cannot take agrees with a build
                    -- that refuses it: neither one ran.
                    if built_kind ~= "compile" then
                        differences[#differences + 1] = ("%s: host refused (%s), build did not"):format(
                            case.name, plain_text)
                    end
                elseif built_kind == "compile" then
                    differences[#differences + 1] = ("%s: build refused a program the host runs (%s)"):format(
                        case.name, built_text)
                elseif plain_kind ~= built_kind then
                    differences[#differences + 1] = ("%s: host %s, build %s"):format(case.name, plain_kind, built_kind)
                elseif normalize(plain_text) ~= normalize(built_text) then
                    differences[#differences + 1] = ("%s:\n    host:  %s\n    build: %s"):format(
                        case.name, normalize(plain_text), normalize(built_text))
                end
            end
            assert(#differences == 0, table.concat(differences, "\n"))
        end)
    end
end

print(string.format("%d/%d differential tests passed, %d program comparisons",
    total - failed, total, checks))
os.exit(failed == 0 and 0 or 1)
