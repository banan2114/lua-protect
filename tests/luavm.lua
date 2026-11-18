-- Unit and differential tests for the custom Lua-source virtualizer.
local vm = require("tools.luavm")
local total, failed = 0, 0

local function test(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

local function run(source, options)
    local program = vm.compile(source)
    local chunk, err = loadstring(vm.emit(program, "test.lua", options))
    assert(chunk, err)
    return chunk()
end

local function pack(...) return { n = select("#", ...), ... } end

test("arithmetic, locals, while, if/else, break", function()
    local result = run([[
        local i = 0
        local total = 0
        while i < 10 do
            i = i + 1
            if i == 8 then break end
            if i % 2 == 0 then total = total + i else total = total + 1 end
        end
        return total
    ]], { seed = 1 })
    assert(result == 16, "expected 16, got " .. tostring(result))
end)

test("Lua logical operators short-circuit and return operands", function()
    local calls = 0
    _G.__luavm_test_bump = function() calls = calls + 1; return "hit" end
    local result = run([[return (false and __luavm_test_bump()) or __luavm_test_bump()]], { seed = 2 })
    _G.__luavm_test_bump = nil
    assert(result == "hit" and calls == 1, "short-circuit semantics changed")
end)

test("Lua unary/exponent precedence, concat and comparison precedence", function()
    local result = run([[local x = -2^2; if not x == -4 then return 0 end; if x == -4 and "a" .. "b" == "ab" then return 7 end return 0]], { seed = 3 })
    assert(result == 7, "expression precedence result mismatch")
end)

test("global read/write and builtin calls", function()
    _G.__luavm_test_global = 3
    local result = run([[__luavm_test_global = __luavm_test_global + 4; print("vm-ok"); return __luavm_test_global]], { seed = 4 })
    assert(result == 7 and _G.__luavm_test_global == 7, "global environment mismatch")
    _G.__luavm_test_global = nil
end)

test("tables, indexed assignment, functions, methods and shared upvalues", function()
    local result = run([[
        local t = { x = 3, [4] = 5, 7, 8 }
        function t:add(v) self.x = self.x + v end
        local function make(start)
            return function(step) start = start + step; return start end
        end
        local next_value = make(10)
        t:add(next_value(2))
        return t.x + t[4] + t[1] + t[2] + next_value(3)
    ]], { seed = 5 })
    assert(result == 50, "table/closure result mismatch: " .. tostring(result))
end)

test("internal multiple-return checks do not probe user table metatables", function()
    local value = run([[local object=setmetatable({answer=42},{__index=function(self,key) if key=="tag" then error("VM probed internal tag on user table") end end}); local function read(value) return value.answer end; return read(object)]], { seed = 52 })
    assert(value == 42, "VM's internal multi-return check triggered user __index")
end)

test("Lua call sugar for string/table arguments and methods", function()
    local text, value = run([[
        local function identity(x) return x end
        local obj = { prefix = "p" }
        function obj:concat(x) return self.prefix .. x end
        local t = identity { answer = 17 }
        return obj:concat "q", t.answer
    ]], { seed = 23 })
    assert(text == "pq" and value == 17, "call sugar result mismatch")
end)

test("getfenv/setfenv map virtual functions and active VM frames", function()
    local value, same = run([[
        local f = function() return answer end
        local env = setmetatable({ answer = 42 }, { __index = _G })
        setfenv(f, env)
        local a = f()
        local got = getfenv(f)
        local function active() setfenv(1, env); return answer, getfenv(1) == env end
        local b, ok = active()
        return a + b, got == env and ok
    ]], { seed = 22 })
    assert(value == 84 and same == true, "virtual environment handling mismatch")
end)

test("setfenv at VM chunk level returns the generated chunk function", function()
    local kind, same = run([[local env=setmetatable({ value=8 }, {__index=_G}); local f=setfenv(1,env); return type(f), getfenv(f)==env]], { seed = 27 })
    assert(kind == "function" and same, "chunk environment return semantics mismatch")
end)

test("coroutine frames and yields stay isolated from the caller VM frame", function()
    local first_ok, first, second_ok, second, what, line, local_value, trace = run([[
        local co = coroutine.create(function(start)
            local sent = coroutine.yield(start + 1)
            return sent + 2
        end)
        local ok1, a = coroutine.resume(co, 4)
        local info = debug.getinfo(co, 1, "S")
        local local_name, local_value = debug.getlocal(co, 1, 1)
        local trace = debug.traceback(co, "paused", 0)
        local ok2, b = coroutine.resume(co, 7)
        return ok1, a, ok2, b, info.what, local_name, local_value, trace
    ]], { seed = 26, debug_symbols = true })
    assert(first_ok and first == 5 and second_ok and second == 9 and what == "Lua" and line == "start" and local_value == 4,
        "coroutine VM frame mismatch")
    assert(trace:find("paused", 1, true) and trace:find("test.lua:", 1, true), "thread traceback should contain message and suspended VM source frame")
end)

test("ordinary LuaJIT FFI values use native operations", function()
    local result = run([=[local ffi=require("ffi"); local x=ffi.new("int[1]",3); x[0]=x[0]+4; return x[0] ]=], { seed = 29 })
    assert(result == 7, "FFI CData operation did not pass through")
end)

test("debug inspection maps virtual functions, upvalues and locals", function()
    local a, b, got, what, line, local_name, local_value = run([[
        local function make(x) return function(y) x = x + y; return x end end
        local f = make(3)
        local upname, upvalue = debug.getupvalue(f, 1)
        debug.setupvalue(f, 1, 10)
        local info = debug.getinfo(f, "Su")
        local function inspect(arg)
            local name, value = debug.getlocal(1, 1)
            debug.setlocal(1, 1, 9)
            return arg, name, value
        end
        local got, n, v = inspect(4)
        return upvalue, f(2), got, info.what, info.linedefined, n, v
    ]], { seed = 25, debug_symbols = true })
    assert(a == 3 and b == 12 and got == 9 and what == "Lua" and line > 0 and local_name == "arg" and local_value == 4,
        "debug API did not map virtual state")
end)

test("debug.traceback reports virtual source frames", function()
    local trace = run([[local function f() return debug.traceback("marker") end; return f()]], { seed = 28 })
    assert(trace:find("marker", 1, true) and trace:find("test.lua:", 1, true), "traceback did not include virtual frame")
end)

test("loadstring/load/loadfile compile dynamic chunks into the VM", function()
    local a, b, c = run([[
        local f = assert(loadstring("local function twice(x) return x*2 end; return twice(21), 'dynamic'", "dynamic.lua"))
        local x, label = f()
        local emitted = false
        local g = assert(load(function() if not emitted then emitted=true; return "return 5" end end))
        local h = assert(loadstring("return 6"))
        local path = os.tmpname()
        local file = assert(io.open(path, "wb")); file:write("return 7"); file:close()
        local from_file = assert(loadfile(path))
        local p, q, r = g(), h(), from_file()
        os.remove(path)
        return x, label, p + q + r
    ]], { seed = 24 })
    assert(a == 42 and b == "dynamic" and c == 18, "dynamic code was not virtualized correctly")
end)

test("recursive local functions and numeric/generic/repeat loops", function()
    local result = run([[
        local function fact(n) if n <= 1 then return 1 end; return n * fact(n - 1) end
        local sum = 0
        for i = 1, 5 do sum = sum + i end
        local t = { 2, 3, 4 }
        for i, v in ipairs(t) do sum = sum + i * v end
        local n = 0
        repeat n = n + 1 until n >= 3
        for i = 3, 1, -1 do sum = sum + i end
        return fact(5) + sum + n
    ]], { seed = 6 })
    assert(result == 164, "loop/function result mismatch: " .. tostring(result))
end)

test("loop-header scope, shadowing, swaps and parenthesized calls", function()
    local result, sum, swapped, first = run([[
        local i = 10
        local a, b = 1, 2
        a, b = b, a
        for i = i, i + 2 do a = a + i end
        local function many() return 4, 5 end
        return i, a, b, (many())
    ]], { seed = 18 })
    assert(result == 10 and sum == 35 and swapped == 1 and first == 4, "loop scope/assignment result mismatch")
    local a, b = run([[
        local function many() return 4, 5 end
        return (many())
    ]], { seed = 19 })
    assert(a == 4 and b == nil, "parentheses must force single-result expression")
end)

test("functions falling through and bare return produce zero results", function()
    local first, second = run([[local function fallthrough() end; local function bare() return end; return select('#', fallthrough()), select('#', bare())]], { seed = 20 })
    assert(first == 0 and second == 0, "empty returns must not manufacture values")
end)

test("last list field in a table constructor expands multiple values", function()
    local a, b, c = run([=[local function pack(...) return {...} end; local t=pack(1,nil,3); return t[1],t[2],t[3] ]=], { seed = 21 })
    assert(a == 1 and b == nil and c == 3, "constructor expansion dropped a vararg result")
end)

test("varargs, argument expansion and multiple returns preserve nils", function()
    local a, b, c, d, e = run([[
        local function values(first, ...)
            return first, select('#', ...), ...
        end
        return values(9, 2, nil, 4)
    ]], { seed = 7 })
    assert(a == 9 and b == 3 and c == 2 and d == nil and e == 4, "multi-return/vararg mismatch")
end)

test("differential result matches LuaJIT on a curated program", function()
    local source = [[
        local t = { 1, 2, 3 }
        local function fold(xs, ...)
            local sum = select('#', ...)
            for _, v in ipairs(xs) do sum = sum + v end
            return sum, xs[2] .. ':' .. tostring(xs[3])
        end
        return fold(t, 'ignored')
    ]]
    local original = assert(loadstring(source))
    local virtualized = assert(loadstring(vm.emit(vm.compile(source), "diff.lua", { seed = 17 })))
    local a, b = pack(original()), pack(virtualized())
    assert(a.n == b.n and a[1] == b[1] and a[2] == b[2], "original and VM results differ")
    local corpus = {
        [[return -2^2, not false, (function() return 1, 2 end)()]],
        [=[local x = 3; local t = { x=x, [4]=8 }; t.x=t.x+2; return t.x, t[4] ]=],
        [[local s=0; for i=4,1,-1 do s=s+i end; repeat s=s-1 until s==8; return s]],
    }
    for i, sample in ipairs(corpus) do
        local source_fn = assert(loadstring(sample))
        local vm_fn = assert(loadstring(vm.emit(vm.compile(sample), "corpus", { seed = 100 + i })))
        local source_values, vm_values = pack(source_fn()), pack(vm_fn())
        assert(source_values.n == vm_values.n, "return count mismatch in case " .. i)
        for j = 1, source_values.n do
            assert(source_values[j] == vm_values[j], "value mismatch in case " .. i .. ", result " .. j)
        end
    end
end)

test("opcode shuffle and string constants vary by seed and decode at runtime", function()
    local program = vm.compile([[return "private-string-marker"]])
    local x = vm.emit(program, "seeded", { seed = 11 })
    local y = vm.emit(program, "seeded", { seed = 12 })
    assert(x ~= y, "different seeds should produce different encodings")
    assert(not x:find("private%-string%-marker"), "string constant leaked as plaintext")
    assert(assert(loadstring(x))() == "private-string-marker")
    assert(assert(loadstring(y))() == "private-string-marker")
end)

test("bytecode streams are encoded per proto and decoded lazily at runtime", function()
    local program = vm.compile("local function nested() return 42 end; return nested()")
    local raw_code = string.format("%q", program.protos[1].code)
    local output = vm.emit(program, "encoded.lua", { seed = 41 })
    assert(not output:find(raw_code, 1, true), "plain instruction stream appears in generated source")
    assert(assert(loadstring(output))() == 42, "encoded bytecode did not execute correctly")
end)

test("basic blocks are seed-shuffled with remapped branches and fallthroughs", function()
    local source = [[
        local total=0
        for i=1,5 do
            if i%2==0 then total=total+10 else total=total+i end
        end
        local items={2,3,4}
        for k,v in ipairs(items) do
            if k==3 then break end
            total=total+v
        end
        local n=0
        repeat n=n+1; total=total-1 until n==2
        return (total>0 and total or 0), total, n
    ]]
    local original=pack(assert(loadstring(source))())
    local program=vm.compile(source)
    local first
    for seed=1,32 do
        local output=vm.emit(program,"shuffled.lua",{seed=seed,dynamic_compiler=false})
        local actual=pack(assert(loadstring(output))())
        assert(actual.n==original.n,"shuffled block return count changed at seed "..seed)
        for i=1,original.n do
            assert(actual[i]==original[i],"shuffled block result changed at seed "..seed..", slot "..i)
        end
        if seed==7 then first=output end
    end
    local ordered=vm.emit(program,"shuffled.lua",{seed=7,dynamic_compiler=false,shuffle_blocks=false})
    assert(first~=ordered,"shuffle_blocks=false did not select the original linear layout")
end)

test("dynamic VM chunks strip debug names by default", function()
    local name, value = run([[local factory=assert(loadstring("local dynamicSecret=23; return function() return dynamicSecret end")); local f=factory(); return debug.getupvalue(f,1)]], { seed = 51 })
    assert(name == "(stripped)" and value == 23, "dynamic proto exposed source upvalue name or changed value")
end)

test("release output strips source local and upvalue names by default", function()
    local program = vm.compile([[local licenseSecret="hidden"; local function calculatePremiumFee(customerAmount) local internalMultiplier=37; return customerAmount*internalMultiplier..licenseSecret end; return calculatePremiumFee(2)]])
    local stripped = vm.emit(program, "release.lua", { seed = 52 })
    for _, name in ipairs({ "licenseSecret", "calculatePremiumFee", "customerAmount", "internalMultiplier" }) do
        assert(not stripped:find(name, 1, true), "release output leaked debug name: " .. name)
    end
    assert(assert(loadstring(stripped))() == "74hidden", "stripped symbol metadata changed execution")

    local with_symbols = vm.emit(program, "debug.lua", { seed = 52, debug_symbols = true })
    assert(with_symbols:find("licenseSecret", 1, true), "debug-symbol opt-in did not preserve names")
end)

test("optional omission of embedded dynamic compiler", function()
    local program = vm.compile("return 19")
    local full = vm.emit(program, "dynamic.lua", { seed = 53 })
    local compact = vm.emit(program, "static.lua", { seed = 53, dynamic_compiler = false })
    assert(#compact < #full, "disabling the dynamic compiler did not reduce output")
    assert(not compact:find("@embedded-luavm-compiler", 1, true), "embedded compiler loader remains in output")
    assert(not compact:find("__append_program", 1, true), "dynamic proto assembler remains in output")
    assert(not compact:find("local __opcodes=", 1, true), "static-only VM leaks the opcode-name mapping")
    assert(assert(loadstring(compact))() == 19, "static-only VM output failed")

    local disabled_loader = vm.emit(vm.compile("return loadstring('return 1')"), "no-load.lua", { seed = 54, dynamic_compiler = false })
    local fn, message = assert(loadstring(disabled_loader))()
    assert(fn == nil and tostring(message):find("dynamic compilation disabled", 1, true),
        "disabled loader should fail explicitly")
end)

test("instruction budget and source-mapped runtime errors", function()
    local infinite = vm.emit(vm.compile("while true do end"), "limit", { seed = 3, max_steps = 20 })
    local ok, err = pcall(assert(loadstring(infinite)))
    assert(not ok and tostring(err):find("instruction limit exceeded", 1, true), "step budget should stop infinite loop")
    local bad_source = "local function bad()\n  local y = 2\n  return y.nope\nend\nreturn bad()"
    local bad = vm.emit(vm.compile(bad_source), "mapped.lua", { seed = 4 })
    local ok2, err2 = pcall(assert(loadstring(bad)))
    assert(not ok2 and tostring(err2):find("mapped.lua:3:", 1, true), "runtime error should name source line: " .. tostring(err2))
end)

test("dynamically compiled chunks share the VM instruction budget", function()
    local source = "local fn=assert(loadstring('while true do end')); fn()"
    local output = vm.emit(vm.compile(source), "dynamic-limit.lua", { seed = 28, max_steps = 30 })
    local ok, err = pcall(assert(loadstring(output)))
    assert(not ok and tostring(err):find("instruction limit exceeded", 1, true),
        "dynamic VM code should consume its caller's instruction budget")
end)

test("reject unsupported syntax with useful location", function()
    local ok, err = pcall(vm.compile, "goto nowhere")
    assert(not ok and tostring(err):find("luavm:1:", 1, true), "unsupported syntax should fail with source position")
end)

print(string.format("\n%d/%d VM tests passed", total - failed, total))
if failed > 0 then os.exit(1) end
