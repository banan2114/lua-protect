-- Tests for numeric regions (--native-num): the scanner that finds them, the
-- table the module is rebuilt from, and the artifact that runs them.
--
-- Two halves. The scanner half needs nothing but LuaJIT and runs everywhere. The
-- end-to-end half needs a C compiler: without one it reports skip, the way
-- tests/native.lua does, so `make test` stays green on a minimal box.
local vm = require("tools.luavm")
local numeric = require("tools.luavm.numeric")
local protect = require("tools.luaprotect")
local native = require("tools.native")
local superops = require("tools.luavm.superops")

local total, failed, skipped = 0, 0, 0

local TRACE = os.getenv("LP_TEST_TRACE") ~= nil and os.getenv("LP_TEST_TRACE") ~= ""

local function test(name, fn)
    total = total + 1
    if TRACE then
        io.write("run  - " .. name .. "\n")
        io.stdout:flush()
    end
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

local function skip(name, why)
    skipped = skipped + 1
    total = total + 1
    print("skip - " .. name .. " (" .. why .. ")")
end

local INTERP = (arg and arg[-1]) or "luajit"
local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-numeric"
os.execute("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")

local function sh(command)
    local ok = os.execute(command)
    return ok == 0 or ok == true
end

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

local function run(path)
    local pipe = io.popen("'" .. INTERP .. "' '" .. path .. "' 2>&1; echo \"__rc=$?\"")
    local output = pipe:read("*a")
    pipe:close()
    local code = tonumber(output:match("__rc=(%d+)%s*$")) or -1
    return code, (output:gsub("__rc=%d+%s*$", ""))
end

-- The prototype that holds the loop: a chunk's own proto is the wrapper, the
-- function inside it is what a region lives in.
local function protos(source)
    local ok, program = pcall(vm.compile, source)
    assert(ok, "compile failed: " .. tostring(program))
    return program.protos
end

local function regions_of(source)
    local all = {}
    for _, proto in ipairs(protos(source)) do
        for _, region in ipairs(numeric.find(proto.code)) do all[#all + 1] = region end
    end
    return all
end

local HOT = "local function hot(n) local s = 0 for i = 1, n do s = s + i * 2 end return s end return hot"
local WHILE = "return function(n) local s, i = 0, 0 while i < n do i = i + 1 s = s + i end return s end"

do
    local found = regions_of(HOT)
    test("a numeric for loop becomes one region", function()
        assert(#found == 1, "expected one region, got " .. #found)
        local region = found[1]
        -- `for i = 1, n do s = s + i * 2 end` compiles to CONST/GETL/CONST/FORINIT
        -- first, so the run starts after the loop's own header instructions.
        assert(region.first == 3 and region.last == 16,
            "region is [" .. region.first .. ".." .. region.last .. "]")
        assert(#region.ops == 14, "region has " .. #region.ops .. " instructions")
        -- constants, the loop variable and the accumulator nest four deep
        assert(region.depth == 4, "depth is " .. region.depth)
    end)

    test("the region's slots are the locals it touches, entries the ones it reads first", function()
        local region = found[1]
        assert(table.concat(region.slots, ",") == "0,2,4,6,8",
            "slots: " .. table.concat(region.slots, ","))
        -- `s` and `n` are read before the region ever writes them; the loop's
        -- own locals (init/limit/step) are written by FORINIT and not entries.
        assert(table.concat(region.entry, ",") == "0,2",
            "entry: " .. table.concat(region.entry, ","))
        for _, slot in ipairs(region.entry) do
            assert(region.slot_index[slot], "an entry slot is not in the slot table")
        end
    end)

    test("every branch of a region stays inside it", function()
        local region = found[1]
        local last = region.last
        assert(last <= #protos(HOT)[2].code, "the region ends inside the prototype")
        local exits = 0
        for i = 1, #region.ops do
            local target = region.branches[i]
            if target then
                assert(target > region.first and target <= last + 1,
                    "a branch leaves the region: " .. tostring(target))
                if target == last + 1 then exits = exits + 1 end
            end
        end
        assert(exits >= 1, "a loop has to be able to leave")
    end)

    test("a numeric while loop becomes a region too", function()
        local all = regions_of(WHILE)
        assert(#all == 1, "expected one region, got " .. #all)
        assert(#all[1].ops >= numeric.MIN_OPS, "region is too short to matter")
    end)

    test("a table read in the loop keeps the whole loop in the interpreter", function()
        assert(#regions_of("return function(t) local s = 0 for i = 1, #t do s = s + t[i] end return s end") == 0,
            "a region must not contain a table read")
    end)

    test("a call in the loop is not a region", function()
        assert(#regions_of("return function(n) local s = 0 for i = 1, n do s = s + math.floor(i) end return s end") == 0,
            "a region must not contain a call")
    end)

    test("an upvalue read is a slot of its own kind", function()
        local all = regions_of([[
            local k = 3
            return function(n) local s = 0 for i = 1, n do s = s + i * k end return s end
        ]])
        assert(#all >= 1, "expected a region")
        local upvalue = nil
        for _, region in ipairs(all) do
            for _, slot in ipairs(region.slots) do
                -- odd ids are upvalues (see M.LOCAL / M.UPVALUE)
                if slot % 2 == 1 then upvalue = slot end
            end
        end
        assert(upvalue, "the upvalue the loop reads is not in the region's slots")
        assert(upvalue == 1, "the first upvalue is slot id 1, got " .. tostring(upvalue))
    end)

    test("a region never spans a return", function()
        for _, region in ipairs(regions_of(WHILE)) do
            for _, op in ipairs(region.ops) do
                assert(op[1] ~= "RETURN", "a region contains a return")
            end
        end
    end)

    test("a stack-unbalanced run is refused", function()
        -- `s = (i` alone pushes and never pops; the scanner has to stop rather
        -- than hand C a region whose depth depends on the path taken.
        local code = {
            { "GETL", 1 }, { "GETL", 2 }, { "ADD" }, { "GETL", 3 },
            { "JMP", 1 },
        }
        local region = numeric.scan(code, 1)
        assert(region == nil or region.last < 4, "an unbalanced run was accepted")
    end)

    test("a branch out of the candidate run is refused", function()
        local code = {
            { "CONST", 1 }, { "CONST", 2 }, { "ADD" },
            { "CONST", 3 }, { "CONST", 4 }, { "ADD" },
            { "CONST", 5 }, { "CONST", 6 }, { "ADD" },
            { "JMPF", 40 },
        }
        -- JMPF pops a number, not a boolean: refused for that reason, and in any
        -- case 40 is outside the run.
        local region = numeric.scan(code, 1)
        assert(region == nil, "a run that jumps out of itself was accepted")
    end)
end

do
    -- Hiding (--native-num hide) takes the fallback away, so the builder has to
    -- prove the entry reads are numbers before the program runs. These are the
    -- shapes that proof has to get right in both directions.
    local function exactness(source)
        local flags = {}
        for pi, proto in ipairs(protos(source)) do
            local found = numeric.find(proto.code)
            numeric.mark_exact(proto.code, found)
            for _, region in ipairs(found) do
                flags[#flags + 1] = { proto = pi, region = region, exact = region.exact or false }
            end
        end
        return flags
    end

    test("a loop with literal bounds is proven numeric at its entry", function()
        local all = exactness("local function f() local s = 0 for i = 1, 1000 do s = s + i * 2 end return s end return f")
        assert(#all == 1, "expected one region")
        assert(all[1].exact, "the region's entries are constants, so the proof has to hold")
    end)

    test("a loop bounded by a parameter is not proven inside the function", function()
        local all = exactness("return function(n) local s = 0 for i = 1, n do s = s + i * 2 end return s end")
        assert(#all == 1, "expected one region")
        assert(not all[1].exact,
            "a parameter is not a proven number until its callers are looked at (numeric.boundary)")
    end)

    test("an accumulator started from a string is not proven", function()
        local all = exactness('local function f() local s = "x" for i = 1, 10 do s = s + i end return s end return f')
        assert(#all == 1, "expected one region")
        assert(not all[1].exact, "a string initialiser must not be hidden: the interpreter is the only thing that can run it")
    end)

    test("an accumulator started from arithmetic is proven", function()
        -- `a + 1` is a number whatever `a` was (it errors otherwise), so the
        -- entry read cannot be anything else at the region's first instruction.
        local all = exactness("return function(a) local s = a + 1 for i = 1, 10 do s = s + i end return s end")
        assert(#all == 1, "expected one region")
        assert(all[1].exact, "ADD always produces a number")
    end)
end

do
    -- The boundary proof (--native-num hide): a parameter is a number in every
    -- run of its function when every call passes one. The proof follows the
    -- closure from the moment it is made to the places it is called, so these
    -- are the shapes it has to get right in both directions -- every "not" here
    -- is a program that would compute a different answer if the region were
    -- hidden.
    local function boundary_of(source)
        local ok, program = pcall(vm.compile, source)
        assert(ok, "compile failed: " .. tostring(program))
        local list = {}
        for pi, proto in ipairs(program.protos) do
            list[pi] = { code = proto.code, params = proto.params, upvalues = proto.upvalues }
        end
        local proof = numeric.boundary(list)
        return function(pi)
            local slots = {}
            for slot in pairs(proof[pi] or {}) do slots[#slots + 1] = slot end
            table.sort(slots)
            return table.concat(slots, ",")
        end
    end

    local LOOP = "local s = 0 for i = 1, n do s = s + i end return s"

    test("a parameter every call passes a number for is proven", function()
        local params = boundary_of("local function hot(n) " .. LOOP ..
            " end print(hot(1000))")
        assert(params(2) == "1", "the parameter was not proven: [" .. params(2) .. "]")
    end)

    test("two calls, both numeric, prove the parameter", function()
        local params = boundary_of("local function hot(n) " .. LOOP ..
            " end print(hot(10), hot(20))")
        assert(params(2) == "1", "the parameter was not proven: [" .. params(2) .. "]")
    end)

    test("a call that passes something else refuses the parameter", function()
        local cases = {
            { "a string", "print(hot('10'))" },
            { "a global read", "print(hot(math.max(1, 2)))" },
            { "a second call with a string", "print(hot(10), hot('x'))" },
            { "no argument at all", "print(hot())" },
        }
        for _, case in ipairs(cases) do
            local params = boundary_of("local function hot(n) " .. LOOP .. " end " .. case[2])
            assert(params(2) == "", case[1] .. " was proven numeric: [" .. params(2) .. "]")
        end
    end)

    test("a parameter the function rewrites is not the value the caller passed", function()
        local params = boundary_of("local function hot(n) n = n or 1 " .. LOOP ..
            " end print(hot(10))")
        assert(params(2) == "", "a written parameter was proven: [" .. params(2) .. "]")
    end)

    test("a closure that goes anywhere but a call is not proven", function()
        local cases = {
            { "returned", "local function hot(n) " .. LOOP .. " end return hot" },
            { "stored in a table", "local t = {} local function hot(n) " .. LOOP ..
                " end t.f = hot print(t.f(10))" },
            { "passed to another call", "local function hot(n) " .. LOOP ..
                " end print(pcall(hot, 10))" },
            { "returned from a nested function", "local function hot(n) " .. LOOP ..
                " end local function g() return hot end print(g()(10))" },
            { "captured and called with a value nobody names", "local function hot(n) " .. LOOP ..
                " end local function g(x) return hot(x) end print(g(math.max(1, 10)))" },
        }
        for _, case in ipairs(cases) do
            local params = boundary_of(case[2])
            assert(params(2) == "", case[1] .. ": the closure was still proven [" .. params(2) .. "]")
        end
    end)

    test("the proof follows a wrapper to the call sites it stands for", function()
        local one = boundary_of("local function hot(n) " .. LOOP ..
            " end local function wrap(m) return hot(m) end print(wrap(10))")
        assert(one(2) == "1", "the inner parameter was not proven: [" .. one(2) .. "]")
        assert(one(3) == "1", "the wrapper parameter was not proven: [" .. one(3) .. "]")

        local three = boundary_of("local function hot(n) " .. LOOP ..
            " end local function b(m) return hot(m) end" ..
            " local function c(k) return b(k) end print(c(10))")
        assert(three(2) == "1" and three(3) == "1" and three(4) == "1",
            "a chain of wrappers stopped short: [" .. three(2) .. "] [" .. three(3) .. "] [" .. three(4) .. "]")
    end)

    test("a wrapper does not launder a value it cannot name", function()
        local head = "local function hot(n) " .. LOOP .. " end "
        local cases = {
            { "a string at the top",
                "local function wrap(m) return hot(m) end print(wrap('10'))" },
            { "a global at the top",
                "local function wrap(m) return hot(m) end print(wrap(math.max(1, 10)))" },
            { "one of two wrappers called with a string",
                "local function o1(m) return hot(m) end local function o2(m) return hot(m) end" ..
                " print(o1(10), o2('x'))" },
            { "the inner function also called on its own",
                "local function wrap(m) return hot(m) end print(wrap(10), hot(math.max(1, 10)))" },
            { "the child writes the upvalue",
                "local f = hot local function wrap(m) f = print return f(m) end print(wrap(10))" },
            { "the child hands it to pcall",
                "local function wrap(m) return pcall(hot, m) end print(wrap(10))" },
            { "the child stores it",
                "local function wrap(m) local t = {hot} return t[1](m) end print(wrap(10))" },
            { "the child returns it",
                "local function wrap(m) return hot, m end print(wrap(10))" },
        }
        for _, case in ipairs(cases) do
            local params = boundary_of(head .. case[2])
            assert(params(2) == "", case[1] .. ": the closure was still proven [" .. params(2) .. "]")
        end
    end)

    test("a fused caller still shows its call sites", function()
        -- The boundary proof reads the stream the build ships, and that stream
        -- has superinstructions in it: `t.x` is one instruction, not a GETL, a
        -- CONST and a GETTABLE. Without their stack effects the walk stops at
        -- the field read, and a caller that happens to read a field proves
        -- nothing.
        local source = "local function hot(n) " .. LOOP ..
            " end local function wrap(m) return hot(m) end" ..
            " local t = {x = 1} print(t.x, wrap(10))"
        local program = assert(vm.compile(source))
        local catalogue = superops.catalogue({
            rng = function() return 1 end,
            offer = function() return true end,
            limit = 64,
            carry_pct = 0,
            pooled = false,
            protos = program.protos,
        })
        local fused = {}
        for pi, proto in ipairs(program.protos) do
            local code = superops.fuse(proto.code, proto.lines, {
                rules = catalogue.rules, rng = function() return 1 end,
                carry_pct = 0, hoist = 0,
            })
            fused[pi] = { code = code, params = proto.params, upvalues = proto.upvalues }
        end
        local fused_any = false
        for _, proto in ipairs(fused) do
            for _, ins in ipairs(proto.code) do
                if superops.STACK[ins[1]] then fused_any = true end
            end
        end
        assert(fused_any, "the test program did not fuse anything")

        local blind = numeric.boundary(fused)
        assert(next(blind[2] or {}) == nil and next(blind[3] or {}) == nil,
            "a fused instruction proved nothing: [" .. (next(blind[2] or {}) and "hot" or "") .. "]")

        numeric.use_effects(superops.STACK)
        local proof = numeric.boundary(fused)
        local slots = {}
        for slot in pairs(proof[2] or {}) do slots[#slots + 1] = slot end
        assert(#slots == 1, "the fused caller did not prove the inner parameter")
        local wrapped = {}
        for slot in pairs(proof[3] or {}) do wrapped[#wrapped + 1] = slot end
        assert(#wrapped == 1, "the fused caller did not prove the wrapper parameter")
    end)

    test("a closure called where it is made is proven", function()
        local params = boundary_of("print((function(n) " .. LOOP .. " end)(10))")
        assert(params(2) == "1", "an immediate call was not proven: [" .. params(2) .. "]")
    end)

    test("each parameter is proven on its own", function()
        local params = boundary_of("local function f(a, b) local s = 0 for i = 1, a do s = s + i * b end " ..
            "return s end print(f(10, 'x'))")
        assert(params(2) == "", "the string argument was proven: [" .. params(2) .. "]")
        local both = boundary_of("local function f(a, b) local s = 0 for i = 1, a do s = s + i * b end " ..
            "return s end print(f(10, 2))")
        assert(both(2) == "1,2", "both parameters should be proven: [" .. both(2) .. "]")
    end)

    test("a recursive call passes what the parameter is", function()
        -- `f(n - 1)` is arithmetic, and arithmetic is a number or an error, so
        -- the second call site proves the parameter as well as the first one.
        local params = boundary_of("local function f(n) if n <= 0 then return 0 end " ..
            "local s = 0 for i = 1, n do s = s + i end return s + f(n - 1) end print(f(5))")
        assert(params(2) == "1", "a recursive call was not followed: [" .. params(2) .. "]")
    end)
end

-- --- end to end -----------------------------------------------------------

local function have_compiler()
    return sh("cc --version >/dev/null 2>&1") or sh("gcc --version >/dev/null 2>&1")
end

local COMPILER = have_compiler() and (sh("cc --version >/dev/null 2>&1") and "cc" or "gcc") or nil
local SECRET = DIR .. "/secret.key"
local LIB = DIR .. "/libox.so"
local WORK = DIR .. "/build"

-- The module has to be built from this tree's ox.c with the header the build
-- generated next to it, exactly like `make native` does it.
local function build_module(inc_path)
    local key = assert(read_file(SECRET), "secret missing")
    sh("mkdir -p '" .. WORK .. "'")
    write_file(WORK .. "/ox_secret.h", native.header(key))
    write_file(WORK .. "/ox.c", assert(read_file("native/ox.c")))
    os.remove(WORK .. "/ox_num.inc")
    os.remove(WORK .. "/ox_rt.inc")
    os.remove(WORK .. "/ox_payload.inc")
    if inc_path then
        assert(sh("cp '" .. inc_path .. "' '" .. WORK .. "/ox_num.inc'"), "cannot copy the region header")
    end
    assert(sh(COMPILER .. " -O2 -fPIC -shared -o '" .. LIB .. "' '" .. WORK .. "/ox.c'"),
        "the compiler failed to build the module")
end

local SOURCE = [[
local function hot(n)
    local s = 0
    for i = 1, n do s = s + i * 2 end
    return s
end
local function picky(n)
    local s, i = 0, 0
    while i < n do i = i + 1 s = s + i * i end
    return s
end
print(hot(1000), picky(200), hot(0))
]]

local program = DIR .. "/program.lua"
local artifact = DIR .. "/program.protected.lua"

-- A run that reports what the module actually did: ox_num_stat() from the same
-- process the artifact ran in. Without it "the answer is right" would also hold
-- for a build whose regions never ran.
local function run_with_stats(path)
    local script = DIR .. "/stats.lua"
    write_file(script, ([==[
        local ffi = require("ffi")
        ffi.cdef("int ox_num_stat(uint32_t*,uint32_t*); int ox_num_info(uint32_t*,uint32_t*);")
        local lib = ffi.load("@LIB@")
        dofile("@ARTIFACT@")
        local r, s = ffi.new("uint32_t[1]"), ffi.new("uint32_t[1]")
        lib.ox_num_stat(r, s)
        local c, d = ffi.new("uint32_t[1]"), ffi.new("uint32_t[1]")
        local rc = lib.ox_num_info(c, d)
        io.write(string.format("\nSTAT runs=%d steps=%d rc=%d count=%d\n",
            tonumber(r[0]), tonumber(s[0]), rc, tonumber(c[0])))
    ]==]):gsub("@LIB@", (LIB:gsub("%%", "%%%%"))):gsub("@ARTIFACT@", (path:gsub("%%", "%%%%"))))
    local code, output = run(script)
    local runs, steps, rc, count = output:match("STAT runs=(%d+) steps=(%d+) rc=(%d+) count=(%d+)")
    return code, output, tonumber(runs), tonumber(steps), tonumber(rc), tonumber(count)
end

if not COMPILER then
    skip("an artifact with --native-num computes what the interpreter does",
        "no C compiler")
    skip("a module whose region table is not this build's is never run",
        "no C compiler")
else
    local secret = native.write_secret(SECRET)
    assert(secret and #secret == 32)
    write_file(program, SOURCE)
    local expected_code, expected = run(program)
    assert(expected_code == 0, "the source program failed: " .. expected)

    build_module(nil)
    local inc_path = DIR .. "/ox_num.inc"
    local artifact_text = protect.protect(SOURCE, {
        vm = "on",
        name = program,
        -- The module is built from this suite's own secret: a build that used
        -- the tree's native/secret.key would only open with native/libox.so.
        native_secret = SECRET,
        native_lib = LIB,
        native_num = true,
        native_num_inc = inc_path,
        seed = 12345,
        validate = false,
    })
    write_file(artifact, artifact_text)
    -- The header is only worth anything once it is inside the module: `make
    -- native` is what the flag needs in a real build, done here by hand.
    build_module(inc_path)

    test("an artifact with --native-num computes what the interpreter does", function()
        local code, output, runs, steps, rc, count = run_with_stats(artifact)
        assert(code == 0, "the artifact failed: " .. output)
        assert(output:gsub("%s*STAT[^\n]*", ""):gsub("%s+$", "") ==
            expected:gsub("%s+$", ""), "output differs: " .. output:gsub("\n", " | "))
        assert(rc == 0 and count >= 1, "the module carries no regions (rc=" .. tostring(rc) .. ")")
        assert(runs and runs >= 1, "no region ran: the C path was never taken")
        assert(steps and steps > 100, "the regions ran too few instructions to be the loop")
    end)

    test("a module whose region table is not this build's is never run", function()
        -- Another build's table, the same artifact: the digest has to refuse it,
        -- and the artifact has to fall back to the interpreter and stay correct.
        local other = protect.protect("return function(n) local s = 0 for i = 1, n do s = s + i end return s end", {
            vm = "on",
            name = "other",
            native_secret = SECRET,
            native_lib = LIB,
            native_num = true,
            native_num_inc = DIR .. "/other.inc",
            seed = 999,
            validate = false,
        })
        assert(other and read_file(DIR .. "/other.inc"), "the second header was not written")
        build_module(DIR .. "/other.inc")
        local code, output, runs = run_with_stats(artifact)
        assert(code == 0, "the artifact failed: " .. output)
        assert(runs == 0, "a region from another build ran: " .. tostring(runs) .. " runs")
        assert(output:gsub("%s*STAT[^\n]*", ""):gsub("%s+$", "") ==
            expected:gsub("%s+$", ""),
            "output differs on the fallback path: " .. output:gsub("\n", " | "))
    end)

    -- --native-num hide: the proven regions leave the payload. What is left of
    -- them is one NUM and a call into the module, so the artifact has exactly
    -- one way to compute the loop: the module's. That is the property these
    -- tests check -- not just "the answer is right", which a fallback would also
    -- give.
    local HIDE_SOURCE = [[
local function hot()
    local s = 0
    for i = 1, 1000 do s = s + i * 2 end
    return s
end
local function open_loop(n)
    local s = 0
    for i = 1, n do s = s + i end
    return s
end
local function across(m) return open_loop(m) end
local t = {}
t.total = across(300)
print(hot(), open_loop(500), string.format("%d", t.total))
]]
    local hide_program = DIR .. "/hide.lua"
    local hide_artifact = DIR .. "/hide.protected.lua"
    write_file(hide_program, HIDE_SOURCE)
    local hide_expected_code, hide_expected = run(hide_program)
    assert(hide_expected_code == 0, "the source program failed: " .. hide_expected)

    local hide_inc = DIR .. "/hide.inc"
    local hide_text, hide_info = protect.protect(HIDE_SOURCE, {
        vm = "on",
        dirt = "off",
        name = hide_program,
        native_secret = SECRET,
        native_lib = LIB,
        native_num = "hide",
        native_num_inc = hide_inc,
        seed = 777,
        validate = false,
    })
    write_file(hide_artifact, hide_text)

    test("a proven region leaves the payload and still computes the same answer", function()
        assert(hide_info.num_hidden and hide_info.num_hidden >= 1,
            "the build hid no region: " .. tostring(hide_info.num_hidden))
        -- open_loop(500) is a parameter-bounded loop whose only caller passes a
        -- number, and across(300) reaches it through a wrapper: the boundary
        -- proof hides both, so nothing of any loop is left for the interpreter
        -- to fall back to.
        assert(hide_info.num_hidden == hide_info.num_regions,
            string.format("%d of %d regions were hidden: the parameter-bounded loop " ..
                "should be proven from its call site", hide_info.num_hidden or -1,
                hide_info.num_regions or -1))
        build_module(hide_inc)
        local code, output, runs = run_with_stats(hide_artifact)
        assert(code == 0, "the artifact failed: " .. output)
        assert(runs and runs >= 1, "no region ran: the C path was never taken")
        assert(output:gsub("%s*STAT[^-\n]*", ""):gsub("%s+$", "") == hide_expected:gsub("%s+$", ""),
            "output differs: " .. output:gsub("\n", " | "))
    end)

    test("a parameter with an argument the walk cannot name stays in the payload", function()
        -- `math.max(1, 500)` is a number at run time and nothing at build time:
        -- one call site the proof cannot read is enough to keep the region and
        -- its fallback, and the answer is the one the interpreter gives.
        local source = "local function half(n) local s = 0 for i = 1, n do s = s + i end return s end " ..
            "local n = math.max(1, 500) print(half(n), half(100))\n"
        local path = DIR .. "/coerced.lua"
        write_file(path, source)
        local want_code, want = run(path)
        assert(want_code == 0, "the source program failed: " .. want)
        local text, info = protect.protect(source, {
            vm = "on", dirt = "off", name = path,
            native_secret = SECRET, native_lib = LIB,
            native_num = "hide", native_num_inc = DIR .. "/coerced.inc",
            seed = 606, validate = false,
        })
        local artifact_path = DIR .. "/coerced.protected.lua"
        write_file(artifact_path, text)
        assert(info.num_regions and info.num_regions >= 1, "the loop was not found")
        assert((info.num_hidden or 0) == 0,
            "an argument nobody can name was proven numeric: " .. tostring(info.num_hidden) ..
            " hidden")
        build_module(DIR .. "/coerced.inc")
        local code, output = run(artifact_path)
        assert(code == 0, "the artifact failed: " .. output)
        assert(output:gsub("%s+$", "") == want:gsub("%s+$", ""),
            "got [" .. output:gsub("\n", " ") .. "], want [" .. want:gsub("\n", " ") .. "]")
    end)

    test("a local holding a constant is an argument the proof can read", function()
        local source = "local function half(n) local s = 0 for i = 1, n do s = s + i end return s end " ..
            "local n = 500 print(half(n))\n"
        local path = DIR .. "/localconst.lua"
        write_file(path, source)
        local want_code, want = run(path)
        assert(want_code == 0, "the source program failed: " .. want)
        local _, info = protect.protect(source, {
            vm = "on", dirt = "off", name = path,
            native_secret = SECRET, native_lib = LIB,
            native_num = "hide", native_num_inc = DIR .. "/localconst.inc",
            seed = 607, validate = false,
        })
        assert(info.num_regions and info.num_regions >= 1, "the loop was not found")
        assert(info.num_hidden == info.num_regions,
            string.format("%d of %d regions were hidden: a constant is a number",
                info.num_hidden or -1, info.num_regions or -1))
        assert(#want > 0)
    end)

    test("a hidden region with a foreign module is an error, not a wrong number", function()
        -- The same artifact against another build's module: the digest refuses
        -- it, and there is no interpreter copy to fall back to. Silence here
        -- would mean the loop was skipped -- `hot()` would print 0.
        build_module(DIR .. "/other.inc")
        local code, output, runs = run_with_stats(hide_artifact)
        -- No STAT line at all is the expected shape here: the process died
        -- before the script could print one.
        assert(runs == nil or runs == 0, "a region from another build ran")
        assert(code ~= 0, "the artifact kept running: " .. output:gsub("\n", " | "))
        assert(output:find("damaged payload", 1, true),
            "expected 'damaged payload', got: " .. output:gsub("\n", " | "))
    end)

    test("hiding is refused where a check counts the instructions it hides", function()
        local ok, err = pcall(protect.protect, HIDE_SOURCE, {
            vm = "on", name = "x", native_lib = "libox.so", native_secret = SECRET,
            native_num = "hide", self_hash = 131072, validate = false,
        })
        assert(not ok, "a hidden region with --self-hash was accepted")
        assert(tostring(err):find("self-hash cadence", 1, true), "unexpected message: " .. tostring(err))
    end)

    test("hidden regions compute what the interpreter does, in a handful of shapes", function()
        -- With the body out of the payload there is one implementation left, so a
        -- semantic mistake is a wrong answer, not a slow one. These are the shapes
        -- a numeric loop comes in around here: empty, counting down, conditional,
        -- fractional, negative bounds, and one that stays visible because it reads
        -- a table.
        -- Each case is text, then how many of its regions the build must hide:
        -- the boundary proof is what makes the parameter-bounded ones hide, and
        -- "the answer is right" alone would not say whether they really left the
        -- payload.
        local cases = {
            { "an empty loop", "local s = 0 for i = 1, 0 do s = s + i end print(s)", 1 },
            { "a loop counting down", "local s = 0 for i = 10, 1, -1 do s = s + i * 2 end print(s)", 1 },
            { "a conditional body", "local s = 0 for i = 1, 100 do if i % 3 == 0 then s = s + i end end print(s)", 1 },
            { "fractions", "local s = 0 for i = 1, 100 do s = s + 1/3 end print(string.format('%.9f', s))", 1 },
            { "negative bounds", "local s = 0 for i = -5, 5 do s = s + i * i end print(s)", 1 },
            { "a table read keeps the loop visible",
                "local t = {} local s = 0 for i = 1, 50 do t[i] = i * i s = s + t[i] end print(s)", 0 },
            { "a parameter, called with a literal",
                "local function hot(n) local s = 0 for i = 1, n do s = s + i end return s end print(hot(500))", 1 },
            { "a parameter, called with zero",
                "local function hot(n) local s = 0 for i = 1, n do s = s + i end return s end print(hot(0))", 1 },
            { "a parameter, counting down",
                "local function down(n) local s = 0 for i = n, 1, -1 do s = s + i end return s end print(down(10))", 1 },
            { "a parameter, fractions",
                "local function frac(n) local s = 0 for i = 1, n do s = s + 0.5 end return s end print(frac(5))", 1 },
            { "a parameter the caller computes",
                "local function hot(n) local s = 0 for i = 1, n do s = s + i end return s end print(hot(math.max(1, 500)))", 0 },
        }
        for index, case in ipairs(cases) do
            local plain_path = DIR .. "/case" .. index .. ".lua"
            write_file(plain_path, case[2])
            local want_code, want = run(plain_path)
            assert(want_code == 0, case[1] .. ": the source program failed: " .. want)
            local text, info = protect.protect(case[2], {
                vm = "on",
                dirt = "off",
                name = plain_path,
                native_secret = SECRET,
                native_lib = LIB,
                native_num = "hide",
                native_num_inc = DIR .. "/case.inc",
                seed = 2000 + index,
                validate = false,
            })
            local artifact_path = DIR .. "/case" .. index .. ".protected.lua"
            write_file(artifact_path, text)
            assert((info.num_hidden or 0) == case[3],
                string.format("%s: %d of %d regions were hidden, expected %d", case[1],
                    info.num_hidden or 0, info.num_regions or 0, case[3]))
            build_module(DIR .. "/case.inc")
            local got_code, got = run(artifact_path)
            assert(got_code == 0, case[1] .. ": the artifact failed: " .. got)
            assert(got:gsub("%s+$", "") == want:gsub("%s+$", ""),
                case[1] .. ": got [" .. got:gsub("\n", " ") .. "], want [" .. want:gsub("\n", " ") .. "]")
        end
    end)

    -- Three headers, one module, one artifact. Each flag writes a header and
    -- asks --native-cc to rebuild; doing that three times in one build is the
    -- ordinary way to use them, and it used to fail twice over: make skipped a
    -- header written in the same second as the previous rebuild, and the
    -- verification after a rebuild asked the module this process had already
    -- mapped (the one *before* the rebuild). Both are about telling a fresh
    -- module from a stale one, so this is the test that keeps them fixed.
    test("runtime, payload and regions share one module and one artifact", function()
        local build = DIR .. "/combo"
        sh("mkdir -p '" .. build .. "'")
        assert(sh("cp native/ox.c '" .. build .. "/ox.c'"), "cannot copy native/ox.c")
        write_file(build .. "/ox_secret.h", native.header(assert(read_file(SECRET), "secret missing")))
        local lib = build .. "/libox.so"
        local command = COMPILER .. " -O2 -fPIC -shared -o '" .. lib .. "' '" .. build .. "/ox.c'"
        local source = "local s = 0 for i = 1, 1000 do s = s + i * 2 end print(s)\n"
        local program_path = DIR .. "/combo.lua"
        write_file(program_path, source)
        local want_code, want = run(program_path)
        assert(want_code == 0, "the source program failed: " .. want)
        local text, info = protect.protect(source, {
            vm = "on",
            dirt = "off",
            name = program_path,
            native_secret = SECRET,
            native_lib = lib,
            native_cc = command,
            native_loader = true,
            native_runtime = true,
            native_payload = true,
            native_num = "hide",
            native_inc = build .. "/ox_rt.inc",
            native_payload_inc = build .. "/ox_payload.inc",
            native_num_inc = build .. "/ox_num.inc",
            seed = 4242,
            validate = false,
        })
        assert(info and info.num_hidden >= 1, "the build hid no region")
        -- Beside its own module: the loader looks next to the script first, and
        -- an older libox.so of the same name (the one the earlier tests built in
        -- DIR) would otherwise win and answer for another build.
        local artifact_path = build .. "/app.lua"
        write_file(artifact_path, text)
        -- The module the builder verified is the one on disk, and it carries all
        -- three: ask it directly, in a child, the way the builder does.
        local probe = DIR .. "/probe.lua"
        write_file(probe, table.concat({
            'local ffi = require("ffi")',
            'ffi.cdef("int ox_has_payload(void); int ox_num_info(uint32_t*,uint32_t*);")',
            'local lib = ffi.load(', string.format("%q", lib), ')',
            'local c, d = ffi.new("uint32_t[1]"), ffi.new("uint32_t[1]")',
            'local rc = lib.ox_num_info(c, d)',
            'io.write(string.format("payload=%d regions=%d rc=%d", lib.ox_has_payload(), tonumber(c[0]), rc))',
        }, "\n"))
        local code, output = run(probe)
        assert(code == 0, "the probe failed: " .. output)
        assert(output:find("payload=1", 1, true), "the module carries no payload: " .. output)
        assert(output:find("regions=1", 1, true), "the module carries no regions: " .. output)
        local art_code, art_out = run(artifact_path)
        assert(art_code == 0, "the artifact failed: " .. art_out)
        assert(art_out:gsub("%s+$", "") == want:gsub("%s+$", ""),
            "got [" .. art_out:gsub("\n", " ") .. "], want [" .. want:gsub("\n", " ") .. "]")
    end)
end

print(string.format("%d/%d numeric region tests passed%s", total - failed, total,
    skipped > 0 and (" (" .. skipped .. " skipped)") or ""))
if failed > 0 then os.exit(1) end
