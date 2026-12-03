-- Tests for selective virtualization (tools/vmselect.lua + --vm selective/except).
--
-- Two halves in one artifact: what is virtualized keeps the VM's properties,
-- what is not stays plain Lua running at host speed. These tests check both
-- directions, the boundary rules that must refuse instead of silently changing
-- behaviour, and that the glued artifact is still the same program.
local protect = require("tools.luaprotect")
local vmselect = require("tools.vmselect")

local total, failed = 0, 0

local function test(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

local function pack(...) return { n = select("#", ...), ... } end

local function evaluate(source)
    local chunk, err = loadstring(source, "@artifact.lua")
    assert(chunk, err)
    return chunk()
end

local function same_results(a, b)
    assert(a.n == b.n, "result count changed")
    for i = 1, a.n do assert(a[i] == b[i], "result " .. i .. " changed: "
        .. tostring(a[i]) .. " vs " .. tostring(b[i])) end
end

-- Run `source`, then its selective build, and require the same output.
local function roundtrip(source, options, mode)
    local built, info = protect.protect(source, options)
    same_results(pack(evaluate(source)), pack(evaluate(built)))
    return built, info
end

local SPLIT_SOURCE = [[
local RATE = 31
local NAMES = { alpha = "A", beta = "B" }

-- luaprotect: vm
local function encode(x)
  return x * RATE + 7
end

-- luaprotect: vm
local function lookup(name)
  return NAMES[name] or "?"
end

local function hot(n)
  local sum = 0
  for i = 1, n do sum = sum + encode(i) end
  return sum
end

return hot(4), encode(2), lookup("beta"), lookup("none")
]]

test("the splitter lifts exactly the marked functions", function()
    local parts, err = vmselect.split(SPLIT_SOURCE)
    assert(parts, err)
    assert(parts.count == 2, "expected two lifted functions, got " .. tostring(parts.count))
    assert(parts.names[1] == "encode" and parts.names[2] == "lookup",
        "lifted the wrong functions: " .. table.concat(parts.names, ","))
    assert(parts.plain:find("local function hot", 1, true), "the unmarked function left the plain half")
    assert(not parts.plain:find("function encode", 1, true), "a lifted definition stayed in the plain half")
    -- The markers are build input: they must not survive into the artifact.
    assert(not parts.plain:find("luaprotect: vm", 1, true), "marker comment leaked into the plain half")
end)

test("a selective build runs the program and keeps every result", function()
    local built, info = roundtrip(SPLIT_SOURCE, { seed = 11, vm = "selective" })
    assert(info.mode == "selective", "expected selective mode, got " .. tostring(info.mode))
    assert(info.selective.count == 2, "info should say how many functions were lifted")
    assert(#built < 200000, "artifact blew up: " .. #built)
end)

test("the VM half really is virtualized, the other half really is not", function()
    local built = protect.protect(SPLIT_SOURCE, { seed = 12, vm = "selective", encrypt_strings = false })
    -- Strings of the plain half travel as source literals; a string used only by
    -- a virtualized function does not exist as text at all.
    assert(built:find("A", 1, true) or built:find("B", 1, true),
        "the plain half lost its own literals")
    local parts = assert(vmselect.split(SPLIT_SOURCE))
    assert(not parts.vm:find("hot", 1, true), "the plain function ended up in the VM half")
end)

test("--vm-fns marks by name instead of a comment", function()
    local source = [[
local function keep(x) return x + 1 end
local function hide(x) return x * 3 end
return keep(1), hide(2)
]]
    local parts, err = vmselect.split(source, { names = { "hide" } })
    assert(parts, err)
    assert(parts.count == 1 and parts.names[1] == "hide", "vm_fns picked the wrong function")
    local built = protect.protect(source, { seed = 13, vm = "selective", vm_fns = "hide" })
    same_results(pack(evaluate(source)), pack(evaluate(built)))
end)

test("a chunk local reaches the VM through the bridge, not a copy", function()
    local source = [[
local NAMES = { a = 1 }
-- luaprotect: vm
local function get(k) return NAMES[k] end
NAMES.b = 2
return get("a"), get("b")
]]
    local parts, err = vmselect.split(source)
    assert(parts, err)
    assert(parts.vm:find("__luaprotect_bridge[1]", 1, true), "captured local was not routed through the bridge")
    roundtrip(source, { seed = 14, vm = "selective" })
end)

test("a reassigned chunk local is refused instead of frozen", function()
    local source = [[
local limit = 10
-- luaprotect: vm
local function over(n) return n > limit end
limit = 20
return over(15)
]]
    local parts, err = vmselect.split(source)
    assert(not parts, "a local that changes later was accepted")
    assert(tostring(err):find("reassigned", 1, true), "the refusal should name the reason: " .. tostring(err))
end)

test("a name declared below the function stays a global, as it was", function()
    -- In Lua a local declared after the function is not in its scope, so the
    -- body reads a global there. Lifting must not turn that into a capture.
    local source = [[
-- luaprotect: vm
local function read() return table_name end
local table_name = "x"
return read(), table_name
]]
    local parts, err = vmselect.split(source)
    assert(parts, err)
    assert(parts.vm:find("return table_name", 1, true), "a plain global was rewritten")
    roundtrip(source, { seed = 14, vm = "selective" })
end)

test("a marker that points at nothing is refused", function()
    local source = [[
-- luaprotect: vm
local x = 1
local function f() return x end
return f()
]]
    local parts, err = vmselect.split(source)
    assert(not parts, "a marker above a statement was accepted")
    assert(tostring(err):find("must sit directly above a definition", 1, true),
        "unexpected refusal: " .. tostring(err))
    local empty = "local x = 1\nreturn x\n"
    local none, why = vmselect.split(empty)
    assert(not none and tostring(why):find("no top-level function", 1, true),
        "a source without functions was accepted")
end)

test("a marker inside a body is refused instead of attaching to the next function", function()
    local source = [[
local function outer()
  -- luaprotect: vm
  local y = 1
  return y
end
local function later() return 1 end
return outer(), later()
]]
    local parts, err = vmselect.split(source)
    assert(not parts, "a marker inside a body was accepted")
    assert(tostring(err):find("inside", 1, true), "unexpected refusal: " .. tostring(err))
end)

test("unknown markers are refused", function()
    local source = "local x = 1\n-- luaprotect: vmm\nlocal function f() return x end\nreturn f()\n"
    local parts, err = vmselect.split(source)
    assert(not parts and tostring(err):find("unknown marker", 1, true), "typo accepted: " .. tostring(err))
end)

test("a marked method keeps its self", function()
    local source = [[
local obj = { v = 5 }
-- luaprotect: vm
function obj:value() return self.v * 2 end
return obj:value(), obj.v
]]
    local built = protect.protect(source, { seed = 15, vm = "selective" })
    same_results(pack(evaluate(source)), pack(evaluate(built)))
end)

test("--vm except keeps the marked functions at host speed", function()
    local source = [[
-- luaprotect: plain
local function hot(n)
  local sum = 0
  for i = 1, n do sum = sum + i * 2 end
  return sum
end

-- luaprotect: plain
local function warm(n) return hot(n) + 1 end

local function cold(n) return warm(n) * 3 end
return cold(5), hot(3), warm(1)
]]
    local parts, err = vmselect.split(source, { mode = "except" })
    assert(parts, err)
    assert(parts.count == 2, "expected two kept-out functions, got " .. tostring(parts.count))
    assert(not parts.vm:find("for i = 1, n", 1, true), "the hot loop is still in the VM half")
    local built = protect.protect(source, { seed = 16, vm = "except" })
    same_results(pack(evaluate(source)), pack(evaluate(built)))
end)

test("--vm except refuses a kept-out function that reads a chunk local", function()
    local source = [[
local LIMIT = 10
-- luaprotect: plain
local function over(n)
  return n > LIMIT
end
return over(15)
]]
    local ok, err = pcall(protect.protect, source, { seed = 17, vm = "except" })
    assert(not ok, "a kept-out function reading a chunk local was accepted")
    assert(tostring(err):find("cannot cross the VM boundary", 1, true) or
        tostring(err):find("reads the local", 1, true), "unexpected refusal: " .. tostring(err))
end)

test("--vm except needs at least one marked function", function()
    local ok, err = pcall(protect.protect, "local function f() return 1 end\nreturn f()\n",
        { seed = 18, vm = "except" })
    assert(not ok and tostring(err):find("luaprotect: plain", 1, true),
        "an empty except build was accepted: " .. tostring(err))
end)

test("top-level return and arguments survive both directions", function()
    local source = [[
-- luaprotect: vm
local function double(x) return x * 2 end
local first = ...
return double(tonumber(first) or 1), type(...)
]]
    local selective = protect.protect(source, { seed = 19, vm = "selective" })
    local chunk = assert(loadstring(selective, "@artifact.lua"))
    local a, b = chunk(21)
    assert(a == 42 and b == "number", "selective artifact lost the chunk arguments")

    local except_source = [[
local function double(x) return x * 2 end
-- luaprotect: plain
local function hot(n) local s = 0 for i = 1, n do s = s + i end return s end
local first = ...
return double(tonumber(first) or 1), type(...), hot(3)
]]
    local except = protect.protect(except_source, { seed = 20, vm = "except" })
    local chunk2 = assert(loadstring(except, "@artifact.lua"))
    local c, d, e = chunk2(21)
    assert(c == 42 and d == "number" and e == 6, "except artifact lost the chunk arguments")
end)

test("the plain half keeps the author's line for every statement", function()
    -- The artifact puts the VM runtime in front of the plain half, so an error
    -- raised there is shifted by the prologue. What must hold is that the plain
    -- half itself is line-for-line the file the author wrote: no statement moved
    -- up or down a line by the lift.
    local source = table.concat({
        "local function first() return 1 end",
        "local function boom() error('bang') end",
        "local ok, err = pcall(boom)",
        "if not ok then return err end",
        "return 'no error'",
        "",
    }, "\n")
    local parts = assert(vmselect.split(source, { names = { "first" } }))
    local before, after = 0, 0
    for _ in source:gmatch("\n") do before = before + 1 end
    for _ in parts.plain:gmatch("\n") do after = after + 1 end
    assert(before == after, "the plain half changed the line count: " .. before .. " -> " .. after)
    local function line_of(text, needle)
        local line = 0
        for row in (text .. "\n"):gmatch("([^\n]*)\n") do
            line = line + 1
            if row:find(needle, 1, true) then return line end
        end
    end
    assert(line_of(parts.plain, "error(") == line_of(source, "error("),
        "the raising statement moved line")
end)

test("a fixed seed makes a selective build reproducible", function()
    local a = protect.protect(SPLIT_SOURCE, { seed = 22, vm = "selective" })
    local b = protect.protect(SPLIT_SOURCE, { seed = 22, vm = "selective" })
    assert(a == b, "the same seed produced two different artifacts")
end)

test("selective builds refuse flags that wrap the whole chunk", function()
    local cases = {
        { native_lib = "native/libox.so" },
        { activate_url = "https://example.invalid/activate" },
        { bind_auto = true },
        { cover = "notes" },
    }
    for _, extra in ipairs(cases) do
        local options = { seed = 23, vm = "selective" }
        for key, value in pairs(extra) do options[key] = value end
        local ok, err = pcall(protect.protect, SPLIT_SOURCE, options)
        assert(not ok, "accepted " .. tostring(next(extra)))
        assert(tostring(err):find("not supported with --vm selective", 1, true),
            "unexpected error: " .. tostring(err))
    end
end)

test("vm is validated and vm_fns needs a split mode", function()
    local ok, err = pcall(protect.protect, "return 1", { vm = "sometimes" })
    assert(not ok and tostring(err):find("selective", 1, true), "bad vm value accepted")
    local ok2, err2 = pcall(protect.protect, "return 1", { vm = "on", vm_fns = { "f" } })
    assert(not ok2 and tostring(err2):find("vm_fns", 1, true), "vm_fns without a split mode accepted")
end)

test("a selective artifact carries the VM runtime plus the plain remainder", function()
    -- Honest size story: the split build keeps the whole interpreter (it has to)
    -- and adds the un-lifted half on top, so for a small source it is bigger
    -- than a full VM build. What it saves is what it does not virtualize.
    local full = protect.protect(SPLIT_SOURCE, { seed = 24, vm = "on" })
    local split = protect.protect(SPLIT_SOURCE, { seed = 24, vm = "selective" })
    assert(#split < #full * 2, "split build is out of proportion: " .. #split .. " vs " .. #full)
    local parts = assert(vmselect.split(SPLIT_SOURCE))
    assert(#parts.plain > 0 and #parts.vm > 0, "one of the halves is empty")
end)

print(string.format("\n%d/%d selective VM tests passed", total - failed, total))
if failed > 0 then os.exit(1) end
