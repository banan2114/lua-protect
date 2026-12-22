-- Dialect auto-detection (tools/dialect.lua): an unset/`auto` dialect is
-- guessed from obvious signs only -- syntax Lua 5.1 cannot parse, a
-- `.luau`/`fxmanifest.lua` file name, or a host API that exists on exactly
-- one host. Strings and comments are blanked first, so signs that appear
-- only inside them prove nothing, and anything ambiguous stays lua51.
-- An explicit dialect always wins over detection.
package.path = "./?.lua;" .. package.path

local detect = require("tools.dialect").detect
local protect = require("tools.luaprotect")
local vm = require("tools.luavm")

local passed, failed = 0, 0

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

local function expect(source, want, why, name)
    local got_dialect, got_why = detect(source, name)
    assert(got_dialect == want, string.format(
        "detect(%q, %s) = %s (%s), want %s", source, tostring(name),
        got_dialect, tostring(got_why), want))
    if why then
        assert(got_why and got_why:find(why, 1, true), string.format(
            "detect(%q) reason %s does not mention %q", source, tostring(got_why), why))
    elseif want == "lua51" then
        assert(got_why == nil, string.format(
            "detect(%q) reason %s, want nil (plain lua51)", source, tostring(got_why)))
    end
end

test("plain Lua 5.1 stays lua51 with no evidence", function()
    expect("local x = 1\nprint(x)", "lua51")
    expect("", "lua51")
    expect("return function(a, b) return a + b end", "lua51")
end)

test("signs inside strings and comments prove nothing", function()
    expect('local s = "+= // <const> Instance.new("', "lua51")
    expect("-- Instance.new( += //\nlocal x = 1", "lua51")
    expect("--[[\nCitizen.Wait(0)\n+= \n]]\nlocal x = 1", "lua51")
    expect("local s = [[+= Instance.new( //]]", "lua51")
    expect("local url = \"http://example.invalid//path\"", "lua51")
end)

test("things that look like dialect signs but are plain 5.1", function()
    expect("local continue = true\nprint(continue)", "lua51")
    expect("local function continue() end\ncontinue()", "lua51")
    expect("local t = {}\nfunction t:m(a) return a end\nt:m(1)", "lua51")
    expect("if a ~= b then print(a) end", "lua51")
    expect("local t = {\n  type = \"enemy\",\n}", "lua51")
    expect("local band = bit32.band", "lua51") -- bit32 exists on 5.2 and Luau
    expect("local unpack = table.unpack or unpack", "lua51") -- the 5.1 compat shim
    expect("local x0b1 = 1\nprint(x0b1)", "lua51")
    expect("local goto_x = 1", "lua51")
    -- LuaJIT extensions the lua51 pipeline already builds correctly:
    -- detecting these would refuse working default builds (the
    -- differential suite is the regression net for exactly this).
    expect("return 0xF0 | 0x0F, 0xF0 & 0x3C, 1 << 63, ~5", "lua51")
    expect("local s = 0 ::t:: s = s + 1 if s < 3 then goto t end return s", "lua51")
    expect("return 0x10p2", "lua51")
    expect("local s = \"\\x41\"", "lua51")
    expect("_ENV.foo = 1", "lua51")
    expect("return math.type(1)", "lua51")
    expect("local a1_2 = 1\nreturn a1_2", "lua51")
    expect("local s = `hello world`", "lua51") -- Luau plain backtick string, no interp
end)

test("luau syntax is detected", function()
    expect("local x: number = 1", "luau", "type annotation")
    expect("local function f(a: string): boolean return true end", "luau")
    expect("type Foo = { a: number }", "luau", "type declaration")
    expect("export type Bar = string", "luau", "type declaration")
    expect("local s = `hi {name}`", "luau", "interpolation")
    expect("local x = 1\nx += 2", "luau", "compound assignment")
    expect("local x = 8\nx //= 2", "luau", "compound assignment")
    expect("type F = (number) -> boolean", "luau", "->")
    expect("local x = (y :: number)", "luau", "cast")
    expect("for i = 1, 3 do\n  continue\nend", "luau", "continue")
    expect("while true do if done then continue end end", "luau", "continue")
    expect("return 1_000_000", "luau", "digit separator")
    expect("return 0xFF_FF", "luau", "digit separator")
end)

test("cfxlua syntax is detected", function()
    expect("local x <const> = 1", "cfxlua", "<const>")
    expect("local f <close> = acquire()", "cfxlua", "<const>")
    expect("local h = `prop_ld_bench_01`", "cfxlua", "backtick hash")
end)

test("lua53/lua52 syntax the lua51 pipeline rejects or builds wrong", function()
    expect("local x = 7 // 2", "lua53", "//")
    expect("local x = 0b101", "lua53", "0b")
    expect("local s = \"\\u{41}\"", "lua52", "\\u")
end)

test("host APIs and file names are detected", function()
    expect("local p = Instance.new(\"Part\")", "luau", "Instance.new")
    expect("local v = UDim2.new(0, 1, 0, 1)", "luau", "UDim2")
    expect("Citizen.Wait(0)", "cfxlua", "Citizen")
    expect("RegisterNetEvent(\"x\")", "cfxlua", "RegisterNetEvent")
    expect("local x = 1", "luau", "file name", "game.luau")
    expect("local x = 1", "luau", "file name", "place.rbxl")
    expect("local x = 1", "cfxlua", "fxmanifest", "fxmanifest.lua")
    -- `.client.lua` is both FiveM and Rojo: no filename-only guess.
    expect("local x = 1", "lua51", nil, "main.client.lua")
    expect("local x = 1", "lua51", nil, "main.server.lua")
end)

test("precedence: syntax and file name beat host APIs and lesser versions", function()
    -- Luau syntax wins over a FiveM-looking call (syntax is harder evidence).
    expect("local x: number = 1\nCitizen.Wait(0)", "luau")
    -- A .luau file with a plain backtick string is Luau, not a joaat hash.
    expect("local s = `hello`", "luau", "file name", "a.luau")
    -- fxmanifest plus 5.3 operators is the 5.4 host, not plain lua53.
    expect("local x = 7 // 2", "cfxlua", "fxmanifest", "fxmanifest.lua")
    -- Bitwise ops plus goto stay lua51: the default pipeline builds both
    -- (LuaJIT extensions), so there is nothing to detect.
    expect("local x = a & b\ngoto done\n::done::", "lua51")
end)

test("protect(): auto-detected luau builds without --dialect and says so", function()
    local artifact, info = protect.protect(
        "local x: number = 40\nx += 2\nprint(x)", { preset = "balanced", seed = 3 })
    assert(info.dialect == "luau", "dialect = " .. tostring(info.dialect))
    assert(info.dialect_reason and info.dialect_reason:find("compound assignment", 1, true),
        "reason = " .. tostring(info.dialect_reason))
    local warned = false
    for _, warning in ipairs(info.warnings or {}) do
        if warning:find("auto-detected as luau", 1, true) then warned = true end
    end
    assert(warned, "no auto-detection warning in info.warnings")
    assert(loadstring(artifact), "luau artifact does not parse")
end)

test("protect(): plain 5.1 keeps the old default, silently", function()
    local artifact, info = protect.protect(
        "local continue = nil\nprint(42)", { preset = "balanced", seed = 3 })
    assert(loadstring(artifact), "lua51 artifact does not parse")
    assert(info.dialect == "lua51", "dialect = " .. tostring(info.dialect))
    assert(info.dialect_reason == nil, "unexpected reason: " .. tostring(info.dialect_reason))
    for _, warning in ipairs(info.warnings or {}) do
        assert(not warning:find("auto-detected", 1, true), "spurious warning: " .. warning)
    end
end)

test("protect(): an explicit dialect always wins over detection", function()
    -- lua51 pinned: Luau syntax in the source is a parse error, not a build.
    local ok, err = pcall(protect.protect, "local x: number = 1 print(x)",
        { preset = "balanced", seed = 3, dialect = "lua51" })
    assert(not ok, "pinned lua51 accepted Luau syntax")
    assert(tostring(err):find("does not compile", 1, true), tostring(err))
    -- luau pinned on plain code: no detection reason, dialect is luau.
    local artifact, info = protect.protect("print(1)",
        { preset = "balanced", seed = 3, dialect = "luau" })
    assert(loadstring(artifact), "pinned-luau artifact does not parse")
    assert(info.dialect == "luau" and info.dialect_reason == nil,
        "pinned luau: " .. tostring(info.dialect) .. " / " .. tostring(info.dialect_reason))
    -- "auto" spelled out behaves like unset.
    local artifact2, info2 = protect.protect("local x = 7 // 2 print(x)",
        { preset = "balanced", seed = 3, dialect = "auto" })
    assert(loadstring(artifact2), "explicit-auto artifact does not parse")
    assert(info2.dialect == "lua53", "explicit auto: " .. tostring(info2.dialect))
end)

test("protect(): detected dialects get the dialect restrictions", function()
    -- fast (source mode) cannot take a detected Luau source: it must refuse
    -- as a luau build instead of quietly building it as 5.1 source.
    local ok, err = pcall(protect.protect, "local x: number = 1 print(x)",
        { preset = "fast", seed = 3 })
    assert(not ok, "fast preset accepted detected Luau source")
    assert(tostring(err):find("dialect 'luau' needs VM mode", 1, true), tostring(err))
    -- The .luau file name alone is enough to trigger the same refusal.
    local ok2, err2 = pcall(protect.protect, "print(1)",
        { preset = "fast", seed = 3, name = "script.luau" })
    assert(not ok2, "fast preset accepted a .luau file")
    assert(tostring(err2):find("dialect 'luau'", 1, true), tostring(err2))
end)

test("vm.compile(): no detection at this level -- compile/emit stay in sync", function()
    -- Detection lives in protect(), where the resolved dialect reaches both
    -- the compiler and the emitter. vm.compile keeps its old contract: an
    -- explicit dialect compiles, lua51 (the old default) refuses Luau syntax,
    -- and "auto" is not a compiler dialect at all.
    assert(vm.compile("local x: number = 5 return x", "luau"), "explicit luau compile failed")
    local ok = pcall(vm.compile, "local x: number = 5 return x", "lua51")
    assert(not ok, "pinned lua51 accepted a Luau annotation")
    local ok2, err2 = pcall(vm.compile, "print(1)", "cobol")
    assert(not ok2, "compiler accepted dialect 'cobol'")
    assert(tostring(err2):find("unknown dialect 'cobol'", 1, true), tostring(err2))
    local ok3, err3 = pcall(vm.compile, "print(1)", "auto")
    assert(not ok3, "vm.compile accepted \"auto\"")
    assert(tostring(err3):find("unknown dialect 'auto'", 1, true), tostring(err3))
end)

-- The CLI default is the same detection: a `.luau` file builds as Luau with
-- no --dialect on the command line, and the summary names what happened.
test("CLI: dialect detection is on by default and reported", function()
    local dir = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-dialect-cli"
    os.execute("rm -rf '" .. dir .. "' && mkdir -p '" .. dir .. "'")
    local input, output = dir .. "/script.luau", dir .. "/out.lua"
    local file = assert(io.open(input, "wb"))
    file:write("local x: number = 42\nprint(x)\n")
    file:close()
    local real_stdout, real_stderr, real_exit = io.stdout, io.stderr, os.exit
    local err_lines, code = {}, nil
    io.stderr = { write = function(_, s) err_lines[#err_lines + 1] = s end }
    io.stdout = { write = function() end }
    os.exit = function(value) code = value or 0; error("CLI_EXIT", 0) end
    local ok, raised = pcall(protect.cli, { input, "-o", output, "--quiet" })
    os.exit, io.stdout, io.stderr = real_exit, real_stdout, real_stderr
    if not ok and raised ~= "CLI_EXIT" then error(raised, 0) end
    assert(code == 0 or code == nil, "CLI build exited " .. tostring(code))
    local out_file = assert(io.open(output, "rb"))
    local artifact = out_file:read("*a")
    out_file:close()
    assert(loadstring(artifact), "CLI artifact does not parse")
    -- --quiet suppresses the summary, so rebuild without it for the report.
    err_lines = {}
    io.stderr = { write = function(_, s) err_lines[#err_lines + 1] = s end }
    io.stdout = { write = function() end }
    os.exit = function() error("CLI_EXIT", 0) end
    ok, raised = pcall(protect.cli, { input, "-o", output })
    os.exit, io.stdout, io.stderr = real_exit, real_stdout, real_stderr
    if not ok and raised ~= "CLI_EXIT" then error(raised, 0) end
    local err = table.concat(err_lines)
    assert(err:find("auto-detected as luau", 1, true),
        "CLI summary did not report the detection: " .. err)
    os.execute("rm -rf '" .. dir .. "'")
end)

print(string.format("\n%d/%d dialect detection tests passed", passed, passed + failed))
os.exit(failed == 0 and 0 or 1)
