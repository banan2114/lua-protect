-- tools/pdb.lua: the PDB explain lookup (docs/pdb.md §3/§5) and the fetch half
-- of the server route (`activate admin pdb-get`). curl is stubbed for the fetch
-- cases, so the assertions are on the request that would leave the machine and
-- on the bytes that were saved; the explain fixtures are real builds that
-- really crash, so the round trip is the one a support desk does.
package.path = "./?.lua;" .. package.path

local pdb = require("tools.pdb")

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

local INTERP = (arg and arg[-1]) or "luajit"
-- A crash report from a shell script starts with the interpreter's *path*
-- (`/usr/bin/luajit: app.lua:5: ...`), the shape a customer actually pastes and
-- the one the parser used to trip over. Resolve the binary here so the
-- end-to-end cases always exercise that shape, however `make test` invokes this
-- file (a bare `luajit` on PATH would only cover the bare-name form).
do
    local pipe = io.popen("command -v '" .. INTERP .. "' 2>/dev/null")
    local resolved = pipe and pipe:read("*a") or ""
    if pipe then pipe:close() end
    resolved = resolved:gsub("%s+$", "")
    if resolved ~= "" then INTERP = resolved end
end
local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-pdb"
os.execute("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")

local function sh(command)
    local ok = os.execute(command)
    return ok == 0 or ok == true
end

local function capture(command)
    local pipe = io.popen(command .. " 2>&1")
    if not pipe then return "" end
    local text = pipe:read("*a") or ""
    pipe:close()
    return text
end

local function read_file(path)
    local file = io.open(path, "rb")
    if not file then return nil end
    local data = file:read("*a")
    file:close()
    return data
end

-- (exit ok, output) for one shell command.
local function capture_status(command)
    local out = DIR .. "/capture.out"
    local code = os.execute(command .. " >'" .. out .. "' 2>&1")
    return (code == 0 or code == true), (read_file(out) or "")
end

local function write_file(path, data)
    local file = assert(io.open(path, "wb"))
    file:write(data)
    file:close()
end

-- ------------------------------------------------------------- the decoder --

test("a map decodes: objects, numbers, escapes and control characters", function()
    local map = pdb.decode[[{"a": 1, "b": [true, false, null], "c": {"d": "x\"y"},
        "e": "a\/b", "f": "\u0007\n", "n": -12}]]
    assert(map.a == 1, "a number did not survive")
    assert(map.b[1] == true and map.b[2] == false, "the booleans did not survive")
    assert(map.b[3] == nil, "null is a nil in an array")
    assert(map.c.d == 'x"y', "an escaped quote did not survive: " .. tostring(map.c.d))
    assert(map.e == "a/b", "an escaped slash did not survive")
    assert(map.f == "\a\n", "the control-character escapes did not survive")
    assert(map.n == -12, "a negative number did not survive")
    -- Broken JSON is an error, not an empty map: a silently empty map would
    -- read as "this build has no symbols" instead of "this file is damaged".
    local ok, err = pcall(pdb.decode, '{"a":}')
    assert(not ok and tostring(err):find("not JSON", 1, true), "truncated JSON was accepted")
    assert(not pcall(pdb.decode, '{} trailing'), "trailing text was accepted")
    assert(not pcall(pdb.decode, '"unterminated'), "an unterminated string was accepted")
end)

-- ------------------------------------------------------------- the paste --

test("parse: the error shapes people paste", function()
    local cases = {
        { name = "one line, interpreter prefix",
          text = "luajit: app.lua:34: attempt to index a nil value",
          file = "app.lua", line = 34, msg = "attempt to index a nil value" },
        { name = "line plus traceback",
          text = "luajit: app.lua:34: attempt to index a nil value\n"
              .. "stack traceback:\n\t[C]: in function 'x'\n"
              .. "\tapp.lua:12: in function 'f'\n\tapp.lua:1: in main chunk",
          file = "app.lua", line = 34 },
        { name = "no interpreter prefix (copied from a log)",
          text = "app.lua:34: attempt to call a nil value",
          file = "app.lua", line = 34, msg = "attempt to call a nil value" },
        -- The prefix is whatever the shell printed in front of the message:
        -- bare name, either path flavour, or ERROR:. All of them are the same
        -- paste to a customer, and none of them is part of the file name.
        { name = "unix path prefix",
          text = "/usr/bin/luajit: app.lua:34: attempt to index a nil value",
          file = "app.lua", line = 34 },
        { name = "unix path prefix, versioned interpreter",
          text = "/opt/homebrew/bin/lua5.4: app.lua:34: attempt to index a nil value",
          file = "app.lua", line = 34 },
        { name = "relative path prefix",
          text = "./build/bin/luajit: app.lua:34: attempt to index a nil value",
          file = "app.lua", line = 34 },
        { name = "home-relative path prefix",
          text = "~/.luarocks/bin/luajit: app.lua:34: attempt to index a nil value",
          file = "app.lua", line = 34 },
        { name = "windows path prefix",
          text = [[C:\LuaJIT\luajit.exe: app.lua:34: attempt to index a nil value]],
          file = "app.lua", line = 34 },
        { name = "windows path prefix, drive root",
          text = [[C:\tools\lua: app.lua:34: attempt to index a nil value]],
          file = "app.lua", line = 34 },
        { name = "quoted windows prefix with a space",
          text = [["C:\Program Files\LuaJIT\luajit.exe": app.lua:34: attempt to index a nil value]],
          file = "app.lua", line = 34 },
        { name = "ERROR: prefix",
          text = "ERROR: app.lua:34: attempt to call a nil value",
          file = "app.lua", line = 34 },
        { name = "path prefix in front of a source path",
          text = "/usr/bin/luajit: /srv/app/src/app.lua:34: attempt to index a nil value",
          file = "/srv/app/src/app.lua", line = 34 },
        { name = "windows source path in the error line (not a prefix)",
          text = [[C:\work\app.lua:34: attempt to index a nil value]],
          file = [[C:\work\app.lua]], line = 34 },
        { name = "source path with a space is not a prefix",
          text = "my app/app.lua:34: attempt to index a nil value",
          file = "my app/app.lua", line = 34 },
        { name = "named local",
          text = "luajit: app.lua:34: attempt to index a nil value (local 'config')",
          kind = "local", name_of_value = "config" },
        { name = "named field",
          text = "app.lua:34: attempt to index a nil value (field 'retries')",
          kind = "field", name_of_value = "retries" },
        { name = "with the LP_BUILD_MARK line",
          text = "LP7 1f3a9c2b0c41 - 9a71f0c3 - -\nluajit: app.lua:34: boom",
          fp = "1f3a9c2b0c41", file = "app.lua", line = 34 },
        { name = "with the proto/pc footer",
          text = "luajit: app.lua:34: boom\nat [proto 12, pc 87, fp 1f3a9c2b0c41]",
          fp = "1f3a9c2b0c41", proto = 12, pc = 87 },
        { name = "with an explicit fp=",
          text = "fp=1f3a9c2b0c41\nluajit: app.lua:34: boom",
          fp = "1f3a9c2b0c41" },
    }
    for _, case in ipairs(cases) do
        local info, why = pdb.parse(case.text)
        assert(info, case.name .. ": not parsed: " .. tostring(why))
        if case.file then
            assert(info.file == case.file, case.name .. ": file is " .. tostring(info.file))
        end
        if case.line then
            assert(info.line == case.line, case.name .. ": line is " .. tostring(info.line))
        end
        if case.msg then
            assert(info.msg == case.msg, case.name .. ": message is " .. tostring(info.msg))
        end
        if case.kind then
            assert(info.kind == case.kind, case.name .. ": kind is " .. tostring(info.kind))
            assert(info.name == case.name_of_value,
                case.name .. ": name is " .. tostring(info.name))
        end
        if case.fp then
            assert(info.fp == case.fp, case.name .. ": fp is " .. tostring(info.fp))
        end
        if case.proto then
            assert(info.proto == case.proto and info.pc == case.pc,
                case.name .. ": the footer's proto/pc did not survive")
        end
    end
end)

test("parse refuses junk, and says why an LPREP1 line is not a build mark", function()
    local info, why = pdb.parse("hello there\nthis is not a report")
    assert(not info, "junk was parsed as a crash report")
    assert(why:find("not a crash report", 1, true), "the refusal does not say why: " .. why)

    -- An LPREP1 report carries the module salt, not the 12-hex build mark:
    -- mistaking it for a fingerprint would look up a build that does not exist.
    local report, note = pdb.parse("LPREP1 build=deadbeef0123456789 customer=- sensor=3 hwid=aa now=1")
    assert(not report, "an LPREP1 line was parsed as a crash report")
    assert(note:find("salt", 1, true) and note:find("LP_BUILD_MARK=1", 1, true),
        "the LPREP1 refusal does not explain the salt: " .. note)

    local mark_only = pdb.parse("LP7 1f3a9c2b0c41 - 9a71f0c3 - -")
    assert(not mark_only, "a build mark alone was parsed as a crash report")
end)

-- ----------------------------------------------------------- resolution --

local function sample_map()
    return {
        version = 1, fp = "1f3a9c2b0c41", source_mark = "9a71f0c3",
        entry = "src/app.lua", built_at = 1766707200,
        options = { preset = "max", dialect = "lua51", stages = 1, seed = 4211 },
        protos = {
            ["12"] = {
                name = "load_config", stage = 1,
                defined = { file = "src/app.lua", line = 34 },
                pc = { ["87"] = { file = "src/app.lua", line = 42, col = 11 } },
                locals = { ["3"] = "config", ["4"] = "path" },
                upvalues = { ["1"] = "DEFAULTS" },
            },
            ["13"] = {
                name = "helper_a", stage = 1,
                defined = { file = "src/app.lua", line = 1 },
                pc = {}, locals = { ["1"] = "x" }, upvalues = {},
            },
            ["14"] = {
                name = "helper_b", stage = 1,
                defined = { file = "src/app.lua", line = 1 },
                pc = {}, locals = { ["1"] = "y" }, upvalues = {},
            },
        },
    }
end

test("resolve: the footer pins a pc, the definition line names the prototype", function()
    local map = sample_map()

    local pinned = assert(pdb.parse(
        "luajit: app.lua:34: attempt to index a nil value (local 'config')\n"
        .. "at [proto 12, pc 87, fp 1f3a9c2b0c41]"))
    local exact = pdb.resolve(map, pinned)
    assert(exact.kind == "pc" and exact.pc_exact, "the footer did not resolve to a pc")
    assert(exact.pc_entry.line == 42 and exact.pc_entry.col == 11,
        "the pc's own line/col did not survive")

    local proto_only = pdb.resolve(map, assert(pdb.parse("luajit: app.lua:34: boom")))
    assert(proto_only.kind == "proto" and proto_only.proto_id == 12,
        "the definition line did not name proto 12: " .. tostring(proto_only.kind))

    -- A report from a rebuild of the same file: the line moved, the file is
    -- still recognised, and the answer says so instead of guessing a prototype.
    local moved = pdb.resolve(map, assert(pdb.parse("luajit: app.lua:99: boom")))
    assert(moved.kind == "missing", "a line nobody is defined at resolved to " .. tostring(moved.kind))
    assert(#moved.same_file == 3, "the map's own prototypes were not listed: "
        .. tostring(#moved.same_file))

    -- Two helpers share a definition line: the line alone cannot pick one.
    local ambiguous = pdb.resolve(map, assert(pdb.parse("luajit: app.lua:1: boom")))
    assert(ambiguous.kind == "ambiguous" and #ambiguous.candidates == 2,
        "an ambiguous definition line was resolved to one prototype anyway")

    -- The runtime's own refusals are not application errors.
    local refusal = pdb.resolve(map, assert(pdb.parse("luajit: app.lua:80: damaged payload")))
    assert(refusal.kind == "refusal", "a loader refusal resolved to a source line")
end)

test("render: what is determined is printed, what is not is said", function()
    local map = sample_map()

    local pinned = pdb.resolve(map, assert(pdb.parse(
        "luajit: app.lua:34: attempt to index a nil value (local 'config')\n"
        .. "at [proto 12, pc 87, fp 1f3a9c2b0c41]")))
    local text, code = pdb.render(pinned, pinned.parsed)
    assert(code == 0, "a pinned pc did not exit 0")
    assert(text:find("src/app.lua:42:11", 1, true), "the pc's location is missing:\n" .. text)
    assert(text:find("load_config", 1, true), "the function name is missing")
    assert(text:find("slot 3 = config", 1, true), "the local's slot is missing")
    assert(text:find("local 'config'", 1, true), "the named local is not called out:\n" .. text)

    local proto_only = pdb.resolve(map, assert(pdb.parse("luajit: app.lua:34: boom")))
    -- A pc with no named value in the message: the location is exact, the
    -- variable is not, and the paragraph must not blame a missing pc.
    local pinned_unnamed = pdb.resolve(map, assert(pdb.parse(
        "luajit: app.lua:34: attempt to index a nil value\n"
        .. "at [proto 12, pc 87, fp 1f3a9c2b0c41]")))
    local unnamed = pdb.render(pinned_unnamed, pinned_unnamed.parsed)
    assert(unnamed:find("src/app.lua:42:11", 1, true), "the pc location is missing")
    assert(not unnamed:find("without the pc", 1, true),
        "a pinned pc is reported as if there were none:\n" .. unnamed)
    assert(unnamed:find("records names, not which of them", 1, true),
        "the unnamed value is not explained:\n" .. unnamed)

    local partial, code2 = pdb.render(proto_only, proto_only.parsed)
    assert(code2 == 0, "a determined prototype did not exit 0")
    assert(partial:find("not determined", 1, true),
        "the statement line is not marked undetermined:\n" .. partial)
    assert(partial:find("candidate source lines are 42", 1, true),
        "the map's candidate lines are not listed:\n" .. partial)
    assert(not partial:find("42:11", 1, true),
        "the exact location was printed for a report that does not pin one:\n" .. partial)

    local refusal = pdb.resolve(map, assert(pdb.parse("luajit: app.lua:80: damaged payload")))
    local refused, code3 = pdb.render(refusal, refusal.parsed)
    assert(code3 == 1, "a refusal without a source line exited " .. tostring(code3))
    assert(refused:find("no source line", 1, true), "the refusal claims a source line:\n" .. refused)
end)

test("explain: junk maps and a foreign map are named, not silently skipped", function()
    local map = DIR .. "/map-junk"
    write_file(map, 'not json')
    local text, code = pdb.explain{ text = "luajit: app.lua:34: boom", map = map }
    assert(code == 2 and text:find("unreadable", 1, true), "junk JSON: " .. text)
    assert(not text:find("looked for", 1, true),
        "a named --map that cannot be read was reported as a directory miss: " .. text)

    local absent = DIR .. "/map-absent.json"
    local text2, code2 = pdb.explain{ text = "luajit: app.lua:34: boom", map = absent }
    assert(code2 == 2 and text2:find(absent, 1, true), "a missing --map: " .. text2)

    -- A map for another build is not this build's answer, even if the report
    -- names no mark: the two fp's disagree and the operator is told so.
    local foreign = DIR .. "/map-foreign.json"
    write_file(foreign, '{"version": 1, "fp": "1f3a9c2b0c41", "protos": {}}')
    local text3, code3 = pdb.explain{ text = "luajit: app.lua:34: boom", fp = "000000000000",
        map = foreign }
    assert(code3 == 2 and text3:find("for build 1f3a9c2b0c41, not 000000000000", 1, true),
        "a map for another build was used anyway: " .. text3)

    -- The mark is 12 *lowercase* hex: an uppercase paste is refused here, the
    -- way `pdb-post` refuses it, instead of becoming a 404 from the server.
    local upper, code4 = pdb.explain{ text = "luajit: app.lua:34: boom",
        fp = "1F3A9C2B0C41", local_only = true }
    assert(code4 == 3 and upper:find("12 lowercase hex", 1, true),
        "an uppercase mark was looked up: " .. upper)
end)

-- -------------------------------------------------------------- pdb-get --

-- A curl that never leaves the machine: it records its arguments and whatever
-- it was told to write with -o, the way the real one would.
local function stub_curl(bin, log, payload, diagnostics)
    sh("mkdir -p '" .. bin .. "' '" .. log .. "'")
    write_file(log .. "/payload", payload or "")
    write_file(bin .. "/curl", table.concat({
        "#!/bin/sh\n",
        "printf '%s\\n' \"$*\" >> '" .. log .. "/argv'\n",
        "out=\"\"\n",
        "while [ \"$#\" -gt 0 ]; do case \"$1\" in -o) out=$2; shift ;; esac; shift; done\n",
        "if [ -n \"$out\" ]; then cat '" .. log .. "/payload' > \"$out\"; fi\n",
        "if [ -n '" .. (diagnostics or "") .. "' ]; then printf '%s\\n' '" .. (diagnostics or "")
            .. "' >&2; fi\n",
        "exit 0\n",
    }))
    sh("chmod +x '" .. bin .. "/curl'")
end

local SYSTEM_PATH = os.getenv("PATH") or "/usr/bin:/bin"
local MAP_TEXT = '{"version": 1, "fp": "1f3a9c2b0c41", "protos": {}}\n'

test("pdb-get asks /admin/pdb/<fp> with the bearer token and saves the bytes", function()
    local bin, log = DIR .. "/get-bin", DIR .. "/get-log"
    stub_curl(bin, log, MAP_TEXT)
    local target = DIR .. "/saved.json"
    local command = "PATH='" .. bin .. ":" .. SYSTEM_PATH .. "' ACTIVATION_ADMIN_TOKEN=tok "
        .. "'" .. INTERP .. "' tools/activate.lua admin --url http://127.0.0.1:65530 "
        .. "pdb-get --fp 1f3a9c2b0c41 --out '" .. target .. "'"
    local ok, out = capture_status(command)
    local argv = read_file(log .. "/argv") or ""
    assert(ok, "pdb-get failed:\n" .. out)
    assert(argv:find("Authorization: Bearer tok", 1, true),
        "the fetch carried no bearer token: " .. argv)
    assert(argv:find("http://127.0.0.1:65530/admin/pdb/1f3a9c2b0c41", 1, true),
        "the fetch did not reach /admin/pdb/<fp>: " .. argv)
    assert(not argv:find("-X POST", 1, true), "the fetch was a POST: " .. argv)
    assert(read_file(target) == MAP_TEXT,
        "the saved map is not the server's bytes: " .. tostring(read_file(target)))
    assert(out:find("saved:", 1, true) and out:find("1f3a9c2b0c41", 1, true),
        "no save summary:\n" .. out)
end)

test("pdb-get prints the map to stdout when --out is not given", function()
    local bin, log = DIR .. "/get-stdout-bin", DIR .. "/get-stdout-log"
    stub_curl(bin, log, MAP_TEXT)
    local command = "PATH='" .. bin .. ":" .. SYSTEM_PATH .. "' ACTIVATION_ADMIN_TOKEN=tok "
        .. "'" .. INTERP .. "' tools/activate.lua admin --url http://127.0.0.1:65530 "
        .. "pdb-get --fp 1f3a9c2b0c41"
    local ok, out = capture_status(command)
    assert(ok, "pdb-get to stdout failed:\n" .. out)
    assert(out:find('"fp": "1f3a9c2b0c41"', 1, true),
        "the map did not reach stdout:\n" .. out)
end)

test("pdb-get refuses a bad fp locally, before anything is asked", function()
    local bin, log = DIR .. "/get-refuse-bin", DIR .. "/get-refuse-log"
    stub_curl(bin, log, MAP_TEXT)
    -- Path traversal, an uppercase mark, a short one, a long one, a non-hex
    -- character: every shape that must never reach curl.
    local good = "1f3a9c2b0c41"
    local cases = { "../builds", good:upper(), good:sub(1, 11), good .. "1",
        good:sub(1, 11) .. "g" }
    for _, fp in ipairs(cases) do
        local command = "PATH='" .. bin .. ":" .. SYSTEM_PATH .. "' ACTIVATION_ADMIN_TOKEN=tok "
            .. "'" .. INTERP .. "' tools/activate.lua admin --url http://127.0.0.1:65530 "
            .. "pdb-get --fp '" .. fp .. "'"
        local ok, out = capture_status(command)
        assert(not ok, "a bad fp was accepted: " .. fp .. "\n" .. out)
        assert(out:find("12 lowercase hex", 1, true),
            "the refusal does not say what an fp is: " .. out)
    end
    assert(read_file(log .. "/argv") == nil,
        "a refused fp still reached curl: " .. (read_file(log .. "/argv") or ""))
end)

test("pdb-get turns a missing map into a clear refusal", function()
    local bin, log = DIR .. "/get-missing-bin", DIR .. "/get-missing-log"
    stub_curl(bin, log, '{"error": "no pdb for that build"}\n')
    local command = "PATH='" .. bin .. ":" .. SYSTEM_PATH .. "' ACTIVATION_ADMIN_TOKEN=tok "
        .. "'" .. INTERP .. "' tools/activate.lua admin --url http://127.0.0.1:65530 "
        .. "pdb-get --fp 1f3a9c2b0c41"
    local ok, out = capture_status(command)
    assert(not ok, "a missing map exited 0:\n" .. out)
    assert(out:find("no pdb for build 1f3a9c2b0c41", 1, true),
        "the refusal does not name the build:\n" .. out)
    assert(out:find("no pdb for that build", 1, true),
        "the server's own reason is missing:\n" .. out)
end)

-- ------------------------------------------------------- the round trip --

-- A real build, a real crash, and the paste a customer would send. `--pdb`
-- needs a VM preset; max keeps the map small and the line numbers are the
-- author's either way.
local FIXTURE = [[
local function read_json(path)
    return nil
end

local function load_config(path)
    local config = read_json(path)
    local defaults = {retries = 3}
    local retries = config.retries
    defaults.retries = retries
    return defaults
end

print(load_config("/nope.json"))
]]

local function build(name, extra)
    local src = DIR .. "/" .. name .. ".lua"
    write_file(src, FIXTURE)
    local out = DIR .. "/dist/" .. name .. ".lua"
    sh("mkdir -p '" .. DIR .. "/dist'")
    local command = "'" .. INTERP .. "' tools/luaprotect.lua '" .. src .. "' -o '" .. out
        .. "' --preset max --seed 4211 " .. (extra or "")
    local ok, text = capture_status(command)
    assert(ok, "the fixture build failed:\n" .. text)
    return out
end

local function crash(artifact)
    local text = capture("'" .. INTERP .. "' '" .. artifact .. "'")
    assert(text ~= "", "the fixture did not crash")
    return text
end

local function build_mark(artifact)
    local text = capture("LP_BUILD_MARK=1 '" .. INTERP .. "' '" .. artifact .. "'")
    local fp = text:match("LP7%s+(%x+)")
    assert(fp and #fp == 12, "no build mark from LP_BUILD_MARK=1:\n" .. text)
    return fp
end

test("a crashed debug build explains to its own source line and variable", function()
    local artifact = build("app", "--pdb")
    local map = artifact .. ".pdb.json"
    assert(read_file(map), "the build wrote no map")
    local report = crash(artifact)
    -- The reproduction: a shell script's stderr starts with the interpreter's
    -- *path*, which the parser used to glue onto the file name. Assert the
    -- shape is really there, so this stays the case that failed.
    local first = report:match("^[^\n]*")
    assert(first:find("[/\\]"), "the fixture's stderr carries no interpreter path: " .. first)
    -- The runtime names the chunk and the function's definition line; the map
    -- is what turns that into the function and its locals.
    assert(report:find("app.lua:%d+: attempt to index a nil value"),
        "the fixture did not crash the way the acceptance case does:\n" .. report)
    local paste = DIR .. "/crash.txt"
    write_file(paste, report)
    local ok, out = capture_status("'" .. INTERP .. "' tools/pdb.lua explain --text '" .. paste
        .. "' --map '" .. map .. "'")
    assert(ok, "explain did not resolve a debug build:\n" .. out)
    assert(out:find("load_config", 1, true), "the function name is missing:\n" .. out)
    assert(out:find("slot 2 = config", 1, true), "the local `config` is missing:\n" .. out)
    assert(out:find("local function load_config", 1, true) == nil, "the tool printed source text")
    assert(out:find("not determined", 1, true),
        "the statement line was claimed without a pc:\n" .. out)
end)

test("--pdb-footer names the exact pc, and explain resolves it to the column", function()
    local artifact = build("footer", "--pdb --pdb-footer")
    local map = artifact .. ".pdb.json"
    local document = assert(read_file(map), "the footer build wrote no map")
    local report = crash(artifact)
    -- The shape docs/pdb.md §6 specifies, on its own line under the error and
    -- nothing else: a proto id, a pc and the build mark. No names, no locals,
    -- no source text -- a release artifact that carried those would be worth
    -- less than the map it makes useful.
    local proto, pc, fp = report:match("%[proto%s+(%d+),%s*pc%s+(%d+),%s*fp%s+(%x+)%]")
    assert(proto and pc and fp, "the footer is missing or malformed:\n" .. report)
    assert(report:find("\nat [proto", 1, true),
        "the footer does not start a line of its own:\n" .. report)
    assert(#fp == 12, "the footer's mark is not 12 hex digits: " .. fp)
    assert(fp == build_mark(artifact),
        "the footer's mark is not the build's: " .. fp .. " vs " .. tostring(build_mark(artifact)))
    local map_fp = document:match('"fp"%s*:%s*"(%x+)"')
    assert(map_fp == fp, "the map is keyed by a different build: " .. tostring(map_fp) .. " vs " .. fp)
    -- The crash the fixture is: a nil index inside load_config (FIXTURE line 8,
    -- column 15 -- the `c` of `config` in the line the compiler saw).
    assert(report:find("footer.lua:%d+: attempt to index a nil value"),
        "the footer build did not crash the way the fixture does:\n" .. report)
    local paste = DIR .. "/footer-crash.txt"
    write_file(paste, report)
    local ok, out = capture_status("'" .. INTERP .. "' tools/pdb.lua explain --text '" .. paste
        .. "' --map '" .. map .. "'")
    assert(ok, "explain did not resolve a footer build:\n" .. out)
    assert(out:find("load_config", 1, true), "the function name is missing:\n" .. out)
    assert(out:find("footer.lua:8:15", 1, true),
        "the pc did not resolve to the fixture's line and column:\n" .. out)
    assert(out:find("slot 2 = config", 1, true), "the local `config` is missing:\n" .. out)
    assert(out:find("proto " .. proto, 1, true),
        "explain looked at a different prototype than the footer named:\n" .. out)
    assert(not out:find("not determined", 1, true),
        "the statement line is still undetermined with the footer on:\n" .. out)
    assert(out:find("local function load_config", 1, true) == nil, "the tool printed source text")
end)

test("the footer is opt-in: same map, and an artifact without it carries none", function()
    -- One source, one seed, two builds that differ only by the flag.
    local src = DIR .. "/same.lua"
    write_file(src, FIXTURE)
    local function protect_to(out, extra)
        local command = "'" .. INTERP .. "' tools/luaprotect.lua '" .. src .. "' -o '" .. out
            .. "' --preset max --seed 4211 " .. (extra or "")
        local ok, text = capture_status(command)
        assert(ok, "the fixture build failed:\n" .. text)
        return out
    end
    local off = protect_to(DIR .. "/dist/same-off.lua", "--pdb")
    local on = protect_to(DIR .. "/dist/same-on.lua", "--pdb --pdb-footer")
    -- `built_at` is re-stamped by the CLI, so two writes of one build differ
    -- in that field alone (docs/pdb.md §2): compare the rest.
    local function without_stamp(text)
        local out, count = text:gsub('"built_at"(%s*):(%s*)[%d%.]+', '"built_at"%1:%2 0')
        assert(count == 1, "the map carries no built_at stamp to normalise")
        return out
    end
    local off_map = without_stamp(assert(read_file(off .. ".pdb.json")))
    local on_map = without_stamp(assert(read_file(on .. ".pdb.json")))
    assert(off_map == on_map, "the footer changed the map")
    assert(read_file(off) ~= read_file(on), "the footer did not change the artifact")
    local off_report = crash(off)
    assert(not off_report:find("at [proto", 1, true),
        "a build without --pdb-footer printed a footer:\n" .. off_report)
    local on_report = crash(on)
    assert(on_report:find("at [proto", 1, true), "the footer build printed no footer:\n" .. on_report)
    -- The error line itself is the same in both: the footer appends, never replaces.
    local off_first = off_report:match("^[^\n]*")
    local on_first = on_report:match("^[^\n]*")
    assert(off_first == on_first, "the footer changed the error line: " .. on_first)
    -- And the same map still resolves the footer-less paste to the prototype,
    -- with the statement left undetermined: the flag is what buys the pc.
    local paste = DIR .. "/same-crash.txt"
    write_file(paste, off_report)
    local ok, out = capture_status("'" .. INTERP .. "' tools/pdb.lua explain --text '" .. paste
        .. "' --map '" .. off .. ".pdb.json'")
    assert(ok, "explain did not resolve the footer-less build:\n" .. out)
    assert(out:find("not determined", 1, true),
        "a build without a footer claimed a statement line:\n" .. out)
end)

test("a damaged payload explains as a refusal, with no invented source line", function()
    local artifact = build("app2", "--pdb")
    local map = artifact .. ".pdb.json"
    local bytes = assert(read_file(artifact))
    -- One flipped character inside the payload literal: the artifact still
    -- loads (Lua reads it), and the loader refuses it as damaged.
    local longest = ""
    for literal in bytes:gmatch('"[^"\\\n]+"') do
        if #literal > #longest then longest = literal end
    end
    local open = bytes:find(longest, 1, true)
    assert(open and #longest > 1000, "no long literal to damage")
    local pos = open + math.floor(#longest / 2)
    local damaged = bytes:sub(1, pos - 1)
        .. ((bytes:sub(pos, pos) == "A") and "B" or "A") .. bytes:sub(pos + 1)
    local target = DIR .. "/dist/damaged.lua"
    write_file(target, damaged)
    local report = crash(target)
    assert(report:find("damaged payload", 1, true),
        "the tampered fixture did not report damaged payload:\n" .. report)
    local paste = DIR .. "/damaged.txt"
    write_file(paste, report)
    local ok, out = capture_status("'" .. INTERP .. "' tools/pdb.lua explain --text '" .. paste
        .. "' --map '" .. map .. "'")
    assert(not ok, "a refused artifact exited 0")
    assert(out:find("refused the artifact", 1, true),
        "the refusal is not explained:\n" .. out)
    assert(out:find("no source line", 1, true),
        "the refusal claims a source line:\n" .. out)
    assert(not out:find("load_config", 1, true),
        "a source location was fabricated for a loader refusal:\n" .. out)
end)

test("a build without --pdb is refused with no pdb for build <fp>", function()
    local artifact = build("plain", "")
    assert(read_file(artifact .. ".pdb.json") == nil, "a map was written without --pdb")
    local fp = build_mark(artifact)
    local report = crash(artifact)
    local paste = DIR .. "/plain-crash.txt"
    write_file(paste, report .. "\nLP7 " .. fp .. " - - - -\n")
    local ok, out = capture_status("'" .. INTERP .. "' tools/pdb.lua explain --text '" .. paste
        .. "' --dir '" .. DIR .. "/no-maps' --local")
    assert(not ok, "a release build exited 0")
    assert(out:find("no pdb for build " .. fp, 1, true),
        "the refusal does not name the build:\n" .. out)
end)

-- -------------------------------------------------------- the manager --

test("manage.sh lists Explain an error and explains from the local map", function()
    local repo = DIR .. "/repo"
    sh("rm -rf '" .. repo .. "' && mkdir -p '" .. repo .. "/tools' '"
        .. repo .. "/server-data/pdb' '" .. repo .. "/native'")
    sh("cp manage.sh '" .. repo .. "/' && cp tools/pdb.lua '" .. repo .. "/tools/'")
    write_file(repo .. "/native/ox.c", "/* stand-in */\n")
    local help = capture("sh '" .. repo .. "/manage.sh' --help")
    assert(help:find("explain", 1, true), "the help does not list explain:\n" .. help)
    local menu = capture("printf '0\\n' | LP_MENU=numbers sh '" .. repo .. "/manage.sh'")
    assert(menu:find("Explain an error", 1, true),
        "the main screen does not offer Explain an error:\n" .. menu)

    -- The map a --pdb build wrote, under the name the server stores it as.
    local artifact = build("app3", "--pdb")
    local map = assert(read_file(artifact .. ".pdb.json"))
    local fp = build_mark(artifact)
    write_file(repo .. "/server-data/pdb/" .. fp .. ".json", map)
    local report = crash(artifact)
    write_file(repo .. "/crash.txt", report)

    local ok, out = capture_status("LP_LUAJIT='" .. INTERP .. "' LP_MENU=numbers sh '"
        .. repo .. "/manage.sh' explain --text '" .. repo .. "/crash.txt' --fp " .. fp .. " --local")
    assert(ok, "manage.sh explain failed:\n" .. out)
    assert(out:find("load_config", 1, true), "the manager did not resolve the crash:\n" .. out)
    assert(out:find("slot 2 = config", 1, true), "the manager lost the locals:\n" .. out)

    -- And the menu path: item 5, the paste (fed from the file the customer's
    -- text was saved in), a blank line, then 0 to quit.
    local piped = capture("{ printf '5\\n'; cat '" .. repo .. "/crash.txt'; "
        .. "printf '\\n%s\\n\\n0\\n' " .. fp .. "; } | LP_LUAJIT='" .. INTERP
        .. "' LP_MENU=numbers sh '" .. repo .. "/manage.sh'")
    assert(piped:find("load_config", 1, true),
        "the menu's Explain an error did not resolve the crash:\n" .. piped)
end)

print(string.format("\n%d/%d pdb tests passed", passed, passed + failed))
if failed > 0 then os.exit(1) end
