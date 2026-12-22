-- --payload-stages N: nested payload stages. Stage N carries stage N+1 as
-- raw data frames behind a marked bootstrap chunk; the loader's __lp_stage
-- mounts (module modes) or parses (plain mode) the next stage and hands back
-- its first frame. The rejected predecessor carried the inner blob as escaped
-- text (1.6x per level); as data frames a level is a header plus a meta
-- frame, which the size test below pins down.
package.path = "./?.lua;" .. package.path

local native = require("tools.native")
local protect = require("tools.luaprotect")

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

local INTERP = (arg and arg[-1]) or "luajit"
local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-stages"
os.execute("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")

local function sh(command)
    local ok = os.execute(command)
    return ok == 0 or ok == true
end

local function write_file(path, data)
    local file = assert(io.open(path, "wb"))
    file:write(data)
    file:close()
end

local COMPILER = sh("cc --version >/dev/null 2>&1") and "cc"

-- Darwin links a bundle only with -dynamiclib.
local SHARED = jit and jit.os == "OSX" and "-dynamiclib" or "-shared"
    or (sh("gcc --version >/dev/null 2>&1") and "gcc" or nil)

local SOURCE = 'local n = 0 for i = 1, 10 do n = n + i end print("sum", n)'
    .. ' print("stageglobal", type(_G.__lp_stage))'
    .. ' local s = "marker-word-xyz" print(s)'

local function run_file(path)
    local pipe = io.popen("'" .. INTERP .. "' '" .. path .. "' 2>&1")
    local text = pipe and (pipe:read("*a") or "") or ""
    if pipe then pipe:close() end
    return text
end

test("plain mode: three stages run, and the stage door is not visible to the program", function()
    local artifact = protect.protect(SOURCE, {
        preset = "balanced", seed = 7, anti_debug = false, payload_stages = 3,
    })
    local path = DIR .. "/staged3.lua"
    write_file(path, artifact)
    local out = run_file(path)
    assert(out:find("sum%s+55"), "wrong output: " .. out)
    assert(out:find("stageglobal%s+nil"), "__lp_stage leaked into _G: " .. out)
    assert(out:find("marker%-word%-xyz"), "program output missing: " .. out)
    assert(not artifact:find("marker-word-xyz", 1, true),
        "a program string sits in the artifact in the clear")
end)

test("stages=1 builds byte-identical to no flag", function()
    local base = { preset = "balanced", seed = 7, anti_debug = false }
    local a = protect.protect(SOURCE, base)
    local b_opts = {}
    for k, v in pairs(base) do b_opts[k] = v end
    b_opts.payload_stages = 1
    local b = protect.protect(SOURCE, b_opts)
    assert(a == b, "payload_stages=1 changed the build")
end)

test("a stage costs framing, not a re-encoding (size stays near 1.0x per level)", function()
    local base = { preset = "balanced", seed = 7, anti_debug = false }
    local one = protect.protect(SOURCE, base)
    local three_opts = {}
    for k, v in pairs(base) do three_opts[k] = v end
    three_opts.payload_stages = 3
    local three = protect.protect(SOURCE, three_opts)
    assert(#three < #one * 1.2,
        string.format("3 stages cost %.2fx the size (was 1.6x/level as text)",
            #three / #one))
end)

local function native_build(work, extra)
    assert(COMPILER, "no C compiler")
    sh("mkdir -p '" .. work .. "'")
    sh("cp native/ox.c '" .. work .. "/ox.c'")
    local secret = native.random_secret()
    write_file(work .. "/secret.key", secret)
    write_file(work .. "/ox_secret.h", native.header(secret))
    local opts = {
        preset = "balanced", seed = 7, anti_debug = false,
        obfuscate_loader = false,
        native_lib = work .. "/libox.so",
        native_secret = work .. "/secret.key",
        native_runtime = true,
        native_inc = work .. "/ox_rt.inc",
        native_loader = true,
        native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. work
            .. "/libox.so' '" .. work .. "/ox.c'",
    }
    for k, v in pairs(extra) do opts[k] = v end
    local artifact = protect.protect(SOURCE, opts)
    write_file(work .. "/app.lua", artifact)
    return artifact, secret
end

if not COMPILER then
    skip("compiled-in payload: stage 2 mounts over stage 1 and runs", "no C compiler")
    skip("online payload: staged blob serves, forged inner stage dies", "no C compiler")
else
    test("compiled-in payload: stage 2 mounts over stage 1 and runs", function()
        local work = DIR .. "/work_compiled"
        native_build(work, {
            native_payload = true,
            native_payload_inc = work .. "/ox_payload.inc",
            payload_stages = 2,
        })
        -- Asked in a child: the builder already mapped this path in this
        -- process (its verify loads the module), and an in-process load
        -- would answer for the pre-mount rebuild.
        local probe = DIR .. "/probe_mount.lua"
        write_file(probe, 'local ffi = require("ffi")'
            .. ' local ok, lib = pcall(ffi.load, arg[1])'
            .. ' if not ok then print("load-failed") return end'
            .. ' pcall(ffi.cdef, "int ox_payload_mount(const uint8_t*,size_t);")'
            .. ' local got = pcall(function() return lib.ox_payload_mount end)'
            .. ' print(got and "has-mount" or "no-mount")\n')
        local pipe = io.popen("'" .. INTERP .. "' '" .. probe .. "' '"
            .. work .. "/libox.so' 2>&1")
        local answer = pipe and (pipe:read("*a") or "") or ""
        if pipe then pipe:close() end
        assert(answer:find("has%-mount"),
            "staged compiled-in module does not export ox_payload_mount: " .. answer)
        local out = run_file(work .. "/app.lua")
        assert(out:find("sum%s+55"), "wrong output: " .. out)
        assert(out:find("stageglobal%s+nil"), "__lp_stage leaked into _G: " .. out)
    end)

    test("online payload: staged blob serves, forged inner stage dies", function()
        local work = DIR .. "/work_online"
        native_build(work, {
            native_payload = false,
            online_payload = true,
            online_payload_file = work .. "/payload.bin",
            activate_url = "http://127.0.0.1:9/payload",
            activate_transport = "host",
            activate_inc = work .. "/ox_build.inc",
            activate_cache = work .. "/cache.lease",
            payload_stages = 2,
        })
        local root_pipe = io.popen("pwd")
        local root = (root_pipe:read("*a") or "."):gsub("%s+$", "")
        root_pipe:close()
        local runner = string.format([[
package.path = %q .. "/?.lua;" .. package.path
local native = require("tools.native")
local mode = arg[1]
local function read_all(p) local f = assert(io.open(p, "rb")) local t = f:read("*a") f:close() return t end
_G.__lp_activate = function(url, body)
    if mode == "down" then return nil end
    local req = assert(native.parse_activation_request(body))
    local secret = assert(native.read_secret(%q))
    local lease = native.issue_lease(secret, {
        tag = req.tag, fingerprint = req.fingerprint,
        hwid = req.hwid, nonce = req.nonce, expires = os.time() + 3600 })
    local blob = read_all(%q)
    if mode == "forged" then
        local at = #blob - 8
        blob = blob:sub(1, at) .. string.char((blob:byte(at + 1) + 1) %% 256)
            .. blob:sub(at + 2)
    end
    return "LPACT1 lease=" .. native.hex(lease) .. "\n" .. blob
end
dofile("app.lua")
print("__ok=true")
]], root, work .. "/secret.key", work .. "/payload.bin")
        write_file(work .. "/runner.lua", runner)
        local function run(mode)
            local pipe = io.popen("cd '" .. work .. "' && " .. INTERP
                .. " runner.lua " .. mode .. " 2>&1")
            local text = pipe and (pipe:read("*a") or "") or ""
            if pipe then pipe:close() end
            return text:find("__ok=true", 1, true) ~= nil, text
        end
        os.remove(work .. "/cache.lease")
        os.remove(work .. "/cache.lease.payload")
        local ok, out = run("serve")
        assert(ok, "staged online artifact failed: " .. out)
        assert(out:find("sum%s+55"), "wrong output: " .. out)
        assert(out:find("stageglobal%s+nil"), "__lp_stage leaked into _G: " .. out)

        os.remove(work .. "/cache.lease")
        os.remove(work .. "/cache.lease.payload")
        local ok2, out2 = run("forged")
        assert(not ok2, "a forged inner stage ran the program: " .. out2)
    end)
end

print(string.format("%d/%d payload-stage tests passed, %d skipped",
    passed, passed + failed, skipped))
os.exit(failed == 0 and 0 or 1)
