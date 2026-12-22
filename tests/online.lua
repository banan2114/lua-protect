-- --online-payload (launcher mode): the payload is not shipped at all. The
-- artifact asks the activation endpoint, the server answers with the lease
-- and the packed blob, and the module mounts the blob after the lease
-- verifies. This suite drives the real builder + a real module over a stub
-- transport (the wire itself is covered by server/test_activate_server.py).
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
local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-online"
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
    local file = assert(io.open(path, "wb"))
    file:write(data)
    file:close()
end

local COMPILER = sh("cc --version >/dev/null 2>&1") and "cc"

-- Darwin links a bundle only with -dynamiclib.
local SHARED = jit and jit.os == "OSX" and "-dynamiclib" or "-shared"
    or (sh("gcc --version >/dev/null 2>&1") and "gcc" or nil)

local SOURCE = 'local n = 0 for i = 1, 10 do n = n + i end print("sum", n)'
local work = DIR .. "/work"

-- One build, shared by the tests below: module rebuilt by the builder
-- (native_cc), payload blob written for the server, artifact with no payload.
local built = nil
local function build()
    if built then return built end
    assert(COMPILER, "no C compiler")
    sh("mkdir -p '" .. work .. "'")
    sh("cp native/ox.c '" .. work .. "/ox.c'")
    local secret = native.random_secret()
    write_file(work .. "/secret.key", secret)
    write_file(work .. "/ox_secret.h", native.header(secret))
    local artifact = protect.protect(SOURCE, {
        preset = "balanced", seed = 7, anti_debug = false,
        native_lib = work .. "/libox.so",
        native_secret = work .. "/secret.key",
        native_runtime = true,
        native_inc = work .. "/ox_rt.inc",
        native_payload = false,
        online_payload = true,
        online_payload_file = work .. "/payload.bin",
        activate_url = "http://127.0.0.1:9/payload",
        activate_transport = "host",
        activate_inc = work .. "/ox_build.inc",
        activate_cache = work .. "/cache.lease",
        native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. work
            .. "/libox.so' '" .. work .. "/ox.c'",
    })
    write_file(work .. "/app.lua", artifact)
    built = { artifact = artifact, secret = secret }
    return built
end

-- The transport stub lives in the runner process: it mints the lease the way
-- the server would (same tools.native math) and appends the blob file.
local function runner(mode)
    local root_pipe = io.popen("pwd")
    local root = (root_pipe:read("*a") or "."):gsub("%s+$", "")
    root_pipe:close()
    local text = string.format([[
package.path = %q .. "/?.lua;" .. package.path
local native = require("tools.native")
local mode = arg[1]
local function read_all(p) local f = assert(io.open(p, "rb")) local t = f:read("*a") f:close() return t end
_G.__lp_activate = function(url, body)
    if mode == "down" then return nil end
    if mode == "quota" then return "LPACT1 error=quota" end
    local req = assert(native.parse_activation_request(body))
    local secret = assert(native.read_secret(%q))
    local lease = native.issue_lease(secret, {
        tag = req.tag, fingerprint = req.fingerprint,
        hwid = req.hwid, nonce = req.nonce, expires = os.time() + 3600 })
    local blob = read_all(%q)
    if mode == "forged" then
        -- Corrupt the stored pairing digest (blob header bytes 9..12), not a
        -- body byte: flipping a body byte can also knock a symbol out of the
        -- frame alphabet, and then the decoder refuses with 'bad payload'
        -- before the pairing check this test is about ever runs (a ~1-in-7
        -- flake, depending on where the flipped symbol landed).
        blob = blob:sub(1, 8) .. string.char((blob:byte(9) + 1) %% 256)
            .. blob:sub(10)
    end
    return "LPACT1 lease=" .. native.hex(lease) .. "\n" .. blob
end
dofile("app.lua")
print("__ok=true")
]], root, work .. "/secret.key", work .. "/payload.bin")
    local path = work .. "/runner.lua"
    write_file(path, text)
    return path
end

local function run(mode)
    local pipe = io.popen("cd '" .. work .. "' && " .. INTERP
        .. " runner.lua " .. mode .. " 2>&1")
    local text = pipe and (pipe:read("*a") or "") or ""
    if pipe then pipe:close() end
    -- LuaJIT's popen close does not report the exit code, so (like
    -- tests/activation.lua) the runner prints __ok=true only when the
    -- artifact ran to completion.
    return text:find("__ok=true", 1, true) ~= nil, text
end

if not COMPILER then
    skip("the blob is written for the server and the artifact carries none of it", "no C compiler")
    skip("a validated machine receives the payload and runs", "no C compiler")
    skip("a refused machine gets no payload and does not run", "no C compiler")
    skip("a forged blob is refused by the pairing digest", "no C compiler")
    skip("an offline start on the cached lease mounts the cached blob", "no C compiler")
else
    test("the blob is written for the server and the artifact carries none of it", function()
        local b = build()
        local blob = assert(read_file(work .. "/payload.bin"), "no blob file")
        assert(blob:sub(1, 4) == "LPP1", "blob does not start with the mount magic")
        assert(not b.artifact:find(blob:sub(24, 80), 1, true),
            "a chunk of the payload blob is sitting in the artifact")
        local ffi = require("ffi")
        ffi.cdef("int ox_payload_mount(const uint8_t*,size_t);")
        local lib = ffi.load(work .. "/libox.so")
        assert(lib.ox_payload_mount ~= nil,
            "the module does not export ox_payload_mount (built without OX_ONLINE_PAYLOAD?)")
    end)

    test("a validated machine receives the payload and runs", function()
        build()
        runner("serve")
        os.remove(work .. "/cache.lease")
        os.remove(work .. "/cache.lease.payload")
        local ok, out = run("serve")
        assert(ok, "artifact failed: " .. out)
        assert(out:find("sum%s+55"), "wrong output: " .. out)
        assert(read_file(work .. "/cache.lease"), "no lease was cached")
        assert(read_file(work .. "/cache.lease.payload"), "no blob was cached")
    end)

    test("an offline start on the cached lease mounts the cached blob", function()
        build()
        local ok, out = run("down")
        assert(ok, "offline start failed: " .. out)
        assert(out:find("sum%s+55"), "wrong output: " .. out)
    end)

    test("a refused machine gets no payload and does not run", function()
        build()
        os.remove(work .. "/cache.lease")
        os.remove(work .. "/cache.lease.payload")
        local ok, out = run("quota")
        assert(not ok, "a refused machine ran the program: " .. out)
        assert(not read_file(work .. "/cache.lease.payload"),
            "a blob was cached for a refused machine")
    end)

    test("a forged blob is refused by the pairing digest", function()
        build()
        runner("forged")
        os.remove(work .. "/cache.lease")
        os.remove(work .. "/cache.lease.payload")
        local ok, out = run("forged")
        assert(not ok, "a forged blob ran the program: " .. out)
        assert(out:find("damaged payload", 1, true),
            "expected a damaged payload, got: " .. out)
    end)
end

print(string.format("%d/%d online-payload tests passed, %d skipped",
    passed, passed + failed, skipped))
os.exit(failed == 0 and 0 or 1)
