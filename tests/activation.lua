-- Online activation (--activate-url): the contract, the module's verification,
-- the gate that lives in C and the cache. Runs from a fresh checkout: it mints
-- its own secret and builds its own modules.
package.path = "./?.lua;" .. package.path

local ffi = require("ffi")
local native = require("tools.native")
local luaprotect = require("tools.luaprotect")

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
local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-activation"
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

-- The runner must not sit next to a module: the loader looks beside the script
-- first, and that would shadow the module the artifact is supposed to use.
sh("mkdir -p '" .. DIR .. "/run' '" .. DIR .. "/product'")
local RUNNER = DIR .. "/run/runner.lua"
write_file(RUNNER, table.concat({
    "local hook, target = ...\n",
    "if hook and hook ~= '' then dofile(hook) end\n",
    "local chunk = assert(loadfile(target))\n",
    "local ok, result = pcall(chunk)\n",
    "print('__ok=' .. tostring(ok))\n",
    "print('__r=' .. tostring(result))\n",
}))

local function run(path, hook_path)
    local command = "'" .. INTERP .. "' '" .. RUNNER .. "' '"
        .. (hook_path or "") .. "' '" .. path .. "' 2>&1"
    local pipe = io.popen(command)
    local output = pipe:read("*a")
    pipe:close()
    return (output:gsub("%s+$", "")), output:find("__ok=true", 1, true) ~= nil,
        output:match("__r=([^\n]*)")
end

local function have_compiler()
    return sh("cc --version >/dev/null 2>&1") or sh("gcc --version >/dev/null 2>&1")
end

local COMPILER = have_compiler() and (sh("cc --version >/dev/null 2>&1") and "cc" or "gcc") or nil

-- Both headers are quoted includes, so they have to sit next to ox.c.
local function build_module(out_path, secret_path, define, activate_inc)
    local work = DIR .. "/build"
    local key = read_file(secret_path)
    assert(key and #key == 32, "secret missing")
    sh("mkdir -p '" .. work .. "'")
    write_file(work .. "/ox_secret.h", native.header(key))
    write_file(work .. "/ox.c", read_file("native/ox.c"))
    os.remove(work .. "/ox_rt.inc")
    if activate_inc then write_file(work .. "/ox_build.inc", activate_inc) else
        os.remove(work .. "/ox_build.inc")
    end
    assert(sh(COMPILER .. " -O2 -fPIC -shared " .. (define or "") .. " -o '" .. out_path ..
        "' '" .. work .. "/ox.c'"), "compiler failed for " .. out_path)
    return out_path
end

local SECRET_PATH = DIR .. "/secret.key"
local SECRET = native.write_secret(SECRET_PATH)
assert(SECRET and #SECRET == 32)

local function load_module(path)
    local ok, lib = pcall(ffi.load, path)
    assert(ok, lib)
    pcall(ffi.cdef, [[
        uint32_t ox_abi(void);
        int ox_hwid(uint8_t *out);
        int ox_activate(const uint8_t*, size_t, uint32_t, const uint8_t*, uint32_t*);
        int ox_activate_cached(const uint8_t*, size_t, uint32_t, uint32_t, uint32_t*);
        uint32_t ox_lease_until(void);
        int ox_require_activation(void);
    ]])
    return lib
end

local TAG = native.tag_for("demo")
local FP = native.build_fingerprint("0123456789abcdef")

local function fields()
    return {
        tag = TAG,
        fingerprint = FP,
        hwid = native.machine_hwid(),
        nonce = string.rep("\7", 8),
    }
end

test("a lease travels as one request line and one reply line", function()
    local f = fields()
    local request = native.activation_request({
        hwid = f.hwid, fingerprint = f.fingerprint, nonce = f.nonce, tag = f.tag,
    })
    assert(request:match("^LPACT1 hwid="), request)
    local back = assert(native.parse_activation_request(request))
    for _, key in ipairs({ "hwid", "fingerprint", "nonce", "tag" }) do
        assert(back[key] == f[key], key .. " did not survive the request line")
    end
    local lease = native.issue_lease(SECRET, {
        tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
        expires = os.time() + 3600,
    })
    assert(#lease == native.LEASE_LEN, "lease length")
    local reply = native.activation_reply(lease)
    assert(reply:match("^LPACT1 lease="), reply)
    assert(native.parse_activation_reply(reply) == lease, "reply did not round trip")
    local ok, reason, layout = native.verify_lease(SECRET, lease, f)
    assert(ok, reason)
    assert(layout.expiry > os.time(), "expiry did not survive")
end)

test("a request with a field of the wrong length is refused", function()
    local request = native.activation_request({
        hwid = ("h"):rep(16), fingerprint = FP, nonce = ("n"):rep(8), tag = TAG,
    })
    local broken = request:gsub("fp=%x+", "fp=00")
    assert(native.parse_activation_request(broken) == nil, "short fingerprint was accepted")
    assert(native.parse_activation_request("NOPE " .. request) == nil, "bad prefix was accepted")
end)

if not COMPILER then
    skip("the module verifies a lease", "no C compiler")
else
    local function bytes_macro(text)
        local out = {}
        for i = 1, #text do out[i] = string.format("0x%02x", text:byte(i)) end
        return "{" .. table.concat(out, ", ") .. "}"
    end
    -- A module for this product (tag and fingerprint baked in) that does not
    -- yet insist on activation: verification can be tested without the gate.
    local product_inc = "#define OX_REQUIRE_ACTIVATION 0\n"
        .. "#define OX_BUILD_TAG " .. bytes_macro(TAG) .. "\n"
        .. "#define OX_BUILD_FP " .. bytes_macro(FP) .. "\n"
    local LIB = build_module(DIR .. "/product/libox.so", SECRET_PATH, nil, product_inc)
    local lib = load_module(LIB)

    test("the module accepts a lease its issuer minted", function()
        local f = fields()
        local lease = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = os.time() + 3600,
        })
        local expiry = ffi.new("uint32_t[1]")
        local hwid = ffi.new("uint8_t[16]")
        assert(lib.ox_hwid(hwid) == 0)
        assert(ffi.string(hwid, 16) == f.hwid, "module and Lua disagree about the machine id")
        local rc = lib.ox_activate(lease, #lease, os.time(), f.nonce, expiry)
        assert(rc == 0, "ox_activate refused a valid lease: " .. rc)
        assert(tonumber(expiry[0]) == native.inspect_lease(lease).expiry, "expiry was not reported")
        assert(tonumber(lib.ox_lease_until()) == tonumber(expiry[0]), "ox_lease_until")
        assert(lib.ox_require_activation() == 0, "a plain module must not demand activation")
    end)

    test("a lease from another secret, machine, nonce, build or clock is refused", function()
        local f = fields()
        local now = os.time()
        local function attempt(lease, nonce)
            local expiry = ffi.new("uint32_t[1]")
            return lib.ox_activate(lease, #lease, now, nonce or f.nonce, expiry)
        end
        local good = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = now + 3600,
        })
        assert(attempt(good) == 0, "the reference lease was refused")

        -- Tampered body, wrong key, wrong machine, wrong echo, wrong clock.
        local tampered = good:sub(1, 20) .. string.char(good:byte(21) ~ 1) .. good:sub(22)
        assert(attempt(tampered) ~= 0, "a tampered lease was accepted")
        local other = native.issue_lease(("K"):rep(32), {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = now + 3600,
        })
        assert(attempt(other) ~= 0, "a lease signed with another secret was accepted")
        local foreign_machine = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = ("M"):rep(16), nonce = f.nonce,
            expires = now + 3600,
        })
        assert(attempt(foreign_machine) ~= 0, "a lease for another machine was accepted")
        local other_build = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = ("B"):rep(8), hwid = f.hwid, nonce = f.nonce,
            expires = now + 3600,
        })
        assert(attempt(other_build) ~= 0, "a lease for another build was accepted")
        assert(attempt(good, ("N"):rep(8)) ~= 0, "a lease was replayed with another nonce")
        local expired = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = now - 60,
        })
        assert(attempt(expired) ~= 0, "an expired lease was accepted")
        local future = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = now + 3600, not_before = now + 600,
        })
        assert(attempt(future) ~= 0, "a lease from the future was accepted")
        -- A short buffer must not be read past its end (anything but a clean
        -- accept is fine; the point is that it does not crash).
        assert(lib.ox_activate(good, 40, now, f.nonce, ffi.new("uint32_t[1]")) ~= 0,
            "a truncated lease was accepted")
    end)

    test("a cached lease works offline, within grace, and never against the clock", function()
        local f = fields()
        local now = os.time()
        local function cached(lease, last_seen)
            local expiry = ffi.new("uint32_t[1]")
            return lib.ox_activate_cached(lease, #lease, now, last_seen or 0, expiry)
        end
        local lease = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = now + 3600,
        })
        assert(cached(lease) == 0, "a live cached lease was refused")
        -- The clock moved back since the cache was written: that is how an
        -- expired lease is made to look fresh.
        assert(cached(lease, now + 600) ~= 0, "a rolled-back clock was accepted")
        local expired = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = now - 60,
        })
        assert(cached(expired) ~= 0, "an expired cached lease was accepted without grace")
    end)

    -- Grace is compiled in, so it takes its own module.
    local grace_inc = "#define OX_REQUIRE_ACTIVATION 1\n#define OX_ACTIVATION_GRACE 3600u\n"
        .. "#define OX_BUILD_TAG " .. bytes_macro(TAG) .. "\n"
        .. "#define OX_BUILD_FP " .. bytes_macro(FP) .. "\n"
    local GRACE_LIB = build_module(DIR .. "/product/grace.so", SECRET_PATH, nil, grace_inc)
    local grace_lib = load_module(GRACE_LIB)

    test("the grace window is compiled into the module, not decided in Lua", function()
        local f = fields()
        local now = os.time()
        local expired = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = now - 60,
        })
        local expiry = ffi.new("uint32_t[1]")
        assert(grace_lib.ox_activate_cached(expired, #expired, now, 0, expiry) == 0,
            "an expired lease was refused inside the grace window")
        local ancient = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = now - 7200,
        })
        assert(grace_lib.ox_activate_cached(ancient, #ancient, now, 0, expiry) ~= 0,
            "a lease far past the grace window was accepted")
        assert(grace_lib.ox_require_activation() == 1, "the activation module did not report the gate")
    end)

    test("activating needs a module, a hidden runtime and a rebuild", function()
        local cases = {
            { { activate_url = "http://x/", }, "native_lib" },
            { { activate_url = "http://x/", native_lib = LIB, hide_runtime = false }, "hidden runtime" },
            { { activate_grace = 60 }, "activate_url" },
            { { activate_url = "http://x/", native_lib = LIB, activate_transport = "smoke" }, "transport" },
        }
        for _, case in ipairs(cases) do
            local ok, err = pcall(luaprotect.protect, "print(1)", case[1])
            assert(not ok, "these options were accepted: " .. tostring(case[1].activate_url))
            assert(tostring(err):find(case[2], 1, true), "wrong message: " .. tostring(err))
        end
    end)

    -- ---------------------------------------------------------------- end to end
    local ART = DIR .. "/app.lua"
    write_file(ART, 'print("activated", 6 * 7)\n')
    local PLAIN = DIR .. "/app.plain.lua"
    local ACTIVE = DIR .. "/app.active.lua"
    local LIB_PATH = DIR .. "/shipped" .. (LIB:match("%.[%a]+$") or ".so")
    sh("mkdir -p '" .. DIR .. "/shipped-dir'")
    LIB_PATH = DIR .. "/shipped-dir/libox.so"
    -- The header has to sit next to the copy of ox.c the module is built from:
    -- a quoted include looks there first.
    local INC_PATH = DIR .. "/build/ox_build.inc"
    local CACHE = DIR .. "/cache.lease"
    local CC = COMPILER .. " -O2 -fPIC -shared -o '" .. LIB_PATH .. "' '" ..
        DIR .. "/build/ox.c'"

    local plain_ok, plain_err = pcall(function()
        local text = luaprotect.protect(read_file(ART), {
            preset = "balanced", seed = 7,
            native_lib = LIB_PATH, native_secret = SECRET_PATH,
            native_cc = CC,
        })
        write_file(PLAIN, text)
    end)
    assert(plain_ok, "plain build failed: " .. tostring(plain_err))

    local active_ok, active_err = pcall(function()
        local text = luaprotect.protect(read_file(ART), {
            preset = "balanced", seed = 7,
            native_lib = LIB_PATH, native_secret = SECRET_PATH,
            native_cc = CC, activate_inc = INC_PATH,
            activate_url = "http://127.0.0.1:9/activate",
            activate_cache = CACHE,
        })
        write_file(ACTIVE, text)
    end)
    assert(active_ok, "activation build failed: " .. tostring(active_err))

    local HOOK = DIR .. "/hook.lua"
    write_file(HOOK, table.concat({
        "package.path = './?.lua;' .. package.path\n",
        "local native = require('tools.native')\n",
        "local secret = assert(native.read_secret(", string.format("%q", SECRET_PATH), "))\n",
        "_G.__lp_activate = function(url, body)\n",
        "    local request = assert(native.parse_activation_request(body))\n",
        "    local lease = native.issue_lease(secret, {\n",
        "        tag = request.tag, fingerprint = request.fingerprint,\n",
        "        hwid = request.hwid, nonce = request.nonce, expires = os.time() + 3600,\n",
        "    })\n",
        "    return native.activation_reply(lease)\n",
        "end\n",
    }))

    local SILENT = DIR .. "/silent.lua"
    write_file(SILENT, "_G.__lp_activate = function() return nil end\n")

    test("without a lease the payload is dead, with one it runs", function()
        local out = run(ACTIVE)
        assert(out:find("bad payload", 1, true), "an unactivated run was not killed: " .. out)
        local hooked = run(ACTIVE, HOOK)
        assert(hooked:find("activated", 1, true), "an activated run did not start: " .. hooked)
        assert(read_file(CACHE), "no lease was cached")
    end)

    test("the gate lives in the module: an artifact that never asks is dead too", function()
        -- The plain build loads the very same module file, which was rebuilt
        -- with the activation requirement when ACTIVE was made. It has no
        -- ox_activate() call at all, exactly like a patched loader.
        local out = run(PLAIN, HOOK)
        assert(out:find("bad payload", 1, true),
            "a build without the exchange still ran against the gated module: " .. out)
    end)

    test("a cached lease starts the artifact with the network gone", function()
        local out = run(ACTIVE, SILENT)
        assert(out:find("activated", 1, true), "the cached lease did not start it: " .. out)
    end)

    test("a tampered cache is refused instead of trusted", function()
        local cached = assert(read_file(CACHE))
        write_file(CACHE, cached:gsub("^%x+", function(hex)
            local first = hex:sub(1, 2)
            return (first == "4c" and "4d" or "4c") .. hex:sub(3)
        end))
        local out = run(ACTIVE, SILENT)
        assert(out:find("bad payload", 1, true), "a tampered cache was accepted: " .. out)
    end)

    test("a cached lease that ran out stops the artifact (grace is 0 here)", function()
        -- The previous test left a tampered cache behind: activate once more so
        -- this one starts from a lease the module accepts.
        local fresh = run(ACTIVE, HOOK)
        assert(fresh:find("activated", 1, true), "could not refresh the cache: " .. fresh)
        local hex = assert(read_file(CACHE)):match("^(%x+)")
        local layout = assert(native.inspect_lease(native.unhex(hex)))
        local stale = native.issue_lease(SECRET, {
            tag = TAG, fingerprint = layout.fingerprint, hwid = native.machine_hwid(),
            nonce = ("N"):rep(8), expires = os.time() - 90000,
        })
        write_file(CACHE, native.hex(stale) .. "\n" .. tostring(os.time()))
        local out = run(ACTIVE, SILENT)
        assert(out:find("bad payload", 1, true), "an ancient cached lease was accepted: " .. out)
    end)
end

print(string.format("\n%d/%d activation tests passed, %d skipped", passed, passed + failed, skipped))
if failed > 0 then os.exit(1) end
