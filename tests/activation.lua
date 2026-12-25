-- Online activation (--activate-url): the contract, the module's verification,
-- the gate that lives in C and the cache. Runs from a fresh checkout: it mints
-- its own secret and builds its own modules.
package.path = "./?.lua;" .. package.path

local ffi = require("ffi")
local native = require("tools.native")
local sha256 = require("tools.sha256")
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

local function run(path, hook_path, env)
    local prefix = ""
    if env then
        local names = {}
        for name in pairs(env) do names[#names + 1] = name end
        table.sort(names)
        for _, name in ipairs(names) do
            prefix = prefix .. name .. "=" .. string.format("%q", env[name]) .. " "
        end
    end
    local command = prefix .. "'" .. INTERP .. "' '" .. RUNNER .. "' '"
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

local SHARED = jit and jit.os == "OSX" and "-dynamiclib" or "-shared"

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
    -- Darwin links a bundle only with -dynamiclib; -shared there produces a
    -- file ffi.load cannot open, which is how the macOS job first failed here.
    local shared = jit and jit.os == "OSX" and "-dynamiclib" or "-shared"
    assert(sh(COMPILER .. " -O2 -fPIC " .. shared .. " " .. (define or "") .. " -o '" .. out_path ..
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
        int ox_lease_lapsed(uint32_t now);
        int ox_beat(uint32_t now);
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

    test("a lease that runs out during the run is lost, not kept until exit", function()
        -- The first version set g_lease_ok once and never looked at the expiry
        -- again: a lease said "a day", the process could run for a month. The
        -- module now answers ox_lease_lapsed() and poisons the grant, and the
        -- VM asks on every prototype decode and every beat.
        local f = fields()
        local now = os.time()
        local lease = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = now + 2,
        })
        local expiry = ffi.new("uint32_t[1]")
        assert(lib.ox_activate(lease, #lease, now, f.nonce, expiry) == 0, "activate")
        assert(lib.ox_lease_lapsed(now + 1) == 0, "a live lease was reported lapsed")
        assert(tonumber(lib.ox_lease_until()) ~= 0, "a live lease was dropped")
        assert(lib.ox_lease_lapsed(now + 3) == 1, "an expired lease was not reported lapsed")
        assert(tonumber(lib.ox_lease_until()) == 0, "the expired lease was still on record")
        -- Once lost, it is lost: the grant does not come back by asking again.
        assert(lib.ox_lease_lapsed(now + 3) == 0, "a lost lease kept reporting")
        assert(tonumber(lib.ox_lease_until()) == 0, "a lost lease came back")
        -- And the beat agrees, so a build with --native-guard and no decoder
        -- still loses the lease.
        assert(lib.ox_activate(lease, #lease, now, f.nonce, expiry) == 0, "re-activate")
        assert(lib.ox_beat(now + 3) == -5, "ox_beat did not see the expired lease")
    end)

    -- ------------------------------------------------------- signed leases
    -- A build that carries an Ed25519 public key refuses a lease the HMAC
    -- alone vouches for: the HMAC says "someone with this build's secret", the
    -- signature says "the issuer". Both formats exist, so both are tested, and
    -- so is the length that buys nothing.
    local SIGNER_PATH = DIR .. "/signer.key"
    local SIGNER = native.write_signer(SIGNER_PATH)
    local SIGN_PUB = native.signer_public(SIGNER)
    local signed_inc = "#define OX_REQUIRE_ACTIVATION 0\n"
        .. "#define OX_BUILD_TAG " .. bytes_macro(TAG) .. "\n"
        .. "#define OX_BUILD_FP " .. bytes_macro(FP) .. "\n"
        .. "#define OX_BUILD_ED_PUB " .. bytes_macro(SIGN_PUB) .. "\n"
    local SIGNED_LIB = build_module(DIR .. "/product/signed.so", SECRET_PATH, nil, signed_inc)
    local signed_lib = load_module(SIGNED_LIB)

    test("a signed lease is accepted by a build that carries the key", function()
        local f = fields()
        local lease = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = os.time() + 3600, signer = SIGNER,
        })
        assert(#lease == native.SIGNED_LEASE_LEN, "signed lease length: " .. #lease)
        local ok, reason = native.verify_lease(SECRET, lease, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            signer_public = SIGN_PUB,
        })
        assert(ok, reason)
        local expiry = ffi.new("uint32_t[1]")
        local rc = signed_lib.ox_activate(lease, #lease, os.time(), f.nonce, expiry)
        assert(rc == 0, "the signed module refused a signed lease: " .. rc)
    end)

    test("without the signature the same lease is refused (-2), not upgraded", function()
        local f = fields()
        local short = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = os.time() + 3600,
        })
        local expiry = ffi.new("uint32_t[1]")
        local rc = signed_lib.ox_activate(short, #short, os.time(), f.nonce, expiry)
        assert(rc == -2, "an unsigned lease was accepted by a signed build: " .. rc)
        -- The cached path is the same rule: stripping the signature there would
        -- be the same downgrade.
        local crc = signed_lib.ox_activate_cached(short, #short, os.time(), 0, expiry)
        assert(crc == -2, "a cached unsigned lease was accepted: " .. crc)
    end)

    test("a signed lease with a flipped signature bit is refused (-11)", function()
        local f = fields()
        local lease = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = os.time() + 3600, signer = SIGNER,
        })
        local bad = lease:sub(1, 76) .. lease:sub(77, 139) ..
            string.char((lease:byte(140) + 1) % 256)
        local expiry = ffi.new("uint32_t[1]")
        local rc = signed_lib.ox_activate(bad, #bad, os.time(), f.nonce, expiry)
        assert(rc == -11, "a corrupted signature was not rejected as one: " .. rc)
        -- A lease signed by another key is not this build's lease.
        local other = native.write_signer(DIR .. "/other.key")
        local foreign = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = os.time() + 3600, signer = other,
        })
        local frc = signed_lib.ox_activate(foreign, #foreign, os.time(), f.nonce, expiry)
        assert(frc == -11, "a lease signed by another key was accepted: " .. frc)
    end)


    test("a lease with an unknown flag byte is refused, not ignored", function()
        local f = fields()
        local now = os.time()
        local lease = native.issue_lease(SECRET, {
            tag = f.tag, fingerprint = f.fingerprint, hwid = f.hwid, nonce = f.nonce,
            expires = now + 3600,
        })
        -- Byte 3 is reserved and signed. Flip it and re-sign, so the only thing
        -- wrong with the lease is the flag: this is what a newer format would
        -- send, and an old module must refuse rather than guess.
        -- issue_lease cannot set the flags byte, so patch and re-MAC by hand.
        local body = lease:sub(1, 3) .. string.char(1) .. lease:sub(5, 44)
        local flagged = body .. sha256.hmac_sha256(native.activation_key(SECRET, f.tag), body)
        local expiry = ffi.new("uint32_t[1]")
        local rc = lib.ox_activate(flagged, #flagged, now, f.nonce, expiry)
        assert(rc == -3, "a lease with a reserved flag was accepted: " .. rc)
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
            -- https, so the scheme check does not answer first: each row is
            -- supposed to fail for the reason it names.
            { { activate_url = "https://x/" }, "native_lib" },
            { { activate_url = "https://x/", native_lib = LIB, hide_runtime = false }, "hidden runtime" },
            { { activate_grace = 60 }, "activate_url" },
            { { activate_url = "https://x/", native_lib = LIB, activate_transport = "smoke" }, "transport" },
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
    sh("mkdir -p '" .. DIR .. "/shipped-dir'")
    local LIB_PATH = DIR .. "/shipped-dir/libox.so"
    -- The header has to sit next to the copy of ox.c the module is built from:
    -- a quoted include looks there first.
    local INC_PATH = DIR .. "/build/ox_build.inc"
    local CACHE = DIR .. "/cache.lease"
    local CC = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. LIB_PATH .. "' '" ..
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
        assert(out:find("payload", 1, true), "an unactivated run was not killed: " .. out)
        local hooked = run(ACTIVE, HOOK)
        assert(hooked:find("activated", 1, true), "an activated run did not start: " .. hooked)
        assert(read_file(CACHE), "no lease was cached")
    end)

    test("the gate lives in the module: an artifact that never asks is dead too", function()
        -- The plain build loads the very same module file, which was rebuilt
        -- with the activation requirement when ACTIVE was made. It has no
        -- ox_activate() call at all, exactly like a patched loader.
        local out = run(PLAIN, HOOK)
        assert(out:find("payload", 1, true),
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
        assert(out:find("payload", 1, true), "a tampered cache was accepted: " .. out)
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
        assert(out:find("payload", 1, true), "an ancient cached lease was accepted: " .. out)
    end)

    -- -------------------------------------------------- the curl transport
    -- The artifact shells out to curl, which the tests stand in for: the fake
    -- curl copies the body file aside (and its mode), then answers with the
    -- reference server, so the exchange is real while the network is not.
    test("activate_url is refused at build time when a shell would act on it", function()
        for _, url in ipairs({
            "http://x/$(id)", "http://x/a b", "http://x/`id`", "http://x/'q'",
            "http://x/\\", "http://x/\"q\"",
        }) do
            local ok, err = pcall(luaprotect.protect, read_file(ART), {
                preset = "balanced", seed = 7,
                native_lib = LIB_PATH, native_secret = SECRET_PATH,
                native_cc = CC, activate_inc = INC_PATH, activate_url = url,
                activate_transport = "curl",
            })
            assert(not ok, "this URL was accepted: " .. url)
            assert(tostring(err):find("activate_url", 1, true), "wrong message: " .. tostring(err))
        end
        -- The same characters are fine for the ffi transport: nothing there
        -- ever reaches a shell, so the URL is data, not a command line.
        local ffi_ok, ffi_err = pcall(luaprotect.protect, read_file(ART), {
            preset = "balanced", seed = 7,
            native_lib = LIB_PATH, native_secret = SECRET_PATH,
            native_cc = CC, activate_inc = INC_PATH,
            activate_transport = "ffi",
            activate_url = "https://lic.example/$(id)?a=`x`",
        })
        assert(ffi_ok, "an ffi build refused a URL only a shell would mind: "
            .. tostring(ffi_err))
        -- What a URL may contain still passes: the query string is not lost.
        local ok, err = pcall(luaprotect.protect, read_file(ART), {
            preset = "balanced", seed = 7,
            native_lib = LIB_PATH, native_secret = SECRET_PATH,
            native_cc = CC, activate_inc = INC_PATH,
            activate_url = "https://lic.example/licenses?v=2&os=linux#frag",
        })
        assert(ok, "a normal URL was refused: " .. tostring(err))
    end)

    test("a cache path that cannot work is reported, not shipped silently", function()
        -- A cache in a directory that does not exist is a cache that never
        -- works: the artifact just asks the network every time, and the person
        -- who learns about it is the user, offline. The build says so instead.
        local function warnings_for(cache)
            local opts = {
                preset = "balanced", seed = 7,
                native_lib = LIB_PATH, native_secret = SECRET_PATH,
                native_cc = CC, activate_inc = INC_PATH,
                activate_url = "http://127.0.0.1:9/activate",
                activate_cache = cache,
            }
            local _, info = luaprotect.protect(read_file(ART), opts)
            return info.warnings or {}
        end
        local bad = warnings_for(DIR .. "/no-such-directory/cache.lease")
        assert(#bad == 1, "a dead cache path produced " .. #bad .. " warnings")
        assert(bad[1]:find("activate_cache", 1, true) and bad[1]:find("no-such-directory", 1, true),
            "wrong warning: " .. bad[1])
        assert(#warnings_for(DIR .. "/cache.lease") == 0, "a working cache path was warned about")
        -- The probe must not stay behind, in either case.
        local leftovers = io.popen("ls -A '" .. DIR .. "' 2>/dev/null | grep -c 'lua-protect-probe'"):
            read("*a"):gsub("%s+$", "")
        assert(leftovers == "0", "a probe file was left behind")
    end)

    test("the reference server can refuse a replayed request line", function()
        -- handle is one line in, one line out, so the window lives in a file.
        -- Two runs of the same request line: the first gets a lease, the second
        -- a refusal the artifact cannot mistake for one.
        local LOG = DIR .. "/nonces.txt"
        os.remove(LOG)
        local REQ = DIR .. "/request.txt"
        write_file(REQ, native.activation_request({
            hwid = native.machine_hwid(), fingerprint = FP, nonce = ("n"):rep(8), tag = TAG,
        }))
        local function handle()
            local pipe = io.popen("'" .. INTERP .. "' tools/activate.lua handle --secret '" ..
                SECRET_PATH .. "' --nonce-log '" .. LOG .. "' < '" .. REQ .. "' 2>&1")
            local out = pipe:read("*a")
            pipe:close()
            return (out:gsub("%s+$", ""))
        end
        local first = handle()
        assert(first:match("^LPACT1 lease=%x+$"), "the first request got no lease: " .. first)
        local second = handle()
        assert(second == "LPACT1 error=replay", "the replay was not refused: " .. second)
        assert(read_file(LOG):match("^%x+ %d+\n$"), "the nonce log is not one line: " ..
            tostring(read_file(LOG)))
        assert(not read_file(LOG .. ".tmp"), "a temporary nonce log was left behind")
        -- A different nonce is a different run and must pass.
        write_file(REQ, native.activation_request({
            hwid = native.machine_hwid(), fingerprint = FP, nonce = ("m"):rep(8), tag = TAG,
        }))
        local third = handle()
        assert(third:match("^LPACT1 lease=%x+$"), "a fresh nonce was refused: " .. third)
        assert(select(2, read_file(LOG):gsub("\n", "")) == 2, "the window forgot a live nonce")
    end)

    test("a build that loses the VM cannot silently lose the gate", function()
        -- A build the VM refuses is source-level obfuscation: no loader, no
        -- exchange, and a module that only guards its string key -- the gate
        -- would be gone and the build would say nothing about it. The refusal is
        -- injected here (`goto` used to be the natural cause, and the VM
        -- supports it now): what is under test is the policy, not the syntax.
        local source = "do goto done end ::done:: print('ran')\n"
        local luavm = require("tools.luavm")
        local original = luavm.compile
        luavm.compile = function() error("luavm: injected refusal", 0) end
        local function attempt(extra)
            local opts = {
                preset = "balanced", seed = 7,
                native_lib = LIB_PATH, native_secret = SECRET_PATH,
                native_cc = CC, activate_inc = INC_PATH,
                activate_url = "http://127.0.0.1:9/activate",
            }
            for key, value in pairs(extra or {}) do opts[key] = value end
            return pcall(luaprotect.protect, source, opts)
        end
        local ok, err = attempt()
        assert(not ok, "a fallback build with activation was accepted")
        assert(tostring(err):find("--allow-fallback", 1, true),
            "the strict default did not fire first: " .. tostring(err))
        -- Even when the fallback is asked for explicitly, a gate turns it into
        -- an error: this one is not a different product, it is no gate at all.
        local allowed, allowed_err = attempt({ allow_fallback = true })
        assert(not allowed, "a fallback build with activation was accepted under --allow-fallback")
        assert(tostring(allowed_err):find("unprotected", 1, true),
            "wrong message: " .. tostring(allowed_err))
        local ok_off, err_off = attempt({ vm = "off" })
        assert(not ok_off, "activate_url was accepted with the VM switched off")
        -- The control at the bottom is unaffected: a plain build with a `goto`
        -- still falls back when asked to.

        assert(tostring(err_off):find("activate_url needs VM mode", 1, true),
            "wrong message: " .. tostring(err_off))
        -- The same program without a gate is still allowed to fall back: that
        -- is the documented behaviour of a plain build.
        local plain_ok = pcall(luaprotect.protect, source, {
            preset = "balanced", seed = 7, allow_fallback = true })
        luavm.compile = original
        assert(plain_ok, "a gateless fallback was refused")

        -- Control: without a forced failure the same program (with `goto`) compiles
        -- into the VM instead of falling back.
        local built, info = luaprotect.protect(source, { preset = "balanced", seed = 7 })
        assert(info.mode == "vm", "goto no longer compiles in the VM: " .. tostring(info.mode))
        assert(built and #built > 0, "no artifact")
    end)

    test("a gated module in a build that never asks for a lease is called out", function()
        -- native/libox.so left over from an --activate-url build keeps
        -- OX_REQUIRE_ACTIVATION=1. Every later plain build then packages an
        -- artifact that dies at start with "bad payload", and nothing in the
        -- build says why: `make native` cannot see that a header was deleted.
        local gated = DIR .. "/gated_copy.so"
        build_module(gated, SECRET_PATH, nil, "#define OX_REQUIRE_ACTIVATION 1\n")
        local _, info = luaprotect.protect(read_file(ART), {
            preset = "balanced", seed = 7,
            native_lib = gated, native_secret = SECRET_PATH,
            -- A header path that does not exist yet, so the build leaves the
            -- module alone instead of rebuilding it.
            activate_inc = DIR .. "/build/absent.inc",
        })
        local found
        for _, warning in ipairs(info.warnings or {}) do
            if warning:find("requires activation", 1, true) then found = warning end
        end
        assert(found, "a gated module in a plain build produced no warning")
        assert(found:find("native-force", 1, true),
            "the warning does not say how to fix it: " .. found)
    end)

    test("a rebuild that drops the gate is refused instead of shipped", function()
        -- The other direction: --activate-url rebuilds the module through
        -- --native-cc. A command that compiles a tree without ox_build.inc
        -- produces a module with no gate at all, and the artifact would then be
        -- gated in Lua only -- exactly the fail-open this path exists to stop.
        local plain_dir = DIR .. "/plainbuild"
        sh("mkdir -p '" .. plain_dir .. "'")
        write_file(plain_dir .. "/ox_secret.h",
            native.header(assert(native.read_secret(SECRET_PATH))))
        write_file(plain_dir .. "/ox.c", read_file("native/ox.c"))
        os.remove(plain_dir .. "/ox_build.inc")
        os.remove(plain_dir .. "/ox_rt.inc")
        local target = DIR .. "/shipped-plain.so"
        local command = COMPILER .. " -O2 -fPIC -shared -o '" .. target .. "' '" ..
            plain_dir .. "/ox.c'"
        local ok, err = pcall(luaprotect.protect, read_file(ART), {
            preset = "balanced", seed = 7,
            native_lib = target, native_secret = SECRET_PATH, native_cc = command,
            activate_inc = DIR .. "/build/gate.inc",
            activate_url = "http://127.0.0.1:9/activate",
        })
        assert(not ok, "a module without the gate was accepted for an activation build")
        assert(tostring(err):find("did not produce a module that requires activation", 1, true),
            "wrong message: " .. tostring(err))
    end)

    test("a module for another OS warns instead of refusing the gate check", function()
        -- Cross-builds (a Windows .dll compiled on Linux with MinGW) cannot be
        -- loaded here, so the module cannot answer whether the gate compiled
        -- in: that is "cannot tell", and the build warns and proceeds instead
        -- of refusing every cross-build. A module that loads and answers other
        -- than 1 still refuses (the test above). The cc command below stands
        -- in for the cross compiler: it leaves a file this builder cannot load.
        local cross_dir = DIR .. "/crossbuild"
        sh("mkdir -p '" .. cross_dir .. "'")
        local target = cross_dir .. "/ox.dll"
        write_file(target, "MZ not really a PE image")
        local ok, _, info = pcall(luaprotect.protect, read_file(ART), {
            preset = "balanced", seed = 7,
            native_lib = target, native_secret = SECRET_PATH,
            native_cc = "cp '" .. DIR .. "/app.lua' '" .. target .. "'",
            activate_inc = cross_dir .. "/ox_build.inc",
            activate_url = "http://127.0.0.1:9/activate",
        })
        assert(ok, "a cross build was refused: " .. tostring(info))
        local warned = false
        for _, warning in ipairs((type(info) == "table" and info.warnings) or {}) do
            if warning:find("cannot verify", 1, true)
                and warning:find("another OS", 1, true) then
                warned = true
            end
        end
        assert(warned, "the cross build carried no cannot-verify warning")
    end)

    test("a missing ox_secret.h is generated from the secret before the rebuild", function()
        -- A bare --native-cc compile line has nobody to write the secret header:
        -- on Windows build-windows.bat does it, the Makefile has a rule for it,
        -- but a cross-compiler invocation (MinGW on Linux) is on its own, and
        -- ox.c simply does not compile: "ox_secret.h: No such file or directory".
        -- The builder knows the secret and the header is a deterministic
        -- function of it, so it writes a missing one before any rebuild.
        local bare_dir = DIR .. "/baresecret"
        sh("mkdir -p '" .. bare_dir .. "'")
        write_file(bare_dir .. "/ox.c", read_file("native/ox.c"))
        local target = bare_dir .. "/libox.so"
        write_file(target, "placeholder the probe cannot load")
        local ok, err = pcall(luaprotect.protect, read_file(ART), {
            preset = "balanced", seed = 7,
            native_lib = target, native_secret = SECRET_PATH,
            native_secret_header = bare_dir .. "/ox_secret.h",
            native_cc = COMPILER .. " -O2 -fPIC -shared -o '" .. target .. "' '" ..
                bare_dir .. "/ox.c'",
            activate_inc = bare_dir .. "/ox_build.inc",
            activate_url = "http://127.0.0.1:9/activate",
        })
        assert(ok, "a bare compile line build failed: " .. tostring(err))
        local header = assert(read_file(bare_dir .. "/ox_secret.h"),
            "the builder never wrote the secret header")
        assert(header == native.header(assert(native.read_secret(SECRET_PATH))),
            "the generated header is not the secret's header")
    end)

    if jit and jit.os == "Linux" then
        local BIN = DIR .. "/bin"
        local FAKE = DIR .. "/fake"
        local CURLED = DIR .. "/app.curled.lua"
        local URL = "http://127.0.0.1:9/activate?v=2&os=linux"
        sh("mkdir -p '" .. BIN .. "' '" .. FAKE .. "'")
        local REPO = (function()
            local pipe = io.popen("pwd")
            local text = pipe:read("*a")
            pipe:close()
            return (text:gsub("%s+$", ""))
        end)()
        local LUAJIT = (function()
            local pipe = io.popen("command -v '" .. INTERP .. "' 2>/dev/null")
            local text = pipe:read("*a")
            pipe:close()
            text = text:gsub("%s+$", "")
            return text ~= "" and text or INTERP
        end)()
        write_file(BIN .. "/curl", table.concat({
            "#!/bin/sh\n",
            "# Stand-in for curl: keep the body file and its mode, then answer.\n",
            "log=\"$FAKE_DIR/log\"\n",
            "printf '%s\\n' \"$*\" >> \"$log\"\n",
            "for a in \"$@\"; do\n",
            "  case \"$a\" in @*) body=\"${a#@}\" ;; esac\n",
            "done\n",
            "if [ -n \"$body\" ]; then\n",
            "  cp \"$body\" \"$FAKE_DIR/body\" || exit 7\n",
            "  printf '%s\\n' \"$body\" > \"$FAKE_DIR/path\"\n",
            "  stat -c %a \"$body\" > \"$FAKE_DIR/mode\"\n",
            "fi\n",
            "exec \"$FAKE_LUAJIT\" \"$FAKE_REPO/tools/activate.lua\" handle",
            " --secret \"$FAKE_SECRET\" < \"$body\"\n",
        }))
        sh("chmod +x '" .. BIN .. "/curl'")

        local built, build_err = pcall(function()
            write_file(CURLED, luaprotect.protect(read_file(ART), {
                preset = "balanced", seed = 7,
                native_lib = LIB_PATH, native_secret = SECRET_PATH,
                native_cc = CC, activate_inc = INC_PATH,
                activate_url = URL, activate_transport = "curl",
            }))
        end)
        assert(built, "curl build failed: " .. tostring(build_err))

        local HOME_DIR = DIR .. "/home"
        sh("rm -rf '" .. HOME_DIR .. "' '" .. FAKE .. "/*'")
        sh("mkdir -p '" .. HOME_DIR .. "'")
        local env = {
            HOME = HOME_DIR,
            PATH = BIN .. ":" .. (os.getenv("PATH") or "/usr/bin:/bin"),
            FAKE_DIR = FAKE, FAKE_SECRET = SECRET_PATH, FAKE_REPO = REPO,
            FAKE_LUAJIT = LUAJIT,
        }

        test("the curl transport activates the artifact and keeps $HOME free of it", function()
            local out = run(CURLED, nil, env)
            assert(out:find("activated", 1, true), "the curl transport did not activate: " .. out)
            local log = assert(read_file(FAKE .. "/log"), "curl was never called")
            assert(log:find("--data-binary @", 1, true), "curl got no body: " .. log)
            assert(log:find(URL, 1, true), "curl got another URL: " .. log)
            local body = assert(read_file(FAKE .. "/body"), "the body file was empty or gone too early")
            assert(body:match("^LPACT1 hwid=%x+ fp=%x+ nonce=%x+ tag=%x+ now=%d+$"), body)
            -- The body carries the hardware id: 0600 while it lives, and gone
            -- as soon as curl returns.
            assert((read_file(FAKE .. "/mode") or ""):gsub("%s+$", "") == "600",
                "the body file was not private: " .. tostring(read_file(FAKE .. "/mode")))
            local path = (assert(read_file(FAKE .. "/path")):gsub("%s+$", ""))
            assert(read_file(path) == nil, "the body file was left behind: " .. path)
            -- Only the lease cache may appear in $HOME; the request body never
            -- goes there, and no half-written cache file is left either.
            local listing = (function()
                local pipe = io.popen("ls -A '" .. HOME_DIR .. "' | tr '\\n' ' '")
                local text = pipe:read("*a")
                pipe:close()
                return (text:gsub("%s+$", ""))
            end)()
            local files = {}
            for name in listing:gmatch("%S+") do files[#files + 1] = name end
            assert(#files == 1, "$HOME got more than the lease: " .. listing)
            assert(files[1]:match("^%.lua%-protect%-.+%.lease$"), "unexpected file in $HOME: " .. listing)
            -- Four lines since the offline budget: lease, epoch, offline runs,
            -- and the module's seal over the first three.
            local cached = assert(read_file(HOME_DIR .. "/" .. files[1]))
            local hex, _, runs, seal = cached:match("^(%x+)\n(%d+)\n(%d+)\n(%x+)$")
            assert(hex and #hex == 152 and #seal == 32, "the lease cache was malformed: " .. cached)
            assert(runs == "0", "a fresh grant should start the offline count at zero: " .. runs)
        end)

        test("a dead curl costs one run, not a leftover request body", function()
            sh("rm -rf '" .. FAKE .. "/*'")
            -- A curl that hangs up without answering: the artifact falls back
            -- to the cache written by the previous test.
            write_file(BIN .. "/curl", "#!/bin/sh\nexit 28\n")
            sh("chmod +x '" .. BIN .. "/curl'")
            local out = run(CURLED, nil, env)
            assert(out:find("activated", 1, true), "the cached lease did not cover a dead curl: " .. out)
            local leftovers = (function()
                local pipe = io.popen("ls -A '" .. HOME_DIR .. "' | tr '\\n' ' '")
                local text = pipe:read("*a")
                pipe:close()
                return (text:gsub("%s+$", ""))
            end)()
            assert(not leftovers:find("%.req"), "a request body was left in $HOME: " .. leftovers)
            assert(not leftovers:find("%.tmp"), "a half-written cache was left in $HOME: " .. leftovers)
        end)

        test("a second activation rewrites the cache in place, with no leftovers", function()
            -- A curl that mints a fresh lease: the cache has to be replaced by
            -- os.rename, so the old lease is never truncated in place and no
            -- temporary file outlives the run.
            sh("rm -rf '" .. FAKE .. "/*'")
            write_file(BIN .. "/curl", table.concat({
                "#!/bin/sh\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in @*) body=\"${a#@}\" ;; esac\n",
                "done\n",
                "exec \"$FAKE_LUAJIT\" \"$FAKE_REPO/tools/activate.lua\" handle",
                " --secret \"$FAKE_SECRET\" < \"$body\"\n",
            }))
            sh("chmod +x '" .. BIN .. "/curl'")
            local lease = (function()
                local name = (function()
                    local pipe = io.popen("ls -A '" .. HOME_DIR .. "'")
                    local text = pipe:read("*a")
                    pipe:close()
                    return (text:gsub("%s+$", ""))
                end)()
                return assert(read_file(HOME_DIR .. "/" .. name))
            end)()
            local out = run(CURLED, nil, env)
            assert(out:find("activated", 1, true), "the artifact did not start: " .. out)
            local listing = (function()
                local pipe = io.popen("ls -A '" .. HOME_DIR .. "' | tr '\\n' ' '")
                local text = pipe:read("*a")
                pipe:close()
                return (text:gsub("%s+$", ""))
            end)()
            assert(not listing:find("%.tmp"), "a temporary cache file survived: " .. listing)
            assert(not listing:find("%.req"), "a request body survived: " .. listing)
            local name = listing:match("(%S+)")
            local cached = assert(read_file(HOME_DIR .. "/" .. name))
            assert(cached:match("^%x+\n%d+\n%d+\n%x+$"),
                "the cache stopped being a lease, a time, a count and a seal: " .. cached)
            local hex = cached:match("^(%x+)")
            assert(#hex == 152, "the cache no longer holds a whole lease")
            assert(hex ~= lease:match("^(%x+)"), "the cache was not refreshed by the new lease")
        end)
        -- -------------------------------------------------- the ffi transport
        -- The real reference server on loopback and a poisoned curl first in
        -- PATH: the exchange must happen in-process, so the poison is never
        -- touched and no request body ever exists as a file.
        local have_python3 = sh("python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' 2>/dev/null")
        local have_curl_lib = false
        for _, name in ipairs({ "libcurl.so.4", "libcurl.so", "libcurl-gnutls.so.4" }) do
            local ok = pcall(ffi.load, name)
            if ok then have_curl_lib = true break end
        end
        if not have_python3 or not have_curl_lib then
            skip("the ffi transport activates in-process against the reference server",
                "needs python3 >= 3.10 and libcurl")
        else
            local FFIDIR = DIR .. "/ffi"
            sh("mkdir -p '" .. FFIDIR .. "'")
            local port = (function()
                local pipe = io.popen("python3 -c 'import socket; s=socket.socket(); "
                    .. "s.bind((\"127.0.0.1\",0)); print(s.getsockname()[1]); s.close()' 2>/dev/null")
                if not pipe then return nil end
                local text = (pipe:read("*a") or ""):gsub("%s", "")
                pipe:close()
                return tonumber(text)
            end)()
            assert(port, "no free port found")
            local built, build_err = pcall(function()
                write_file(FFIDIR .. "/app.ffi.lua", luaprotect.protect(read_file(ART), {
                    preset = "balanced", seed = 7,
                    native_lib = LIB_PATH, native_secret = SECRET_PATH,
                    native_cc = CC, activate_inc = INC_PATH,
                    activate_url = "http://127.0.0.1:" .. port .. "/activate",
                    activate_transport = "ffi",
                }))
            end)
            assert(built, "ffi build failed: " .. tostring(build_err))
            local POISON = FFIDIR .. "/bin"
            sh("mkdir -p '" .. POISON .. "'")
            write_file(POISON .. "/curl",
                "#!/bin/sh\ntouch \"$HOME/curl-was-called\"\nexit 99\n")
            sh("chmod +x '" .. POISON .. "/curl'")
            -- This test is about the transport, not the approval queue: the
            -- server runs in open mode (the default is approve) on purpose.
            sh("setsid env ACTIVATION_SECRET='" .. SECRET_PATH .. "' ACTIVATION_HOST=127.0.0.1"
                .. " ACTIVATION_APPROVE=open"
                .. " ACTIVATION_PORT=" .. port .. " ACTIVATION_STORE='" .. FFIDIR .. "/store.json'"
                .. " python3 server/activate_server.py >'" .. FFIDIR .. "/server.log' 2>&1 & echo $! > '"
                .. FFIDIR .. "/server.pid'")
            local server_pid = tonumber(((read_file(FFIDIR .. "/server.pid") or ""):gsub("%s", "")))
            local HOME_DIR = FFIDIR .. "/home"
            sh("mkdir -p '" .. HOME_DIR .. "'")
            test("the ffi transport activates in-process and never shells out", function()
                local deadline = os.time() + 15
                local up = false
                while os.time() < deadline do
                    if sh("curl -fsS -m 2 http://127.0.0.1:" .. port
                        .. "/health >/dev/null 2>&1") then
                        up = true break
                    end
                    sh("sleep 0.1")
                end
                assert(up, "the reference server did not come up: "
                    .. tostring(read_file(FFIDIR .. "/server.log")))
                local out = run(FFIDIR .. "/app.ffi.lua", nil, {
                    HOME = HOME_DIR,
                    PATH = POISON .. ":" .. (os.getenv("PATH") or "/usr/bin:/bin"),
                })
                assert(out:find("activated", 1, true),
                    "the ffi transport did not activate: " .. out)
                assert(read_file(HOME_DIR .. "/curl-was-called") == nil,
                    "curl was invoked: the ffi transport shelled out")
                -- The lease cache landed in $HOME; nothing else did.
                local listing = (function()
                    local pipe = io.popen("ls -A '" .. HOME_DIR .. "' | tr '\\n' ' '")
                    local text = pipe:read("*a")
                    pipe:close()
                    return (text:gsub("%s+$", ""))
                end)()
                assert(not listing:find("%.req"), "a request body file survived: " .. listing)
                assert(not listing:find("%.tmp"), "a temporary cache file survived: " .. listing)
            end)
            if server_pid then sh("kill -TERM -" .. server_pid .. " 2>/dev/null") end
            sh("pkill -TERM -f 'activate_server[.]py' 2>/dev/null")
            sh("sleep 0.2")
            sh("pkill -KILL -f 'activate_server[.]py' 2>/dev/null")
        end

    -- ------------------------------------------- the lease is a deadline
    -- The first version of the gate set "lease accepted" once and never looked
    -- at the expiry again, so a lease that said six seconds covered a process
    -- that ran for minutes. These two tests build a program that does nothing
    -- but sleep in host calls (no instructions, no decodes: exactly the shape
    -- that hid the bug) and give it a lease that dies halfway.
    if COMPILER then
        local SLEEPER = DIR .. "/sleeper.lua"
        local SLEEPY = DIR .. "/sleepy.lua"
        local SLEEP_CACHE = DIR .. "/sleep.lease"
        -- Every activation build lets install_activate_inc() write the tag and
        -- the fingerprint: a header made by hand is overwritten before the
        -- compiler sees it. The tag comes from license_tag instead.
        write_file(SLEEPER, table.concat({
            "local t0=os.time()\n",
            "for i=1,40 do os.execute('sleep 0.1') if i%10==0 then print('tick',i,os.time()-t0) end end\n",
            "print('survived',os.time()-t0)\n",
        }))
        -- The lease the fake curl hands back: two seconds, and every field has
        -- to match this build or the module refuses it before the clock matters.
        local function short_lease_curl(seconds)
            -- handle parses the request line the artifact sent, so tag, fp and
            -- hwid are the ones this build really has; only the expiry is ours.
            return table.concat({
                "#!/bin/sh\n",
                "for a in \"$@\"; do case \"$a\" in @*) body=\"${a#@}\" ;; esac; done\n",
                "exec \"$FAKE_LUAJIT\" \"$FAKE_REPO/tools/activate.lua\" handle",
                " --secret \"$FAKE_SECRET\" --expires \"$(( $(date +%s) + ",
                tostring(seconds), " ))\" < \"$body\"\n",
            })
        end
        local function build_sleeper()
            local ok, err = pcall(function()
                local text = luaprotect.protect(read_file(SLEEPER), {
                    preset = "balanced", seed = 7,
                    native_lib = LIB_PATH, native_secret = SECRET_PATH,
                    native_cc = CC, activate_inc = INC_PATH,
                    license_tag = "demo",
                    activate_url = "http://127.0.0.1:9/activate",
                    activate_transport = "curl",
                    activate_cache = SLEEP_CACHE,
                })
                write_file(SLEEPY, text)
            end)
            assert(ok, "sleeper build failed: " .. tostring(err))
        end

        local function run_sleeper(seconds)
            build_sleeper()
            sh("rm -rf '" .. FAKE .. "/*'")
            write_file(BIN .. "/curl", short_lease_curl(seconds))
            sh("chmod +x '" .. BIN .. "/curl'")
            sh("rm -f '" .. SLEEP_CACHE .. "'")
            return run(SLEEPY, nil, {
                HOME = DIR .. "/home",
                PATH = BIN .. ":" .. (os.getenv("PATH") or "/usr/bin:/bin"),
                FAKE_DIR = FAKE, FAKE_SECRET = SECRET_PATH, FAKE_REPO = REPO,
                FAKE_LUAJIT = LUAJIT,
            })
        end

        -- Order matters: the long lease runs first. The short run leaves a dead
        -- lease in the cache, and the next test would read that instead of the
        -- fresh one its fake curl just minted.
        test("the same build runs to the end when the lease outlives it", function()
            local out, ok = run_sleeper(600)
            assert(ok and out:find("survived", 1, true),
                "a live lease was dropped early: " .. out)
        end)

        test("a lease that expires mid-run stops a program that only sleeps", function()
            local out = run_sleeper(2)
            assert(not out:find("survived", 1, true),
                "a 2 s lease covered a 4 s run: " .. out)
            -- The first tick proves it started; the failure has to be the same
            -- one a spoiled build gives, not a crash of its own.
            assert(out:find("damaged payload", 1, true),
                "the run stopped, but not the way a spoiled build does: " .. out)
            local ticks = 0
            for _ in out:gmatch("tick") do ticks = ticks + 1 end
            assert(ticks > 0, "the program never started: " .. out)
        end)

    else
        skip("a lease that expires mid-run stops a program that only sleeps", "no C compiler")
    end

    else
        skip("the curl transport keeps $HOME free of the request body", "POSIX shell only")
    end

    -- ------------------------------------------------------- the offline budget
    -- A cached lease is what starts the artifact with the network gone. Until
    -- 2026 that meant "as often as the user launches it": a month of grace was a
    -- month of unlimited starts on a machine that never comes back online.
    local CACHE_BUDGET = DIR .. "/budget.lease"
    local BUDGETED = DIR .. "/budgeted.lua"
    local budget_ok, budget_err = pcall(function()
        local text = luaprotect.protect(read_file(ART), {
            preset = "balanced", seed = 7,
            native_lib = LIB_PATH, native_secret = SECRET_PATH,
            native_cc = CC, activate_inc = INC_PATH,
            activate_url = "http://127.0.0.1:9/activate",
            activate_cache = CACHE_BUDGET,
            activate_offline = 1,
        })
        write_file(BUDGETED, text)
    end)
    assert(budget_ok, "budget build failed: " .. tostring(budget_err))

    local function cached_fields(path)
        local text = assert(read_file(path))
        local hex, epoch, runs, seal = text:match("^(%x+)\n(%d+)\n(%d+)\n(%x+)$")
        assert(hex, "the cache is not lease/epoch/runs/seal: " .. text)
        return hex, tonumber(epoch), tonumber(runs), seal
    end

    test("the offline budget is spent once, then the artifact needs the server", function()
        -- One online start: the grant is cached and the count starts at zero.
        local first = run(BUDGETED, HOOK)
        assert(first:find("activated", 1, true), "the budgeted artifact did not start online: " .. first)
        assert(select(3, cached_fields(CACHE_BUDGET)) == 0, "the online grant did not reset the count")
        -- One offline start: the count is the only thing that changes, and the
        -- seal has to cover it or the next run would not know the difference.
        local hex, epoch, runs, seal = cached_fields(CACHE_BUDGET)
        local offline = run(BUDGETED, SILENT)
        assert(offline:find("activated", 1, true), "the paid offline start did not work: " .. offline)
        local hex2, epoch2, runs2, seal2 = cached_fields(CACHE_BUDGET)
        assert(hex2 == hex and epoch2 == epoch, "the offline start rewrote the lease or its epoch")
        assert(runs2 == runs + 1, "the offline start was not counted: " .. tostring(runs2))
        assert(seal2 ~= seal, "the seal did not follow the count")
        -- The budget is spent: the next offline start is a dead payload, not a
        -- longer grace.
        local spent = run(BUDGETED, SILENT)
        assert(spent:find("payload", 1, true),
            "an offline start beyond the budget was accepted: " .. spent)
        assert(select(3, cached_fields(CACHE_BUDGET)) == runs2, "a refused start was counted anyway")
    end)

    test("editing the offline counter back to zero does not buy a start", function()
        local hex, epoch, _, seal = cached_fields(CACHE_BUDGET)
        write_file(CACHE_BUDGET, hex .. "\n" .. epoch .. "\n0\n" .. seal)
        local out = run(BUDGETED, SILENT)
        assert(out:find("payload", 1, true), "a rewritten counter was trusted: " .. out)
        -- The way out is an online grant, which reseals the state from zero.
        local back = run(BUDGETED, HOOK)
        assert(back:find("activated", 1, true), "an online grant did not fix the cache: " .. back)
        assert(select(3, cached_fields(CACHE_BUDGET)) == 0, "the grant did not reset the count")
        assert(run(BUDGETED, SILENT):find("activated", 1, true),
            "the resealed cache did not pay for the start it is allowed")
    end)

    test("without --activate-offline the cache is not capped", function()
        local CACHE_PLAIN = DIR .. "/unlimited.lease"
        local UNLIMITED = DIR .. "/unlimited.lua"
        local ok, err = pcall(function()
            local text = luaprotect.protect(read_file(ART), {
                preset = "balanced", seed = 7,
                native_lib = LIB_PATH, native_secret = SECRET_PATH,
                native_cc = CC, activate_inc = INC_PATH,
                activate_url = "http://127.0.0.1:9/activate",
                activate_cache = CACHE_PLAIN,
            })
            write_file(UNLIMITED, text)
        end)
        assert(ok, "the uncapped build failed: " .. tostring(err))
        assert(run(UNLIMITED, HOOK):find("activated", 1, true), "the uncapped build did not start")
        for i = 1, 3 do
            local out = run(UNLIMITED, SILENT)
            assert(out:find("activated", 1, true),
                "offline start " .. i .. " was refused without a budget: " .. out)
        end
        -- The count still moves (it is what a later capped rebuild reads), it is
        -- the module that decides whether the number means anything.
        assert(select(3, cached_fields(CACHE_PLAIN)) == 3, "the offline starts were not counted")
    end)
    test("a build that demands a signature starts on a signed lease end to end", function()
        -- The whole path: the artifact asks, a signer mints 140 bytes, the
        -- module checks them with the compiled-in public key and opens the
        -- payload. The hook here is the real one, plus the signature.
        local SIGNED_ART = DIR .. "/signed.lua"
        local SIGNED_CACHE = DIR .. "/signed.lease"
        local text = luaprotect.protect(read_file(ART), {
            preset = "balanced", seed = 7,
            native_lib = LIB_PATH, native_secret = SECRET_PATH,
            native_cc = CC, activate_inc = INC_PATH,
            activate_url = "http://127.0.0.1:9/activate",
            activate_cache = SIGNED_CACHE,
            activate_sign_key = SIGNER_PATH,
        })
        write_file(SIGNED_ART, text)
        local HOOK_SIGNED = DIR .. "/hook-signed.lua"
        write_file(HOOK_SIGNED, table.concat({
            "package.path = './?.lua;' .. package.path\n",
            "local native = require('tools.native')\n",
            "local secret = assert(native.read_secret(", string.format("%q", SECRET_PATH), "))\n",
            "local signer = assert(native.read_signer(", string.format("%q", SIGNER_PATH), "))\n",
            "_G.__lp_activate = function(url, body)\n",
            "    local request = assert(native.parse_activation_request(body))\n",
            "    local lease = native.issue_lease(secret, {\n",
            "        tag = request.tag, fingerprint = request.fingerprint,\n",
            "        hwid = request.hwid, nonce = request.nonce, expires = os.time() + 3600,\n",
            "        signer = signer,\n",
            "    })\n",
            "    return native.activation_reply(lease)\n",
            "end\n",
        }))
        local out = run(SIGNED_ART, HOOK_SIGNED)
        assert(out:find("activated", 1, true), "a signed build did not start: " .. out)
        -- The cache now holds 140 bytes; the next start is offline and has to
        -- pass the same check without the hook.
        local cache = assert(read_file(SIGNED_CACHE))
        assert(#cache:match("^(%x+)") == native.SIGNED_LEASE_LEN * 2,
            "the signed lease was not cached whole")
        local cached = run(SIGNED_ART, SILENT)
        assert(cached:find("activated", 1, true), "the signed cache did not start it: " .. cached)
        -- An unsigned lease in that cache is a dead payload, not a downgrade.
        local hex, epoch, runs, seal = cache:match("^(%x+)\n(%d+)\n(%d+)\n(%x+)$")
        assert(hex, "cache shape: " .. cache)
        write_file(SIGNED_CACHE, hex:sub(1, native.LEASE_LEN * 2) .. "\n" .. epoch ..
            "\n" .. runs .. "\n" .. seal)
        local stripped = run(SIGNED_ART, SILENT)
        assert(stripped:find("payload", 1, true),
            "a cache with the signature stripped still started: " .. stripped)
    end)

    test("the signer key is a file the build reads, and a bad one stops it", function()
        local seed = assert(native.read_signer(SIGNER_PATH))
        assert(#seed == 32 and native.hex(seed):match("^%x+$"), "signer did not round trip")
        local left = assert(native.read_signer(SIGNER_PATH))
        assert(left == seed, "reading the signer twice gave different keys")
        local broken = DIR .. "/broken.key"
        write_file(broken, "not a key\n")
        local ok, err = pcall(luaprotect.protect, read_file(ART), {
            preset = "balanced", seed = 7,
            native_lib = LIB_PATH, native_secret = SECRET_PATH,
            native_cc = CC, activate_inc = INC_PATH,
            activate_url = "http://127.0.0.1:9/activate",
            activate_sign_key = broken,
        })
        assert(not ok, "a malformed signer key was accepted")
        assert(tostring(err):find("activate_sign_key", 1, true), "wrong message: " .. tostring(err))
        -- A working key is used, not merely accepted: the header the module is
        -- compiled from has to carry its public half.
        local text = luaprotect.protect(read_file(ART), {
            preset = "balanced", seed = 7,
            native_lib = LIB_PATH, native_secret = SECRET_PATH,
            native_cc = CC, activate_inc = INC_PATH,
            activate_url = "http://127.0.0.1:9/activate",
            activate_sign_key = SIGNER_PATH,
        })
        assert(text and #text > 0, "a build with a signer key failed")
    end)

    test("a module without the budget is refused instead of silently uncapped", function()
        -- The cap is compiled in. A module left from an earlier build has 0,
        -- which would read as "no cap" while the summary claims one.
        local ok, err = pcall(luaprotect.protect, read_file(ART), {
            preset = "balanced", seed = 7,
            native_lib = LIB_PATH, native_secret = SECRET_PATH,
            activate_inc = INC_PATH,
            -- A "rebuild" that does nothing: exactly a stale native/libox.so.
            native_cc = "true",
            activate_url = "http://127.0.0.1:9/activate",
            activate_offline = 5,
        })
        assert(not ok, "a module that cannot honour the cap was packaged")
        err = tostring(err)
        assert(err:find("offline=0", 1, true) and err:find("offline=5", 1, true),
            "the message does not name both caps: " .. err)
        assert(err:find("rebuild", 1, true), "the message does not say what to do: " .. err)
    end)
end

print(string.format("\n%d/%d activation tests passed, %d skipped", passed, passed + failed, skipped))
if failed > 0 then os.exit(1) end
