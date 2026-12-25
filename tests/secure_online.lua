-- Secure online payload (LPACT2) suite, native side.
--
-- Every check here drives a real module compiled from native/ox.c and loaded
-- through LuaJIT's ffi. Nothing stubs an ox_* call. Lease issuance runs the
-- server's own Python code (server/activate_server.py), so the bytes the
-- module checks are the bytes the server signs.
--
--   luajit tests/secure_online.lua
--
-- Scenarios that touch module state run in their own process (a mounted or
-- unwrapped state is per process by design).
package.path = "./?.lua;" .. package.path

local ffi = require("ffi")
local native = require("tools.native")
local sha256 = require("tools.sha256").sha256
local ed25519 = require("tools.ed25519")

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

local function sh(command)
    local ok = os.execute(command)
    return ok == 0 or ok == true
end

local function write_file(path, data)
    local file = assert(io.open(path, "wb"))
    file:write(data)
    file:close()
end

local function read_file(path)
    local file = io.open(path, "rb")
    if not file then return nil end
    local data = file:read("*a")
    file:close()
    return data
end

local function hex(s)
    return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

local function unhex(h)
    return (h:gsub("%x%x", function(c) return string.char(tonumber(c, 16)) end))
end

if not jit then
    print("skip - secure online suite needs LuaJIT ffi")
    os.exit(0)
end

local COMPILER = sh("cc --version >/dev/null 2>&1") and "cc" or "gcc"
local SHARED = jit.os == "OSX" and "-dynamiclib" or "-shared"
local ROOT = (io.popen("pwd")):read("*l")
local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-secure"
sh("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")

-- Test-only key material. The signer seed and master key below are constants
-- of this file, used by nothing else; no real key is committed.
local SIGN_SEED = string.rep("\7", 32)
local MASTER_KEY = string.rep("\11", 32)
local FP = "\1\2\3\4\5\6\7\8"
local TAG = "\8\7\6\5\4\3\2\1"
local BLOB = "LPP1" .. string.char(1, 0, 0, 0) .. string.char(0xef, 0xbe, 0xad, 0xde)
    .. string.char(16, 0, 0, 0) .. string.char(0, 0, 0, 0) .. string.rep("\171", 16)
local OTHER_BLOB = BLOB:sub(1, -2) .. "\172"

local function bytes_c(text)
    local out = {}
    for i = 1, #text do out[i] = string.format("0x%02x", text:byte(i)) end
    return "{" .. table.concat(out, ", ") .. "}"
end

-- Build a module the way the builder does: ox_secret.h, ox_build.inc, ox.c.
-- `secure` selects the LPACT2 build (OX_SECURE_ONLINE=1, digest, signer key).
local function build_module(name, opts)
    local work = DIR .. "/" .. name
    sh("mkdir -p '" .. work .. "'")
    sh("cp '" .. ROOT .. "/native/ox.c' '" .. work .. "/ox.c'")
    write_file(work .. "/ox_secret.h", native.header(native.random_secret()))
    local digest = opts.digest or string.rep("\0", 32)
    local signer = opts.signer and ed25519.public_key(SIGN_SEED) or string.rep("\0", 32)
    write_file(work .. "/ox_build.inc", table.concat({
        "#define OX_REQUIRE_ACTIVATION 1\n",
        "#define OX_ONLINE_PAYLOAD 1\n",
        "#define OX_SECURE_ONLINE ", opts.secure and "1" or "0", "\n",
        "#define OX_ACTIVATION_GRACE 0u\n",
        "#define OX_OFFLINE_LIMIT 0u\n",
        "#define OX_BUILD_TAG ", bytes_c(TAG), "\n",
        "#define OX_BUILD_FP ", bytes_c(FP), "\n",
        "#define OX_BUILD_DIGEST ", bytes_c(digest), "\n",
        "#define OX_BUILD_ED_PUB ", bytes_c(signer), "\n",
    }))
    local lib = work .. "/libox.so"
    assert(sh(COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. lib .. "' '"
        .. work .. "/ox.c' 2>'" .. work .. "/cc.log'"),
        "module build failed: see " .. work .. "/cc.log")
    return lib, work
end

-- A minimal LPP1 blob: one frame of 16 bytes. The mount checks only layout
-- and digest, so the bytes need not be a real payload.
ffi.cdef[[
int ox_payload_mount(const unsigned char *data, size_t len);
int ox_frames(uint32_t *count, uint32_t *digest);
int ox_activate(const unsigned char *lease, size_t n, uint32_t now, const unsigned char *nonce, uint32_t *expiry);
int ox_hwid(unsigned char *out);
int ox_secure_keypair(unsigned char priv[32], unsigned char pub[32]);
int ox_secure_nonce(unsigned char out[16]);
int ox_secure_unwrap(const unsigned char *lease, size_t n, uint32_t now,
                     const unsigned char client_priv[32], const unsigned char client_pub[32],
                     const unsigned char wrap_nonce[16], const unsigned char wrapped_ck[32],
                     const unsigned char wrap_tag[32]);
]]

-- ---------------------------------------------------------------- Phase 0 --
-- P1 (probe i): a module that requires a lease must not mount a payload when
-- no lease was ever accepted. Before the fix this returned 0.
test("P1 mount without a lease is refused by the native module", function()
    local lib = build_module("p1", {})
    local m = ffi.load(lib)
    local rc = m.ox_payload_mount(BLOB, #BLOB)
    assert(rc ~= 0, "ox_payload_mount accepted a payload with no lease (rc=" .. rc .. ")")
end)

-- ------------------------------------------------- Phase 1: primitive vectors --
-- The vector build compiles the test-only selftest entry points in.
local function vector_module()
    local work = DIR .. "/vectors"
    sh("mkdir -p '" .. work .. "'")
    sh("cp '" .. ROOT .. "/native/ox.c' '" .. work .. "/ox.c'")
    write_file(work .. "/ox_secret.h", native.header(native.random_secret()))
    write_file(work .. "/ox_build.inc", table.concat({
        "#define OX_REQUIRE_ACTIVATION 1\n",
        "#define OX_BUILD_TAG ", bytes_c(TAG), "\n",
        "#define OX_BUILD_FP ", bytes_c(FP), "\n",
        "#define OX_BUILD_ED_PUB {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}\n",
    }))
    local lib = work .. "/libox_vectors.so"
    assert(sh(COMPILER .. " -O2 -fPIC " .. SHARED .. " -DOX_SELFTEST=1 -o '" .. lib
        .. "' '" .. work .. "/ox.c' 2>'" .. work .. "/cc.log'"), "vector build failed")
    return ffi.load(lib)
end

local vec = nil
local function V() vec = vec or vector_module(); return vec end

ffi.cdef[[
int ox_selftest_x25519(unsigned char out[32], const unsigned char k[32], const unsigned char u[32]);
int ox_selftest_x25519_keypair(unsigned char priv[32], unsigned char pub[32]);
int ox_selftest_hkdf(const unsigned char *salt, size_t salt_len, const unsigned char *ikm, size_t ikm_len, const unsigned char *info, size_t info_len, unsigned char *out, size_t out_len);
int ox_selftest_hmac(const unsigned char *key, size_t key_len, const unsigned char *msg, size_t msg_len, unsigned char out[32]);
int ox_selftest_random(unsigned char *out, size_t n);
]]

local function x25519_hex(k_hex, u_hex)
    local out = ffi.new("unsigned char[32]")
    local rc = V().ox_selftest_x25519(out, ffi.new("unsigned char[32]", unhex(k_hex)),
        ffi.new("unsigned char[32]", unhex(u_hex)))
    assert(rc == 0, "x25519 refused: " .. rc)
    return hex(ffi.string(out, 32))
end

test("X25519 RFC 7748 5.2 vector 1", function()
    assert(x25519_hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
end)

test("X25519 RFC 7748 6.1 Alice/Bob public keys and shared secret", function()
    local base = "09" .. string.rep("00", 31)
    local alice = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
    local bob = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
    local alice_pub = x25519_hex(alice, base)
    local bob_pub = x25519_hex(bob, base)
    assert(alice_pub == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    assert(bob_pub == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    local shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    assert(x25519_hex(alice, bob_pub) == shared)
    assert(x25519_hex(bob, alice_pub) == shared)
end)

test("X25519 refuses an all-zero peer key", function()
    local out = ffi.new("unsigned char[32]")
    local rc = V().ox_selftest_x25519(out, ffi.new("unsigned char[32]", unhex(
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")),
        ffi.new("unsigned char[32]"))
    assert(rc == -1, "rc=" .. rc)
end)

test("HKDF-SHA256 RFC 5869 test case 1", function()
    local ikm = string.rep("\11", 22)
    local salt = unhex("000102030405060708090a0b0c")
    local info = unhex("f0f1f2f3f4f5f6f7f8f9")
    local out = ffi.new("unsigned char[42]")
    assert(V().ox_selftest_hkdf(ffi.new("unsigned char[13]", salt), 13,
        ffi.new("unsigned char[22]", ikm), 22,
        ffi.new("unsigned char[10]", info), 10, out, 42) == 0)
    assert(hex(ffi.string(out, 42)) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
end)

test("HMAC-SHA256 RFC 4231 test case 1", function()
    local key = string.rep("\11", 20)
    local out = ffi.new("unsigned char[32]")
    V().ox_selftest_hmac(ffi.new("unsigned char[20]", key), 20,
        ffi.new("unsigned char[8]", "Hi There"), 8, out)
    assert(hex(ffi.string(out, 32)) == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
end)

test("the OS random source fills buffers and two draws differ", function()
    local a = ffi.new("unsigned char[32]")
    local b = ffi.new("unsigned char[32]")
    assert(V().ox_selftest_random(a, 32) == 0 and V().ox_selftest_random(b, 32) == 0)
    assert(hex(ffi.string(a, 32)) ~= hex(ffi.string(b, 32)), "two 32-byte draws were equal")
end)

test("an ephemeral keypair has a nonzero public half", function()
    local priv = ffi.new("unsigned char[32]")
    local pub = ffi.new("unsigned char[32]")
    assert(V().ox_selftest_x25519_keypair(priv, pub) == 0)
    assert(hex(ffi.string(pub, 32)) ~= string.rep("00", 32))
end)

-- --------------------------------------------- Phase 2/3: issuance and unwrap --
-- One Lua program per scenario. It asks the server's own code (issue.py) for a
-- reply to a request carrying this machine's hwid, plays the scenario's
-- tampering, and reports what the module said. @KEY@ markers are replaced
-- with Lua literals (binary-safe), so no format string carries binary data.
local RUNNER = [==[
package.path = @ROOT@ .. "/?.lua;" .. package.path
local ffi = require("ffi")
local native = require("tools.native")
local sha = require("tools.sha256").sha256
local scenario = arg[1]
local lib = ffi.load(@LIB@)
ffi.cdef[[
int ox_payload_mount(const unsigned char *data, size_t len);
int ox_activate(const unsigned char *lease, size_t n, uint32_t now, const unsigned char *nonce, uint32_t *expiry);
int ox_hwid(unsigned char *out);
int ox_secure_keypair(unsigned char priv[32], unsigned char pub[32]);
int ox_secure_nonce(unsigned char out[16]);
int ox_secure_unwrap(const unsigned char *lease, size_t n, uint32_t now,
                     const unsigned char client_priv[32], const unsigned char client_pub[32],
                     const unsigned char wrap_nonce[16], const unsigned char wrapped_ck[32],
                     const unsigned char wrap_tag[32]);
]]
local function hex(s) return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end)) end
local function unhex(h) return (h:gsub("%x%x", function(c) return string.char(tonumber(c, 16)) end)) end
local function cbuf(s) local b = ffi.new("unsigned char[?]", math.max(#s, 1)) ffi.copy(b, s, #s) return b end
local function flip(s, i) return s:sub(1, i - 1) .. string.char(bit.bxor(s:byte(i), 1)) .. s:sub(i + 1) end
local function say(k, v) io.write(k, "=", tostring(v), "\n") end

local hw = ffi.new("unsigned char[16]")
if lib.ox_hwid(hw) ~= 0 then say("issue", "no-strong-hwid") os.exit(0) end
local hwid = ffi.string(hw, 16)
local priv = ffi.new("unsigned char[32]") local pub = ffi.new("unsigned char[32]")
assert(lib.ox_secure_keypair(priv, pub) == 0)
local nonce = ffi.new("unsigned char[16]")
assert(lib.ox_secure_nonce(nonce) == 0)
local client_priv, client_pub = ffi.string(priv, 32), ffi.string(pub, 32)
local now = os.time()
local expires = now + 3600

local request_fp = @FP@
local digest_for_server = sha(@BLOB@)
if scenario == "digest_other" then digest_for_server = sha(@OTHER_BLOB@) end
if scenario == "expired" then expires = now - 100 end
if scenario == "wrong_fp" then request_fp = "\9\9\9\9\9\9\9\9" end

if scenario == "lpact1" then
    -- A secure build refuses the bearer lease outright (no fallback).
    local lease = native.issue_lease(string.rep("\5", 32), { tag = @TAG@, fingerprint = @FP@,
        hwid = hwid, nonce = string.rep("\1", 8), expires = now + 3600 })
    local e = ffi.new("uint32_t[1]")
    say("activate_rc", lib.ox_activate(cbuf(lease), #lease, now, nil, e))
    os.exit(0)
end

local input = table.concat({
    "hwid " .. hex(hwid), "fp " .. hex(request_fp), "nonce " .. hex(ffi.string(nonce, 16)),
    "tag " .. hex(@TAG@), "epk " .. hex(client_pub), "now " .. tostring(now),
    "expires " .. tostring(expires), "master " .. hex(@MASTER@),
    "seed " .. hex(@SIGN_SEED@), "digest " .. hex(digest_for_server),
}, "\n") .. "\n"
local req = assert(io.open(@WORK@ .. "/req.txt", "wb")) req:write(input) req:close()
local p = assert(io.popen("python3 " .. @WORK@ .. "/issue.py " .. @ROOT@ .. " " .. @WORK@ .. "/req.txt 2>&1"))
local reply = p:read("*l") or ""
p:close()
if scenario == "no_reply" then reply = "" end

local lease_hex, wn, wck, wt = reply:match("^LPACT2 lease=(%x+) wnonce=(%x+) wck=(%x+) wtag=(%x+)$")
if not lease_hex then
    say("issue", "refused " .. reply)
    os.exit(0)
end
local lease = unhex(lease_hex)
local wrap_nonce, wrapped, wtag = unhex(wn), unhex(wck), unhex(wt)

if scenario == "unsigned" then lease = lease:sub(1, 161) end
if scenario == "tamper_expiry" then lease = flip(lease, 6) end
if scenario == "tamper_sig" then lease = flip(lease, 200) end
if scenario == "tamper_wck" then wrapped = flip(wrapped, 5) end
if scenario == "tamper_wtag" then wtag = flip(wtag, 7) end
if scenario == "tamper_wnonce" then wrap_nonce = flip(wrap_nonce, 3) end
local unwrap_priv = client_priv
if scenario == "wrong_priv" then
    local p2 = ffi.new("unsigned char[32]") local q2 = ffi.new("unsigned char[32]")
    assert(lib.ox_secure_keypair(p2, q2) == 0)
    unwrap_priv = ffi.string(p2, 32)
end

local urc = "skipped"
if scenario ~= "no_unwrap" then
    urc = lib.ox_secure_unwrap(cbuf(lease), #lease, now, cbuf(unwrap_priv), cbuf(client_pub),
        cbuf(wrap_nonce), cbuf(wrapped), cbuf(wtag))
end
local mount_blob = @BLOB@
if scenario == "blob_other" then mount_blob = @OTHER_BLOB@ end
if scenario == "blob_tampered" then mount_blob = flip(mount_blob, 10) end
local mrc = lib.ox_payload_mount(cbuf(mount_blob), #mount_blob)
say("unwrap", urc)
say("mount", mrc)
]==]

-- The Python side: the server's own issuance code, fed the request file.
local ISSUER = [==[
import sys
sys.path.insert(0, sys.argv[1] + "/server")
import activate_server as s
kv = {}
for line in open(sys.argv[2]):
    k, _, v = line.strip().partition(" ")
    kv[k] = v
request = {
    "hwid": bytes.fromhex(kv["hwid"]), "fingerprint": bytes.fromhex(kv["fp"]),
    "nonce": bytes.fromhex(kv["nonce"]), "tag": bytes.fromhex(kv["tag"]),
    "client_pub": bytes.fromhex(kv["epk"]), "now": int(kv["now"]),
}
line, _ = s.issue_lpact2(bytes.fromhex(kv["master"]), bytes.fromhex(kv["seed"]),
                         bytes.fromhex(kv["digest"]), request, int(kv["expires"]))
print(line.decode("ascii"))
]==]

local function render(template, values)
    return (template:gsub("@(%u[%u_]*)@", function(key)
        local v = values[key]
        assert(v ~= nil, "unfilled marker " .. key)
        if type(v) == "string" then return string.format("%q", v) end
        return tostring(v)
    end))
end

local function quote_path(p) return string.format("%q", p) end

local SECURE_LIB, SECURE_WORK
local function secure_build()
    if SECURE_LIB then return SECURE_LIB, SECURE_WORK end
    SECURE_LIB, SECURE_WORK = build_module("secure", {
        secure = true, signer = true, digest = sha256(BLOB) })
    write_file(SECURE_WORK .. "/issue.py", ISSUER)
    return SECURE_LIB, SECURE_WORK
end

local function run_scenario(lib, work, scenario)
    local values = {
        ROOT = ROOT, LIB = lib, WORK = work, FP = FP, TAG = TAG, BLOB = BLOB,
        OTHER_BLOB = OTHER_BLOB, MASTER = MASTER_KEY, SIGN_SEED = SIGN_SEED,
    }
    local path = work .. "/runner_" .. scenario .. ".lua"
    write_file(path, render(RUNNER, values))
    local pipe = io.popen("cd " .. quote_path(work) .. " && " .. (arg and arg[-1] or "luajit")
        .. " " .. quote_path(path) .. " " .. scenario .. " 2>&1")
    local text = pipe:read("*a") or ""
    pipe:close()
    return text
end

-- Expected unwrap and mount codes per scenario. "-" means not checked.
local SCENARIOS = {
    -- name             unwrap      mount
    { "genuine",        "0",        "0" },
    { "no_unwrap",      "skipped",  "-5" },
    { "wrong_priv",     "-14",      "-5" },
    { "tamper_wck",     "-14",      "-5" },
    { "tamper_wtag",    "-14",      "-5" },
    { "tamper_wnonce",  "-14",      "-5" },
    { "tamper_expiry",  "-11",      "-5" },
    { "tamper_sig",     "-11",      "-5" },
    { "unsigned",       "-2",       "-5" },
    { "wrong_fp",       "-5",       "-5" },
    { "digest_other",   "-7",       "-5" },
    { "expired",        "-8",       "-5" },
    { "blob_other",     "0",        "-7" },
    { "blob_tampered",  "0",        "-7" },
}

for _, row in ipairs(SCENARIOS) do
    local name, want_unwrap, want_mount = row[1], row[2], row[3]
    test("LPACT2 scenario " .. name, function()
        local lib, work = secure_build()
        local out = run_scenario(lib, work, name)
        local got_unwrap = out:match("unwrap=(%-?%w+)")
        local got_mount = out:match("mount=(%-?%d+)")
        assert(got_mount, "runner did not finish: " .. out:sub(1, 400))
        if want_unwrap ~= "-" then
            assert(got_unwrap == want_unwrap, "unwrap: want " .. want_unwrap
                .. " got " .. tostring(got_unwrap))
        end
        assert(got_mount == want_mount, "mount: want " .. want_mount .. " got " .. got_mount)
    end)
end

test("LPACT1 activation is refused by a secure build (no fallback)", function()
    local lib, work = secure_build()
    local out = run_scenario(lib, work, "lpact1")
    assert(out:match("activate_rc=%-12"), "expected -12, got: " .. out:sub(1, 300))
end)

print(string.format("\n%d passed, %d failed", passed, failed))
os.exit(failed == 0 and 0 or 1)
