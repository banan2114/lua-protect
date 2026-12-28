-- T2: the secure-online artifact against a faked native boundary.
--
-- This suite builds a real secure-online (LPACT2) artifact with the real
-- builder, runs it once against the REAL activation server to capture the
-- genuine reply (lease + /payload ciphertext), and then runs it again with
-- the native module swapped for a mock whose ox_* exports all answer
-- "success" -- open/unwrap/mount return 0, the frame accessors hand over
-- empty/garbage bytes -- while the transport replays the captured reply.
-- The test lives here (not in a scratch directory) so every CI run
-- re-derives the capture from scratch.
--
-- What is proven, by construction:
--
--   * the activation server is real (server/activate_server.py,
--     ACTIVATION_SECURE=1) and the capture proxy logs the genuine /activate
--     and /payload exchanges -- so the bytes replayed at the mocked
--     boundary are bytes the server actually emitted;
--   * the mock has no keys, no package and no frames. It answers the frame
--     accessors with garbage. An artifact that receives its "package"
--     through this boundary cannot execute the payload, and it must not
--     print the program's output;
--   * no plaintext frame, package byte, or "LPS2" magic ever reaches the
--     boundary in either direction. The mock logs every buffer it receives
--     (hex) and the raw ciphertext handed to ox_secure_payload_mount; this
--     suite scans and byte-compares them.
--
-- What this is NOT: the server's SecureOnlineProbe checks (LPACT2 over the
-- wire, unwrap vectors) live in server/test_activate_server.py and
-- tests/secure_online.lua. This suite is the artifact-level mock: it
-- exercises the whole loader/VM path end to end and proves the failure is
-- silent for the attacker, not loud.
--
-- The replay only "works" in the mocked run because the mock's ephemeral
-- keypair and nonces are constants and its checks answer 0; a fresh process
-- with the real module can never unwrap a reply bound to another run's
-- ephemeral key (by design), which is why the control run is a live one.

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
local jit_ok = jit ~= nil
local POSIX = jit_ok and (jit.os == "Linux" or jit.os == "OSX")
local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-secure-mock"
local work = DIR .. "/work"

-- How long the python backend gets to come up, and how often the health check
-- asks. 15 s was a laptop number: macOS arm64 CI runners have taken longer than
-- that while merely being busy, which made this suite flake on unrelated
-- branches. 60 s is bounded -- a backend that is actually broken still fails,
-- and it fails with the log tails below.
local BACKEND_WAIT_SECONDS = 60
local BACKEND_POLL_SECONDS = 0.25
local LOG_TAIL_LINES = 50
local cap = DIR .. "/cap"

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

-- The last `lines` lines of a log this suite captured, for the failure message.
-- A CI annotation is capped and a full log is unreadable there; the tail is
-- where a server that refused to bind or to import its keys says so.
local function log_tail(path, lines)
    local text = read_file(path)
    local name = path:match("[^/]+$") or path
    if not text or text == "" then return "(no " .. name .. " captured)" end
    local kept = {}
    for line in (text .. "\n"):gmatch("([^\n]*)\n") do kept[#kept + 1] = line end
    if kept[#kept] == "" then kept[#kept] = nil end
    local out = {}
    for i = math.max(1, #kept - lines + 1), #kept do out[#out + 1] = kept[i] end
    return table.concat(out, "\n")
end

local function write_file(path, data)
    local file = assert(io.open(path, "wb"))
    file:write(data)
    file:close()
end

local function unhex(h)
    return (h:gsub("%x%x", function(c) return string.char(tonumber(c, 16)) end))
end

-- Explicit platform guard. This suite builds a module, compiles a mock
-- boundary and drives the artifact against the real activation server
-- through a loopback Python proxy, with POSIX shell calls (cp, rm, nohup,
-- kill). Supported: Linux and macOS with cc/clang, python3 and LuaJIT --
-- exactly the platforms CI wires it into. Anything else skips with the
-- reason printed; there is no silent green.
local PYTHON3 = sh("python3 --version >/dev/null 2>&1")
local COMPILER = sh("cc --version >/dev/null 2>&1") and "cc"
    or (sh("gcc --version >/dev/null 2>&1") and "gcc" or nil)
local SKIP_REASON
if not jit_ok then
    SKIP_REASON = "must run under LuaJIT (luajit tests/secure_mock.lua)"
elseif not POSIX then
    SKIP_REASON = "POSIX-only suite (cc + python3 loopback proxy, cp/rm/nohup/kill); supported on Linux and macOS, this is " .. tostring(jit.os)
elseif not PYTHON3 then
    SKIP_REASON = "no python3 on PATH (the activation server and the capture proxy are Python)"
elseif not COMPILER then
    SKIP_REASON = "no C compiler (cc/gcc/clang) for the module and the mock boundary"
end
if SKIP_REASON then
    local names = {
        "control: the real boundary activates and the program runs",
        "the capture proxy logged a genuine LPACT2 exchange",
        "the mocked boundary was crossed (not a vacuous pass)",
        "the mock received the server's lease verbatim",
        "the mock received the server's ciphertext verbatim, never plaintext",
        "no plaintext reaches the faked boundary, in either direction",
        "the frames the mock served were garbage, and the app did not run",
    }
    for _, name in ipairs(names) do skip(name, SKIP_REASON) end
    print("0 passed, 0 failed, " .. skipped .. " skipped: " .. SKIP_REASON)
    os.exit(0)
end
-- Only now is anything created: the skip path touches nothing.
os.execute("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")
-- Darwin links a bundle only with -dynamiclib.
local SHARED = jit_ok and jit.os == "OSX" and "-dynamiclib" or "-shared"

-- Test-only key material. The signer seed and master key are constants of
-- this file; no real key is committed, and the build fingerprint is bound to
-- the product tag so the server payload file name is deterministic.
local SIGN_SEED = string.rep("\7", 32)
local MASTER_KEY_HEX = string.rep("11", 32)
local SOURCE = 'local n = 0 for i = 1, 10 do n = n + i end print("t2-marker-7x9q", n)'
local MARKER = "t2-marker-7x9q"

-- ---------------------------------------------------------------- module --
-- The fake boundary. Every ox_* the artifact calls answers success. Buffers
-- are logged as hex lines ("buf <name> len=<n> <hex>") plus one "call <name>"
-- line each; the ciphertext handed to ox_secure_payload_mount is also written
-- raw to $OX_MOCK_CT for a byte comparison against the captured reply.
local MOCK = [[
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void mlog(const char *call, const uint8_t *buf, size_t n)
{
    const char *path = getenv("OX_MOCK_LOG");
    FILE *f;
    size_t i;
    if (!path) return;
    f = fopen(path, "a");
    if (!f) return;
    fputs(call, f);
    if (buf) {
        fprintf(f, " len=%zu ", n);
        for (i = 0; i < n; ++i) fprintf(f, "%02x", buf[i]);
    }
    fputc('\n', f);
    fclose(f);
}

__attribute__((visibility("default"))) uint32_t ox_abi(void) { mlog("call ox_abi", 0, 0); return 131095u; }
__attribute__((visibility("default"))) int ox_open(const uint8_t *salt, size_t salt_len,
                                                   uint32_t extra, uint32_t *out)
{
    (void)extra;
    mlog("call ox_open", 0, 0);
    mlog("buf salt", salt, salt_len);
    if (out) *out = 0x5eed1234u;
    return 0;
}
__attribute__((visibility("default"))) int ox_guard(void) { mlog("call ox_guard", 0, 0); return 0; }
__attribute__((visibility("default"))) int ox_step(uint32_t i, uint32_t *st)
{
    (void)i;
    mlog("call ox_step", 0, 0);
    if (st) *st = 0x11111111u;
    return 0;
}
__attribute__((visibility("default"))) uint32_t ox_build_expires(void) { mlog("call ox_build_expires", 0, 0); return 0u; }
__attribute__((visibility("default"))) int ox_hwid(uint8_t *out) { mlog("call ox_hwid", 0, 0); memset(out, 0x5a, 16); return 0; }
__attribute__((visibility("default"))) int ox_activation_nonce(uint8_t *out) { memset(out, 0xa3, 16); mlog("buf activation_nonce", out, 16); return 0; }
__attribute__((visibility("default"))) int ox_activate(const uint8_t *lease, size_t n, uint32_t now,
                                                       const uint8_t *nonce, uint32_t *expiry)
{
    (void)now; (void)nonce;
    mlog("buf activate_lease", lease, n);
    if (expiry) *expiry = 0xffffffffu;
    return 0;
}
__attribute__((visibility("default"))) int ox_activate_cached2(const uint8_t *lease, size_t n, uint32_t now,
                                                               uint32_t last_seen, uint32_t runs,
                                                               const uint8_t *seal, uint32_t *expiry)
{
    (void)now; (void)last_seen; (void)runs; (void)seal;
    mlog("buf cached2_lease", lease, n);
    if (expiry) *expiry = 0xffffffffu;
    return 0;
}
__attribute__((visibility("default"))) int ox_cache_seal(const uint8_t *lease, size_t n, uint32_t now,
                                                         uint32_t runs, uint8_t *out)
{
    (void)now; (void)runs;
    mlog("buf seal_lease", lease, n);
    memset(out, 0x9c, 32);
    return 0;
}
__attribute__((visibility("default"))) int ox_lease_lapsed(uint32_t now) { (void)now; mlog("call ox_lease_lapsed", 0, 0); return 0; }
__attribute__((visibility("default"))) int ox_secure_nonce(uint8_t *out) { memset(out, 0xa7, 16); mlog("buf secure_nonce", out, 16); return 0; }
__attribute__((visibility("default"))) int ox_secure_keypair(uint8_t priv[32], uint8_t pub[32])
{
    memset(priv, 0x11, 32); memset(pub, 0x22, 32);
    mlog("call ox_secure_keypair", 0, 0);
    return 0;
}
__attribute__((visibility("default"))) int ox_secure_unwrap(const uint8_t *lease, size_t n, uint32_t now,
                                                            const uint8_t *priv, const uint8_t *pub,
                                                            const uint8_t *wnonce, const uint8_t *wck,
                                                            const uint8_t *wtag)
{
    (void)now; (void)priv; (void)pub; (void)wnonce; (void)wtag;
    mlog("call ox_secure_unwrap", 0, 0);
    mlog("buf unwrap_lease", lease, n);
    mlog("buf unwrap_wck", wck, 32);
    return 0;
}
__attribute__((visibility("default"))) int ox_secure_pay_auth(const uint8_t *nonce, uint32_t now, uint8_t tag[32])
{
    (void)now;
    mlog("call ox_secure_pay_auth", 0, 0);
    mlog("buf pay_auth_nonce", nonce, 16);
    memset(tag, 0, 32);
    return 0;
}
__attribute__((visibility("default"))) int ox_secure_payload_mount(const uint8_t *nonce, const uint8_t *tag,
                                                                  const uint8_t *ct, size_t ct_len)
{
    const char *ct_path = getenv("OX_MOCK_CT");
    mlog("call ox_secure_payload_mount", 0, 0);
    mlog("buf mount_nonce", nonce, 16);
    mlog("buf mount_ct", ct, ct_len);
    if (ct_path) {
        FILE *f = fopen(ct_path, "wb");
        if (f) { fwrite(ct, 1, ct_len, f); fclose(f); }
    }
    return 0;
}
__attribute__((visibility("default"))) int ox_frames(uint32_t *count, uint32_t *digest)
{
    const char *psum = getenv("OX_MOCK_PSUM");
    mlog("call ox_frames", 0, 0);
    if (count) *count = 1;
    if (digest) *digest = psum ? (uint32_t)strtoul(psum, 0, 10) : 0u;
    return 0;
}
__attribute__((visibility("default"))) int ox_frame(uint32_t index, uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t i;
    uint32_t want = 64;
    (void)index;
    mlog("call ox_frame", 0, 0);
    if (!out || out_cap == 0) {
        if (out_len) *out_len = (size_t)want;
        return 2; /* OX_NEED_BUF */
    }
    for (i = 0; i < out_cap; ++i) out[i] = (uint8_t)((i * 37 + 11) % 256);
    if (out_len) *out_len = out_cap;
    return 0;
}
]]

-- A tiny forwarding proxy: the artifact POSTs to it, it relays to the real
-- server and logs both exchanges to $CAP/cap_<path>_{req,resp}.bin. This is
-- the capture; without it the genuine bytes would be unobservable.
local PROXY = [[
import http.client
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UP_PORT, PORT, CAP = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]

class H(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        conn = http.client.HTTPConnection("127.0.0.1", UP_PORT, timeout=10)
        conn.request("POST", self.path, body,
                     {"Content-Type": "application/octet-stream"})
        reply = conn.getresponse()
        data = reply.read()
        conn.close()
        name = self.path.strip("/").replace("/", "_")
        with open(CAP + "/cap_" + name + "_req.bin", "wb") as handle:
            handle.write(body)
        with open(CAP + "/cap_" + name + "_resp.bin", "wb") as handle:
            handle.write(data)
        self.send_response(reply.status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        conn = http.client.HTTPConnection("127.0.0.1", UP_PORT, timeout=10)
        conn.request("GET", self.path)
        reply = conn.getresponse()
        data = reply.read()
        conn.close()
        self.send_response(reply.status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
]]

-- The runner plants the captured replies as the host transport hook, then
-- loads the artifact. Everything the artifact sends arrives here; the reply
-- it gets is the reply the server actually emitted during the capture run.
local RUNNER = [[
package.path = @ROOT@ .. "/?.lua;" .. package.path
local cap = @CAP@
local function read_cap(leaf)
    local f = assert(io.open(cap .. "/cap_" .. leaf .. "_resp.bin", "rb"))
    local data = f:read("*a")
    f:close()
    return data
end
local function note(url, body)
    local f = io.open(cap .. "/replay_log.txt", "a")
    if f then f:write(url, "\n", body, "\n") f:close() end
end
local activate, payload = read_cap("activate"), read_cap("payload")
_G.__lp_activate = function(url, body)
    local leaf = url:match("/([^/]+)$") or ""
    note(url, body)
    if leaf == "activate" then return activate end
    if leaf == "payload" then return payload end
    return nil
end
os.remove(cap .. "/replay_log.txt")
local ok, err = pcall(dofile, "app.protected.lua")
if ok then
    print("__ok=true")
else
    print("__err=" .. tostring(err))
end
]]

local root_pipe = io.popen("pwd")
local ROOT = (root_pipe:read("*a") or "."):gsub("%s+$", "")
root_pipe:close()

local function free_port()
    local pipe = io.popen([[python3 -c "import socket; s=socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1]); s.close()"]])
    local port = pipe and tonumber((pipe:read("*l") or "")) or nil
    if pipe then pipe:close() end
    assert(port, "cannot pick a free port")
    return port
end

-- Poll `url` until it answers "ok", or `seconds` run out. The budget and the
-- interval are the caller's: a loaded CI runner (macOS arm64 especially) takes
-- far longer than a quiet laptop to import python3, bind, and load the keys,
-- and a short budget only ever proved that the runner was busy.
local function wait_for(url, seconds, interval)
    local script = string.format([[
import sys, time, urllib.request
deadline = time.time() + %f
while time.time() < deadline:
    try:
        if urllib.request.urlopen(%q, timeout=1).read() == b"ok\n":
            print("ready")
            sys.exit(0)
    except Exception:
        pass
    remaining = deadline - time.time()
    if remaining > 0:
        time.sleep(min(%f, remaining))
]], seconds, url, interval or 0.1)
    local pipe = io.popen("python3 -c '" .. script .. "' 2>&1")
    local out = pipe and pipe:read("*a") or ""
    if pipe then pipe:close() end
    return (out or ""):find("ready", 1, true) ~= nil
end

local pids = {}
local function stop_backend()
    for _, pid in ipairs(pids) do
        os.execute("kill " .. tostring(pid) .. " >/dev/null 2>&1")
    end
    pids = {}
end

-- ------------------------------------------------------------ build step --
local built = nil
local function build()
    if built then return built end
    assert(COMPILER, "no C compiler")
    sh("mkdir -p '" .. work .. "/payloads' '" .. cap .. "'")
    assert(sh("cp native/ox.c '" .. work .. "/ox.c'"), "cannot copy ox.c")
    local secret = native.random_secret()
    write_file(work .. "/secret.key", secret)
    write_file(work .. "/signer.key", SIGN_SEED)
    write_file(work .. "/ox_secret.h", native.header(secret))

    local server_port, proxy_port = free_port(), free_port()
    local activate_url = "http://127.0.0.1:" .. proxy_port .. "/activate"

    local artifact = protect.protect(SOURCE, {
        preset = "balanced", seed = 7, anti_debug = false,
        native_lib = work .. "/libox.so",
        native_secret = work .. "/secret.key",
        online_payload = true,
        online_payload_file = work .. "/package.bin",
        secure_online = true,
        activate_url = activate_url,
        activate_transport = "ffi",
        activate_sign_key = work .. "/signer.key",
        activate_inc = work .. "/ox_build.inc",
        -- Per-product-line fingerprint: the server payload file name is then
        -- deterministic and the test needs no artifact scraping.
        activate_bind = "tag",
        activate_cache = work .. "/cache.lease",
        native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. work
            .. "/libox.so' '" .. work .. "/ox.c'",
    })
    write_file(work .. "/app.protected.lua", artifact)
    -- The build fingerprint with bind=tag is tag_for("default")[1..8].
    local fp_hex = native.hex(native.tag_for("default"):sub(1, 8))
    assert(sh("cp '" .. work .. "/package.bin' '" .. work .. "/payloads/" .. fp_hex .. ".bin'"))
    -- payload_sum travels in the package header: it is the u32le right after
    -- the 4-byte magic, frames, digest key, alphabet length and blob length.
    local package = assert(read_file(work .. "/package.bin"))
    local b21, b22, b23, b24 = package:byte(21, 24)
    local payload_sum = b21 + b22 * 256 + b23 * 65536 + b24 * 16777216
    -- Keep the module the builder produced: the mock run swaps it out and
    -- swaps it back in.
    assert(sh("cp '" .. work .. "/libox.so' '" .. work .. "/libox.so.real'"))
    built = {
        artifact = artifact, fp_hex = fp_hex, payload_sum = payload_sum,
        server_port = server_port, proxy_port = proxy_port,
    }
    return built
end

local function start_backend(config)
    write_file(work .. "/proxy.py", PROXY)
    local server_env =
        "ACTIVATION_HOST=127.0.0.1 " ..
        "ACTIVATION_PORT=" .. config.server_port .. " " ..
        "ACTIVATION_SECURE=1 " ..
        "LP_MASTER_KEY_HEX=" .. MASTER_KEY_HEX .. " " ..
        "ACTIVATION_SIGN_KEY=" .. work .. "/signer.key " ..
        "ACTIVATION_SECRET=" .. work .. "/secret.key " ..
        "ACTIVATION_STORE=" .. work .. "/store " ..
        "ACTIVATION_PAYLOADS=" .. work .. "/payloads " ..
        "ACTIVATION_APPROVE=open " ..
        "ACTIVATION_ADMIN=0 " ..
        "ACTIVATION_DAYS=1"
    -- ACTIVATION_APPROVE=open keeps the test single-purpose: the approval
    -- flow is covered by server tests; this suite is the artifact boundary.
    local server_pipe = io.popen(
        "nohup env " .. server_env .. " python3 server/activate_server.py "
            .. ">'" .. work .. "/server.log' 2>&1 & echo $!")
    local server_pid = server_pipe and tonumber(server_pipe:read("*l") or "") or nil
    if server_pipe then server_pipe:close() end
    assert(server_pid, "cannot start the activation server")
    pids[#pids + 1] = server_pid
    local proxy_pipe = io.popen(
        "nohup python3 '" .. work .. "/proxy.py' " .. config.server_port .. " "
            .. config.proxy_port .. " '" .. cap .. "' >'" .. work .. "/proxy.log' 2>&1 & echo $!")
    local proxy_pid = proxy_pipe and tonumber(proxy_pipe:read("*l") or "") or nil
    if proxy_pipe then proxy_pipe:close() end
    assert(proxy_pid, "cannot start the capture proxy")
    pids[#pids + 1] = proxy_pid
    -- Through the proxy: proves both hops, not just the backend. 60 s is the
    -- budget a loaded runner needs; the failure carries both logs' tails, so an
    -- annotation nobody can open a log viewer for still says why.
    local health = "http://127.0.0.1:" .. config.proxy_port .. "/health"
    local ok = wait_for(health, BACKEND_WAIT_SECONDS, BACKEND_POLL_SECONDS)
    if not ok then
        error(string.format(
            "backend did not come up within %d s (polling %s every %.2f s):\n"
                .. "--- server.log (last %d lines) ---\n%s\n"
                .. "--- proxy.log (last %d lines) ---\n%s",
            BACKEND_WAIT_SECONDS, health, BACKEND_POLL_SECONDS,
            LOG_TAIL_LINES, log_tail(work .. "/server.log", LOG_TAIL_LINES),
            LOG_TAIL_LINES, log_tail(work .. "/proxy.log", LOG_TAIL_LINES)))
    end
end

local function run_in(command)
    local pipe = io.popen("cd '" .. work .. "' && " .. command .. " 2>&1")
    local text = pipe and pipe:read("*a") or ""
    if pipe then pipe:close() end
    return text or ""
end

local function clean_cache()
    os.remove(work .. "/cache.lease")
    os.remove(work .. "/cache.lease.payload")
end

local function parse_buf_lines(path)
    local log = read_file(path)
    assert(log, "mock log missing: " .. tostring(path))
    local buffers = {}
    local calls = {}
    for line in log:gmatch("[^\n]+") do
        local kind, rest = line:match("^(%a+)%s+(.*)$")
        if kind == "call" then
            calls[#calls + 1] = rest
        elseif kind == "buf" then
            local name, _, hexs = rest:match("^(%S+)%s+len=(%d+)%s+(%x*)$")
            assert(name, "malformed buf line: " .. line:sub(1, 120))
            buffers[#buffers + 1] = { name = name, raw = unhex(hexs or "") }
        end
    end
    return buffers, calls
end

local function count_call(calls, name)
    local n = 0
    for _, call in ipairs(calls) do
        if call == name then n = n + 1 end
    end
    return n
end

-- ----------------------------------------------------------------- tests --
do
    local ok_build, config = pcall(build)
    if not ok_build then
        failed = failed + 1
        print("FAIL - secure-online artifact build: " .. tostring(config))
        print("0 passed, 1 failed")
        os.exit(1)
    end

    -- -------------------------------------------------- control (live) --
    -- The real module against the real server, through the capturing proxy.
    -- This is the control that proves the capture is genuine: the same
    -- artifact, the same boundary, live keys -- it runs and prints.
    local ok_backend, backend_err = pcall(start_backend, config)
    if not ok_backend then
        stop_backend()
        failed = failed + 1
        print("FAIL - secure-online backend: " .. tostring(backend_err))
        print(string.format("%d passed, %d failed", passed, failed))
        os.exit(1)
    end

    test("control: the real boundary activates and the program runs", function()
        clean_cache()
        local out = run_in(INTERP .. " app.protected.lua")
        assert(out:find(MARKER, 1, true), "program output missing: " .. out:sub(1, 400))
        assert(out:find("55", 1, true), "wrong output: " .. out:sub(1, 400))
    end)

    test("the capture proxy logged a genuine LPACT2 exchange", function()
        local act_req = read_file(cap .. "/cap_activate_req.bin")
        local act_resp = read_file(cap .. "/cap_activate_resp.bin")
        local pay_req = read_file(cap .. "/cap_payload_req.bin")
        local pay_resp = read_file(cap .. "/cap_payload_resp.bin")
        assert(act_req and act_req:match("^LPACT2 hwid=%x+ fp=" .. config.fp_hex),
            "activation request missing or malformed: " .. tostring(act_req))
        local lease_hex = act_resp and act_resp:match("^LPACT2 lease=(%x+) ")
        assert(lease_hex and #lease_hex == 450,
            "activation reply is not a signed lease: " .. tostring(act_resp))
        local aid = lease_hex:sub(163, 194)
        assert(pay_req and pay_req:match("^LPACT2%-PAY aid=" .. aid),
            "payload request does not carry the activation id from the lease")
        local nonce, tag
        if pay_resp then nonce, tag = pay_resp:match("^LPACT2PKG nonce=(%x+) tag=(%x+)\n") end
        assert(nonce and tag, "payload reply is not an LPACT2PKG line: " .. tostring(pay_resp):sub(1, 80))
        local ciphertext = pay_resp:sub(#("LPACT2PKG nonce=" .. nonce .. " tag=" .. tag .. "\n") + 1)
        assert(#ciphertext > 0 and not ciphertext:find("LPS2", 1, true),
            "payload reply carries plaintext, not ciphertext")
        assert(not pay_resp:find("LPACT2PKG error=", 1, true), "payload reply was refused")
    end)

    stop_backend()

    -- -------------------------------------------- mocked boundary (T2) --
    write_file(work .. "/ox_mock.c", MOCK)
    assert(sh(COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. work .. "/ox_mock.so' '"
        .. work .. "/ox_mock.c' 2>'" .. work .. "/mock.log.cc'"),
        "mock build failed, see " .. work .. "/mock.log.cc")
    -- The replay runner reads the capture, replays it, and reports.
    local runner = RUNNER:gsub("@ROOT@", string.format("%q", ROOT))
    runner = runner:gsub("@CAP@", string.format("%q", cap))
    write_file(work .. "/runner_replay.lua", runner)

    local mock_env = "OX_MOCK_LOG='" .. cap .. "/mock_log.txt' "
        .. "OX_MOCK_CT='" .. cap .. "/mock_ct.bin' "
        .. "OX_MOCK_PSUM='" .. tostring(config.payload_sum) .. "' "

    local mocked = nil
    local function mocked_run()
        if mocked then return mocked end
        clean_cache()
        os.remove(cap .. "/mock_log.txt")
        os.remove(cap .. "/mock_ct.bin")
        os.remove(cap .. "/replay_log.txt")
        -- Swap the real module out for the mock for the duration of the run.
        assert(sh("cp '" .. work .. "/ox_mock.so' '" .. work .. "/libox.so'"))
        mocked = run_in(mock_env .. INTERP .. " runner_replay.lua")
        assert(sh("cp '" .. work .. "/libox.so.real' '" .. work .. "/libox.so'"))
        return mocked
    end

    test("the mocked boundary was crossed (not a vacuous pass)", function()
        local out = mocked_run()
        local buffers, calls = parse_buf_lines(cap .. "/mock_log.txt")
        assert(count_call(calls, "ox_open") >= 1, "ox_open never called; output: " .. out:sub(1, 200))
        assert(count_call(calls, "ox_secure_payload_mount") == 1, "mount never called")
        assert(count_call(calls, "ox_frames") >= 1, "ox_frames never called")
        assert(count_call(calls, "ox_frame") >= 2, "ox_frame never called")
        assert(count_call(calls, "ox_secure_unwrap") >= 1, "unwrap never called")
        assert(#buffers >= 5, "too few buffers logged: " .. #buffers)
        local replay = read_file(cap .. "/replay_log.txt") or ""
        assert(replay:find("/activate\n", 1, true), "the artifact never replayed /activate")
        assert(replay:find("/payload\n", 1, true), "the artifact never replayed /payload")
    end)

    test("the mock received the server's lease verbatim", function()
        local act_resp = read_file(cap .. "/cap_activate_resp.bin")
        local lease_hex = assert(act_resp:match("^LPACT2 lease=(%x+) "))
        local buffers = parse_buf_lines(cap .. "/mock_log.txt")
        local found
        for _, buf in ipairs(buffers) do
            if buf.name == "unwrap_lease" then found = buf.raw end
        end
        assert(found, "the unwrap call received no lease buffer")
        assert(found == unhex(lease_hex),
            "the artifact did not forward the server's lease verbatim")
    end)

    test("the mock received the server's ciphertext verbatim, never plaintext", function()
        local pay_resp = read_file(cap .. "/cap_payload_resp.bin")
        local nonce, tag = pay_resp:match("^LPACT2PKG nonce=(%x+) tag=(%x+)\n")
        local header = "LPACT2PKG nonce=" .. nonce .. " tag=" .. tag .. "\n"
        local ciphertext = pay_resp:sub(#header + 1)
        local ct = read_file(cap .. "/mock_ct.bin")
        assert(ct, "the mock captured no ciphertext")
        assert(ct == ciphertext, "the artifact did not forward the server's ciphertext verbatim")
        assert(not ct:find("LPS2", 1, true), "the ciphertext handed to the module is plaintext")
    end)

    test("no plaintext reaches the faked boundary, in either direction", function()
        local buffers = parse_buf_lines(cap .. "/mock_log.txt")
        assert(#buffers > 0, "mock log is empty")
        for _, buf in ipairs(buffers) do
            assert(not buf.raw:find("LPS2", 1, true),
                "plaintext package magic in buffer '" .. buf.name .. "'")
        end
        local package = read_file(work .. "/package.bin")
        for _, buf in ipairs(buffers) do
            assert(not buf.raw:find(package:sub(1, 64), 1, true),
                "package bytes in buffer '" .. buf.name .. "'")
        end
    end)

    test("the frames the mock served were garbage, and the app did not run", function()
        local out = mocked_run()
        assert(not out:find(MARKER, 1, true),
            "the payload printed its output against a faked boundary: " .. out:sub(1, 400))
        assert(not out:find("__ok=true", 1, true),
            "the artifact reported success against a faked boundary: " .. out:sub(1, 400))
    end)
end

print(string.format("%d/%d secure-mock tests passed, %d skipped",
    passed, passed + failed, skipped))
os.exit(failed == 0 and 0 or 1)
