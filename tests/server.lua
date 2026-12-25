-- tools/server.lua: the activation server front-end (init/doctor/run/status/
-- approve). Runs from a fresh checkout; skips when python3 or curl is absent
-- (the server itself is Python stdlib, the probes are curl).
package.path = "./?.lua;" .. package.path

local native = require("tools.native")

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
local SERVER_LUA = INTERP .. " tools/server.lua"
local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-server"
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

local function write_file(path, data)
    local file = assert(io.open(path, "wb"))
    file:write(data)
    file:close()
end

local function free_port()
    local pipe = io.popen("python3 -c 'import socket; s=socket.socket(); "
        .. "s.bind((\"127.0.0.1\",0)); print(s.getsockname()[1]); s.close()' 2>/dev/null")
    if not pipe then return nil end
    local text = (pipe:read("*a") or ""):gsub("%s", "")
    pipe:close()
    return tonumber(text)
end

-- The server process tree: server.lua execs python3, so the pid to kill is
-- the process GROUP leader. setsid makes the child a group leader; kill the
-- negative pid and the whole tree goes down.
local server_pid = nil
local function start_server(data_dir)
    local log = data_dir .. "/server-test.log"
    sh("setsid " .. SERVER_LUA .. " run --dir " .. data_dir
        .. " >" .. log .. " 2>&1 & echo $! > " .. data_dir .. "/server-test.pid")
    server_pid = tonumber(((read_file(data_dir .. "/server-test.pid") or ""):gsub("%s", "")))
    return server_pid
end

local function stop_server()
    if server_pid then
        sh("kill -TERM -" .. server_pid .. " 2>/dev/null")
        server_pid = nil
    end
    -- setsid may fork, leaving python3 in a group we did not capture; sweep
    -- by name as well (the [.] keeps pkill from matching its own shell).
    sh("pkill -TERM -f 'activate_server[.]py' 2>/dev/null")
    sh("sleep 0.2")
    sh("pkill -KILL -f 'activate_server[.]py' 2>/dev/null")
end

local function wait_health(port, seconds)
    local deadline = os.time() + (seconds or 10)
    while os.time() < deadline do
        if sh("curl -fsS -m 2 http://127.0.0.1:" .. port
            .. "/health >/dev/null 2>&1") then
            return true
        end
        sh("sleep 0.1")
    end
    return false
end

local function post_activate(port, request_line)
    local req_path = DIR .. "/request.txt"
    write_file(req_path, request_line)
    local pipe = io.popen("curl -s -X POST --data-binary @" .. req_path
        .. " http://127.0.0.1:" .. port .. "/activate")
    local text = pipe and (pipe:read("*a") or "") or ""
    if pipe then pipe:close() end
    return text
end

local function request_line(hwid_byte, nonce_byte)
    return native.activation_request{
        hwid = string.rep(string.char(hwid_byte), 16),
        fingerprint = string.rep("\x22", 8),
        nonce = string.rep(string.char(nonce_byte), 8),
        tag = string.rep("\x44", 8),
        now = os.time(),
    }
end

-- The lease layout (docs/activation.md): expires is the little-endian
-- uint32 at bytes 5..8, i.e. hex characters 9..16 of the lease.
local function lease_expiry(lease_hex)
    local value = 0
    for i = 0, 3 do
        value = value + tonumber(lease_hex:sub(9 + 2 * i, 10 + 2 * i), 16) * 256 ^ i
    end
    return value
end

local have_python = sh("python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' 2>/dev/null")
local have_curl = sh("curl --version >/dev/null 2>&1")

test("init creates keys and a config the server can run from", function()
    local data = DIR .. "/basic"
    local port, admin_port = free_port(), free_port()
    assert(port and admin_port, "no free port found")
    local out = capture(SERVER_LUA .. " init --dir " .. data
        .. " --port " .. port .. " --admin-port " .. admin_port)
    local secret = assert(read_file(data .. "/secret.key"), "no secret.key:\n" .. out)
    assert(#secret == 32, "secret.key is " .. #secret .. " bytes, want 32")
    local signer = assert(read_file(data .. "/signer.key"), "no signer.key")
    assert(signer:match("^%x+64?$") or signer:match("^%x+\n?$"),
        "signer.key is not a 64-hex seed")
    local config = assert(read_file(data .. "/config.env"), "no config.env")
    assert(config:find("ACTIVATION_SECRET=secret.key", 1, true), "config misses the secret")
    assert(config:find("ACTIVATION_SIGN_KEY=signer.key", 1, true), "config misses the signer")
    assert(config:find("ACTIVATION_PORT=" .. port, 1, true), "config misses the port")
    assert(config:find("ACTIVATION_ADMIN_TOKEN=", 1, true), "config misses the admin token")
    assert(config:find("ACTIVATION_PAYLOADS=payloads", 1, true), "config misses the payloads dir")
    assert(read_file(data .. "/revoked.txt") ~= nil, "no revoked.txt")
    assert(out:find("signer.key", 1, true) and out:find("doctor", 1, true),
        "the summary does not point at the next command:\n" .. out)
end)

test("init refuses to overwrite a live directory without --force", function()
    local data = DIR .. "/basic"
    local first = read_file(data .. "/signer.key")
    assert(not sh(SERVER_LUA .. " init --dir " .. data .. " >/dev/null 2>&1"),
        "second init without --force succeeded")
    assert(read_file(data .. "/signer.key") == first, "the signer key was overwritten")
    assert(sh(SERVER_LUA .. " init --dir " .. data .. " --force >/dev/null 2>&1"),
        "init --force failed")
end)

test("doctor passes a fresh init and names the fix for a broken one", function()
    local data = DIR .. "/basic"
    local out = capture(SERVER_LUA .. " doctor --dir " .. data)
    assert(out:find("%[ok%]", 1, false) or out:find("[ok]", 1, true),
        "doctor reported no ok checks:\n" .. out)
    assert(out:find("python3", 1, true), "doctor did not check python3:\n" .. out)
    assert(sh(SERVER_LUA .. " doctor --dir " .. data .. " >/dev/null 2>&1"),
        "doctor exit code is not 0 on a healthy setup:\n" .. out)

    os.remove(data .. "/secret.key")
    local broken = capture(SERVER_LUA .. " doctor --dir " .. data)
    assert(not sh(SERVER_LUA .. " doctor --dir " .. data .. " >/dev/null 2>&1"),
        "doctor exit code is 0 with the secret missing")
    assert(broken:find("[FAIL]", 1, true) and broken:find("init", 1, true),
        "doctor does not name the fix:\n" .. broken)
end)

if not have_python or not have_curl then
    skip("run issues a signed lease end to end", "needs python3 >= 3.10 and curl")
    skip("approve mode: pending, approve, lease", "needs python3 >= 3.10 and curl")
    skip("the revoke file pulls a build without a restart", "needs python3 >= 3.10 and curl")
else
    test("run issues a signed lease end to end", function()
        local data = DIR .. "/live"
        local port, admin_port = free_port(), free_port()
        assert(port and admin_port, "no free port found")
        -- --open on purpose: this test drives the lease plumbing, and the
        -- default init now queues new machines for approval instead of
        -- leasing them on request (the approval flow has its own test).
        assert(sh(SERVER_LUA .. " init --dir " .. data
            .. " --open"
            .. " --port " .. port .. " --admin-port " .. admin_port
            .. " >/dev/null 2>&1"), "init --open failed")
        local ok, err = pcall(function()
            assert(start_server(data), "server did not start")
            assert(wait_health(port), "server never answered /health; log:\n"
                .. (read_file(data .. "/server-test.log") or "?"))
            local reply = post_activate(port, request_line(0x11, 0x33))
            assert(reply:find("^LPACT1 lease=%x+"), "no lease in reply: " .. reply)
            local lease_hex = reply:match("lease=(%x+)")
            assert(#lease_hex == 280,
                "signed lease is " .. #lease_hex .. " hex, want 280 (76 B lease + 64 B signature)")
            assert(sh(SERVER_LUA .. " status --dir " .. data .. " >/dev/null 2>&1"),
                "status failed against the running server")
            local status = capture(SERVER_LUA .. " status --dir " .. data)
            assert(status:find("machines: 1", 1, true),
                "admin status does not see the machine:\n" .. status)
        end)
        stop_server()
        if not ok then error(err, 0) end
    end)

    test("approve mode: pending, approve, lease", function()
        local data = DIR .. "/approve"
        local port, admin_port = free_port(), free_port()
        assert(port and admin_port, "no free port found")
        -- Lease length 30 days on purpose: the subscription below is 1 day,
        -- so a lease that ends within a day can only come from the cap.
        assert(sh(SERVER_LUA .. " init --dir " .. data .. " --approve"
            .. " --days 30"
            .. " --port " .. port .. " --admin-port " .. admin_port
            .. " >/dev/null 2>&1"), "init --approve failed")
        local ok, err = pcall(function()
            assert(start_server(data), "server did not start")
            assert(wait_health(port), "server never answered /health")
            local pending = post_activate(port, request_line(0x22, 0x44))
            assert(pending:find("error=pending", 1, true),
                "new machine was not left pending: " .. pending)
            local hwid_hex = string.rep("22", 16)
            -- A subscription length that is not a positive number of days
            -- is refused before anything is granted.
            assert(not sh(SERVER_LUA .. " approve --dir " .. data
                .. " --hwid " .. hwid_hex .. " --days 0 >/dev/null 2>&1"),
                "approve --days 0 was accepted")
            local before = os.time()
            local granted = capture(SERVER_LUA .. " approve --dir " .. data
                .. " --hwid " .. hwid_hex .. " --days 1")
            assert(granted:find('"days": 1', 1, true)
                and granted:find('"expires": %d+', 1, false),
                "approve --days 1 did not answer with the grant end:\n"
                .. granted)
            local reply = post_activate(port, request_line(0x22, 0x55))
            assert(reply:find("^LPACT1 lease="),
                "approved machine still gets no lease: " .. reply)
            local lease_hex = reply:match("lease=(%x+)")
            local ends = lease_expiry(lease_hex)
            assert(ends >= before + 86400 - 60 and ends <= before + 86400 + 60,
                "lease is not capped at the 1-day subscription: ends "
                .. ends .. ", approved at " .. before)
            -- Status names the subscription, so the renewal queue is visible
            -- without reading store.json.
            local status = capture(SERVER_LUA .. " status --dir " .. data)
            assert(status:find("subscription: " .. hwid_hex, 1, true),
                "status does not list the subscription:\n" .. status)
        end)
        stop_server()
        if not ok then error(err, 0) end
    end)

    test("the revoke file pulls a build without a restart", function()
        local data = DIR .. "/revoke"
        local port, admin_port = free_port(), free_port()
        assert(port and admin_port, "no free port found")
        -- --open on purpose (see above): the machine must lease before the
        -- fingerprint lands in revoked.txt.
        assert(sh(SERVER_LUA .. " init --dir " .. data
            .. " --open"
            .. " --port " .. port .. " --admin-port " .. admin_port
            .. " >/dev/null 2>&1"), "init --open failed")
        local ok, err = pcall(function()
            assert(start_server(data), "server did not start")
            assert(wait_health(port), "server never answered /health")
            local fp_hex = string.rep("22", 8)
            local before = post_activate(port, request_line(0x33, 0x66))
            assert(before:find("^LPACT1 lease="), "no lease before revoke: " .. before)
            write_file(data .. "/revoked.txt", fp_hex .. "\n")
            local refused = false
            for _ = 1, 30 do
                local reply = post_activate(port, request_line(0x33, os.time() % 250 + 1))
                if reply:find("error=revoked", 1, true) then refused = true break end
                sh("sleep 0.2")
            end
            assert(refused, "the build kept activating after its fingerprint "
                .. "landed in revoked.txt")
        end)
        stop_server()
        if not ok then error(err, 0) end
end)
end

stop_server()
print(string.format("%d/%d server tests passed, %d skipped",
    passed, passed + failed, skipped))
os.exit(failed == 0 and 0 or 1)
