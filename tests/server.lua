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

test("init leaves config.env 0600 and server-data 0700", function()
    -- The admin token lives in config.env, so it is a secret like the keys:
    -- 0600 on the file and 0700 on the directory that holds it. Windows has
    -- no chmod (init is best effort there), so this is a POSIX assertion.
    if package.config:sub(1, 1) == "\\" then
        skip("init leaves config.env 0600 and server-data 0700", "no chmod on Windows")
        return
    end
    local data = DIR .. "/basic"
    local function mode_of(path)
        -- %a: the permission bits as octal, e.g. 600 / 700.
        local out = capture("test -e " .. string.format("%q", path)
            .. " && stat -c '%a' " .. string.format("%q", path) .. " 2>/dev/null")
        return (out or ""):match("(%d+)")
    end
    local dir_mode = mode_of(data)
    local config_mode = mode_of(data .. "/config.env")
    assert(dir_mode, "stat found neither " .. data)
    assert(config_mode, "stat found no config.env")
    assert(dir_mode == "700", "server-data is " .. dir_mode .. ", want 700")
    assert(config_mode == "600", "config.env is " .. config_mode .. ", want 600")
    -- The keys were already 0600 before this change: keep them pinned too, so
    -- a later refactor that drops chmod600 cannot pass by fixing the new one.
    for _, name in ipairs({ "secret.key", "signer.key", "master.key" }) do
        local mode = mode_of(data .. "/" .. name)
        assert(mode == "600", name .. " is " .. tostring(mode) .. ", want 600")
    end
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

-- ------------------------------------------------------------ pdb upload --
-- The upload half of docs/pdb.md §6: `activate.lua admin pdb-post`, and the
-- two build paths that call it (`tools/protect.sh` with LP_PDB, and through it
-- the manager). curl is stubbed, so the assertions are on the request itself --
-- path, bearer header, bytes, and whether one was made at all -- instead of on
-- a server's answer; the builder is stubbed for the protect.sh tests, which is
-- the point: what is under test is the upload, not the build.
local REPO_ROOT = (function()
    local pipe = io.popen("pwd")
    local text = pipe:read("*a")
    pipe:close()
    return (text:gsub("%s+$", ""))
end)()

-- The real interpreter, by absolute path: the protect.sh harness puts a
-- stand-in `luajit` first on PATH, and `arg[-1]` is often the bare name, which
-- that stand-in would then find and call itself.
local REAL_LUAJIT = (function()
    local pipe = io.popen("command -v '" .. INTERP .. "' 2>/dev/null")
    local text = pipe and (pipe:read("*a") or "") or ""
    if pipe then pipe:close() end
    text = text:gsub("%s+$", "")
    return text ~= "" and text or INTERP
end)()

local function pdb_map(fp)
    return table.concat({
        '{"version": 1, "fp": "' .. fp .. '", "source_mark": "9a71f0c3",',
        ' "protos": {"12": {"name": "load_config",',
        ' "defined": {"file": "src/app.lua", "line": 34}}}}', "\n",
    })
end

-- (exit ok, output) for one shell command.
local function capture_status(command)
    local out = DIR .. "/capture.out"
    local code = os.execute(command .. " >'" .. out .. "' 2>&1")
    return (code == 0 or code == true), (read_file(out) or "")
end

-- A curl that never leaves the machine: it records its arguments and the file
-- it was told to send, then answers the way the admin API answers an upload.
local function stub_curl(bin, log)
    sh("mkdir -p '" .. bin .. "'")
    write_file(bin .. "/curl", table.concat({
        "#!/bin/sh\n",
        "printf '%s\\n' \"$*\" >> '" .. log .. "/argv'\n",
        "for a in \"$@\"; do case \"$a\" in @*) body=\"${a#@}\" ;; esac; done\n",
        "[ -n \"$body\" ] && cp \"$body\" '" .. log .. "/body'\n",
        "printf '{\"fp\": \"x\", \"bytes\": 42, \"created\": true, \"stored\": \"x.json\"}\\n'\n",
    }))
    sh("chmod +x '" .. bin .. "/curl'")
end

local PDB_DIR = DIR .. "/pdb"
sh("mkdir -p '" .. PDB_DIR .. "'")
local SYSTEM_PATH = os.getenv("PATH") or "/usr/bin:/bin"

test("pdb-post posts the map to /admin/pdb/<fp> with the bearer header", function()
    local bin, log = PDB_DIR .. "/post-bin", PDB_DIR .. "/post-log"
    sh("mkdir -p '" .. log .. "'")
    stub_curl(bin, log)
    local map = PDB_DIR .. "/good.pdb.json"
    write_file(map, pdb_map("1f3a9c2b0c41"))
    local cmd = "PATH='" .. bin .. ":" .. SYSTEM_PATH .. "' ACTIVATION_ADMIN_TOKEN=tok "
        .. "'" .. INTERP .. "' tools/activate.lua admin --url http://127.0.0.1:65530 "
        .. "pdb-post --file '" .. map .. "'"
    local ok, out = capture_status(cmd)
    local argv = read_file(log .. "/argv") or ""
    assert(ok, "pdb-post failed:\n" .. out)
    assert(argv:find("-X POST", 1, true),
        "the upload was not a POST: " .. argv)
    assert(argv:find("Authorization: Bearer tok", 1, true),
        "the upload carried no bearer token: " .. argv)
    -- The path's fp is the file's fp, by construction: pdb-post reads it.
    assert(argv:find("http://127.0.0.1:65530/admin/pdb/1f3a9c2b0c41", 1, true),
        "the upload did not reach /admin/pdb/<the map's fp>: " .. argv)
    assert(read_file(log .. "/body") == pdb_map("1f3a9c2b0c41"),
        "the uploaded bytes are not the map's bytes")
    assert(out:find("uploaded: 42 bytes", 1, true), "no upload summary:\n" .. out)
end)

test("pdb-post refuses a bad fp locally, before anything is sent", function()
    local bin, log = PDB_DIR .. "/refuse-bin", PDB_DIR .. "/refuse-log"
    sh("mkdir -p '" .. log .. "'")
    stub_curl(bin, log)
    local cases = {
        { body = '{"version": 1, "fp": "../../etc/passwd"}', want = "12 lowercase hex" },
        { body = '{"version": 1, "fp": "41EA8B4598B9"}',     want = "12 lowercase hex" },
        { body = '{"version": 1, "fp": "1f3a9c2b0c4"}',      want = "12 lowercase hex" },
        { body = 'not a map at all',                         want = "not a pdb map" },
    }
    for index, case in ipairs(cases) do
        local map = PDB_DIR .. "/bad" .. index .. ".pdb.json"
        write_file(map, case.body)
        local cmd = "PATH='" .. bin .. ":" .. SYSTEM_PATH .. "' ACTIVATION_ADMIN_TOKEN=tok "
            .. "'" .. INTERP .. "' tools/activate.lua admin --url http://127.0.0.1:65530 "
            .. "pdb-post --file '" .. map .. "'"
        local ok, out = capture_status(cmd)
        assert(not ok, "a bad map was accepted: " .. case.body)
        assert(out:find(case.want, 1, true),
            "the refusal does not say why: " .. out)
    end
    -- Nothing reached curl: no request left the machine for any of them.
    assert(read_file(log .. "/argv") == nil,
        "a refused map was still sent: " .. (read_file(log .. "/argv") or ""))
end)

-- The protect.sh half: a stand-in luajit answers the build (an artifact, and a
-- map when the builder was asked for one) and hands the upload to the real
-- activate.lua; make/cc are stand-ins because the module is not what this test
-- builds. curl is a stub for the success case, the real one for a dead port.
local function pdb_repo(name)
    local repo = PDB_DIR .. "/" .. name
    sh("rm -rf '" .. repo .. "' && mkdir -p '" .. repo .. "/tools' '" .. repo .. "/native' "
        .. "'" .. repo .. "/server-data' '" .. repo .. "/dist' '" .. repo .. "/bin' "
        .. "'" .. repo .. "/curlbin' '" .. repo .. "/log'")
    sh("cp tools/protect.sh '" .. repo .. "/tools/'")
    write_file(repo .. "/tools/luaprotect.lua", "-- stand-in: the fake luajit answers the build\n")
    write_file(repo .. "/native/ox.c", "/* stand-in */\n")
    local secret = string.rep("\x5a", 32)
    write_file(repo .. "/native/secret.key", secret)
    write_file(repo .. "/server-data/secret.key", secret)
    write_file(repo .. "/app.lua", "return 1\n")
    write_file(repo .. "/log/map", pdb_map("0badc0ffee42"))
    write_file(repo .. "/bin/luajit", table.concat({
        "#!/bin/sh\n",
        "echo \"$*\" >> '" .. repo .. "/log/build-argv'\n",
        "case \"$1\" in\n",
        "  tools/luaprotect.lua)\n",
        "    out=\"\"; pdb=0\n",
        "    while [ $# -gt 0 ]; do\n",
        "      case \"$1\" in -o) shift; out=\"$1\" ;; --pdb) pdb=1 ;; esac\n",
        "      shift\n",
        "    done\n",
        "    printf 'artifact\\n' > \"$out\"\n",
        "    if [ \"$pdb\" = 1 ]; then cp '" .. repo .. "/log/map' \"$out.pdb.json\"; fi\n",
        "    exit 0 ;;\n",
        "  tools/activate.lua) shift; exec env LUA_PATH='" .. REPO_ROOT .. "/?.lua;;' \\\n",
        "      \"$REAL_LUAJIT\" '" .. REPO_ROOT .. "/tools/activate.lua' \"$@\" ;;\n",
        "  *) exit 0 ;;\n",
        "esac\n",
    }))
    sh("chmod +x '" .. repo .. "/bin/luajit'")
    -- make and cc: the module rebuild is not what this test builds.
    write_file(repo .. "/bin/make", "#!/bin/sh\nexit 0\n")
    write_file(repo .. "/bin/cc", "#!/bin/sh\nexit 0\n")
    sh("chmod +x '" .. repo .. "/bin/make' '" .. repo .. "/bin/cc'")
    stub_curl(repo .. "/curlbin", repo .. "/log")
    return repo
end

local function run_protect(repo, envline, with_stub_curl)
    local path = (with_stub_curl and (repo .. "/curlbin:") or "") .. repo .. "/bin:" .. SYSTEM_PATH
    local cmd = "PATH='" .. path .. "' REAL_LUAJIT='" .. REAL_LUAJIT .. "' LP_LUAJIT='"
        .. repo .. "/bin/luajit' LP_INPUT=app.lua LP_OUTPUT=dist/app.lua LP_EMBED=1 "
        .. "LP_YES=1 LP_PRESET=max LP_URL=https://lic.example.com/activate "
        .. "LP_SERVER_DATA=server-data " .. envline .. " sh tools/protect.sh"
    return capture_status("cd '" .. repo .. "' && " .. cmd)
end

if not jit or jit.os == "Windows" then
    skip("protect.sh uploads the map it built (LP_PDB=1)", "needs a POSIX shell")
    skip("protect.sh warns loudly when the upload fails", "needs a POSIX shell")
    skip("protect.sh without LP_PDB builds no map and sends nothing", "needs a POSIX shell")
else
    test("protect.sh uploads the map it built (LP_PDB=1)", function()
        local repo = pdb_repo("upload")
        local ok, out = run_protect(repo,
            "LP_PDB=1 ACTIVATION_ADMIN_TOKEN=tok LP_ADMIN_URL=http://127.0.0.1:65530", true)
        assert(ok, "the LP_PDB build failed:\n" .. out)
        assert(read_file(repo .. "/dist/app.lua") == "artifact\n", "no artifact was built")
        assert(read_file(repo .. "/dist/app.lua.pdb.json") == pdb_map("0badc0ffee42"),
            "the map the build wrote is gone")
        assert((read_file(repo .. "/log/build-argv") or ""):find("--pdb", 1, true),
            "the build was not asked for a map: " .. (read_file(repo .. "/log/build-argv") or ""))
        local argv = read_file(repo .. "/log/argv") or ""
        assert(argv:find("/admin/pdb/0badc0ffee42", 1, true),
            "the map was not posted to its own fp: " .. argv)
        assert(argv:find("Authorization: Bearer tok", 1, true),
            "the upload carried no bearer token: " .. argv)
        assert(read_file(repo .. "/log/body") == pdb_map("0badc0ffee42"),
            "the uploaded bytes are not the map's bytes")
        assert(out:find("debug map: uploaded to http://127.0.0.1:65530", 1, true),
            "the summary does not report the upload:\n" .. out)
    end)

    test("protect.sh warns loudly when the upload fails, and still ships", function()
        local repo = pdb_repo("deadport")
        -- Port 1 is refused; the real curl answers what an operator would see
        -- with the server down. The build must still be the deliverable.
        local ok, out = run_protect(repo,
            "LP_PDB=1 ACTIVATION_ADMIN_TOKEN=tok LP_ADMIN_URL=http://127.0.0.1:1", false)
        assert(ok, "a failed upload failed the build (exit was not 0):\n" .. out)
        assert(read_file(repo .. "/dist/app.lua") == "artifact\n",
            "the artifact went missing because the upload failed")
        assert(read_file(repo .. "/dist/app.lua.pdb.json") == pdb_map("0badc0ffee42"),
            "the map was deleted after the failed upload")
        assert(out:find("WARNING: the debug map upload failed", 1, true),
            "no warning about the failed upload:\n" .. out)
        assert(out:find("debug map: UPLOAD FAILED", 1, true),
            "the summary does not say the upload failed:\n" .. out)
    end)

    test("protect.sh without LP_PDB builds no map and sends nothing", function()
        local repo = pdb_repo("off")
        local ok, out = run_protect(repo, "", true)
        assert(ok, "the plain build failed:\n" .. out)
        assert(read_file(repo .. "/dist/app.lua") == "artifact\n", "no artifact was built")
        assert(read_file(repo .. "/dist/app.lua.pdb.json") == nil,
            "a map was written without LP_PDB")
        assert(not ((read_file(repo .. "/log/build-argv") or ""):find("--pdb", 1, true)),
            "the build was asked for a map without LP_PDB")
        assert(read_file(repo .. "/log/argv") == nil,
            "something was uploaded without LP_PDB: " .. (read_file(repo .. "/log/argv") or ""))
        assert(not out:find("debug map", 1, true),
            "the summary mentions a debug map nobody asked for:\n" .. out)
    end)
end

stop_server()
print(string.format("%d/%d server tests passed, %d skipped",
    passed, passed + failed, skipped))
os.exit(failed == 0 and 0 or 1)
