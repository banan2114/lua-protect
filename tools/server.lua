#!/usr/bin/env luajit
-- Activation server front-end: one config file, five commands.
--
-- The server itself is server/activate_server.py (Python 3.10+ stdlib only,
-- tested in server/test_activate_server.py). Configuring it used to mean
-- assembling a handful of ACTIVATION_* environment variables by hand, copying
-- the module secret to the right place and generating a signer key -- spread
-- over three documents, which is exactly where setups went to die. This tool
-- is the whole setup in one place:
--
--   luajit tools/server.lua init       create server-data/ (keys + config.env)
--   luajit tools/server.lua doctor     check everything, say what to fix
--   luajit tools/server.lua run        start the server from config.env
--   luajit tools/server.lua status     is it up, what does the admin API say
--   luajit tools/server.lua approve --hwid HEX    (deny/revoke/unrevoke too)
--
-- config.env is plain KEY=VALUE, one per line, '#' comments. Relative paths
-- resolve against the config file's own directory, so the directory can be
-- moved (or copied to the server) as a whole. The quickstart with the build
-- command to pair with it is in docs/server.md; the deep reference stays in
-- server/README.md.

local script_source = debug.getinfo(1, "S").source:gsub("^@", "")
local ROOT = script_source:match("^(.*)/tools/server%.lua$") or "."
package.path = ROOT .. "/?.lua;" .. package.path

local INTERP = (arg and arg[-1]) or "luajit"

local native = require("tools.native")
local chacha = require("tools.chacha")

local function die(message)
    io.stderr:write("server: " .. tostring(message) .. "\n")
    os.exit(2)
end

local function usage()
    io.write([[
usage: luajit tools/server.lua <command> [options]

  init              create the data directory: secret.key, signer.key,
                    config.env, revoked.txt -- everything the server needs
                    --dir PATH       where (default server-data)
                    --secret PATH    module secret to copy in (default:
                    native/secret.key if it exists, else a fresh secret --
                    builds must use this same secret, see the summary)
                    --port N         public port (default 8080)
                    --admin-port N   admin port, loopback (default 8081)
                    --days N         lease length in days (default 1)
                    --open           machines activate on their own (quota and
                    deny list still apply). The default is approve: every NEW
                    machine waits for your `approve` below
                    --approve        accepted for older scripts; it is the default
                    --no-secure      do not create the secure-mode key and leave
                    ACTIVATION_SECURE unset (bearer-lease protocol only; the
                    default creates master.key and turns secure mode on)
                    --force          rewrite an existing directory

  doctor            check config, keys, python3 and ports; print the fix
                    for whatever is wrong. Exit 1 if anything fails
                    --config PATH | --dir PATH   (default server-data)

  run               start server/activate_server.py with config.env
                    (foreground; Ctrl-C stops it)

  status            GET /health and ask the admin API for a summary

  approve           let a waiting machine activate (--hwid HEX)
                    --days N       subscription: the grant (and every lease)
                    runs out N days from now; approve again to renew.
                    Without --days the machine is in for good.
  deny              refuse a machine for good      (--hwid HEX)
  revoke            pull every lease of a build    (--fp HEX)
  unrevoke          hand a revoked build its leases back (--fp HEX)

The full walkthrough (including the matching build command) is
docs/server.md. Reference for every knob: server/README.md.
]])
end

-- ---------------------------------------------------------------- utilities

local function shell_quote(text)
    return "'" .. tostring(text):gsub("'", "'\\''") .. "'"
end

local function sh_ok(command)
    local ok = os.execute(command)
    return ok == 0 or ok == true
end

local function read_all(path)
    local file = io.open(path, "rb")
    if not file then return nil end
    local data = file:read("*a")
    file:close()
    return data
end

local function write_all(path, data, fail_if_exists)
    if fail_if_exists and read_all(path) ~= nil then
        return nil, path .. " already exists (pass --force to rewrite it)"
    end
    local file, err = io.open(path, "wb")
    if not file then return nil, tostring(err) end
    file:write(data)
    file:close()
    return true
end

local function file_exists(path)
    local file = io.open(path, "rb")
    if file then file:close() return true end
    return false
end

local function chmod600(path)
    -- Best effort: the keys are the whole game, and on Unix a 0644 secret is
    -- a secret in name only. Windows has no chmod; ACLs are the operator's.
    sh_ok("chmod 600 " .. shell_quote(path) .. " 2>/dev/null")
end

local function chmod700(path)
    -- The directory is the other half of the secret: a 0755 server-data/ lets
    -- any local user list it and read whatever inside is not itself 0600
    -- (config.env carries ACTIVATION_ADMIN_TOKEN, so it is). Best effort for
    -- the same reason as chmod600: Windows has no chmod.
    sh_ok("chmod 700 " .. shell_quote(path) .. " 2>/dev/null")
end

local function mkdir_p(path)
    return sh_ok("mkdir -p " .. shell_quote(path))
end

local function dir_of(path)
    return path:match("^(.*)/[^/]+$") or "."
end

local function read_config(path)
    local text = read_all(path)
    if text == nil then return nil, "cannot read " .. path end
    local cfg = {}
    for line in (text .. "\n"):gmatch("(.-)\n") do
        local key, value = line:match("^%s*([%w_]+)%s*=%s*(.-)%s*$")
        if key then
            value = value:gsub("^'(.*)'$", "%1"):gsub('^"(.*)"$', "%1")
            cfg[key] = value
        end
    end
    return cfg
end

-- A config value that is a path: relative ones resolve against the config
-- file's directory, so server-data/ can be moved as a whole.
local function resolve_path(cfg_dir, value)
    if value == nil or value == "" then return value end
    if value:sub(1, 1) == "/" or value:match("^%a:") then return value end
    return cfg_dir .. "/" .. value
end

local function flag_value(argv, name)
    for i = 1, #argv - 1 do
        if argv[i] == name then return argv[i + 1] end
    end
    return nil
end

local function has_flag(argv, name)
    for i = 1, #argv do if argv[i] == name then return true end end
    return false
end

local function find_config(argv)
    local explicit = flag_value(argv, "--config")
    if explicit then return explicit end
    local dir = flag_value(argv, "--dir") or "server-data"
    return dir .. "/config.env"
end

local function load_config_or_die(argv)
    local path = find_config(argv)
    local cfg, err = read_config(path)
    if not cfg then
        die(err .. "\nrun `luajit tools/server.lua init` first "
            .. "(it creates " .. path .. " with keys and sane defaults)")
    end
    return path, cfg
end

local function server_script()
    return ROOT .. "/server/activate_server.py"
end

local function python_version()
    local pipe = io.popen("python3 --version 2>&1")
    if not pipe then return nil end
    local text = pipe:read("*a") or ""
    pipe:close()
    local major, minor = text:match("Python (%d+)%.(%d+)")
    if not major then return nil end
    return tonumber(major), tonumber(minor), text:match("Python [%s%S-\n]*"):gsub("%s+", " ")
end

-- Try to bind host:port for a moment. Answers "free", "busy" or "unknown"
-- (no python3 to ask). Used by doctor only; run() lets the server complain.
local function port_state(host, port)
    local code = "import socket,sys;"
        .. "s=socket.socket();"
        .. "s.bind((sys.argv[1],int(sys.argv[2])));s.close()"
    local command = "python3 -c " .. shell_quote(code) .. " "
        .. shell_quote(host) .. " " .. shell_quote(port) .. " 2>/dev/null"
    if sh_ok(command) then return "free" end
    -- Distinguish "no python3" from "busy": ask python3 to exist.
    if python_version() == nil then return "unknown" end
    return "busy"
end

local function curl_health(host, port)
    if host == "0.0.0.0" or host == "::" or host == "" then host = "127.0.0.1" end
    local pipe = io.popen("curl -fsS -m 3 http://"
        .. shell_quote(host .. ":" .. port .. "/health") .. " 2>/dev/null")
    if not pipe then return nil end
    local text = pipe:read("*a") or ""
    local ok = pipe:close()
    if (ok == 0 or ok == true) and text:find("ok", 1, true) then return text end
    return nil
end

local function admin_command(cfg, cfg_dir, sub, extra)
    local port = cfg.ACTIVATION_ADMIN_PORT or "8081"
    local token = cfg.ACTIVATION_ADMIN_TOKEN or ""
    if token == "" then
        die("no ACTIVATION_ADMIN_TOKEN in the config; the admin API is off "
            .. "(set ACTIVATION_ADMIN=1 and a token >= 16 chars, or use "
            .. "`server.lua init` which writes both)")
    end
    return shell_quote(INTERP) .. " " .. shell_quote(ROOT .. "/tools/activate.lua")
        .. " admin " .. sub
        .. " --url " .. shell_quote("http://127.0.0.1:" .. port)
        .. " --token " .. shell_quote(token)
        .. (extra or "")
end

-- ------------------------------------------------------------------- init

local function cmd_init(argv)
    local dir = flag_value(argv, "--dir") or "server-data"
    local config_path = dir .. "/config.env"
    local force = has_flag(argv, "--force")
    if read_all(config_path) ~= nil and not force then
        die(config_path .. " already exists; refusing to overwrite keys a "
            .. "running server may be using (pass --force to rewrite)")
    end
    if not mkdir_p(dir) then die("cannot create directory " .. dir) end
    chmod700(dir)

    -- The module secret: the server can only mint leases for modules built
    -- with the same secret, so take the repo's native/secret.key when there
    -- is one (that is what an existing build used), else mint a fresh one
    -- and say loudly that builds now have to use it.
    local secret_path = dir .. "/secret.key"
    local secret, secret_note
    local wanted = flag_value(argv, "--secret")
    if wanted then
        local got, err = native.read_secret(wanted)
        if not got then die("cannot read --secret " .. wanted .. ": " .. tostring(err)) end
        secret, secret_note = got, "copied from " .. wanted
    elseif file_exists("native/secret.key") then
        local got = native.read_secret("native/secret.key")
        secret, secret_note = got, "copied from native/secret.key "
            .. "(the secret your existing builds were made with)"
    elseif file_exists(ROOT .. "/native/secret.key") then
        local got = native.read_secret(ROOT .. "/native/secret.key")
        secret, secret_note = got, "copied from " .. ROOT .. "/native/secret.key"
    else
        secret = native.random_secret()
        secret_note = "freshly generated -- BUILDS MUST USE THIS SECRET "
            .. "(--native-secret " .. secret_path .. "), or every lease fails"
    end
    local ok, err = write_all(secret_path, secret, not force)
    if not ok then die(err) end
    chmod600(secret_path)

    -- Secure mode (LPACT2) is on by default: the server gets a master key
    -- of its own (0600, like every other key here) and the config points at
    -- it. The bearer-lease protocol (ACTIVATION_*) behaves exactly as before,
    -- so a plain lease-only deployment loses nothing; secure-mode artifacts
    -- need this file to exist. --no-secure opts out for deployments that
    -- never speak the secure protocol.
    local secure_on = not has_flag(argv, "--no-secure")
    local master_path = dir .. "/master.key"
    if secure_on then
        if not file_exists(master_path) then
            local master = native.random_secret()
            if not master then die("cannot generate " .. master_path) end
            local done, werr = write_all(master_path, master, false)
            if not done then die(werr) end
            chmod600(master_path)
        elseif force then
            local master = native.random_secret()
            if not master then die("cannot regenerate " .. master_path) end
            local done, werr = write_all(master_path, master, false)
            if not done then die(werr) end
            chmod600(master_path)
        end
    end

    local signer_path = dir .. "/signer.key"
    local seed = native.write_signer(signer_path)
    if not seed then
        if not force then
            die("signer key already exists at " .. signer_path
                .. "; refusing to overwrite it (pass --force)")
        end
        os.remove(signer_path)
        seed = native.write_signer(signer_path)
        if not seed then die("cannot write " .. signer_path) end
    end
    chmod600(signer_path)
    local public_hex = native.hex(native.signer_public(seed))

    mkdir_p(dir .. "/payloads")
    local revoke_path = dir .. "/revoked.txt"
    if not force then
        local done, werr = write_all(revoke_path, "", true)
        if not done then die(werr) end
    elseif read_all(revoke_path) == nil then
        write_all(revoke_path, "", false)
    end

    local token = native.hex(assert(chacha.random_bytes(32)))
    local port = flag_value(argv, "--port") or "8080"
    local admin_port = flag_value(argv, "--admin-port") or "8081"
    local days = flag_value(argv, "--days") or "1"
    -- Approve is the default. Open is opt-in and says so in config.env.
    local approve = (has_flag(argv, "--open") and not has_flag(argv, "--approve"))
        and "open" or "approve"
    local secure_block = secure_on and [[# Secure mode (LPACT2): on because `init` created master.key
# beside the other keys. The secure path is a superset of the bearer-lease
# protocol -- LPACT1 clients are answered exactly as before. Secure-mode
# builds fetch an encrypted copy of the payload per machine, re-wrapped
# per start. Remove these two lines (or init --no-secure in a fresh dir)
# to run the bearer-lease protocol only.
ACTIVATION_SECURE=1
LP_MASTER_KEY_FILE=master.key
]] or ""
    local config_text = string.format([[# lua-protect activation server -- generated by `server.lua init`.
# Every knob of server/activate_server.py, with the defaults init chose.
# Paths are relative to this file's directory. Edit freely; `server.lua
# doctor` re-checks the result. Full reference: server/README.md.

# The module secret (32 bytes). Leases are minted for modules built with
# exactly this secret. Keep it out of git.
ACTIVATION_SECRET=secret.key

# Ed25519 signer seed (hex). Builds pass this file with --activate-sign-key.
# If you delete this line, leases come back unsigned and signed builds
# refuse them ("damaged payload" at the user).
ACTIVATION_SIGN_KEY=signer.key

# Who may activate, and for how long. DAYS is the lease length: the artifact
# re-activates when it lapses, if it can reach you. MAX_MACHINES bounds how
# many distinct machines the store leases to over its lifetime (0 = no bound;
# an admin `deny` gives a slot back).
ACTIVATION_DAYS=%s
ACTIVATION_MAX_MACHINES=3

# approve = every NEW machine waits for `server.lua approve --hwid HEX`.
#           (the default: a new machine gets no lease and no key until then)
# open    = machines activate on their own (quota + deny list still apply).
#           Opt-in only: the server prints a warning at startup.
# Either way, `approve --hwid HEX --days N` grants N days only (a
# subscription): leases are capped at the end, then error=expired.
ACTIVATION_APPROVE=%s

# Revocation list, one build fingerprint (16 hex) per line. Append a line
# and the server refuses that build within a second -- no restart needed.
ACTIVATION_REVOKE_FILE=revoked.txt

# Honeypot tags (--honeypot builds print them): 16-hex canary tags planted
# in decoy paperwork. Presenting one is logged under `honeypots` in the
# admin status and refused like a denial. Comma separated; empty = none.
ACTIVATION_HONEYPOT_TAGS=

# Where the quota/replay state lives. Created on first request.
ACTIVATION_STORE=store.json

# Launcher mode (--online-payload builds): per-build payload blobs live here,
# one file per build named by its fingerprint (<fp>.bin, the builder prints
# the name). POST /payload hands a blob out only after the lease checks pass.
ACTIVATION_PAYLOADS=payloads

%s# Listen address. Plain HTTP: put TLS in front (nginx/Caddy) before this
# faces the internet; the lease is a bearer token. 8080 is nginx's on many
# boxes -- if the port is taken, change it here AND in the build's
# --activate-url.
ACTIVATION_HOST=0.0.0.0
ACTIVATION_PORT=%s

# Admin API (approve/deny/revoke, status). Loopback only, bearer token.
ACTIVATION_ADMIN=1
ACTIVATION_ADMIN_TOKEN=%s
ACTIVATION_ADMIN_PORT=%s
]], days, approve, secure_block, port, token, admin_port)
    ok, err = write_all(config_path, config_text, false)
    if not ok then die(err) end
    -- config.env is not just knobs: ACTIVATION_ADMIN_TOKEN lives here, and an
    -- admin token that any local user can read is the admin API. init wrote the
    -- keys 0600 but left this one to the umask; do it like the keys.
    chmod600(config_path)

    io.write("activation server data created in " .. dir .. "/\n")
    io.write("  secret.key   module secret (" .. secret_note .. ")\n")
    io.write("  signer.key   lease signer; public key " .. public_hex .. "\n")
    if secure_on then
        io.write("  master.key   secure-mode key, 0600 (ACTIVATION_SECURE=1)\n")
    end
    io.write("  config.env   every server knob (edit me)\n")
    io.write("  revoked.txt  pull-a-build list, one fingerprint per line\n")
    io.write("\nnext:\n")
    io.write("  luajit tools/server.lua doctor\n")
    io.write("  luajit tools/server.lua run\n")
    io.write("then build an artifact that talks to it, e.g.:\n")
    io.write("  luajit bin/luaprotect.lua app.lua -o app.protected.lua \\\n")
    io.write("      --preset max --native-bundle \\\n")
    io.write("      --native-lib native/libox.so --native-cc \"<your module build command>\" \\\n")
    io.write("      --native-secret " .. secret_path .. " \\\n")
    io.write("      --activate-url https://YOUR-DOMAIN:" .. port .. "/activate \\\n")
    io.write("      --activate-sign-key " .. signer_path .. "\n")
    io.write("(local test without a domain/TLS: --activate-url http://127.0.0.1:"
        .. port .. "/activate)\n")
    return 0
end

-- ----------------------------------------------------------------- doctor

local checks_run, checks_failed = 0, 0
local function check(name, state, hint)
    checks_run = checks_run + 1
    if state == "fail" then checks_failed = checks_failed + 1 end
    local mark = state == "ok" and "[ok]  " or state == "warn" and "[warn]" or "[FAIL]"
    io.write(mark .. " " .. name .. "\n")
    if hint and state ~= "ok" then io.write("       " .. hint .. "\n") end
    if state == "ok" and hint then io.write("       " .. hint .. "\n") end
end

local function cmd_doctor(argv)
    local config_path = find_config(argv)
    local cfg, err = read_config(config_path)
    if not cfg then
        check("config " .. config_path, "fail",
            tostring(err) .. "; fix: luajit tools/server.lua init")
        io.write(string.format("\ndoctor: %d check(s), %d failed\n",
            checks_run, checks_failed))
        return 1
    end
    local cfg_dir = dir_of(config_path)
    check("config " .. config_path, "ok")

    local major, minor, version_text = python_version()
    if not major then
        check("python3", "fail",
            "not found; the server needs Python 3.10+ (stdlib only, "
            .. "nothing to pip install): install python3 or fix PATH")
    elseif major < 3 or (major == 3 and minor < 10) then
        check("python3 (" .. tostring(version_text) .. ")", "fail",
            "too old; the server needs Python 3.10+")
    else
        check("python3 (" .. tostring(major) .. "." .. tostring(minor) .. ")", "ok")
    end

    if file_exists(server_script()) then
        check("server " .. server_script(), "ok")
    else
        check("server " .. server_script(), "fail",
            "not found; run doctor from a lua-protect checkout (or pass "
            .. "the script path the server came from)")
    end

    local secret_path = resolve_path(cfg_dir, cfg.ACTIVATION_SECRET)
    if not secret_path or not file_exists(secret_path) then
        check("module secret " .. tostring(secret_path), "fail",
            "missing; fix: luajit tools/server.lua init "
            .. "(or point ACTIVATION_SECRET at the build's secret.key)")
    else
        local secret, serr = native.read_secret(secret_path)
        if secret then
            check("module secret " .. secret_path, "ok", "32 bytes")
        else
            check("module secret " .. secret_path, "fail", tostring(serr))
        end
    end

    local signer_path = resolve_path(cfg_dir, cfg.ACTIVATION_SIGN_KEY)
    if not signer_path then
        check("lease signer", "warn",
            "ACTIVATION_SIGN_KEY is not set: leases are unsigned. Fine for "
            .. "unsigned builds; a build made with --activate-sign-key will "
            .. "refuse every lease (\"damaged payload\" at the user).")
    elseif not file_exists(signer_path) then
        check("lease signer " .. signer_path, "fail",
            "missing; fix: luajit tools/activate.lua keygen --out "
            .. signer_path .. " (then rebuild artifacts with it)")
    else
        local seed, serr = native.read_signer(signer_path)
        if seed then
            check("lease signer " .. signer_path, "ok",
                "public key " .. native.hex(native.signer_public(seed)):sub(1, 16)
                .. ".. (builds pass this file via --activate-sign-key)")
        else
            check("lease signer " .. signer_path, "fail", tostring(serr))
        end
    end

    local secure_flag = (cfg.ACTIVATION_SECURE or ""):lower()
    if secure_flag == "1" or secure_flag == "true" or secure_flag == "yes" or secure_flag == "on" then
        local hex_key = cfg.LP_MASTER_KEY_HEX
        local file_key = resolve_path(cfg_dir, cfg.LP_MASTER_KEY_FILE)
        local ok_secure = false
        local detail
        if hex_key and #hex_key >= 64 then
            ok_secure, detail = true, "master key from LP_MASTER_KEY_HEX present"
        elseif file_key and file_exists(file_key) then
            local data = read_all(file_key) or ""
            if #data >= 32 then
                ok_secure, detail = true,
                    "master key " .. file_key .. " (" .. #data .. " bytes) present"
            else
                detail = "the master key at " .. file_key
                    .. " is under 32 bytes; the server refuses to start. "
                    .. "Restore a 32+ byte key (0600)"
            end
        else
            detail = "ACTIVATION_SECURE=1 but no usable master key. Set "
                .. "LP_MASTER_KEY_FILE=master.key (restore server-data/master.key, "
                .. "0600) or LP_MASTER_KEY_HEX (64+ hex)"
        end
        if ok_secure then
            check("secure mode (LPACT2)", "ok", detail)
        else
            check("secure mode (LPACT2)", "fail", detail)
        end
    else
        check("secure mode (LPACT2)", "ok", "off (bearer-lease protocol only)")
    end

    local store_path = resolve_path(cfg_dir, cfg.ACTIVATION_STORE)
    if store_path then
        local store_dir = dir_of(store_path)
        local probe = store_dir .. "/.doctor-probe"
        if mkdir_p(store_dir) and write_all(probe, "", false)
            and os.remove(probe) then
            check("store " .. store_path, "ok", "directory writable")
        else
            check("store " .. store_path, "fail",
                "directory " .. store_dir .. " is not writable; the server "
                .. "keeps replay/quota state there")
        end
    end

    local payloads = resolve_path(cfg_dir, cfg.ACTIVATION_PAYLOADS)
    if payloads then
        if mkdir_p(payloads) then
            check("payloads dir " .. payloads, "ok",
                "--online-payload blobs are served from here")
        else
            check("payloads dir " .. payloads, "fail",
                "cannot create it; launcher-mode builds need it writable")
        end
    end

    local admin_on = (cfg.ACTIVATION_ADMIN or ""):lower()
    if admin_on == "1" or admin_on == "true" or admin_on == "yes" or admin_on == "on" then
        local token = cfg.ACTIVATION_ADMIN_TOKEN or ""
        if #token >= 16 then
            check("admin token", "ok", #token .. " chars (floor is 16)")
        else
            check("admin token", "fail",
                "missing or under 16 chars; the server refuses to start "
                .. "the admin API with it: luajit tools/server.lua init "
                .. "writes a 64-char one")
        end
    else
        check("admin API", "warn",
            "ACTIVATION_ADMIN is off: no approve/revoke/status endpoint. "
            .. "Needed only for --approve mode and remote revocation.")
    end

    local host = cfg.ACTIVATION_HOST or "0.0.0.0"
    local port = cfg.ACTIVATION_PORT or "8080"
    if curl_health(host, tonumber(port) or 8080) then
        check("port " .. host .. ":" .. port, "ok",
            "a lua-protect server already answers /health there")
    else
        local state = port_state(host == "0.0.0.0" and "127.0.0.1" or host, port)
        if state == "free" then
            check("port " .. host .. ":" .. port, "ok", "free")
        elseif state == "busy" then
            check("port " .. host .. ":" .. port, "fail",
                "something is already listening (8080 is nginx's on many "
                .. "boxes): pick another ACTIVATION_PORT in config.env "
                .. "and rebuild artifacts with the matching --activate-url")
        else
            check("port " .. host .. ":" .. port, "warn",
                "could not test (no python3?); run will find out")
        end
    end
    if host == "0.0.0.0" or host == "::" then
        check("exposure", "warn",
            "listening on all interfaces over PLAIN HTTP: the lease is a "
            .. "bearer token. Put TLS in front (nginx/Caddy/LB) before "
            .. "this faces the internet, or bind 127.0.0.1 behind a proxy.")
    end

    io.write(string.format("\ndoctor: %d check(s), %d failed\n",
        checks_run, checks_failed))
    if checks_failed == 0 then
        io.write("next: luajit tools/server.lua run   (docs/server.md has "
            .. "the matching build command)\n")
    end
    return checks_failed == 0 and 0 or 1
end

-- -------------------------------------------------------------------- run

local function cmd_run(argv)
    local config_path, cfg = load_config_or_die(argv)
    local cfg_dir = dir_of(config_path)
    if not file_exists(server_script()) then
        die("server script not found at " .. server_script()
            .. "; run from a lua-protect checkout")
    end
    local major, minor = python_version()
    if not major then
        die("python3 not found; the server needs Python 3.10+ "
            .. "(stdlib only -- install python3, nothing to pip install)")
    end
    if major < 3 or (major == 3 and minor < 10) then
        die("python3 is " .. major .. "." .. minor
            .. "; the server needs 3.10+")
    end
    local secret_path = resolve_path(cfg_dir, cfg.ACTIVATION_SECRET)
    if not secret_path or not file_exists(secret_path) then
        die("ACTIVATION_SECRET " .. tostring(secret_path) .. " does not exist; "
            .. "run `luajit tools/server.lua init` or fix config.env")
    end
    local store_path = resolve_path(cfg_dir, cfg.ACTIVATION_STORE)
    if store_path then mkdir_p(dir_of(store_path)) end

    local env = {}
    for key, value in pairs(cfg) do
        if key:sub(1, 11) == "ACTIVATION_" then
            if key == "ACTIVATION_SECRET" or key == "ACTIVATION_SIGN_KEY"
                or key == "ACTIVATION_STORE" or key == "ACTIVATION_REVOKE_FILE"
                or key == "ACTIVATION_PAYLOADS" then
                value = resolve_path(cfg_dir, value)
            end
            env[#env + 1] = key .. "=" .. shell_quote(value)
        elseif key == "LP_MASTER_KEY_FILE" then
            -- Secure mode: the master key path is resolved against the
            -- config dir, like every other file config.env points at.
            env[#env + 1] = key .. "=" .. shell_quote(resolve_path(cfg_dir, value))
        elseif key == "LP_MASTER_KEY_HEX" then
            env[#env + 1] = key .. "=" .. shell_quote(value)
        end
    end
    table.sort(env)
    local host = cfg.ACTIVATION_HOST or "0.0.0.0"
    local port = cfg.ACTIVATION_PORT or "8080"
    io.write("activation server: http://" .. host .. ":" .. port
        .. "/activate  (config " .. config_path .. ", Ctrl-C stops)\n")
    io.flush()
    local command = "exec env " .. table.concat(env, " ")
        .. " python3 " .. shell_quote(server_script())
    local ok = os.execute(command)
    return (ok == 0 or ok == true) and 0 or 1
end

-- ----------------------------------------------------------------- status

local function cmd_status(argv)
    local config_path, cfg = load_config_or_die(argv)
    local cfg_dir = dir_of(config_path)
    local host = cfg.ACTIVATION_HOST or "0.0.0.0"
    local port = cfg.ACTIVATION_PORT or "8080"
    local probe_host = host
    if host == "0.0.0.0" or host == "::" then probe_host = "127.0.0.1" end
    if not curl_health(probe_host, tonumber(port) or 8080) then
        die("nothing answers http://" .. probe_host .. ":" .. port
            .. "/health -- the server is not running (start it with "
            .. "`luajit tools/server.lua run`)")
    end
    io.write("health: ok (http://" .. probe_host .. ":" .. port .. "/health)\n")
    local admin_on = (cfg.ACTIVATION_ADMIN or ""):lower()
    if admin_on == "1" or admin_on == "true" or admin_on == "yes" or admin_on == "on" then
        io.write("admin status:\n")
        local command = admin_command(cfg, cfg_dir, "status")
        io.flush()
        local ok = os.execute(command)
        return (ok == 0 or ok == true) and 0 or 1
    end
    io.write("admin API is off in this config (ACTIVATION_ADMIN)\n")
    return 0
end

-- ------------------------------------------------------------ admin verbs

local function cmd_admin(argv, sub)
    local _, cfg = load_config_or_die(argv)
    local cfg_dir = dir_of(find_config(argv))
    local extra = ""
    if sub == "approve" or sub == "deny" then
        local hwid = flag_value(argv, "--hwid")
        if not hwid then die(sub .. " needs --hwid HEX (the machine id from the pending request)") end
        extra = " --hwid " .. shell_quote(hwid)
        if has_flag(argv, "--force") then extra = extra .. " --force" end
        if sub == "approve" then
            local days = flag_value(argv, "--days")
            if days ~= nil then extra = extra .. " --days " .. shell_quote(days) end
        end
    elseif sub == "revoke" or sub == "unrevoke" then
        local fp = flag_value(argv, "--fp")
        if not fp then die(sub .. " needs --fp HEX (the build fingerprint)") end
        extra = " --fp " .. shell_quote(fp)
    end
    local ok = os.execute(admin_command(cfg, cfg_dir, sub, extra))
    return (ok == 0 or ok == true) and 0 or 1
end

-- ------------------------------------------------------------------- main

local command = arg[1]
local rest = {}
for i = 2, #arg do rest[#rest + 1] = arg[i] end

local code
if command == "init" then
    code = cmd_init(rest)
elseif command == "doctor" then
    code = cmd_doctor(rest)
elseif command == "run" then
    code = cmd_run(rest)
elseif command == "status" then
    code = cmd_status(rest)
elseif command == "approve" or command == "deny"
    or command == "revoke" or command == "unrevoke" then
    code = cmd_admin(rest, command)
else
    usage()
    os.exit(command == nil and 2 or 2)
end
os.exit(code or 0)
