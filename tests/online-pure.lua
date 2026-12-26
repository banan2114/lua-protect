-- Pure-Lua online payload (--online-payload on dialect hosts without the
-- native module): a lua52/lua53/luau artifact fetches the blob from the
-- activation endpoint (here: a stub host transport), verifies the signed
-- lease in pure Lua (Ed25519ph against the issuer public key baked into
-- the artifact), mounts the LPP1 blob and runs. Refused machines, forged
-- blobs and bad signatures all end as "damaged payload" with nothing run;
-- a start that already cached the lease+blob offline still mounts them.
--
-- The stub mints leases the way the server does: under lua52/lua53 hosts
-- the minting runs in the builder's LuaJIT (tools.native.issue_lease);
-- a luau host has no second process to call (and no io.popen), so there
-- the minting is inline -- the same sha512/ed25519 bodies, arithmetic
-- bit primitives, signing only (the HMAC half is filled with zeroes: the
-- artifact cannot check it, by design).
--
-- Without a dialect binary (LUA52_BIN/LUA53_BIN/LUAU_BIN) its cases skip;
-- CI provides all three on the Linux job. The validation cases need none.
package.path = "./?.lua;" .. package.path

local protect = require("tools.luaprotect")
local native_mod = require("tools.native")

local passed, failed, skipped = 0, 0, 0

local SKIP_MARK = "__suite_skip__"

local function test(name, fn)
    local ok, err = pcall(fn)
    -- A skip raised through run_mode() was already counted by skip(); the
    -- marker only unwinds the test body.
    local is_skip = not ok and tostring(err):find(SKIP_MARK, 1, true) ~= nil
    if ok then
        passed = passed + 1
        print("ok   - " .. name)
    elseif not is_skip then
        failed = failed + 1
        print("FAIL - " .. name .. ": " .. tostring(err))
    end
end

local function skip(name, why)
    skipped = skipped + 1
    print("skip - " .. name .. " (" .. why .. ")")
end

local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-online-pure"
os.execute("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")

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

local function find_bin(env_name, names, probe_src, needle)
    local candidates = { os.getenv(env_name) }
    for _, n in ipairs(names) do candidates[#candidates + 1] = n end
    for _, bin in ipairs(candidates) do
        if bin then
            local probe = DIR .. "/probe.lua"
            write_file(probe, probe_src)
            local pipe = io.popen("'" .. bin .. "' '" .. probe .. "' 2>&1")
            local text = pipe and (pipe:read("*a") or "") or ""
            if pipe then pipe:close() end
            -- Anchored: a missing binary's shell error ("lua5.4: not
            -- found") contains the needle too.
            if text:match("^" .. needle) then return bin end
        end
    end
    return nil
end

local LUA52_BIN = find_bin("LUA52_BIN", { "lua5.2", "lua52" }, "print(_VERSION)\n", "Lua 5%.2")
local LUA53_BIN = find_bin("LUA53_BIN", { "lua5.3", "lua53" }, "print(_VERSION)\n", "Lua 5%.3")
local LUA54_BIN = find_bin("LUA54_BIN", { "lua5.4", "lua54" }, "print(_VERSION)\n", "Lua 5%.4")
local LUAU_BIN = find_bin("LUAU_BIN", { "luau" }, "print('luau ci ok')\n", "luau ci ok")
local LUAJIT_BIN = find_bin("LUAJIT_BIN", { "luajit" },
    "print(jit and jit.version or 'no')\n", "LuaJIT")

-- The signer the builds are made with; the stub signs with the same seed.
local SEED_PATH = DIR .. "/signer.key"
assert(native_mod.write_signer(SEED_PATH))
local SEED_HEX = assert(read_file(SEED_PATH)):gsub("%s+", "")

local PROGRAM = [==[
local function fib(n) if n < 2 then return n end return fib(n - 1) + fib(n - 2) end
print("pure online works", fib(10), 6 * 7)
]==]
local WANT = "pure online works\t55\t42\n"

-- The cache paths one case uses are unique per case (a warm cache from a
-- previous case would let a "cold" case pass on yesterday's lease).
local case_no = 0
local function build_case(dialect, preset)
    case_no = case_no + 1
    local base = DIR .. "/" .. dialect .. "-" .. case_no
    local artifact = protect.protect(PROGRAM, {
        preset = preset or "balanced",
        dialect = dialect,
        seed = 11,
        online_payload = true,
        activate_url = "https://lic.invalid/payload",
        activate_sign_key = SEED_PATH,
        activate_cache = base .. ".lease",
        online_payload_file = base .. ".blob",
    })
    write_file(base .. ".art.lua", artifact)
    return base
end

-- LuaJIT-side minting (the real issue_lease): reads the request the
-- artifact wrote, answers lease line + blob. Modes: serve, deny, forged
-- (one blob byte flipped), badlease (foreign signer), unsigned (76-byte
-- HMAC-only lease, no signature -- a pure build must refuse it).
local MINT_SRC = [==[
package.path = "./?.lua;" .. package.path
local native = require("tools.native")
local mode, req_path, blob_path, seed_path = arg[1], arg[2], arg[3], arg[4]
local body = assert(io.open(req_path, "rb")):read("*a")
local req, werr = native.parse_activation_request(body)
if not req then io.stderr:write("mint: bad request: " .. tostring(werr)); os.exit(3) end
if mode == "deny" then io.write("LPERR denied\n"); os.exit(0) end
local blob = assert(io.open(blob_path, "rb")):read("*a")
local seed = assert(native.read_signer(seed_path))
local signer = seed
if mode == "badlease" then signer = string.rep("\1", 32) end
local lease = native.issue_lease(string.rep("\0", 32), {
    tag = req.tag, fingerprint = req.fingerprint, hwid = req.hwid,
    nonce = req.nonce, expires = req.now + 86400,
    signer = mode ~= "unsigned" and signer or nil,
})
if mode == "forged" then
    local i = math.floor(#blob / 2)
    blob = blob:sub(1, i) .. string.char((blob:byte(i) + 1) % 256) .. blob:sub(i + 1)
end
io.write("LPACT1 lease=" .. native.hex(lease) .. "\n" .. blob)
]==]

local function write_mint(path)
    write_file(path, MINT_SRC)
    return path
end

-- The arithmetic bit primitives the luau-side stub signs with (the same
-- shapes the emitter puts in the artifact; the suite keeps its own copy
-- because it needs the sign half, which the artifact never carries).
local STUB_PRIMS = [==[
local __m32 = 4294967296
local function __band(a, b) a = a % __m32 b = b % __m32 local r, p = 0, 1 while a > 0 and b > 0 do local x, y = a % 2, b % 2 if x == 1 and y == 1 then r = r + p end a = (a - x) / 2 b = (b - y) / 2 p = p * 2 end return r end
local function __bor(a, b) a = a % __m32 b = b % __m32 local r, p = 0, 1 while a > 0 or b > 0 do local x, y = a % 2, b % 2 if x == 1 or y == 1 then r = r + p end a = (a - x) / 2 b = (b - y) / 2 p = p * 2 end return r end
local function __bxor(a, b) a = a % __m32 b = b % __m32 local r, p = 0, 1 while a > 0 or b > 0 do local x, y = a % 2, b % 2 if x ~= y then r = r + p end a = (a - x) / 2 b = (b - y) / 2 p = p * 2 end return r end
local function __bnot(a) return 4294967295 - (a % __m32) end
local function __rshift(a, n) return math.floor((a % __m32) / (2 ^ n)) end
local function __lshift(a, n) return ((a % __m32) * (2 ^ n)) % __m32 end
]==]

local function module_body(path, subs)
    local text = assert(read_file(path))
    for _, sub in ipairs(subs) do
        local want = sub.count or 1
        local probe = select(2, text:gsub(sub[1], ""))
        assert(probe == want, "stub crypto: pattern drifted in " .. path ..
            " (expected " .. want .. ", found " .. probe .. ")")
        text = text:gsub(sub[1], sub[2], want)
    end
    return text
end

local function stub_crypto_source()
    local sha = module_body("tools/sha512.lua", {
        { "local bit = require%(\"bit\"%)\n", "" },
        { "local band, bor, bxor, bnot = bit%.band, bit%.bor, bit%.bxor, bit%.bnot\n" ..
            "local rshift, lshift = bit%.rshift, bit%.lshift",
          "local band,bor,bxor,bnot,rshift,lshift=__band,__bor,__bxor,__bnot,__rshift,__lshift" },
    })
    local ed = module_body("tools/ed25519.lua", {
        { "local bit = require%(\"bit\"%)\nlocal sha512 = require%(\"tools%.sha512\"%)\n\nlocal band = bit%.band",
          "local sha512=__sha local band=__band" },
        { "bit%.rshift%(", "__rshift(" },
    })
    return STUB_PRIMS ..
        "local __sha=(function() " .. sha .. " end)() " ..
        "local __ed=(function() " .. ed .. " end)() "
end

local function run_host(bin, host_path, mode, base, argv)
    -- The inline (luau) host has its mode baked into the file: the luau
    -- CLI has no `arg` table, and a bare word after the script name would
    -- be read as another file to run. The external hosts take argv.
    if base then write_file(base .. ".mode", mode) end
    local pipe = io.popen("'" .. bin .. "' '" .. host_path .. "' "
        .. (argv and mode or "") .. " 2>&1")
    local text = pipe and (pipe:read("*a") or "") or ""
    if pipe then pipe:close() end
    return (text:gsub("\r\n", "\n"))
end

-- Host for lua52/lua53: transports through files + the LuaJIT mint.
local function write_host_external(base)
    local mint = write_mint(base .. ".mint.lua")
    local src = string.format([==[
local dir = %q
local mode = arg[1] or "serve"
local req_path, blob_path, seed_path = dir .. ".req", dir .. ".blob", %q
-- _G is frozen in the luau CLI and is a different table from the
-- environment: the artifact falls back to the bare global there.
if mode == "down" then
    __lp_activate = function() return nil end
else
    __lp_activate = function(url, body)
        local f = assert(io.open(req_path, "w")); f:write(body); f:close()
        -- os.execute, not io.popen: a generic (ANSI C) build of the host
        -- interpreter has no popen, only system().
        local out_path = dir .. ".reply"
        os.execute(%q .. " " .. %q .. " " .. mode .. " " .. req_path
            .. " " .. blob_path .. " " .. seed_path .. " > " .. out_path .. " 2>&1")
        local rf = io.open(out_path, "rb")
        local out = rf and rf:read("*a") or nil
        if rf then rf:close() end
        return out
    end
end
dofile(dir .. ".art.lua")
]==], base, SEED_PATH, LUAJIT_BIN, mint)
    local path = base .. ".host.lua"
    write_file(path, src)
    return path
end

-- Host for luau: mints inline -- the luau CLI has no io.popen and no
-- io.open, so nothing may touch the filesystem: the blob is a literal
-- baked into a per-mode host file (the offline-cached case cannot run
-- here -- a host without io never caches, and the artifact knows that).
local function write_host_inline(base, mode)
    local blob = assert(read_file(base .. ".blob"), "blob missing for luau host")
    local src = stub_crypto_source() .. string.format([==[
local dir = %q
local mode = %q
local function hex(s) return (s:gsub(".", function(c) return string.format("%%02x", c:byte()) end)) end
local function unhex(s) return (s:gsub("%%x%%x", function(h) return string.char(tonumber(h, 16)) end)) end
local function le32(v) v = math.floor(v) %% 4294967296 return string.char(v %% 256, math.floor(v / 256) %% 256, math.floor(v / 65536) %% 256, math.floor(v / 16777216) %% 256) end
local function fields(body)
    local f = {}
    for k, v in body:gmatch("(%%a+)=(%%S+)") do f[k] = v end
    return f
end
local SEED = unhex(%q)
local SEED2 = string.rep("\1", 32)
local blob = %s
-- _G is frozen in the luau CLI and is a different table from the
-- environment: the artifact falls back to the bare global there.
if mode == "down" then
    __lp_activate = function() return nil end
else
    __lp_activate = function(url, body)
        if mode == "deny" then return "LPERR denied\n" end
        local f = fields(body)
        local head = "LA1\0" .. le32(tonumber(f.now) + 86400) .. le32(0)
            .. unhex(f.fp) .. unhex(f.hwid) .. unhex(f.nonce)
            .. string.rep("\0", 32)
        local lease = head
        if mode ~= "unsigned" then
            lease = head .. __ed.sign(mode == "badlease" and SEED2 or SEED, head)
        end
        local out = blob
        if mode == "forged" then
            local i = math.floor(#out / 2)
            out = out:sub(1, i) .. string.char((out:byte(i) + 1) %% 256) .. out:sub(i + 1)
        end
        return "LPACT1 lease=" .. hex(lease) .. "\n" .. out
    end
end
]==], base, mode, SEED_HEX, string.format("%q", blob)) ..
        "\n" .. assert(read_file(base .. ".art.lua")) .. "\n"
    local path = base .. ".host-" .. mode .. ".lua"
    write_file(path, src)
    return path
end

local CASE_NAMES = {
    "serve cold", "offline cached", "deny cold",
    "forged blob cold", "bad signature cold", "unsigned lease cold",
}

local function dialect_cases(dialect, bin, write_host, opts)
    opts = opts or {}
    local label = dialect .. " pure online"
    if not bin then
        for _, suffix in ipairs(CASE_NAMES) do
            skip(label .. ": " .. suffix, "no " .. dialect .. " binary")
        end
        return
    end
    if not write_host then
        for _, suffix in ipairs(CASE_NAMES) do
            skip(label .. ": " .. suffix, "no luajit binary to mint leases")
        end
        return
    end

    local function run_mode(name, mode, host, base)
        local out = run_host(bin, host, mode, base, not opts.inline)
        if out:find("LP-SKIP-IO", 1, true) then
            skip(name, "host has no io.open")
            error(SKIP_MARK, 0)
        end
        return out
    end

    test(label .. ": serve cold and offline cached", function()
        local base = build_case(dialect)
        local out = run_mode(label .. ": serve cold", "serve", write_host(base, "serve"), base)
        assert(out == WANT, "cold serve output differs:\n" .. out)
        if opts.no_cache then
            -- A host without io never caches: down is a cold refusal.
            local out2 = run_host(bin, write_host(base, "down"), "down", base, not opts.inline)
            assert(out2:find("damaged payload", 1, true),
                "expected a cold refusal without io, got:\n" .. out2)
            return
        end
        assert(read_file(base .. ".lease"), "lease cache was not written")
        assert(read_file(base .. ".lease.payload"), "blob cache was not written")
        local out2 = run_host(bin, write_host(base, "down"), "down", base, not opts.inline)
        assert(out2 == WANT, "offline cached output differs:\n" .. out2)
    end)

    for _, case in ipairs({
        { "deny", "deny cold" },
        { "forged", "forged blob cold" },
        { "badlease", "bad signature cold" },
        { "unsigned", "unsigned lease cold" },
    }) do
        local mode, suffix = case[1], case[2]
        test(label .. ": " .. suffix, function()
            local base = build_case(dialect)
            local out = run_mode(label .. ": " .. suffix, mode, write_host(base, mode), base)
            assert(out:find("damaged payload", 1, true),
                "expected a damaged-payload refusal, got:\n" .. out)
            assert(not out:find("pure online works", 1, true),
                "program ran despite the refusal:\n" .. out)
        end)
    end
end

dialect_cases("lua52", LUA52_BIN,
    LUAJIT_BIN and write_host_external or nil)
dialect_cases("lua53", LUA53_BIN,
    LUAJIT_BIN and write_host_external or nil)
dialect_cases("cfxlua", LUA54_BIN,
    LUAJIT_BIN and write_host_external or nil)
dialect_cases("luau", LUAU_BIN, write_host_inline, { no_cache = true, inline = true })

-- The max preset pins auto (per-build) dispatch; the pure path must not
-- care which dispatcher the payload runtime runs.
if LUA53_BIN and LUAJIT_BIN then
    test("lua53 pure online with max (auto dispatch): serve cold", function()
        local base = build_case("lua53", "max")
        local host = write_host_external(base)
        local out = run_host(LUA53_BIN, host, "serve", base, true)
        assert(out == WANT, "auto-dispatch serve output differs:\n" .. out)
    end)
else
    skip("lua53 pure online with max (auto dispatch): serve cold",
        "no lua5.3/luajit binary")
end

-- Validation: the pure path exists exactly where it should, and nowhere
-- else -- no issuer key, no dialect host, no silent downgrade.
local function expect_error(name, opts, needle)
    test(name, function()
        local ok, err = pcall(protect.protect, "print(1)", opts)
        assert(not ok, "build unexpectedly succeeded")
        assert(tostring(err):find(needle, 1, true),
            "error does not mention '" .. needle .. "': " .. tostring(err))
    end)
end

expect_error("lua53 online without sign key refused (no HMAC secret to check)",
    { preset = "balanced", dialect = "lua53", seed = 1, online_payload = true,
      activate_url = "https://lic.invalid/payload" }, "activate_sign_key")
expect_error("cfxlua online without sign key refused",
    { preset = "balanced", dialect = "cfxlua", seed = 1, online_payload = true,
      activate_url = "https://lic.invalid/payload" }, "activate_sign_key")
expect_error("lua51 online without native_lib still refused",
    { preset = "balanced", dialect = "lua51", seed = 1, online_payload = true,
      activate_url = "https://lic.invalid/payload" }, "native_lib")
expect_error("sign key alone (no online, no module) still refused",
    { preset = "balanced", dialect = "lua53", seed = 1,
      activate_url = "https://lic.invalid/payload",
      activate_sign_key = SEED_PATH }, "native_lib")
expect_error("activate_url without online or module still refused on a dialect host",
    { preset = "balanced", dialect = "lua53", seed = 1,
      activate_url = "https://lic.invalid/payload" }, "native_lib")

test("lua53 pure online builds and writes the blob", function()
    local base = build_case("lua53")
    local blob = assert(read_file(base .. ".blob"), "blob file missing")
    assert(blob:sub(1, 4) == "LPP1", "blob is not LPP1")
    local artifact = assert(read_file(base .. ".art.lua"))
    -- The magic string is a check, not a leak; the frame bytes must not
    -- be in the artifact at all.
    assert(not artifact:find(blob:sub(64, 96), 1, true),
        "payload bytes leaked into the artifact")
end)

print(string.format("%d/%d pure-online tests passed, %d skipped",
    passed, passed + failed, skipped))
os.exit(failed == 0 and 0 or 1)
