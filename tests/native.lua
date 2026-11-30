-- Tests for the native key holder (native/ox.c) and its builder glue.
--
-- The C half needs a compiler. Without one the KDF/format checks still run and
-- the rest is reported as skipped, so `make test` stays green on minimal boxes.
local protect = require("tools.luaprotect")
local native = require("tools.native")

local total, failed, skipped = 0, 0, 0

local function test(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

local function skip(name, why)
    skipped = skipped + 1
    total = total + 1
    print("skip - " .. name .. " (" .. why .. ")")
end

local INTERP = (arg and arg[-1]) or "luajit"
local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-native"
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

local function run(path)
    local pipe = io.popen("'" .. INTERP .. "' '" .. path .. "' 2>&1; echo \"__rc=$?\"")
    local output = pipe:read("*a")
    pipe:close()
    local code = tonumber(output:match("__rc=(%d+)%s*$")) or -1
    return code, (output:gsub("__rc=%d+%s*$", ""))
end

local function have_compiler()
    return sh("cc --version >/dev/null 2>&1") or sh("gcc --version >/dev/null 2>&1")
end

local COMPILER = have_compiler() and (sh("cc --version >/dev/null 2>&1") and "cc" or "gcc") or nil

local function build_module(out_path, secret_path)
    -- The header must sit next to the .c file: "ox_secret.h" is a quoted include.
    local work = DIR .. "/build"
    local key = read_file(secret_path)
    assert(key and #key == 32, "secret missing")
    sh("mkdir -p '" .. work .. "'")
    write_file(work .. "/ox_secret.h", native.header(key))
    write_file(work .. "/ox.c", read_file("native/ox.c"))
    assert(sh(COMPILER .. " -O2 -fPIC -shared -o '" .. out_path .. "' '" .. work .. "/ox.c'"),
        "compiler failed for " .. out_path)
    return out_path
end

local SECRET = DIR .. "/secret.key"
local OTHER_KEY = DIR .. "/other.key"
do
    local secret = native.write_secret(SECRET)
    assert(secret and #secret == 32)
    assert(native.write_secret(OTHER_KEY))
end

test("KDF is deterministic and stays inside the key space", function()
    local secret = assert(native.read_secret(SECRET))
    local salt = native.new_salt()
    local a = native.kdf(secret, salt)
    local b = native.kdf(secret, salt)
    assert(a == b, "KDF is not deterministic")
    assert(a > 0 and a < native.MOD, "key out of range: " .. a)
    assert(native.kdf(secret, native.new_salt()) ~= a, "different salts gave the same key")
    local other = assert(native.read_secret(OTHER_KEY))
    assert(native.kdf(other, salt) ~= a, "different secrets gave the same key")
end)

test("generated header carries the secret as bytes, not text", function()
    local secret = assert(native.read_secret(SECRET))
    local header = native.header(secret)
    assert(header:find("OX_SECRET%[32%]"), "header has no OX_SECRET array")
    assert(not header:find(secret, 1, true), "header leaks the raw secret")
    local count = 0
    for _ in header:gmatch("0x%x%x") do count = count + 1 end
    assert(count == 32, "expected 32 byte literals, got " .. count)
end)

if not COMPILER then
    skip("C and Lua derive the same key", "no C compiler")
    skip("native build refuses to open without its module", "no C compiler")
    skip("module built from another secret cannot open the artifact", "no C compiler")
    skip("embedded module ships inside the artifact", "no C compiler")
else
    local LIB = DIR .. "/libox.so"
    local other_key = OTHER_KEY

    test("C and Lua derive the same key", function()
        build_module(LIB, SECRET)
        local ffi = require("ffi")
        pcall(ffi.cdef, [[uint32_t ox_abi(void);
            int ox_open(const uint8_t*, size_t, uint32_t, uint32_t*);]])
        local lib = ffi.load(LIB)
        assert(lib.ox_abi() == 0x00020001, "unexpected ABI: " .. lib.ox_abi())
        local secret = assert(native.read_secret(SECRET))
        for _ = 1, 12 do
            local salt = native.new_salt()
            local extra = math.random(0, 2147483646)
            local out = ffi.new("uint32_t[1]")
            assert(lib.ox_open(salt, 16, extra, out) == 0, "ox_open failed")
            local expected = (native.kdf(secret, salt) + extra) % native.MOD
            if expected == 0 then expected = 1 end
            assert(tonumber(out[0]) == expected,
                string.format("C key %d != Lua key %d", tonumber(out[0]), expected))
        end
        assert(lib.ox_open(native.new_salt(), 15, 0, ffi.new("uint32_t[1]")) ~= 0,
            "a 15-byte salt was accepted")
    end)

    test("native build refuses to open without its module", function()
        local artifact = DIR .. "/app.native.lua"
        local output = protect.protect("return 6 * 7", {
            preset = "max", seed = 31, native_lib = LIB, native_secret = SECRET,
        })
        write_file(artifact, output)

        local code, stdout = run(artifact)
        assert(code == 0, "native build failed with its module present: " .. stdout)

        os.rename(LIB, DIR .. "/hidden.so")
        local code2, stdout2 = run(artifact)
        os.rename(DIR .. "/hidden.so", LIB)
        assert(code2 ~= 0, "artifact ran without its module")
        assert(stdout2:find("native module", 1, true),
            "missing module should say so, got: " .. stdout2)
    end)

    test("module built from another secret cannot open the artifact", function()
        local other_lib = build_module(DIR .. "/other.so", other_key)
        local artifact = DIR .. "/app.other.lua"
        write_file(artifact, protect.protect("return 6 * 7", {
            preset = "max", seed = 32, native_lib = other_lib, native_secret = SECRET,
        }))
        local code, stdout = run(artifact)
        assert(code ~= 0, "artifact opened with a foreign key")
        assert(stdout:find("bad payload", 1, true), "expected a sealed payload, got: " .. stdout)
    end)

    test("embedded module ships inside the artifact", function()
        local artifact = DIR .. "/app.embed.lua"
        write_file(artifact, protect.protect("return 6 * 7", {
            preset = "max", seed = 33, native_lib = LIB, native_secret = SECRET,
            native_embed = true,
        }))
        local code, stdout = run(artifact)
        assert(code == 0, "embedded build failed: " .. stdout)

        local text = read_file(artifact)
        assert(text and #text > 1024, "artifact is empty")
        assert(not text:find("ELF", 1, true), "artifact contains the module in clear text")
    end)
end

os.execute("rm -rf '" .. DIR .. "'")

print(string.format("\n%d/%d native tests passed, %d skipped", total - failed, total, skipped))
if failed > 0 then os.exit(1) end
