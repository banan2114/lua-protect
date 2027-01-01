-- Tests for the native key holder (native/ox.c) and its builder glue.
--
-- The C half needs a compiler. Without one the KDF/format checks still run and
-- the rest is reported as skipped, so `make test` stays green on minimal boxes.
local protect = require("tools.luaprotect")
local native = require("tools.native")

local total, failed, skipped = 0, 0, 0

-- LP_TEST_TRACE prints the name before the body runs: when a suite dies instead
-- of failing, the last name on stdout is the test that killed the process (an
-- "ok" line only appears afterwards).
local TRACE = os.getenv("LP_TEST_TRACE") ~= nil and os.getenv("LP_TEST_TRACE") ~= ""

local function test(name, fn)
    total = total + 1
    if TRACE then
        io.write("run  - " .. name .. "\n")
        io.stdout:flush()
    end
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

local function run(path, arg)
    local pipe = io.popen("'" .. INTERP .. "' '" .. path .. "'" ..
        (arg and (" '" .. arg .. "'") or "") .. " 2>&1; echo \"__rc=$?\"")
    local output = pipe:read("*a")
    pipe:close()
    local code = tonumber(output:match("__rc=(%d+)%s*$")) or -1
    return code, (output:gsub("__rc=%d+%s*$", ""))
end

local function have_compiler()
    return sh("cc --version >/dev/null 2>&1") or sh("gcc --version >/dev/null 2>&1")
end

local IS_WINDOWS = package.config:sub(1, 1) == "\\"
local COMPILER = have_compiler() and (sh("cc --version >/dev/null 2>&1") and "cc" or "gcc") or nil

-- Darwin links a bundle only with -dynamiclib; -shared there produces a
-- file ffi.load cannot open (same note as tests/activation.lua).
local SHARED = jit and jit.os == "OSX" and "-dynamiclib" or "-shared"
-- GNU ld accepts --build-id; clang's linker rejects the flag outright.
local GNU_LD = jit and jit.os == "OSX" and "" or " -Wl,--build-id=none"

-- Compile with the output kept. A bare "compiler failed" assert is the whole
-- diagnosis on the macOS job, whose annotations carry only the first FAIL
-- lines (the compiler's stderr sits mid-log, under neither head nor tail).
-- os.execute's status is the verdict -- popen:close() reports true either
-- way in LuaJIT -- and the captured output rides in the failure message.
local function compile_or_die(command, out_path)
    local log = os.tmpname()
    local ok = os.execute(command .. " >\"" .. log .. "\" 2>&1")
    if ok == 0 or ok == true then
        os.remove(log)
        return
    end
    local out = read_file(log) or ""
    os.remove(log)
    error("compiler failed for " .. out_path .. ":\n" .. out, 2)
end

-- vm: build the module around native/ox_vm.inc (Phase B) and compile it with
-- -DOX_VM, exactly like the builder does. Without it the module must not see a
-- VM header at all -- a leftover one is removed here, so a test that says
-- "plain" really is plain.
local function build_module(out_path, secret_path, define, inc, payload_inc, names, vm)
    -- The headers must sit next to the .c file: both are quoted includes.
    local work = DIR .. "/build"
    local key = read_file(secret_path)
    assert(key and #key == 32, "secret missing")
    sh("mkdir -p '" .. work .. "'")
    write_file(work .. "/ox_secret.h", native.header(key))
    write_file(work .. "/ox.c", read_file("native/ox.c"))
    -- No stale interpreter from an earlier test: the module must be built from
    -- exactly the header this build generated.
    os.remove(work .. "/ox_rt.inc")
    os.remove(work .. "/ox_payload.inc")
    os.remove(work .. "/ox_names.h")
    os.remove(work .. "/ox_vm.inc")
    if names then write_file(work .. "/ox_names.h", names) end
    if vm then
        -- vm = true draws this secret's header; a string is a header to compile
        -- against on purpose (the foreign-header pairing test).
        write_file(work .. "/ox_vm.inc", type(vm) == "string" and vm or native.vm_header(key))
        define = (define or "") .. " -DOX_VM"
    end
    if inc then write_file(work .. "/ox_rt.inc", inc) end
    if payload_inc then write_file(work .. "/ox_payload.inc", payload_inc) end
    assert(sh(COMPILER .. " -O2 -fPIC " .. SHARED .. " " .. (define or "") .. " -o '" .. out_path ..
        "' '" .. work .. "/ox.c'"),
        "compiler failed for " .. out_path)
    return out_path
end

local SECRET = DIR .. "/secret.key"
local OTHER_KEY = DIR .. "/other.key"
-- The same module, but compiled with another OX_ABI: that is what a
-- native\ox.dll left from an older checkout looks like to the builder.
local function build_module_with_abi(out_path, abi)
    local work = DIR .. "/build-abi"
    local key = read_file(SECRET)
    assert(key and #key == 32, "secret missing")
    sh("mkdir -p '" .. work .. "'")
    write_file(work .. "/ox_secret.h", native.header(key))
    local text = assert(read_file("native/ox.c"):gsub("(#define%s+OX_ABI%s+)0x%x+u",
        "%1" .. abi .. "u", 1))
    assert(text:find(abi .. "u", 1, true), "the ABI define was not found in native/ox.c")
    write_file(work .. "/ox.c", text)
    os.remove(work .. "/ox_rt.inc")
    os.remove(work .. "/ox_build.inc")
    compile_or_die(COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. out_path .. "' '" .. work .. "/ox.c'",
        out_path)
    return out_path
end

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

test("generated header carries the secret as shares, not bytes", function()
    local secret = assert(native.read_secret(SECRET))
    local header = native.header(secret)
    assert(not header:find("OX_SECRET%["), "the header still carries a plain key array")
    for _, name in ipairs({ "OX_S_A", "OX_S_B", "OX_S_C" }) do
        assert(header:find("static unsigned char " .. name .. "%[32%]"),
            "the header has no " .. name)
    end
    assert(not header:find(secret, 1, true), "the header leaks the raw key")
    local count = 0
    for _ in header:gmatch("0x%x%x") do count = count + 1 end
    assert(count == 96, "expected 96 byte literals (three shares), got " .. count)
    -- The Lua mirror of ox_secret_init(): if these two drift apart, every build
    -- is silently wrong, so the round trip is the test.
    for _ = 1, 3 do
        assert(native.header_secret(native.header(secret)) == secret,
            "the shared header does not rebuild the key")
    end
    -- Deterministic, deliberately: build-windows.bat regenerates this
    -- header inside every seal link, so shares that differed per call
    -- would move ox_secret_init's constants between the links and break
    -- the seal (the Windows two-link failure this guards).
    assert(native.header(secret) == header, "two headers for one key differ")
end)

test("license tokens round-trip through the Lua mirror", function()
    local secret = assert(native.read_secret(SECRET))
    local token = native.issue(secret, { days = 30, tag = "demo" })
    assert(#token == native.TOKEN_LEN, "token is not 64 bytes")
    local ok, reason = native.verify(secret, token, "demo")
    assert(ok, "valid token rejected: " .. tostring(reason))
    assert(not native.verify(secret, token, "other"), "token accepted under another tag")
    assert(not native.verify(secret, native.issue(secret, { expires = os.time() - 5, tag = "demo" }), "demo"),
        "expired token accepted")
    local tampered = token:sub(1, 32) .. string.rep("\1", 32)
    assert(not native.verify(secret, tampered, "demo"), "tampered token accepted")
    local other_secret = assert(native.read_secret(OTHER_KEY))
    assert(not native.verify(other_secret, token, "demo"), "token verified under another secret")
    local pinned = native.issue(secret, {
        days = 1, tag = "demo", hwid = assert(native.machine_hwid()),
    })
    assert(native.verify(secret, pinned, "demo"), "token pinned to this machine was rejected")
    assert(not native.verify(secret, pinned, "demo", string.rep("\2", 16)),
        "token accepted on a foreign machine")
end)

test("native_runtime is refused when it cannot work", function()
    local function fails(options, pattern)
        local ok, err = pcall(protect.protect, "return 1", options)
        assert(not ok, "build was accepted")
        assert(tostring(err):find(pattern, 1, true),
            "wrong error: " .. tostring(err))
    end
    fails({ native_runtime = true }, "needs native_lib")
    fails({ native_runtime = true, native_lib = "ox.so", hide_runtime = false },
        "needs the hidden runtime")
    fails({ native_runtime = true, native_lib = "ox.so", native_embed = true },
        "needs native_cc")
    fails({ native_runtime = true, native_lib = "ox.so", vm = "off" },
        "needs VM mode")
    fails({ native_runtime = "yes" }, "must be a boolean")
    fails({ native_payload = true }, "needs native_lib")
    fails({ native_payload = true, native_lib = "ox.so" }, "needs native_loader")
    fails({ native_payload = true, native_lib = "ox.so", native_loader = true, vm = "off" },
        "needs VM mode")
    fails({ native_payload = true, native_lib = "ox.so", native_loader = true,
        native_embed = true }, "needs native_cc")
    fails({ native_payload = "yes", native_lib = "ox.so" }, "must be a boolean")
    fails({ native_payload_inc = "x.inc" }, "only applies with native_payload")
end)


test("PE modules seal: segment selection mirrors the runtime walk", function()
    local function u16le(v) return string.char(v % 256, math.floor(v / 256) % 256) end
    local function u32le(v)
        return string.char(v % 256, math.floor(v / 256) % 256,
            math.floor(v / 65536) % 256, math.floor(v / 16777216) % 256)
    end
    local function poke(buf, at0, s)   -- at0 is a 0-based file offset
        return buf:sub(1, at0) .. s .. buf:sub(at0 + #s + 1)
    end
    -- [tiny exec (skipped: < 256 raw), .text exec, .rdata, .data]
    local secs = {
        { vsize = 0x40, vaddr = 0x1000, rawsize = 0x40, rawoff = 0x200, chars = 0x60000020, fill = "t" },
        { vsize = 0x300, vaddr = 0x2000, rawsize = 0x200, rawoff = 0x400, chars = 0x60000020, fill = "T" },
        { vsize = 0x180, vaddr = 0x3000, rawsize = 0x200, rawoff = 0x600, chars = 0x40000040, fill = "R" },
        { vsize = 0x50, vaddr = 0x4000, rawsize = 0x200, rawoff = 0x800, chars = 0xC0000040, fill = "D" },
    }
    local OPTSIZE = 240
    local pe_off = 0x80
    local buf = string.rep("\0", 0xA00)
    buf = poke(buf, 0, "MZ")
    buf = poke(buf, 0x3C, u32le(pe_off))
    buf = poke(buf, pe_off, "PE\0\0")
    buf = poke(buf, pe_off + 6, u16le(#secs))
    buf = poke(buf, pe_off + 20, u16le(OPTSIZE))
    local at = pe_off + 24 + OPTSIZE
    for _, sec in ipairs(secs) do
        buf = poke(buf, at + 8, u32le(sec.vsize))
        buf = poke(buf, at + 12, u32le(sec.vaddr))
        buf = poke(buf, at + 16, u32le(sec.rawsize))
        buf = poke(buf, at + 20, u32le(sec.rawoff))
        buf = poke(buf, at + 36, u32le(sec.chars))
        buf = poke(buf, sec.rawoff, string.rep(sec.fill, sec.rawsize))
        at = at + 40
    end

    assert(native.pe_machine(buf) == 0, "zeroed PE machine field not read as 0")
    assert(native.pe_machine(poke(buf, pe_off + 4, u16le(0x8664))) == 0x8664,
        "x64 PE machine not read")
    assert(native.pe_machine(poke(buf, pe_off + 4, u16le(0x014c))) == 0x014c,
        "i386 PE machine not read")
    assert(native.pe_machine("not a pe image at all, nope") == nil, "non-PE parsed as PE")
    assert(native.pe_machine(buf:sub(1, 0x40)) == nil, "truncated PE parsed as PE")

    local seg = assert(native.exec_segment(buf), "PE exec segment not parsed")
    assert(seg.length == 0x200 and seg.bytes == string.rep("T", 0x200),
        "exec segment is not the first executable section with >= 256 raw bytes")

    local segs = assert(native.data_segments(buf), "PE data segments not parsed")
    assert(#segs == 2 and segs[1].offset == 0x600 and segs[1].size == 0x200
        and segs[2].offset == 0x800 and segs[2].size == 0x200,
        "data segments are not the non-executable sections in order")

    local secret = string.rep("K", 32)
    assert(native.text_digest(buf, secret), "PE text digest failed")
    -- The seal slots sit in .rdata: zeroing them must change the data
    -- digest, and digesting the pre-zeroed buffer must reproduce it.
    local plain = assert(native.data_digest(buf, secret, {}))
    local slotted = assert(native.data_digest(buf, secret, { 0x600 + 16 }))
    assert(slotted ~= plain, "slot zeroing did not affect the PE data digest")
    local zeroed = poke(buf, 0x600 + 16, string.rep("\0", 32))
    assert(native.data_digest(zeroed, secret, {}) == slotted,
        "slotted digest does not match the pre-zeroed buffer")
    -- Debug directory in .rdata: one CodeView entry whose TimeDateStamp
    -- and RSDS GUID carry the per-link stamp GNU ld writes -- the variance
    -- the data seal zeroes on both sides.
    local opt0 = pe_off + 24
    buf = poke(buf, opt0, u16le(0x20B))                     -- PE32+ optional magic
    buf = poke(buf, opt0 + 108, u32le(16))                  -- NumberOfRvaAndSizes
    buf = poke(buf, opt0 + 112 + 48, u32le(0x3000 + 0x40))  -- debug dir RVA (.rdata)
    buf = poke(buf, opt0 + 112 + 52, u32le(28))             -- debug dir size
    local entry = 0x600 + 0x40                              -- file offset of the entry
    buf = poke(buf, entry + 4, u32le(0x11223344))           -- TimeDateStamp
    buf = poke(buf, entry + 12, u32le(2))                   -- Type = CodeView
    buf = poke(buf, entry + 16, u32le(24))                  -- SizeOfData
    buf = poke(buf, entry + 24, u32le(0x600 + 0x80))        -- PointerToRawData
    buf = poke(buf, 0x600 + 0x80, "RSDS" .. string.rep("G", 16))

    local ranges = native.pe_data_zero_ranges(buf)
    assert(#ranges == 2
        and ranges[1].offset == entry + 4 and ranges[1].size == 4
        and ranges[2].offset == 0x680 + 4 and ranges[2].size == 16,
        "PE debug zero ranges are not the timestamp and the RSDS GUID")
    local stamped = assert(native.data_digest(buf, secret, {}, ranges))
    assert(stamped ~= plain, "debug stamps did not affect the PE data digest")
    local unstamped = poke(buf, entry + 4, u32le(0))
    unstamped = poke(unstamped, 0x680 + 4, string.rep("\0", 16))
    assert(native.data_digest(unstamped, secret, {}) == stamped,
        "zero-ranged digest does not match the pre-zeroed buffer")

    -- Export directory stamp (.edata TimeDateStamp): GNU ld stamps the
    -- link time there too -- the 0xb404 failure in the MinGW report.
    buf = poke(buf, opt0 + 112, u32le(0x3000 + 0xC0))     -- export dir RVA (.rdata)
    buf = poke(buf, 0x600 + 0xC0 + 4, u32le(0x11223344))  -- its TimeDateStamp
    ranges = native.pe_data_zero_ranges(buf)
    assert(#ranges == 3 and ranges[1].offset == 0x600 + 0xC0 + 4
        and ranges[1].size == 4,
        "export directory stamp is not the first PE zero range")
    stamped = assert(native.data_digest(buf, secret, {}, ranges))
    unstamped = poke(buf, entry + 4, u32le(0))
    unstamped = poke(unstamped, 0x680 + 4, string.rep("\0", 16))
    unstamped = poke(unstamped, 0x600 + 0xC0 + 4, u32le(0))
    assert(native.data_digest(unstamped, secret, {}) == stamped,
        "export-stamped digest does not match the pre-zeroed buffer")

    assert(native.exec_segment(buf:sub(1, 0x90)) == nil, "truncated PE parsed as a module")
end)

if not COMPILER then
    skip("C and Lua derive the same key", "no C compiler")
    skip("native build refuses to open without its module", "no C compiler")
    skip("module built from another secret cannot open the artifact", "no C compiler")
    skip("embedded module ships inside the artifact", "no C compiler")
    skip("a token pinned to another machine builds, and refuses to run here", "no C compiler")
else
    local LIB = DIR .. "/libox.so"
    local other_key = OTHER_KEY

    local ffi = require("ffi")
    pcall(ffi.cdef, [[uint32_t ox_abi(void);
        uint32_t ox_build_expires(void);
        int ox_step(uint32_t, uint32_t*);
        int ox_open(const uint8_t*, size_t, uint32_t, uint32_t*);
        int ox_check(const uint8_t*, size_t, const uint8_t*, size_t);
        int ox_beat(uint32_t);
        int ox_hwid(uint8_t*);
        int ox_guard(void);
        int ox_unpack(const uint8_t*, size_t, const uint32_t*, size_t, const uint32_t*,
                      const char*, size_t, uint32_t, uint32_t,
                      uint8_t*, size_t, size_t*, uint32_t*);
        int ox_runtime_chunk(uint32_t, uint8_t*, size_t, size_t*, uint32_t*);
        int fork(void);
        long ptrace(int, int, void*, void*);
        int waitpid(int, int*, int);
        void _exit(int);
        int mprotect(void*, size_t, int);]])

    test("C and Lua derive the same key", function()
        build_module(LIB, SECRET)
        local lib = ffi.load(LIB)
        assert(lib.ox_abi() == require("tools.luavm").NATIVE_ABI,
            "unexpected ABI: " .. lib.ox_abi())
        local secret = assert(native.read_secret(SECRET))
        -- ox_open() only derives a usable key after a passed guard.
        assert(lib.ox_guard() == 0, "clean process failed the guard")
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

    test("an alphabet with a repeated symbol is rejected", function()
        -- Base64 carries information in the case, so 'A' and 'a' are different
        -- symbols; what cannot be told apart is a symbol written twice. The
        -- module must refuse such an alphabet, not decode garbage.
        local lib = ffi.load(LIB)
        assert(lib.ox_guard() == 0, "guard failed on a clean process")
        local POOL64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        local ambiguous = POOL64:sub(1, 63) .. "A"   -- 'A' twice, 'A'..'' shifted
        local blob = string.rep(POOL64:sub(1, 8), 3)
        local size_arr = ffi.new("uint32_t[1]")
        size_arr[0] = 5
        local dig_arr = ffi.new("uint32_t[1]")
        local out = ffi.new("uint8_t[64]")
        local out_len = ffi.new("size_t[1]")
        local blob_dig = ffi.new("uint32_t[1]")
        local rc = lib.ox_unpack(blob, #blob, size_arr, 1, dig_arr, ambiguous, 64,
            1, 1, out, 64, out_len, blob_dig)
        assert(rc == -1, "an ambiguous alphabet was accepted (rc " .. rc .. ")")
    end)

    test("the build tooling works from any directory", function()
        -- native/build-windows.bat does `cd native` and then calls
        -- tools/native.lua, which used to resolve tools.* against the current
        -- directory and fail with "module 'tools.chacha' not found".
        local target = DIR .. "/cwd.key"
        local ok = sh(string.format("cd native && '%s' ../tools/native.lua gen '%s' >/dev/null 2>&1",
            INTERP, target))
        assert(ok, "tools/native.lua failed when started from native/")
        local secret = read_file(target)
        assert(secret and #secret == 32, "the secret was not written")
    end)

    test("C and Lua unpack the same runtime blob", function()
        local lib = ffi.load(LIB)
        assert(lib.ox_guard() == 0, "clean process failed the guard")

        -- Independent encoders, written the way tools/luavm.lua writes them.
        -- Base64, case-sensitive, the same 64 symbols the builder shuffles.
        local POOL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        local function digest(text, key)
            local h = 5381
            for i = 1, #text do h = (h * 31 + text:byte(i) + (key or 0)) % 2147483647 end
            return h
        end
        -- Mirror of the builder's key stream (tools/luavm.lua, xor_bytes):
        -- xorshift32 seeded with the whole key, one step per byte. The old
        -- additive form was key%256, an eight-bit key in disguise.
        local function xor_bytes(text, key)
            local bxor, lshift, rshift = bit.bxor, bit.lshift, bit.rshift
            local out = {}
            local x = key % 4294967296
            if x == 0 then x = 1 end
            for i = 1, #text do
                x = bxor(x, lshift(x, 13))
                x = bxor(x, rshift(x, 17))
                x = bxor(x, lshift(x, 5))
                out[i] = string.char(bxor(text:byte(i), x % 256))
            end
            return table.concat(out)
        end
        local function b64(text, alpha)
            local out = {}
            for i = 1, #text, 3 do
                local v = (text:byte(i) or 0) * 65536 + (text:byte(i + 1) or 0) * 256 +
                    (text:byte(i + 2) or 0)
                local chunk = {}
                for k = 4, 1, -1 do
                    local idx = v % 64
                    chunk[k] = alpha:sub(idx + 1, idx + 1)
                    v = math.floor(v / 64)
                end
                out[#out + 1] = table.concat(chunk)
            end
            return table.concat(out)
        end
        -- Minimal LZSS encoder: literals plus back references. Enough to
        -- exercise both token kinds against the C decoder.
        local function lzss(text)
            local out, pos = {}, 1
            while pos <= #text do
                local flags, tokens = 0, {}
                for slot = 1, 8 do
                    if pos > #text then break end
                    local best_off, best_len = 0, 0
                    for off = 1, math.min(64, pos - 1) do
                        local len = 0
                        while len < 18 and pos + len <= #text and
                            text:byte(pos + len) == text:byte(pos - off + len) do
                            len = len + 1
                        end
                        if len > best_len then best_off, best_len = off, len end
                    end
                    flags = flags + 2 ^ (8 - slot)
                    if best_len >= 3 then
                        tokens[#tokens + 1] = string.char(math.floor(best_off / 16),
                            (best_off % 16) * 16 + (best_len - 3))
                        pos = pos + best_len
                    else
                        tokens[#tokens + 1] = text:sub(pos, pos)
                        pos = pos + 1
                    end
                end
                out[#out + 1] = string.char(flags) .. table.concat(tokens)
            end
            return table.concat(out)
        end

        math.randomseed(20261129)
        for round = 1, 12 do
            local alpha = {}
            for i = 1, 64 do alpha[i] = POOL:sub(i, i) end
            for i = 64, 2, -1 do local j = math.random(i); alpha[i], alpha[j] = alpha[j], alpha[i] end
            local alphabet = table.concat(alpha)

            local chars = {}
            for i = 1, math.random(20, 1200) do chars[i] = string.char(32 + math.random(90)) end
            local runtime = table.concat(chars)
            local packed = (round % 2 == 1) and ("\1" .. lzss(runtime)) or ("\0" .. runtime)

            local layers = math.random(1, 4)
            local part = math.ceil(#packed / layers)
            local key0 = math.random(1, 2147483646)
            local digest_key = math.random(1, 2147483646)
            local sizes, digests, blobs = {}, {}, {}
            local key = key0
            for i = 1, layers do
                local slice = packed:sub((i - 1) * part + 1, i * part)
                if #slice > 0 then
                    local d = digest(slice, digest_key)
                    sizes[#sizes + 1] = #slice
                    digests[#digests + 1] = d
                    blobs[#blobs + 1] = b64(xor_bytes(slice, key), alphabet)
                    key = (key * 131 + d) % 2147483647
                    if key == 0 then key = 1 end
                end
            end
            local blob = table.concat(blobs)
            local count, total = #sizes, 0
            local size_arr = ffi.new("uint32_t[?]", count)
            local dig_arr = ffi.new("uint32_t[?]", count)
            for i = 1, count do
                size_arr[i - 1] = sizes[i]
                dig_arr[i - 1] = digests[i]
                total = total + sizes[i]
            end

            -- Flake A (#225): this round-trip occasionally fails with rc=1 from
            -- ox_unpack on an otherwise clean module. Before blaming the
            -- decoder, look at the guard: a tripped guard is the reason the
            -- module refuses to answer at all. The rc goes into the message --
            -- on a clean test module a non-zero guard here is a finding, not a
            -- thing to skip over (the existing ox_guard assert at the top of the
            -- test stays as it is; this is the same check, re-aimed at the point
            -- that actually trips).
            local guard_rc = lib.ox_guard()
            assert(guard_rc == 0,
                string.format("guard rc %d (ox_abi %d) before the first ox_unpack", guard_rc, lib.ox_abi()))

            local out_len = ffi.new("size_t[1]")
            local blob_dig = ffi.new("uint32_t[1]")
            -- Probe with a buffer that only fits the frames: the C side reports
            -- the size the expansion needs instead of overrunning it.
            local probe = ffi.new("uint8_t[?]", total)
            local rc = lib.ox_unpack(blob, #blob, size_arr, count, dig_arr, alphabet, 64,
                key0, digest_key, probe, total, out_len, blob_dig)
            local buf, cap
            if rc == 2 then
                -- Compressed data: the probe reports how much the expansion
                -- needs, then the caller grows the buffer and repeats the call.
                assert(tonumber(out_len[0]) >= total,
                    "probe reported a size smaller than the frames: " .. tonumber(out_len[0]))
                cap = tonumber(out_len[0])
                buf = ffi.new("uint8_t[?]", cap)
                rc = lib.ox_unpack(blob, #blob, size_arr, count, dig_arr, alphabet, 64,
                    key0, digest_key, buf, cap, out_len, blob_dig)
            else
                buf, cap = probe, total
            end
            assert(rc == 0, "ox_unpack failed with " .. rc)
            assert(ffi.string(buf, tonumber(out_len[0])) == runtime,
                "decoded text differs from the reference (round " .. round .. ")")
            -- The key must not collapse to an eight-bit mask: under the old
            -- (byte + key) % 256 form, key+256 decoded to the very same text,
            -- so a payload could be opened by trying 256 keys with no module,
            -- no licence and no host binding at all.
            local wrong = ffi.new("uint8_t[?]", cap)
            local rc2 = lib.ox_unpack(blob, #blob, size_arr, count, dig_arr, alphabet, 64,
                key0 + 256, digest_key, wrong, cap, out_len, blob_dig)
            assert(rc2 == 1,
                "a key that differs by 256 decoded the payload (rc " .. tostring(rc2) .. ")")
            assert(tonumber(blob_dig[0]) == digest(blob, digest_key), "blob digest differs")

            -- The builder drops a separator into the text every few symbols, and
            -- names it as the alphabet's 65th character. The module has to skip
            -- it at exactly the same places the Lua decoder does.
            if round == 1 then
                local sep, spaced, run = "-", {}, 0
                for i = 1, #blob do
                    spaced[#spaced + 1] = blob:sub(i, i)
                    run = run + 1
                    if run == 9 and i < #blob then spaced[#spaced + 1] = sep; run = 0 end
                end
                local spaced_blob, alpha65 = table.concat(spaced), alphabet .. sep
                local rc3 = lib.ox_unpack(spaced_blob, #spaced_blob, size_arr, count, dig_arr,
                    alpha65, 65, key0, digest_key, buf, cap, out_len, blob_dig)
                assert(rc3 == 0, "a separated blob was rejected: " .. tostring(rc3))
                assert(ffi.string(buf, tonumber(out_len[0])) == runtime,
                    "the separator changed the decoded text")
                assert(tonumber(blob_dig[0]) == digest(spaced_blob, digest_key),
                    "the blob digest must cover the separators too")
                local rc4 = lib.ox_unpack(spaced_blob, #spaced_blob, size_arr, count, dig_arr,
                    alpha65 .. ".", 66, key0, digest_key, buf, cap, out_len, blob_dig)
                assert(rc4 ~= 0, "a 66 character alphabet was accepted")
            end

            -- One substituted character must be rejected by the frame digest.
            -- The last group of symbols is the only one that can carry a padding
            -- byte beyond the declared size (four symbols encode three bytes),
            -- and a change there leaves the frames intact by construction: the
            -- artifact catches it with the blob digest instead. So the sample
            -- stays in front of the last group.
            local at = math.random(math.max(1, #blob - 4))
            local cur = blob:sub(at, at)
            local next_char = alphabet:sub((alphabet:find(cur, 1, true) or 0) % 64 + 1,
                (alphabet:find(cur, 1, true) or 0) % 64 + 1)
            local broken = blob:sub(1, at - 1) .. next_char .. blob:sub(at + 1)
            if broken ~= blob then
                local rc2 = lib.ox_unpack(broken, #broken, size_arr, count, dig_arr, alphabet, 64,
                    key0, digest_key, buf, cap, out_len, blob_dig)
                assert(rc2 == 1, "corrupted blob was accepted: " .. tostring(rc2))
            end
        end
    end)

    -- ------------------------------------------------------------ Phase B ---
    -- The oxvm build: the seal compare, the frame decision and the lease
    -- decision run in the bytecode machine (native/ox_vm.inc) instead of C.
    -- Pinned here: a VM build answers exactly like the plain one; a blob that
    -- was built for another key is refused instead of decoded; a truncated one
    -- is refused instead of decoded or crashed on; a module compiled against a
    -- header from another secret refuses everything (fail-closed); and a VM
    -- build whose header is missing does not compile at all.

    local VM_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    local function b64_encode(s, alpha)
        local out = {}
        for i = 1, #s, 3 do
            local v = (s:byte(i) or 0) * 65536 + (s:byte(i + 1) or 0) * 256 +
                (s:byte(i + 2) or 0)
            local chunk = {}
            for k = 4, 1, -1 do
                local idx = v % 64
                chunk[k] = alpha:sub(idx + 1, idx + 1)
                v = math.floor(v / 64)
            end
            out[#out + 1] = table.concat(chunk)
        end
        return table.concat(out)
    end

    local function frame_stream(s, key)
        local bxor, lshift, rshift = bit.bxor, bit.lshift, bit.rshift
        local out = {}
        local x = key % 4294967296
        if x == 0 then x = 1 end
        for i = 1, #s do
            x = bxor(x, lshift(x, 13))
            x = bxor(x, rshift(x, 17))
            x = bxor(x, lshift(x, 5))
            out[i] = string.char(bxor(s:byte(i), x % 256))
        end
        return table.concat(out)
    end

    local function frame_digest(s, key)
        local h = 5381
        for i = 1, #s do h = (h * 31 + s:byte(i) + (key or 0)) % 2147483647 end
        return h
    end

    -- A payload in the shape the builder emits: chained frames, each the text
    -- behind its "\0"/"\1" tag, keystream per frame, base64 over the lot.
    local function make_payload(text, slices, key0, digest_key)
        local sizes, digests, blobs = {}, {}, {}
        -- The tag is on the payload, not on every frame: unpack_core drops one
        -- byte at the front, and the frames are slices of the tagged text.
        local whole = "\0" .. text
        local part = math.ceil(#whole / slices)
        local k = key0
        for i = 1, slices do
            local framed = whole:sub((i - 1) * part + 1, i * part)
            if #framed > 0 then
                local d = frame_digest(framed, digest_key)
                sizes[#sizes + 1], digests[#digests + 1] = #framed, d
                blobs[#blobs + 1] = b64_encode(frame_stream(framed, k), VM_ALPHA)
                k = (k * 131 + d) % 2147483647
                if k == 0 then k = 1 end
            end
        end
        return table.concat(blobs), sizes, digests
    end

    local function unpack_with(lib, blob, sizes, digests, key, digest_key)
        local n = #sizes
        local size_arr = ffi.new("uint32_t[?]", n)
        local dig_arr = ffi.new("uint32_t[?]", n)
        local total = 0
        for i = 1, n do
            size_arr[i - 1] = sizes[i]
            dig_arr[i - 1] = digests[i]
            total = total + sizes[i]
        end
        local cap = total + 4096
        local buf = ffi.new("uint8_t[?]", cap)
        local out_len = ffi.new("size_t[1]")
        local blob_dig = ffi.new("uint32_t[1]")
        local rc = lib.ox_unpack(blob, #blob, size_arr, n, dig_arr, VM_ALPHA, 64,
            key, digest_key, buf, cap, out_len, blob_dig)
        if rc ~= 0 then return rc, nil end
        return rc, ffi.string(buf, tonumber(out_len[0]))
    end

    test("the VM header is deterministic per secret and differs across secrets", function()
        local secret = assert(native.read_secret(SECRET))
        local other = assert(native.read_secret(OTHER_KEY))
        assert(native.vm_header(secret) == native.vm_header(secret),
            "the same secret drew two different headers")
        local header = native.vm_header(secret)
        assert(native.vm_header(other) ~= header, "two secrets share a VM header")
        -- Not just the masked bytes: the alphabet itself is per secret, and it
        -- is a permutation of the five-bit space (every opcode distinct).
        local a, b = native.vm_opmap(secret), native.vm_opmap(other)
        assert(table.concat(a.slots, ",") ~= table.concat(b.slots, ","),
            "two secrets share an opcode alphabet")
        local seen = {}
        for id = 0, native.VM_OP_COUNT - 1 do
            local byte = a.byte_of[native.VM_ORDER[id + 1]]
            assert(byte >= 0 and byte <= 31, "opcode outside the five-bit space")
            assert(not seen[byte], "two opcodes share a byte in this build")
            seen[byte] = true
        end
        -- And the header carries no plaintext opcode order: the blob is masked,
        -- so the first program's bytes are not the assembler's output.
        local progs = native.vm_programs(secret)
        local clear = table.concat(progs[1].code, ",")
        local masked_start = header:match("ox_vm_blob%[%d+%] = {%s*(0x%x%x)")
        assert(masked_start, "the header has no blob")
        assert(tonumber(masked_start, 16) ~= progs[1].code[1],
            "the blob in the header is the plain program")
        assert(#clear > 0)
    end)

    test("the assembled programs do what the C cores do", function()
        local secret = assert(native.read_secret(SECRET))
        local opmap = native.vm_opmap(secret)
        local progs = native.vm_programs(secret)
        local function run(index, args, bufs)
            return native.vm_interpret(progs[index].code, progs[index].len, opmap, args, bufs)
        end
        -- core 1: seal/guard tag compare, 32 bytes, sum of differences
        local mac, sealed = {}, {}
        for i = 1, 32 do mac[i], sealed[i] = (i * 7) % 256, (i * 7) % 256 end
        local out = { 0 }
        assert(run(1, nil, { mac, sealed, out }) == 1, "equal tags did not compare equal")
        assert(out[1] == 1, "the program did not publish its answer")
        for at = 1, 32 do
            local copy = {}
            for i = 1, 32 do copy[i] = sealed[i] end
            copy[at] = (copy[at] + 1) % 256
            out[1] = 0
            assert(run(1, nil, { mac, copy, out }) == 0,
                "a tag differing in byte " .. at .. " compared equal")
        end
        -- core 2: the frame decision
        assert(run(2, { 7, 7 }) == 1, "equal digests did not authenticate")
        assert(run(2, { 7, 8 }) == 0, "different digests authenticated")
        assert(run(2, { 0, 0 }) == 1, "two zero digests did not compare equal")
        -- core 3: the lease decision (expires, now)
        local cases = {
            { 0, 100, 1 }, { 100, 0, 1 }, { 100, 101, 1 }, { 100, 100, 0 },
            { 100, 99, 0 }, { 4294967295, 4294967294, 0 }, { 1, 4294967295, 1 },
        }
        for _, case in ipairs(cases) do
            assert(run(3, { case[1], case[2] }) == case[3],
                string.format("lease(%d, %d) answered %s, wanted %d", case[1], case[2],
                    tostring(run(3, { case[1], case[2] })), case[3]))
        end
    end)

    if not COMPILER then
        skip("a VM build answers like the plain build", "no C compiler")
        skip("only the build's own payload decodes", "no C compiler")
        skip("a truncated payload is refused", "no C compiler")
        skip("a VM header from another secret refuses everything", "no C compiler")
        skip("a VM build without its header does not compile", "no C compiler")
    else
        local PLAIN_LIB = DIR .. "/libox_plain.so"
        local VM_LIB = DIR .. "/libox_vm.so"
        local VM_OTHER_LIB = DIR .. "/libox_vm_other.so"

        test("a VM build answers like the plain build", function()
            build_module(PLAIN_LIB, SECRET)
            build_module(VM_LIB, SECRET, nil, nil, nil, nil, true)
            local plain, vm = ffi.load(PLAIN_LIB), ffi.load(VM_LIB)
            assert(vm.ox_abi() == plain.ox_abi(), "the two builds disagree on the ABI")
            assert(vm.ox_guard() == 0, "the VM build failed its own guard")
            assert(plain.ox_guard() == 0, "the plain build failed its own guard")
            local ha, hb = ffi.new("uint8_t[32]"), ffi.new("uint8_t[32]")
            assert(plain.ox_hwid(ha) == 0 and vm.ox_hwid(hb) == 0, "ox_hwid failed")
            assert(ffi.string(ha, 32) == ffi.string(hb, 32),
                "the two builds report different machine ids")
            for _, extra in ipairs({ 0, 1, 777, 2147483646 }) do
                local salt = native.new_salt()
                local oa, ob = ffi.new("uint32_t[1]"), ffi.new("uint32_t[1]")
                assert(plain.ox_open(salt, 16, extra, oa) == 0, "plain ox_open failed")
                assert(vm.ox_open(salt, 16, extra, ob) == 0, "VM ox_open failed")
                assert(tonumber(oa[0]) == tonumber(ob[0]),
                    "the VM build derived a different key (" .. extra .. ")")
            end
        end)

        test("only the build's own payload decodes", function()
            local vm = ffi.load(VM_LIB)
            assert(vm.ox_guard() == 0, "clean process failed the guard")
            local text = {}
            for i = 1, 900 do text[i] = ("chunk %d of the payload; "):format(i) end
            text = table.concat(text)
            local blob, sizes, digests = make_payload(text, 3, 123456789, 987654321)

            local rc, got = unpack_with(vm, blob, sizes, digests, 123456789, 987654321)
            assert(rc == 0, "the VM build refused its own payload: " .. tostring(rc))
            assert(got == text, "the VM build decoded the payload wrong")

            -- Another key is another build's payload: the frame must not
            -- authenticate, and nothing may be handed back.
            for _, wrong in ipairs({ 123456788, 123456790, 1 }) do
                local rc2, got2 = unpack_with(vm, blob, sizes, digests, wrong, 987654321)
                assert(rc2 == 1, "a foreign payload was accepted (rc " .. tostring(rc2) .. ")")
                assert(got2 == nil, "a foreign payload produced output")
            end
            -- Same, one layer up: the payload's own digest key.
            local rc3 = unpack_with(vm, blob, sizes, digests, 123456789, 987654322)
            assert(rc3 == 1, "a payload with the wrong digest key was accepted")
            -- And the plain build decodes the same blob to the same text: the
            -- machine and the C core answer identically, not just plausibly.
            local plain = ffi.load(PLAIN_LIB)
            assert(plain.ox_guard() == 0, "plain guard failed")
            local rc4, got4 = unpack_with(plain, blob, sizes, digests, 123456789, 987654321)
            assert(rc4 == 0 and got4 == text, "the plain build disagrees with the VM build")
        end)

        test("a truncated payload is refused", function()
            local vm = ffi.load(VM_LIB)
            assert(vm.ox_guard() == 0, "clean process failed the guard")
            local text = ("abcdefghij"):rep(400)
            local blob, sizes, digests = make_payload(text, 2, 424242, 242424)
            for _, cut in ipairs({ 1, 2, 3, 4, 5, 17, 100, math.floor(#blob / 2),
                #blob - 4, #blob - 1 }) do
                local shorter = blob:sub(1, cut)
                local rc = unpack_with(vm, shorter, sizes, digests, 424242, 242424)
                assert(rc ~= 0 and rc ~= 2, "a payload cut at " .. cut .. " was decoded")
            end
            -- A truncated *frame table* (sizes longer than the blob can fill)
            -- must be refused the same way.
            local sizes2 = { sizes[1], sizes[2] }
            local digests2 = { digests[1], digests[2] }
            local rc = unpack_with(vm, blob:sub(1, math.floor(#blob / 3)), sizes2, digests2,
                424242, 242424)
            assert(rc == 1, "a truncated frame set was accepted")
        end)

        test("a VM header from another secret refuses everything", function()
            -- The pairing failure this phase has to survive: the module is the
            -- build's own (ox_secret.h matches), only ox_vm.inc was drawn for a
            -- different key. The programs then decode to noise; the machine
            -- faults, and a fault has to mean "not equal" / "refused", never a
            -- clean answer and never a crash.
            local other = assert(native.read_secret(OTHER_KEY))
            build_module(VM_OTHER_LIB, SECRET, nil, nil, nil, nil, native.vm_header(other))
            local lib = ffi.load(VM_OTHER_LIB)
            assert(lib.ox_guard() == 0, "the guard refused the module outright")
            local text = ("paired payload "):rep(200)
            local blob, sizes, digests = make_payload(text, 2, 555, 556)
            local rc, got = unpack_with(lib, blob, sizes, digests, 555, 556)
            assert(rc == 1, "a foreign VM header still decoded the payload (rc " ..
                tostring(rc) .. ")")
            assert(got == nil, "a foreign VM header produced output")
        end)

        test("a VM build without its header does not compile", function()
            -- No fallback path: -DOX_VM and no ox_vm.inc is the #error in
            -- native/ox.c, not a module that quietly runs the C cores.
            local work = DIR .. "/novm"
            sh("mkdir -p '" .. work .. "'")
            local key = assert(native.read_secret(SECRET))
            write_file(work .. "/ox_secret.h", native.header(key))
            write_file(work .. "/ox.c", read_file("native/ox.c"))
            os.remove(work .. "/ox_vm.inc")
            local cmd = COMPILER .. " -O2 -fPIC " .. SHARED .. " -DOX_VM -o '" ..
                work .. "/x.so' '" .. work .. "/ox.c' 2>&1"
            local pipe = io.popen(cmd .. "; echo __rc=$?")
            local output = pipe:read("*a")
            pipe:close()
            local code = tonumber(output:match("__rc=(%d+)"))
            assert(code ~= 0, "a VM build compiled without native/ox_vm.inc")
            assert(output:find("ox_vm.inc", 1, true),
                "the failure does not name the missing header: " .. output:sub(1, 300))
        end)
    end

    test("C verifies tokens exactly like the Lua mirror", function()
        local lib = ffi.load(LIB)
        local secret = assert(native.read_secret(SECRET))
        local tag = native.tag_for("demo")
        local token = native.issue(secret, { days = 30, tag = "demo" })
        assert(lib.ox_check(token, #token, tag, #tag) == 0, "valid token rejected by C")
        assert(lib.ox_check(token:sub(1, 32) .. string.rep("\1", 32), 64, tag, 8) ~= 0,
            "tampered token accepted by C")
        assert(lib.ox_check(native.issue(secret, { expires = os.time() - 5, tag = "demo" }), 64, tag, 8) ~= 0,
            "expired token accepted by C")
        assert(lib.ox_check(token, 64, native.tag_for("other"), 8) ~= 0,
            "token accepted for another tag by C")
        local foreign = native.issue(secret, { days = 1, tag = "demo", hwid = string.rep("\9", 16) })
        assert(lib.ox_check(foreign, 64, tag, 8) ~= 0, "token pinned elsewhere accepted by C")
        assert(lib.ox_check(token, 63, tag, 8) ~= 0, "short token accepted by C")
    end)

    test("ox_hwid says whether the id is a real one, and a fallback id binds nothing", function()
        -- The id is one of two things: a real per-machine source, or a fallback
        -- (hostname, a volume serial, a constant). Only the first may be bound
        -- to: a fallback is the same on every machine that failed to read its
        -- own, so a token "bound to the machine" would accept all of them.
        local lib = ffi.load(LIB)
        local out = ffi.new("uint8_t[16]")
        local rc = lib.ox_hwid(out)
        assert(rc == 0 or rc == 1, "ox_hwid returned an unexpected code: " .. tostring(rc))

        local handle = io.open("/etc/machine-id", "rb") or io.open("/var/lib/dbus/machine-id", "rb")
        if handle then
            handle:close()
            -- A host that has a real id must report it as one. This is the half
            -- that fails if g_machine_id_strong stops being set on the Linux path.
            assert(rc == 0, "a host with machine-id still reported a fallback id")
        end
        local again = ffi.new("uint8_t[16]")
        assert(lib.ox_hwid(again) == rc, "the code changed between two calls")
        for i = 0, 15 do
            assert(out[i] == again[i], "the id changed between two calls")
        end

        -- The module has one answer per host kind: a strong id accepts a
        -- machine-bound token, a fallback id refuses it (-8), so a token
        -- "bound to the machine" is never accepted on a host where the id is
        -- the same constant everywhere. Assert the invariant for the host we
        -- are on; the bytes match on either one (the Lua helper mirrors
        -- ox.c's machine_id()).
        local secret = assert(native.read_secret(SECRET))
        local token = native.issue(secret, { days = 1, tag = "demo", hwid = native.machine_hwid() })
        if rc == 0 then
            assert(lib.ox_check(token, 64, native.tag_for("demo"), 8) == 0,
                "a token pinned to this (strong-id) machine was refused: rc=" .. tostring(rc))
        else
            assert(lib.ox_check(token, 64, native.tag_for("demo"), 8) ~= 0,
                "a token was accepted while the host reports a fallback id")
        end
    end)

    test("a rejected license poisons the payload key", function()
        local lib = ffi.load(LIB)
        local secret = assert(native.read_secret(SECRET))
        local tag = native.tag_for("demo")
        local salt, extra = native.new_salt(), 424242
        local out = ffi.new("uint32_t[1]")

        assert(lib.ox_guard() == 0, "clean process failed the guard")
        local token = native.issue(secret, { days = 1, tag = "demo" })
        assert(lib.ox_check(token, 64, tag, 8) == 0)
        assert(lib.ox_open(salt, 16, extra, out) == 0)
        local good = tonumber(out[0])
        assert(good == (native.kdf(secret, salt) + extra + native.ticket(secret, token)) % native.MOD,
            "clean key is wrong: the ticket is not folded in")

        assert(lib.ox_check(string.rep("\0", 64), 64, tag, 8) ~= 0)
        lib.ox_open(salt, 16, extra, out)
        local poisoned = tonumber(out[0])
        assert(poisoned ~= good, "rejected license still derived the right key")
        assert(poisoned ~= 0, "poisoned key must stay in range")
        lib.ox_open(salt, 16, extra, out)
        assert(tonumber(out[0]) == poisoned, "poisoned key is not stable")

        -- the heartbeat notices a licence that expired and a wound-back clock
        assert(lib.ox_check(native.issue(secret, { days = 1, tag = "demo" }), 64, tag, 8) == 0)
        local now = os.time()
        assert(lib.ox_beat(now) == 0, "clean beat failed")
        -- The delta rule is a few seconds now, not five minutes: a clock stepped
        -- back by a minute between two beats is not an adjustment.
        assert(lib.ox_beat(now - 60) ~= 0, "a one-minute rollback was accepted")
        assert(lib.ox_beat(now) ~= 0, "poisoned beat still reported alive")
    end)

    test("a frozen wall clock is caught while CPU time runs", function()
        -- ox_beat compares two clocks: the caller's os.time() and the module's
        -- clock(). Stopping one does not stop the other, so a frozen wall clock
        -- shows up as CPU seconds passing with now standing still.
        local copy = DIR .. "/libox_freeze.so"
        assert(sh("cp '" .. LIB .. "' '" .. copy .. "'"))
        local lib = ffi.load(copy)
        local secret = assert(native.read_secret(SECRET))
        local tag = native.tag_for("demo")
        assert(lib.ox_guard() == 0, "clean process failed the guard")
        assert(lib.ox_check(native.issue(secret, { days = 1, tag = "demo" }), 64, tag, 8) == 0)
        local now = os.time()
        assert(lib.ox_beat(now) == 0, "clean beat failed")

        local started = os.clock()
        local alive = true
        while os.clock() - started < 2.6 do
            if lib.ox_beat(now) ~= 0 then alive = false; break end
        end
        assert(not alive, "a frozen wall clock was accepted for 2.6 s of CPU")

        -- A clock that moves again is not punished: fresh copy, moving now.
        local moving = DIR .. "/libox_moving.so"
        assert(sh("cp '" .. LIB .. "' '" .. moving .. "'"))
        local other = ffi.load(moving)
        assert(other.ox_guard() == 0)
        assert(other.ox_check(native.issue(secret, { days = 1, tag = "demo" }), 64, tag, 8) == 0)
        for step = 1, 40 do
            assert(other.ox_beat(now + step) == 0, "a moving clock was rejected at step " .. step)
        end
    end)

    test("a build that never calls ox_guard cannot derive the payload key", function()
        -- Fresh copy: the module keeps its state per loaded instance.
        local copy = DIR .. "/libox_noguard.so"
        assert(sh("cp '" .. LIB .. "' '" .. copy .. "'"))
        local lib = ffi.load(copy)
        local secret = assert(native.read_secret(SECRET))
        local salt, extra = native.new_salt(), 31337
        local out = ffi.new("uint32_t[1]")

        -- The attack this locks out: delete the __nx.ox_guard() line from the
        -- loader and keep the payload. Nobody ran the guard, so the key must
        -- not be the real one.
        assert(lib.ox_open(salt, 16, extra, out) == 0)
        assert(tonumber(out[0]) ~= (native.kdf(secret, salt) + extra) % native.MOD,
            "payload key survived a missing ox_guard() call")

        -- After a passed guard the same call is honest again.
        assert(lib.ox_guard() == 0, "clean process failed the guard")
        assert(lib.ox_open(salt, 16, extra, out) == 0)
        assert(tonumber(out[0]) == (native.kdf(secret, salt) + extra) % native.MOD,
            "clean key is wrong after the guard")
    end)

    test("the ticket is part of the key: no ox_check means no honest key", function()
        local secret = assert(native.read_secret(SECRET))
        local tag = native.tag_for("demo")
        local salt, extra = native.new_salt(), 5150
        local out = ffi.new("uint32_t[1]")

        -- Instance A: a proper check, so the ticket is folded in.
        local copy_a = DIR .. "/libox_ticket_a.so"
        assert(sh("cp '" .. LIB .. "' '" .. copy_a .. "'"))
        local a = ffi.load(copy_a)
        assert(a.ox_guard() == 0)
        local token = native.issue(secret, { days = 1, tag = "demo" })
        assert(a.ox_check(token, 64, tag, 8) == 0)
        assert(a.ox_open(salt, 16, extra, out) == 0)
        local licensed = tonumber(out[0])
        assert(licensed == (native.kdf(secret, salt) + extra + native.ticket(secret, token)) % native.MOD,
            "the licensed key does not match kdf + extra + ticket")

        -- Instance B: the same module, but the loader never called ox_check.
        local copy_b = DIR .. "/libox_ticket_b.so"
        assert(sh("cp '" .. LIB .. "' '" .. copy_b .. "'"))
        local b = ffi.load(copy_b)
        assert(b.ox_guard() == 0)
        assert(b.ox_open(salt, 16, extra, out) == 0)
        assert(tonumber(out[0]) == (native.kdf(secret, salt) + extra) % native.MOD,
            "a build without ox_check must derive the ticket-free key")
        assert(tonumber(out[0]) ~= licensed,
            "deleting ox_check left the licensed key intact")
    end)

    test("a build lease compiled into the module poisons the key after its date", function()
        local secret = assert(native.read_secret(SECRET))
        local salt, extra = native.new_salt(), 2024
        local out = ffi.new("uint32_t[1]")
        local honest = (native.kdf(secret, salt) + extra) % native.MOD

        local past = os.time() - 60
        local expired_lib = DIR .. "/libox_expired.so"
        build_module(expired_lib, SECRET, "-DOX_BUILD_EXPIRES=" .. past)
        local expired = ffi.load(expired_lib)
        assert(tonumber(expired.ox_build_expires()) == past, "the lease is not readable from the module")
        assert(expired.ox_guard() == 0, "clean process failed the guard")
        assert(expired.ox_open(salt, 16, extra, out) == 0)
        assert(tonumber(out[0]) ~= honest, "an expired lease still derived the honest key")

        local future = os.time() + 3600
        local live_lib = DIR .. "/libox_lease_ok.so"
        build_module(live_lib, SECRET, "-DOX_BUILD_EXPIRES=" .. future)
        local live = ffi.load(live_lib)
        assert(live.ox_guard() == 0, "clean process failed the guard")
        assert(live.ox_open(salt, 16, extra, out) == 0)
        assert(tonumber(out[0]) == honest, "a live lease must keep the honest key")
    end)

    test("the builder refuses a module built for another ABI", function()
        -- A stale native\ox.dll (the Windows script used to keep one) packages
        -- fine and then dies on the target with "native module mismatch", after
        -- shipping. The build has to say it instead.
        local stale = DIR .. "/libox_stale_abi.so"
        build_module_with_abi(stale, "0x0002000d")
        for _, embed in ipairs({ false, true }) do
            local ok, err = pcall(protect.protect, "return 6 * 7", {
                preset = "max", seed = 43, native_lib = stale, native_secret = SECRET,
                native_embed = embed,
            })
            assert(not ok, "a module with another ABI was packaged (embed=" .. tostring(embed) .. ")")
            err = tostring(err)
            assert(err:find("ABI", 1, true), "wrong message: " .. err)
            local wanted = string.format("0x%08x", require("tools.luavm").NATIVE_ABI)
            assert(err:find("0x0002000d", 1, true) and err:find(wanted, 1, true),
                "the message does not name both ABIs: " .. err)
            assert(err:find("rebuild", 1, true), "the message does not say what to do: " .. err)
        end
        -- The control: the module from this tree still builds.
        local fresh = DIR .. "/libox_abi_ok.so"
        build_module(fresh, SECRET)
        local ok = pcall(protect.protect, "return 6 * 7", {
            preset = "max", seed = 43, native_lib = fresh, native_secret = SECRET,
        })
        assert(ok, "a module with the current ABI was refused")
    end)

    test("the builder refuses a module whose lease is already over", function()
        local secret = assert(native.read_secret(SECRET))
        local expired_lib = DIR .. "/libox_expired.so"
        if not read_file(expired_lib) then
            build_module(expired_lib, SECRET, "-DOX_BUILD_EXPIRES=" .. (os.time() - 60))
        end
        local ok, err = pcall(protect.protect, "return 1", {
            preset = "max", seed = 41, native_lib = expired_lib, native_secret = SECRET,
        })
        assert(not ok and tostring(err):find("expired", 1, true),
            "the builder packaged a dead module: " .. tostring(err))
        assert(secret and #secret == 32)
    end)

    test("a licensed build dies when the ox_check call is deleted", function()
        local secret = assert(native.read_secret(SECRET))
        -- A machine-bound token can never validate on a fallback-id host (by
        -- design), and this test needs the build to run before it deletes
        -- ox_check. Bind only where the binding means something -- the
        -- property under test (a deleted check yields a useless key) is
        -- independent of the pin.
        local hwid = native.machine_hwid()
        local probe = ffi.new("uint8_t[16]")
        if ffi.load(LIB).ox_hwid(probe) ~= 0 then hwid = nil end
        local token = native.issue(secret, { days = 1, tag = "demo", hwid = hwid })
        local artifact = DIR .. "/app.ticket.lua"
        write_file(artifact, protect.protect("return 6 * 7", {
            preset = "max", seed = 42, native_lib = LIB, native_secret = SECRET,
            license = native.hex(token), license_tag = "demo",
        }))
        local code, stdout = run(artifact)
        assert(code == 0, "licensed build failed: " .. stdout)

        -- The classic bypass: delete the check, keep the payload.
        local text = assert(read_file(artifact))
        local patched, hits = text:gsub("[%w_]+%.ox_check%([^%)]*%)", "")
        assert(hits > 0, "the artifact does not call ox_check at all")
        local attacked = DIR .. "/app.ticket_stripped.lua"
        write_file(attacked, patched)
        local code2, stdout2 = run(attacked)
        assert(code2 ~= 0, "a build with ox_check deleted still ran")
        -- A wrong key now fails the first frame's digest check, so the message
        -- is the integrity one; either way the artifact must not run.
        assert(stdout2:find("payload", 1, true),
            "expected a damaged payload, got: " .. stdout2)
    end)

    test("ox_step derives the per-prototype keys exactly like the builder mirror", function()
        local lib = ffi.load(LIB)
        local secret = assert(native.read_secret(SECRET))
        local salt, extra = native.new_salt(), 99
        local out = ffi.new("uint32_t[1]")
        assert(lib.ox_guard() == 0, "clean process failed the guard")
        assert(lib.ox_open(salt, 16, extra, out) == 0)
        local base = native.step_base(secret, salt)
        -- The schedule is a chain: the buffer carries the token in (zero on the
        -- first call) and the key out, so the calls go in order.
        local token = ffi.new("uint32_t[1]")
        for index = 1, 32 do
            assert(lib.ox_step(index, token) == 0, "ox_step failed")
            assert(tonumber(token[0]) == native.step(base, index),
                "C and Lua disagree on the key for prototype " .. index)
            assert(tonumber(token[0]) >= 1 and tonumber(token[0]) < native.MOD,
                "step key is out of range")
        end

        -- Each id is answered once: asking again for one already served is a
        -- wrong key, and it does not move the chain either.
        local served = tonumber(token[0])
        local replay = ffi.new("uint32_t[1]")
        replay[0] = served
        assert(lib.ox_step(7, replay) == 0)
        assert(tonumber(replay[0]) ~= native.step(base, 7),
            "ox_step answered a prototype id a second time")
        local next_key = ffi.new("uint32_t[1]")
        next_key[0] = served
        assert(lib.ox_step(33, next_key) == 0)
        assert(tonumber(next_key[0]) == native.step(base, 33),
            "a rejected replay broke the chain")

        -- Out of order is not answered: the "ask for id 3 first" harness gets a
        -- key from a different base, so its records decode to garbage.
        assert(lib.ox_open(salt, 16, extra, out) == 0, "reopen failed")
        local jump = ffi.new("uint32_t[1]")
        assert(lib.ox_step(3, jump) == 0)
        assert(tonumber(jump[0]) ~= native.step(base, 3),
            "ox_step answered an id before the ones it was waiting for")
        -- ... and a skipped-ahead call does not spoil the honest sequence.
        local honest = ffi.new("uint32_t[1]")
        for index = 1, 4 do
            assert(lib.ox_step(index, honest) == 0)
        end
        assert(tonumber(honest[0]) == native.step(base, 4),
            "a rejected jump broke the chain")
    end)

    test("a native build decodes garbage when ox_step is patched out", function()
        local artifact = DIR .. "/app.step.lua"
        write_file(artifact, protect.protect("return 6 * 7", {
            preset = "max", seed = 51, native_lib = LIB, native_secret = SECRET, native_guard = true,
        }))
        local code, stdout = run(artifact)
        assert(code == 0, "native build failed: " .. stdout)

        -- The bypass that used to work: keep the payload, neuter the key call.
        local text = assert(read_file(artifact))
        local patched, hits = text:gsub("[%w_]+%.ox_step%([%w_,]+%)", "0")
        assert(hits > 0, "the artifact does not call ox_step at all")
        local attacked = DIR .. "/app.step_stripped.lua"
        write_file(attacked, patched)
        local code2, stdout2 = run(attacked)
        assert(code2 ~= 0, "a build with ox_step neutered still ran")
        -- Which failure surfaces depends on where in the shuffled loader the
        -- neutered call sat (the module salt is drawn fresh every build), so
        -- the known decoder errors and the broken-state index error all count:
        -- what must not happen is a running program.
        local known = stdout2:find("bad bytecode operand", 1, true)
            or stdout2:find("invalid VM opcode", 1, true)
            or stdout2:find("attempt to index a nil value", 1, true)
            or stdout2:find("truncated bytecode", 1, true)
        assert(known, "expected a decoder failure, got: " .. stdout2)
    end)

    test("the cdef names only the symbols the build calls", function()
        -- A tracer that dumps the cdef string gets a map of the module API: how
        -- many entry points there are, what they take, and which features this
        -- build uses. Every artifact used to carry all of them for free; now the
        -- list is built per build and `ox_lease_until`, which nothing called, is
        -- gone. The check reads the real string: the loader obfuscates it, so a
        -- text search of the artifact proves nothing.
        local host = DIR .. "/cdef_host.lua"
        write_file(host, [[
local ffi = require("ffi")
local real = ffi.cdef
local seen = {}
package.loaded.ffi = setmetatable({
    cdef = function(text) seen[#seen + 1] = text; return real(text) end,
}, { __index = ffi })
local file = assert(io.open(arg[1], "rb"))
local code = file:read("*a"); file:close()
local chunk = assert((loadstring or load)(code))
local ok, err = pcall(chunk)
local names = {}
for name in table.concat(seen, " "):gmatch("ox_[a-z_0-9]+") do names[name] = true end
local list = {}
for name in pairs(names) do list[#list + 1] = name end
table.sort(list)
print((ok and "ok" or ("fail: " .. tostring(err))) .. " | " .. table.concat(list, " "))
os.exit(ok and 0 or 1)
]])

        local function declared(options)
            local artifact = DIR .. "/cdef.lua"
            local built = { preset = "max", seed = 61, native_lib = LIB, native_secret = SECRET }
            for key, value in pairs(options or {}) do built[key] = value end
            write_file(artifact, protect.protect("return 6 * 7", built))
            local pipe = io.popen("'" .. INTERP .. "' '" .. host .. "' '" .. artifact
                .. "' 2>&1; echo \"__rc=$?\"")
            local output = pipe:read("*a")
            pipe:close()
            local code = tonumber(output:match("__rc=(%d+)%s*$")) or -1
            local text = output:gsub("__rc=%d+%s*$", "")
            assert(code == 0, "the build did not run: " .. text)
            local set = {}
            for name in text:gmatch("ox_[a-z_0-9]+") do set[name] = true end
            return set
        end

        local plain = declared()
        for _, name in ipairs({ "ox_abi", "ox_open", "ox_guard", "ox_step", "ox_vstr",
                                "ox_build_expires" }) do
            assert(plain[name], "a plain build does not declare " .. name)
        end
        for _, name in ipairs({ "ox_check", "ox_beat", "ox_activate", "ox_activate_cached",
                                "ox_activate_cached2", "ox_cache_seal", "ox_hwid",
                                "ox_activation_nonce", "ox_lease_until", "ox_taint",
                                "ox_unpack", "ox_runtime_chunk" }) do
            assert(not plain[name], "a plain build declares " .. name .. " and never calls it")
        end

        local reader = declared({ anti_reader = true })
        assert(reader.ox_taint, "an --anti-reader build does not declare ox_taint")
        assert(not reader.ox_unpack, "an --anti-reader build declares ox_unpack")

        local loader = declared({ native_loader = true })
        assert(loader.ox_unpack, "a --native-loader build does not declare ox_unpack")
        assert(not loader.ox_taint, "a --native-loader build declares ox_taint")
    end)

    test("the offline oracle still reproduces every key (docs/oracle.md)", function()
        -- This is not a feature, it is a measured limit kept as a test: a fresh
        -- process with only the module and two numbers replays the whole key
        -- schedule without running the artifact. If it ever stops matching, the
        -- key schedule changed and docs/oracle.md has to be rewritten, not left
        -- claiming something the code no longer does.
        local artifact = DIR .. "/oracle.app.lua"
        write_file(artifact, protect.protect("return 6 * 7", {
            preset = "max", seed = 81, native_lib = LIB, native_secret = SECRET,
        }))
        local log = DIR .. "/oracle.log"

        local function run_args(path, ...)
            local command = "'" .. INTERP .. "' '" .. path .. "'"
            for _, value in ipairs({ ... }) do command = command .. " '" .. value .. "'" end
            local pipe = io.popen(command .. " 2>&1; echo \"__rc=$?\"")
            local output = pipe:read("*a")
            pipe:close()
            return tonumber(output:match("__rc=(%d+)%s*$")) or -1,
                (output:gsub("__rc=%d+%s*$", ""))
        end

        local code1, out1 = run_args("tools/oracle.lua", "log", artifact, log)
        assert(code1 == 0, "the logging pass failed: " .. out1)
        local code2, out2 = run_args("tools/oracle.lua", "replay", LIB, log)
        assert(code2 == 0, "the replay pass failed: " .. out2)
        assert(out2:find("MATCH" .. "\n", 1, true) or out2:find("MATCH", 1, true),
            "the open key did not match: " .. out2)
        local total, same = out2:match("replayed (%d+) keys without running the artifact: (%d+) match")
        assert(total and tonumber(total) > 0, "the replay printed no count: " .. out2)
        assert(total == same, string.format("only %s of %s keys replayed", tostring(same), total))
    end)

    test("--native-literals moves the module's own strings out of the file", function()
        -- Phase A, A1: every runtime literal in ox.c is an OX_LIT site. With the
        -- builder's table the module decodes each one into the calling
        -- function's stack buffer, so the registry path, the package magic and
        -- the HKDF separators stop being pointers into .rodata. Without the
        -- header the same source compiles to the plain module, literals and all:
        -- both halves are asserted here so "the strings are gone" cannot quietly
        -- become "the strings were never there".
        local dir = DIR .. "/literals"
        sh("mkdir -p '" .. dir .. "'")
        local secret = assert(native.read_secret(SECRET))
        write_file(dir .. "/ox_secret.h", native.header(secret))
        write_file(dir .. "/ox.c", assert(read_file("native/ox.c")))
        os.remove(dir .. "/ox_literals.inc")
        local source = assert(read_file("native/ox.c"))
        local sites, maxlen = native.parse_literal_sites(source)
        assert(#sites >= 20, "the literal table has only " .. #sites .. " sites")
        write_file(dir .. "/ox_literals.inc", native.literals_header(secret, sites, maxlen))

        local plain = dir .. "/libox_plain.so"
        local masked = dir .. "/libox_literals.so"
        os.remove(dir .. "/ox_literals.inc")
        assert(sh(COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. plain .. "' '" ..
            dir .. "/ox.c'"), "compiler failed for the plain module")
        write_file(dir .. "/ox_literals.inc", native.literals_header(secret, sites, maxlen))
        assert(sh(COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. masked .. "' '" ..
            dir .. "/ox.c'"), "compiler failed for the literals module")

        local plain_bytes = assert(read_file(plain))
        local masked_bytes = assert(read_file(masked))
        -- "machine-id" only exists on the non-Windows path, the package magic on
        -- the secure-online one; both are compiled into this .so on Linux and
        -- both must be gone from the masked build. The plain build is the
        -- control: if it does not carry them either, the test proves nothing.
        -- Both files are opened by the non-Windows half of ox_os_random /
        -- machine_id(), so this test only has needles on a POSIX host; on
        -- Windows the same table is exercised by the ABI/guard rows below.
        local needles = { "/etc/machine-id", "/dev/urandom" }
        local seen_plain = 0
        for _, needle in ipairs(needles) do
            if plain_bytes:find(needle, 1, true) then seen_plain = seen_plain + 1 end
            assert(not masked_bytes:find(needle, 1, true),
                "the masked module still carries " .. needle .. " verbatim")
        end
        assert(seen_plain > 0 or IS_WINDOWS, "the control build carries none of the needles")

        -- And the masked module is not a different module: same ABI, same
        -- guard, same hwid answer as the plain one.
        local ffi_ok, ffi = pcall(require, "ffi")
        if ffi_ok then
            pcall(ffi.cdef, [[int ox_abi(void); int ox_guard(void);]])
            pcall(ffi.cdef, [[int ox_hwid(unsigned char *out);]])
            local a, b = ffi.load(plain), ffi.load(masked)
            assert(a.ox_abi() == b.ox_abi(), "the masked module answers a different ABI")
            assert(b.ox_guard() == 0, "the masked module failed its own guard")
            -- ox_hwid is the row that notices a table keyed to the wrong
            -- secret: the machine id is read through the table in the masked
            -- build, so a mask from another key turns that open() into a miss
            -- and the answer drops to the fallback material (rc 1, other
            -- bytes) while ox_abi and ox_guard stay green. Compare the return
            -- code and all 16 bytes.
            local hwid_plain = ffi.new("unsigned char[16]")
            local hwid_masked = ffi.new("unsigned char[16]")
            local rc_plain = a.ox_hwid(hwid_plain)
            local rc_masked = b.ox_hwid(hwid_masked)
            assert(rc_plain == rc_masked, string.format(
                "ox_hwid answers rc %d from the plain module and %d from the masked one",
                rc_plain, rc_masked))
            assert(ffi.string(hwid_plain, 16) == ffi.string(hwid_masked, 16),
                "the masked module reports a different 16-byte hardware id than the plain one")
        end

        -- The table is a function of (secret, ox.c): same secret, same bytes;
        -- another secret, another mask.
        local again = native.literals_header(secret, sites, maxlen)
        assert(again == read_file(dir .. "/ox_literals.inc"), "the table is not deterministic")
        local other = assert(native.read_secret(OTHER_KEY))
        assert(native.literals_header(other, sites, maxlen) ~= again,
            "two secrets produced the same literal table")
    end)

    test("the compiled module does not contain the build key", function()
        -- The break this replaces: `static const unsigned char OX_SECRET[32]` put
        -- the key in .rodata, so `grep` on a leaked .so handed over the key to
        -- every artifact ever built with it. Now the shares are combined at load
        -- and wiped, and nothing in the file survives the same grep.
        local dir = DIR .. "/secretgrep"
        sh("mkdir -p '" .. dir .. "'")
        local secret = assert(native.read_secret(SECRET))
        write_file(dir .. "/ox_secret.h", native.header(secret))
        write_file(dir .. "/ox.c", assert(read_file("native/ox.c")))
        local lib = dir .. "/libox.so"
        assert(sh(COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. lib .. "' '" .. dir .. "/ox.c'"),
            "compiler failed")
        local bytes = assert(read_file(lib))
        assert(not bytes:find(secret, 1, true), "the 32-byte key is in the module verbatim")
        for i = 1, #secret - 7 do
            assert(not bytes:find(secret:sub(i, i + 7), 1, true),
                string.format("an 8-byte chunk of the key sits in the module (offset %d)", i))
        end
    end)

    test("the key is wiped for good once a reader is seen", function()
        local dir = DIR .. "/wipe"
        sh("mkdir -p '" .. dir .. "'")
        write_file(dir .. "/ox_secret.h",
            native.header(assert(native.read_secret(SECRET))))
        write_file(dir .. "/ox.c", assert(read_file("native/ox.c")))
        local lib = dir .. "/libox.so"
        -- -DOX_TEST: ox_secret_state() left the shipped surface in Phase A
        -- (nothing but this test ever read it), so the observation point now
        -- exists only in a test build.
        compile_or_die(COMPILER .. " -O2 -fPIC " .. SHARED .. " -DOX_TEST -o '" .. lib ..
            "' '" .. dir .. "/ox.c'", lib)
        pcall(ffi.cdef, "int ox_secret_state(void); void ox_taint(uint32_t);")
        local module = ffi.load(lib)
        assert(module.ox_secret_state() == 1, "the key was not built on demand")
        module.ox_taint(7)
        assert(module.ox_secret_state() == -1,
            "the key survived a detected reader: it has to be gone, not just unused")
    end)

    test("each sensor lands in its own part of the key", function()
        -- Item A from docs/advice-review-2026-12-02.md: multiple independent verdicts,
        -- each affecting its own slice of key material. Built with -DOX_TEST
        -- (the one switch for every test-only entry point); release modules do
        -- not export these at all.
        local dir = DIR .. "/sensors"
        local lib = dir .. "/libox.so"
        sh("mkdir -p '" .. dir .. "'")
        build_module(lib, SECRET, "-DOX_TEST")

        local ffi = require("ffi")
        ffi.cdef [[
            void ox_test_tamper(uint32_t bits);
            void ox_test_key(unsigned char *out);
        ]]
        local module = ffi.load(lib)
        local function key()
            local out = ffi.new("unsigned char[32]")
            module.ox_test_key(out)
            return ffi.string(out, 32)
        end
        local function distance(a, b)
            local n = 0
            for i = 1, 32 do if a:byte(i) ~= b:byte(i) then n = n + 1 end end
            return n
        end

        -- Clean module first: material equals the raw secret, so no key baked at
        -- build time changes because sensors exist (zero false positives).
        local secret = assert(read_file(SECRET))
        assert(key() == secret, "a clean module does not derive the secret itself")
        assert(module.ox_guard() == 0, "clean process failed the guard")
        local salt = native.new_salt()
        local out = ffi.new("uint32_t[1]")
        assert(module.ox_open(salt, 16, 0, out) == 0, "ox_open failed")
        local clean = tonumber(out[0])
        local expected = native.kdf(secret, salt) % native.MOD
        if expected == 0 then expected = 1 end
        assert(clean == expected, "the clean module does not derive the builder's key")

        -- Each verdict shifts its own slice: >=24 of 32 bytes, and distinct verdicts
        -- never yield the same key.
        local verdicts = { 0x7f4a7c15, 0x85ebca6b, 0xc2b2ae35, 0x165667b1, 0x27d4eb2f }
        local seen = { [secret] = true }
        for i, bits in ipairs(verdicts) do
            module.ox_test_tamper(bits)
            local got = key()
            assert(got ~= secret, "sensor " .. i .. " did not move the key")
            assert(not seen[got], "two sensors produced the same key")
            assert(distance(got, secret) >= 24,
                "sensor " .. i .. " moved only " .. distance(got, secret) .. " of 32 bytes")
            seen[got] = true
            module.ox_test_tamper(bits)          -- clear verdict
            assert(key() == secret, "a verdict could not be taken back")
        end

        -- The derived working key no longer matches the builder's: same salt, same
        -- index, different output. Data fails to open silently with no explicit
        -- detection message.
        module.ox_test_tamper(verdicts[5])
        assert(module.ox_open(salt, 16, 0, out) == 0, "ox_open failed after tampering")
        assert(tonumber(out[0]) ~= clean,
            "a tampered module still derives the key the builder used")
        assert(key() ~= secret, "the key came back after tampering")
    end)

    test("native_secret auto gives every build its own key and module", function()
        local root = DIR .. "/autokey"
        local function build(name)
            local where = root .. "/" .. name
            sh("mkdir -p '" .. where .. "'")
            write_file(where .. "/ox.c", assert(read_file("native/ox.c")))
            local artifact = where .. "/app.lua"
            local output, info = protect.protect('print("auto", 6 * 7)', {
                preset = "max", seed = 71, anti_debug = false, native_secret = "auto",
                native_lib = where .. "/libox.so",
                native_secret_header = where .. "/ox_secret.h",
                native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. where ..
                    "/libox.so' '" .. where .. "/ox.c'",
            })
            write_file(artifact, output)
            return artifact, where, info
        end
        local first, first_dir, first_info = build("one")
        local second, second_dir = build("two")
        -- The key file follows the header instead of being nailed to
        -- native/secret.key: a build that keeps its header in a temp dir must
        -- not rewrite the key of the tree it runs in.
        assert(read_file(first_dir .. "/secret.key"), "auto wrote no key file next to the header")
        assert(read_file(first_dir .. "/secret.key") ~= read_file(second_dir .. "/secret.key"),
            "two builds drew the same key file")
        local code1, out1 = run(first)
        assert(code1 == 0, "the first auto-key artifact failed: " .. out1)
        assert(out1:find("auto%s+42"), "wrong output: " .. out1)
        local code2, out2 = run(second)
        assert(code2 == 0, "the second auto-key artifact failed: " .. out2)
        assert(read_file(first_dir .. "/libox.so") ~= read_file(second_dir .. "/libox.so"),
            "two builds drew the same module")
        assert(read_file(first_dir .. "/ox_secret.h") ~= read_file(second_dir .. "/ox_secret.h"),
            "two builds drew the same key header")
        -- The warning has to say it out loud: the module is now per build.
        local said = false
        for _, message in ipairs(first_info.warnings or {}) do
            if tostring(message):find("native_secret auto", 1, true) then said = true end
        end
        assert(said, "the build did not warn that the module is per build")
        -- And the module of one build must not open the artifact of the other.
        sh("cp '" .. second_dir .. "/libox.so' '" .. first_dir .. "/libox.so'")
        local code3, out3 = run(first)
        assert(code3 ~= 0, "an artifact opened with another build's key: " .. out3)
    end)

    test("native_bundle takes the whole native set in one switch", function()
        local ok, err = pcall(protect.protect, "return 1",
            { preset = "max", native_bundle = true })
        assert(not ok and tostring(err):find("native_bundle needs --native-lib", 1, true),
            "bundle without a module was accepted: " .. tostring(err))
        local ok2, err2 = pcall(protect.protect, "return 1",
            { preset = "max", native_bundle = true, native_lib = "libox.so" })
        assert(not ok2 and tostring(err2):find("native_bundle needs --native-cc", 1, true),
            "bundle without a rebuild command was accepted: " .. tostring(err2))
        local ok3, err3 = pcall(protect.protect, "return 1",
            { preset = "max", native_bundle = true, native_lib = "libox.so",
              native_cc = "cc", native_embed = true })
        assert(not ok3 and tostring(err3):find("does not combine with --native-embed", 1, true),
            "bundle with embed was accepted: " .. tostring(err3))

        local root = DIR .. "/bundle"
        local function build(name, extra)
            local where = root .. "/" .. name
            sh("mkdir -p '" .. where .. "'")
            write_file(where .. "/ox.c", assert(read_file("native/ox.c")))
            local options = {
                preset = "max", seed = 97, anti_debug = false, native_bundle = true,
                native_lib = where .. "/libox.so",
                native_secret_header = where .. "/ox_secret.h",
                native_sealed_header = where .. "/ox_text.h",
                native_cff_header = where .. "/ox_hard.h",
                native_junk_header = where .. "/ox_junk.h",
                native_marks_header = where .. "/ox_marks.h",
                native_names_header = where .. "/ox_names.h",
                native_mut_header = where .. "/ox_mut.h",
                native_vm_inc = where .. "/ox_vm.inc",
                native_inc = where .. "/ox_rt.inc",
                native_payload_inc = where .. "/ox_payload.inc",
                native_cc = COMPILER .. " -DOX_HAS_NAMES -O2 -fPIC " .. SHARED .. " -s" ..
                    " -fno-ident -fno-asynchronous-unwind-tables -fno-unwind-tables" ..
                    " " .. GNU_LD .. " -o '" .. where .. "/libox.so' '" ..
                    where .. "/ox.c'",
            }
            for key, value in pairs(extra or {}) do options[key] = value end
            -- A header path without its feature is a validation error, so the
            -- sealed-off build must drop the path, not just the flag.
            if options.native_sealed == false then options.native_sealed_header = nil end
            local artifact = where .. "/app.lua"
            write_file(artifact, protect.protect('print("bundle", 6 * 7)', options))
            return artifact, where
        end

        local artifact, where = build("one")
        for _, header in ipairs({ "ox_text.h", "ox_hard.h", "ox_junk.h",
                "ox_marks.h", "ox_names.h", "ox_mut.h", "ox_vm.inc", "ox_rt.inc",
                "ox_payload.inc", "secret.key" }) do
            assert(read_file(where .. "/" .. header), "bundle wrote no " .. header)
        end
        assert(assert(read_file(where .. "/ox_text.h")):find("#define OX_TEXT_SEAL 1", 1, true),
            "the seal is not switched on in a bundle build")
        local module = assert(read_file(where .. "/libox.so"))
        assert(not module:find("ox_open", 1, true),
            "the bundle module still exports ox_open (names lost in a rebuild?)")
        assert(module:find("ox_abi", 1, true), "the bundle module lost ox_abi")
        local code, output = run(artifact)
        assert(code == 0, "the bundle artifact failed: " .. output)
        assert(output:find("bundle%s+42"), "wrong output: " .. output)

        -- Per build, not per product: a second bundle build shares neither the
        -- secret nor the module bytes with the first.
        local _, where2 = build("two")
        assert(read_file(where2 .. "/secret.key") ~= read_file(where .. "/secret.key"),
            "two bundle builds drew the same secret")
        assert(read_file(where2 .. "/libox.so") ~= module,
            "two bundle builds produced the same module")

        -- Explicit options beat the bundle: sealed off stays off.
        local _, where3 = build("three", { native_sealed = false })
        assert(read_file(where3 .. "/ox_text.h") == nil,
            "an explicit native_sealed=false was overridden by the bundle")
    end)

    test("native_mut draws the sensor fold per build and keeps the clean key", function()
        local root = DIR .. "/mut"
        local function build(name)
            local where = root .. "/" .. name
            sh("mkdir -p '" .. where .. "'")
            write_file(where .. "/ox.c", assert(read_file("native/ox.c")))
            local artifact = where .. "/app.lua"
            write_file(artifact, protect.protect('print("mut", 6 * 7)', {
                preset = "max", seed = 43, anti_debug = false,
                native_lib = where .. "/libox.so", native_secret = "auto",
                native_secret_header = where .. "/ox_secret.h",
                native_mut = true, native_mut_header = where .. "/ox_mut.h",
                native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. where ..
                    "/libox.so' '" .. where .. "/ox.c'",
            }))
            return artifact, where
        end
        local artifact, where = build("one")
        local _, where2 = build("two")
        local head1 = assert(read_file(where .. "/ox_mut.h"), "no mut header")
        local head2 = assert(read_file(where2 .. "/ox_mut.h"), "no second mut header")
        assert(head1:find("#define OX_MUT_PRESENT 1", 1, true), "the header does not switch mut on")
        assert(head1:match("OX_MUT_C1 0x(%x+)") ~= head2:match("OX_MUT_C1 0x(%x+)"),
            "two builds drew the same mut constants")
        local code, output = run(artifact)
        assert(code == 0, "the mut artifact failed: " .. output)
        assert(output:find("mut%s+42"), "wrong output: " .. output)

        -- The fold really is the drawn one: a test module compiled with this
        -- build's header still derives the secret clean, and a verdict still
        -- moves the key (and un-moves).
        local sdir = where .. "/sensors"
        sh("mkdir -p '" .. sdir .. "'")
        write_file(sdir .. "/ox.c", assert(read_file("native/ox.c")))
        write_file(sdir .. "/ox_mut.h", head1)
        write_file(sdir .. "/ox_secret.h", assert(read_file(where .. "/ox_secret.h")))
        assert(sh(COMPILER .. " -O2 -fPIC " .. SHARED .. " -DOX_TEST -o '" .. sdir ..
            "/libox.so' '" .. sdir .. "/ox.c'"), "test module did not compile")
        local ffi = require("ffi")
        pcall(ffi.cdef, [[void ox_test_tamper(uint32_t bits); void ox_test_key(unsigned char *out);]])
        local module = ffi.load(sdir .. "/libox.so")
        local function key()
            local out = ffi.new("unsigned char[32]")
            module.ox_test_key(out)
            return ffi.string(out, 32)
        end
        local secret = assert(read_file(where .. "/secret.key"), "no auto key file")
        assert(#secret == 32, "the auto key file is not a 32-byte secret")
        assert(key() == secret, "a mut module does not derive the secret clean")
        for _, bits in ipairs({ 0x7f4a7c15, 0xc2b2ae35 }) do
            module.ox_test_tamper(bits)
            local moved = 0
            local got = key()
            for i = 1, 32 do if got:byte(i) ~= secret:byte(i) then moved = moved + 1 end end
            assert(moved >= 24, "a verdict moved only " .. moved .. " of 32 bytes under mut")
            module.ox_test_tamper(bits)
            assert(key() == secret, "a verdict could not be taken back under mut")
        end
    end)

    test("licensed builds open with a good token and refuse a foreign tag", function()
        local secret = assert(native.read_secret(SECRET))
        local token = native.issue(secret, { days = 1, tag = "demo" })
        local artifact = DIR .. "/app.licensed.lua"
        write_file(artifact, protect.protect("return 6 * 7", {
            preset = "max", seed = 34, native_lib = LIB, native_secret = SECRET,
            license = native.hex(token), license_tag = "demo",
        }))
        local code, stdout = run(artifact)
        assert(code == 0, "licensed build failed: " .. stdout)

        local ok, err = pcall(protect.protect, "return 1", {
            preset = "max", seed = 35, native_lib = LIB, native_secret = SECRET,
            license = native.hex(token), license_tag = "another-product",
        })
        assert(not ok and tostring(err):find("another tag", 1, true),
            "build accepted a token issued for another tag: " .. tostring(err))
    end)

    test("heartbeat kills a run that outlives its licence", function()
        local secret = assert(native.read_secret(SECRET))
        local token = native.issue(secret, { expires = os.time() + 1, tag = "demo" })
        local artifact = DIR .. "/app.heartbeat.lua"
        write_file(artifact, protect.protect(
            "local n = 0\nfor i = 1, 6000000 do n = (n + i) % 1000003 end\nreturn n", {
                preset = "max", seed = 36, native_lib = LIB, native_secret = SECRET,
                license = native.hex(token), license_tag = "demo",
            }))
        local started = os.time()
        local code, stdout = run(artifact)
        assert(code ~= 0, "run outlived its licence without complaint")
        assert(stdout:find("invalid VM opcode", 1, true),
            "expected a VM-shaped failure, got: " .. stdout)
        assert(os.time() - started < 30, "the beat took too long to fire")
    end)

    test("anti-debug guard is clean and stable in an untraced process", function()
        local lib = ffi.load(LIB)
        assert(lib.ox_guard() == 0, "clean process failed the guard")
        assert(lib.ox_guard() == 0, "the second guard call disagreed with the first")
    end)

    test("a Lua table mock of the module is refused, not served", function()
        -- The shortcut this closes: patch ffi.load to hand back stub ox_*
        -- closures copied from a decompile, then run the whole artifact
        -- against them. A table can return the right ABI number, so the ABI
        -- check alone proved nothing; a real ffi library's functions are
        -- cdata, and the loader now says so.
        local abi = require("tools.luavm").NATIVE_ABI
        local artifact = DIR .. "/app.mock.lua"
        write_file(artifact, protect.protect("return 6 * 7", {
            preset = "max", seed = 37, native_lib = LIB, native_secret = SECRET,
        }))
        local code0, out0 = run(artifact)
        assert(code0 == 0, "the real module stopped serving the artifact: " .. out0)
        local wrapper = DIR .. "/mock_vm.lua"
        write_file(wrapper, string.format([[
local ffi = require("ffi")
ffi.load = function() return { ox_abi = function() return %d end } end
local chunk = assert(loadfile(%q))
chunk("whatever")
]], abi, artifact))
        local code, output = run(wrapper)
        assert(code ~= 0, "the artifact ran against a Lua mock module: " .. output)
        assert(output:find("native module mismatch", 1, true),
            "expected the mismatch refusal, got: " .. output)
    end)

    test("guard spots a patched prologue and poisons the key", function()
        -- A fresh copy: the module keeps its state per loaded instance.
        local copy = DIR .. "/libox_guard.so"
        assert(sh("cp '" .. LIB .. "' '" .. copy .. "'"))
        local lib = ffi.load(copy)
        local salt, extra = native.new_salt(), 777
        local out = ffi.new("uint32_t[1]")
        assert(lib.ox_guard() == 0, "baseline guard failed")
        assert(lib.ox_open(salt, 16, extra, out) == 0)
        local honest = tonumber(out[0])

        local code = ffi.cast("unsigned char *", lib.ox_open)
        if ffi.os ~= "Windows" then
            local address = tonumber(ffi.cast("uintptr_t", code))
            local page = math.floor(address / 4096) * 4096
            local writable = ffi.C.mprotect(ffi.cast("void *", page), 4096, 7) == 0
            if not writable then
                -- Code pages of a loaded image cannot be made writable on
                -- Apple silicon (code signing), whatever the file is a copy of.
                skip("guard spots a patched prologue and poisons the key",
                    ffi.os == "OSX" and "the code page is immutable (code signing)"
                        or "mprotect refused the code page")
                return
            end
        end
        local saved = code[0]
        code[0] = 0xCC
        local verdict = lib.ox_guard()
        code[0] = saved
        assert(verdict ~= 0, "an int3 breakpoint in the prologue went unnoticed")

        lib.ox_open(salt, 16, extra, out)
        assert(tonumber(out[0]) ~= honest, "poisoned guard still derived the right key")
    end)

    test("a traced process cannot open a guarded build", function()
        local artifact = DIR .. "/app.guarded.lua"
        write_file(artifact, protect.protect("return 6 * 7", {
            preset = "max", seed = 41, native_lib = LIB, native_secret = SECRET,
            native_guard = true,
        }))
        local code, stdout = run(artifact)
        assert(code == 0, "guarded build failed in a clean process: " .. stdout)

        local pid = ffi.C.fork()
        if pid == 0 then
            ffi.C.ptrace(0, 0, nil, nil)   -- PTRACE_TRACEME: what a debugger does
            local ok = pcall(function() assert(loadfile(artifact))() end)
            ffi.C._exit(ok and 0 or 1)
        end
        local status = ffi.new("int[1]")
        ffi.C.waitpid(pid, status, 0)
        local traced = bit.rshift(status[0], 8)
        assert(traced ~= 0, "a traced process opened the guarded build")
    end)

    test("a token pinned to another machine builds, and refuses to run here", function()
        local secret = assert(native.read_secret(SECRET))
        local foreign = string.rep("\7\9", 8)          -- 16 bytes, not this box
        local token = native.issue(secret, { days = 1, tag = "pinned", hwid = foreign })
        -- The builder does not know the recipient's machine and must not care:
        -- it checks the signature, tag and expiry only.
        assert(native.verify_token(secret, token, "pinned"), "a foreign-machine token was rejected at build time")
        local artifact = DIR .. "/app.pinned.lua"
        write_file(artifact, protect.protect("return 5 * 5", {
            preset = "max", seed = 61, native_lib = LIB, native_secret = SECRET,
            license = token, license_tag = "pinned",
        }))
        local code = run(artifact)
        assert(code ~= 0, "an artifact pinned to another machine opened here")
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

    test("native loader keeps the decoder out of the artifact", function()
        local source = [[
local t = {}
for i = 1, 6 do t[i] = "nl_" .. i end
local f = assert(loadstring("return 'dyn-' .. ('x'):rep(2)"))
print(table.concat(t, ",") .. "|" .. f())
return 1
]]
        local plain_out = assert(protect.protect(source, { preset = "max", seed = 33 }))
        local native_out = assert(protect.protect(source, {
            preset = "max", seed = 33, native_lib = LIB, native_secret = SECRET,
        }))
        local loader_out = assert(protect.protect(source, {
            preset = "max", seed = 33, native_lib = LIB, native_secret = SECRET,
            native_loader = true,
        }))
        local plain_path, native_path, loader_path =
            DIR .. "/nl_plain.lua", DIR .. "/nl_native.lua", DIR .. "/nl_loader.lua"
        write_file(plain_path, plain_out)
        write_file(native_path, native_out)
        write_file(loader_path, loader_out)

        local code, stdout = run(loader_path)
        assert(code == 0, "native loader build failed: " .. stdout)
        assert(stdout:find("nl_1,nl_2,nl_3,nl_4,nl_5,nl_6|dyn-xx", 1, true),
            "native loader build returned: " .. stdout)

        local function count(text, needle)
            local n, at = 0, 1
            while true do
                local found = text:find(needle, at, true)
                if not found then return n end
                n, at = n + 1, found + 1
            end
        end
        -- The Lua decoder (base64 map, xor descrambler, digest, LZSS) is a set
        -- of byte-loop helpers; with --native-loader they must be gone from the
        -- text, so the artifact carries data and calls only.
        local changed = count(loader_out, ":byte(") < count(native_out, ":byte(")
        assert(changed, "decoder loops are still in the artifact text")
        assert(#loader_out < #native_out,
            "native loader should drop the decoder text: " .. #loader_out .. " vs " .. #native_out)

        -- Same as any native build: without the module nothing decodes.
        os.rename(LIB, DIR .. "/hidden2.so")
        local code2, stdout2 = run(loader_path)
        os.rename(DIR .. "/hidden2.so", LIB)
        assert(code2 ~= 0, "native loader artifact ran without its module: " .. stdout2)
        assert(stdout2:find("native module", 1, true),
            "missing module should say so, got: " .. stdout2)
    end)

    test("module built from another secret cannot open the artifact", function()
        local other_lib = build_module(DIR .. "/other.so", other_key)
        -- First the build: the pairing is refused here, while the module is still
        -- a file on this machine (ox_key_tag answers for the key it holds).
        local ok, err = pcall(protect.protect, "return 6 * 7", {
            preset = "max", seed = 32, native_lib = other_lib, native_secret = SECRET,
        })
        assert(not ok, "the builder paired an artifact with a module of another key")
        assert(tostring(err):find("was built with key", 1, true),
            "the wrong error: " .. tostring(err))

        -- Then the run: the same artifact with the module swapped under it after
        -- the build still refuses to open, and says so the same way.
        local where = DIR .. "/swap"
        sh("mkdir -p '" .. where .. "'")
        local good = build_module(where .. "/libox.so", SECRET)
        local artifact = where .. "/app.lua"
        write_file(artifact, protect.protect("return 6 * 7", {
            preset = "max", seed = 32, native_lib = good, native_secret = SECRET,
        }))
        sh("cp '" .. other_lib .. "' '" .. where .. "/libox.so'")
        local code, stdout = run(artifact)
        assert(code ~= 0, "artifact opened with a foreign key")
        assert(stdout:find("payload", 1, true), "expected a sealed payload, got: " .. stdout)
    end)

    test("the first clean guard makes the process undumpable", function()
        if ffi.os ~= "Linux" then skip("dumpable drop", "not Linux"); return end
        pcall(ffi.cdef, [[int prctl(int, unsigned long, unsigned long, unsigned long, unsigned long);]])
        local before = ffi.C.prctl(3, 0, 0, 0, 0)          -- PR_GET_DUMPABLE
        local module = build_module(DIR .. "/guard.so", other_key)
        local lib = ffi.load(module)
        assert(lib.ox_guard() == 0, "clean process failed the guard")
        local after = ffi.C.prctl(3, 0, 0, 0, 0)
        -- An earlier test has probably already tripped the same guard, so the
        -- only stable expectation is the end state.
        assert(after == 0, "guard left the process dumpable (was " .. tostring(before) .. ")")
    end)

    test("an instrumentation library in the address space fails the guard", function()
        if ffi.os ~= "Linux" then skip("maps scan", "not Linux"); return end
        -- Isolated: the copy stays mapped for the rest of the process, so the
        -- verdict is taken in a child interpreter.
        local probe = DIR .. "/libfrida-probe.so"
        local bytes = assert(read_file(LIB))
        write_file(probe, bytes)
        local module = build_module(DIR .. "/guard2.so", other_key)
        local script = DIR .. "/scan.lua"
        write_file(script, ([==[
local ffi = require("ffi")
ffi.cdef [[ int ox_guard(void); ]]
local probe = ffi.load(%q)
assert(probe ~= nil)
io.write(tostring(ffi.load(%q).ox_guard()))
]==]):format(probe, module))
        local code, stdout = run(script)
        assert(code == 0, "probe run failed: " .. stdout)
        assert(tonumber(stdout) ~= nil and tonumber(stdout) ~= 0,
            "guard accepted a process with libfrida-probe.so mapped: " .. stdout)
    end)

    test("source key never appears as words in the artifact", function()
        -- Regression for the old behaviour: obfuscate() inlined the ChaCha key
        -- as eight 32-bit words, wrapped in cheap arithmetic. With native_key
        -- the words come from ox_strkey() at run time, so a key word must not
        -- be recoverable from the text in any of those shapes.
        local obfuscator = require("tools.luaobfuscator")
        local secret = assert(native.read_secret(SECRET))
        local source = 'print("source key check")'

        local function build(salt, with_key)
            local words = native.strkey(secret, salt)
            local text, err = obfuscator.obfuscate(source, {
                seed = 13, encrypt_strings = true,
                native_key = with_key and { lib = LIB, salt = salt, words = words } or nil,
            })
            assert(text, "build failed: " .. tostring(err))
            return text, words
        end

        -- Every shape a key word could take in a source build: the wrapped
        -- arithmetic of the plain key table, hex, and bare decimals.
        local function recoverable(text)
            local out = {}
            local function note(value)
                if value then out[#out + 1] = value % 4294967296 end
            end
            for a, b, c in text:gmatch("%((%d+)%*(%d+)%+(%d+)%)") do
                note(tonumber(a) * tonumber(b) + tonumber(c))
            end
            for digits in text:gmatch("0x(%x+)") do note(tonumber(digits, 16)) end
            for digits in text:gmatch("%f[%d](%d%d%d%d%d%d+)%f[%D]") do note(tonumber(digits)) end
            return out
        end

        -- Sanity check for the scanner: a plain build does carry the key, as a
        -- table of eight wrapped words -- that is exactly what native_key drops.
        local plain = (build(native.new_salt(), false))
        local wrapped = 0
        for _ in plain:gmatch("%(%d+%*%d+%+%d+%)") do wrapped = wrapped + 1 end
        assert(wrapped >= 8, "the plain build no longer inlines a key table (found " ..
            wrapped .. " wrapped words)")

        -- A fresh salt per build: the code is identical, the key is not, so one
        -- artifact's words say nothing about the other's.
        local salt_a, salt_b = native.new_salt(), native.new_salt()
        assert(salt_a ~= salt_b, "salts repeat")
        local first, words_a = build(salt_a, true)
        local second, words_b = build(salt_b, true)
        assert(first ~= second, "two salts produced the same artifact")
        local key_words = {}
        for i = 1, 8 do key_words[words_a[i]] = true; key_words[words_b[i]] = true end
        for _, text in ipairs({ first, second }) do
            for _, value in ipairs(recoverable(text)) do
                assert(not key_words[value], "the artifact carries key word " .. value)
            end
            assert(not text:find("'ffi'", 1, true) and not text:find('"ffi"', 1, true),
                "the bootstrap spells out ffi")
            -- The C symbol names have to appear: they are what ffi calls. The
            -- header text and the library name do not -- both are byte tables.
            assert(not text:find("uint8_t", 1, true),
                "the bootstrap spells out the C header")
            assert(not text:find(LIB, 1, true),
                "the bootstrap spells out the module name")
            -- Wrapped numbers do occur elsewhere in generated code; what must
            -- be gone is a whole key table, i.e. eight of them on one line.
            for line in text:gmatch("[^\n]+") do
                local count = 0
                for _ in line:gmatch("%(%d+%*%d+%+%d+%)") do count = count + 1 end
                assert(count < 8, "a line still carries a wrapped key table: " .. line)
            end
        end
    end)

    test("source mode can keep its string key in the module", function()
        -- --vm off has no payload for ox_open to hold, but its literals are the
        -- artifact: with --native-lib the ChaCha key comes from ox_strkey()
        -- instead of sitting in the file as eight words.
        local source = [[
local secret = "TOP-SECRET-LITERAL-VALUE"
print(secret)
return 1
]]
        local artifact = DIR .. "/src_native.lua"
        write_file(artifact, protect.protect(source, {
            preset = "fast", seed = 71, native_lib = LIB, native_secret = SECRET,
        }))
        local text = read_file(artifact)
        assert(text and not text:find("TOP-SECRET-LITERAL-VALUE", 1, true),
            "the literal sits in the artifact text")

        local code, stdout = run(artifact)
        assert(code == 0, "source build with a module failed: " .. stdout)
        assert(stdout:find("TOP-SECRET-LITERAL-VALUE", 1, true),
            "source build printed: " .. stdout)

        os.rename(LIB, DIR .. "/hidden3.so")
        local code2, stdout2 = run(artifact)
        os.rename(DIR .. "/hidden3.so", LIB)
        assert(code2 ~= 0, "source build ran without its module: " .. stdout2)
        assert(stdout2:find("native module", 1, true),
            "missing module should say so, got: " .. stdout2)
    end)

    test("source builds poison the key when ox_strkey is a Lua stub", function()
        -- Same shortcut as the VM loader test, one layer down: ffi.load is
        -- patched to return a table whose ox_strkey closure delegates to the
        -- real module. The words are right, but they did not come from a
        -- cdata function, so the bootstrap folds the verdict into the key
        -- and the literals stop decrypting.
        local source = [[
local secret = "TOP-SECRET-LITERAL-VALUE"
print(secret)
return 1
]]
        local artifact = DIR .. "/src_mock.lua"
        write_file(artifact, protect.protect(source, {
            preset = "fast", seed = 72, native_lib = LIB, native_secret = SECRET,
        }))
        local wrapper = DIR .. "/mock_src.lua"
        write_file(wrapper, string.format([==[
local ffi = require("ffi")
ffi.cdef[[uint32_t ox_strkey(const uint8_t*,size_t,uint32_t); int ox_guard(void); uint32_t ox_build_expires(void);]]
local real = ffi.load(%q)
ffi.load = function() return {
  ox_strkey = function(...) return real.ox_strkey(...) end,
  ox_guard = function() return real.ox_guard() end,
  ox_build_expires = function() return real.ox_build_expires() end,
} end
local chunk = assert(loadfile(%q))
chunk()
]==], LIB, artifact))
        local _, output = run(wrapper)
        assert(not output:find("TOP-SECRET-LITERAL-VALUE", 1, true),
            "the literal decrypted against a Lua stub: " .. output)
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
        local module_bytes = read_file(LIB)
        assert(module_bytes, "module vanished")
        assert(not text:find(module_bytes:sub(1, 32), 1, true),
            "artifact carries the module as raw bytes")
        assert(not text:find(module_bytes:sub(-32), 1, true),
            "artifact carries the module tail as raw bytes")
    end)

    test("string literals are rebuilt in the module, not by string.char", function()
        -- The dumper recipe this covers: wrap string.char/table.concat, run the
        -- artifact, read the literals out of what the wrappers saw. With
        -- ox_vstr() the pool is decoded in C, so the wrappers only see the
        -- artifact's own error text.
        local source = [[
local secret = "TOP-SECRET-LITERAL-VALUE"
print(secret)
return 1
]]
        local spy = DIR .. "/spy.lua"
        write_file(spy, [[
local target, seek = ...
local char, concat = string.char, table.concat
local seen = {}
string.char = function(...) local r = char(...) seen[#seen + 1] = r return r end
table.concat = function(t, sep) local r = concat(t, sep) seen[#seen + 1] = r return r end
local ok, err = pcall(dofile, target)
local blob = concat(seen)
io.write(blob:find(seek, 1, true) and "LEAK\n" or "CLEAN\n")
io.write(ok and "ok\n" or ("failed: " .. tostring(err) .. "\n"))
io.write((blob:match("TOP%-SECRET%p?[A-Z%-]*") or "-") .. "\n")
]])
        local function spy_run(path)
            local pipe = io.popen("'" .. INTERP .. "' '" .. spy .. "' '" .. path ..
                "' 'TOP-SECRET-LITERAL-VALUE' 2>&1")
            local output = pipe:read("*a")
            pipe:close()
            return output
        end
        local function build(name, extra)
            local options = {
                preset = "max", seed = 29, anti_debug = false,
                native_lib = LIB, native_secret = SECRET, native_loader = true,
            }
            for key, value in pairs(extra or {}) do options[key] = value end
            local artifact = DIR .. "/" .. name .. ".lua"
            write_file(artifact, protect.protect(source, options))
            return artifact
        end

        local native_path = build("str_native")
        local native_out = spy_run(native_path)
        assert(native_out:find("CLEAN", 1, true),
            "a hook on string.char still read the literal: " .. native_out)
        assert(native_out:find("ok", 1, true),
            "native string build did not run: " .. native_out)

        -- Control: the same build with the Lua decoder must fail the same spy,
        -- otherwise the check would pass on a build that never decoded anything.
        local lua_path = build("str_lua", { native_strings = false })
        local lua_out = spy_run(lua_path)
        assert(lua_out:find("LEAK", 1, true),
            "control build did not leak, the spy is not measuring: " .. lua_out)

        local text = read_file(native_path)
        assert(text and not text:find("TOP-SECRET-LITERAL-VALUE", 1, true),
            "the literal sits in the artifact text in clear form")
    end)

    -- --native-runtime: the interpreter itself moves into the module. The
    -- artifact keeps the program payload and the calls, nothing that explains
    -- how the payload is laid out.
    do
        local dir = DIR .. "/runtime"
        sh("mkdir -p '" .. dir .. "'")
        local SOURCE = 'local n=0 for i=1,10 do n=n+i end print("sum", n)'

        local function runtime_build(name, extra)
            local options = {
                preset = "max", seed = 61, anti_debug = false,
                native_lib = dir .. "/" .. name .. "/libox.so",
                native_secret = SECRET,
                native_runtime = true,
                native_inc = dir .. "/" .. name .. "/ox_rt.inc",
            }
            for key, value in pairs(extra or {}) do options[key] = value end
            sh("mkdir -p '" .. dir .. "/" .. name .. "'")
            local artifact = dir .. "/" .. name .. "/app.lua"
            write_file(artifact, protect.protect(SOURCE, options))
            return artifact, dir .. "/" .. name
        end

        test("the interpreter can live in the module instead of the artifact", function()
            local artifact, where = runtime_build("match")
            local inc = assert(read_file(where .. "/ox_rt.inc"), "no header was written")
            assert(inc:find("g_rt_blob", 1, true) and inc:find("g_rt_salt", 1, true),
                "the header does not carry the packed interpreter")
            build_module(where .. "/libox.so", SECRET, "", inc)
            local code, output = run(artifact)
            assert(code == 0, "artifact failed: " .. output)
            assert(output:find("sum%s+55"), "wrong output: " .. output)

            local text = assert(read_file(artifact))
            assert(not text:find("__desc", 1, true) and not text:find("__b64", 1, true),
                "the artifact still carries the base64/LZSS decoder")
            assert(text:find("ox_runtime_chunk", 1, true), "the artifact does not call ox_runtime_chunk")
            -- Control: the same program with the interpreter in the artifact.
            -- Two things have to change: the file gets much smaller and the
            -- longest literal is no longer interpreter-sized.
            local plain = protect.protect(SOURCE, {
                preset = "max", seed = 61, anti_debug = false,
            })
            local function longest_literal(body)
                local longest = 0
                for _, token in ipairs(require("tools.signatures").measure.literals_of(body)) do
                    if #token.raw > longest then longest = #token.raw end
                end
                return longest
            end
            local here, there = longest_literal(text), longest_literal(plain)
            assert(here < there * 0.8,
                string.format("longest literal %d B is not smaller than %d B", here, there))
            -- The control's size swings ±6% with LZSS packing luck per seed
            -- (measured artifact/control ratios at seeds 61..66 after phase 3a:
            -- 0.54..0.61), so the threshold sits above that noise while still
            -- requiring a substantial saving.
            assert(#text < #plain * 0.65,
                string.format("artifact %d B is not much smaller than %d B", #text, #plain))
        end)

        test("the fetched slice buffer is wiped before the chunk is compiled", function()
            -- P1-8: ox_runtime_chunk writes the plaintext slice into an ffi
            -- buffer; the loader copies it to a string, zeroes the buffer and
            -- drops the string reference before compiling, so the plaintext
            -- does not sit in a heap buffer after first use. The wipe call is
            -- visible in the artifact even though the locals are renamed.
            local artifact, where = runtime_build("wipe", { obfuscate_loader = false })
            local inc = assert(read_file(where .. "/ox_rt.inc"))
            build_module(where .. "/libox.so", SECRET, "", inc)
            local text = assert(read_file(artifact))
            assert(text:find(".fill(", 1, true),
                "the runtime fetch does not wipe its buffer after copying the slice")
            local code, output = run(artifact)
            assert(code == 0, "artifact failed: " .. output)
            assert(output:find("sum%s+55"), "wrong output: " .. output)
        end)

        test("a module built without that header refuses the artifact", function()
            local artifact, where = runtime_build("noinc")
            sh("rm -f '" .. where .. "/ox_rt.inc'")
            build_module(where .. "/libox.so", SECRET)
            local code, output = run(artifact)
            assert(code ~= 0, "a module with no interpreter served the artifact: " .. output)
            assert(output:find("damaged payload", 1, true),
                "expected a damaged payload, got: " .. output)
        end)

        test("a module from another secret cannot open the baked interpreter", function()
            local artifact, where = runtime_build("otherkey")
            local inc = assert(read_file(where .. "/ox_rt.inc"))
            build_module(where .. "/libox.so", OTHER_KEY, "", inc)
            local code, output = run(artifact)
            assert(code ~= 0, "a foreign module opened the interpreter: " .. output)
            assert(output:find("damaged payload", 1, true),
                "expected a damaged payload, got: " .. output)
        end)

        test("the rebuilt module can be shipped inside the artifact", function()
            -- Two passes: the header is written, native_cc rebuilds the module,
            -- the second pass embeds that binary. Nothing but the .lua ships.
            local dir = DIR .. "/runtime/embed"
            sh("mkdir -p '" .. dir .. "'")
            sh("cp native/ox.c '" .. dir .. "/ox.c'")
            write_file(dir .. "/ox_secret.h",
                native.header(assert(native.read_secret(SECRET))))
            local cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. dir .. "/libox.so' '" ..
                dir .. "/ox.c'"
            local text = protect.protect('print("embedded", 6 * 7)', {
                preset = "max", seed = 62, anti_debug = false, native_secret = SECRET,
                native_lib = dir .. "/libox.so", native_runtime = true,
                native_inc = dir .. "/ox_rt.inc", native_cc = cc, native_embed = true,
            })
            local artifact = dir .. "/app.lua"
            write_file(artifact, text)
            assert(read_file(dir .. "/ox_rt.inc"), "no header was written")
            sh("rm -f '" .. dir .. "/libox.so' '" .. dir .. "/ox_rt.inc'")
            local code, output = run(artifact)
            assert(code == 0, "embedded artifact failed: " .. output)
            assert(output:find("embedded%s+42"), "wrong output: " .. output)
        end)

        test("a null buffer is a size query, not a write", function()
            -- The exported call with no buffer must only report the size. It
            -- used to substitute a one-byte dummy and decode straight into it.
            local artifact, where = runtime_build("nullbuf")
            local inc = assert(read_file(where .. "/ox_rt.inc"))
            build_module(where .. "/libox.so", SECRET, "", inc)
            local lib = ffi.load(where .. "/libox.so")
            assert(lib.ox_guard() == 0, "clean process failed the guard")
            local len, dg = ffi.new("size_t[1]"), ffi.new("uint32_t[1]")
            assert(lib.ox_runtime_chunk(0, nil, 1 << 20, len, dg) == 2,
                "a null buffer with a generous cap was not treated as a query")
            assert(tonumber(len[0]) > 1024,
                "implausible interpreter size: " .. tostring(len[0]))
            assert(lib.ox_runtime_chunk(0, nil, 0, nil, dg) == -1 and lib.ox_runtime_chunk(0, nil, 0, len, nil) == -1,
                "missing out parameters were accepted")
            assert(lib.ox_runtime_chunk(99, nil, 0, len, dg) == -2,
                "a slice the module does not carry was accepted")
            -- And the ordinary two-step still decodes, digest included.
            local function fetch(i)
                local size = tonumber(len[0])
                local buf = ffi.new("uint8_t[?]", size)
                local rc = lib.ox_runtime_chunk(i, buf, size, len, dg)
                if rc == 2 then
                    size = tonumber(len[0])
                    buf = ffi.new("uint8_t[?]", size)
                    rc = lib.ox_runtime_chunk(i, buf, size, len, dg)
                end
                assert(rc == 0, "decode failed with rc " .. tostring(rc))
                return ffi.string(buf, tonumber(len[0]))
            end
            local whole = tonumber(dg[0])
            assert(fetch(0):find("^return function"),
                "the dispatcher slice is not the expected chunk")
            -- Every slice answers with the same whole-region digest: that is
            -- the value the artifact pairs this module with its own build.
            assert(lib.ox_runtime_chunk(0, nil, 0, len, dg) == 2 and tonumber(dg[0]) == whole,
                "the whole-region digest moved between calls")
            local slice1 = fetch(1)
            assert(tonumber(dg[0]) == whole, "slice 1 answered with a different digest")
            assert(slice1:find("^return function%("),
                "slice 1 is not an installer chunk")
            assert(#slice1 > 1024, "slice 1 is implausibly small: " .. #slice1)
            local code = run(artifact)
            assert(code == 0, "artifact failed: " .. tostring(code))
        end)

        test("the artifact finds its module next to itself, not at the build path", function()
            local artifact, where = runtime_build("reloc")
            local inc = assert(read_file(where .. "/ox_rt.inc"))
            build_module(where .. "/libox.so", SECRET, "", inc)
            local ship = DIR .. "/runtime/ship"
            sh("mkdir -p '" .. ship .. "'")
            sh("cp '" .. artifact .. "' '" .. ship .. "/app.lua'")
            sh("cp '" .. where .. "/libox.so' '" .. ship .. "/libox.so'")
            -- The build tree is gone: only the copy that travels with the .lua.
            sh("rm -rf '" .. where .. "'")
            local code, output = run(ship .. "/app.lua")
            assert(code == 0, "a relocated artifact failed: " .. output)
            assert(output:find("sum%s+55"), "wrong output: " .. output)
            -- Started from the module's own directory, by its bare name.
            local pipe = io.popen("cd '" .. ship .. "' && '" .. INTERP ..
                "' app.lua 2>&1; echo \"__rc=$?\"")
            local got = pipe:read("*a")
            pipe:close()
            assert(got:find("sum%s+55") and got:find("__rc=0"),
                "a relative start failed: " .. got)
            local text = assert(read_file(ship .. "/app.lua"))
            assert(not text:find(where, 1, true),
                "the build directory is baked into the artifact")
        end)

        test("native_cc rebuilds the module before it is embedded", function()
            -- Without the runtime the build has nothing to generate, but the
            -- bytes to embed still have to be this build's bytes: a module left
            -- from another secret must not be shipped silently.
            local dir = DIR .. "/runtime/rebuild"
            local good = dir .. "/good"
            sh("mkdir -p '" .. good .. "'")
            sh("cp native/ox.c '" .. good .. "/ox.c'")
            write_file(good .. "/ox_secret.h",
                native.header(assert(native.read_secret(SECRET))))
            sh("cp native/ox.c '" .. dir .. "/ox.c'")
            write_file(dir .. "/ox_secret.h",
                native.header(assert(native.read_secret(OTHER_KEY))))
            assert(sh(COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. dir .. "/libox.so' '" ..
                dir .. "/ox.c'"), "compiler failed for the stale module")

            local options = {
                preset = "max", seed = 63, anti_debug = false, native_secret = SECRET,
                native_lib = dir .. "/libox.so", native_embed = true,
            }
            -- A module from another secret is refused while it is still a file
            -- (ox_key_tag): embedding it first would ship the wrong bytes and
            -- only the target machine would notice.
            local ok_stale, err = pcall(protect.protect, 'print("embedded", 6 * 7)', options)
            assert(not ok_stale, "a module from another secret was embedded")
            assert(tostring(err):find("was built with key", 1, true),
                "the wrong error: " .. tostring(err))

            options.native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. dir ..
                "/libox.so' '" .. good .. "/ox.c'"
            local fresh = dir .. "/fresh.lua"
            write_file(fresh, protect.protect('print("embedded", 6 * 7)', options))
            local ok, output = run(fresh)
            assert(ok == 0, "the rebuilt module was not embedded: " .. output)
            assert(output:find("embedded%s+42"), "wrong output: " .. output)
        end)

        test("native_cc rebuilds a module whose lease ran out", function()
            -- The build refuses an expired module, but with a build command it
            -- is the command that fixes it, so the lease is checked after the
            -- rebuild instead of before it.
            local dir = DIR .. "/runtime/lease"
            sh("mkdir -p '" .. dir .. "'")
            sh("cp native/ox.c '" .. dir .. "/ox.c'")
            write_file(dir .. "/ox_secret.h",
                native.header(assert(native.read_secret(SECRET))))
            local lib = dir .. "/libox.so"
            build_module(lib, SECRET, "-DOX_BUILD_EXPIRES=" .. (os.time() - 60))
            local artifact = dir .. "/app.lua"
            write_file(artifact, protect.protect('print("leased", 6 * 7)', {
                preset = "max", seed = 73, anti_debug = false, native_secret = SECRET,
                native_lib = lib, native_embed = true,
                native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. lib .. "' '" ..
                    dir .. "/ox.c'",
            }))
            local code, output = run(artifact)
            assert(code == 0, "the rebuilt module was not used: " .. output)
            assert(output:find("leased%s+42"), "wrong output: " .. output)
        end)

        test("native_inc and native_cc are checked against the mode", function()
            local ok, err = pcall(protect.protect, "return 1",
                { preset = "max", native_inc = DIR .. "/nowhere.h" })
            assert(not ok and tostring(err):find("native_inc only applies", 1, true),
                "a header path without the runtime was accepted: " .. tostring(err))
            local ok2, err2 = pcall(protect.protect, "return 1",
                { preset = "max", native_cc = "true" })
            assert(not ok2 and tostring(err2):find("native_cc only applies", 1, true),
                "a build command with nothing to rebuild was accepted: " .. tostring(err2))
        end)

        test("a stale module from another build is refused", function()
            local first = select(2, runtime_build("stale_a"))
            local artifact, second = runtime_build("stale_b")
            local a = assert(read_file(first .. "/ox_rt.inc"))
            local b = assert(read_file(second .. "/ox_rt.inc"))
            assert(a ~= b, "two builds share an identical interpreter header")
            local slices = tonumber(a:match("#define OX_RT_SLICES (%d+)"))
            local frames = tonumber(a:match("#define OX_RT_FRAMES (%d+)"))
            assert(slices and slices >= 2, "the header lost its slice count")
            assert(frames and frames % slices == 0,
                "the header lost its frame count")
            -- The usual real-world mistake: the artifact was rebuilt but the
            -- module was not. The build digest of the baked blob catches it.
            build_module(first .. "/libox.so", SECRET, "", a)
            sh("cp '" .. first .. "/libox.so' '" .. second .. "/libox.so'")
            local code, output = run(artifact)
            assert(code ~= 0, "a module from an older build served a newer artifact: " .. output)
            assert(output:find("damaged payload", 1, true),
                "expected a damaged payload, got: " .. output)
        end)
    end

    -- --native-names: the module's export table is drawn per build and compiled
    -- in, so the .so stops carrying "ox_open/ox_step/ox_vstr" in its dynamic
    -- strings (that list alone says what the module is and what API to call).
    -- ox_abi keeps its name: it is the handshake behind a clean mismatch.
    do
        local dir = DIR .. "/names"
        sh("mkdir -p '" .. dir .. "'")
        local SOURCE = 'local n=0 for i=1,10 do n=n+i end print("sum", n)'

        local function names_build(name, adjust)
            local where = dir .. "/" .. name
            sh("mkdir -p '" .. where .. "'")
            write_file(where .. "/ox.c", assert(read_file("native/ox.c")))
            write_file(where .. "/ox_secret.h", native.header(assert(read_file(SECRET))))
            local options = {
                preset = "max", seed = 73, anti_debug = false,
                native_lib = where .. "/libox.so",
                native_secret = SECRET,
                native_runtime = true,
                native_inc = where .. "/ox_rt.inc",
                native_names = true,
                native_names_header = where .. "/ox_names.h",
                native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. where ..
                    "/libox.so' '" .. where .. "/ox.c'",
            }
            if adjust then adjust(options, where) end
            local artifact = where .. "/app.lua"
            write_file(artifact, protect.protect(SOURCE, options))
            return artifact, where
        end

        test("the export names are drawn per build and compiled into the module", function()
            local artifact, where = names_build("match")
            local header = assert(read_file(where .. "/ox_names.h"), "no header was written")
            local map = {}
            for name, alias in header:gmatch("#define%s+(ox_%w+)%s+(lp%x+)") do map[name] = alias end
            assert(map.ox_open and map.ox_vstr and map.ox_step, "the header is missing exports")
            assert(not map.ox_abi, "ox_abi was renamed: the ABI handshake has to keep its name")
            assert(#header:gsub("[^\n]", "") >= 30, "the header is too short to be the export table")

            local module = assert(read_file(where .. "/libox.so"))
            assert(not module:find("ox_open", 1, true), "the module still exports ox_open")
            assert(not module:find("ox_vstr", 1, true), "the module still exports ox_vstr")
            assert(module:find(map.ox_open, 1, true), "the alias is not in the module")
            assert(module:find("ox_abi", 1, true), "the ABI symbol is gone")

            local text = assert(read_file(artifact))
            for _, name in ipairs({ "ox_open", "ox_step", "ox_vstr", "ox_unpack" }) do
                assert(not text:find(name, 1, true),
                    "the artifact still names " .. name .. " in clear form")
            end
            assert(text:find("ox_abi", 1, true), "the artifact lost its ABI handshake")

            local code, output = run(artifact)
            assert(code == 0, "the artifact with its own names failed: " .. output)
            assert(output:find("sum%s+55"), "wrong output: " .. output)
        end)

        test("names alone are enough: no loader, no payload", function()
            -- The plainest build there is: the module is asked for the string key
            -- and nothing else. The mismatch probe has to see the load that came
            -- before it, and the artifact has to run.
            local artifact, where = names_build("plain", function(options)
                options.native_runtime = false
                options.native_inc = nil
            end)
            local header = assert(read_file(where .. "/ox_names.h"))
            assert(header:find("ox_open", 1, true), "the map has no entry for ox_open")
            local code, output = run(artifact)
            assert(code == 0, "the plain names build failed: " .. output)
            assert(output:find("sum%s+55"), "wrong output: " .. output)
        end)

        test("the names reach a module that is rebuilt late", function()
            -- --native-payload writes ox_payload.inc after the artifact exists,
            -- so the module is rebuilt at the very end of the build. The names
            -- have to be in that rebuild, and the payload has to open.
            local artifact, where = names_build("payload", function(options, dir)
                options.native_runtime = false
                options.native_loader = true
                options.native_payload = true
                options.native_payload_inc = dir .. "/ox_payload.inc"
                options.native_inc = nil
            end)
            local header = assert(read_file(where .. "/ox_names.h"))
            local map = {}
            for name, alias in header:gmatch("#define%s+(ox_%w+)%s+(lp%x+)") do map[name] = alias end
            local module = assert(read_file(where .. "/libox.so"))
            assert(module:find(map.ox_frame, 1, true), "the module does not export the alias")
            assert(not module:find("ox_frame", 1, true), "the module still exports ox_frame")
            local text = assert(read_file(artifact))
            assert(not text:find("ox_frame", 1, true) and not text:find("ox_open", 1, true),
                "the artifact names the old exports")
            local code, output = run(artifact)
            assert(code == 0, "the payload build failed: " .. output)
            assert(output:find("sum%s+55"), "wrong output: " .. output)
        end)

        test("two builds share no export name", function()
            local _, a = names_build("pair_a")
            local _, b = names_build("pair_b")
            local first = assert(read_file(a .. "/ox_names.h"))
            local second = assert(read_file(b .. "/ox_names.h"))
            assert(first ~= second, "two builds got the same export table")
            -- And the modules really differ: a name from one is not a symbol of
            -- the other, so an artifact and a module from different builds have
            -- nothing to match on but the ABI number.
            local alias = first:match("#define%s+ox_open%s+(lp%x+)")
            assert(alias and not assert(read_file(b .. "/libox.so")):find(alias, 1, true),
                "the other build exports the same alias")
        end)

        test("a module without the header is refused as a mismatch, not as a crash", function()
            local artifact, where = names_build("noheader")
            -- The usual mistake: the artifact was built with --native-names and
            -- the module was rebuilt by plain cc, without ox_names.h.
            os.remove(where .. "/ox_names.h")
            build_module(where .. "/libox.so", SECRET, "", assert(read_file(where .. "/ox_rt.inc")))
            local code, output = run(artifact)
            assert(code ~= 0, "a module with the old names served the artifact: " .. output)
            assert(output:find("native module mismatch", 1, true),
                "expected the ABI message, got: " .. output)
        end)

        test("native_names refuses the combinations that cannot work", function()
            local function fails(options, pattern)
                local ok, err = pcall(protect.protect, "return 1", options)
                assert(not ok, "build was accepted: " .. pattern)
                assert(tostring(err):find(pattern, 1, true), "wrong error: " .. tostring(err))
            end
            fails({ native_names = true }, "needs native_lib")
            fails({ native_names = true, native_lib = "ox.so" }, "needs native_cc")
            fails({ native_names = true, native_cc = "cc", native_embed = true, native_lib = "ox.so" },
                "cannot be combined with native_embed")
            fails({ native_names = true, native_cc = "cc", native_lib = "ox.so", vm = "off" },
                "needs VM mode")
            fails({ native_names = "yes", native_lib = "ox.so", native_cc = "cc" },
                "must be a boolean")
            fails({ native_names_header = "x.h" }, "only applies with native_names")
            -- The map has to exist, be a map, and cover what the build calls.
            fails({ native_names_from = "x.h" }, "needs native_lib")
            fails({ native_lib = "ox.so", native_names_header = "a.h",
                native_names_from = "b.h" }, "disagree")
            fails({ native_names = false, native_lib = "ox.so", native_names_from = "x.h" },
                "contradicts")
            fails({ native_names_from = 7, native_lib = "ox.so" }, "must be a path")
        end)

        test("the adapter loader line asks for the field this build can answer", function()
            -- The emitter has its own path for a dialect host that loads the
            -- adapter with package.loadlib(), and it is not the path protect()
            -- takes (the resolver refuses native_lib off lua51), so nothing else
            -- in the suite reaches it. It called superops.adapter_open_field()
            -- before that function existed: both modes died at emit with
            -- "attempt to call a nil value". Drive the emitter directly.
            local vm = require("tools.luavm")
            local program = vm.compile("return 1")
            local function build(dialect, names, obfuscate)
                return vm.emit(program, "adapter.lua", {
                    seed = 7, dialect = dialect, native_lib = "ox.so",
                    obfuscate_loader = obfuscate,
                    native = { key_base = 1193046, salt = string.rep("\1", 16),
                        names = names },
                })
            end
            -- The field the loader asks for. The loader's own locals are renamed
            -- per build, so the receiver cannot be spelled; the field and the
            -- message that follows it are what this test is about.
            local function asked_field(text)
                return text:match("if not [%w_]+%.([%w_]+) then [^\n]-adapter does not answer")
            end
            local map = native.export_names()
            for _, dialect in ipairs({ "lua52", "lua53", "cfxlua" }) do
                for _, obfuscate in ipairs({ true, false }) do
                    local plain = build(dialect, nil, obfuscate)
                    assert(asked_field(plain) == "open",
                        dialect .. ": a build without a map asks for '" ..
                        tostring(asked_field(plain)) .. "' instead of open")
                    assert(not plain:find(map.ox_open, 1, true),
                        dialect .. ": a build without a map already asks for an alias")

                    local named = build(dialect, map, obfuscate)
                    assert(asked_field(named) == map.ox_open,
                        dialect .. ": a renamed build asks for '" .. tostring(asked_field(named)) ..
                        "' instead of the map's alias")
                    -- The plain check must be gone, not merely joined by a second
                    -- one: accepting a plain adapter on a renamed build is the
                    -- fall back the map exists to close.
                    assert(not named:find("%.open then", 1) and not named:find(".open then", 1, true),
                        dialect .. ": the renamed build still accepts a plain adapter field")
                end
            end
        end)
    end

    -- --native-names-from: the other half of the pairing. A script-built (or
    -- otherwise pre-built) renamed module needs no compiler on this machine --
    -- the header is the whole map -- but the build has to prove the two belong
    -- together before it hands the artifact to a customer.
    do
        local dir = DIR .. "/names-from"
        sh("mkdir -p '" .. dir .. "'")
        write_file(dir .. "/in.lua", 'local n=0 for i=1,10 do n=n+i end print("sum", n)')

        -- One module per map, at a fixed path: the artifact names the file it
        -- was built against, so a mismatch has to be produced by replacing the
        -- module behind that path, which is exactly what happens on a server
        -- where somebody rebuilt the .so without rebuilding the artifact.
        local function module_from(header, out)
            local map = assert(native.export_names())
            local text = native.names_header(map)
            write_file(header, text)
            local work = dir .. "/" .. out .. "-src"
            sh("mkdir -p '" .. work .. "'")
            write_file(work .. "/ox.c", assert(read_file("native/ox.c")))
            write_file(work .. "/ox_secret.h", native.header(assert(read_file(SECRET))))
            write_file(work .. "/ox_names.h", text)
            os.remove(work .. "/ox_rt.inc")
            assert(sh(COMPILER .. " -O2 -fPIC " .. SHARED .. " -DOX_HAS_NAMES -I'" .. work ..
                "' -o '" .. dir .. "/" .. out .. "' '" .. work .. "/ox.c'"),
                "renamed module did not compile")
            return map
        end

        test("a module built elsewhere pairs through its header, with no compiler here", function()
            local header = dir .. "/ox_names.h"
            module_from(header, "libox.so")
            local artifact = dir .. "/app.lua"
            local out = protect.protect(assert(read_file(dir .. "/in.lua")), {
                preset = "max", seed = 71, anti_debug = false,
                native_lib = dir .. "/libox.so", native_secret = SECRET,
                native_names_from = header,
                -- No native_cc at all: this is the script-built path.
            })
            write_file(artifact, out)
            local code, output = run(artifact)
            assert(code == 0, "the paired artifact did not run: " .. output)
        end)

        test("a header that does not cover a call this build makes stops the build", function()
            local header = dir .. "/short.h"
            module_from(dir .. "/full.h", "libox2.so")
            local text = assert(read_file(dir .. "/full.h"))
            -- Drop ox_guard: every --native-lib build runs the module's guard
            -- before it executes a single instruction.
            local trimmed = text:gsub("#define%s+ox_guard%s+lp%x+\n", "")
            assert(trimmed ~= text, "ox_guard was not in the header")
            write_file(header, trimmed)
            local ok, err = pcall(protect.protect, assert(read_file(dir .. "/in.lua")), {
                preset = "max", seed = 72, anti_debug = false,
                native_lib = dir .. "/libox2.so", native_secret = SECRET,
                native_names_from = header,
            })
            assert(not ok, "a map missing ox_guard was accepted")
            assert(tostring(err):find("does not cover ox_guard", 1, true), "wrong error: " .. tostring(err))
        end)

        test("a header that is not a map is refused with the reason", function()
            local header = dir .. "/junk.h"
            write_file(header, "#pragma once\n/* nothing here */\n")
            local ok, err = pcall(protect.protect, "return 1", {
                preset = "max", seed = 73, anti_debug = false,
                native_lib = dir .. "/libox.so", native_secret = SECRET,
                native_names_from = header,
            })
            assert(not ok, "a junk header was accepted")
            assert(tostring(err):find("is not a generated name map", 1, true), "wrong error: " .. tostring(err))
            local ok2, err2 = pcall(protect.protect, "return 1", {
                preset = "max", seed = 73, anti_debug = false,
                native_lib = dir .. "/libox.so", native_secret = SECRET,
                native_names_from = dir .. "/no-such-file.h",
            })
            assert(not ok2 and tostring(err2):find("cannot read", 1, true), "wrong error: " .. tostring(err2))
            -- ox_open is what the artifact looks up to tell a matching module
            -- from a mismatched one, so a map without it is unusable.
            local noopen = dir .. "/no-open.h"
            local full = assert(read_file(dir .. "/full.h"))
            write_file(noopen, (full:gsub("#define%s+ox_open%s+lp%x+\n", "")))
            local ok3, err3 = pcall(protect.protect, "return 1", {
                preset = "max", seed = 73, anti_debug = false,
                native_lib = dir .. "/libox.so", native_secret = SECRET,
                native_names_from = noopen,
            })
            assert(not ok3 and tostring(err3):find("no ox_open entry", 1, true),
                "wrong error: " .. tostring(err3))
        end)

        test("a module behind the same path that answers another map is a mismatch", function()
            local header = dir .. "/pair.h"
            module_from(header, "libox3.so")
            local artifact = dir .. "/pair.lua"
            write_file(artifact, protect.protect(assert(read_file(dir .. "/in.lua")), {
                preset = "max", seed = 74, anti_debug = false,
                native_lib = dir .. "/libox3.so", native_secret = SECRET,
                native_names_from = header,
            }))
            local code0, out0 = run(artifact)
            assert(code0 == 0, "the honest pairing failed: " .. out0)
            -- Somebody rebuilt the module from a fresh map, same file name.
            local work = dir .. "/swap-src"
            sh("mkdir -p '" .. work .. "'")
            write_file(work .. "/ox.c", assert(read_file("native/ox.c")))
            write_file(work .. "/ox_secret.h", native.header(assert(read_file(SECRET))))
            write_file(work .. "/ox_names.h", native.names_header(native.export_names()))
            os.remove(work .. "/ox_rt.inc")
            assert(sh(COMPILER .. " -O2 -fPIC " .. SHARED .. " -DOX_HAS_NAMES -I'" .. work ..
                "' -o '" .. dir .. "/libox3.so' '" .. work .. "/ox.c'"), "swap module did not compile")
            local code, output = run(artifact)
            assert(code ~= 0, "a module from another map served the artifact: " .. output)
            assert(output:find("native module mismatch", 1, true),
                "expected the mismatch message, got: " .. output)
        end)

        test("the builder refuses a --native-cc that compiles the test entry points in", function()
            -- -DOX_TEST hands a caller ox_test_key (the module's key) and
            -- ox_test_tamper (forced sensor verdicts); a shipped module must not
            -- carry them, and the tidy way to lose them is to never build with
            -- the flag.
            local ok, err = pcall(protect.protect, "return 1", {
                preset = "max", seed = 75, anti_debug = false,
                native_lib = dir .. "/libox.so", native_secret = SECRET,
                native_names = true,
                native_cc = COMPILER .. " -DOX_TEST -O2 -o /dev/null",
            })
            assert(not ok, "a --native-cc with -DOX_TEST was accepted")
            assert(tostring(err):find("must not compile with -DOX_TEST", 1, true),
                "wrong error: " .. tostring(err))
        end)
    end

    -- The shipped surface: no test entry points, and no shipped export left out
    -- of the name map. The first is what `nm -D` on a release module shows; the
    -- second is what keeps the map honest when somebody adds an OX_API to ox.c
    -- and forgets that the rename exists.
    do
        local dir = DIR .. "/surface"
        sh("mkdir -p '" .. dir .. "'")

        test("a shipped module has no test entry points at all", function()
            local lib = build_module(dir .. "/plain.so", SECRET, "", nil, nil, nil)
            local text = assert(read_file(lib))
            for _, name in ipairs({ "ox_test_tamper", "ox_test_key", "ox_test_api_mask",
                "ox_selftest_x25519", "ox_selftest_hkdf", "ox_selftest_hmac",
                "ox_selftest_random", "ox_lease_lapsed_plain" }) do
                assert(not text:find(name, 1, true), name .. " is in a shipped module")
            end
            local probe = ffi.load(lib)
            assert(probe.ox_abi() > 0, "the shipped module does not answer ox_abi")
        end)

        test("every shipped OX_API is in the name map or excluded on the record", function()
            -- The inventory is read out of ox.c itself: a declaration regex, not
            -- a grep for one spelling (several are wrapped across lines).
            local text = assert(read_file("native/ox.c"))
            local seen, shipped, testonly = {}, {}, {}
            for name in text:gmatch("OX_API%s+[^%(]-%s(ox_[%w_]+)%s*%(") do
                if not seen[name] then
                    seen[name] = true
                    shipped[#shipped + 1] = name
                end
            end
            assert(#shipped >= 40, "the declaration scan found only " .. #shipped .. " exports")
            local renamed = {}
            for _, name in ipairs(native.RENAMED_EXPORTS) do renamed[name] = true end
            for _, name in ipairs(native.TEST_ONLY_EXPORTS) do testonly[name] = true end
            local uncovered = {}
            for _, name in ipairs(shipped) do
                if not renamed[name] and not testonly[name] and not native.EXCLUDED_EXPORTS[name] then
                    uncovered[#uncovered + 1] = name
                end
            end
            assert(#uncovered == 0, "shipped exports outside the map: " .. table.concat(uncovered, ", "))
            -- Each test-only entry point has to be guarded in ox.c: a name in the
            -- list that is still compiled unconditionally would be a shipped
            -- symbol the list merely pretends to hide.
            for _, name in ipairs(native.TEST_ONLY_EXPORTS) do
                local at = text:find(name, 1, true)
                assert(at, name .. " is listed as test-only but is not declared in ox.c")
                local guard_at = text:find("OX_TEST_BUILD", math.max(1, at - 1200), true)
                assert(guard_at and guard_at < at, name .. " is not inside an OX_TEST_BUILD guard")
            end
            -- The map itself has to be buildable: one alias per export, no clash
            -- with a shipped name.
            local map = native.export_names()
            local aliases, n = {}, 0
            for plain, alias in pairs(map) do
                n = n + 1
                assert(not aliases[alias], "two exports share the alias " .. alias)
                aliases[alias] = plain
                assert(not plain:find(alias, 1, true), "an alias contains its plain name")
            end
            assert(n == #native.RENAMED_EXPORTS, "export_names() returned " .. n .. " names")
        end)
    end

    -- --native-marks: the strings that name the module and its protocol (the
    -- signing labels, the token magic, the anti-debug list) are stored XORed with
    -- a byte the build draws, and decoded once into a private buffer. `strings`
    -- on the .so then finds neither the project nor the frameworks it looks for.
    do
        local dir = DIR .. "/marks"
        sh("mkdir -p '" .. dir .. "'")
        local SOURCE = 'local n=0 for i=1,10 do n=n+i end print("sum", n)'

        local function marks_build(name, adjust)
            local where = dir .. "/" .. name
            sh("mkdir -p '" .. where .. "'")
            write_file(where .. "/ox.c", assert(read_file("native/ox.c")))
            write_file(where .. "/ox_secret.h", native.header(assert(read_file(SECRET))))
            -- The install name of a Mach-O built with -dynamiclib defaults to
            -- the -o argument, and the suite's build path contains the repo
            -- name ("lua-protect-native"), which is the one needle this test
            -- asserts about. Name the module as its own dylib instead.
            local install = jit and jit.os == "OSX" and " -Wl,-install_name,libox.so" or ""
            local options = {
                preset = "max", seed = 79, anti_debug = false,
                native_lib = where .. "/libox.so",
                native_secret = SECRET,
                native_marks = true,
                native_marks_header = where .. "/ox_marks.h",
                native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. install .. " -o '" .. where ..
                    "/libox.so' '" .. where .. "/ox.c'",
            }
            if adjust then adjust(options, where) end
            local artifact = where .. "/app.lua"
            write_file(artifact, protect.protect(SOURCE, options))
            return artifact, where
        end

        test("the module keeps its marks out of the file", function()
            local artifact, where = marks_build("match")
            local header = assert(read_file(where .. "/ox_marks.h"), "no mask was written")
            local mask = tonumber(header:match("#define OX_MARK_X 0x(%x%x)"), 16)
            assert(mask and mask ~= 0, "the mask is missing or zero")
            local module = assert(read_file(where .. "/libox.so"))
            for _, mark in ipairs({ "LP1", "lua-protect", "OXTK", "OXSTEP",
                "TracerPid:", "frida", "gum-js", "libpin", "x64dbg", "ida64" }) do
                assert(not module:find(mark, 1, true),
                    "the module still carries " .. mark .. " in clear text")
            end
            local code, output = run(artifact)
            assert(code == 0, "the marks build failed: " .. output)
            assert(output:find("sum%s+55"), "wrong output: " .. output)
        end)

        test("every build draws its own mask", function()
            local _, a = marks_build("mask_a")
            local _, b = marks_build("mask_b")
            local first = assert(read_file(a .. "/ox_marks.h"))
            local second = assert(read_file(b .. "/ox_marks.h"))
            local one = tonumber(first:match("#define OX_MARK_X 0x(%x%x)"), 16)
            local two = tonumber(second:match("#define OX_MARK_X 0x(%x%x)"), 16)
            assert(one and two, "a header is missing the mask")
            assert(one >= 1 and one <= 255 and two >= 1 and two <= 255,
                "the mask is outside a byte or zero")
            -- Two builds may collide once in 255; eight draws may not. What the
            -- mask buys is that the stored bytes are not a constant of the tool.
            local seen = {}
            for _ = 1, 8 do seen[native.marks_mask()] = true end
            local distinct = 0
            for _ in pairs(seen) do distinct = distinct + 1 end
            assert(distinct > 1, "the mask does not change between builds")
        end)

        test("the obfuscated marks still verify a license and a step", function()
            -- The labels are used by the signing key and the step base: if the
            -- decode were wrong, a token would stop verifying and the payload
            -- would not open. Built with a license so ox_check() runs for real.
            local token = native.issue(assert(read_file(SECRET)), { days = 1, tag = "demo" })
            local artifact = marks_build("license", function(options)
                options.license = native.hex(token)
                options.license_tag = "demo"
            end)
            local code, output = run(artifact)
            assert(code == 0, "a licensed marks build failed: " .. output)
            assert(output:find("sum%s+55"), "wrong output: " .. output)
            -- A token the module rejects is refused by the builder first, and the
            -- refusals themselves are covered where they belong (a foreign tag, a
            -- deleted ox_check). What matters here is that a mask other than the
            -- default still decodes the signing label: the licensed build above
            -- would not have opened otherwise.
        end)

        test("native_marks refuses what cannot work", function()
            local function fails(options, pattern)
                local ok, err = pcall(protect.protect, "return 1", options)
                assert(not ok, "build was accepted: " .. pattern)
                assert(tostring(err):find(pattern, 1, true), "wrong error: " .. tostring(err))
            end
            fails({ native_marks = true }, "needs native_lib")
            fails({ native_marks = true, native_lib = "ox.so" }, "needs native_cc")
            fails({ native_marks = "yes", native_lib = "ox.so", native_cc = "cc" },
                "must be a boolean")
            fails({ native_marks_header = "x.h" }, "only applies with native_marks")
            fails({ native_marks = true, native_lib = "ox.so", native_cc = "cc", vm = "off" },
                "needs VM mode")
        end)
    end

    -- --native-junk: bytes that decide nothing, so that no two builds of the
    -- module are the same file. A hash, a YARA rule or an AV signature written
    -- against one build stops matching the next.
    do
        local dir = DIR .. "/junk"
        sh("mkdir -p '" .. dir .. "'")
        local SOURCE = 'local n=0 for i=1,10 do n=n+i end print("sum", n)'

        local function junk_build(name, extra)
            local where = dir .. "/" .. name
            sh("mkdir -p '" .. where .. "'")
            write_file(where .. "/ox.c", assert(read_file("native/ox.c")))
            write_file(where .. "/ox_secret.h", native.header(assert(read_file(SECRET))))
            local options = {
                preset = "max", seed = 83, anti_debug = false,
                native_lib = where .. "/libox.so",
                native_secret = SECRET,
                native_junk = true,
                native_junk_header = where .. "/ox_junk.h",
                native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. where ..
                    "/libox.so' '" .. where .. "/ox.c'",
            }
            for key, value in pairs(extra or {}) do options[key] = value end
            local artifact = where .. "/app.lua"
            write_file(artifact, protect.protect(SOURCE, options))
            return artifact, where
        end

        test("the junk lands in the module and changes nothing", function()
            local artifact, where = junk_build("match")
            local header = assert(read_file(where .. "/ox_junk.h"), "no junk header")
            local len = tonumber(header:match("#define OX_JUNK_LEN (%d+)"))
            assert(len and len >= 256, "the junk table is missing or too small")
            -- The bytes have to be in the file, otherwise nothing changed.
            local bytes = {}
            for hex in header:gmatch("0x(%x%x),") do bytes[#bytes + 1] = string.char(tonumber(hex, 16)) end
            assert(#bytes == len, "the header is not self-consistent")
            local module = assert(read_file(where .. "/libox.so"))
            assert(module:find(table.concat(bytes), 1, true),
                "the junk table did not reach the module")
            local code, output = run(artifact)
            assert(code == 0, "the junk build failed: " .. output)
            assert(output:find("sum%s+55"), "wrong output: " .. output)
        end)

        test("two builds with junk are different files", function()
            local _, a = junk_build("pair_a")
            local _, b = junk_build("pair_b")
            local one = assert(read_file(a .. "/libox.so"))
            local two = assert(read_file(b .. "/libox.so"))
            assert(one ~= two, "two builds produced the same module file")
            -- The junk table length is drawn per build (uniformly 256..1023, see
            -- tools/native.lua), so a hard 512 threshold flaked whenever the
            -- shorter draw made the legitimate gap smaller than the constant
            -- (~5% of runs; 433 was observed). Derive the floor from the actual
            -- lengths instead. Two independently drawn tables agree at about a
            -- 1/256 rate at every position (junk bytes are uniform), so over the
            -- overlap min(len_a, len_b) the expected difference count is
            -- ~min * 255/256 -- at the 256 floor that is ~255 differences, with
            -- a per-position match probability of 1/256 against needing half
            -- the bytes to collide. Half the minimum length is therefore far
            -- below the legitimate expectation and far above the regression this
            -- check exists to catch (identical/missing junk: differences ~0
            -- modulo the guard-stride edit in the code, which is a small fixed
            -- number of bytes), so floor(min/2) cannot flake in either
            -- direction. The len >= 256 and bytes-in-file checks above stay.
            local header_a = assert(read_file(a .. "/ox_junk.h"), "build A wrote no junk header")
            local header_b = assert(read_file(b .. "/ox_junk.h"), "build B wrote no junk header")
            local len_a = tonumber(header_a:match("#define OX_JUNK_LEN (%d+)"))
            local len_b = tonumber(header_b:match("#define OX_JUNK_LEN (%d+)"))
            assert(len_a and len_a >= 256, "build A junk length missing or too small")
            assert(len_b and len_b >= 256, "build B junk length missing or too small")
            local differences = 0
            for i = 1, math.min(#one, #two) do
                if one:byte(i) ~= two:byte(i) then differences = differences + 1 end
            end
            -- The seed also becomes the guard's scan stride, so the code is not
            -- byte-identical either, not just the data.
            local floor_diff = math.floor(math.min(len_a, len_b) / 2)
            assert(differences > floor_diff,
                string.format("only %d bytes differ (junk lengths %d/%d, floor %d): the build is nearly the same file",
                    differences, len_a, len_b, floor_diff))
        end)

        test("live decoys run in a build whose keys come from the module", function()
            -- With --native-lib every prototype is decrypted through ox_step(id),
            -- which answers only for the id it expects, once, in order. The decoy
            -- pass walks the decoy ids after the chunk returned: if it asked out
            -- of order, or twice, the artifact would not open.
            local artifact = junk_build("live", { live_decoys = true, junk_protos = 8 })
            local code, output = run(artifact)
            assert(code == 0, "a live-decoy build failed: " .. output)
            assert(output:find("sum%s+55"), "wrong output: " .. output)
        end)

        test("native_junk refuses what cannot work", function()
            local function fails(options, pattern)
                local ok, err = pcall(protect.protect, "return 1", options)
                assert(not ok, "build was accepted: " .. pattern)
                assert(tostring(err):find(pattern, 1, true), "wrong error: " .. tostring(err))
            end
            fails({ native_junk = true }, "needs native_lib")
            fails({ native_junk = true, native_lib = "ox.so" }, "needs native_cc")
            fails({ native_junk = "yes", native_lib = "ox.so", native_cc = "cc" },
                "must be a boolean")
            fails({ native_junk_header = "x.h" }, "only applies with native_junk")
            fails({ native_junk = true, native_lib = "ox.so", native_cc = "cc", vm = "off" },
                "needs VM mode")
        end)
    end

    -- --native-cff: the two key functions stop being a straight run of calls and
    -- become a state machine whose state numbers are drawn per build. The steps
    -- and their order stay the same, so every known answer has to stay the same
    -- too; what changes is that the code no longer reads as "call this, then
    -- that", and that the compare constants differ between builds, so a signature
    -- written against one build's code does not match the next.
    do
        local dir = DIR .. "/cff"
        sh("mkdir -p '" .. dir .. "'")
        local SOURCE = 'local n=0 for i=1,10 do n=n+i end print("sum", n)'

        local function cff_build(name, adjust)
            local where = dir .. "/" .. name
            sh("mkdir -p '" .. where .. "'")
            write_file(where .. "/ox.c", assert(read_file("native/ox.c")))
            write_file(where .. "/ox_secret.h", native.header(assert(read_file(SECRET))))
            local options = {
                preset = "max", seed = 83, anti_debug = false,
                native_lib = where .. "/libox.so",
                native_secret = SECRET,
                native_cff = true,
                native_cff_header = where .. "/ox_hard.h",
                native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. where ..
                    "/libox.so' '" .. where .. "/ox.c'",
            }
            if adjust then adjust(options, where) end
            local artifact = where .. "/app.lua"
            write_file(artifact, protect.protect(SOURCE, options))
            return artifact, where
        end

        local function states(where)
            local header = assert(read_file(where .. "/ox_hard.h"), "no state header")
            assert(header:find("#define OX_CFF 1", 1, true), "the header does not switch it on")
            local list = {}
            for value in header:gmatch("#define OX_CFF_[%u%d]+ 0x(%x+)u") do
                list[#list + 1] = tonumber(value, 16)
            end
            return list, header
        end

        local function le32(value)
            return string.char(value % 256, math.floor(value / 256) % 256,
                math.floor(value / 65536) % 256, math.floor(value / 16777216) % 256)
        end

        test("a flattened key still opens the payload", function()
            -- ox_kdf() is flattened and ox_open() cannot work without it, so a
            -- payload that unpacks at all is the known answer of the whole
            -- sequence: the same key, block order and final word as before.
            local artifact = cff_build("match")
            local list = states((artifact:gsub("[^/]+$", "")))
            assert(#list == 5, "expected five state numbers, got " .. #list)
            local code, output = run(artifact)
            assert(code == 0, "the cff build failed: " .. output)
            assert(output:find("sum%s+55"), "wrong output: " .. output)
        end)

        test("a flattened signing key still verifies a license", function()
            -- The second flattened function is the ticket's signing key: a licensed
            -- build only runs if ox_check() recomputes it exactly as the builder did.
            local token = native.issue(assert(read_file(SECRET)), { days = 1, tag = "demo" })
            local artifact = cff_build("license", function(options)
                options.license = native.hex(token)
                options.license_tag = "demo"
            end)
            local code, output = run(artifact)
            assert(code == 0, "a licensed cff build failed: " .. output)
            assert(output:find("sum%s+55"), "wrong output: " .. output)
        end)

        test("the dispatcher carries the drawn states, and two builds differ", function()
            local _, a = cff_build("pair_a")
            local _, b = cff_build("pair_b")
            local one, first = states(a)
            local _, second = states(b)
            assert(first ~= second, "two builds drew the same state header")
            local seen = {}
            for _, value in ipairs(one) do
                assert(value ~= 0, "a state number is zero")
                assert(not seen[value], "two state numbers are equal")
                seen[value] = true
            end
            -- The numbers are not just notes in a header: each one is a compare
            -- constant of the dispatcher, so it has to be inside the code -- the
            -- executable segment, not "somewhere in the file", where .rodata
            -- would satisfy the check just as well.
            local module = assert(read_file(a .. "/libox.so"))
            local segment = assert(native.exec_segment(module), "no executable segment")
            -- x86-64 keeps these compare constants inline in the instruction
            -- stream; arm64 materializes a 32-bit constant out of mov/movk
            -- 16-bit immediates, so it never appears as four contiguous bytes
            -- (verified on the macOS arm64 runner: 0 hits by construction).
            local inline_imm = jit and (jit.arch == "x86" or jit.arch == "x64")
            if inline_imm then
                for _, value in ipairs(one) do
                    local hits = 0
                    local at = 1
                    while true do
                        local found = segment.bytes:find(le32(value), at, true)
                        if not found then break end
                        hits = hits + 1
                        at = found + 1
                    end
                    assert(hits >= 2, string.format(
                        "state 0x%x is in the header but not in the dispatcher (%d hits)", value, hits))
                end
            end
            -- And the machine is what differs between two builds: same source,
            -- same secret, different code. The floor is the mechanism, not a guess:
            -- five states, at least two compare sites each, four bytes per site.
            -- How far above it a pair lands depends on whether GCC also lays the
            -- function out differently (measured: 262 .. 7520 differing bytes on
            -- the same source), so the check is "the code moved", not a number.
            local other = assert(read_file(b .. "/libox.so"))
            local other_segment = assert(native.exec_segment(other), "no executable segment")
            local differences = 0
            for i = 1, math.min(#segment.bytes, #other_segment.bytes) do
                if segment.bytes:byte(i) ~= other_segment.bytes:byte(i) then
                    differences = differences + 1
                end
            end
            -- 40 was measured on x86-64 (ten compare sites, 4 bytes each, plus
            -- layout). arm64 encodes each drawn constant as mov/movk immediates,
            -- so at least one 4-byte instruction has to differ per site that the
            -- compiler did not fold away; one is the honest floor there.
            local floor = inline_imm and 40 or 4
            assert(differences >= floor,
                "only " .. differences .. " bytes of code differ: the states change nothing")
        end)

        test("native_cff refuses what cannot work", function()
            local function fails(options, pattern)
                local ok, err = pcall(protect.protect, "return 1", options)
                assert(not ok, "build was accepted: " .. pattern)
                assert(tostring(err):find(pattern, 1, true), "wrong error: " .. tostring(err))
            end
            fails({ native_cff = true }, "needs native_lib")
            fails({ native_cff = true, native_lib = "ox.so" }, "needs native_cc")
            fails({ native_cff = "yes", native_lib = "ox.so", native_cc = "cc" },
                "must be a boolean")
            fails({ native_cff_header = "x.h" }, "only applies with native_cff")
            fails({ native_cff = true, native_lib = "ox.so", native_cc = "cc", vm = "off" },
                "needs VM mode")
        end)
    end

    -- --native-constants: the three tables that name the algorithm before
    -- anything else does ("expand 32-byte k", SHA-256's K and its IV). They are
    -- stored masked with a keystream derived from the module's secret, so a byte
    -- scan of the file finds none of them, while the module still computes the
    -- same ChaCha20 and SHA-256 as before.
    do
        local dir = DIR .. "/consts"
        sh("mkdir -p '" .. dir .. "'")
        local SOURCE = 'print("consts", 6 * 7)'
        local HARDEN = " -fno-ident -fno-asynchronous-unwind-tables" ..
            " -fno-unwind-tables " .. GNU_LD .. ""

        local function write_module(where, consts)
            sh("mkdir -p '" .. where .. "'")
            write_file(where .. "/ox.c", assert(read_file("native/ox.c")))
            write_file(where .. "/ox_secret.h", native.header(assert(read_file(SECRET)),
                consts and { consts = true } or nil))
        end

        local function consts_cc(where)
            return COMPILER .. " -O2 -fPIC " .. SHARED .. " -s" .. HARDEN .. " -o '" .. where ..
                "/libox.so' '" .. where .. "/ox.c'"
        end

        local function consts_build(name, extra)
            local where = dir .. "/" .. name
            write_module(where, false)
            local options = {
                preset = "max", seed = 89, anti_debug = false,
                native_lib = where .. "/libox.so",
                native_secret = SECRET,
                native_secret_header = where .. "/ox_secret.h",
                native_constants = true,
                native_cc = consts_cc(where),
            }
            for key, value in pairs(extra or {}) do options[key] = value end
            local artifact = where .. "/app.lua"
            write_file(artifact, protect.protect(SOURCE, options))
            return artifact, where
        end

        test("a stock module still names its algorithm, the masked one does not", function()
            -- The control: the same source, the same secret, the flag left out.
            local control = dir .. "/control"
            write_module(control, false)
            assert(sh(consts_cc(control)), "compiler failed")
            local stock = assert(read_file(control .. "/libox.so"))
            local before = native.consts_found(stock)
            assert(#before >= 3, "the control module has no constants to hide (" ..
                #before .. " found)")

            local artifact, where = consts_build("hidden")
            local hidden = assert(read_file(where .. "/libox.so"))
            local after = native.consts_found(hidden)
            assert(#after == 0, "the masked module still contains " .. table.concat(after, ", "))
            -- And it is still the same algorithm: the artifact opens and runs.
            local code, output = run(artifact)
            assert(code == 0, "a build with masked constants failed: " .. output)
            assert(output:find("consts%s+42"), "wrong output: " .. output)
        end)

        test("the masked words come back exactly, and only with their own secret", function()
            local secret = assert(read_file(SECRET))
            local header = native.header(secret, { consts = true })
            assert(header:find("#define OX_CONSTS_MASKED", 1, true),
                "the header does not switch the masked tables on")
            assert(header:find("OX_CONSTS_SALT", 1, true), "the header has no salt")
            local sigma, sha_k, sha_iv = native.consts_unmask(header, secret)
            for i = 1, 4 do
                assert(sigma[i] == native.CHA_SIGMA[i], "sigma word " .. i .. " is wrong")
            end
            for i = 1, 64 do
                assert(sha_k[i] == native.SHA_K[i], "SHA-256 K word " .. i .. " is wrong")
            end
            for i = 1, 8 do
                assert(sha_iv[i] == native.SHA_IV[i], "SHA-256 IV word " .. i .. " is wrong")
            end
            -- A foreign secret does not unmask them, and the module's startup
            -- check is the same question: the tables would be wrong, so it wipes
            -- the key instead of deriving from them.
            local foreign = string.rep("\7", 32)
            local wrong = { native.consts_unmask(header, foreign) }
            assert(wrong[1] ~= native.CHA_SIGMA[1],
                "a foreign secret unmasked the same tables")
            -- The salt is derived from the secret, not drawn per build: a
            -- header regenerated inside a seal's two links (build-windows.bat
            -- does exactly that) must mask to the same words both times.
            local again = native.header(secret, { consts = true })
            assert(again:match("#define OX_CONSTS_SALT%s+(0x%x+)") ==
                header:match("#define OX_CONSTS_SALT%s+(0x%x+)"),
                "two builds drew different salts for one secret")
        end)

        test("the hardened compile leaves no compiler name in the module", function()
            -- What the Makefile and build-windows.bat do: -fno-ident alone does not
            -- remove .comment (the startup objects carry it), so the section is
            -- dropped after the link.
            local where = dir .. "/hardened"
            write_module(where, false)
            assert(sh(consts_cc(where)), "compiler failed")
            if sh("command -v objcopy >/dev/null 2>&1") then
                assert(sh("objcopy --remove-section=.comment '" .. where .. "/libox.so'"),
                    "objcopy failed")
            end
            local module = assert(read_file(where .. "/libox.so"))
            assert(not module:find("GCC:", 1, true),
                "the module still names the compiler that built it")
            assert(not module:find(".note.gnu.build-id", 1, true),
                "the module still carries a build id")
        end)

        test("a module that keeps its constants is refused, not shipped", function()
            -- native_cc that does not compile anything: the header was written,
            -- the module was not rebuilt, so the flag bought nothing. The build
            -- has to say so instead of writing a summary that claims otherwise.
            local where = dir .. "/stale"
            write_module(where, false)
            assert(sh("cc -O2 -fPIC " .. SHARED .. " -s -o '" .. where .. "/libox.so' '" ..
                where .. "/ox.c'"), "compiler failed")
            local ok, err = pcall(protect.protect, SOURCE, {
                preset = "max", seed = 90, anti_debug = false,
                native_lib = where .. "/libox.so", native_secret = SECRET,
                native_secret_header = where .. "/ox_secret.h",
                native_constants = true, native_cc = "true",
            })
            assert(not ok, "the build was accepted with the constants still in the module")
            assert(tostring(err):find("still contains", 1, true), "wrong error: " .. tostring(err))
        end)

        test("native_constants refuses what cannot work", function()
            local function fails(options, pattern)
                local ok, err = pcall(protect.protect, "return 1", options)
                assert(not ok, "build was accepted: " .. pattern)
                assert(tostring(err):find(pattern, 1, true), "wrong error: " .. tostring(err))
            end
            fails({ native_constants = true }, "needs native_lib")
            fails({ native_constants = true, native_lib = "ox.so" }, "needs native_cc")
            fails({ native_constants = "yes", native_lib = "ox.so", native_cc = "cc" },
                "must be a boolean")
            fails({ native_secret_header = "x.h" }, "only applies with native_secret")
        end)
    end

    -- --native-payload: the packed payload moves into the module as well, so a
    -- leaked .lua keeps the numbers it pairs with and the call, nothing to copy.
    -- What it does not do is change who can ask the module for the bytes: the
    -- dynamic path is the one in docs/oracle.md, unchanged.
    do
        local dir = DIR .. "/payload"
        sh("mkdir -p '" .. dir .. "'")
        -- Long enough that the payload is a real part of the file: forty
        -- functions, so the size difference measures the move, not the noise.
        local lines = { "local acc = 0" }
        for i = 1, 40 do
            lines[#lines + 1] = string.format(
                "local function f%d(x) return x + %d end acc = acc + f%d(%d)", i, i, i, i)
        end
        lines[#lines + 1] = 'print("acc", acc)'
        local SOURCE = table.concat(lines, "\n")

        local function payload_build(name, extra)
            local where = dir .. "/" .. name
            sh("mkdir -p '" .. where .. "'")
            write_file(where .. "/ox.c", assert(read_file("native/ox.c")))
            write_file(where .. "/ox_secret.h", native.header(assert(read_file(SECRET))))
            local options = {
                preset = "max", seed = 63, anti_debug = false,
                native_lib = where .. "/libox.so", native_secret = SECRET,
                native_loader = true, native_payload = true,
                native_payload_inc = where .. "/ox_payload.inc",
                native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. where ..
                    "/libox.so' '" .. where .. "/ox.c'",
            }
            for key, value in pairs(extra or {}) do options[key] = value end
            local artifact = where .. "/app.lua"
            write_file(artifact, protect.protect(SOURCE, options))
            return artifact, where
        end

        local function compile_plain(where)
            sh("rm -f '" .. where .. "/ox_payload.inc'")
            assert(sh(COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. where .. "/libox.so' '" ..
                where .. "/ox.c'"), "recompile failed")
        end

        test("the payload can live in the module instead of the artifact", function()
            local artifact, where = payload_build("match")
            local inc = assert(read_file(where .. "/ox_payload.inc"), "no payload header")
            assert(inc:find("g_payload_blob", 1, true) and inc:find("g_payload_digest", 1, true),
                "the header does not carry the packed payload")
            assert(inc:find("g_payload_offsets", 1, true) and inc:find("g_payload_lens", 1, true),
                "the header has no frame table, so the module cannot hand out one frame")
            local code, output = run(artifact)
            assert(code == 0, "artifact failed: " .. output)
            assert(output:find("acc%s+1640"), "wrong output: " .. output)

            local text = assert(read_file(artifact))
            assert(text:find("ox_frame", 1, true),
                "the artifact does not ask the module for a payload frame")
            assert(not text:find("ox_payload", 1, true),
                "the artifact still asks for the whole payload")
            -- Control: the same program with the payload in the artifact.
            local plain_where = where .. "-plain"
            sh("mkdir -p '" .. plain_where .. "'")
            write_file(plain_where .. "/ox.c", assert(read_file("native/ox.c")))
            write_file(plain_where .. "/ox_secret.h", native.header(assert(read_file(SECRET))))
            local plain = protect.protect(SOURCE, {
                preset = "max", seed = 63, anti_debug = false,
                native_lib = plain_where .. "/libox.so", native_secret = SECRET,
                native_loader = true,
            })
            assert(#plain > #text + 1024, string.format(
                "moving the payload saved only %d bytes (%d -> %d)",
                #plain - #text, #plain, #text))

            pcall(ffi.cdef, "int ox_has_payload(void); "
                .. "int ox_frames(uint32_t*,uint32_t*); "
                .. "int ox_frame(uint32_t,uint8_t*,size_t,size_t*);")
            local lib = ffi.load(where .. "/libox.so")
            assert(lib.ox_has_payload() == 1, "the rebuilt module does not carry a payload")
            local cnt, dg = ffi.new("uint32_t[1]"), ffi.new("uint32_t[1]")
            assert(lib.ox_guard() == 0, "clean process failed the guard")
            assert(lib.ox_frames(cnt, dg) == 0, "the frame count was not answered")
            assert(tonumber(cnt[0]) >= 1, "implausible frame count: " .. tostring(cnt[0]))
            local len = ffi.new("size_t[1]")
            -- The size query answers before the guard: it hands out no bytes, and
            -- the builder asks a module it just rebuilt, not a host.
            assert(lib.ox_frame(0, nil, 0, len) == 2, "a size query was not answered")
            assert(tonumber(len[0]) > 1024, "implausible frame size: " .. tostring(len[0]))
            local buf = ffi.new("uint8_t[?]", tonumber(len[0]))
            assert(lib.ox_frame(0, buf, tonumber(len[0]), len) == 0, "the frame did not come back")
            assert(lib.ox_frame(tonumber(cnt[0]), nil, 0, len) == -2,
                "an index past the last frame was accepted")
            assert(lib.ox_frame(0, nil, 0, nil) == -1, "missing out parameters were accepted")
            assert(lib.ox_frames(nil, dg) == -1, "ox_frames accepted a missing argument")

            -- The module hands the payload over by the frame, not as one string:
            -- a build cut into small frames must produce several, and the whole
            -- payload must not be one of them.
            local many, many_where = payload_build("frames", { payload_frame_bytes = 512 })
            local code3, out3 = run(many)
            assert(code3 == 0, "a many-frame payload failed: " .. out3)
            local inc3 = assert(read_file(many_where .. "/ox_payload.inc"))
            local count3 = tonumber(inc3:match("g_payload_count = (%d+)"))
            assert(count3 and count3 > 3, "the header was not split into frames: " .. tostring(count3))
            local lib3 = ffi.load(many_where .. "/libox.so")
            local cnt3 = ffi.new("uint32_t[1]")
            assert(lib3.ox_frames(cnt3, dg) == 0 and tonumber(cnt3[0]) == count3,
                "the module disagrees with the header about the frame count")
            -- The size query answers before the guard; the bytes do not.
            local total, biggest = 0, 0
            assert(lib3.ox_frame(0, nil, 0, len) == 2, "frame 0 has no size")
            local first_size = tonumber(len[0])
            local probe_buf = ffi.new("uint8_t[?]", first_size)
            assert(lib3.ox_frame(0, probe_buf, first_size, len) == 1,
                "a frame came back before the guard passed")
            assert(probe_buf[0] == 0 and probe_buf[63] == 0,
                "the refused frame left bytes in the buffer")
            assert(lib3.ox_guard() == 0, "the frame module failed the guard in a clean process")
            for i = 0, count3 - 1 do
                assert(lib3.ox_frame(i, nil, 0, len) == 2, "frame " .. i .. " has no size")
                local size = tonumber(len[0])
                total, biggest = total + size, math.max(biggest, size)
                local frame = ffi.new("uint8_t[?]", size)
                assert(lib3.ox_frame(i, frame, size, len) == 0, "frame " .. i .. " did not come back")
            end
            assert(biggest * 2 < total, string.format(
                "one frame is half the payload: %d of %d", biggest, total))
        end)

        test("a module without a payload is refused, not half-started", function()
            local artifact, where = payload_build("noinc")
            compile_plain(where)
            -- The probe is asked in a child process on purpose: the builder has
            -- already dlopen()ed this path, so an in-process load would hand back
            -- the module as it was before the recompile.
            local probe = io.popen("'" .. INTERP .. "' -e 'local ffi=require(\"ffi\")" ..
                " ffi.cdef\"int ox_has_payload(void);\" local l=ffi.load(\"" .. where ..
                "/libox.so\") io.write(tostring(tonumber(l.ox_has_payload())))' 2>&1")
            local reported = probe:read("*a")
            probe:close()
            assert(reported:find("^0"), "the recompiled module still claims a payload: " .. reported)
            local code, output = run(artifact)
            assert(code ~= 0, "a module without the payload still ran: " .. output)
            assert(output:find("native module has no payload", 1, true),
                "unexpected failure: " .. output)
        end)

        test("the module of another build cannot supply this payload", function()
            local artifact, where = payload_build("foreign")
            local code, output = run(artifact)
            assert(code == 0, "artifact failed: " .. output)
            local _, other = payload_build("foreign_b", { seed = 64 })
            sh("cp '" .. other .. "/libox.so' '" .. where .. "/libox.so'")
            local code2, output2 = run(artifact)
            assert(code2 ~= 0, "the artifact ran on another build's payload: " .. output2)
            assert(output2:find("damaged payload", 1, true),
                "expected a damaged payload, got: " .. output2)
        end)

        -- The builder used to trust a file: it read the key, built the artifact
        -- around it and hoped the module carried the same one. Both mismatches
        -- below ended as "bad payload" on a user's machine, after shipping.
        test("a module left over from another build is caught at build time", function()
            local _, where = payload_build("stale")
            local ok, err = pcall(protect.protect, SOURCE, {
                preset = "max", seed = 64, anti_debug = false,
                native_lib = where .. "/libox.so", native_secret = SECRET,
                native_loader = true, native_payload = true,
                native_payload_inc = where .. "/ox_payload.inc",
                -- A command that succeeds and rebuilds nothing: exactly what
                -- `make` does when it decides the .so is up to date.
                native_cc = "true",
            })
            assert(not ok, "the builder accepted a module that holds another payload")
            assert(tostring(err):find("still carries payload", 1, true),
                "the wrong error: " .. tostring(err))
        end)

        test("the builder refuses a module built with a different key", function()
            local where = DIR .. "/keys"
            sh("mkdir -p '" .. where .. "'")
            local module = build_module(where .. "/libox.so", SECRET, "", nil)
            local ok, err = pcall(protect.protect, "return 1", {
                preset = "balanced", native_lib = module, native_secret = OTHER_KEY,
            })
            assert(not ok, "a module with another key was accepted")
            assert(tostring(err):find("was built with key", 1, true),
                "the wrong error: " .. tostring(err))
            -- Control: the same module with the key it actually holds builds.
            local built = protect.protect("return 1", {
                preset = "balanced", native_lib = module, native_secret = SECRET,
            })
            assert(#built > 0, "the matching key was refused")
        end)

        test("--native-secret auto writes the key file the next build reads", function()
            local where = DIR .. "/autokey"
            sh("mkdir -p '" .. where .. "'")
            write_file(where .. "/ox.c", assert(read_file("native/ox.c")))
            local options = {
                preset = "balanced", seed = 71, native_lib = where .. "/libox.so",
                native_secret = "auto",
                native_secret_header = where .. "/ox_secret.h",
                native_secret_file = where .. "/secret.key",
                native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. where ..
                    "/libox.so' '" .. where .. "/ox.c'",
            }
            protect.protect("return 1", options)
            local key = assert(read_file(where .. "/secret.key"), "the key file was not written")
            assert(#key == 32, "the key file is not 32 bytes")
            -- The next build without --native-secret reads that file. Before the
            -- builder wrote it, this one spoke for the old key and died at start.
            local again = protect.protect("return 1", {
                preset = "balanced", native_lib = where .. "/libox.so",
                native_secret = where .. "/secret.key",
            })
            assert(#again > 0, "the key written by --native-secret auto does not match")
        end)

        test("payload and an embedded module survive the two-pass build", function()
            local where = dir .. "/embed"
            sh("mkdir -p '" .. where .. "'")
            write_file(where .. "/ox.c", assert(read_file("native/ox.c")))
            write_file(where .. "/ox_secret.h", native.header(assert(read_file(SECRET))))
            local artifact = where .. "/app.lua"
            write_file(artifact, protect.protect(SOURCE, {
                preset = "max", seed = 65, anti_debug = false, native_secret = SECRET,
                native_lib = where .. "/libox.so", native_loader = true,
                native_payload = true, native_payload_inc = where .. "/ox_payload.inc",
                native_embed = true,
                native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. where ..
                    "/libox.so' '" .. where .. "/ox.c'",
            }))
            -- The module travels inside the .lua: the header and the binary are
            -- build-side only. A start from a clean directory must still work.
            local ship = where .. "/ship"
            sh("mkdir -p '" .. ship .. "' && cp '" .. artifact .. "' '" .. ship .. "/app.lua'")
            sh("rm -f '" .. where .. "/libox.so' '" .. where .. "/ox_payload.inc'")
            local code, output = run(ship .. "/app.lua")
            assert(code == 0, "embedded payload artifact failed: " .. output)
            assert(output:find("acc%s+1640"), "wrong output: " .. output)
        end)

        -- --native-sealed: the digest of the module's code is taken at build time,
        -- so the guard can reject a file that was patched before it was loaded --
        -- the one hole the runtime baseline cannot see.
        local function sealed_build(name, extra, source)
            local where = DIR .. "/sealed/" .. name
            sh("mkdir -p '" .. where .. "'")
            write_file(where .. "/ox.c", assert(read_file("native/ox.c")))
            write_file(where .. "/ox_secret.h", native.header(assert(read_file(SECRET))))
            local options = {
                preset = "max", seed = 93, anti_debug = false,
                native_lib = where .. "/libox.so", native_secret = SECRET,
                native_sealed = true, native_sealed_header = where .. "/ox_text.h",
                native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -s -fno-ident" ..
                    " -fno-asynchronous-unwind-tables -fno-unwind-tables" ..
                    " " .. GNU_LD .. " -o '" .. where .. "/libox.so' '" ..
                    where .. "/ox.c'",
            }
            for key, value in pairs(extra or {}) do options[key] = value end
            local artifact = where .. "/app.lua"
            write_file(artifact, protect.protect(source or "print(\"sealed\", 6 * 7)", options))
            return artifact, where
        end

        test("a module patched on disk before it loads is refused", function()
            local artifact, where = sealed_build("hidden")
            local header = assert(read_file(where .. "/ox_text.h"), "no seal header")
            assert(header:find("#define OX_TEXT_SEAL 1", 1, true), "the seal is not switched on")
            local code, output = run(artifact)
            assert(code == 0, "the sealed build did not run: " .. output)
            assert(output:find("sealed%s+42"), "wrong output: " .. output)
            -- Same file, one byte flipped inside machine_id() -- a function this
            -- test never calls, so the patched module loads and runs up to the
            -- guard. The offset is real, not guessed: the probe asks the loader
            -- where the code landed and translates that back into the file.
            -- Where the byte inside ox_hwid landed in the file. Linux reads it
            -- from /proc/self/maps; macOS has no /proc, so ask the loader about
            -- the symbol: this module's __TEXT maps at vmaddr == fileoff == 0
            -- (the slide is the base), which is also how exec_segment() maps it
            -- in the digest.
            local probe = where .. "/probe.lua"
            local probe_body = {
                "local ffi = require('ffi')",
                "ffi.cdef('int ox_guard(void); int ox_hwid(unsigned char *out);')",
                "local m = ffi.load('" .. where .. "/libox.so')",
                "local target = ffi.cast('uintptr_t', m.ox_hwid) + 128",
            }
            if jit and jit.os == "OSX" then
                probe_body[#probe_body + 1] = "ffi.cdef('typedef struct { const char* dli_fname; void* dli_fbase; const char* dli_sname; void* dli_saddr; } Dl_info; int dladdr(const void *, Dl_info *);')"
                probe_body[#probe_body + 1] = "local info = ffi.new('Dl_info')"
                probe_body[#probe_body + 1] = "assert(ffi.C.dladdr(m.ox_hwid, info) ~= 0, 'dladdr failed')"
                probe_body[#probe_body + 1] = "print('OFFSET ' .. tostring(target - tonumber(ffi.cast('uintptr_t', info.dli_fbase))))"
            else
                probe_body[#probe_body + 1] = "local map = io.open('/proc/self/maps')"
                probe_body[#probe_body + 1] = "local off"
                probe_body[#probe_body + 1] = "for line in map:lines() do"
                probe_body[#probe_body + 1] = "  local s, e, f = line:match('^(%x+)%-(%x+) %S+ (%x+)')"
                probe_body[#probe_body + 1] = "  if s then"
                probe_body[#probe_body + 1] = "    s, e, f = tonumber(s, 16), tonumber(e, 16), tonumber(f, 16)"
                probe_body[#probe_body + 1] = "    if target >= s and target < e then off = f + (target - s) break end"
                probe_body[#probe_body + 1] = "  end"
                probe_body[#probe_body + 1] = "end"
                probe_body[#probe_body + 1] = "map:close()"
                probe_body[#probe_body + 1] = "print('OFFSET ' .. tostring(off))"
            end
            write_file(probe, table.concat(probe_body, "\n") .. "\n")
            local probe_code, probe_out = run(probe)
            assert(probe_code == 0, "the offset probe failed: " .. probe_out)
            local offset = tonumber(probe_out:match("OFFSET%s+(%d+)"))
            assert(offset, "the probe found no offset: " .. probe_out)
            local bytes = assert(read_file(where .. "/libox.so"))
            local patched = bytes:sub(1, offset) ..
                string.char((bytes:byte(offset + 1) + 1) % 256) .. bytes:sub(offset + 2)
            local copy = where .. "/lib_patched.so"
            write_file(copy, patched)
            write_file(probe, "local ffi = require('ffi')\n" ..
                "ffi.cdef('int ox_guard(void);')\n" ..
                "local m = ffi.load('" .. copy .. "')\n" ..
                "print(m.ox_guard())\n")
            local patch_code, answer = run(probe)
            assert(patch_code == 0, "the probe crashed: " .. answer)
            local rc = tonumber(answer:match("-?%d+"))
            assert(rc and rc ~= 0, "a module patched before load passed its guard: " .. answer)
            -- And the guard says which check it was: -5 is the code check, not the
            -- debugger or the maps scan.
            assert(rc == -5, "the guard answered " .. tostring(rc) .. " instead of -5")
        end)

        test("a module patched in .rodata or .data on disk is refused", function()
            -- The data seal hashes the non-executable segments from the file:
            -- one flipped byte in either must fail the guard the same way a
            -- code patch does (-5), while an unpatched copy still answers 0.
            local artifact, where = sealed_build("datapatch")
            local header = assert(read_file(where .. "/ox_text.h"), "no seal header")
            assert(header:find("#define OX_SEAL_DATA 1", 1, true), "the data seal is not switched on")
            local code, output = run(artifact)
            assert(code == 0, "the sealed build did not run: " .. output)
            local bytes = assert(read_file(where .. "/libox.so"))
            local secret = assert(read_file(SECRET))
            local segments = assert(native.data_segments(bytes), "no data segments parsed")
            assert(native.data_digest(bytes, secret, {}), "no data digest computed")
            -- Locate both slots from the header's masked bytes, so the patch
            -- offsets below can stay clear of the 32-byte ranges the digest
            -- deliberately zeroes.
            local function slot_of(name)
                local body = assert(header:match(name .. "%[32%] = {(.-)}"), "no " .. name .. " in header")
                local seq = {}
                for hex in body:gmatch("0x(%x%x)") do seq[#seq + 1] = string.char(tonumber(hex, 16)) end
                assert(#seq == 32, name .. " is not 32 bytes")
                return assert(bytes:find(table.concat(seq), 1, true), name .. " not found in module") - 1
            end
            local slots = { slot_of("OX_TEXT_SEAL_MAC"), slot_of("OX_SEAL_MAC2") }
            local function guard(rcopy)
                local probe = where .. "/probe_data.lua"
                write_file(probe, "local ffi = require('ffi')\n" ..
                    "ffi.cdef('int ox_guard(void);')\n" ..
                    "local m = ffi.load('" .. rcopy .. "')\n" ..
                    "print(m.ox_guard())\n")
                local pcode, answer = run(probe)
                assert(pcode == 0, "the probe crashed: " .. answer)
                return tonumber(answer:match("-?%d+"))
            end
            for _, seg in ipairs(segments) do
                -- The offset-0 segment is ELF headers + dynamic symbols: flip a
                -- byte there and the loader itself dies before the guard is
                -- asked anything, which proves nothing about the seal.
                if seg.offset ~= 0 then
                -- .rodata: well past the seal slots, inside the tables/strings.
                -- RW (.data): near the end of the file range, past the GOT.
                local off
                if slots[2] >= seg.offset and slots[2] < seg.offset + seg.size then
                    off = math.min(slots[2] + 4096, seg.offset + seg.size - 16)
                else
                    off = seg.offset + seg.size - 16
                end
                assert(off >= seg.offset and off < seg.offset + seg.size,
                    "patch offset outside the segment")
                local patched = bytes:sub(1, off) ..
                    string.char((bytes:byte(off + 1) + 1) % 256) .. bytes:sub(off + 2)
                assert(native.data_digest(patched, secret, slots) ~= native.data_digest(bytes, secret, slots),
                    "the builder digest did not notice the patch either")
                local copy = where .. "/lib_data_patched_" .. seg.offset .. ".so"
                write_file(copy, patched)
                local rc = guard(copy)
                assert(rc == -5, "a data-segment patch passed its guard with " .. tostring(rc))
                end
            end
        end)

        test("a sealed module embedded in the artifact carries its own seal", function()
            -- Regression (Windows report): the seal used to run after
            -- --native-embed had captured the module bytes, so the shipped
            -- copy was compiled against the previous build's ox_text.h and
            -- refused itself at startup ("damaged payload") whatever key
            -- was passed, while the sealed file left on disk was fine. The
            -- first build leaves that stale header behind; the second must
            -- seal first and embed the sealed bytes -- in both embed paths
            -- (deferred, after the runtime rebuild, and plain).
            local source = table.concat({
                "local arg1 = ...",
                "if arg1 ~= \"luraph-pwned-lmao\" then error(\"invalid key\", 0) end",
                "print(\"ok\")",
            }, "\n")
            local function check(name, extra)
                sealed_build(name)
                local artifact = sealed_build(name, extra, source)
                local code, output = run(artifact, "luraph-pwned-lmao")
                assert(code == 0,
                    "sealed+embedded artifact refused its own module: " .. output)
                assert(output:find("ok"), "wrong output: " .. output)
                local badcode, badout = run(artifact, "wrong")
                assert(badcode ~= 0 and badout:find("invalid key", 1, true)
                    and not badout:find("damaged payload", 1, true),
                    "wrong key did not reach the program: " .. badout)
            end
            check("embeddeferred", {
                seed = 1488, native_runtime = true, native_embed = true,
                native_inc = DIR .. "/sealed/embeddeferred/ox_rt.inc",
            })
            check("embedplain", {
                seed = 1488, native_runtime = false, native_embed = true,
            })
        end)

        test("a compiler that fails on locked output is retried", function()
            -- ld fails to open a just-written DLL on Windows while
            -- real-time AV scanning holds it ("Permission denied"), and
            -- the seal links back-to-back: one locked output must not
            -- fail the build. The flaky compiler fails its 1st run (the
            -- runtime rebuild's first attempt) and its 3rd (the seal's
            -- first pass) and compiles on every other invocation, so
            -- both retry paths in run_cc are pinned.
            local where = DIR .. "/sealed/flaky"
            sh("mkdir -p '" .. where .. "'")
            sh("rm -f '" .. where .. "/count' '" .. where .. "/ox_text.h' '" ..
                where .. "/libox.so'")
            write_file(where .. "/ox.c", assert(read_file("native/ox.c")))
            write_file(where .. "/ox_secret.h",
                native.header(assert(read_file(SECRET))))
            write_file(where .. "/flaky.sh", table.concat({
                "#!/bin/sh",
                "n=0",
                "if [ -f '" .. where .. "/count' ]; then n=$(cat '" .. where .. "/count'); fi",
                "n=$((n + 1))",
                "echo $n > '" .. where .. "/count'",
                "if [ $n -eq 1 ] || [ $n -eq 3 ]; then exit 1; fi",
                "exec " .. COMPILER .. " -O2 -fPIC " .. SHARED .. " -s -fno-ident" ..
                    " -fno-asynchronous-unwind-tables -fno-unwind-tables" ..
                    " " .. GNU_LD .. " -o '" .. where .. "/libox.so' '" .. where .. "/ox.c'",
            }, "\n"))
            local artifact = where .. "/app.lua"
            write_file(artifact, protect.protect('print("flaky", 6 * 7)', {
                preset = "max", seed = 93, anti_debug = false,
                native_lib = where .. "/libox.so", native_secret = SECRET,
                native_sealed = true, native_sealed_header = where .. "/ox_text.h",
                native_cc = "sh '" .. where .. "/flaky.sh'",
                native_runtime = true, native_inc = where .. "/ox_rt.inc",
            }))
            local code, output = run(artifact)
            assert(code == 0, "flaky-cc build did not run: " .. output)
            assert(output:find("flaky%s+42"), "wrong output: " .. output)
        end)

        test("native_sealed refuses what cannot work", function()
            local function fails(options, pattern)
                local ok, err = pcall(protect.protect, "return 1", options)
                assert(not ok, "build was accepted: " .. pattern)
                assert(tostring(err):find(pattern, 1, true), "wrong error: " .. tostring(err))
            end
            fails({ native_sealed = true }, "needs native_lib")
            fails({ native_sealed = true, native_lib = "ox.so" }, "needs native_cc")
            fails({ native_sealed = "yes", native_lib = "ox.so", native_cc = "cc" },
                "must be a boolean")
            fails({ native_sealed_header = "x.h" }, "only applies with native_sealed")
        end)

        -- Round 13: the guard covers the whole executable segment, not the six
        -- prologues it used to. A byte patched in the middle of a function that
        -- is never called still has to be noticed -- on a private copy of the
        -- module, because the poisoning is sticky for the whole process.
        if io.open("/proc/self/maps") then
            test("a byte patched in the middle of the code is caught by the sweep", function()
                local where = DIR .. "/sweep"
                sh("mkdir -p '" .. where .. "'")
                write_file(where .. "/ox.c", assert(read_file("native/ox.c")))
                write_file(where .. "/ox_secret.h", native.header(assert(read_file(SECRET))))
                assert(sh(COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. where .. "/libox.so' '" ..
                    where .. "/ox.c'"), "compiler failed")
                ffi.cdef("int mprotect(void *addr, size_t len, int prot);")
                local module = ffi.load(where .. "/libox.so")
                assert(module.ox_guard() == 0, "the clean copy did not pass its guard")
                -- Inside ox_step(): the guard calls the step, never the other way
                -- round, and this test does not call it at all. machine_id() was
                -- the target before, and on a GCC that inlined the guard's own
                -- access through it the patched byte got executed -- SIGILL in CI
                -- with 79/79 local runs. The patch has to sit in code the sweep
                -- reads and nothing runs.
                local addr = tonumber(ffi.cast("uintptr_t", module.ox_step)) + 32
                local page = 4096
                local start = addr - addr % page
                assert(ffi.C.mprotect(ffi.cast("void *", start), page, 7) == 0,
                    "mprotect RWX failed")
                local byte = ffi.cast("unsigned char *", addr)
                byte[0] = (byte[0] + 1) % 256
                ffi.C.mprotect(ffi.cast("void *", start), page, 5)
                local detected, calls = nil, 0
                for i = 1, 5000 do
                    local code = module.ox_guard()
                    calls = i
                    if code ~= 0 then detected = code; break end
                end
                assert(detected, "the sweep did not notice a patched byte in " .. calls .. " calls")
                assert(detected == -5, "the guard answered " .. detected .. " instead of -5")
                assert(calls > 1, "the patch was reported without a single sweep")
            end)
        else
            skip("a byte patched in the middle of the code is caught by the sweep",
                "needs /proc/self/maps")
        end
        -- Where the sweep can be caught out. The guard keeps 128 slice digests
        -- spread over the executable segment by a stride of ceil(slices/128) and
        -- re-hashes one slice per call, round-robin, so a byte in a slice that is
        -- not on that stride is never re-hashed -- however many calls a test
        -- makes. A fixed offset is therefore a coin flip: "ox_step + 32" landed
        -- outside the sweep on a 34 993-byte segment (136 slices, stride 2, odd
        -- slice 133) and 512 calls never noticed the patch. The target is
        -- computed instead:
        --   * the segment start and length the way ox_text_bounds() reads them
        --     (/proc/self/maps: the executable mapping holding the module);
        --   * the slice size and the 128-slice cap from native/ox.c itself;
        --   * a function from the module's own symbol table (nm -D -S) with
        --     room for a byte past its prologue, one this test never calls and
        --     the guard does not look at (its six prologue slots are excluded).
        local function defined_number(text, name, fallback)
            return tonumber(text:match("#define%s+" .. name .. "%s+(%d+)")) or fallback
        end

        local function exec_segment(addr)
            local maps = io.open("/proc/self/maps")
            if not maps then return nil end
            for line in maps:lines() do
                local first, last, perms = line:match("^(%x+)%-(%x+)%s+(%S+)")
                if first and perms:sub(3, 3) == "x" then
                    first, last = tonumber(first, 16), tonumber(last, 16)
                    if addr >= first and addr < last then
                        maps:close()
                        return first, last - first
                    end
                end
            end
            maps:close()
            return nil
        end

        local function symbols(path)
            local listed = io.popen("nm -D -S --defined-only '" .. path .. "' 2>/dev/null")
            if not listed then return nil end
            local out = {}
            for line in listed:lines() do
                local at, size, kind, name = line:match("^(%x+)%s+(%x+)%s+(%a)%s+(%S+)$")
                if at and kind == "T" and name then
                    out[#out + 1] = { name = name, at = tonumber(at, 16),
                                      size = tonumber(size, 16) }
                end
            end
            local ok = listed:close()
            if not ok and #out == 0 then return nil end
            return out
        end

        local function covered_target(module, path, oxc)
            local slice_bytes = defined_number(oxc, "OX_TEXT_SLICE", 256)
            local slice_cap = defined_number(oxc, "OX_TEXT_SLICES", 128)
            local step = tonumber(ffi.cast("uintptr_t", module.ox_step))
            local base, len = exec_segment(step)
            if not base then return nil, "no /proc/self/maps to place the text segment" end
            local listed = symbols(path)
            if not listed then return nil, "nm is not on PATH, so the exports have no sizes" end
            local slices = math.floor(len / slice_bytes)
            if slices == 0 then return nil, "the executable segment is shorter than one slice" end
            local stride = slices <= slice_cap and 1 or math.ceil(slices / slice_cap)
            -- nm prints file-relative addresses; one executable mapping means one
            -- constant shift, and ox_step -- found above through the loader --
            -- pins it.
            local anchor
            for _, entry in ipairs(listed) do
                if entry.name == "ox_step" then anchor = entry; break end
            end
            if not anchor then return nil, "the symbol table has no ox_step to anchor the mapping" end
            local delta = step - anchor.at
            local avoid = { ox_abi = true, ox_open = true, ox_check = true, ox_beat = true,
                            ox_hwid = true, ox_guard = true }
            local preferred = { ox_step = 1, ox_strkey = 2, ox_vstr = 3, ox_taint = 4,
                                ox_key_tag = 5, ox_lease_lapsed = 6, ox_secure_keypair = 7 }
            local order = {}
            for _, entry in ipairs(listed) do
                if not avoid[entry.name] then order[#order + 1] = entry end
            end
            table.sort(order, function(a, b)
                local ra, rb = preferred[a.name] or 99, preferred[b.name] or 99
                if ra ~= rb then return ra < rb end
                return a.name < b.name
            end)
            for _, entry in ipairs(order) do
                local first, stop = entry.at + delta, entry.at + delta + entry.size
                if first >= base and stop <= base + len and stop - first > 32 then
                    local from = math.floor((first - base) / slice_bytes)
                    for s = from, math.floor((stop - 1 - base) / slice_bytes) do
                        local lo = math.max(first, base + s * slice_bytes)
                        local hi = math.min(stop, base + (s + 1) * slice_bytes)
                        if s < slices and s % stride == 0 and hi - lo > 8 then
                            return { at = lo + 4, slice = s, stride = stride, slices = slices,
                                     name = entry.name,
                                     covered = math.min(math.ceil(slices / stride), slice_cap) }
                        end
                    end
                end
            end
            return nil, string.format("no never-called export sits in a covered slice " ..
                "(%d slices, stride %d)", slices, stride)
        end

        -- Phase B4: in a sealed build the guard re-verifies one more 256-byte
        -- slice on *every* call, and a disagreement is folded into the tamper
        -- accumulator instead of being answered. Two things have to hold, and
        -- both are checked here: the next call after a patch still answers 0
        -- (no new refusal turned up for a patcher to find), and the keys that
        -- come out afterwards are not the clean ones.
        test("Phase B4: a patched slice poisons the key without a new refusal", function()
            -- The VM header has to be written next to the copy of ox.c this
            -- build compiles, like every other per-build header here.
            local artifact, where = sealed_build("b4", {
                native_vm = true,
                native_vm_inc = DIR .. "/sealed/b4/ox_vm.inc",
            })
            local code, output = run(artifact)
            assert(code == 0, "the sealed VM build did not run: " .. output)
            local module = ffi.load(where .. "/libox.so")
            local salt = native.new_salt()
            local out = ffi.new("uint32_t[1]")
            assert(module.ox_guard() == 0, "the clean sealed module failed its guard")
            assert(module.ox_open(salt, 16, 0, out) == 0, "the clean module refused to open")
            local clean = tonumber(out[0])
            -- Inside a function this test never executes, in a slice the sweep
            -- really re-hashes (see the note above the sweep test).
            local target, why = covered_target(module, where .. "/libox.so",
                assert(read_file("native/ox.c")))
            if not target then
                if io.open("/proc/self/maps") then
                    skip("Phase B4: a patched slice poisons the key without a new refusal", why)
                    return
                end
                -- No /proc at all (macOS): keep the fixed offset, and let the
                -- mprotect below skip there for the reason it always did.
                target = { at = tonumber(ffi.cast("uintptr_t", module.ox_step)) + 32 }
            end
            local addr = target.at
            -- The loop below is bounded by 512 calls: one slice per call, and
            -- the sweep never holds more than the cap's worth of them.
            assert(not target.covered or target.covered <= 512,
                "the sweep would need more than 512 calls to reach the patch")
            local page = 4096
            local start = addr - addr % page
            if ffi.C.mprotect(ffi.cast("void *", start), page, 7) ~= 0 then
                -- Same wall the prologue test hits: a loaded image's code page
                -- cannot be made writable on Apple silicon (code signing), so
                -- there is no patched byte to test with.
                skip("Phase B4: a patched slice poisons the key without a new refusal",
                    ffi.os == "OSX" and "the code page is immutable (code signing)"
                        or "mprotect refused the code page")
                return
            end
            local byte = ffi.cast("unsigned char *", addr)
            byte[0] = (byte[0] + 1) % 256
            ffi.C.mprotect(ffi.cast("void *", start), page, 5)
            -- (1) The call right after the patch. The per-call slice either
            -- reaches the patched 256 bytes here or a few calls later; either
            -- way the verdict is not a refusal -- the punishment is the key.
            assert(module.ox_guard() == 0,
                "the per-call slice check turned into a refusal")
            -- (2) The module must stop deriving the clean key. Which of the two
            -- folds gets there first depends on where the round-robin is (the
            -- per-call slice, or the cadence sweep that still answers -5), so
            -- the loop accepts either and only insists on the outcome.
            local poisoned_at, refused_at
            for i = 1, 512 do
                local verdict = module.ox_guard()
                if verdict ~= 0 then
                    assert(verdict == -5, "the guard answered " .. verdict ..
                        " for a patched slice")
                    refused_at = i
                    break
                end
                local opened = module.ox_open(salt, 16, 0, out)
                if opened ~= 0 or tonumber(out[0]) ~= clean then
                    poisoned_at = i
                    break
                end
            end
            assert(poisoned_at or refused_at,
                "512 guard calls and the patched slice was never noticed")
            assert(module.ox_open(salt, 16, 0, out) ~= 0 or tonumber(out[0]) ~= clean,
                "the module came back to the clean key after the patch")
        end)
    end
end

-- ------------------------------------------------------------ Ed25519ph
-- The issuer signs leases with Ed25519ph; the module verifies them with the
-- same routine (native/ox.c, checked against RFC 8032 7.3 by tests/activation).
-- These are the vectors from that section: the one place a wrong field
-- operation shows up as 64 wrong bytes instead of a wrong verdict.
local ed = require("tools.ed25519")

local function unhex(text)
    return (text:gsub("%x%x", function(h) return string.char(tonumber(h, 16)) end))
end

local function hex(bytes)
    return (bytes:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

test("Ed25519ph matches RFC 8032 7.3 (TEST abc)", function()
    local seed = unhex("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42")
    assert(hex(ed.public_key(seed)) ==
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        "public key: " .. hex(ed.public_key(seed)))
    local signature = ed.sign(seed, "abc")
    assert(hex(signature) ==
        "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae41" ..
        "31f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406",
        "signature: " .. hex(signature))
    assert(ed.verify(ed.public_key(seed), "abc", signature), "the vector did not verify")
    assert(not ed.verify(ed.public_key(seed), "abd", signature), "another message verified")
end)

test("the field is a field: every inverse inverts, and one is one", function()
    local f = ed.field
    for _, n in ipairs({ 1, 2, 3, 5, 7, 19, 65537 }) do
        local a = f.limbs(n)
        local product = f.mul(a, f.inv(a))
        assert(f.eq(product, f.limbs(1)), "n = " .. n .. " has no inverse, or inv is wrong")
    end
    -- p-1 is -1, so it squares to 1; a non-canonical zero does too.
    local p_limbs = { 0xffed }
    for i = 2, 15 do p_limbs[i] = 0xffff end
    p_limbs[16] = 0x7fff
    assert(f.eq(p_limbs, f.limbs(0)), "p is not zero in the field")
    local pm1 = { unpack(p_limbs) }
    pm1[1] = 0xffec
    assert(f.eq(f.mul(pm1, pm1), f.limbs(1)), "(-1)^2 is not 1")
end)

test("a signature verifies for every message length around a block edge", function()
    -- A prehash crosses the 128-byte block boundary at 112 bytes; the length
    -- field that SHA-512 appends is where those bugs live.
    local seed = ("\3"):rep(32)
    local public = ed.public_key(seed)
    for _, length in ipairs({ 0, 1, 44, 55, 56, 76, 111, 112, 113, 128, 140, 200 }) do
        local message = string.rep("m", length)
        local signature = ed.sign(seed, message)
        assert(ed.verify(public, message, signature), "length " .. length .. " did not verify")
        assert(not ed.verify(public, message .. "x", signature),
            "length " .. length .. " verified for another message")
    end
end)

test("a lease signed by the issuer carries its 64 bytes and is checked", function()
    local seed = ("\5"):rep(32)
    local public = native.signer_public(seed)
    local options = {
        tag = "TAGTAGTA", fingerprint = "FPFPFPFP", hwid = ("H"):rep(16),
        nonce = ("N"):rep(8), expires = 1000, signer = seed,
    }
    local signed_lease = native.issue_lease(("k"):rep(32), options)
    assert(#signed_lease == native.SIGNED_LEASE_LEN, "signed lease length: " .. #signed_lease)
    local layout = assert(native.inspect_lease(signed_lease))
    assert(layout.signature and #layout.signature == 64, "the signature is not in the layout")
    local ok, reason = native.verify_lease(("k"):rep(32), signed_lease, {
        tag = options.tag, fingerprint = options.fingerprint, hwid = options.hwid,
        nonce = options.nonce, now = 500, signer_public = public,
    })
    assert(ok, reason)
    -- The same lease with the signature removed is a different, shorter thing.
    local short = signed_lease:sub(1, native.LEASE_LEN)
    local ok2, reason2 = native.verify_lease(("k"):rep(32), short, { tag = options.tag, now = 500 })
    assert(ok2, "the HMAC part stopped verifying: " .. tostring(reason2))
    local ok3, reason3 = native.verify_lease(("k"):rep(32), short,
        { tag = options.tag, signer_public = public })
    assert(not ok3, "a lease without a signature passed a check that demands one")
    assert(tostring(reason3):find("signature", 1, true), "wrong reason: " .. tostring(reason3))
end)

os.execute("rm -rf '" .. DIR .. "'")

print(string.format("\n%d/%d native tests passed, %d skipped", total - failed, total, skipped))
if failed > 0 then os.exit(1) end
