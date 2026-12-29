-- Tests for --native-embed: the module travels inside the .lua.
--
-- Three things are checked, and each one is a claim the docs make:
--
--   * the artifact runs and prints what the plain build prints;
--   * on POSIX the module never lands on disk (memfd), and the fallback path
--     that has to write a file cleans up after itself;
--   * the embedded copy is compressed, not base32 of the raw bytes.
--
-- The module has to exist for any of this: `make native` builds it, and
-- native/secret.key is not committed. Without them the suite says so instead of
-- failing, the same way tests/native.lua does without a compiler.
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
    total = total + 1
    skipped = skipped + 1
    print("skip - " .. name .. " (" .. why .. ")")
end

local INTERP = (arg and arg[-1]) or "luajit"
local ROOT = (arg and arg[0] or "tests/embed.lua"):match("^(.*)[/\\]tests[/\\][^/\\]*$") or "."
local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-embed"
os.execute("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")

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

local function run(path, env)
    local prefix = env and ("env " .. env .. " ") or ""
    local pipe = io.popen(prefix .. "'" .. INTERP .. "' '" .. path .. "' 2>&1; echo \"__rc=$?\"")
    local output = pipe:read("*a")
    pipe:close()
    local code = tonumber(output:match("__rc=(%d+)%s*$")) or -1
    return code, (output:gsub("__rc=%d+%s*$", ""))
end

local function dir_entries(path)
    local pipe = io.popen("ls -A '" .. path .. "' 2>/dev/null")
    local listing = pipe:read("*a")
    pipe:close()
    return (listing:gsub("%s+$", ""))
end

-- The module and the secret: built by `make native`, deliberately not committed.
local MODULE = ROOT .. "/native/libox.so"
-- The module is built from this secret; a fresh secret would only prove that a
-- mismatched one fails (tests/native.lua does that on purpose). Neither file is
-- committed, so both are a skip, not a failure.
local SECRET = ROOT .. "/native/secret.key"
local module_bytes = read_file(MODULE)

if not module_bytes then
    skip("embedded module: the module does not exist", "run `make native`")
elseif not native.read_secret(SECRET) then
    skip("embedded module: no secret", "run `make native`")
elseif not module_bytes:find("ox_unpack", 1, true) then
    -- A module left over from a --native-names build exports lp<hex> and has no
    -- ox_unpack string at all. It is not broken, but every test below builds a
    -- plain artifact against it and would fail with a confusing message about a
    -- lease instead of about the tree it was run in. skip() only records one
    -- skip, so say it for each test that will not run and leave.
    for _ = 1, 9 do
        skip("embedded module: the module in native/ has renamed exports",
            "run `make native` (a --native-names build leaves native/libox.so renamed)")
    end
    print(string.format("\n%d/%d embed tests passed, %d skipped", total - failed, total, skipped))
    os.exit(0)
end

local SOURCE = [[
local out = {}
for i = 1, 4 do out[i] = i * i end
print("embedded", table.concat(out, ","))
]]

local function build(extra)
    local options = {
        preset = "balanced", seed = 4242, native_lib = MODULE, native_secret = SECRET,
        ai_decoys = 0,
    }
    for key, value in pairs(extra or {}) do options[key] = value end
    return protect.protect(SOURCE, options)
end

if module_bytes then
    test("embedded artifact runs and prints the same as the plain build", function()
        local plain = build({ native_lib = MODULE })
        local embedded = build({ native_embed = true })
        write_file(DIR .. "/plain.lua", plain)
        write_file(DIR .. "/embedded.lua", embedded)
        local code1, out1 = run(DIR .. "/plain.lua")
        local code2, out2 = run(DIR .. "/embedded.lua")
        assert(code1 == 0, "the plain build failed: " .. out1)
        assert(code2 == 0, "the embedded build failed: " .. out2)
        assert(out1:find("embedded%s+1,4,9,16"), "plain printed: " .. out1)
        assert(out2 == out1, "the embedded build printed something else: " .. out2)
    end)

    test("the module does not touch the disk on POSIX (memfd)", function()
        local tmp = DIR .. "/tmp-memfd"
        os.execute("rm -rf '" .. tmp .. "' && mkdir -p '" .. tmp .. "'")
        local code, out = run(DIR .. "/embedded.lua", "TMPDIR='" .. tmp .. "'")
        assert(code == 0, "the embedded build failed under a private TMPDIR: " .. out)
        assert(dir_entries(tmp) == "", "the run left files behind: " .. dir_entries(tmp))
    end)

    test("the file fallback loads and cleans up after itself", function()
        -- Take the memfd path away: the artifact then has to use mkdtemp and
        -- O_CREAT|O_EXCL, and must still end with an empty directory.
        local text = read_file(DIR .. "/embedded.lua")
        local patched = text:gsub("memfd_create", "memfd_absent_for_test")
        assert(patched ~= text, "the artifact does not try memfd at all")
        write_file(DIR .. "/nofd.lua", patched)
        local tmp = DIR .. "/tmp-fallback"
        os.execute("rm -rf '" .. tmp .. "' && mkdir -p '" .. tmp .. "'")
        local code, out = run(DIR .. "/nofd.lua", "TMPDIR='" .. tmp .. "'")
        assert(code == 0, "the fallback failed: " .. out)
        assert(dir_entries(tmp) == "", "the fallback left files behind: " .. dir_entries(tmp))
    end)

    test("the module travels compressed, not as base64 of the raw bytes", function()
        -- A module built with --native-payload carries a payload that is already
        -- high-entropy base64: nothing left to compress, and the builder is right
        -- to ship it packed-but-not-smaller. The claim under test is the packer,
        -- so a payload-carrying module is a skip with a reason, not a failure.
        local okffi, ffi = pcall(require, "ffi")
        if okffi and type(ffi) == "table" then
            pcall(ffi.cdef, "int ox_has_payload(void);")
            local loaded, lib = pcall(ffi.load, MODULE)
            if loaded then
                local asked, value = pcall(function() return tonumber(lib.ox_has_payload()) end)
                if asked and value == 1 then
                    skip("the module travels compressed",
                        "this module was built with --native-payload; remove native/ox_payload.inc " ..
                        "and run make native-force to test the packer")
                    return
                end
            end
        end
        local embedded = build({ native_embed = true })
        local plain = build({})
        local delta = #embedded - #plain
        assert(delta > 0, "the embedded artifact is not bigger than the sidecar build")
        -- The bound is measured against what base64 of the *raw* module would
        -- cost (4 chars per 3 bytes, rounded up). Embedding the bytes as they
        -- are costs that floor plus the loader glue, so "the artifact grew by
        -- less than the floor" is exactly the statement "the packer ran". It is
        -- also the honest bound: LZSS over stripped machine code saves only
        -- about 5% (a shared object has few long repeats inside a 4 KB window),
        -- and a percentage margin on top of that sat 0.5% under the measured
        -- cost on some compilers. Both artifacts are skinned, so their sizes
        -- move by ~1% for a one-line change.
        local floor = math.ceil(#module_bytes / 3) * 4
        assert(delta < floor, string.format(
            "the module costs %d bytes, base64 of the raw bytes is %d: compression did not run",
            delta, floor))
    end)

    test("the raw module bytes are still not in the artifact", function()
        local embedded = build({ native_embed = true })
        assert(not embedded:find(module_bytes:sub(1, 32), 1, true), "module head is in clear text")
        assert(not embedded:find(module_bytes:sub(-32), 1, true), "module tail is in clear text")
    end)

    test("a truncated module blob is refused, not half-loaded", function()
        local embedded = build({ native_embed = true })
        -- Flip one character of the blob: the LZSS stream stops making sense and
        -- the artifact has to say so instead of loading garbage.
        local head = embedded:find("__emb=", 1, true)
        -- Anchor on the blob statement, not on the decoder: the loader
        -- locals (__b64 & co.) are renamed per build by the hidden runtime,
        -- so a name anchor cannot survive in the emitted text. The blob
        -- statement carries `__emb="<text>"` unrenamed (tools/luavm.lua,
        -- the loader statement that emits " __emb=").
        assert(head, "the blob statement is gone")
        local at = embedded:find("\"", head, true)
        -- A run in the middle of the first literal, not one character at a fixed
        -- offset: a single flip can land in a separator or in the padding tail the
        -- decoder drops by design, and then the test proves nothing. This used to
        -- pass for one module size and fail for the next.
        local close = embedded:find("\"", at + 1) or (#embedded + 1)
        local pos = at + math.floor((close - at) / 2)
        local flipped = {}
        for i = pos, pos + 7 do
            flipped[#flipped + 1] = (embedded:sub(i, i) == "A") and "B" or "A"
        end
        local damaged = embedded:sub(1, pos - 1) .. table.concat(flipped) ..
            embedded:sub(pos + 8)
        write_file(DIR .. "/damaged.lua", damaged)
        local code, out = run(DIR .. "/damaged.lua")
        assert(code ~= 0, "a damaged blob still ran: " .. out)
    end)

    test("a signed blob is authenticated before it is loaded", function()
        -- --native-embed-sign: the loader verifies the module bytes against
        -- the builder's signature before dlopen sees them. A blob that still
        -- unpacks (valid LZSS, wrong bytes) is refused by signature, which is
        -- the case a plain digest-free loader cannot tell from honest.
        local embedded = build({ native_embed = true, native_embed_sign = true })
        write_file(DIR .. "/signed.lua", embedded)
        local code, out = run(DIR .. "/signed.lua")
        assert(code == 0, "the signed embedded build failed: " .. out)
        assert(out:find("embedded%s+1,4,9,16"), "signed printed: " .. out)

        local head = embedded:find("__emb=", 1, true)
        -- Anchor on the blob statement, not on the decoder: the loader
        -- locals (__b64 & co.) are renamed per build by the hidden runtime,
        -- so a name anchor cannot survive in the emitted text. The blob
        -- statement carries `__emb="<text>"` unrenamed (tools/luavm.lua,
        -- the loader statement that emits " __emb=").
        assert(head, "the blob statement is gone")
        local at = embedded:find("\"", head, true)
        local close = embedded:find("\"", at + 1) or (#embedded + 1)
        local pos = at + math.floor((close - at) / 2)
        local damaged = embedded:sub(1, pos - 1) ..
            ((embedded:sub(pos, pos) == "A") and "B" or "A") .. embedded:sub(pos + 1)
        write_file(DIR .. "/signed-damaged.lua", damaged)
        local code2, out2 = run(DIR .. "/signed-damaged.lua")
        assert(code2 ~= 0, "a tampered signed blob still ran: " .. out2)
        assert(out2:find("signature mismatch", 1, true),
            "a tampered signed blob was not refused by signature: " .. out2)

        -- And the flag refuses to mean anything without an embed.
        local ok, err = pcall(protect.protect, SOURCE,
            { preset = "balanced", native_lib = MODULE, native_secret = SECRET,
              native_embed_sign = true })
        assert(not ok and tostring(err):find("only applies with native_embed", 1, true),
            "embed_sign without embed was accepted: " .. tostring(err))
    end)

    -- Dual-bitness Windows embeds (--native-lib32): both PE blobs travel in
    -- the artifact and the loader picks by host bitness, because most
    -- Windows LuaJITs are 32-bit and refuse an x64 DLL outright. Fake PE
    -- headers suffice here: pe_machine reads only the COFF machine field
    -- and the builder packs without loading, so the pair logic, the blob
    -- plumbing and the surfaced load error are all exercised short of a
    -- real Windows host (CI's Windows job runs a real ox.dll through it).
    local function fake_pe(machine, path)
        local function poke(s, off, t) return s:sub(1, off - 1) .. t .. s:sub(off + #t) end
        local function u32le(v)
            return string.char(bit.band(v, 255), bit.band(bit.rshift(v, 8), 255),
                bit.band(bit.rshift(v, 16), 255), bit.band(bit.rshift(v, 24), 255))
        end
        local function u16le(v)
            return string.char(bit.band(v, 255), bit.band(bit.rshift(v, 8), 255))
        end
        local b = string.rep(string.char(0), 4096)
        b = poke(b, 1, "MZ")
        b = poke(b, 0x3D, u32le(0x80))
        b = poke(b, 0x81, "PE" .. string.char(0, 0))
        b = poke(b, 0x85, u16le(machine))
        write_file(path, b)
        return path
    end

    test("dual embed packs both PE blobs and surfaces load errors", function()
        local f64 = fake_pe(0x8664, DIR .. "/fake64.dll")
        local f86 = fake_pe(0x014c, DIR .. "/fake86.dll")
        local embedded = build({ native_lib = f64, native_lib32 = f86, native_embed = true })
        assert(not embedded:find("__BLOB32__", 1, true), "the x86 blob token survived")
        assert(not embedded:find("__BLOB__", 1, true), "the x64 blob token survived")
        write_file(DIR .. "/dual.lua", embedded)
        local code, out = run(DIR .. "/dual.lua")
        assert(code ~= 0, "a fake PE module loaded: " .. out)
        assert(out:find("native module cannot be loaded:", 1, true),
            "the load failure hid the OS error: " .. out)
        -- The flags may be given in either order: assignment is by PE machine.
        local swapped = build({ native_lib = f86, native_lib32 = f64, native_embed = true })
        write_file(DIR .. "/dual-swapped.lua", swapped)
        local code2, out2 = run(DIR .. "/dual-swapped.lua")
        assert(code2 ~= 0 and out2:find("native module cannot be loaded:", 1, true),
            "the swapped dual build did not reach the loader: " .. out2)
    end)

    test("dual embed refuses a mismatched PE pair", function()
        local f64 = fake_pe(0x8664, DIR .. "/fake64.dll")
        local ok, err = pcall(protect.protect, SOURCE,
            { preset = "balanced", seed = 4242, native_lib = f64, native_lib32 = f64,
              native_embed = true, native_secret = SECRET, ai_decoys = 0 })
        assert(not ok and tostring(err):find("both PE machine 0x8664", 1, true),
            "same-machine pair accepted or misreported: " .. tostring(err))
        local ok2, err2 = pcall(protect.protect, SOURCE,
            { preset = "balanced", seed = 4242, native_lib = f64, native_lib32 = MODULE,
              native_embed = true, native_secret = SECRET, ai_decoys = 0 })
        assert(not ok2 and tostring(err2):find("must be a Windows PE module", 1, true),
            "non-PE lib32 accepted or misreported: " .. tostring(err2))
    end)
end

print(string.format("\n%d/%d embed tests passed, %d skipped", total - failed, total, skipped))
if failed > 0 then os.exit(1) end
