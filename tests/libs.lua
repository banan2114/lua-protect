-- Behavioral tests for the host layer (libs/*): previously only module loading
-- was checked, so false positives and side effects went unnoticed.
package.path = "./?.lua;" .. package.path

local ffi = require("ffi")
local lua = require("libs.lua")
local antihook = require("libs.antihook")
local integrity = require("libs.integrity")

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

local function bytes(...)
    local out = {}
    for i = 1, select("#", ...) do out[i] = string.char(select(i, ...)) end
    return table.concat(out)
end

-- ------------------------------------------------------------------ match_bytes

test("match_bytes: breakpoint and illegal opcodes are hooks", function()
    local det, why = lua.match_bytes(bytes(0xCC, 0x90, 0x90, 0x90))
    assert(det == true and why:find("INT3"), "int3 was not detected")
    det = lua.match_bytes(bytes(0xF1))
    assert(det == true, "icebp was not detected")
    det = lua.match_bytes(bytes(0x0F, 0x0B))
    assert(det == true, "ud2 was not detected")
end)

test("match_bytes: a detour trampoline is a hook", function()
    local det, why = lua.match_bytes(bytes(0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8))
    assert(det == true and why:find("MOV R64"), "mov r64,imm64 was not detected")
    -- 49 B9 = mov r9, imm64 (REX.WB + B9..BF)
    det = lua.match_bytes(bytes(0x49, 0xB9, 1, 2, 3, 4, 5, 6, 7, 8))
    assert(det == true, "mov r8-r15,imm64 was not detected")
end)

test("match_bytes: plain x86 prologues are clean, not hooks", function()
    -- 48 8D 05 = lea rax,[rip+..] -- glibc's time() starts with this; previously
    -- it was flagged as a hook and killed the process on a clean machine.
    local clean = {
        bytes(0x48, 0x8D, 0x05, 0x11, 0x22, 0x33, 0x44),
        bytes(0xE8, 0x00, 0x00, 0x00, 0x00),      -- call rel32
        bytes(0x68, 0x00, 0x00, 0x00, 0x00),      -- push imm32
        bytes(0xC3),                              -- ret
        bytes(0xC2, 0x08, 0x00),                  -- ret imm16
        bytes(0xF4),                              -- hlt
        bytes(0x0F, 0x1F, 0x40, 0x00),            -- multi-byte nop
        bytes(0x55, 0x48, 0x89, 0xE5),            -- push rbp; mov rbp,rsp
        bytes(0xF3, 0x0F, 0x1E, 0xFA),            -- endbr64 (CET)
    }
    for _, blob in ipairs(clean) do
        local det, why = lua.match_bytes(blob)
        assert(det == false, "a clean prologue was flagged as a hook: " .. why)
    end
end)

test("match_bytes: a jump is deferred, a register jump is not", function()
    local det, why, kind = lua.match_bytes(bytes(0xE9, 0, 0, 0, 0))
    assert(det == nil and kind == "rel32", "a rel32 jump must be deferred to the target check: " .. tostring(why))
    det, why, kind = lua.match_bytes(bytes(0xEB, 0x10))
    assert(det == nil and kind == "rel8", "a rel8 jump must be deferred: " .. tostring(why))
    det, why, kind = lua.match_bytes(bytes(0xFF, 0x25, 0, 0, 0, 0))
    assert(det == nil and kind == "ind32", "an indirect jump must be deferred: " .. tostring(why))
    det, why, kind = lua.match_bytes(bytes(0xFF, 0xE0))
    assert(det == nil and kind == "reg", "jmp rax must be a register jump, not a deferral: " .. tostring(why))
end)

test("match_bytes: truncated input never crashes", function()
    for length = 0, 4 do
        local blob = string.rep("\0", length)
        local ok = pcall(lua.match_bytes, blob)
        assert(ok, "match_bytes failed on a " .. length .. "-byte input")
    end
end)

-- --------------------------------------------------------------------- is_hooked

test("is_hooked: a NULL pointer is a detection", function()
    local det, why = lua.is_hooked(nil)
    assert(det == true, "NULL was not detected")
    assert(tostring(why):find("NULL"), "wrong reason: " .. tostring(why))
end)

if ffi.os == "Linux" or ffi.os == "OSX" or ffi.os == "BSD" then
    pcall(ffi.cdef, [[
        long time(long*);
        void *malloc(size_t);
        void *mmap(void*, size_t, int, int, int, long);
    ]])

    local function cave()
        local ptr = ffi.C.mmap(nil, 4096, 7, 0x22, -1, 0)
        if ptr == nil or ffi.cast("intptr_t", ptr) == -1 then return nil end
        return ffi.cast("uint8_t*", ptr)
    end

    local function write_jmp(code, destination)
        code[0] = 0xE9
        local rel = ffi.cast("intptr_t", destination) - (ffi.cast("intptr_t", code) + 5)
        ffi.cast("int32_t*", code + 1)[0] = ffi.cast("int32_t", rel)
    end

    test("is_hooked: a jump into anonymous RWX memory is a hook", function()
        local code = cave()
        if not code then skip("is_hooked: anonymous RWX cave", "mmap refused RWX"); return end
        write_jmp(code, code + 0x200)
        local det, why = lua.is_hooked(ffi.cast("void*", code))
        assert(det == true, "a jump into a code cave was not detected")
        assert(tostring(why):find("anonymous"), "wrong reason: " .. tostring(why))
    end)

    test("is_hooked: a jump into another module is a forwarded export, not a hook", function()
        local code = cave()
        if not code then skip("is_hooked: forwarded export", "mmap refused RWX"); return end
        write_jmp(code, ffi.cast("uint8_t*", lua.get_cfunc_ptr(ffi.C.malloc)))
        local det, why = lua.is_hooked(ffi.cast("void*", code))
        assert(det == false, "a forwarded export was flagged as a hook: " .. tostring(why))
        assert(tostring(why):find("forwarded"), "wrong reason: " .. tostring(why))
    end)

    test("is_hooked: a breakpoint still wins over any target", function()
        local code = cave()
        if not code then skip("is_hooked: int3", "mmap refused RWX"); return end
        code[0] = 0xCC
        local det = lua.is_hooked(ffi.cast("void*", code))
        assert(det == true, "int3 in a cave was not detected")
    end)

    test("is_hooked: an indirect slot outside every image is not followed", function()
        local code = cave()
        if not code then skip("is_hooked: indirect slot", "mmap refused RWX"); return end
        code[0], code[1] = 0xFF, 0x25
        ffi.cast("int32_t*", code + 2)[0] = 0x7FFF0000
        local det, why = lua.is_hooked(ffi.cast("void*", code))
        assert(det == false, "an unresolved indirect target was called a hook: " .. tostring(why))
        assert(tostring(why):find("not followed", 1, true) ~= nil, "wrong reason: " .. tostring(why))
        -- The same bytes with a `readable` that says yes are followed: the
        -- guard must not turn into "indirect jumps are never resolved".
        local slot = ffi.new("void*[1]")
        slot[0] = ffi.cast("void*", code + 0x200)
        local base = ffi.cast("uint8_t*", code)
        local disp = ffi.cast("intptr_t", ffi.cast("uint8_t*", slot)) - ffi.cast("intptr_t", base + 6)
        ffi.cast("int32_t*", code + 2)[0] = ffi.cast("int32_t", disp)
        local target = lua.jump_target(code, "ind32", "\255\37\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
            function() return true end)
        assert(target ~= nil, "a readable slot was not followed")
    end)

    test("is_hooked: a real clean libc function is not a hook", function()
        -- Regression: prologue `48 8D 05` (lea rax,[rip+..]) previously triggered a detect.
        local fn = ffi.C.time
        local det, why = lua.is_hooked(lua.get_cfunc_ptr(fn))
        assert(det == false, "a clean libc function was flagged: " .. tostring(why))
    end)

    test("lua.check on a clean host reports nothing", function()
        local det, why = lua.check()
        assert(det == false, "the check fired on a clean host: " .. tostring(why))
    end)
else
    skip("is_hooked: host byte scan", "not a POSIX platform")
end

-- ----------------------------------------------------------------------- antihook

test("antihook: the host's debug hook survives a check", function()
    local hits = 0
    debug.sethook(function() hits = hits + 1 end, "", 100)
    local det = antihook.check()
    local fn, mask, count = debug.gethook()
    local ok = (det == false) and type(fn) == "function" and tostring(mask) == "" and tonumber(count) == 100
    local before = hits
    -- A count hook does not fire inside a compiled trace, so the busy loop has to
    -- run interpreted: otherwise this test passes or fails depending on whether
    -- the JIT got to the loop first (it did, once the suite got longer).
    local was_on = jit.status()
    jit.off()
    for i = 1, 30000 do local _ = i end
    if was_on then jit.on() end
    local still_firing = hits > before
    debug.sethook()
    assert(ok, "the host hook was not restored (det=" .. tostring(det) ..
        ", hook=" .. type(fn) .. ", mask=" .. tostring(mask) .. ", count=" .. tostring(count) .. ")")
    assert(still_firing, "the restored hook stopped firing")
end)

test("antihook: a Lua wrapper on a builtin is detected", function()
    local original = _G.type
    _G.type = function(value) return original(value) end
    local ok, det, why = pcall(antihook.check)
    _G.type = original
    assert(ok, "check crashed on a wrapped builtin: " .. tostring(det))
    assert(det == true, "a wrapped `type` was not detected")
    assert(tostring(why):find("type"), "the report does not name the function: " .. tostring(why))
end)

test("antihook: a clean environment reports nothing", function()
    local det, why = antihook.check()
    assert(det == false, "the check fired on a clean environment: " .. tostring(why))
end)

-- ---------------------------------------------------------------------- integrity

test("integrity: snapshots survive closures and JIT", function()
    local mod = {}
    function mod.plain(a, b) return a + b end
    function mod.closure_maker(x)
        local function inner() return x + 1 end
        return inner()
    end
    function mod.hot(n)
        local sum = 0
        for i = 1, n do sum = sum + i % 3 end
        return sum
    end

    local before = integrity.count()
    assert(integrity.watch("libstest", mod) == 3, "watch did not pick up three functions")
    local det, why = integrity.verify()
    assert(det == false, "a fresh snapshot already mismatched: " .. tostring(why))

    -- PROTO_CLCOUNT: each closure creation alters the dump without normalization.
    for i = 1, 20 do mod.closure_maker(i) end
    det, why = integrity.verify()
    assert(det == false, "closures made the snapshot drift: " .. tostring(why))

    -- JIT compilation must not change the bytecode dump.
    mod.hot(500000)
    det, why = integrity.verify()
    assert(det == false, "JIT made the snapshot drift: " .. tostring(why))

    integrity.unwatch("libstest")
    assert(integrity.count() == before, "unwatch did not remove the snapshots")
end)

test("integrity: a replaced function is detected, a byte-identical one is not", function()
    local mod = { f = function(a) return a + 1 end }
    integrity.watch("swap", mod)
    assert(integrity.verify() == false, "a fresh watch mismatched")

    local original = mod.f
    mod.f = function(a) return a * 2 end
    local det, why = integrity.verify()
    assert(det == true, "a replaced function was not detected")
    assert(tostring(why):find("swap.f"), "the report does not name the function: " .. tostring(why))

    -- Documented boundary: replacing with a function that has the same normalized
    -- dump is not detected (this is a tripwire, not a signature).
    mod.f = original
    det = integrity.verify()
    assert(det == false, "restoring the original function still mismatched")
    local twin
    do
        local dumped = string.dump(original)
        local fn = assert(loadstring(dumped))
        twin = fn
    end
    mod.f = twin
    det, why = integrity.verify()
    assert(det == false, "a byte-identical replacement must stay undetected: " .. tostring(why))
    integrity.unwatch("swap")
end)

test("integrity: normalize survives garbage and stripped dumps", function()
    local normalize = integrity._normalize
    assert(type(normalize) == "function", "integrity._normalize is not exposed for tests")

    local function f(a, b) return a + b, "text" end
    local plain = string.dump(f)
    local stripped = string.dump(f, true)
    assert(normalize(plain) ~= nil, "a real dump did not normalize")
    assert(normalize(stripped) ~= nil, "a stripped dump did not normalize")
    assert(normalize(plain) == normalize(string.dump(f)), "two dumps of one function differ")

    math.randomseed(12345)
    for _ = 1, 2000 do
        local blob = {}
        for i = 1, math.random(0, 80) do blob[i] = string.char(math.random(0, 255)) end
        blob = table.concat(blob)
        local ok, result = pcall(normalize, blob)
        assert(ok, "normalize raised on garbage: " .. tostring(result))
        assert(result == nil or type(result) == "string", "normalize returned a non-string")
    end

    -- Corrupted real dump: must return nil or a string, never crash.
    for cut = 1, math.min(#plain, 40) do
        local truncated = plain:sub(1, cut)
        local ok = pcall(normalize, truncated)
        assert(ok, "normalize raised on a truncated dump")
    end
end)

print(string.format("\n%d/%d libs tests passed, %d skipped", passed, passed + failed, skipped))
if failed > 0 then os.exit(1) end
