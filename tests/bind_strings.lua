-- Regression test for --bind-strings: the load-time re-key adds a per-run pad
-- to the pool bytes and to the constant-table strings; every reader has to
-- subtract it again or the build decodes mojibake.
--
-- Background: the STR handler (and the constant-table reader) were bound from
-- the start, but the inline pool decoder used by key-carrying
-- superinstructions (GTABKS and friends, tools/luavm/superops.lua) was not,
-- so pooled-superinstruction handlers read re-keyed bytes straight through.
-- The visible symptom was a run-dependent crash: with the drawn __EK such
-- that the pad was zero on the bytes of one particular pool entry, every
-- string decoded fine; otherwise the lookup returned nil and the call
-- crashed -- about 1 run in 8 on the sample build. The fixed-__EK sweep
-- (0..39 all failing, 2147483646 passing) is reproduced here as fixed
-- values, so the test does not depend on the draw.
--
-- What is asserted:
--   * literal_stmt(bind) round-trips the literal for fixed __EK values,
--     including the former failures (16777216, 123456789, 210403328, 65536)
--     and the extremes (0, 1, 2147483646 = modulus - 1, 2147483647);
--   * the STR bind decoders (the twin the superinstruction body must match)
--     round-trip the same pool for the same values;
--   * the pad expression is byte-identical to STR_BODY_BIND's modulo the
--     descriptor-local variable names (constants, grouping and operand
--     order included);
--   * the unbound path emits no __EK at all (base builds stay
--     byte-identical);
--   * end-to-end VM builds with --bind-strings (hidden and visible)
--     produce the right result, for several seeds.
local vm = require("tools.luavm")
local superops = require("tools.luavm.superops")
local total, failed = 0, 0

local function test(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

-- Pool packing twin of the emitter's pack (masked with sel + position*11).
-- `offset` counts gap bytes before this entry, like the emitter does.
local function pack_pool(text, sel, offset)
    local bytes = {}
    for j = 1, #text do
        offset = offset + 1
        bytes[j] = string.char((text:byte(j) + sel + (offset * 11) % 256) % 256)
    end
    return table.concat(bytes), offset
end

-- Load-time re-key twin (pool half of superops.bind.rekey), fixed __EK.
-- Mirror of the emitted load re-key, including the pre-reduction: the drawn
-- word is ~1.4e14 (heap address + wall time added at startup), so the old
-- `w*2654435761` overflowed 2^53, its low bits rounded to zero and the pad
-- came out as 0 for every j — the re-key silently did nothing and the file
-- bytes decoded as-is. The drawn word must be folded before it meets the
-- multiplier; products then stay far below 2^53 at any drawn magnitude.
local function rekey_pool(pool, ek)
    local bytes = {}
    ek = ek % 2147483647
    for j = 1, #pool do
        bytes[j] = string.char(
            (pool:byte(j) + (ek * 48271 + j * 97 + 104729) % 2147483647 % 256) % 256)
    end
    return table.concat(bytes)
end

-- (sel, ln, off) bit positions, from DESC_PERMS.
local LAYOUT_A = { sel = 0, ln = 8, off = 21 }
local LAYOUT_B = { sel = 45, ln = 0, off = 13 }
local DSS, DLN, DOFF = 2 ^ LAYOUT_A.sel, 2 ^ LAYOUT_A.ln, 2 ^ LAYOUT_A.off
local DSS_B, DLN_B, DOFF_B = 2 ^ LAYOUT_B.sel, 2 ^ LAYOUT_B.ln, 2 ^ LAYOUT_B.off

local function descriptor(off_before, length, sel, layout)
    return off_before * 2 ^ layout.off + length * 2 ^ layout.ln + sel * 2 ^ layout.sel
end

local function eval_env(snippet, env)
    local chunk, err = loadstring(snippet)
    assert(chunk, err)
    env.math, env.string, env.table = math, string, table
    setfenv(chunk, env)
    return chunk()
end

local EK_VALUES = { 0, 1, 255, 256, 65536, 16777216, 123456789, 210403328, 2000000000, 2147483646, 2147483647 }
local LITERAL = "pool-probe-content-7432"

local function roundtrip_case(layout, dss, dln, doff, literal, sel, gap, ek)
    local pool = pack_pool(literal, sel, gap)
    -- gap filler bytes ahead of the string, exactly like the emitter leaves
    local padded = ("A"):rep(gap) .. pool
    local rekeyed = rekey_pool(padded, ek)
    local desc = descriptor(gap, #literal, sel, layout)
    local env = {
        __DSS = dss, __DLN = dln, __DOFF = doff,
        __vpool = rekeyed, __vdesc = { desc },
        __EK = ek, a = 1,
        __vcache = {}, __vq = {}, __VLIMIT = 64,
    }
    -- superinstruction inline decoder (bind), cache and no-cache forms
    for _, cache in ipairs({ false, true }) do
        local snippet = superops.literal_stmt(1, "k1", cache, "1", true)
        local out = eval_env(snippet .. " return k1", env)
        assert(out == literal,
            string.format("literal_stmt (cache=%s) ek=%d: got %q, expected %q",
                tostring(cache), ek, tostring(out), literal))
    end
    -- STR bind twins (cached and transient), same harness, same expectation
    for _, variant in ipairs({ superops.bind.str_body, superops.bind.str_body_transient }) do
        local captured
        env.push = function(v) captured = v end
        eval_env(variant, env)
        assert(captured == literal,
            string.format("STR twin ek=%d: got %q, expected %q", ek, tostring(captured), literal))
    end
end

for _, ek in ipairs(EK_VALUES) do
    test(("literal_stmt + STR bind round-trip for __EK=%d (layout A)"):format(ek), function()
        roundtrip_case(LAYOUT_A, DSS, DLN, DOFF, LITERAL, 42, 0, ek)
    end)
    test(("literal_stmt + STR bind round-trip for __EK=%d (layout B, 7 leading bytes)"):format(ek), function()
        roundtrip_case(LAYOUT_B, DSS_B, DLN_B, DOFF_B, LITERAL, 42, 7, ek)
    end)
end
test("pad expression is byte-identical to STR_BODY_BIND's, modulo descriptor-local names", function()
    local str_body = superops.bind.str_body
    local anchor = "((((__EK or 1)%2147483647*48271+(off+j)*97+104729)%2147483647)%256)"
    assert(str_body:find(anchor, 1, true), "STR bind pad anchor not found")
    local snippet = superops.literal_stmt(1, "k1", false, "1", true)
    local tagged = "((((__EK or 1)%2147483647*48271+(off1+j1)*97+104729)%2147483647)%256)"
    assert(snippet:find(tagged, 1, true), "literal_stmt pad is not the STR bind pad, modulo local names")
end)
test("unbound literal_stmt emits no __EK at all (base builds stay byte-identical)", function()
    local snippet = superops.literal_stmt(1, "k1", false, "", false)
    assert(snippet:find("__EK", 1, true) == nil, "unbound literal_stmt speaks __EK")
    snippet = superops.literal_stmt(1, "k1", true, "")
    assert(snippet:find("__EK", 1, true) == nil, "bind-less literal_stmt speaks __EK")
end)

-- Drawn-magnitude words: the startup draw is `tostring({}):match("0x(%x+)")`
-- plus `os.time()`, measured at ~1.4e14. With the old multiplier the product
-- exceeded 2^53, its low bits rounded to zero, and the pad came out 0 for
-- every byte: the load re-key was the identity and the file bytes decoded
-- as-is. The arithmetic must be exact there (it is now), so the re-key
-- actually masks, neighbouring words mojibake, and the exact word round-trips.
-- Decode with word+/-1, 1, 1e9, 4.34e8 -> not the plaintext; exact word -> it.
local BIG_WORDS = { 1e9, 1.2e14, 1.4e14 }
local WRONG_WORDS = { 1, 1e9, 434000000 }
for _, ek in ipairs(BIG_WORDS) do
    test(("drawn-magnitude word %.0f re-keys the pool (not the identity)"):format(ek), function()
        local pool = pack_pool(LITERAL, 42, 0)
        assert(rekey_pool(pool, ek) ~= pool, "the re-key is the identity at this word")
        local desc = descriptor(0, #LITERAL, 42, LAYOUT_A)
        local function decode_with(word)
            local env = {
                __DSS = DSS, __DLN = DLN, __DOFF = DOFF,
                __vpool = rekey_pool(pool, ek), __vdesc = { desc },
                __EK = word, a = 1,
                __vcache = {}, __vq = {}, __VLIMIT = 64,
            }
            local snippet = superops.literal_stmt(1, "k1", false, "1", true)
            return eval_env(snippet .. " return k1", env)
        end
        assert(decode_with(ek) == LITERAL, "exact word did not round-trip")
        for _, wrong in ipairs({ ek - 1, ek + 1 }) do
            assert(decode_with(wrong) ~= LITERAL,
                string.format("neighbour word %s decoded to the plaintext", tostring(wrong)))
        end
        for _, wrong in ipairs(WRONG_WORDS) do
            if wrong ~= ek then
                assert(decode_with(wrong) ~= LITERAL,
                    string.format("word %s decoded to the plaintext", tostring(wrong)))
            end
        end
    end)
end

-- Constants-table path (the __spdecode pair): same load re-key arithmetic
-- plus the i*40503 constant index term. Round-trip with a fake seed, and
-- mojibake with any wrong drawn-magnitude word.
local function encode_const(plain, i, seed)
    local bytes = {}
    local key = (seed + i * 37) % 251 + 1
    for j = 1, #plain do
        bytes[j] = string.char((plain:byte(j) + key + (j * 11) % 256) % 256)
    end
    return table.concat(bytes)
end
local function rekey_const(raw, ek, i)
    local bytes = {}
    ek = ek % 2147483647
    for j = 1, #raw do
        bytes[j] = string.char((raw:byte(j) + (ek * 48271 + i * 40503 + j * 97 + 104729) % 2147483647 % 256) % 256)
    end
    return table.concat(bytes)
end
local function decode_const(raw, ek, i, seed)
    local bytes = {}
    ek = ek % 2147483647
    local key = (seed + i * 37) % 251 + 1
    for j = 1, #raw do
        bytes[j] = string.char((raw:byte(j) - key - (j * 11) % 256 -
            (ek * 48271 + i * 40503 + j * 97 + 104729) % 2147483647 % 256) % 256)
    end
    return table.concat(bytes)
end
for _, ek in ipairs(BIG_WORDS) do
    test(("drawn-magnitude word %.0f round-trips a constant (exact word)"):format(ek), function()
        local plain, i, seed = "exact-drawn-magnitude-probe-content", 3, 777
        local raw = rekey_const(encode_const(plain, i, seed), ek, i)
        assert(raw ~= encode_const(plain, i, seed), "the constants re-key is the identity at this word")
        assert(decode_const(raw, ek, i, seed) == plain, "exact word did not decode")
        for _, wrong in ipairs({ ek - 1, ek + 1, 1, 1e9, 434000000 }) do
            if wrong ~= ek then
                assert(decode_const(raw, wrong, i, seed) ~= plain,
                    string.format("word %s decoded the constant to plaintext", tostring(wrong)))
            end
        end
    end)
end

-- End-to-end: the emitted VM build runs with the per-run draw (both loader
-- modes) and produces the right value; several seeds.
local E2E = [[
local function greet(name) return "hello " .. name end
local values = {}
for i = 1, 8 do values[i] = (i * 7) % 13 end
local t = {concat = table.concat}
return greet("world") .. "|" .. t.concat(values, ",") .. "|" .. #"pool-probe-content-7432"
]]
for _, seed in ipairs({ 11, 29, 101 }) do
    test(("end-to-end --bind-strings, hidden loader, seed %d"):format(seed), function()
        local program = vm.compile(E2E)
        local chunk = assert(loadstring(vm.emit(program, "e2e.lua", { seed = seed, bind_strings = true })))
        local result = chunk()
        assert(result == "hello world|7,1,8,2,9,3,10,4|23",
            "unexpected result: " .. tostring(result))
    end)
    test(("end-to-end --bind-strings, visible runtime, seed %d"):format(seed), function()
        local program = vm.compile(E2E)
        local chunk = assert(loadstring(vm.emit(program, "e2e.lua", { seed = seed, bind_strings = true, hide_runtime = false })))
        local result = chunk()
        assert(result == "hello world|7,1,8,2,9,3,10,4|23",
            "unexpected result: " .. tostring(result))
    end)
end

-- Dynamic-compiler path: a program that calls loadstring routes to the VM's
-- internal dynamic compiler, whose output prototypes mount through the
-- append source (APPEND_SOURCE_BIND). The appended constant is re-encoded at
-- mount time and read back through __spdecode, so this exercises the one
-- path where the per-run word crosses an extra chunk boundary. A standalone
-- replay gets it wrong (the fetch fallback is nonzero, the mount fallback
-- zero); the loader binds both. Regression for the scope bug where the
-- runtime passed a chunk-local `__ek` (a global read inside the loaded
-- runtime, i.e. nil) instead of its `__EK` parameter -- the hidden build
-- printed mojibake while the visible one happened to work through upvalue
-- capture.
local DYNE2E = [[
local f = loadstring("return 'mk-appended-marker-xxyyzz-99'")
return f()
]]
for _, seed in ipairs({ 11, 29 }) do
    test(("end-to-end --bind-strings, dynamic compiler, hidden, seed %d"):format(seed), function()
        local program = vm.compile(DYNE2E)
        local chunk = assert(loadstring(vm.emit(program, "dyne2e.lua",
            { seed = seed, bind_strings = true, dynamic_compiler = true })))
        local result = chunk()
        assert(result == "mk-appended-marker-xxyyzz-99",
            "unexpected result: " .. tostring(result))
    end)
    test(("end-to-end --bind-strings, dynamic compiler, visible, seed %d"):format(seed), function()
        local program = vm.compile(DYNE2E)
        local chunk = assert(loadstring(vm.emit(program, "dyne2e.lua",
            { seed = seed, bind_strings = true, hide_runtime = false, dynamic_compiler = true })))
        local result = chunk()
        assert(result == "mk-appended-marker-xxyyzz-99",
            "unexpected result: " .. tostring(result))
    end)
end

print(("%d passed, %d failed"):format(total - failed, failed))
if failed > 0 then os.exit(1) end
