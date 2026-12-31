-- Regression test for --stateful-decode: the chain pad over the load-time
-- strings. Builds on the --bind-strings harness (see tests/bind_strings.lua
-- for the packing twins and the background story of the bind pad).
--
-- What the flag adds: the bind pad is a pure function of the byte position,
-- so a replay that reimplements the pad opens any position independently.
-- The chain pad folds the position into a 48241-style 48271-step state that
-- is built once at VM startup — pool bytes first (positions 1..np), then the
-- load-time constants in constant order — and every fetch subtracts the top
-- byte of the stored state. Evaluating pad(position) without replaying the
-- prefix is impossible. The pads chain: bind masks first, the chain
-- re-masks on top; fetches subtract in the same order.
--
-- Honest note (measured, not asserted into hiding): the chain is a pure
-- function of the per-run word and the position, and decoding is random
-- access, so a faithful emulator that rebuilds the prefix opens everything
-- the bind pad opens. The barrier is replay cost — the startup prefix must
-- be reproduced — not new secrecy. The carve tests print the rates.
--
-- What is asserted:
--   * chain-masked pool and constants round-trip through the emitted fetch
--     twins (STR cached and transient, __spdecode, literal_stmt), with and
--     without --bind-strings, for fixed __EK values, including magnitudes;
--   * prefix-dependent: a single-call carve (prefix omitted) and an
--     out-of-order chain (constants walked before the pool) decode the
--     constants to garbage -- rates printed, sanity floor asserted;
--   * the faithful sequential replay decodes everything (control);
--   * builds without the flag emit none of the chain machinery;
--   * end-to-end VM builds with --stateful-decode (hidden and visible,
--     with and without --bind-strings, dynamic-compiler mount, live decoys,
--     bind-digest) honest-run; several seeds.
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
local function pack_pool(text, sel, offset)
    local bytes = {}
    for j = 1, #text do
        offset = offset + 1
        bytes[j] = string.char((text:byte(j) + sel + (offset * 11) % 256) % 256)
    end
    return table.concat(bytes), offset
end

-- Bind re-key twins (from tests/bind_strings.lua, including the note about
-- exact arithmetic at drawn magnitudes).
local function rekey_pool(pool, ek)
    local bytes = {}
    ek = ek % 2147483647
    for j = 1, #pool do
        bytes[j] = string.char(
            (pool:byte(j) + (ek * 48271 + j * 97 + 104729) % 2147483647 % 256) % 256)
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
local function encode_const(plain, i, seed)
    local key = (seed + i * 37) % 251 + 1
    local bytes = {}
    for j = 1, #plain do
        bytes[j] = string.char((plain:byte(j) + key + (j * 11) % 256) % 256)
    end
    return table.concat(bytes)
end

-- Chain twin of the emitted SDCHAIN pass. `swapped` replays the constants
-- walk before the pool walk (the out-of-order carve); the faithful build is
-- swapped=false. Returns the re-masked pool bytes, the re-masked constants
-- (same shape), the __sdt bytes, __sdco, __sdn.
local function chain_mask(pool, constants, ek, swapped)
    local s = ek % 2147483647
    if s == 0 then s = 1 end
    local np = #pool
    local total_c = 0
    for i = 1, #constants do
        local raw = constants[i]
        if type(raw) == "string" then total_c = total_c + #raw end
    end
    local parts, co = {}, {}
    local cb = 0
    local pool_out = {}
    local const_out = {}
    local function store(pos, st)
        parts[pos] = string.char(math.floor(st / 16777216) % 256, math.floor(st / 65536) % 256,
            math.floor(st / 256) % 256, st % 256)
    end
    local function walk_pool()
        for i = 1, np do
            s = (s * 48271 + i) % 2147483647
            store(i, s)
            local p = math.floor(s / 16777216) % 256
            pool_out[i] = string.char((pool:byte(i) + p) % 256)
        end
    end
    local function walk_consts()
        for i = 1, #constants do
            local raw = constants[i]
            if type(raw) == "string" then
                co[i] = cb
                local o = {}
                for j = 1, #raw do
                    cb = cb + 1
                    local pos = np + cb
                    s = (s * 48271 + pos) % 2147483647
                    store(pos, s)
                    local p = math.floor(s / 16777216) % 256
                    o[j] = string.char((raw:byte(j) + p) % 256)
                end
                const_out[i] = table.concat(o)
            else
                const_out[i] = raw -- __sdco[i] stays nil, as the emitted pass leaves it
            end
        end
    end
    if swapped then walk_consts() walk_pool() else walk_pool() walk_consts() end
    return table.concat(pool_out), const_out, table.concat(parts), co, np
end

local LAYOUT_A = { sel = 0, ln = 8, off = 21 }
local DSS, DLN, DOFF = 2 ^ LAYOUT_A.sel, 2 ^ LAYOUT_A.ln, 2 ^ LAYOUT_A.off
local LITERAL = "pool-probe-content-7432"
local CONST_PLAINS = {
    "exact-drawn-magnitude-probe-constant",
    "a-shorter-marker-01",
    "the-quick-brown-fox-0123456789-probe-bytes-padding-padding",
    "z",
}
local EK_VALUES = { 0, 1, 255, 65536, 16777216, 123456789, 210403328, 2147483646 }

local seed = 777

local function descriptor(off_before, length, sel, layout)
    return off_before * 2 ^ layout.off + length * 2 ^ layout.ln + sel * 2 ^ layout.sel
end

local function encode_all_consts(plains, ek, bind_on)
    local out = {}
    for i, plain in ipairs(plains) do
        local raw = encode_const(plain, i, seed)
        if bind_on then raw = rekey_const(raw, ek, i) end
        out[i] = raw
    end
    return out
end

-- Build the env the emitted fetch twins expect, given the mask outputs.
local function make_env(pool_masked, sdt, sdco, sdn, ek, bind_on)
    local env = {
        __vpool = pool_masked,
        __vdesc = { descriptor(0, #LITERAL, 42, LAYOUT_A) },
        __DSS = DSS, __DLN = DLN, __DOFF = DOFF,
        __vcache = {}, __vq = {}, __VLIMIT = 64,
        __sdt = sdt, __sdco = sdco, __sdn = sdn,
        __EK = ek, __seed = seed,
        a = 1,
    }
    -- __sdp, exactly as emitted
    env.math, env.string, env.table = math, string, table
    local chunk = assert(loadstring(superops.sd.pad .. " return __sdp"))
    setfenv(chunk, env)
    env.__sdp = chunk()
    return env
end

local function check_roundtrip(bind_on, ek)
    local gap = 0
    local pool_once = pack_pool(LITERAL, 42, gap)
    pool_once = ("A"):rep(gap) .. pool_once
    if bind_on then pool_once = rekey_pool(pool_once, ek) end
    local consts = encode_all_consts(CONST_PLAINS, ek, bind_on)
    local pool2, consts2, sdt, sdco, sdn = chain_mask(pool_once, consts, ek, false)
    local env = make_env(pool2, sdt, sdco, sdn, ek, bind_on)
    -- STR fetch, cached and transient, bind+sd and sd-only
    for _, cache in ipairs({ false, true }) do
        local body = superops.sd.make_str_body(bind_on, true, cache)
        local captured
        env.push = function(v) captured = v end
        local chunk = assert(loadstring(body))
        setfenv(chunk, env)
        chunk()
        assert(captured == LITERAL,
            string.format("STR twin (cache=%s, bind=%s) ek=%d: got %q",
                tostring(cache), tostring(bind_on), ek, tostring(captured)))
    end
    -- __spdecode twin, one constant at a time
    local src = superops.sd.make_spdecode(bind_on, true)
    for i = 1, #CONST_PLAINS do
        local chunk = assert(loadstring(src .. " return __spdecode"), "spdecode eval failed")
        setfenv(chunk, env)
        local plain = chunk()(consts2[i], i)
        assert(plain == CONST_PLAINS[i],
            string.format("__spdecode (bind=%s) ek=%d const #%d: got %q",
                tostring(bind_on), ek, i, tostring(plain)))
    end
    -- literal_stmt twin with the chain pad, cached and transient
    for _, cache in ipairs({ false, true }) do
        local snippet = superops.literal_stmt(1, "k1", cache, "1", bind_on, true)
        local chunk = assert(loadstring(snippet .. " return k1"), "literal_stmt eval failed")
        setfenv(chunk, env)
        local out = chunk()
        assert(out == LITERAL,
            string.format("literal_stmt (cache=%s, bind=%s) ek=%d: got %q",
                tostring(cache), tostring(bind_on), ek, tostring(out)))
    end
end

for _, ek in ipairs(EK_VALUES) do
    test(("round-trip sd-only, __EK=%d"):format(ek), function() check_roundtrip(false, ek) end)
    test(("round-trip bind+sd, __EK=%d"):format(ek), function() check_roundtrip(true, ek) end)
end

-- Carve probes (the PR-C gate 1). A "carve" lifts the decode for ONE
-- constant without replaying the startup prefix; a faithful emulator that
-- rebuilds the prefix opens everything (the chain is a pure function of the
-- word and the position), and that is reported here, not hidden.
-- mismatch = bytes that came out different from the plaintext.
local CARVE_CONSTANTS = {
    "exact-drawn-magnitude-probe-constant",
    "a-shorter-marker-01",
    "the-quick-brown-fox-0123456789-probe-bytes-padding-padding",
    "z",
    "another-mid-length-constant-content-for-the-carve-probe",
    "0123456789",
}

local function carve_report(ek)
    local consts = encode_all_consts(CARVE_CONSTANTS, ek, false)
    local pool = pack_pool(LITERAL, 42, 0)
    local pool2, consts2, sdt, sdco, sdn = chain_mask(pool, consts, ek, false)
    -- faithful control: decode every constant with the shared prefix present
    local env = make_env(pool2, sdt, sdco, sdn, ek, false)
    local src = superops.sd.make_spdecode(false, true)
    local function spdecode_with(env2)
        local chunk = assert(loadstring(src .. " return __spdecode"))
        setfenv(chunk, env2)
        return chunk()
    end
    local faithful_ok = 0
    for i = 1, #CARVE_CONSTANTS do
        if spdecode_with(env)(consts2[i], i) == CARVE_CONSTANTS[i] then faithful_ok = faithful_ok + 1 end
    end
    -- single-call carve: fold ek, start with s == fold(ek), feed ONLY this
    -- constant's bytes to the chain, position numbering from 1. No prefix.
    local single_mismatch = 0
    for i = 1, #CARVE_CONSTANTS do
        local carve_env = {
            __seed = seed, __EK = ek,
            __sdt = nil, __sdco = nil, __sdn = nil,
        }
        local s = ek % 2147483647
        if s == 0 then s = 1 end
        local raw = consts2[i]
        local parts = {}
        for j = 1, #raw do
            s = (s * 48271 + j) % 2147483647
            parts[j] = string.char(math.floor(s / 16777216) % 256, math.floor(s / 65536) % 256,
                math.floor(s / 256) % 256, s % 256)
        end
        carve_env.__sdt = table.concat(parts)
        carve_env.__sdco = { 0 }
        carve_env.__sdn = 0
        carve_env.math, carve_env.string, carve_env.table = math, string, table
        carve_env.__sdp = function(p) return string.byte(carve_env.__sdt, (p - 1) * 4 + 1) end
        local plain = spdecode_with(carve_env)(consts2[i], i)
        if plain ~= CARVE_CONSTANTS[i] then single_mismatch = single_mismatch + 1 end
    end
    -- out-of-order carve: the layout is right (np, co, positions np+cb) but
    -- the prefix was replayed with the constants walked before the pool, so
    -- every state in the chain differs. The masked bytes are the faithful
    -- build's; only the pad source changes.
    local _, _, sdt_ooo = chain_mask(pool, consts, ek, true)
    local ooo_env = make_env(pool2, sdt_ooo, sdco, sdn, ek, false)
    local ooo_mismatch = 0
    for i = 1, #CARVE_CONSTANTS do
        if spdecode_with(ooo_env)(consts2[i], i) ~= CARVE_CONSTANTS[i] then ooo_mismatch = ooo_mismatch + 1 end
    end
    return faithful_ok, single_mismatch, ooo_mismatch, #CARVE_CONSTANTS
end

test("carve rates hold across the full __EK sweep (8 magnitudes)", function()
    -- Sample: 6 fixed constants (CARVE_CONSTANTS), one 23-byte pool literal,
    -- layout LAYOUT_A, seed 777, bind off. Deterministic given the sample.
    for _, ek in ipairs(EK_VALUES) do
        local faithful, single_bad, ooo_bad, n = carve_report(ek)
        print(string.format("     carve rates at __EK=%11d: faithful %d/%d decode, single-call carve garbage %d/%d, out-of-order carve garbage %d/%d",
            ek, faithful, n, single_bad, n, ooo_bad, n))
        assert(faithful == n, "the faithful sequential replay must decode everything (ek=" .. ek .. ")")
        -- Assert a floor, not the exact value, so the test does not become a
        -- threshold in reverse.
        assert(single_bad >= n - 1, "single-call carve decoded too much (ek=" .. ek .. ")")
        assert(ooo_bad >= n - 1, "out-of-order carve decoded too much (ek=" .. ek .. ")")
    end
end)

-- §A-amendment enumeration (PR-C gate 1). The chain has exactly one word
-- parameter (the per-run word the loader draws); sweeping it over a small
-- range must not recover the packed pool, and it must not recover the
-- constants either. Sweep 1: every value in [0, 255] (a single word byte,
-- "any single-word parameter"); sweep 2: every value in [0, 4095] (12-bit
-- state seeds). The §A amendment's lesson: a pad whose arithmetic degenerates
-- at some drawn magnitude can be recovered by trying few values (the old
-- 2^53 rounding made the bind re-key the identity past ~4.34e8). This pins
-- the chain pad against the same failure mode for the low end of the space.
local ENUM_TRUE_EK = 123456789
local function unmask_chain(masked, s0)
    -- walk the chain from a candidate seed over the pool's np positions
    local s = s0 % 2147483647
    if s == 0 then s = 1 end
    local out = {}
    for i = 1, #masked do
        s = (s * 48271 + i) % 2147483647
        local p = math.floor(s / 16777216) % 256
        out[i] = string.char((masked:byte(i) - p) % 256)
    end
    return table.concat(out)
end
local function enum_constants(consts2, s0_range, np, sdco_template)
    -- decode all constants under every candidate seed; returns recoveries and
    -- the count of distinct decoded tuples (the "effective distinct-decoding"
    -- count)
    local pool_len = np
    local recoveries, distinct = 0, {}
    for c = 0, s0_range - 1 do
        local s = c % 2147483647
        if s == 0 then s = 1 end
        -- walk pool positions (np) with the candidate seed, then constants in
        -- order, rebuilding the __sdt/__sdco view the fetch twin expects
        local parts, co, cb = {}, {}, 0
        for i = 1, pool_len do
            s = (s * 48271 + i) % 2147483647
            parts[i] = string.char(math.floor(s / 16777216) % 256, math.floor(s / 65536) % 256,
                math.floor(s / 256) % 256, s % 256)
        end
        for i = 1, #consts2 do
            local raw = consts2[i]
            co[i] = cb
            for j = 1, #raw do
                local pos = np + cb + 1; cb = cb + 1
                s = (s * 48271 + pos) % 2147483647
                parts[pos] = string.char(math.floor(s / 16777216) % 256, math.floor(s / 65536) % 256,
                    math.floor(s / 256) % 256, s % 256)
            end
        end
        local sdt = table.concat(parts)
        local sdn = pool_len
        -- make_env hands the emitted fetch twin the candidate sdt/sdco/sdn
        local env = make_env(("A"):rep(pool_len), sdt, co, sdn, 0, false)
        local src = superops.sd.make_spdecode(false, true)
        local plains = {}
        for i = 1, #consts2 do
            local chunk = assert(loadstring(src .. " return __spdecode"))
            setfenv(chunk, env)
            plains[i] = chunk()(consts2[i], i)
        end
        local tuple = table.concat(plains, "\1")
        distinct[tuple] = true
        local all = true
        for i = 1, #consts2 do
            if plains[i] ~= CARVE_CONSTANTS[i] then all = false break end
        end
        if all then recoveries = recoveries + 1 end
    end
    local ndistinct = 0
    for _ in pairs(distinct) do ndistinct = ndistinct + 1 end
    return recoveries, ndistinct
end
test("enumeration over any single-word parameter (0..255) recovers nothing", function()
    local pool = pack_pool(LITERAL, 42, 0)
    local consts = encode_all_consts(CARVE_CONSTANTS, ENUM_TRUE_EK, false)
    local pool2, consts2 = chain_mask(pool, consts, ENUM_TRUE_EK, false)
    -- pool non-recovery: candidate chains that yield exactly the packed bytes
    local pool_hits = 0
    local pool_distinct = {}
    for c = 0, 255 do
        local out = unmask_chain(pool2, c)
        pool_distinct[out] = true
        if out == pool then pool_hits = pool_hits + 1 end
    end
    -- constant non-recovery (and the distinct-decoding count across candidates)
    local const_hits, const_distinct = enum_constants(consts2, 256, #pool)
    local nd = 0 for _ in pairs(pool_distinct) do nd = nd + 1 end
    io.write(string.format(
        "     enumeration 0..255: pool recoveries %d/256 (%d distinct pools), constant-set recoveries %d, distinct constant tuples %d\n",
        pool_hits, nd, const_hits, const_distinct))
    assert(pool_hits == 0, "a single-word parameter recovered the pool")
    assert(const_hits == 0, "a single-word parameter recovered the constant set")
    -- 0 maps to 1 in the fold, so at most 255 distinct chains exist; mixing
    -- must separate them
    assert(nd >= 255, "the pool unmasks collided: " .. nd .. " distinct pools")
    assert(const_distinct >= 255, "the constant decodings collided: " .. const_distinct)
end)
test("enumeration over state seeds (0..4095) recovers nothing", function()
    local pool = pack_pool(LITERAL, 42, 0)
    local consts = encode_all_consts(CARVE_CONSTANTS, ENUM_TRUE_EK, false)
    local pool2, consts2 = chain_mask(pool, consts, ENUM_TRUE_EK, false)
    local pool_hits = 0
    local pool_distinct = {}
    for c = 0, 4095 do
        local out = unmask_chain(pool2, c)
        pool_distinct[out] = true
        if out == pool then pool_hits = pool_hits + 1 end
    end
    local const_hits, const_distinct = enum_constants(consts2, 4096, #pool)
    local nd = 0 for _ in pairs(pool_distinct) do nd = nd + 1 end
    io.write(string.format(
        "     enumeration 0..4095: pool recoveries %d/4096 (%d distinct pools), constant-set recoveries %d, distinct constant tuples %d\n",
        pool_hits, nd, const_hits, const_distinct))
    assert(pool_hits == 0, "a state seed recovered the pool")
    assert(const_hits == 0, "a state seed recovered the constant set")
    assert(nd >= 4095, "the pool unmasks collided: " .. nd .. " distinct pools")
    assert(const_distinct >= 4095, "the constant decodings collided: " .. const_distinct)
end)

-- The flag-off path emits none of the chain machinery (the flag-off build
-- is byte-identical to a build without the change).
test("literal_stmt and superops emit no chain code without the flag", function()
    local snippet = superops.literal_stmt(1, "k1", false, "1", false, false)
    assert(snippet:find("__sdp", 1, true) == nil, "flag-off literal_stmt speaks the chain")
    assert(snippet:find("__sdt", 1, true) == nil, "flag-off literal_stmt speaks __sdt")
    snippet = superops.literal_stmt(1, "k1", false, "1", true, false)
    assert(snippet:find("__sdp", 1, true) == nil, "bind-only literal_stmt speaks the chain")
    local body = superops.sd.make_str_body(false, false, true)
    -- sd=false means the sd twin collapses to no pad; the body carries no sdp
    assert(body:find("__sdp", 1, true) == nil, "sd=false STR body speaks the chain")
end)

local E2E = [[
local function greet(name) return "hello " .. name end
local values = {}
for i = 1, 8 do values[i] = (i * 7) % 13 end
local t = {concat = table.concat}
return greet("world") .. "|" .. t.concat(values, ",") .. "|" .. #"pool-probe-content-7432"
]]
local DYNE2E = [[
local f = loadstring("return 'mk-appended-marker-xxyyzz-99'")
return f()
]]
for _, seedv in ipairs({ 11, 29, 101 }) do
    test(("end-to-end --stateful-decode, hidden loader, seed %d"):format(seedv), function()
        local program = vm.compile(E2E)
        local chunk = assert(loadstring(vm.emit(program, "e2e.lua",
            { seed = seedv, stateful_decode = true })))
        assert(chunk() == "hello world|7,1,8,2,9,3,10,4|23")
    end)
    test(("end-to-end --stateful-decode, visible runtime, seed %d"):format(seedv), function()
        local program = vm.compile(E2E)
        local chunk = assert(loadstring(vm.emit(program, "e2e.lua",
            { seed = seedv, stateful_decode = true, hide_runtime = false })))
        assert(chunk() == "hello world|7,1,8,2,9,3,10,4|23")
    end)
    test(("end-to-end --bind-strings+--stateful-decode, hidden, seed %d"):format(seedv), function()
        local program = vm.compile(E2E)
        local chunk = assert(loadstring(vm.emit(program, "e2e.lua",
            { seed = seedv, bind_strings = true, stateful_decode = true })))
        assert(chunk() == "hello world|7,1,8,2,9,3,10,4|23")
    end)
end
for _, seedv in ipairs({ 11, 29 }) do
    test(("end-to-end --stateful-decode, dynamic compiler, hidden, seed %d"):format(seedv), function()
        local program = vm.compile(DYNE2E)
        local chunk = assert(loadstring(vm.emit(program, "dyne2e.lua",
            { seed = seedv, stateful_decode = true, dynamic_compiler = true })))
        assert(chunk() == "mk-appended-marker-xxyyzz-99")
    end)
    test(("end-to-end --bind-strings+--stateful-decode, dynamic compiler, hidden, seed %d"):format(seedv), function()
        local program = vm.compile(DYNE2E)
        local chunk = assert(loadstring(vm.emit(program, "dyne2e.lua",
            { seed = seedv, bind_strings = true, stateful_decode = true, dynamic_compiler = true })))
        assert(chunk() == "mk-appended-marker-xxyyzz-99")
    end)
end
test("end-to-end --stateful-decode with live decoys (max tier)", function()
    local protect = require("tools.luaprotect")
    local artifact = assert(protect.protect(E2E,
        { preset = "max", seed = 41, live_decoys = true, stateful_decode = true }))
    local chunk = assert(loadstring(artifact))
    assert(chunk() == "hello world|7,1,8,2,9,3,10,4|23")
end)
test("end-to-end --stateful-decode composes with --bind-digest", function()
    local program = vm.compile(E2E)
    local chunk = assert(loadstring(vm.emit(program, "e2e.lua",
        { seed = 29, bind_digest = true, stateful_decode = true })))
    assert(chunk() == "hello world|7,1,8,2,9,3,10,4|23")
end)

-- The max preset's default (the "max carries every protection that applies"
-- rule): on wherever the build reaches the VM, off silently on --vm off.
-- These pins fail if the default flips back off.
test("max preset defaults --stateful-decode on (same bytes as the explicit flag)", function()
    local protect2 = require("tools.luaprotect")
    local function build_max(extra)
        local opts = { preset = "max", seed = 7 }
        for k, v in pairs(extra or {}) do opts[k] = v end
        return protect2.protect(E2E, opts)
    end
    local def = build_max(nil)
    assert(def == build_max({ stateful_decode = true }), "the max default is not the explicit flag's build")
    assert(def ~= build_max({ stateful_decode = false }), "the max default did not turn --stateful-decode on")
    local chunk = assert(loadstring(def))
    assert(chunk() == "hello world|7,1,8,2,9,3,10,4|23")
end)
test("max --vm off keeps --stateful-decode off, silently", function()
    local protect2 = require("tools.luaprotect")
    local a = protect2.protect(E2E, { preset = "max", seed = 7, vm = "off" })
    local b = protect2.protect(E2E, { preset = "max", seed = 7, vm = "off", stateful_decode = false })
    assert(a == b, "the default reached a --vm off build")
end)

print(("%d passed, %d failed"):format(total - failed, failed))
if failed > 0 then os.exit(1) end
