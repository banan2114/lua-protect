-- Build-side half of the native module (native/ox.c): gen/header/kdf CLI.
-- The KDF must stay bit-identical to ox_kdf() in ox.c (tests/native.lua compares).
local M = {}

-- Run from any directory: resolve `tools.*` against the repository root
-- instead of the current working directory. native\build-windows.bat starts
-- inside native\, and `cd` elsewhere broke every require.
do
    local info = debug and debug.getinfo and debug.getinfo(1, "S")
    local source = info and info.source or ""
    if source:sub(1, 1) == "@" then
        local dir = source:sub(2):match("^(.*)[/\\][^/\\]*$")
        -- `tools/x.lua` -> ".", `../tools/x.lua` -> "..", bare `x.lua` -> ".."
        local root = dir and (dir:match("^(.*)[/\\][^/\\]*$") or ".") or ".."
        if root == "" then root = "." end
        local prefix = root .. "/?.lua;" .. root .. "/?/init.lua;"
        if not package.path:find(prefix, 1, true) then
            package.path = prefix .. package.path
        end
    end
end

local bit = require("bit")
local chacha = require("tools.chacha")

M.SECRET_LEN = 32
M.SALT_LEN = 16
M.MOD = 2147483647
M.TOKEN_LEN = 64
M.TAG_LEN = 8

local sha256 = require("tools.sha256")

local function load32_le(bytes, offset)
    return bytes[offset] + bytes[offset + 1] * 256 +
        bytes[offset + 2] * 65536 + bytes[offset + 3] * 16777216
end

local function load32_le_string(text, offset)
    return text:byte(offset) + text:byte(offset + 1) * 256 +
        text:byte(offset + 2) * 65536 + text:byte(offset + 3) * 16777216
end

--- KDF(secret, salt) — see ox_kdf() in native/ox.c.
---@param secret string 32 bytes
---@param salt string 16 bytes
---@return integer key in [1, MOD-1]
function M.kdf(secret, salt)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    assert(#salt == M.SALT_LEN, "salt must be 16 bytes")
    local key = chacha.words_from_bytes(secret)
    local nonce = chacha.nonce_from_bytes(salt:sub(1, 12))
    local counter = load32_le_string(salt, 13)
    local block = chacha.block(key, nonce, counter, bit)
    local w1 = load32_le(block, 1)
    local w2 = load32_le(block, 5)
    local k = w1 % M.MOD
    k = (k * 131 + (w2 % M.MOD)) % M.MOD
    if k == 0 then k = 1 end
    return k
end

-- String-decoder key for source builds (native/ox.c: ox_strkey). Mirrors the C
-- side exactly: ChaCha block over OX_SECRET with the counter domain-separated
-- from the payload KDF, then eight little-endian words. The tests compare it
-- against the module word by word.
function M.strkey(secret, salt)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    assert(#salt == M.SALT_LEN, "salt must be 16 bytes")
    local key = chacha.words_from_bytes(secret)
    local nonce = chacha.nonce_from_bytes(salt:sub(1, 12))
    local counter = bit.bxor(load32_le_string(salt, 13), 0x5354524B)
    local block = chacha.block(key, nonce, counter, bit)
    local words = {}
    for i = 1, 8 do words[i] = load32_le(block, (i - 1) * 4 + 1) end
    return words
end

function M.read_secret(path)
    local file, err = io.open(path, "rb")
    if not file then return nil, tostring(err) end
    local data = file:read("*a")
    file:close()
    if not data or #data ~= M.SECRET_LEN then
        return nil, string.format("%s must hold exactly %d raw bytes", path, M.SECRET_LEN)
    end
    return data
end

function M.write_secret(path)
    local secret = chacha.random_bytes(M.SECRET_LEN)
    assert(secret and #secret == M.SECRET_LEN, "cannot read randomness for the key")
    local file, err = io.open(path, "wb")
    if not file then return nil, tostring(err) end
    file:write(secret)
    file:close()
    return secret
end

    -- Module compiles in three shares, not the raw secret (grep/strings on the .so
    -- must not hand over the key). ox_secret_init rebuilds it once, wipes, mlocks.
local seal_mask_bytes   -- defined with the seal machinery below; M.header needs it earlier

local function rol8(value, count)
    return bit.band(bit.bor(bit.lshift(value, count), bit.rshift(value, 8 - count)), 0xff)
end

local function ror8(value, count)
    return bit.band(bit.bor(bit.rshift(value, count), bit.lshift(value, 8 - count)), 0xff)
end

    -- secret[i] = rol8((A[i] ^ B[(i*MUL+7)%32]) + C[(i*11+13)%32], ROT); odd multipliers
    -- make both index maps bijections. --native-constants masks sigma/K/IV the same way.
function M.header(secret, opts)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    -- Deterministic pad: three keystream blocks mixed from the secret
    -- itself, never fresh randomness. native/build-windows.bat (and the
    -- Makefile rule) regenerates this header inside every build, and the
    -- seal links the module twice -- different shares or ROT/MUL between
    -- the links would change ox_secret_init's inlined constants and move
    -- the text digest the first link promised.
    local pad = seal_mask_bytes(secret, 0x4f585348)   -- "OXSH"
        .. seal_mask_bytes(secret, 0x4f585349)
        .. seal_mask_bytes(secret, 0x4f58534a)
    local rot = 1 + (pad:byte(1) % 7)
    local mul = 1 + 2 * (pad:byte(2) % 16)
    local a, b, c = {}, {}, {}
    for i = 0, 31 do
        a[i] = pad:byte(4 + i)
        b[i] = pad:byte(36 + i)
    end
    for i = 0, 31 do
        local j = (i * mul + 7) % 32
        local k = (i * 11 + 13) % 32
        local target = ror8(secret:byte(i + 1), rot)
        c[k] = (target - bit.band(bit.bxor(a[i], b[j]), 0xff)) % 256
    end
    local function render(name, values)
        local out = { "static unsigned char " .. name .. "[32] = {" }
        local function row(from)
            local bytes = {}
            for i = from, from + 7 do bytes[#bytes + 1] = string.format("0x%02x", values[i]) end
            return "    " .. table.concat(bytes, ", ") .. ","
        end
        for from = 0, 24, 8 do out[#out + 1] = row(from) end
        out[#out + 1] = "};"
        return table.concat(out, "\n")
    end
    local parts = {
        "/* Generated by tools/native.lua from native/secret.key -- do not commit.",
        " * The key is not in this file: three arrays are combined by",
        " * ox_secret_init() in ox.c, which then wipes them. Recompile the module",
        " * after regenerating the key, or nothing opens. */",
        "#ifndef OX_SECRET_H",
        "#define OX_SECRET_H",
        "",
        "#define OX_S_ROT " .. tostring(rot),
        "#define OX_S_MUL " .. tostring(mul),
        render("OX_S_A", a),
        render("OX_S_B", b),
        render("OX_S_C", c),
        "",
    }
    if opts and opts.consts then
        -- --native-constants: ChaCha and SHA-256 tables, masked with a keystream
        -- only this secret can rebuild (ox_consts_init in ox.c).
        local salt, sigma, sha_k, sha_iv = M.consts_masked(secret)
        parts[#parts + 1] = string.format("#define OX_CONSTS_MASKED 1")
        parts[#parts + 1] = string.format("#define OX_CONSTS_SALT 0x%08xu", salt)
        parts[#parts + 1] = ""
        local function words(name, list)
            parts[#parts + 1] = string.format("static const uint32_t %s[%d] = {", name, #list)
            local line = {}
            for i = 1, #list do
                line[#line + 1] = string.format("0x%08xu,", list[i])
                if #line == 6 then
                    parts[#parts + 1] = "    " .. table.concat(line, " ")
                    line = {}
                end
            end
            if #line > 0 then parts[#parts + 1] = "    " .. table.concat(line, " ") end
            parts[#parts + 1] = "};"
            parts[#parts + 1] = ""
        end
        words("OX_SIGMA_MASKED", sigma)
        words("OX_SHA_K_MASKED", sha_k)
        words("OX_SHA_IV_MASKED", sha_iv)
    end
    parts[#parts + 1] = "#endif"
    parts[#parts + 1] = ""
    return table.concat(parts, "\n")
end

-- Every export the artifact may call -- the whole shipped surface of ox.c
-- except the two groups below. ox_abi is deliberately not here: it is the
-- version handshake, and a clean "native module mismatch" is worth more than
-- hiding one name (`strings` sees "ox_abi" in the artifact and the module, and
-- learns nothing else from it).
--
-- The secure-online five were the gap this list used to have: a
-- --secure-online build called them by their real names, so an `nm` on that
-- module still said ox_secure_unwrap and the LPACT2 exchange was not covered
-- by the rename at all. Keep this list and native/ox.c in step: the
-- export-surface test in tests/native.lua fails if a shipped OX_API symbol is
-- neither here nor in M.EXCLUDED_EXPORTS nor in M.TEST_ONLY_EXPORTS.
M.RENAMED_EXPORTS = {
    "ox_open", "ox_step", "ox_guard", "ox_check", "ox_beat", "ox_hwid",
    "ox_activate", "ox_activate_cached", "ox_activate_cached2", "ox_cache_seal",
    "ox_activation_nonce", "ox_activation_grace", "ox_offline_limit",
    "ox_require_activation", "ox_taint",
    "ox_vstr", "ox_strkey", "ox_unpack", "ox_runtime_chunk", "ox_frames", "ox_frame",
    "ox_payload_mount",
    "ox_num_info", "ox_num", "ox_num_stat",
    "ox_has_payload", "ox_key_tag", "ox_build_expires", "ox_lease_until",
    "ox_lease_lapsed",
    -- --secure-online: the five calls the whole LPACT2 exchange is made of.
    "ox_secure_nonce", "ox_secure_keypair", "ox_secure_unwrap",
    "ox_secure_pay_auth", "ox_secure_payload_mount",
}

-- Symbols that stay plain on purpose, with the reason. One entry, and the
-- export-surface test insists it stays one entry.
M.EXCLUDED_EXPORTS = {
    ox_abi = "version handshake: a clean 'native module mismatch' is worth more " ..
             "than hiding one name",
}

-- Compiled out of every shipped build: ox.c guards all of these with -DOX_TEST
-- (see the switch above OX_TEST_BUILD), so a release module does not export
-- them at all -- which is stronger than renaming them, because there is nothing
-- left to find. tests/native.lua and tests/secure_online.lua build their own
-- modules with -DOX_TEST and call these by their real names.
M.TEST_ONLY_EXPORTS = {
    "ox_test_tamper", "ox_test_key", "ox_test_api_mask",
    "ox_selftest_x25519", "ox_selftest_x25519_keypair", "ox_selftest_hkdf",
    "ox_selftest_hmac", "ox_selftest_random",
    -- Phase A, A2: read by tests only, so they leave the shipped surface
    -- instead of taking a slot in the name map.
    "ox_secret_state",
    -- The lease check under a name a test can call: nothing in the tree calls
    -- it, so it rides with the test entry points instead of taking a slot in
    -- the shipped name map.
    "ox_lease_lapsed_plain",
}

-- A per-build export table: 12 hex characters behind an "lp" prefix. Two builds
-- then share no symbol names at all, so `nm`/`strings` on one .so says nothing
-- about the project, and a signature written against another build misses.
function M.export_names()
    local map, used = {}, {}
    for _, name in ipairs(M.RENAMED_EXPORTS) do
        local alias
        repeat
            alias = "lp" .. M.hex(assert(chacha.random_bytes(6)))
        until not used[alias]
        used[alias] = true
        map[name] = alias
    end
    return map
end

-- The header ox.c compiles in: one #define per export. The same map is handed to
-- the emitter, which renames the calls in the artifact, so the two sides cannot
-- drift apart silently -- a mismatch shows up as "native module mismatch".
function M.names_header(map)
    local names = {}
    for name in pairs(map) do names[#names + 1] = name end
    table.sort(names)
    local parts = {
        "/* Generated by lua-protect --native-names: the export table of one build.",
        " * Not committed and not shared: every build draws its own names, and the",
        " * artifact it is built for calls exactly these. ox_abi keeps its name --",
        " * it is the handshake that produces 'native module mismatch'. */",
        "#ifndef OX_NAMES_H",
        "#define OX_NAMES_H",
        "",
        -- The header announces itself, so ox.c can compile it whenever the file
        -- is there: a hand-written `cc` line (tests, cross builds, a wrapper
        -- script) renames the exports without having to know about a macro.
        "#define OX_NAMES_PRESENT 1",
        "",
    }
    for _, name in ipairs(names) do
        parts[#parts + 1] = "#define " .. name .. " " .. map[name]
    end
    parts[#parts + 1] = ""
    parts[#parts + 1] = "#endif"
    parts[#parts + 1] = ""
    return table.concat(parts, "\n")
end

-- Read a header this module generated back into a map. The header is the only
-- copy of a build's export table that outlives the process that drew it (the map
-- itself is random per build and lives in memory), so a build that compiles the
-- header and a build that emits an artifact against it have to agree on how to
-- read it. Anything that is not a `#define ox_<name> lp<hex>` line is skipped,
-- including the header's own comments and guards.
function M.parse_names_header(text)
    if type(text) ~= "string" then return nil, "not a string" end
    local map, count = {}, 0
    for name, alias in text:gmatch("#define%s+(ox_[%w_]+)%s+(lp%x+)") do
        if map[name] and map[name] ~= alias then
            return nil, name .. " is defined twice (" .. map[name] .. ", " .. alias .. ")"
        end
        map[name] = alias
        count = count + 1
    end
    if count == 0 then return nil, "no `#define ox_<name> lp<hex>` lines" end
    if not map.ox_open then
        -- The artifact probes ox_open's alias to tell a mismatched module from a
        -- matching one, so a map without it cannot be used even in principle.
        return nil, "no ox_open entry (the artifact probes it to detect a mismatch)"
    end
    return map
end

-- --native-marks: the byte ox.c stores its marks under (native/ox_marks.h). Drawn
-- per build, so two builds share no byte pattern in .rodata; zero is skipped so
-- the stored bytes are really transformed, and 1..255 keeps it inside a byte.
function M.marks_mask()
    -- Drawn per build, not derived from the key: nothing about the format hangs
    -- on it, and two builds then share neither the mask nor the bytes it makes.
    return (chacha.random_bytes(1):byte(1) % 255) + 1
end

function M.marks_header()
    return string.format([[/* Generated by lua-protect --native-marks.
 *
 * The byte ox.c keeps its protocol marks and anti-debug needles under: each
 * character is stored XORed with it, and ox_marks_init() decodes them into a
 * private buffer on first use. Drawn from the build secret, so two builds do not
 * even share the byte pattern of their .rodata. Not a secret: it is in the file,
 * and one byte is brute-forced in 256 tries -- the list not being in the file as
 * a list is the point.
 */
#ifndef OX_MARKS_H
#define OX_MARKS_H

#define OX_MARK_X 0x%02X

#endif
]], M.marks_mask())
end

-- --native-mut: the multipliers and finaliser constants the sensor fold in
-- ox.c runs under, drawn per build. Nothing else has to agree with them: the
-- builder only ever relies on the clean case (no verdict, key == secret), so
-- the fold can take any shape a rebuild wants to give it.
function M.mut_header()
    local function odd32()
        local b = assert(chacha.random_bytes(4))
        local v = b:byte(1) + b:byte(2) * 256 + b:byte(3) * 65536 +
            b:byte(4) * 16777216
        if v % 2 == 0 then v = v + 1 end
        return v
    end
    local function odd_small()
        return (assert(chacha.random_bytes(1)):byte(1) % 127) * 2 + 3
    end
    return string.format([[/* Generated by lua-protect --native-mut.
 *
 * The arithmetic the sensor verdicts in ox.c fold through, drawn per build:
 * the add/sub multipliers, the tamper-word multiplier and the three constants
 * of the key finaliser. Two builds of the same module fold a verdict through
 * different arithmetic, so a patched module's wrong key is its own. Nothing
 * outside ox.c computes with these numbers: the clean case (no verdict)
 * returns the secret byte for byte, with or without this header.
 * Not a secret: it is in the file, like every other generated header. */
#ifndef OX_MUT_H
#define OX_MUT_H

#define OX_MUT_PRESENT 1
#define OX_TAMPER_ADD_MUL %du
#define OX_TAMPER_SUB_MUL %du
#define OX_TAMPER_WORD_MUL 0x%08xu
#define OX_MUT_C1 0x%08xu
#define OX_MUT_C2 0x%08xu
#define OX_MUT_C3 0x%08xu

#endif
]], odd_small(), odd_small(), odd32(), odd32(), odd32(), odd32())
end

-- --native-junk: bytes that exist only so that two builds of the module are not
-- the same file. The builder draws the size and the content; ox.c mixes them into
-- a volatile sink and uses the seed as its guard stride, so both the data and a
-- few code bytes differ per build. Nothing about the format changes.
function M.junk_header(opts)
    opts = opts or {}
    local len = opts.len or (256 + math.floor(load32_le_string(chacha.random_bytes(4), 1) % 768))
    local seed = load32_le_string(chacha.random_bytes(4), 1)
    if opts.secret then
        -- With a secret in hand the seed is mixed with it, so a Phase A junk
        -- block's arithmetic is this module's secret and this build's bytes at
        -- once: two rebuilds from one key still differ, and two keys never
        -- share a seed.
        assert(#opts.secret == M.SECRET_LEN, "secret must be 32 bytes")
        seed = bit.band(bit.bxor(seed, load32_le_string(opts.secret, 1)), 0xffffffff)
    end
    local bytes = chacha.random_bytes(len)
    local parts = {
        "/* Generated by lua-protect --native-junk: bytes and a seed that only exist",
        " * so that no two builds of the module are the same file. Nothing reads",
        " * them for a decision (ox_junk_stir mixes them into a volatile sink, and",
        " * the seed becomes the guard stride); they are here so that a hash or a",
        " * byte-pattern rule for \"the lua-protect module\" does not survive a rebuild. */",
        "#ifndef OX_JUNK_H",
        "#define OX_JUNK_H",
        "",
        string.format("#define OX_JUNK_LEN %du", len),
        -- %08X of a value LuaJIT's bit library returns signed would print
        -- 0xFFFFFFFFEDA1551E, a 64-bit constant with a u suffix: normalise
        -- before formatting so the header holds eight hex digits.
        string.format("#define OX_JUNK_SEED 0x%08Xu", seed % 4294967296),
        "",
        -- __attribute__((used)): clang at -O2 can fold the strided stir loop into
        -- one volatile store, which leaves this array with no references and
        -- deletes it -- the build then ships a module without the junk, and the
        -- --native-junk test cannot find the bytes it was promised. The attribute
        -- is the builder-side guarantee that the table reaches the file.
        "#if defined(__GNUC__)",
        "__attribute__((used))",
        "#endif",
        "static const unsigned char ox_junk_bytes[OX_JUNK_LEN] = {",
    }
    local line = {}
    for i = 1, #bytes do
        line[#line + 1] = string.format("0x%02X,", bytes:byte(i))
        if #line == 16 then
            parts[#parts + 1] = "    " .. table.concat(line, " ")
            line = {}
        end
    end
    if #line > 0 then parts[#parts + 1] = "    " .. table.concat(line, " ") end
    parts[#parts + 1] = "};"
    parts[#parts + 1] = ""
    parts[#parts + 1] = "#define OX_JUNK_DATA ox_junk_bytes"
    parts[#parts + 1] = ""
    parts[#parts + 1] = "#endif"
    parts[#parts + 1] = ""
    return table.concat(parts, "\n")
end

-- --native-literals: the module's own string literals, moved out of .rodata.
--
-- ox.c keeps every runtime string as OX_LIT(buf, OX_S_<name>, "text"): the
-- literal stays the plain build's source of truth, and a build that has this
-- header decodes the text from a masked table into the calling function's stack
-- buffer instead. There is no writable global copy: the blob is const, the mask
-- is derived from the module secret at run time, and every call site passes its
-- own buffer.
--
-- The table is a property of ox.c and the secret alone (not of the artifact), so
-- it is written once per module rebuild, like ox_secret.h. The list of sites is
-- read back out of native/ox.c itself -- the builder keeps no second copy of the
-- strings that could drift from the ones the module actually uses.
M.LIT_MASK_K = 0x5f356495   -- OX_LIT_K in ox.c

-- xorshift32, one step. Must stay bit-identical to ox_lit_step() in ox.c.
local function lit_step(x)
    x = bit.bxor(x, bit.lshift(x, 13))
    x = bit.bxor(x, bit.rshift(x, 17))
    x = bit.bxor(x, bit.lshift(x, 5))
    return bit.tobit(x)
end

-- The seed for literal `id`: a word of the module secret, the id and the
-- per-build constant, so two builds never share a mask and two literals of one
-- build never share a keystream.
local function lit_seed(secret, id)
    local word = load32_le_string(secret, 1)
    local seed = bit.tobit(bit.bxor(bit.bxor(word, bit.tobit(id * 0x9e3779b1 % 4294967296)),
        M.LIT_MASK_K))
    if seed == 0 then seed = 0x1b873593 end
    return seed
end

local function lit_off_mask(id)
    return bit.rshift(bit.tobit(id * 2654435761 % 4294967296), 8) % 65536
end

local function lit_len_mask(id)
    return bit.rshift(bit.tobit(id * 40503 % 4294967296), 3) % 256
end

local LIT_ESCAPES = {
    n = "\n", t = "\t", r = "\r", a = "\a", b = "\b", f = "\f", v = "\v",
    ["\\"] = "\\", ['"'] = '"', ["'"] = "'", ["0"] = "\0",
}

-- Comments out of a C file, string literals kept: the scan below must see the
-- OX_LIT calls and nothing a comment writer typed for a human.
local function strip_c_comments(text)
    local out, i = {}, 1
    while i <= #text do
        local two = text:sub(i, i + 1)
        if two == "/*" then
            local j = text:find("*/", i + 2, true)
            if not j then break end
            i = j + 2
        elseif two == "//" then
            local j = text:find("\n", i + 2, true)
            if not j then break end
            i = j
        elseif text:sub(i, i) == '"' then
            local j, chars = i + 1, { '"' }
            while j <= #text do
                local c = text:sub(j, j)
                chars[#chars + 1] = c
                if c == "\\" then
                    chars[#chars + 1] = text:sub(j + 1, j + 1)
                    j = j + 2
                elseif c == '"' then
                    j = j + 1
                    break
                else
                    j = j + 1
                end
            end
            out[#out + 1] = table.concat(chars)
            i = j
        else
            out[#out + 1] = text:sub(i, i)
            i = i + 1
        end
    end
    return table.concat(out)
end

-- Every OX_LIT(<buf>, OX_S_<name>, "<text>") in the C file, in source order.
-- Returns the list of {name = ..., text = ...} plus the longest literal.
function M.parse_literal_sites(source)
    source = strip_c_comments(source)
    -- Preprocessor lines out: the OX_LIT macro is *defined* as OX_LIT(name, id,
    -- lit) there, which is not a call site, and no literal may hide in a macro.
    source = source:gsub("\n[ \t]*#[^\n]*", "\n")
    local sites, seen = {}, {}
    local maxlen = 0
    local pos = 1
    while true do
        local s = source:find("OX_LIT(", pos, true)
        if not s then break end
        -- <buf> , <name> , "<text>" )
        local buf, name, rest = source:match("^OX_LIT%(%s*([%w_]+)%s*,%s*(OX_S_[%w_]+)%s*,%s*()", s)
        assert(buf, "OX_LIT site at byte " .. s .. " does not read "
            .. "OX_LIT(<buf>, OX_S_<name>, \"text\")")
        assert(rest and source:sub(rest, rest) == '"',
            "OX_LIT site " .. name .. " has no string literal")
        local i, chars = rest + 1, {}
        while i <= #source do
            local c = source:sub(i, i)
            if c == "\\" then
                local nxt = source:sub(i + 1, i + 1)
                chars[#chars + 1] = LIT_ESCAPES[nxt] or nxt
                i = i + 2
            elseif c == '"' then
                i = i + 1
                break
            else
                chars[#chars + 1] = c
                i = i + 1
            end
        end
        local raw = table.concat(chars)
        assert(#source:sub(i, i) == 0 or source:sub(i, i) == ")" or source:sub(i, i) == " ",
            "OX_LIT site " .. name .. " does not close after its literal")
        assert(#raw <= 255, "literal " .. name .. " is longer than the format allows")
        -- The same name may appear at several call sites, as long as it is the
        -- same text: those share one table entry.
        if seen[name] then
            assert(seen[name] == raw, "two OX_LIT sites share the name " .. name
                .. " with different text")
        else
            seen[name] = raw
            if #raw > maxlen then maxlen = #raw end
            sites[#sites + 1] = { name = name, text = raw }
        end
        pos = i
    end
    assert(#sites > 0, "native/ox.c has no OX_LIT site: the literal table has nothing to carry")
    return sites, maxlen
end

-- The header ox.c compiles in for --native-literals.
function M.literals_header(secret, sites, maxlen)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    -- Ids are assigned by first appearance of the text, so a literal repeated at
    -- several call sites is stored once.
    local ids, order = {}, {}
    for _, site in ipairs(sites) do
        if ids[site.text] == nil then
            ids[site.text] = #order
            order[#order + 1] = site.text
        end
    end
    local blob = {}
    local offs, lens = {}, {}
    for id = 0, #order - 1 do
        local text = order[id + 1]
        offs[id] = #blob
        lens[id] = #text
        local x = lit_seed(secret, id)
        for i = 1, #text do
            x = lit_step(x)
            blob[#blob + 1] = bit.bxor(text:byte(i), bit.band(x, 0xff))
        end
    end
    local off_masked, len_masked = {}, {}
    for id = 0, #order - 1 do
        off_masked[id + 1] = bit.band(bit.bxor(offs[id], lit_off_mask(id)), 0xffff)
        len_masked[id + 1] = bit.band(bit.bxor(lens[id], lit_len_mask(id)), 0xff)
    end
    local parts = {
        "/* Generated by tools/native.lua literals from native/secret.key -- do not commit.",
        " * The module's own string literals, masked with a keystream derived from",
        " * that secret. ox_lit() in ox.c decodes one into the calling function's",
        " * stack buffer; nothing here is plaintext and nothing writable is global.",
        " * Recompile the module after regenerating the key, or every message the",
        " * module would print decodes to garbage. */",
        "#ifndef OX_LITERALS_INC",
        "#define OX_LITERALS_INC 1",
        "",
        string.format("#define OX_LIT_COUNT %d", #order),
        string.format("#define OX_LIT_MAX %d", maxlen),
        string.format("#define OX_LIT_K 0x%08xu", M.LIT_MASK_K),
        "",
    }
    local function array(ctype, name, values, fmt, per_line)
        parts[#parts + 1] = string.format("static const %s %s[%d] = {", ctype, name, #values)
        local line = {}
        for i = 1, #values do
            line[#line + 1] = string.format(fmt, values[i])
            if #line == per_line then
                parts[#parts + 1] = "    " .. table.concat(line, " ")
                line = {}
            end
        end
        if #line > 0 then parts[#parts + 1] = "    " .. table.concat(line, " ") end
        parts[#parts + 1] = "};"
        parts[#parts + 1] = ""
    end
    array("unsigned short", "ox_lit_off", off_masked, "0x%04x,", 8)
    array("unsigned char", "ox_lit_len", len_masked, "0x%02x,", 12)
    array("unsigned char", "ox_lit_blob", blob, "0x%02x,", 12)
    -- The id defines come last so a reader sees the table first.
    for _, site in ipairs(sites) do
        parts[#parts + 1] = string.format("#define %s %d", site.name, ids[site.text])
    end
    parts[#parts + 1] = ""
    parts[#parts + 1] = "#endif"
    parts[#parts + 1] = ""
    return table.concat(parts, "\n")
end

-- --native-cff: the state numbers of the flattened key functions (native/ox_hard.h).
-- Drawn per build and kept distinct, so the dispatcher's compare constants are
-- this build's numbers: the same source compiles to different code every time.
function M.hard_header()
    local seen, states = {}, {}
    while #states < 5 do
        local value = load32_le_string(chacha.random_bytes(4), 1)
        if value ~= 0 and not seen[value] then
            seen[value] = true
            states[#states + 1] = value
        end
    end
    return string.format([[/* Generated by lua-protect --native-cff.
 *
 * The state numbers the flattened key functions dispatch on. Per build and
 * distinct, so no two builds share the compare constants of that machine, and a
 * signature written against one build's code does not match the next. Not a
 * secret: a reader who rebuilds the table sees the same steps in the same order.
 */
#ifndef OX_HARD_H
#define OX_HARD_H

#define OX_CFF 1
#define OX_CFF_S1 0x%08Xu
#define OX_CFF_S2 0x%08Xu
#define OX_CFF_S3 0x%08Xu
#define OX_CFF_S4 0x%08Xu
#define OX_CFF_END 0x%08Xu

#endif
]], states[1], states[2], states[3], states[4], states[5])
end

    -- --native-constants: ChaCha sigma / SHA-256 K+IV masked with a secret-derived
    -- keystream (must match ox_consts_init bit-for-bit; mul32 guards double precision).
local function mul32(a, b)
    -- bit.bxor() hands back a signed int32, and `a % 65536` on a negative half
    -- word is not the unsigned one: normalise both operands first.
    a = a % 4294967296
    b = b % 4294967296
    local ah, al = math.floor(a / 65536), a % 65536
    local bh, bl = math.floor(b / 65536), b % 65536
    return (((ah * bl + al * bh) % 65536) * 65536 + al * bl) % 4294967296
end

local function mix32(x)
    x = bit.bxor(x, bit.rshift(x, 16))
    x = mul32(x, 0x7feb352d)
    x = bit.bxor(x, bit.rshift(x, 15))
    x = mul32(x, 0x846ca68b)
    return bit.bxor(x, bit.rshift(x, 16)) % 4294967296
end

local function const_next(state)
    local x = bit.bor(state, 1)
    x = bit.bxor(x, bit.lshift(x, 13))
    x = bit.bxor(x, bit.rshift(x, 17))
    x = bit.bxor(x, bit.lshift(x, 5))
    return x % 4294967296
end

M.CHA_SIGMA = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 }
M.SHA_IV = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
             0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 }
M.SHA_K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

-- The keystream state both sides start from: FNV-1a over the secret, mixed, then
-- mixed again with the per-build salt the header carries. Per build and not per
-- secret, so two builds of the same secret still mask to different words.
function M.consts_state(secret, salt)
    local a = 2166136261
    for i = 1, #secret do a = mul32(bit.bxor(a, secret:byte(i)), 16777619) end
    return mix32(bit.bxor(mix32(bit.bxor(a, 32)), salt))
end

function M.consts_masked(secret, salt)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    if not salt then
        -- Derived from the secret, like the header pad above: a salt
        -- re-rolled per header would change the masked tables between a
        -- seal's two links whenever the header is regenerated per build.
        local a = 2166136261
        for i = 1, #secret do a = mul32(bit.bxor(a, secret:byte(i)), 16777619) end
        salt = mix32(bit.bxor(a, 0x4f584353))   -- "OXCS"
    end
    local state = M.consts_state(secret, salt)
    local function mask(list, out)
        for i = 1, #list do
            out[i] = bit.bxor(list[i], state) % 4294967296
            state = const_next(state)
        end
    end
    local sigma, sha_k, sha_iv = {}, {}, {}
    mask(M.CHA_SIGMA, sigma)
    mask(M.SHA_K, sha_k)
    mask(M.SHA_IV, sha_iv)
    return salt, sigma, sha_k, sha_iv
end

-- The Lua mirror of ox_consts_init(): unmask a header with a secret. Used by the
-- tests to prove the generator and the module agree, instead of trusting that
-- both sides were edited the same way.
function M.consts_unmask(header, secret)
    local salt = tonumber(header:match("#define OX_CONSTS_SALT%s+0x(%x+)u"), 16)
    assert(salt, "the header has no OX_CONSTS_SALT")
    local state = M.consts_state(secret, salt)
    local function parse(name, count)
        local body = header:match("static const uint32_t " .. name .. "%[" .. count .. "%] = {(.-)};")
        assert(body, "the header has no " .. name)
        local out = {}
        for word in body:gmatch("0x(%x%x%x%x%x%x%x%x)u") do
            out[#out + 1] = bit.bxor(tonumber(word, 16), state) % 4294967296
            state = const_next(state)
        end
        assert(#out == count, name .. " is not " .. count .. " words")
        return out
    end
    local sigma = parse("OX_SIGMA_MASKED", 4)
    local sha_k = parse("OX_SHA_K_MASKED", 64)
    local sha_iv = parse("OX_SHA_IV_MASKED", 8)
    return sigma, sha_k, sha_iv
end

-- --------------------------------------------------------------- the oxvm --
-- Phase B: the mini-VM the module runs three of its decisions in
-- (native/ox_vm.inc, read by the interpreter in ox.c).
--
-- Why a machine at all: the seal compare, the frame decision and the lease
-- decision were three textbook loops or compares sitting in a readable .so --
-- "for i in 0..31: bad |= a[i]^b[i]" is the whole check, and a patcher only
-- has to find the branch after it. As bytecode they are not code any more: they
-- are a program in a table this build alone can decode, executed by an
-- interpreter that knows nothing about MACs or leases.
--
-- The per-byte keystream of unpack_core is the one that stayed C: as bytecode it
-- cost 4.3-5.2x the unpack time, so the machine decides the frame and C does the
-- arithmetic that feeds it (see the measurements in the PR and in
-- docs/native-module.md).
--
-- What it is not: a boundary. A local copy of the module can still be read at
-- run time, by a debugger, in the interpreter (docs/native-module.md says so).
-- This raises the price of the "open it in IDA and find the compare" route; it
-- does not close any other.
--
-- Determinism is a requirement, not a property: the same secret and the same
-- listings below produce the same bytes, every time. The draw is the same
-- xorshift32 word stream the numeric tables use (const_next below), so there is
-- no math.random and no clock anywhere in here.

-- The instruction set. Canonical numbers on the left are what the listings and
-- the disassembler speak; the *bytes* in a built module are a permutation of
-- them drawn from the secret. The interpreter in ox.c switches on the same
-- canonical numbers, so this table and that switch have to agree.
M.VM_ORDER = {
    "HALT", "LDI", "MOV", "ADD", "SUB", "XOR", "AND", "MUL",
    "SHL", "SHR", "ROL", "ROR", "LDB", "STB", "CMP",
    "BEQ", "BNE", "BLT", "BGE", "JMP", "DJNZ",
}
M.VM_OPS = {}
for id, name in ipairs(M.VM_ORDER) do M.VM_OPS[name] = id - 1 end
M.VM_OP_COUNT = #M.VM_ORDER
M.VM_SLOTS = 32                  -- opcode bytes are five bits wide
M.VM_REGS = 8
-- Encoded length per instruction, including the opcode byte.
M.VM_SIZES = {
    HALT = 1, LDI = 6,
    MOV = 3, ADD = 3, SUB = 3, XOR = 3, AND = 3, MUL = 3,
    SHL = 3, SHR = 3, ROL = 3, ROR = 3,
    LDB = 4, STB = 4, CMP = 3,
    BEQ = 3, BNE = 3, BLT = 3, BGE = 3, JMP = 3, DJNZ = 4,
}

M.VM_SALT_TAG = 0x4f58564d        -- "OXVM": domain of the blob mask
M.VM_PERM_TAG = 0x4f585650        -- "OXVP": domain of the opcode draw
M.VM_PAIR_TAG = 0x4f585643        -- "OXVC": domain of the header pairing word

-- The three programs. They are data and they are meant to be read: this is
-- where the logic lives now, in the repository, reviewable, and the built module
-- contains only its image.
--
-- Register conventions, shared with ox.c: r6/r7 arrive with the caller's two
-- words -- for FRAME_AUTH the digest the C side computed and the value the build
-- stored beside the frame, for LEASE the lease's expiry and the caller's clock,
-- and for SEAL_CMP neither (the two tags are the two buffers, and the program
-- sets r6 to 32 itself). r0 is the answer at HALT. Buffers are marshalled by the
-- C wrapper and numbered from 0; the machine can see at most four, and only the
-- ones the program names.
M.VM_LISTINGS = {
    {
        -- Core 1: are the two 32-byte tags equal? The sum of the per-byte
        -- differences is zero only when every byte matched (each term is 0..255
        -- and there are 32 of them, so no wrap), which is the constant-time
        -- shape without a branch per byte.
        name = "SEAL_CMP",
        body = {
            { "LDI", 0, 0 },          -- i = 0
            { "LDI", 1, 0 },          -- bad = 0
            { "LDI", 6, 32 },         -- n = 32
            { label = "loop" },
            { "LDB", 2, 0, 0 },       -- r2 = mac[i]
            { "LDB", 3, 1, 0 },       -- r3 = sealed[i]
            { "XOR", 2, 3 },          -- r2 ^= r3
            { "ADD", 1, 2 },          -- bad += r2
            { "LDI", 4, 1 },
            { "ADD", 0, 4 },          -- ++i
            { "CMP", 0, 6 },
            { "BNE", "loop" },
            { "LDI", 4, 0 },
            { "CMP", 1, 4 },          -- bad == 0 ?
            { "BNE", "differs" },
            { "LDI", 0, 1 },          -- 1 = equal
            { "JMP", "store" },
            { label = "differs" },
            { "LDI", 0, 0 },          -- 0 = not equal
            { label = "store" },
            { "STB", 2, 4, 0 },       -- out[0] = r0
            { "HALT" },
        },
    },
    {
        -- Core 2: did this frame authenticate? The digest over the decoded
        -- frame is C (it is a per-byte loop, see the note above unpack_core),
        -- the decision that gates the payload is here.
        name = "FRAME_AUTH",
        body = {
            { "CMP", 6, 7 },          -- computed digest vs the one the build carries
            { "BNE", "differs" },
            { "LDI", 0, 1 },          -- 1 = this frame is the one it was built for
            { "HALT" },
            { label = "differs" },
            { "LDI", 0, 0 },
            { "HALT" },
        },
    },
    {
        -- Core 3: the lease decision. Lapsed when the expiry is zero, when the
        -- clock is zero, or when the clock is past the expiry -- the same three
        -- ways the C line could refuse, with the grace the caller applies
        -- outside. Both operands are 32-bit, which is what the lease stores.
        name = "LEASE",
        body = {
            { "LDI", 0, 0 },
            { "CMP", 6, 0 },          -- expires == 0 ?
            { "BEQ", "lapsed" },
            { "CMP", 7, 0 },          -- now == 0 ?
            { "BEQ", "lapsed" },
            { "CMP", 6, 7 },          -- expires < now ?
            { "BLT", "lapsed" },
            { "LDI", 0, 0 },          -- 0 = still valid
            { "HALT" },
            { label = "lapsed" },
            { "LDI", 0, 1 },          -- 1 = lapsed
            { "HALT" },
        },
    },
}

local function fnv1a(bytes)
    local a = 2166136261
    for i = 1, #bytes do a = mul32(bit.bxor(a, bytes:byte(i)), 16777619) end
    return a
end

-- The per-build salt the header carries. Drawn from the secret, like the
-- constants table's: two builds of one secret share it (that is what makes a
-- rebuild reproducible), two secrets never do.
function M.vm_salt(secret)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    return mix32(bit.bxor(fnv1a(secret), M.VM_SALT_TAG))
end

-- The pairing word: a separate 32-bit function of the secret, so a header drawn
-- for another key is rejected *before* a program runs. Without it a foreign
-- header would still decode into bytes, and one chance in a few million of them
-- would be a program that answers "equal" -- a blob from another secret must
-- never be able to say that. Deliberately not the mask state: that word would
-- open the blob to anyone holding the header.
function M.vm_pair(secret)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    return mix32(bit.bxor(fnv1a(secret), M.VM_PAIR_TAG))
end

-- The state the blob is masked from. Must stay bit-identical to
-- ox_vm_mask_state() in ox.c.
local function vm_mask_state(secret)
    return mix32(bit.bxor(mix32(bit.bxor(fnv1a(secret), #secret)), M.vm_salt(secret)))
end

-- The opcode alphabet of this build: a permutation of the 32 possible five-bit
-- bytes, of which the first M.VM_OP_COUNT are the real opcodes and the rest
-- decode to "not an instruction" (0xff) in the module.
function M.vm_opmap(secret)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    local slots = {}
    for i = 0, M.VM_SLOTS - 1 do slots[i + 1] = i end
    local state = mix32(bit.bxor(fnv1a(secret), M.VM_PERM_TAG))
    for i = M.VM_SLOTS, 2, -1 do
        state = const_next(state)
        local j = state % i + 1
        slots[i], slots[j] = slots[j], slots[i]
    end
    local byte_of, op_of = {}, {}
    for b = 0, M.VM_SLOTS - 1 do op_of[b] = 0xff end   -- not an opcode
    for id = 0, M.VM_OP_COUNT - 1 do
        local byte = slots[id + 1]
        byte_of[M.VM_ORDER[id + 1]] = byte
        op_of[byte] = id
    end
    return { byte_of = byte_of, op_of = op_of, slots = slots }
end

local function le16(value)
    value = value % 65536
    return value % 256, math.floor(value / 256)
end

local function le32(value)
    value = value % 4294967296
    return value % 256, math.floor(value / 256) % 256,
        math.floor(value / 65536) % 256, math.floor(value / 16777216)
end

-- Two passes: labels first, then bytes with the branch offsets resolved against
-- the instruction's own start (the interpreter adds rel to pc).
local function vm_assemble(body, opmap)
    local labels, pc = {}, 0
    for _, item in ipairs(body) do
        if item.label then
            assert(labels[item.label] == nil, "duplicate VM label " .. item.label)
            labels[item.label] = pc
        else
            local size = assert(M.VM_SIZES[item[1]], "unknown VM opcode " .. tostring(item[1]))
            pc = pc + size
        end
    end
    local out, at = {}, 0
    local function emit(...)
        for _, byte in ipairs({ ... }) do
            assert(byte >= 0 and byte <= 255, "byte out of range")
            out[#out + 1] = byte
            at = at + 1
        end
    end
    for _, item in ipairs(body) do
        if not item.label then
            local op = item[1]
            local start = at                     -- the branch offsets count from here
            emit(opmap.byte_of[op])
            if op == "LDI" then
                emit(item[2]); emit(le32(item[3]))
            elseif op == "MOV" or op == "ADD" or op == "SUB" or op == "XOR"
                or op == "AND" or op == "MUL" or op == "CMP" then
                emit(item[2], item[3])
            elseif op == "SHL" or op == "SHR" or op == "ROL" or op == "ROR" then
                emit(item[2], item[3] % 32)
            elseif op == "LDB" then
                emit(item[2], item[3], item[4])
            elseif op == "STB" then
                emit(item[2], item[3], item[4])
            elseif op ~= "HALT" then           -- no operands; what is left is a branch
                local target = assert(labels[item[2]], "unknown VM label " .. tostring(item[2]))
                local rel = target - start
                assert(rel >= -32768 and rel <= 32767, "VM branch out of range")
                emit(le16(rel))
            end
        end
    end
    return out
end

-- Assemble all three programs, pad each to a four-byte boundary (the blob mask
-- is a word stream), and lay them out back to back.
function M.vm_programs(secret)
    local opmap = M.vm_opmap(secret)
    local progs, blob = {}, {}
    local off = 0
    for _, listing in ipairs(M.VM_LISTINGS) do
        local code = vm_assemble(listing.body, opmap)
        local len = #code
        while #code % 4 ~= 0 do code[#code + 1] = 0 end
        progs[#progs + 1] = { name = listing.name, code = code, len = len, off = off }
        for i = 1, #code do blob[#blob + 1] = code[i] end
        off = off + #code
    end
    return progs, blob, opmap
end

-- Mask the blob: one xorshift32 word per four bytes, little endian, the same
-- stream ox_vm_mask_state()/ox_vm_mask_step() rebuild in the module.
local function vm_mask_bytes(secret, blob)
    local state = vm_mask_state(secret)
    local out = {}
    for i = 1, #blob, 4 do
        local w = blob[i] + blob[i + 1] * 256 + blob[i + 2] * 65536 + blob[i + 3] * 16777216
        w = bit.bxor(w, state) % 4294967296
        state = const_next(state)
        local b1, b2, b3, b4 = le32(w)
        out[i], out[i + 1], out[i + 2], out[i + 3] = b1, b2, b3, b4
    end
    return out
end

-- The header the module is rebuilt around. Presence of this file is the switch
-- (see ox.c): with it the three cores run in the machine, without it they are
-- the C loops. It carries no key -- the mask needs the live secret -- only the
-- mask's salt and this build's alphabet.
function M.vm_header(secret)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    local progs, blob, opmap = M.vm_programs(secret)
    local masked = vm_mask_bytes(secret, blob)
    local maxlen = 0
    for _, prog in ipairs(progs) do
        if #prog.code > maxlen then maxlen = #prog.code end
    end
    local parts = {
        "/* Generated by tools/native.lua vm from native/secret.key -- do not commit.",
        " *",
        " * The oxvm programs and this build's opcode alphabet. ox.c reads them",
        " * only when this file is present (see the interpreter there); the blob is",
        " * masked with the secret-derived keystream of the numeric tables, so its",
        " * bytes mean nothing on their own and a table drawn for another secret",
        " * decodes to noise -- which faults, and a fault is always 'not equal' or",
        " * 'lapsed', never a clean answer. Recompile the module after regenerating",
        " * the key. */",
        "#ifndef OX_VM_INC",
        "#define OX_VM_INC 1",
        "",
        string.format("#define OX_VM_PROGS %d", #progs),
        string.format("#define OX_VM_MAXLEN %d", maxlen),
        string.format("#define OX_VM_BLOB_LEN %d", #masked),
        string.format("#define OX_VM_SALT 0x%08xu", M.vm_salt(secret)),
        string.format("#define OX_VM_PAIR 0x%08xu", M.vm_pair(secret)),
        "",
    }
    local function array(ctype, name, values, fmt, per_line)
        parts[#parts + 1] = string.format("static const %s %s[%d] = {", ctype, name, #values)
        local line = {}
        for i = 1, #values do
            line[#line + 1] = string.format(fmt, values[i])
            if #line == per_line then
                parts[#parts + 1] = "    " .. table.concat(line, " ")
                line = {}
            end
        end
        if #line > 0 then parts[#parts + 1] = "    " .. table.concat(line, " ") end
        parts[#parts + 1] = "};"
        parts[#parts + 1] = ""
    end
    -- The interpreter's table: byte -> canonical opcode, with 0xff for the
    -- eleven bytes this build does not use (a jump into them faults).
    local inverse = {}
    for b = 0, M.VM_SLOTS - 1 do inverse[b + 1] = opmap.op_of[b] end
    array("unsigned char", "ox_vm_blob", masked, "0x%02x,", 12)
    array("unsigned char", "ox_vm_opmap", inverse, "0x%02x,", 12)
    local offs, lens = {}, {}
    for i, prog in ipairs(progs) do
        offs[i] = prog.off
        lens[i] = prog.len
    end
    array("unsigned short", "ox_vm_prog_off", offs, "%d,", 8)
    array("unsigned short", "ox_vm_prog_len", lens, "%d,", 8)
    for i, prog in ipairs(progs) do
        parts[#parts + 1] = string.format("#define OX_VM_%s %d", prog.name, i - 1)
    end
    parts[#parts + 1] = ""
    parts[#parts + 1] = "#endif"
    parts[#parts + 1] = ""
    return table.concat(parts, "\n")
end

-- ------------------------------------------------------------- the mirror ---
-- A second interpreter for the same bytecode, in Lua, used by the tests: it
-- proves that the bytes the builder emits execute to the answers the C cores
-- used to give, instead of trusting that the two sides were edited the same
-- way. It reads the permuted bytes through this build's alphabet, so the
-- permutation is covered too.

function M.vm_interpret(code, len, opmap, args, bufs)
    assert(#code >= len, "program shorter than its length")
    local r = {}
    for i = 0, M.VM_REGS - 1 do r[i] = 0 end
    r[6] = (args and args[1] or 0) % 4294967296
    r[7] = (args and args[2] or 0) % 4294967296
    local units = args and args[3] or 0
    local pc, zero, less = 0, false, false
    local budget = len * 16 + 512 + 48 * units
    local function byte(at)
        assert(at < len, "read past the end of the program")
        return code[at + 1]
    end
    local function sld16(at)
        local v = byte(at) + byte(at + 1) * 256
        if v >= 32768 then v = v - 65536 end
        return v
    end
    local function ld32(at)
        return (byte(at) + byte(at + 1) * 256 + byte(at + 2) * 65536
            + byte(at + 3) * 16777216) % 4294967296
    end
    for _ = 1, budget do
        if pc >= len then return nil, "pc left the program" end
        local op = opmap.op_of[byte(pc)]
        if op == 0 then                                        -- HALT
            return r[0]
        elseif op == 1 then                                    -- LDI
            if pc + 6 > len then return nil, "truncated LDI" end
            r[bit.band(byte(pc + 1), 7)] = ld32(pc + 2)
            pc = pc + 6
        elseif op == 2 or op == 3 or op == 4 or op == 5 or op == 6 or op == 7 then
            if pc + 3 > len then return nil, "truncated register op" end
            local a, b = bit.band(byte(pc + 1), 7), bit.band(byte(pc + 2), 7)
            if op == 2 then r[a] = r[b]
            elseif op == 3 then r[a] = (r[a] + r[b]) % 4294967296
            elseif op == 4 then r[a] = (r[a] - r[b]) % 4294967296
            elseif op == 5 then r[a] = bit.bxor(r[a], r[b]) % 4294967296
            elseif op == 6 then r[a] = bit.band(r[a], r[b]) % 4294967296
            else r[a] = mul32(r[a], r[b]) end
            pc = pc + 3
        elseif op == 8 or op == 9 or op == 10 or op == 11 then  -- SHL/SHR/ROL/ROR
            if pc + 3 > len then return nil, "truncated shift" end
            local a, n = bit.band(byte(pc + 1), 7), bit.band(byte(pc + 2), 31)
            local v = r[a]
            if n ~= 0 then
                if op == 8 then v = bit.lshift(v, n)
                elseif op == 9 then v = bit.rshift(v, n)
                elseif op == 10 then v = bit.bor(bit.lshift(v, n), bit.rshift(v, 32 - n))
                else v = bit.bor(bit.rshift(v, n), bit.lshift(v, 32 - n)) end
            end
            r[a] = v % 4294967296
            pc = pc + 3
        elseif op == 12 then                                   -- LDB
            if pc + 4 > len then return nil, "truncated load" end
            local a, b = bit.band(byte(pc + 1), 7), byte(pc + 2)
            local ix = bit.band(byte(pc + 3), 7)
            local buf = bufs and bufs[b + 1]
            if not buf or r[ix] >= #buf then return nil, "load out of bounds" end
            r[a] = buf[r[ix] + 1]
            pc = pc + 4
        elseif op == 13 then                                   -- STB
            if pc + 4 > len then return nil, "truncated store" end
            local b = byte(pc + 1)
            local ix, vx = bit.band(byte(pc + 2), 7), bit.band(byte(pc + 3), 7)
            local buf = bufs and bufs[b + 1]
            if not buf or r[ix] >= #buf then return nil, "store out of bounds" end
            buf[r[ix] + 1] = r[vx] % 256
            pc = pc + 4
        elseif op == 14 then                                   -- CMP
            if pc + 3 > len then return nil, "truncated compare" end
            local a, b = bit.band(byte(pc + 1), 7), bit.band(byte(pc + 2), 7)
            zero = (r[a] == r[b])
            less = (r[a] < r[b])
            pc = pc + 3
        elseif op == 15 or op == 16 or op == 17 or op == 18 or op == 19 then
            if pc + 3 > len then return nil, "truncated branch" end
            local rel = sld16(pc + 1)
            local take = (op == 19) or (op == 15 and zero) or (op == 16 and not zero)
                or (op == 17 and less) or (op == 18 and not less)
            if take then
                local target = pc + rel
                if target < 0 or target >= len then return nil, "branch out of range" end
                pc = target
            else
                pc = pc + 3
            end
        elseif op == 20 then                                   -- DJNZ
            if pc + 4 > len then return nil, "truncated DJNZ" end
            local a = bit.band(byte(pc + 1), 7)
            r[a] = (r[a] - 1) % 4294967296
            if r[a] ~= 0 then
                local target = pc + sld16(pc + 2)
                if target < 0 or target >= len then return nil, "branch out of range" end
                pc = target
            else
                pc = pc + 4
            end
        else
            return nil, "not an opcode in this mask"
        end
    end
    return nil, "step budget"
end

-- A disassembler for the emitted image: the bytes as they sit in a built module
-- (permuted), next to what they mean. This is what the PR body shows for one
-- subroutine -- the point is that the byte column is the part that changes per
-- build and the mnemonic column is the part that does not.
function M.vm_disasm(secret, index)
    local progs = M.vm_programs(secret)
    local prog = assert(progs[index], "no such VM program")
    local opmap = M.vm_opmap(secret)
    local code, len = prog.code, prog.len
    local lines = {}
    local pc = 0
    local function b(at) return code[at + 1] end
    local function reg(x) return "r" .. bit.band(x, 7) end
    while pc < len do
        local op = opmap.op_of[b(pc)]
        local name = op ~= 0xff and M.VM_ORDER[op + 1] or "?"
        local text, size
        if name == "HALT" then text, size = "HALT", 1
        elseif name == "LDI" then
            text = string.format("LDI   %s, 0x%08x", reg(b(pc + 1)),
                b(pc + 2) + b(pc + 3) * 256 + b(pc + 4) * 65536 + b(pc + 5) * 16777216)
            size = 6
        elseif name == "MOV" or name == "ADD" or name == "SUB" or name == "XOR"
            or name == "AND" or name == "MUL" or name == "CMP" then
            text, size = string.format("%-5s %s, %s", name, reg(b(pc + 1)), reg(b(pc + 2))), 3
        elseif name == "SHL" or name == "SHR" or name == "ROL" or name == "ROR" then
            text, size = string.format("%-5s %s, %d", name, reg(b(pc + 1)),
                bit.band(b(pc + 2), 31)), 3
        elseif name == "LDB" then
            text = string.format("LDB   %s, buf%d[%s]", reg(b(pc + 1)), b(pc + 2), reg(b(pc + 3)))
            size = 4
        elseif name == "STB" then
            text = string.format("STB   buf%d[%s], %s", b(pc + 1), reg(b(pc + 2)), reg(b(pc + 3)))
            size = 4
        elseif name == "DJNZ" then
            local rel = b(pc + 2) + b(pc + 3) * 256
            if rel >= 32768 then rel = rel - 65536 end
            text, size = string.format("DJNZ  %s, %+d", reg(b(pc + 1)), rel), 4
        else
            local rel = b(pc + 1) + b(pc + 2) * 256
            if rel >= 32768 then rel = rel - 65536 end
            text, size = string.format("%-5s %+d", name, rel), 3
        end
        local hex = {}
        for i = 0, size - 1 do hex[#hex + 1] = string.format("%02x", b(pc + i)) end
        lines[#lines + 1] = string.format("  %04d  %-14s %s", pc, table.concat(hex, " "), text)
        pc = pc + size
    end
    return table.concat(lines, "\n")
end

-- The part of an ELF the module's guard hashes: the executable PT_LOAD segment
-- exactly as the loader maps it (page-aligned, zero-filled past p_filesz). The
-- numbers come from the program headers, the same ones ld.so follows -- a digest
-- over the .text *section* would cover different bytes and never match.
local function u16(bytes, at) return bytes:byte(at) + bytes:byte(at + 1) * 256 end
local function u32(bytes, at)
    return bytes:byte(at) + bytes:byte(at + 1) * 256 + bytes:byte(at + 2) * 65536 +
        bytes:byte(at + 3) * 16777216
end
local function u64(bytes, at)
    return u32(bytes, at) + u32(bytes, at + 4) * 4294967296
end
M.PF_X = 1
M.PT_LOAD = 1

-- PE sections, in section-table order: the same walk ox_text_bounds and
-- ox_data_seal_check make in the loaded module / its file, so builder and
-- runtime select the same bytes. A section is { vsize, vaddr, rawsize,
-- rawoff, chars } in file terms; exec selection (first IMAGE_SCN_MEM_EXECUTE
-- section with >= 256 raw bytes) and data selection (every non-executable
-- section carrying file bytes) copy ox.c exactly.
local PE_MEM_EXECUTE = 0x20000000
local function pe_sections(bytes)
    if type(bytes) ~= "string" or #bytes < 64 or bytes:sub(1, 2) ~= "MZ" then return nil end
    local pe = u32(bytes, 0x3D)                 -- e_lfanew (0-based 0x3C)
    if pe < 1 or pe + 24 > #bytes then return nil end
    if bytes:sub(pe + 1, pe + 4) ~= "PE\0\0" then return nil end
    local nsec = u16(bytes, pe + 7)             -- COFF NumberOfSections
    local optsize = u16(bytes, pe + 21)         -- COFF SizeOfOptionalHeader
    if nsec == 0 or nsec > 96 then return nil end
    local at = pe + 25 + optsize                -- 1-based first section header
    local out = {}
    for _ = 1, nsec do
        if at + 39 > #bytes then return nil end
        out[#out + 1] = {
            vsize = u32(bytes, at + 8), vaddr = u32(bytes, at + 12),
            rawsize = u32(bytes, at + 16), rawoff = u32(bytes, at + 20),
            chars = u32(bytes, at + 36),
        }
        at = at + 40
    end
    return out
end

--- PE COFF machine type (0x8664 = x64, 0x014c = i386, 0xaa64 = ARM64), or
--- nil when the bytes are not a PE image. The walk mirrors pe_sections:
--- e_lfanew at 0x3C, the "PE\0\0" signature, Machine is the first COFF field.
---@param bytes string
---@return integer|nil
function M.pe_machine(bytes)
    if type(bytes) ~= "string" or #bytes < 64 or bytes:sub(1, 2) ~= "MZ" then return nil end
    local pe = u32(bytes, 0x3D)
    if pe < 1 or pe + 6 > #bytes then return nil end
    if bytes:sub(pe + 1, pe + 4) ~= "PE\0\0" then return nil end
    return u16(bytes, pe + 5)
end

local function macho_exec_segment(bytes)
    if #bytes < 32 then return nil end
    -- Mach-O 64, little-endian: ncmds at 16, load commands follow the
    -- 32-byte mach_header_64. LC_SEGMENT_64 = 0x19, LC_UUID = 0x1b.
    local ncmds = u32(bytes, 17)
    local at = 33
    local found, uuid_off = nil, nil
    for _ = 1, ncmds do
        if at + 7 > #bytes then return nil end
        local cmd = u32(bytes, at)
        local cmdsize = u32(bytes, at + 4)
        if cmdsize < 8 then return nil end
        if cmd == 0x1b and not uuid_off then
            uuid_off = at - 1 + 8        -- 0-based file offset of the uuid bytes
        elseif cmd == 0x19 and cmdsize >= 72 and not found then
            local segname = bytes:sub(at + 8, at + 23)
            if segname:sub(1, 6) == "__TEXT" and segname:byte(7) == 0
                    and bit.band(u32(bytes, at + 60), 4) ~= 0 then   -- VM_PROT_EXECUTE
                found = {
                    vmaddr = u64(bytes, at + 24),
                    vmsize = u64(bytes, at + 32),
                    fileoff = u64(bytes, at + 40),
                    filesize = u64(bytes, at + 48),
                }
            end
        end
        at = at + cmdsize
    end
    if not found or found.vmsize == 0 then return nil end
    local body = bytes:sub(found.fileoff + 1, found.fileoff + found.filesize)
    if #body < found.filesize then
        body = body .. string.rep("\0", found.filesize - #body)
    end
    if found.vmsize > found.filesize then
        body = body .. string.rep("\0", found.vmsize - found.filesize)
    end
    body = body:sub(1, found.vmsize)
    if uuid_off then
        local rel = uuid_off - found.fileoff
        if rel >= 0 and rel + 16 <= found.vmsize then
            body = body:sub(1, rel) .. string.rep("\0", 16) .. body:sub(rel + 17)
        end
    end
    return { start = found.vmaddr, length = found.vmsize, bytes = body }
end

--- The executable segment of a shared object, as the loader maps it.
---@return table|nil { start = mapped vaddr, length = mapped length, bytes = mapped bytes }
function M.exec_segment(bytes)
    if type(bytes) == "string" and bytes:sub(1, 4) == "\207\250\237\254" then
        return macho_exec_segment(bytes)   -- Mach-O 64 (0xfeedfacf, little-endian)
    end
    if type(bytes) == "string" and bytes:sub(1, 2) == "MZ" then
        -- PE: the first executable section with at least OX_TEXT_SLICE raw
        -- bytes, hashed over its raw file bytes -- the span ox_text_bounds
        -- returns from the loaded image (SizeOfRawData at VirtualAddress;
        -- the loader maps the raw bytes and zero-fills to page end, and
        -- file-alignment padding is zeros on both sides).
        local secs = pe_sections(bytes)
        if not secs then return nil end
        for _, sec in ipairs(secs) do
            if bit.band(sec.chars, PE_MEM_EXECUTE) ~= 0 and sec.rawsize >= 256 then
                local body = bytes:sub(sec.rawoff + 1, sec.rawoff + sec.rawsize)
                if #body < sec.rawsize then
                    body = body .. string.rep("\0", sec.rawsize - #body)
                end
                return { start = sec.vaddr, length = sec.rawsize, bytes = body }
            end
        end
        return nil
    end
    if type(bytes) ~= "string" or #bytes < 64 then return nil end
    if bytes:sub(1, 4) ~= "\127ELF" or bytes:byte(5) ~= 2 then return nil end   -- ELF64 only
    local phoff = u64(bytes, 0x21)
    local phentsize = u16(bytes, 0x37)
    local phnum = u16(bytes, 0x39)
    if phentsize ~= 56 or phnum == 0 then return nil end
    for i = 0, phnum - 1 do
        local at = phoff + i * phentsize + 1
        if at + 55 > #bytes then return nil end
        local ptype = u32(bytes, at)
        local flags = u32(bytes, at + 4)
        if ptype == M.PT_LOAD and bit.band(flags, M.PF_X) ~= 0 then
            local offset = u64(bytes, at + 8)
            local vaddr = u64(bytes, at + 16)
            local filesz = u64(bytes, at + 32)
            local memsz = u64(bytes, at + 40)
            local page = 4096
            local start = vaddr - vaddr % page
            local finish = math.floor((vaddr + memsz + page - 1) / page) * page
            local length = finish - start
            local file_at = offset - (vaddr - start)      -- 1-based below
            local parts = {}
            for p = 0, length - 1 do
                local in_file = (p >= (vaddr - start)) and (p < (vaddr - start) + filesz)
                local index = file_at + p + 1
                if in_file and index >= 1 and index <= #bytes then
                    parts[#parts + 1] = bytes:sub(index, index)
                else
                    parts[#parts + 1] = "\0"
                end
            end
            return { start = start, length = length, bytes = table.concat(parts) }
        end
    end
    return nil
end

-- HMAC-SHA256 over the segment, domain-separated from every other HMAC in the
-- module ("OXTEXT"), so a digest of some other message can never pass as this one.
M.TEXT_SEAL_LABEL = "OXTEXT"

function M.text_digest(bytes, secret)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    local segment = M.exec_segment(bytes)
    if not segment then return nil end
    return sha256.hmac_sha256(secret, M.TEXT_SEAL_LABEL .. segment.bytes)
end

-- One seal keystream, domain-separated: 0x4f585458 ("OXTX") masks the text
-- digest, 0x4f585244 ("OXRD") the data digest. Same construction as
-- ox_seal_mask()/ox_seal_mask2() in ox.c, so the two links differ only inside
-- .rodata.
seal_mask_bytes = function(secret, domain)
    local function text_mix(x)
        x = bit.bxor(x, bit.rshift(x, 15)) % 4294967296
        x = mul32(x, 0x2545f491)
        return bit.bxor(x, bit.rshift(x, 13)) % 4294967296
    end
    local a = 2166136261
    for i = 1, #secret do a = mul32(bit.bxor(a, secret:byte(i)), 16777619) end
    local seed = text_mix(bit.bxor(a, domain))
    local out = {}
    for i = 1, 32 do
        local step = text_mix((seed + mul32(0x9e3779b9, i - 1)) % 4294967296)
        out[i] = string.char(bit.band(bit.rshift(step, 24), 0xff))
    end
    return table.concat(out)
end
M.DATA_SEAL_LABEL = "OXDATA"
M.DATA_SEAL_DOMAIN = 0x4f585244   -- "OXRD"

-- The non-executable PT_LOAD segments as file ranges, in program-header
-- order: .rodata plus .data/.got live there. They are hashed from the FILE,
-- not from memory -- the loader rewrites pointers in them (relocations, lazy
-- binding), so memory bytes legitimately differ from the linked file, while
-- the file bytes are exactly what the builder linked.
function M.data_segments(bytes)
    if type(bytes) ~= "string" or #bytes < 64 then return nil end
    if bytes:sub(1, 4) == "\207\250\237\254" then
        local ncmds = u32(bytes, 17)
        local at = 33
        local out = {}
        for _ = 1, ncmds do
            if at + 7 > #bytes then return nil end
            local cmd = u32(bytes, at)
            local cmdsize = u32(bytes, at + 4)
            if cmdsize < 8 then return nil end
            if cmd == 0x19 and cmdsize >= 72 then
                local segname = bytes:sub(at + 8, at + 23)
                local filesize = u64(bytes, at + 48)
                local is_text = segname:sub(1, 6) == "__TEXT" and segname:byte(7) == 0
                local is_linkedit = segname:sub(1, 10) == "__LINKEDIT"
                    and segname:byte(11) == 0
                if filesize > 0 and not is_text and not is_linkedit then
                    out[#out + 1] = { offset = u64(bytes, at + 40), size = filesize }
                end
            end
            at = at + cmdsize
        end
        return out
    end
    if bytes:sub(1, 2) == "MZ" then
        -- PE twin: every section without IMAGE_SCN_MEM_EXECUTE that carries
        -- file bytes, in section-table order (ox_data_seal_check walks the
        -- same list). Raw ranges, as on ELF: the loader's relocations never
        -- touch the file.
        local secs = pe_sections(bytes)
        if not secs then return nil end
        local out = {}
        for _, sec in ipairs(secs) do
            if sec.rawsize > 0 and bit.band(sec.chars, PE_MEM_EXECUTE) == 0 then
                out[#out + 1] = { offset = sec.rawoff, size = sec.rawsize }
            end
        end
        return out
    end
    if bytes:sub(1, 4) ~= "\127ELF" or bytes:byte(5) ~= 2 then return nil end   -- ELF64 only
    local phoff = u64(bytes, 0x21)
    local phentsize = u16(bytes, 0x37)
    local phnum = u16(bytes, 0x39)
    if phentsize ~= 56 or phnum == 0 then return nil end
    local out = {}
    for i = 0, phnum - 1 do
        local at = phoff + i * phentsize + 1
        if at + 55 > #bytes then return nil end
        if u32(bytes, at) == M.PT_LOAD and bit.band(u32(bytes, at + 4), M.PF_X) == 0 then
            out[#out + 1] = { offset = u64(bytes, at + 8), size = u64(bytes, at + 32) }
        end
    end
    return out
end

-- File ranges inside the data segments that a linker stamps per link: the
-- export directory's TimeDateStamp, each PE debug-directory entry's
-- TimeDateStamp, and the GUID of an RSDS (CodeView) record. MSVC /Brepro
-- zeroes all of them; GNU ld stamps the link time (and derives the GUID
-- from it), so two links seconds apart hash differently and the seal
-- would reject its own module. Zeroed on both sides -- here and in
-- ox_data_seal_check -- like the Mach-O UUID blanking.
-- 0-based { offset, size } file ranges; empty for non-PE input or no
-- export/debug directory.
function M.pe_data_zero_ranges(bytes)
    local secs = pe_sections(bytes)
    if not secs then return {} end
    local pe = u32(bytes, 0x3D)
    local opt = pe + 25                       -- 1-based optional header
    local magic = u16(bytes, opt)
    local dd_off, nrva_off
    if magic == 0x20B then dd_off, nrva_off = opt + 112, opt + 108      -- PE32+
    elseif magic == 0x10B then dd_off, nrva_off = opt + 96, opt + 92    -- PE32
    else return {} end
    local function rva_to_off(rva)
        for _, sec in ipairs(secs) do
            if rva >= sec.vaddr and rva < sec.vaddr + sec.rawsize then
                return sec.rawoff + (rva - sec.vaddr)   -- 0-based file offset
            end
        end
        return nil
    end
    local out = {}
    local nrva = u32(bytes, nrva_off)
    -- Export directory TimeDateStamp (+4): GNU ld stamps the link time
    -- there, inside .edata; MSVC /Brepro zeroes it. Blanked like the
    -- debug stamps below. (Import descriptors carry 0 unless bound.)
    if nrva > 0 then
        local exp_rva = u32(bytes, dd_off)
        local eoff = exp_rva ~= 0 and rva_to_off(exp_rva) or nil
        if eoff and eoff + 8 <= #bytes then
            out[#out + 1] = { offset = eoff + 4, size = 4 }
        end
    end
    -- Debug directory: entry TimeDateStamps and RSDS GUIDs.
    if nrva > 6 then
        local dbg_rva, dbg_size = u32(bytes, dd_off + 48), u32(bytes, dd_off + 52)
        local base = (dbg_rva ~= 0 and dbg_size >= 28) and rva_to_off(dbg_rva) or nil
        if base then
            for i = 0, math.floor(dbg_size / 28) - 1 do
                local at = base + i * 28 + 1          -- 1-based entry position
                if at + 27 > #bytes then break end
                out[#out + 1] = { offset = at + 3, size = 4 }
                local typ = u32(bytes, at + 12)
                local size = u32(bytes, at + 16)
                local raw = u32(bytes, at + 24)
                if typ == 2 and size >= 24 and raw + 4 <= #bytes
                    and bytes:sub(raw + 1, raw + 4) == "RSDS" then
                    out[#out + 1] = { offset = raw + 4, size = 16 }   -- CodeView GUID
                end
            end
        end
    end
    return out
end

-- HMAC over the label and every non-executable segment's file bytes, with
-- the 32-byte seal slots themselves zeroed: both digests sit inside .rodata,
-- so hashing them verbatim could never satisfy the second link (there they
-- hold the masked digests). Zeroing makes both links hash the same thing.
-- `slots` is a list of 0-based file offsets, 32 bytes each.
function M.data_digest(bytes, secret, slots, extra_zero)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    local segments = M.data_segments(bytes)
    if not segments then return nil end
    local parts = { M.DATA_SEAL_LABEL }
    for _, seg in ipairs(segments) do
        local size = seg.size
        parts[#parts + 1] = string.char(size % 256, math.floor(size / 256) % 256,
            math.floor(size / 65536) % 256, math.floor(size / 16777216) % 256,
            math.floor(size / 4294967296) % 256, math.floor(size / 1099511627776) % 256,
            math.floor(size / 281474976710656) % 256, math.floor(size / 72057594037927936) % 256)
        local chunk = bytes:sub(seg.offset + 1, seg.offset + size)
        local function zero_range(off0, len)
            local rel = off0 - seg.offset   -- 0-based inside the chunk
            if rel >= 0 and rel < size then
                local upto = math.min(rel + len, size)
                chunk = chunk:sub(1, rel) .. string.rep("\0", upto - rel) .. chunk:sub(upto + 1)
            end
        end
        for _, slot_off in ipairs(slots or {}) do zero_range(slot_off, 32) end
        for _, r in ipairs(extra_zero or {}) do zero_range(r.offset, r.size) end
        parts[#parts + 1] = chunk
    end
    return sha256.hmac_sha256(secret, table.concat(parts))
end

-- Where the two seal slots sit in a first-pass file: with zero digests in the
-- header, each slot holds its mask keystream itself, so both can be found by
-- content -- the builder links stripped (-s), so there is no symtab to ask.
-- Layout does not move between the two links (same sizes, same order), so the
-- offsets found here are the offsets in the sealed file too.
function M.data_slot_offsets(bytes, secret)
    local segments = M.data_segments(bytes)
    if not segments then return nil end
    local function find_one(domain)
        local mask = seal_mask_bytes(secret, domain)
        local found, at = nil, 1
        while true do
            local hit = bytes:find(mask, at, true)
            if not hit then break end
            local off = hit - 1
            for _, seg in ipairs(segments) do
                if off >= seg.offset and off + 32 <= seg.offset + seg.size then
                    if found then return nil end
                    found = off
                end
            end
            at = hit + 1
        end
        return found
    end
    local text_slot = find_one(0x4f585458)
    local data_slot = find_one(M.DATA_SEAL_DOMAIN)
    if not text_slot or not data_slot then return nil end
    return { text_slot, data_slot }
end

-- --native-sealed: the digest of the executable segment goes into
-- native/ox_text.h, and the module checks it before it trusts its own code. The
-- builder links twice: the header carries a hash of the *first* link, so the
-- second link has to produce the same .text, and the builder warns when it does
-- not (a different digest would mean the seal is a lie).
function M.text_header(bytes, secret, mac, mac2)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    local digest = mac or M.text_digest(bytes, secret)
    if not digest then error("not an ELF64/Mach-O 64/PE shared object, or no executable segment") end
    -- Masked with a keystream from the same secret, so .rodata carries no plain
    -- digest to compare against -- and so the two links the builder runs differ
    -- in data only, which is what keeps both digests valid.
    local function masked_lines(value, domain)
        local mask = seal_mask_bytes(secret, domain)
        local lines, line = {}, {}
        for i = 1, 32 do
            line[#line + 1] = string.format("0x%02x,", bit.bxor(value:byte(i), mask:byte(i)) % 256)
            if #line == 8 then
                lines[#lines + 1] = "    " .. table.concat(line, " ")
                line = {}
            end
        end
        if #line > 0 then lines[#lines + 1] = "    " .. table.concat(line, " ") end
        return lines
    end
    local parts = {
        "/* Generated by lua-protect --native-sealed -- do not commit.",
        " *",
        " * HMACs of this module taken from the file the build produced: the",
        " * executable segment (checked from memory) and the non-executable",
        " * segments .rodata/.data (checked from the file itself, zeroes over",
        " * the slots below). ox_guard() recomputes them before the first",
        " * answer, so a byte patched on disk before the process started no",
        " * longer passes: the runtime baseline alone can only see changes",
        " * made after load. */",
        "#ifndef OX_TEXT_H",
        "#define OX_TEXT_H",
        "",
        "#define OX_TEXT_SEAL 1",
        "",
        -- On Apple, a plain `static const` with no relocations lands in
        -- __TEXT,__const. The text seal covers __TEXT verbatim (only the
        -- LC_UUID is blanked), so slots there change with every link and the
        -- seal can never match. __DATA_CONST is hashed by the data seal with
        -- the slots zeroed -- where ELF keeps .rodata and PE keeps .rdata.
        "#if defined(__APPLE__)",
        "__attribute__((section(\"__DATA_CONST,__const\")))",
        "#endif",
        "static const unsigned char OX_TEXT_SEAL_MAC[32] = {",
    }
    for _, line in ipairs(masked_lines(digest, 0x4f585458)) do parts[#parts + 1] = line end
    parts[#parts + 1] = "};"
    if mac2 then
        parts[#parts + 1] = ""
        parts[#parts + 1] = "#define OX_SEAL_DATA 1"
        parts[#parts + 1] = ""
        parts[#parts + 1] = "#if defined(__APPLE__)"
        parts[#parts + 1] = "__attribute__((section(\"__DATA_CONST,__const\")))"
        parts[#parts + 1] = "#endif"
        parts[#parts + 1] = "static const unsigned char OX_SEAL_MAC2[32] = {"
        for _, line in ipairs(masked_lines(mac2, M.DATA_SEAL_DOMAIN)) do parts[#parts + 1] = line end
        parts[#parts + 1] = "};"
    end
    parts[#parts + 1] = ""
    parts[#parts + 1] = "#endif"
    parts[#parts + 1] = ""
    return table.concat(parts, "\n")
end

-- What a byte scan of a stock module finds, and what --native-constants removes:
-- "expand 32-byte k" (as text and as four big-endian words), the first eight
-- words of SHA-256's K, and its IV run. Used by the builder to prove the module
-- it is about to ship is the masked one instead of trusting the flag.
local function le_words(list)
    local out = {}
    for i = 1, #list do
        local word = list[i]
        out[i] = string.char(word % 256, math.floor(word / 256) % 256,
            math.floor(word / 65536) % 256, math.floor(word / 16777216) % 256)
    end
    return table.concat(out)
end

local function be_words(list)
    local out = {}
    for i = 1, #list do
        local word = list[i]
        out[i] = string.char(math.floor(word / 16777216) % 256, math.floor(word / 65536) % 256,
            math.floor(word / 256) % 256, word % 256)
    end
    return table.concat(out)
end

function M.consts_found(bytes)
    if type(bytes) ~= "string" then return {} end
    local needles = {
        { "cha-cha sigma text", "expand 32-byte k" },
        { "cha-cha sigma words", le_words(M.CHA_SIGMA) },
        { "cha-cha sigma words, big-endian", be_words(M.CHA_SIGMA) },
        { "sha-256 K", le_words({ M.SHA_K[1], M.SHA_K[2], M.SHA_K[3], M.SHA_K[4],
                                  M.SHA_K[5], M.SHA_K[6], M.SHA_K[7], M.SHA_K[8] }) },
        { "sha-256 IV", le_words(M.SHA_IV) },
    }
    local found = {}
    for i = 1, #needles do
        if bytes:find(needles[i][2], 1, true) then found[#found + 1] = needles[i][1] end
    end
    return found
end

-- The Lua mirror of ox_secret_init(): rebuild the key out of a header produced
-- above. The C side is the one that ships; this exists so a test can prove the
-- generator and the module agree instead of trusting that they do.
function M.header_secret(header)
    local rot = tonumber(header:match("#define OX_S_ROT%s+(%d+)"))
    local mul = tonumber(header:match("#define OX_S_MUL%s+(%d+)"))
    assert(rot and mul, "header has no reconstruction constants")
    local function parse(name)
        local body = header:match("static unsigned char " .. name .. "%[32%] = {(.-)};")
        assert(body, "header has no " .. name)
        local out = {}
        for byte in body:gmatch("0x(%x%x)") do out[#out + 1] = tonumber(byte, 16) end
        assert(#out == 32, name .. " is not 32 bytes")
        return out
    end
    local a, b, c = parse("OX_S_A"), parse("OX_S_B"), parse("OX_S_C")
    local bytes = {}
    for i = 0, 31 do
        local j = (i * mul + 7) % 32
        local k = (i * 11 + 13) % 32
        local value = bit.band(bit.bxor(a[i + 1], b[j + 1]), 0xff)
        value = rol8((value + c[k + 1]) % 256, rot)
        bytes[#bytes + 1] = string.char(value)
    end
    return table.concat(bytes)
end

-- A fresh 32-byte secret for --native-secret auto: every build gets its own
-- module, so a leaked module opens one artifact instead of all of them.
function M.random_secret()
    local secret = chacha.random_bytes(M.SECRET_LEN)
    assert(secret and #secret == M.SECRET_LEN, "cannot read randomness for the secret")
    return secret
end

-- --------------------------------------------------------------- licenses --
-- Token layout (native/ox.c reads the same bytes):
--   0..2 "LP1" | 3 flags (bit0 = pinned to a machine) | 4..7 expiry (LE)
--   8..15 build tag | 16..31 machine id | 32..63 HMAC-SHA256(signing key, 0..31)

local function le32_bytes(value)
    value = value % 4294967296
    return string.char(value % 256, math.floor(value / 256) % 256,
        math.floor(value / 65536) % 256, math.floor(value / 16777216) % 256)
end

local function le32_to_int(text, offset)
    local a, b, c, d = text:byte(offset, offset + 3)
    return a + b * 256 + c * 65536 + d * 16777216
end

local function signing_key(secret)
    return sha256.sha256(secret .. "LP1-license")
end

--- Ticket that only a successful ox_check() can produce and that ox_open()
--- mixes into the payload key. Mirrors token_ticket() in native/ox.c: an HMAC
--- over "OXTK" + token under a key derived from the module secret, so it cannot
--- be computed from the artifact (unlike the token signature, which travels in
--- the clear inside the token itself).
---@param secret string 32 bytes
---@param token string 64 bytes
---@return integer ticket in [1, 2^32-1]
function M.ticket(secret, token)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    assert(#token == M.TOKEN_LEN, "token must be 64 bytes")
    local t = le32_to_int(sha256.hmac_sha256(signing_key(secret), "OXTK" .. token), 1)
    if t == 0 then t = 1 end
    return t
end

--- Base of the per-prototype key schedule: an HMAC of the salt under a key
--- derived from the module secret. Mirrors step_base_from() in native/ox.c; it
--- never leaves the module at run time, so a build that does not call ox_step()
--- cannot decode its own prototypes.
---@param secret string 32 bytes
---@param salt string 16 bytes
---@return integer in [1, 2^32-1]
function M.step_base(secret, salt)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    assert(#salt == M.SALT_LEN, "salt must be 16 bytes")
    local base = le32_to_int(sha256.hmac_sha256(signing_key(secret), "OXSTEP" .. salt), 1)
    if base == 0 then base = 1 end
    return base
end

local function as_uint32(x)
    return x >= 0 and x or x + 4294967296
end

--- Key for prototype `index`. Mirrors step_mix() in native/ox.c bit for bit
--- (tests/native.lua compares the two on random inputs).
---@param key integer step base in [1, 2^32-1]
---@param index integer prototype id (1-based)
---@return integer in [1, MOD-1]
function M.step(key, index)
    local x = bit.bxor(key, bit.tobit(index * 0x9E3779B1))
    x = bit.bxor(x, bit.rshift(x, 16))
    x = bit.tobit(x + bit.bxor(bit.lshift(index, 7), 0x5BD1E995))
    x = bit.bxor(x, bit.lshift(x, 13))
    x = bit.bxor(x, bit.rshift(x, 17))
    x = bit.tobit(x + key)
    x = bit.bxor(x, bit.rshift(x, 15))
    local v = as_uint32(x) % M.MOD
    if v == 0 then v = 1 end
    return v
end

--- 8-byte tag that ties a token to one product line (not to one build).
---@param label string|nil
---@return string
function M.tag_for(label)
    return sha256.sha256("tag:" .. tostring(label or "default")):sub(1, M.TAG_LEN)
end

---@param secret string 32 bytes
---@param options table { days|expires, hwid = 16 raw bytes, tag = label }
---@return string token 64 bytes
function M.issue(secret, options)
    options = options or {}
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    local expiry = options.expires
    if not expiry and options.days then
        expiry = os.time() + math.floor(options.days * 86400)
    end
    expiry = math.floor(expiry or 0)
    local hwid = options.hwid
    if hwid then assert(#hwid == 16, "hwid must be 16 bytes") end
    local body = "LP1" .. string.char(hwid and 1 or 0) .. le32_bytes(expiry) ..
        M.tag_for(options.tag) .. (hwid or string.rep("\0", 16))
    assert(#body == 32, "token body must be 32 bytes")
    return body .. sha256.hmac_sha256(signing_key(secret), body)
end

---@return table|nil layout, string|nil error
function M.inspect(token)
    if type(token) ~= "string" or #token ~= M.TOKEN_LEN then
        return nil, "token must be exactly 64 bytes"
    end
    if token:sub(1, 3) ~= "LP1" then return nil, "not an LP1 token" end
    return {
        pinned = token:byte(4) % 2 == 1,
        expiry = le32_to_int(token, 5),
        tag = token:sub(9, 16),
        hwid = token:sub(17, 32),
        signature = token:sub(33, 64),
    }
end

--- Everything a token can be checked against without knowing the machine it
--- will run on: signature, product tag and expiry. The builder uses this, since
--- it builds tokens for *other* people's machines; the module does the full
--- check, including the machine binding, at run time.
---@return boolean ok, string|nil reason, table|nil layout
function M.verify_token(secret, token, tag_label, now)
    local layout, err = M.inspect(token)
    if not layout then return false, err end
    if layout.signature ~= sha256.hmac_sha256(signing_key(secret), token:sub(1, 32)) then
        return false, "signature mismatch (token from another secret?)"
    end
    if layout.tag ~= M.tag_for(tag_label) then
        return false, "token was issued for another tag"
    end
    now = now or os.time()
    if layout.expiry ~= 0 and now > layout.expiry then return false, "token expired" end
    return true, nil, layout
end

--- Lua mirror of license_valid() in native/ox.c; used by the tests and by
--- `inspect` to show the verdict for this machine.
---@return boolean ok, string|nil reason
function M.verify(secret, token, tag_label, hwid, now)
    local ok, reason, layout = M.verify_token(secret, token, tag_label, now)
    if not ok then return false, reason end
    if layout.pinned then
        hwid = hwid or M.machine_hwid()
        if not hwid or hwid ~= layout.hwid then return false, "token is pinned to another machine" end
    end
    return true
end

--- --------------------------------------------------------------- activation
--- Online activation (opt-in, `--activate-url`). One contract, three users:
--- the artifact (asks), the vendor's server (answers) and the tests (both).
---
--- Request, one ASCII line:
---   LPACT1 hwid=<32 hex> fp=<16 hex> nonce=<16 hex> tag=<16 hex> now=<unix>
--- Reply, one ASCII line:
---   LPACT1 lease=<152 hex>          (76 bytes, see native/ox.c "activation")
---
--- The lease MAC key is derived from the module secret and the build tag, so
--- only the holder of the secret can mint one, and only for that product.
M.LEASE_LEN = 76
-- The lease plus the Ed25519ph signature over it. Builds with an issuer
-- public key compiled in accept only this form.
M.SIGNED_LEASE_LEN = M.LEASE_LEN + 64
M.ACTIVATION_PREFIX = "LPACT1"

--- MAC key for leases, byte-identical to activation_key() in native/ox.c.
---@param secret string 32 bytes
---@param tag string 8 bytes
---@return string 32 bytes
function M.activation_key(secret, tag)
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    assert(#tag == 8, "tag must be 8 bytes")
    return sha256.sha256(secret .. "LP1-activate" .. tag)
end

--- Mint a lease. Mirrors what the vendor's server does; `tools/activate.lua`
--- exposes it on the command line.
---@param secret string 32 bytes
---@param options table { tag, fingerprint, hwid, nonce, not_before, expires }
---@return string 76 bytes
function M.issue_lease(secret, options)
    options = options or {}
    assert(#secret == M.SECRET_LEN, "secret must be 32 bytes")
    local tag = options.tag
    local fp = options.fingerprint
    local hwid = options.hwid or M.machine_hwid()
    local nonce = options.nonce
    assert(type(tag) == "string" and #tag == 8, "lease needs an 8-byte tag")
    assert(type(fp) == "string" and #fp == 8, "lease needs an 8-byte fingerprint")
    assert(type(hwid) == "string" and #hwid == 16, "lease needs a 16-byte machine id")
    assert(type(nonce) == "string" and #nonce == 8, "lease needs an 8-byte nonce")
    local expires = tonumber(options.expires) or 0
    local not_before = tonumber(options.not_before) or 0
    local body = "LA1" .. "\0" .. le32_bytes(expires) .. le32_bytes(not_before) .. fp .. hwid .. nonce
    assert(#body == 44, "lease body must be 44 bytes")
    local lease = body .. sha256.hmac_sha256(M.activation_key(secret, tag), body)
    if options.signer then
        -- A build that carries an issuer public key refuses a lease without a
        -- signature, so minting one is this function's job when a signer is
        -- configured: the caller that forgets gets 76 bytes the artifact will
        -- reject, and that failure is silent until activation is tried.
        lease = M.sign_lease(options.signer, lease)
    end
    return lease
end

--- An unsealed 32-byte Ed25519 seed. The file is the key: it must never ship.
---@param path string
---@return string|nil seed, string|nil reason
function M.read_signer(path)
    local file = io.open(path, "rb")
    if not file then return nil, "cannot read " .. tostring(path) end
    local data = file:read("*a")
    file:close()
    data = data:gsub("%s+$", "")
    if #data == 64 and data:match("^%x+$") then data = M.unhex(data) end
    if #data ~= 32 then
        return nil, "signer key must be 32 bytes (or 64 hex digits), got " .. #data
    end
    return data
end

--- Write a fresh signer seed, 32 random bytes as hex, mode 0600 where the
--- platform has modes.
---@param path string
---@return string|nil seed, string|nil reason
function M.write_signer(path)
    local seed = assert(chacha.random_bytes(32), "cannot read randomness")
    local file, err = io.open(path, "wb")
    if not file then return nil, err end
    file:write(M.hex(seed) .. "\n")
    file:close()
    os.execute("chmod 600 '" .. path .. "' 2>/dev/null")
    return seed
end

--- The public half a build has to carry to demand signatures.
---@param seed string 32 bytes
---@return string 32 bytes
function M.signer_public(seed)
    if type(seed) ~= "string" or #seed ~= 32 then error("signer seed must be 32 bytes", 2) end
    return require("tools.ed25519").public_key(seed)
end

--- Append the 64-byte Ed25519ph signature over the 76-byte lease.
---@param seed string 32 bytes
---@param lease string 76 bytes
---@return string 140 bytes
function M.sign_lease(seed, lease)
    assert(#lease == M.LEASE_LEN, "lease must be 76 bytes")
    local ed = require("tools.ed25519")
    return lease .. ed.sign(seed, lease)
end

---@param lease string 76 bytes
---@return table|nil layout, string|nil reason
function M.inspect_lease(lease)
    if type(lease) ~= "string" or (#lease ~= M.LEASE_LEN and #lease ~= M.SIGNED_LEASE_LEN) then
        return nil, "lease must be 76 or 140 bytes, got " .. tostring(type(lease) == "string" and #lease or type(lease))
    end
    if lease:sub(1, 3) ~= "LA1" then return nil, "bad lease magic" end
    return {
        flags = lease:byte(4),
        expiry = le32_to_int(lease, 5),
        not_before = le32_to_int(lease, 9),
        fingerprint = lease:sub(13, 20),
        hwid = lease:sub(21, 36),
        nonce = lease:sub(37, 44),
        mac = lease:sub(45, 76),
        signature = #lease == M.SIGNED_LEASE_LEN and lease:sub(77, 140) or nil,
    }
end

--- Lua mirror of lease_verify() in native/ox.c; used by tests and `verify`.
---@return boolean ok, string|nil reason, table|nil layout
function M.verify_lease(secret, lease, options)
    options = options or {}
    local layout, err = M.inspect_lease(lease)
    if not layout then return false, err end
    if options.signer_public then
        if not layout.signature then return false, "lease carries no signature" end
        local ed = require("tools.ed25519")
        if not ed.verify(options.signer_public, lease:sub(1, M.LEASE_LEN), layout.signature) then
            return false, "lease signature mismatch"
        end
    end
    local tag = options.tag
    local mac = sha256.hmac_sha256(M.activation_key(secret, tag), lease:sub(1, 44))
    if mac ~= layout.mac then return false, "lease signature mismatch" end
    if options.fingerprint and layout.fingerprint ~= options.fingerprint then
        return false, "lease was issued for another build"
    end
    if options.hwid and layout.hwid ~= options.hwid then
        return false, "lease was issued for another machine"
    end
    if options.nonce and layout.nonce ~= options.nonce then
        return false, "lease was issued for another nonce"
    end
    local now = options.now or os.time()
    if layout.not_before ~= 0 and now < layout.not_before then return false, "lease is not valid yet" end
    local limit = layout.expiry
    if limit ~= 0 and options.grace then limit = limit + options.grace end
    if limit ~= 0 and now > limit then return false, "lease expired" end
    return true, nil, layout
end

--- The request line an artifact sends.
function M.activation_request(options)
    local parts = {
        M.ACTIVATION_PREFIX,
        "hwid=" .. M.hex(options.hwid),
        "fp=" .. M.hex(options.fingerprint),
        "nonce=" .. M.hex(options.nonce),
        "tag=" .. M.hex(options.tag),
        "now=" .. tostring(math.floor(options.now or os.time())),
    }
    return table.concat(parts, " ")
end

--- Parse a request line (server side).
---@return table|nil fields, string|nil reason
function M.parse_activation_request(text)
    if type(text) ~= "string" then return nil, "request must be a string" end
    local fields = {}
    local prefix, rest = text:match("^(%S+)%s+(.*)$")
    if prefix ~= M.ACTIVATION_PREFIX then return nil, "bad request prefix" end
    for key, value in rest:gmatch("(%a+)=(%S+)") do fields[key] = value end
    local function bytes(name, len)
        local value = fields[name]
        if not value or #value ~= len * 2 or not value:match("^%x+$") then return nil end
        return M.unhex(value)
    end
    local now = tonumber(fields.now)
    if not now then return nil, "request has no clock" end
    local request = {
        hwid = bytes("hwid", 16),
        fingerprint = bytes("fp", 8),
        nonce = bytes("nonce", 8),
        tag = bytes("tag", 8),
        now = math.floor(now),
    }
    if not (request.hwid and request.fingerprint and request.nonce and request.tag) then
        return nil, "request fields are malformed"
    end
    return request
end

--- Build a reply line from a lease.
function M.activation_reply(lease)
    return M.ACTIVATION_PREFIX .. " lease=" .. M.hex(lease)
end

--- Parse a reply line (artifact side).
---@return string|nil lease, string|nil reason
function M.parse_activation_reply(text)
    if type(text) ~= "string" then return nil, "reply must be a string" end
    local prefix, hex = text:match("^(%S+)%s+lease=(%S+)%s*$")
    if prefix ~= M.ACTIVATION_PREFIX then return nil, "bad reply prefix" end
    if (#hex ~= M.LEASE_LEN * 2 and #hex ~= M.SIGNED_LEASE_LEN * 2)
        or not hex:match("^%x+$") then
        return nil, "reply lease is malformed"
    end
    return M.unhex(hex)
end

--- Fingerprint that ties a lease to one artifact: first 8 bytes of the sha256
--- of the build salt (the salt is public; this is binding, not a secret).
function M.build_fingerprint(salt)
    return sha256.sha256(salt):sub(1, 8)
end

--- Machine id of this box, computed exactly like machine_id() in native/ox.c
--- for the current platform (Windows uses the module instead).
-- OSX host UUID, probed once per process. Mirrors machine_id() in native/ox.c:
-- the same gethostuuid source, the same bytes, so a licence token built here and
-- the module's own check can never drift apart on the same machine. (The old
-- path parsed `ioreg`'s IOPlatformUUID -- a second, unsynchronized source that
-- disagrees with the module whenever one of the two cannot answer.) The arity
-- is picked by the Darwin release: macOS 14 (Darwin 23) gave gethostuuid a
-- second out-parameter, and calling the other form corrupts the stack. The
-- uname struct name is deliberately not `utsname`: a host program may have its
-- own layout for the same tag and the FFI takes the last declaration it sees.
local macos_hostuuid -- nil = not probed; false = unavailable; string = material
local function macos_host_uuid()
    if macos_hostuuid ~= nil then return macos_hostuuid or nil end
    local ffi_ok, ffi = pcall(require, "ffi")
    if not ffi_ok or ffi.os ~= "OSX" then
        macos_hostuuid = false
        return nil
    end
    local ok, material = pcall(function()
        ffi.cdef("struct lp_utsname { char sysname[256]; char nodename[256]; char release[256]; char version[256]; char machine[256]; };")
        ffi.cdef("int uname(struct lp_utsname *);")
        local uts = ffi.new("struct lp_utsname")
        if ffi.C.uname(uts) ~= 0 then return nil end
        local darwin = tonumber((ffi.string(uts.release) or ""):match("^(%d+)")) or 0
        local uuid = ffi.new("uint8_t[16]")
        if darwin >= 23 then
            -- gethostuuid() fails with EFAULT when the timespec pointer is not
            -- valid memory (NULL), so hand it a zeroed one: zeroed fields mean
            -- "wait indefinitely", complete on any booted machine.
            ffi.cdef("struct lp_timespec { int64_t tv_sec; int64_t tv_nsec; };")
            ffi.cdef("int gethostuuid(unsigned char *id, const struct lp_timespec *waitp);")
            local wait = ffi.new("struct lp_timespec")
            if ffi.C.gethostuuid(uuid, wait) ~= 0 then return nil end
        else
            ffi.cdef("int gethostuuid(unsigned char *id);")
            if ffi.C.gethostuuid(uuid) ~= 0 then return nil end
        end
        return ffi.string(uuid, 16)
    end)
    macos_hostuuid = (ok and material) or false
    return macos_hostuuid or nil
end

function M.machine_hwid()
    local material
    local ffi_ok, ffi = pcall(require, "ffi")
    if ffi_ok and ffi.os == "OSX" then
        material = macos_host_uuid()
    end
    for _, path in ipairs({ "/etc/machine-id", "/var/lib/dbus/machine-id" }) do
        if material then break end
        local file = io.open(path, "rb")
        if file then material = file:read("*a"); file:close(); break end
    end
    if not material then
        local pipe = io.popen("hostname 2>/dev/null")
        if pipe then material = (pipe:read("*a") or ""):gsub("%s+$", ""); pipe:close() end
    end
    if not material or material == "" then return nil end
    return sha256.sha256(material):sub(1, 16)
end

function M.new_salt()
    local salt = chacha.random_bytes(M.SALT_LEN)
    assert(salt and #salt == M.SALT_LEN, "cannot read randomness for the salt")
    return salt
end

function M.hex(bytes)
    return (bytes:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

function M.unhex(text)
    return (text:gsub("%x%x", function(h) return string.char(tonumber(h, 16)) end))
end

local function flag(argv, name, default)
    for i = 1, #argv do
        if argv[i] == name and argv[i + 1] then return argv[i + 1] end
    end
    return default
end

local function has_flag(argv, name)
    for i = 1, #argv do if argv[i] == name then return true end end
    return false
end

local function main(argv)
    local command = argv[1]
    if command == "gen" then
        local path = argv[2] or "native/secret.key"
        -- Rotating the secret silently invalidates every module and artifact
        -- built with the old one, so overwriting an existing key has to be an
        -- explicit decision:
        --     luajit tools/native.lua gen native/secret.key --force
        local exists = io.open(path, "rb")
        if exists then
            exists:close()
            if not has_flag(argv, "--force") then
                io.stderr:write("native: " .. path .. " already exists; pass --force to rotate it\n")
                io.stderr:write("native: rotating the secret invalidates every module and artifact built with the old one\n")
                os.exit(1)
            end
        end
        local secret, err = M.write_secret(path)
        if not secret then io.stderr:write(tostring(err) .. "\n"); os.exit(1) end
        io.stderr:write(string.format("native: wrote %s (%d bytes)\n", path, #secret))
        return
    elseif command == "header" then
        local key_path, out_path = argv[2], argv[3]
        if not key_path or not out_path then
            io.stderr:write("usage: luajit tools/native.lua header <key> <out.h>\n"); os.exit(2)
        end
        local secret, err = M.read_secret(key_path)
        if not secret then io.stderr:write(tostring(err) .. "\n"); os.exit(1) end
        local file = assert(io.open(out_path, "wb"))
        file:write(M.header(secret))
        file:close()
        return
    elseif command == "kdf" then
        local key_path, salt_hex = argv[2], argv[3]
        if not key_path or not salt_hex then
            io.stderr:write("usage: luajit tools/native.lua kdf <key> <salt-hex>\n"); os.exit(2)
        end
        local secret, err = M.read_secret(key_path)
        if not secret then io.stderr:write(tostring(err) .. "\n"); os.exit(1) end
        local salt = salt_hex:gsub("%s", ""):gsub("..", function(pair)
            return string.char(tonumber(pair, 16))
        end)
        print(M.kdf(secret, salt))
        return
    end
    if command == "issue" then
        local key_path = flag(argv, "--key", "native/secret.key")
        local tag = flag(argv, "--tag", "default")
        local secret, err = M.read_secret(key_path)
        if not secret then io.stderr:write(tostring(err) .. "\n"); os.exit(1) end
        local hwid_hex = flag(argv, "--hwid", nil)
        local hwid
        if hwid_hex == "auto" then
            hwid = M.machine_hwid()
            if not hwid then io.stderr:write("cannot read this machine id; pass --hwid HEX\n"); os.exit(1) end
        elseif hwid_hex then
            hwid = sha256.unhex(hwid_hex)
            if #hwid ~= 16 then io.stderr:write("--hwid must be 32 hex characters\n"); os.exit(2) end
        end
        local days = tonumber(flag(argv, "--days", nil))
        local expires = tonumber(flag(argv, "--expires", nil))
        if not days and not expires then
            io.stderr:write("pass --days N or --expires UNIX_TIME (0 for a token that never expires)\n")
            os.exit(2)
        end
        local token = M.issue(secret, { days = days, expires = expires, hwid = hwid, tag = tag })
        local hex = sha256.hex(token)
        local out = flag(argv, "--out", nil)
        if out then
            local file = assert(io.open(out, "wb"))
            file:write(hex, "\n")
            file:close()
            io.stderr:write("native: wrote " .. out .. "\n")
        else
            print(hex)
        end
        local ok, reason = M.verify(secret, token, tag, hwid)
        if not ok then io.stderr:write("native: warning: " .. tostring(reason) .. "\n") end
        return
    elseif command == "inspect" then
        local key_path = flag(argv, "--key", "native/secret.key")
        local token_hex = argv[2] and not argv[2]:match("^%-%-") and argv[2] or flag(argv, "--token", nil)
        if not token_hex then io.stderr:write("usage: ... inspect <token-hex> [--tag LABEL]\n"); os.exit(2) end
        local secret, err = M.read_secret(key_path)
        if not secret then io.stderr:write(tostring(err) .. "\n"); os.exit(1) end
        local token = sha256.unhex(token_hex)
        local layout, layout_err = M.inspect(token)
        if not layout then io.stderr:write(tostring(layout_err) .. "\n"); os.exit(1) end
        print(string.format("pinned   %s", tostring(layout.pinned)))
        print(string.format("expires  %s%s", layout.expiry == 0 and "never" or os.date("!%Y-%m-%d %H:%M:%SZ", layout.expiry),
            layout.expiry ~= 0 and layout.expiry < os.time() and "  (EXPIRED)" or ""))
        print(string.format("tag      %s (label %s)", sha256.hex(layout.tag), tostring(flag(argv, "--tag", "default"))))
        print(string.format("hwid     %s", sha256.hex(layout.hwid)))
        local ok, reason = M.verify(secret, token, flag(argv, "--tag", "default"))
        print(string.format("verdict  %s", ok and "ok" or tostring(reason)))
        return
    elseif command == "names" then
        -- One build's export table, written down: the header ox.c compiles in
        -- (-DOX_HAS_NAMES) and, when asked for, the same map as a Lua file so a
        -- builder can pair an artifact with a module it did not compile itself
        -- (luaprotect --native-names-from reads the header directly).
        local out_path = flag(argv, "--out", "native/ox_names.h")
        local map_path = flag(argv, "--map", nil)
        local map = M.export_names()
        local file, err = io.open(out_path, "wb")
        if not file then io.stderr:write("native: cannot write " .. tostring(out_path) .. ": " .. tostring(err) .. "\n"); os.exit(1) end
        file:write(M.names_header(map))
        file:close()
        local nin = 0
        for _ in pairs(map) do nin = nin + 1 end
        io.stderr:write(string.format("native: wrote %s (%d exports)\n", out_path, nin))
        if map_path then
            local names = {}
            for name in pairs(map) do names[#names + 1] = name end
            table.sort(names)
            local mf, merr = io.open(map_path, "wb")
            if not mf then io.stderr:write("native: cannot write " .. tostring(map_path) .. ": " .. tostring(merr) .. "\n"); os.exit(1) end
            mf:write("-- Generated by lua-protect (tools/native.lua names): the export table\n")
            mf:write("-- of one module build. Not committed, not shared.\nreturn {\n")
            for _, name in ipairs(names) do
                mf:write(string.format("    [%q] = %q,\n", name, map[name]))
            end
            mf:write("}\n")
            mf:close()
            io.stderr:write("native: wrote " .. map_path .. "\n")
        end
        return
    elseif command == "literals" then
        -- --native-literals: the masked literal table ox.c compiles in. The site
        -- list comes from the C file, so the table cannot describe literals the
        -- module no longer uses (or miss one it does).
        local out_path = flag(argv, "--out", "native/ox_literals.inc")
        local src_path = flag(argv, "--src", "native/ox.c")
        local key_path = flag(argv, "--key", "native/secret.key")
        local secret, err = M.read_secret(key_path)
        if not secret then io.stderr:write(tostring(err) .. "\n"); os.exit(1) end
        local handle, open_err = io.open(src_path, "rb")
        if not handle then
            io.stderr:write("native: cannot read " .. src_path .. ": " .. tostring(open_err) .. "\n")
            os.exit(1)
        end
        local source = handle:read("*a")
        handle:close()
        local ok, sites, maxlen = pcall(M.parse_literal_sites, source)
        if not ok then io.stderr:write(tostring(sites) .. "\n"); os.exit(1) end
        local file, write_err = io.open(out_path, "wb")
        if not file then
            io.stderr:write("native: cannot write " .. out_path .. ": " .. tostring(write_err) .. "\n")
            os.exit(1)
        end
        file:write(M.literals_header(secret, sites, maxlen))
        file:close()
        local unique = {}
        for _, site in ipairs(sites) do unique[site.text] = true end
        local count = 0
        for _ in pairs(unique) do count = count + 1 end
        io.stderr:write(string.format("native: wrote %s (%d sites, %d unique literals)\n",
            out_path, #sites, count))
        return
    elseif command == "vm" then
        -- --native-vm: the programs the module runs its seal compare, frame
        -- decision and lease decision in. Same shape as `literals`: the builder
        -- calls it, and a person can call it to see what a build would contain.
        local out_path = flag(argv, "--out", "native/ox_vm.inc")
        local key_path = flag(argv, "--key", "native/secret.key")
        local secret, err = M.read_secret(key_path)
        if not secret then io.stderr:write(tostring(err) .. "\n"); os.exit(1) end
        local show = flag(argv, "--disasm", nil)
        if show then
            local index = tonumber(show)
            if not index then io.stderr:write("native: --disasm wants a program number\n"); os.exit(1) end
            print(string.format("; program %d, alphabet from %s", index, key_path))
            print(M.vm_disasm(secret, index))
            return
        end
        local file, write_err = io.open(out_path, "wb")
        if not file then
            io.stderr:write("native: cannot write " .. out_path .. ": " .. tostring(write_err) .. "\n")
            os.exit(1)
        end
        file:write(M.vm_header(secret))
        file:close()
        local progs, blob = M.vm_programs(secret)
        io.stderr:write(string.format("native: wrote %s (%d programs, %d bytes, %d masked)\n",
            out_path, #progs, blob and #blob or 0, #blob))
        return
    elseif command == "hwid" then
        local lib_path = flag(argv, "--lib", "native/libox.so")
        local ffi = require("ffi")
        pcall(ffi.cdef, [[int ox_hwid(uint8_t *out);]])
        local lib = ffi.load(lib_path)
        local buffer = ffi.new("uint8_t[16]")
        if lib.ox_hwid(buffer) ~= 0 then io.stderr:write("ox_hwid failed\n"); os.exit(1) end
        print(sha256.hex(ffi.string(buffer, 16)))
        return
    end

    io.stderr:write([[
usage:
  luajit tools/native.lua gen [path] [--force]    fresh 32-byte secret
  luajit tools/native.lua header <key> <out.h>    header for native/ox.c
  luajit tools/native.lua kdf <key> <salt-hex>    payload key for one salt
  luajit tools/native.lua issue --days N [--hwid HEX|auto] [--tag LABEL]
                                  [--key PATH] [--out FILE]
  luajit tools/native.lua inspect <token-hex> [--key PATH] [--tag LABEL]
  luajit tools/native.lua names [--out PATH] [--map PATH]
                                  draw one build's export table into a header
                                  (default native/ox_names.h) and, with --map,
                                  the same table as a Lua file
  luajit tools/native.lua literals [--out PATH] [--src native/ox.c] [--key PATH]
                                  the masked literal table for native/ox.c
                                  (default native/ox_literals.inc)
  luajit tools/native.lua vm [--out PATH] [--key PATH] [--disasm N]
                                  the oxvm programs and this build's opcode
                                  alphabet for native/ox.c
                                  (default native/ox_vm.inc); --disasm prints
                                  one program as the bytes a build carries
  luajit tools/native.lua hwid [--lib PATH]       machine id via the module
]])
    os.exit(2)
end

if ... ~= "tools.native" then main(arg) end

return M
