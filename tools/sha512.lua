-- SHA-512 (FIPS 180-4) for the licensing toolchain.
--
-- The module (native/ox.c) carries its own copy for lease signatures; this one
-- is the issuer's side: `tools/ed25519.lua` signs with it, and the tests
-- cross-check both against published vectors so the two cannot drift apart.
--
-- LuaJIT arithmetic is double based, so 64-bit words are held as two 32-bit
-- halves and every `bit` result is normalised back to an unsigned value before
-- it is added: bit.ror/lshift yield signed int32, and a negative half added to
-- a positive one silently wraps. One hash per issued lease makes the cost of
-- doing this the obvious way irrelevant.

local bit = require("bit")

local band, bor, bxor, bnot = bit.band, bit.bor, bit.bxor, bit.bnot
local rshift, lshift = bit.rshift, bit.lshift

local M = {}

local MASK = 4294967296 -- 2^32 as a double

-- Unsigned view of a 32-bit result.
local function u32(value)
    return value % MASK
end

local function word(hex)
    return tonumber(hex:sub(1, 8), 16), tonumber(hex:sub(9, 16), 16)
end

local K_SRC = {
    "428a2f98d728ae22", "7137449123ef65cd", "b5c0fbcfec4d3b2f", "e9b5dba58189dbbc",
    "3956c25bf348b538", "59f111f1b605d019", "923f82a4af194f9b", "ab1c5ed5da6d8118",
    "d807aa98a3030242", "12835b0145706fbe", "243185be4ee4b28c", "550c7dc3d5ffb4e2",
    "72be5d74f27b896f", "80deb1fe3b1696b1", "9bdc06a725c71235", "c19bf174cf692694",
    "e49b69c19ef14ad2", "efbe4786384f25e3", "0fc19dc68b8cd5b5", "240ca1cc77ac9c65",
    "2de92c6f592b0275", "4a7484aa6ea6e483", "5cb0a9dcbd41fbd4", "76f988da831153b5",
    "983e5152ee66dfab", "a831c66d2db43210", "b00327c898fb213f", "bf597fc7beef0ee4",
    "c6e00bf33da88fc2", "d5a79147930aa725", "06ca6351e003826f", "142929670a0e6e70",
    "27b70a8546d22ffc", "2e1b21385c26c926", "4d2c6dfc5ac42aed", "53380d139d95b3df",
    "650a73548baf63de", "766a0abb3c77b2a8", "81c2c92e47edaee6", "92722c851482353b",
    "a2bfe8a14cf10364", "a81a664bbc423001", "c24b8b70d0f89791", "c76c51a30654be30",
    "d192e819d6ef5218", "d69906245565a910", "f40e35855771202a", "106aa07032bbd1b8",
    "19a4c116b8d2d0c8", "1e376c085141ab53", "2748774cdf8eeb99", "34b0bcb5e19b48a8",
    "391c0cb3c5c95a63", "4ed8aa4ae3418acb", "5b9cca4f7763e373", "682e6ff3d6b2b8a3",
    "748f82ee5defb2fc", "78a5636f43172f60", "84c87814a1f0ab72", "8cc702081a6439ec",
    "90befffa23631e28", "a4506cebde82bde9", "bef9a3f7b2c67915", "c67178f2e372532b",
    "ca273eceea26619c", "d186b8c721c0c207", "eada7dd6cde0eb1e", "f57d4f7fee6ed178",
    "06f067aa72176fba", "0a637dc5a2c898a6", "113f9804bef90dae", "1b710b35131c471b",
    "28db77f523047d84", "32caab7b40c72493", "3c9ebe0a15c9bebc", "431d67c49c100d4c",
    "4cc5d4becb3e42b6", "597f299cfc657e2a", "5fcb6fab3ad6faec", "6c44198c4a475817",
}

local IV_SRC = {
    "6a09e667f3bcc908", "bb67ae8584caa73b", "3c6ef372fe94f82b", "a54ff53a5f1d36f1",
    "510e527fade682d1", "9b05688c2b3e6c1f", "1f83d9abfb41bd6b", "5be0cd19137e2179",
}

-- K and the IV as (hi, lo) pairs, parsed once.
local K = {}
for i = 1, #K_SRC do
    local hi, lo = word(K_SRC[i])
    K[i] = { hi, lo }
end
local IV = {}
for i = 1, #IV_SRC do
    local hi, lo = word(IV_SRC[i])
    IV[i] = { hi, lo }
end

-- Rotate a (hi, lo) pair right by n bits, 0 <= n < 64.
local function ror64(hi, lo, n)
    n = n % 64
    if n == 0 then return hi, lo end
    if n == 32 then return lo, hi end
    if n < 32 then
        return u32(bor(rshift(hi, n), lshift(lo, 32 - n))),
               u32(bor(rshift(lo, n), lshift(hi, 32 - n)))
    end
    local m = n - 32
    return u32(bor(rshift(lo, m), lshift(hi, 32 - m))),
           u32(bor(rshift(hi, m), lshift(lo, 32 - m)))
end

-- Shift a (hi, lo) pair right by n bits, 0 <= n < 64.
local function shr64(hi, lo, n)
    if n == 0 then return hi, lo end
    if n >= 64 then return 0, 0 end
    if n < 32 then
        return rshift(hi, n), u32(bor(rshift(lo, n), lshift(hi, 32 - n)))
    end
    if n == 32 then return 0, hi end
    return 0, rshift(hi, n - 32)
end

-- a + b, both unsigned 32-bit halves; returns hi, lo.
local function add32(ah, al, bh, bl)
    local lo = al + bl
    local hi = ah + bh
    if lo >= MASK then
        lo = lo - MASK
        hi = hi + 1
    end
    if hi >= MASK then
        hi = hi - MASK
    end
    return hi, lo
end

local function xorb3(a, b, c) return bxor(bxor(a, b), c) end

local function small_sigma0(hi, lo)
    local h1, l1 = ror64(hi, lo, 1)
    local h2, l2 = ror64(hi, lo, 8)
    local h3, l3 = shr64(hi, lo, 7)
    return u32(xorb3(h1, h2, h3)), u32(xorb3(l1, l2, l3))
end

local function small_sigma1(hi, lo)
    local h1, l1 = ror64(hi, lo, 19)
    local h2, l2 = ror64(hi, lo, 61)
    local h3, l3 = shr64(hi, lo, 6)
    return u32(xorb3(h1, h2, h3)), u32(xorb3(l1, l2, l3))
end

local function big_sigma0(hi, lo)
    local h1, l1 = ror64(hi, lo, 28)
    local h2, l2 = ror64(hi, lo, 34)
    local h3, l3 = ror64(hi, lo, 39)
    return u32(xorb3(h1, h2, h3)), u32(xorb3(l1, l2, l3))
end

local function big_sigma1(hi, lo)
    local h1, l1 = ror64(hi, lo, 14)
    local h2, l2 = ror64(hi, lo, 18)
    local h3, l3 = ror64(hi, lo, 41)
    return u32(xorb3(h1, h2, h3)), u32(xorb3(l1, l2, l3))
end

local function bytes_to_word(text, offset)
    local hi = 0
    local lo = 0
    for i = 0, 3 do hi = hi * 256 + text:byte(offset + i) end
    for i = 4, 7 do lo = lo * 256 + text:byte(offset + i) end
    return hi, lo
end

local function word_to_bytes(hi, lo, out, offset)
    out[offset] = band(rshift(hi, 24), 0xff)
    out[offset + 1] = band(rshift(hi, 16), 0xff)
    out[offset + 2] = band(rshift(hi, 8), 0xff)
    out[offset + 3] = band(hi, 0xff)
    out[offset + 4] = band(rshift(lo, 24), 0xff)
    out[offset + 5] = band(rshift(lo, 16), 0xff)
    out[offset + 6] = band(rshift(lo, 8), 0xff)
    out[offset + 7] = band(lo, 0xff)
end

-- Compress one 128-byte block into the 16-number state `h` (hi, lo per word).
local function compress(h, block)
    local wh, wl = {}, {}
    for i = 0, 15 do
        wh[i], wl[i] = bytes_to_word(block, i * 8 + 1)
    end
    for i = 16, 79 do
        local s0h, s0l = small_sigma0(wh[i - 15], wl[i - 15])
        local s1h, s1l = small_sigma1(wh[i - 2], wl[i - 2])
        local hi, lo = add32(wh[i - 16], wl[i - 16], s0h, s0l)
        hi, lo = add32(hi, lo, wh[i - 7], wl[i - 7])
        hi, lo = add32(hi, lo, s1h, s1l)
        wh[i], wl[i] = hi, lo
    end

    local ah, al = h[1], h[2]
    local bh, bl = h[3], h[4]
    local ch, cl = h[5], h[6]
    local dh, dl = h[7], h[8]
    local eh, el = h[9], h[10]
    local fh, fl = h[11], h[12]
    local gh, gl = h[13], h[14]
    local hh, hl = h[15], h[16]

    for i = 0, 79 do
        local S1h, S1l = big_sigma1(eh, el)
        local chh = u32(bxor(band(eh, fh), band(bnot(eh), gh)))
        local chl = u32(bxor(band(el, fl), band(bnot(el), gl)))
        local t1h, t1l = add32(hh, hl, S1h, S1l)
        t1h, t1l = add32(t1h, t1l, chh, chl)
        t1h, t1l = add32(t1h, t1l, K[i + 1][1], K[i + 1][2])
        t1h, t1l = add32(t1h, t1l, wh[i], wl[i])

        local S0h, S0l = big_sigma0(ah, al)
        local majh = u32(bxor(bxor(band(ah, bh), band(ah, ch)), band(bh, ch)))
        local majl = u32(bxor(bxor(band(al, bl), band(al, cl)), band(bl, cl)))
        local t2h, t2l = add32(S0h, S0l, majh, majl)

        hh, hl = gh, gl
        gh, gl = fh, fl
        fh, fl = eh, el
        eh, el = add32(dh, dl, t1h, t1l)
        dh, dl = ch, cl
        ch, cl = bh, bl
        bh, bl = ah, al
        ah, al = add32(t1h, t1l, t2h, t2l)
    end

    h[1], h[2] = add32(h[1], h[2], ah, al)
    h[3], h[4] = add32(h[3], h[4], bh, bl)
    h[5], h[6] = add32(h[5], h[6], ch, cl)
    h[7], h[8] = add32(h[7], h[8], dh, dl)
    h[9], h[10] = add32(h[9], h[10], eh, el)
    h[11], h[12] = add32(h[11], h[12], fh, fl)
    h[13], h[14] = add32(h[13], h[14], gh, gl)
    h[15], h[16] = add32(h[15], h[16], hh, hl)
end

--- SHA-512 of a Lua string; returns 64 bytes as a binary string.
---@param message string
---@return string 64 bytes
function M.sha512(message)
    local bytes = { message:byte(1, #message) }
    -- Length in bits, before the padding goes in.
    local length = #message
    bytes[#bytes + 1] = 0x80
    while (#bytes % 128) ~= 112 do bytes[#bytes + 1] = 0 end
    -- 128-bit big-endian length: the high half is zero for anything this
    -- toolchain can produce, the low half is the bit count.
    -- The length field is 16 bytes: the high 64 bits first (zero here), the low
    -- 64 bits second. The zero loop stopped at 112 mod 128, so this fills the
    -- block to exactly 128.
    local hi = math.floor(length / 536870912) -- (2^32 / 8)
    local lo = (length * 8) % MASK
    for _ = 1, 8 do bytes[#bytes + 1] = 0 end
    word_to_bytes(hi, lo, bytes, #bytes + 1)

    local h = {}
    for i = 1, 8 do h[2 * i - 1], h[2 * i] = IV[i][1], IV[i][2] end

    for block = 1, #bytes, 128 do
        compress(h, string.char(unpack(bytes, block, block + 127)))
    end

    local out = {}
    for i = 1, 8 do word_to_bytes(h[2 * i - 1], h[2 * i], out, 8 * (i - 1) + 1) end
    return string.char(unpack(out, 1, 64))
end

--- Hex helper (lower case).
function M.hex(bytes)
    return (bytes:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

return M
