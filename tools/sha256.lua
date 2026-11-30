-- SHA-256 and HMAC-SHA256 for the licensing toolchain (FIPS 180-4 / RFC 2104).
-- Requires LuaJIT's bit library; the C side (native/ox.c) carries its own copy,
-- and tests cross-check both against published vectors and each other.
local bit = require("bit")

local band, bor, bxor, bnot = bit.band, bit.bor, bit.bxor, bit.bnot
local rshift, lshift, ror = bit.rshift, bit.lshift, bit.ror

local M = {}

local K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

local function be32(value)
    value = value % 4294967296
    return string.char(
        math.floor(value / 16777216) % 256,
        math.floor(value / 65536) % 256,
        math.floor(value / 256) % 256,
        value % 256)
end

local function word_at(bytes, offset)
    local a, b, c, d = bytes:byte(offset, offset + 3)
    return a * 16777216 + b * 65536 + c * 256 + d
end

local function pad(message)
    local length = #message
    local bits = length * 8
    local high = math.floor(bits / 4294967296)
    local low = bits % 4294967296
    local zeros = (55 - length) % 64
    return message .. "\128" .. string.rep("\0", zeros) .. be32(high) .. be32(low)
end

---@param message string
---@return string 32 raw bytes
function M.sha256(message)
    local h0, h1, h2, h3 = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
    local h4, h5, h6, h7 = 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    local data = pad(message)
    local w = {}

    for block = 1, #data, 64 do
        for i = 0, 15 do w[i] = word_at(data, block + i * 4) end
        for i = 16, 63 do
            local x, y = w[i - 15], w[i - 2]
            local s0 = bxor(ror(x, 7), ror(x, 18), rshift(x, 3))
            local s1 = bxor(ror(y, 17), ror(y, 19), rshift(y, 10))
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) % 4294967296
        end

        local a, b, c, d = h0, h1, h2, h3
        local e, f, g, h = h4, h5, h6, h7
        for i = 0, 63 do
            local S1 = bxor(ror(e, 6), ror(e, 11), ror(e, 25))
            local ch = bxor(band(e, f), band(bnot(e), g))
            local temp1 = (h + S1 + ch + K[i + 1] + w[i]) % 4294967296
            local S0 = bxor(ror(a, 2), ror(a, 13), ror(a, 22))
            local maj = bxor(band(a, b), band(a, c), band(b, c))
            local temp2 = (S0 + maj) % 4294967296
            h, g, f, e = g, f, e, (d + temp1) % 4294967296
            d, c, b, a = c, b, a, (temp1 + temp2) % 4294967296
        end
        h0 = (h0 + a) % 4294967296; h1 = (h1 + b) % 4294967296
        h2 = (h2 + c) % 4294967296; h3 = (h3 + d) % 4294967296
        h4 = (h4 + e) % 4294967296; h5 = (h5 + f) % 4294967296
        h6 = (h6 + g) % 4294967296; h7 = (h7 + h) % 4294967296
    end

    return be32(h0) .. be32(h1) .. be32(h2) .. be32(h3) ..
        be32(h4) .. be32(h5) .. be32(h6) .. be32(h7)
end

---@param key string
---@param message string
---@return string 32 raw bytes
function M.hmac_sha256(key, message)
    if #key > 64 then key = M.sha256(key) end
    key = key .. string.rep("\0", 64 - #key)
    local inner, outer = {}, {}
    for i = 1, 64 do
        local byte = key:byte(i)
        inner[i] = string.char(bxor(byte, 0x36))
        outer[i] = string.char(bxor(byte, 0x5c))
    end
    inner = table.concat(inner)
    outer = table.concat(outer)
    return M.sha256(outer .. M.sha256(inner .. message))
end

function M.hex(bytes)
    return (bytes:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

function M.unhex(text)
    text = text:gsub("%s", "")
    assert(#text % 2 == 0 and text:match("^%x*$"), "not a hex string")
    return (text:gsub("..", function(pair) return string.char(tonumber(pair, 16)) end))
end

return M
