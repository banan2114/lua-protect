-- XTEA-CTR helper: the second stream the source obfuscator can pick for its
-- string decoder. Tool-side twin of the decoder text that `tools/luaobfuscator`
-- emits, so both sides must stay in lockstep (tests build and run each variant).
--
-- XTEA has a 128-bit key and a 64-bit block: a 64-byte keystream block is eight
-- encryptions. The per-literal nonce is folded into the key and into the second
-- plaintext word, so two literals never share a keystream even though the build
-- key is common to them. This is obfuscation, not a vetted construction: what it
-- buys is that a canned ChaCha decryptor no longer opens the artifact.
local M = {}

M.DELTA = 2654435761   -- 0x9E3779B9

-- k1 ^= n1, k2 ^= n2, k3 ^= n0, k4 ^= n0 ^ n1 ^ n2
function M.schedule(key, nonce, bit)
    return {
        bit.bxor(key[1], nonce[2]),
        bit.bxor(key[2], nonce[3]),
        bit.bxor(key[3], nonce[1]),
        bit.bxor(bit.bxor(key[4], nonce[1]), bit.bxor(nonce[2], nonce[3])),
    }
end

local function encipher(v0, v1, k, bit)
    local sum = 0
    for _ = 1, 32 do
        local mix = bit.tobit(bit.bxor(bit.lshift(v1, 4), bit.rshift(v1, 5)) + v1)
        v0 = bit.tobit(v0 + bit.bxor(mix, bit.tobit(sum + k[bit.band(sum, 3) + 1])))
        sum = bit.tobit(sum + M.DELTA)
        mix = bit.tobit(bit.bxor(bit.lshift(v0, 4), bit.rshift(v0, 5)) + v0)
        v1 = bit.tobit(v1 + bit.bxor(mix, bit.tobit(sum + k[bit.band(bit.rshift(sum, 11), 3) + 1])))
    end
    return v0, v1
end

-- 64 keystream bytes for one (counter, nonce) pair.
function M.block(key, nonce, counter, bit)
    local k = M.schedule(key, nonce, bit)
    local stream = {}
    for j = 1, 8 do
        local v0, v1 = encipher(bit.tobit(counter * 8 + j), bit.tobit(nonce[1] + j), k, bit)
        for byte = 0, 3 do stream[#stream + 1] = bit.band(bit.rshift(v0, byte * 8), 255) end
        for byte = 0, 3 do stream[#stream + 1] = bit.band(bit.rshift(v1, byte * 8), 255) end
    end
    return stream
end

function M.encrypt(value, key, nonce, bit)
    local bytes, offset, counter = {}, 1, 0
    while offset <= #value do
        local stream = M.block(key, nonce, counter, bit)
        for i = 1, 64 do
            if offset > #value then break end
            bytes[offset] = bit.bxor(value:byte(offset), stream[i])
            offset = offset + 1
        end
        counter = counter + 1
    end
    return bytes
end

return M
