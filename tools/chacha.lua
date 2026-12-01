-- ChaCha20 helper shared by the source obfuscator and (optionally) other tools.
-- Tool-side implementation: requires LuaJIT's bit library. The generated
-- decoder emitted by the obfuscator is self-contained.
local M = {}

local CHACHA_CONSTANTS = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 }

local function next_word(state)
    state.value = (state.value * 48271) % 2147483647
    local high = state.value % 65536
    state.value = (state.value * 48271) % 2147483647
    return high * 65536 + state.value % 65536
end

-- `opts` lets the string decoder vary its structure per build: a different
-- number of double rounds and different state constants still decrypt, but a
-- canned ChaCha20 script built from the extracted key no longer does. The
-- default is the standard construction (the native KDF mirrors it).
local function chacha_block(key, nonce, counter, bit, opts)
    local rounds = (opts and opts.rounds) or 10
    local constants = (opts and opts.constants) or CHACHA_CONSTANTS
    local initial = {
        constants[1], constants[2], constants[3], constants[4],
        key[1], key[2], key[3], key[4], key[5], key[6], key[7], key[8],
        counter, nonce[1], nonce[2], nonce[3],
    }
    local state = {}
    for i = 1, 16 do state[i] = bit.tobit(initial[i]) end
    local function qr(a, b, c, d)
        state[a] = bit.tobit(state[a] + state[b]); state[d] = bit.rol(bit.bxor(state[d], state[a]), 16)
        state[c] = bit.tobit(state[c] + state[d]); state[b] = bit.rol(bit.bxor(state[b], state[c]), 12)
        state[a] = bit.tobit(state[a] + state[b]); state[d] = bit.rol(bit.bxor(state[d], state[a]), 8)
        state[c] = bit.tobit(state[c] + state[d]); state[b] = bit.rol(bit.bxor(state[b], state[c]), 7)
    end
    for _ = 1, rounds do
        qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15); qr(4, 8, 12, 16)
        qr(1, 6, 11, 16); qr(2, 7, 12, 13); qr(3, 8, 9, 14); qr(4, 5, 10, 15)
    end
    local stream = {}
    for i = 1, 16 do
        local word = bit.tobit(state[i] + bit.tobit(initial[i]))
        for byte = 0, 3 do
            stream[(i - 1) * 4 + byte + 1] = bit.band(bit.rshift(word, byte * 8), 255)
        end
    end
    return stream
end

local ffi_module, ffi_checked, bcrypt_module = nil, false, nil

local function secure_random_bytes(count)
    local file = io.open("/dev/urandom", "rb")
    if file then
        local bytes = file:read(count)
        file:close()
        if bytes and #bytes == count then return bytes end
    end

    if not ffi_checked then
        ffi_checked = true
        local ok, ffi = pcall(require, "ffi")
        if ok then
            ffi_module = ffi
            pcall(ffi.cdef, "int BCryptGenRandom(void*, unsigned char*, unsigned long, unsigned long);")
            local lib_ok, lib = pcall(ffi.load, "bcrypt")
            if lib_ok then bcrypt_module = lib end
        end
    end
    if bcrypt_module then
        local bytes = ffi_module.new("unsigned char[?]", count)
        local ok, status = pcall(function() return bcrypt_module.BCryptGenRandom(nil, bytes, count, 2) end)
        if ok and status == 0 then return ffi_module.string(bytes, count) end
    end
    return nil
end

local function random_seed(source)
    local bytes = secure_random_bytes(4)
    if bytes then
        local value = bytes:byte(1) + bytes:byte(2) * 256 + bytes:byte(3) * 65536 + bytes:byte(4) * 16777216
        if value ~= 0 then return value end
    end
    local entropy = table.concat({ tostring(os.time()), tostring(os.clock()), tostring({}), tostring(source) }, ":")
    local value = 0
    for i = 1, #entropy do value = (value * 131 + entropy:byte(i)) % 2147483647 end
    return value ~= 0 and value or 1
end

local function words_from_bytes(bytes)
    local words = {}
    for i = 1, #bytes, 4 do
        words[#words + 1] = bytes:byte(i) + bytes:byte(i + 1) * 256 + bytes:byte(i + 2) * 65536 + bytes:byte(i + 3) * 16777216
    end
    return words
end

local function nonce_from_bytes(bytes)
    local words = words_from_bytes(bytes)
    return { words[1], words[2], words[3] }
end

local function make_key(seed, context)
    local state, key = { value = seed % 2147483646 + 1 }, {}
    for i = 1, #context do
        state.value = (state.value * 48271 + context:byte(i) + i) % 2147483647
    end
    for i = 1, 8 do key[i] = next_word(state) end
    return key
end

local function make_nonce(seed, index)
    local state = { value = (seed + index * 104729) % 2147483646 + 1 }
    return { next_word(state), next_word(state), next_word(state) }
end

local function encrypt_bytes(value, key, nonce, bit, opts)
    local bytes, offset, counter = {}, 1, 0
    while offset <= #value do
        local stream = chacha_block(key, nonce, counter, bit, opts)
        for i = 1, 64 do
            if offset > #value then break end
            bytes[offset] = bit.bxor(value:byte(offset), stream[i])
            offset = offset + 1
        end
        counter = counter + 1
    end
    return bytes
end

local function bytes_literal(bytes)
    local out = { '"' }
    for i = 1, #bytes do out[#out + 1] = string.format("\\%03d", bytes[i]) end
    out[#out + 1] = '"'
    return table.concat(out)
end

M.constants         = CHACHA_CONSTANTS
M.block             = chacha_block
M.encrypt           = encrypt_bytes
M.random_bytes      = secure_random_bytes
M.random_seed       = random_seed
M.words_from_bytes  = words_from_bytes
M.nonce_from_bytes  = nonce_from_bytes
M.key_from_seed     = make_key
M.nonce_from_seed   = make_nonce
M.bytes_literal     = bytes_literal

return M
