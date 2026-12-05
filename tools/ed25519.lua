-- Ed25519 for the licensing toolchain: signing on the issuer's side.
--
-- The artifact never signs: `native/ox.c` carries verification only, so a
-- stolen build cannot mint a lease. This file is the other half, and it runs
-- where the private key lives -- `tools/activate.lua issue` and the vendor's
-- server -- never inside a shipped artifact.
--
-- Numbers are 16 limbs of 16 bits (radix 2^16), the same layout the C side
-- uses, so the two implementations can be compared limb by limb. Every
-- intermediate product fits in a double exactly: a limb product is < 2^32 and
-- at most 16 of them are summed (< 2^36) before the 38-fold fold-down, which
-- stays under 2^44.
--
-- Scheme is Ed25519ph (RFC 8032 5.1): the message is SHA-512 hashed and the
-- domain separator dom2(1, "") is prefixed to both hashes, which is what the
-- C verifier expects.

local bit = require("bit")
local sha512 = require("tools.sha512")

local band = bit.band
local M = {}

-- Constants as little-endian hex. Lua numbers are doubles: anything above
-- 2^53 loses its low bits, and every curve constant here is 255 bits wide.
-- Parsing the bytes is the only way to keep them exact.
local function le(hex)
    local out = {}
    for i = 1, #hex, 2 do
        out[#out + 1] = string.char(tonumber(hex:sub(i, i + 1), 16))
    end
    return table.concat(out)
end

local HEX_P = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
local HEX_L = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"
local HEX_D = "a3785913ca4deb75abd841414d0a700098e879777940c78c73fe6f2bee6c0352"
local HEX_D2 = "59f1b226949bd6eb56b183829a14e00030d1f3eef2808e19e7fcdf56dcd90624"
local HEX_BX = "1ad5258f602d56c9b2a7259560c72c695cdcd6fd31e2a4c0fe536ecdd3366921"
local HEX_BY = "5866666666666666666666666666666666666666666666666666666666666666"
local HEX_SQRTM1 = "b0a00e4a271beec478e42fad0618432fa7d7fb3d99004d2b0bdfc14f8024832b"
local HEX_INVM1_EXP = "fdffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0f" -- (p-5)/8
local HEX_INV = "ebffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"    -- p-2, the inversion exponent

local function limbs_from_bytes(bytes)
    local t = {}
    for i = 1, 16 do
        t[i] = bytes:byte(2 * i - 1) + bytes:byte(2 * i) * 256
    end
    return t
end


--------------------------------------------------------------------- field --
-- Each element is a 16-slot table of limbs in [0, 65535], little endian.

local function limbs(value)
    local out = {}
    for i = 0, 15 do
        out[i + 1] = value % 65536
        value = math.floor(value / 65536)
    end
    return out
end

local function from_limbs(t)
    -- Rebuild the integer; only used by tests and by conversions, never in the
    -- inner loop.
    local value = 0
    for i = 16, 1, -1 do value = value * 65536 + t[i] end
    return value
end

-- Bring every limb into [0, 65535] and fold the overflow of the top limb
-- back in: 2^256 == 2 * 2^255 == 38 (mod p), so a unit carried out of limb 16
-- is worth 38 at limb 1.
--
-- TweetNaCl does this in one pass with signed 64-bit limbs and lets the top
-- carry wrap onto a limb it has already visited, which works because C stores
-- through an index and Lua does not: here the fold is queued on limb 1 and
-- the sweep repeats until nothing is left to propagate. The loop always ends
-- (the value shrinks by a factor of 2^16 per limb per pass) and it is exact
-- for negative limbs, which fsub produces.
local function carry(o)
    for _ = 1, 6 do
        local moved = false
        for i = 1, 16 do
            local q = math.floor(o[i] / 65536)
            if q ~= 0 then
                o[i] = o[i] - q * 65536
                if i < 16 then
                    o[i + 1] = o[i + 1] + q
                else
                    o[1] = o[1] + q * 38
                end
                moved = true
            end
        end
        if not moved then break end
    end
end

local function fadd(a, b)
    local o = {}
    for i = 1, 16 do o[i] = a[i] + b[i] end
    return o
end

-- Subtraction produces negative limbs by construction. That is fine for the
-- sum, but every consumer either divides (`carry` rounds toward zero for
-- negatives, which is wrong) or reads a limb as a digit, so normalise here
-- instead of trusting each caller to do it.
local function fsub(a, b)
    local o = {}
    for i = 1, 16 do o[i] = a[i] - b[i] end
    carry(o)
    for i = 1, 16 do o[i] = o[i] % 65536 end
    return o
end

local function fmul(a, b)
    -- Inputs may carry negative limbs (fsub produces them, and a carry pass
    -- only guarantees the value is right up to a multiple of p). Multiplying
    -- negatives straight through is fine for the products, but the carry pass
    -- divides by 65536, and division rounds toward zero for negatives, which
    -- breaks the carry chain. Normalise the inputs first: the fold is linear,
    -- so this changes nothing but the representation.
    local an, bn = {}, {}
    for i = 1, 16 do
        an[i] = a[i]
        bn[i] = b[i]
    end
    carry(an)
    carry(bn)
    for i = 1, 16 do
        an[i] = an[i] % 65536
        bn[i] = bn[i] % 65536
    end
    local t = {}
    for i = 1, 31 do t[i] = 0 end
    for i = 1, 16 do
        local ai = an[i]
        if ai ~= 0 then
            for j = 1, 16 do
                t[i + j - 1] = t[i + j - 1] + ai * bn[j]
            end
        end
    end
    for i = 1, 15 do t[i] = t[i] + 38 * t[i + 16] end
    local o = {}
    for i = 1, 16 do o[i] = t[i] end
    carry(o)
    carry(o)
    return o
end

local function fsq(a) return fmul(a, a) end


-- expt: base^(integer read from a little-endian byte string), square and
-- multiply from the top bit down. The exponent is never a Lua number: p-2 has
-- 255 bits.
local function fpow_bytes(base, bytes)
    local result = limbs(1)
    local started = false
    for i = #bytes, 1, -1 do
        local b = bytes:byte(i)
        for shift = 7, 0, -1 do
            local bitv = math.floor(b / 2 ^ shift) % 2
            if bitv == 1 then started = true end
            if started then
                result = fsq(result)
                if bitv == 1 then result = fmul(result, base) end
            end
        end
    end
    return result
end

-- a^(p-2) mod p
local function finv(a) return fpow_bytes(a, le(HEX_INV)) end

local function fneg(a) return fsub(limbs(0), a) end

-- Canonical residue below p. After `carry` every limb is a digit in
-- [0, 65535], so comparison and subtraction are plain big-number operations
-- on the limb array. Subtracting p repeatedly is at most a couple of times:
-- the callers feed in a value below 2^256 and p is just under 2^255.
--
-- Getting this wrong is silent -- a non-canonical value simply compares
-- unequal to itself elsewhere -- so it does the compare the long way instead
-- of trusting the top limb alone.
local function reduce_canonical(t)
    local out = {}
    for i = 1, 16 do out[i] = t[i] end
    carry(out)
    -- Derived from HEX_P so the modulus is written down exactly once; parsing
    -- the bytes is also the only exact way to reach a 255-bit value here.
    local pv = limbs_from_bytes(le(HEX_P))

    while true do
        -- out >= p ?
        local ge = false
        for i = 16, 1, -1 do
            if out[i] ~= pv[i] then
                ge = out[i] > pv[i]
                break
            end
            if i == 1 then ge = true end -- equal
        end
        if not ge then break end
        local borrow = 0
        for i = 1, 16 do
            local d = out[i] - pv[i] - borrow
            borrow = (d < 0) and 1 or 0
            if borrow == 1 then d = d + 65536 end
            out[i] = d
        end
    end
    return out
end

-- Comparing two field elements: normalise both, then compare limbs.
local function from_limbs_neq(a, b)
    -- A field element has many representations (the fold leaves room for
    -- multiples of p), so comparing limbs is only valid after both sides are
    -- reduced to the canonical residue below p. reduce_canonical subtracts p
    -- while the top limb still has the 0x8000 bit, which is the test tweetnacl
    -- uses, and is exact for anything a product can produce.
    local x, y = {}, {}
    for i = 1, 16 do
        x[i] = a[i]
        y[i] = b[i]
    end
    carry(x)
    carry(y)
    x = reduce_canonical(x)
    y = reduce_canonical(y)
    for i = 1, 16 do
        if x[i] ~= y[i] then return true end
    end
    return false
end

-------------------------------------------------------------------- points --
-- Extended coordinates (X, Y, Z, T) with T = X*Y*Z^-1 * ... folded by d.
-- The addition formula is the unified one tweetnacl uses: no special cases,
-- so the same code adds and doubles.

local D = limbs_from_bytes(le(HEX_D))
local D2 = limbs_from_bytes(le(HEX_D2))
local SQRTM1 = limbs_from_bytes(le(HEX_SQRTM1))
local ZERO = limbs(0)
local ONE = limbs(1)

-- Base point: BX/BY are the affine coordinates, T = X*Y.
local BX = limbs_from_bytes(le(HEX_BX))
local BY = limbs_from_bytes(le(HEX_BY))
local BZ = ONE
local BT = fmul(BX, BY)

local function point_add(p, q)
    local a = fmul(fsub(p[2], p[1]), fsub(q[2], q[1]))
    local b = fmul(fadd(p[2], p[1]), fadd(q[2], q[1]))
    local c = fmul(fmul(p[4], q[4]), D2)
    local d = fmul(fmul(p[3], q[3]), limbs(2))
    local e = fsub(b, a)
    local f = fsub(d, c)
    local g = fadd(d, c)
    local h = fadd(b, a)
    return { fmul(e, f), fmul(h, g), fmul(g, f), fmul(e, h) }
end

local function point_scalarmult(point, scalar)
    -- scalar is a 32-byte little-endian string; the ladder walks bits from the
    -- most significant, which is the order the swap/add pair is written for.
    local p = { ZERO, ONE, ONE, ZERO }
    local q = point
    for i = 255, 0, -1 do
        local b = band(bit.rshift(scalar:byte(math.floor(i / 8) + 1), i % 8), 1)
        if b == 1 then p, q = q, p end
        q = point_add(q, p)
        p = point_add(p, p)
        if b == 1 then p, q = q, p end
    end
    return p
end

local function point_pack(p)
    -- Affine coordinates first: the encoding is y with x's low bit on top.
    local zi = finv(p[3])
    local x = fmul(p[1], zi)
    local y = fmul(p[2], zi)

    -- Reduce both coordinates to the canonical residue below p, so the
    -- encoding is exactly the one RFC 8032 specifies (non-canonical y is a
    -- malleability hole on the verify side; the signer must never emit it).
    local yy = reduce_canonical(y)
    local xx = reduce_canonical(x)

    local out = {}
    for i = 1, 16 do
        out[2 * i - 1] = string.char(yy[i] % 256)
        out[2 * i] = string.char(math.floor(yy[i] / 256))
    end
    local packed = table.concat(out)
    if xx[1] % 2 == 1 then
        packed = packed:sub(1, 31) .. string.char((packed:byte(32) + 128) % 256)
    end
    return packed
end

local function point_unpack(bytes)
    -- Decode y and the x sign; returns nil when the point is not on the curve.
    local y = {}
    for i = 1, 16 do
        y[i] = bytes:byte(2 * i - 1) + bytes:byte(2 * i) * 256
    end
    local sign = math.floor(y[16] / 32768)
    y[16] = y[16] % 32768
    local yy = fsq(y)
    local u = fsub(yy, ONE)
    local v = fadd(fadd(fmul(D, yy), ONE), ZERO)
    -- x = (u/v)^((p+3)/8) = u v^3 (u v^7)^((p-5)/8), which is RFC 8032's
    -- recipe for the square root in F_p. Both powers are needed: the short
    -- form u v^3 (u v^3)^((p-5)/8) is the same value only when v^4 == 1.
    local v3 = fmul(fsq(v), v)
    local v7 = fmul(fsq(v3), v)
    local x = fmul(fmul(u, v3), fpow_bytes(fmul(u, v7), le(HEX_INVM1_EXP)))
    carry(x)
    local chk = fmul(fsq(x), v)
    if from_limbs_neq(chk, u) then
        x = fmul(x, SQRTM1)
    end
    local chk2 = fmul(fsq(x), v)
    if from_limbs_neq(chk2, u) then return nil end
    -- Sign fix-up. The square root is only defined up to sign and only up to a
    -- multiple of p, and p is odd: parity read before the reduction would be
    -- the parity of (x + p), which is the opposite one. Reduce first, then
    -- choose, and keep the negated branch canonical too -- a non-canonical x
    -- would pack to a different encoding than the one that produced it.
    x = reduce_canonical(x)
    if x[1] % 2 ~= sign then x = reduce_canonical(fneg(x)) end
    return { x, y, ONE, fmul(x, y) }
end


--------------------------------------------------------------------- scalars --
-- x mod L for a 64-value integer in the i64-limb form tweetnacl's modL uses.
-- Values stay well inside the exact double range, and negative limbs are fine
-- because the algorithm only ever divides and subtracts.
local function modL(x)
    -- L as byte values: it is 253 bits, far past the exact double range, so
    -- the bytes come from the hex constant.
    local Lb = {}
    do
        local Ls = le(HEX_L)
        for i = 1, 32 do Lb[i] = Ls:byte(i) end
    end

    for i = 64, 33, -1 do
        local carryv = 0
        local j = i - 32
        while j < i - 12 do
            x[j] = x[j] + carryv - 16 * x[i] * Lb[j - (i - 32) + 1]
            carryv = math.floor((x[j] + 128) / 256)
            x[j] = x[j] - carryv * 256
            j = j + 1
        end
        x[j] = x[j] + carryv
        x[i] = 0
    end
    local c = 0
    for j = 1, 32 do
        x[j] = x[j] + c - math.floor(x[32] / 16) * Lb[j]
        c = math.floor(x[j] / 256)
        x[j] = x[j] % 256
    end
    for j = 1, 32 do x[j] = x[j] - c * Lb[j] end
    local out = {}
    for i = 1, 32 do
        x[i + 1] = (x[i + 1] or 0) + math.floor(x[i] / 256)
        out[i] = x[i] % 256
    end
    return out
end

local function bytes_to_i64(bytes)
    local x = {}
    for i = 1, 64 do x[i] = 0 end
    for i = 1, #bytes do x[i] = bytes:byte(i) end
    return x
end

local function reduce_modL(bytes)
    local out = modL(bytes_to_i64(bytes))
    return string.char(unpack(out, 1, 32))
end

local function scalar_muladd(a, b, c)
    -- (a*b + c) mod L, all as 32-byte little-endian strings.
    local x = {}
    for i = 1, 64 do x[i] = 0 end
    for i = 1, 32 do x[i] = c:byte(i) end
    for i = 1, 32 do
        local ai = a:byte(i)
        for j = 1, 32 do
            x[i + j - 1] = x[i + j - 1] + ai * b:byte(j)
        end
    end
    local out = modL(x)
    return string.char(unpack(out, 1, 32))
end

-------------------------------------------------------------------- signing --
local DOM2 = "SigEd25519 no Ed25519 collisions" .. string.char(1, 0)

--- Public key for a 32-byte secret seed.
---@param seed string 32 bytes
---@return string 32 bytes
function M.public_key(seed)
    assert(#seed == 32, "seed must be 32 bytes")
    local digest = sha512.sha512(seed)
    local a = digest:sub(1, 32)
    local a0 = band(a:byte(1), 248)
    local a31 = band(a:byte(32), 127)
    a31 = a31 % 64 + 64
    a = string.char(a0) .. a:sub(2, 31) .. string.char(a31)
    local point = point_scalarmult({ BX, BY, BZ, BT }, a)
    return point_pack(point)
end

--- Sign a message (Ed25519ph), RFC 8032 5.1.
---@param seed string 32 bytes
---@param message string
---@return string 64-byte signature
function M.sign(seed, message)
    assert(#seed == 32, "seed must be 32 bytes")
    local digest = sha512.sha512(seed)
    local a = digest:sub(1, 32)
    local a0 = band(a:byte(1), 248)
    local a31 = band(a:byte(32), 127)
    a31 = a31 % 64 + 64
    a = string.char(a0) .. a:sub(2, 31) .. string.char(a31)
    local prefix = digest:sub(33, 64)

    local public = point_pack(point_scalarmult({ BX, BY, BZ, BT }, a))
    local prehash = sha512.sha512(message)

    local r = reduce_modL(sha512.sha512(DOM2 .. prefix .. prehash))
    local R = point_pack(point_scalarmult({ BX, BY, BZ, BT }, r))
    local k = reduce_modL(sha512.sha512(DOM2 .. R .. public .. prehash))
    local S = scalar_muladd(k, a, r)
    return R .. S
end

--- Verify (kept on the issuer's side so the two halves can be compared; the
--- artifact's copy is the one that matters).
---@return boolean
function M.verify(public, message, signature)
    if #public ~= 32 or #signature ~= 64 then return false end
    local A = point_unpack(public)
    local R = point_unpack(signature:sub(1, 32))
    if not A or not R then return false end
    -- S must be canonical.
    local S = signature:sub(33, 64)
    if reduce_modL(S) ~= S then return false end
    local prehash = sha512.sha512(message)
    local k = reduce_modL(sha512.sha512(DOM2 .. signature:sub(1, 32) .. public .. prehash))
    local lhs = point_scalarmult({ BX, BY, BZ, BT }, S)
    local rhs = point_add(point_scalarmult(A, k), R)
    return point_pack(lhs) == point_pack(rhs)
end

M.DOM2 = DOM2
M.field = {
    add = fadd, sub = fsub, mul = fmul, sq = fsq, inv = finv, pow = fpow_bytes,
    limbs = limbs, from_limbs = from_limbs, eq = function(a, b) return not from_limbs_neq(a, b) end,
}
M.point = {
    add = point_add, scalarmult = point_scalarmult, pack = point_pack,
    unpack = point_unpack, base = { BX, BY, BZ, BT },
}
M.scalar = { reduce = reduce_modL, muladd = scalar_muladd, order = le(HEX_L) }

return M
