-- Opaque predicate generator for Lua source obfuscation.
-- Emits mathematically deterministic but statically non-trivial branches
-- (always-true / always-false) to complicate control-flow graph analysis.

local M = {}

local function make_rng(seed)
    local state = math.floor(math.abs(seed or 1)) % 2147483647
    if state == 0 then state = 1 end
    return function(limit)
        state = (state * 48271) % 2147483647
        if limit then return state % limit + 1 end
        return state
    end
end

local function gen_name(rng)
    local chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    local out = { "_" }
    for _ = 1, 6 do
        local idx = rng(#chars)
        out[#out + 1] = chars:sub(idx, idx)
    end
    return table.concat(out)
end

-- Returns a single-line Lua snippet containing opaque-predicate branches.
function M.generate(seed)
    local rng = make_rng(seed)
    local vx = gen_name(rng)
    local vy = gen_name(rng)
    local init = rng(900) + 100
    local kind = rng(3)

    if kind == 1 then
        -- x*(x+1) is always even; x^2 % 4 is never 2 or 3.
        return string.format(
            "local %s=%d local %s=0 if (%s*%s+%s)%%2~=0 then %s=%s+1 elseif (%s*%s)%%4==3 then %s=%s-1 end",
            vx, init, vy, vx, vx, vx, vy, vy, vx, vx, vy, vy)
    elseif kind == 2 then
        -- x*(x+1)*(x+2) is always divisible by 6.
        return string.format(
            "local %s=%d local %s=1 if (%s*(%s+1)*(%s+2))%%6~=0 then %s=0 end",
            vx, init, vy, vx, vx, vx, vy)
    else
        -- (x^2 + x) % 2 == 0 is always true; (x^2) % 4 == 2 is always false.
        return string.format(
            "local %s=%d local %s=0 if (%s*%s)%%4==2 then %s=1 elseif (%s*%s+%s)%%2==0 then %s=%s end",
            vx, init, vy, vx, vx, vy, vx, vx, vx, vy, vy)
    end
end

return M
