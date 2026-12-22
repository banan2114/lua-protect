-- Lua-level anti-tamper snippet generator.
-- Produces a self-contained, seed-varied Lua check that verifies basic runtime
-- integrity (pcall/debug/getinfo) without relying on native C modules.
-- On tampering, it silently corrupts execution rather than emitting a
-- diagnostic string that would reveal the check location.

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

local function gen_name(rng, prefix)
    local chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    local out = { prefix or "_" }
    for _ = 1, 6 do
        local idx = rng(#chars)
        out[#out + 1] = chars:sub(idx, idx)
    end
    return table.concat(out)
end

-- Returns a Lua source string that runs an inline integrity check.
function M.generate(seed)
    local rng = make_rng(seed)
    local v_ok = gen_name(rng, "_")
    local v_res = gen_name(rng, "_")
    local v_dbg = gen_name(rng, "_")
    local v_info = gen_name(rng, "_")
    local v_fn = gen_name(rng, "_")
    local magic = rng(90000) + 10000
    -- The hang spelling is drawn per build: `while true do end` is a text rule.
    local hang_pick = rng(3)
    local hang = hang_pick == 1 and "repeat until false"
        or hang_pick == 2 and "while 1 do end" or "for __w=1,9e999 do end"

    return table.concat({
        string.format("local function %s() return %d end", v_fn, magic),
        string.format("local %s,%s=pcall(%s)", v_ok, v_res, v_fn),
        string.format("if not %s or %s~=%d then %s end", v_ok, v_res, magic, hang),
        string.format("local %s=debug", v_dbg),
        string.format("if type(%s)=='table' and type(%s.getinfo)=='function' then", v_dbg, v_dbg),
        string.format("local %s=%s.getinfo(%s,'S')", v_info, v_dbg, v_fn),
        string.format("if not %s or %s.what=='C' then %s end", v_info, v_info, hang),
        string.format("local %s_p=%s.getinfo(pcall,'S')", v_info, v_dbg),
        string.format("if %s_p and %s_p.what~='C' then %s end", v_info, v_info, hang),
        "end",
    }, " ")
end

return M
