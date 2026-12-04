-- Proxy-accessor pass for local constant initializations.
-- Wraps simple `local x = <literal>` initializers in a table-backed proxy
-- call with a seed-derived key, obscuring direct constant assignments.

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

local function next_sig(tokens, idx)
    for i = idx + 1, #tokens do
        local k = tokens[i].kind
        if k ~= "space" and k ~= "comment" then return i, tokens[i] end
    end
    return nil, nil
end

function M.mutate(tokens, seed)
    local rng = make_rng(seed)
    local fn_name = gen_name(rng)
    local p_val = gen_name(rng)
    local p_key = gen_name(rng)
    local p_tbl = gen_name(rng)
    local changed = false

    for i = 1, #tokens do
        local t = tokens[i]
        if t.kind == "word" and t.raw == "local" then
            local i_name, t_name = next_sig(tokens, i)
            if t_name and t_name.kind == "word" and t_name.raw ~= "function" then
                local i_eq, t_eq = next_sig(tokens, i_name)
                if t_eq and t_eq.raw == "=" then
                    local i_val, t_val = next_sig(tokens, i_eq)
                    if t_val and not t_val.replacement and (t_val.kind == "number" or t_val.kind == "string" or t_val.raw == "true" or t_val.raw == "false") then
                        local _, t_after = next_sig(tokens, i_val)
                        if not t_after or (t_after.raw ~= "," and t_after.raw ~= "." and t_after.raw ~= ":" and t_after.raw ~= "(" and t_after.raw ~= "[") then
                            local key = rng(9000) + 1000
                            t_val.replacement = string.format("%s(%s,%d)", fn_name, t_val.raw, key)
                            changed = true
                        end
                    end
                end
            end
        end
    end

    if changed then
        local helper = string.format(
            "local %s=setmetatable({},{__call=function(%s,%s,%s) %s[%s]=%s return %s[%s] end}) ",
            fn_name, p_tbl, p_val, p_key, p_tbl, p_key, p_val, p_tbl, p_key)
        table.insert(tokens, 1, { kind = "word", raw = helper })
    end
end

return M
