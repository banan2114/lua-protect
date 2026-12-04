-- Control Flow Flattening (CFF) wrapper for plain Lua code.
-- Wraps a chunk in a seed-shuffled state machine (`while` + `if/elseif`) with
-- decoy states so linear code in `--preset fast` or plain-mode functions
-- presents a non-trivial control-flow graph.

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

-- Wraps `source` in a flattened state machine while preserving `#!` shebangs,
-- varargs (`...`), and `return` semantics.
function M.flatten(source, seed)
    local rng = make_rng(seed)
    local v_state = gen_name(rng)
    local v_acc = gen_name(rng)
    local s_init = rng(8000) + 1000
    local s_real = s_init + rng(900) + 100
    local s_done = s_real + rng(900) + 100
    local s_decoy1 = s_done + rng(900) + 100
    local s_decoy2 = s_decoy1 + rng(900) + 100

    local shebang = ""
    local body = source
    if body:sub(1, 2) == "#!" then
        local nl = body:find("\n", 1, true)
        if nl then
            shebang = body:sub(1, nl)
            body = body:sub(nl + 1)
        end
    end

    local states = {
        string.format("if %s==%d then %s=%s+1 %s=%d", v_state, s_init, v_acc, v_acc, v_state, s_real),
        string.format("elseif %s==%d then %s=%s*2 %s=%d", v_state, s_decoy1, v_acc, v_acc, v_state, s_decoy2),
        string.format("elseif %s==%d then %s=%s-1 %s=%d", v_state, s_decoy2, v_acc, v_acc, v_state, s_done),
        string.format("elseif %s==%d then %s=%d\n%s\nend", v_state, s_real, v_state, s_done, body),
    }

    -- Put the real state in a seed-chosen position among the elseif branches.
    local order = rng(3)
    local branches
    if order == 1 then
        branches = states[1] .. " " .. states[2] .. " " .. states[3] .. " " .. states[4]
    elseif order == 2 then
        branches = string.format(
            "if %s==%d then %s=%s*2 %s=%d elseif %s==%d then %s=%s+1 %s=%d elseif %s==%d then %s=%d\n%s\nelseif %s==%d then %s=%s-1 %s=%d end",
            v_state, s_decoy1, v_acc, v_acc, v_state, s_decoy2,
            v_state, s_init, v_acc, v_acc, v_state, s_real,
            v_state, s_real, v_state, s_done, body,
            v_state, s_decoy2, v_acc, v_acc, v_state, s_done)
    else
        branches = string.format(
            "if %s==%d then %s=%s+1 %s=%d elseif %s==%d then %s=%d\n%s\nelseif %s==%d then %s=%s*2 %s=%d elseif %s==%d then %s=%s-1 %s=%d end",
            v_state, s_init, v_acc, v_acc, v_state, s_real,
            v_state, s_real, v_state, s_done, body,
            v_state, s_decoy1, v_acc, v_acc, v_state, s_decoy2,
            v_state, s_decoy2, v_acc, v_acc, v_state, s_done)
    end

    return string.format(
        "%slocal %s,%s=%d,0 while %s~=%d do %s end",
        shebang, v_state, v_acc, s_init, v_state, s_done, branches)
end

return M
