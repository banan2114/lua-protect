-- Control Flow Flattening (CFF) wrapper for plain Lua code.
-- Wraps a chunk in a seed-shuffled state machine (`while` + `if/elseif`) with
-- decoy states so linear code in `--preset fast` or plain-mode functions
-- presents a non-trivial control-flow graph.

local lexer = require("tools.lexer")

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

local function wrap_body(body, rng)
    local v_state = gen_name(rng)
    local v_acc = gen_name(rng)
    local s_init = rng(8000) + 1000
    local s_real = s_init + rng(900) + 100
    local s_done = s_real + rng(900) + 100
    local s_decoy1 = s_done + rng(900) + 100
    local s_decoy2 = s_decoy1 + rng(900) + 100

    local order = rng(3)
    local branches
    if order == 1 then
        branches = string.format(
            "if %s==%d then %s=%s+1 %s=%d elseif %s==%d then %s=%s*2 %s=%d elseif %s==%d then %s=%s-1 %s=%d elseif %s==%d then %s=%d\n%s\nend",
            v_state, s_init, v_acc, v_acc, v_state, s_real,
            v_state, s_decoy1, v_acc, v_acc, v_state, s_decoy2,
            v_state, s_decoy2, v_acc, v_acc, v_state, s_done,
            v_state, s_real, v_state, s_done, body)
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
        "local %s,%s=%d,0 while %s~=%d do %s end",
        v_state, v_acc, s_init, v_state, s_done, branches)
end

-- Wraps each function body and the top-level chunk in a flattened state machine
-- while preserving `#!` shebangs, varargs (`...`), and `return` semantics.
function M.flatten(source, seed)
    local rng = make_rng(seed)

    local shebang = ""
    local body = source
    if body:sub(1, 2) == "#!" then
        local nl = body:find("\n", 1, true)
        if nl then
            shebang = body:sub(1, nl)
            body = body:sub(nl + 1)
        end
    end

    -- Per-function CFF: wrap the body of each `function(...) ... end`
    local tokens = lexer.lex(body)
    local i = 1
    while i <= #tokens do
        local t = tokens[i]
        if t.kind == "word" and t.raw == "function" then
            -- Find the closing `)` of the parameter list
            local j = i + 1
            while j <= #tokens and tokens[j].raw ~= "(" do j = j + 1 end
            if j <= #tokens then
                local pdepth = 1
                j = j + 1
                while j <= #tokens and pdepth > 0 do
                    if tokens[j].raw == "(" then pdepth = pdepth + 1
                    elseif tokens[j].raw == ")" then pdepth = pdepth - 1 end
                    j = j + 1
                end
                local body_start = j
                -- Find matching `end`
                local depth = 1
                local k = body_start
                while k <= #tokens and depth > 0 do
                    local tk = tokens[k]
                    if tk.kind == "word" then
                        if tk.raw == "function" or tk.raw == "if" or tk.raw == "do" or tk.raw == "repeat" then
                            depth = depth + 1
                        elseif tk.raw == "end" or tk.raw == "until" then
                            depth = depth - 1
                            if depth == 0 then break end
                        end
                    end
                    k = k + 1
                end
                if depth == 0 and k > body_start then
                    local inner_parts = {}
                    for m = body_start, k - 1 do
                        inner_parts[#inner_parts + 1] = tokens[m].replacement or tokens[m].raw
                        tokens[m].replacement = ""
                    end
                    local inner_src = table.concat(inner_parts, " ")
                    tokens[body_start].replacement = " " .. wrap_body(inner_src, rng) .. " "
                end
            end
        end
        i = i + 1
    end
    body = lexer.to_source(tokens)

    return shebang .. wrap_body(body, rng)
end

return M
