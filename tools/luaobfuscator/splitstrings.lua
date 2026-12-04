-- Token-aware string literal splitter.
-- Splits plain quoted string literals into concatenated fragments before
-- string encryption, so decrypting a single entry in the string table does
-- not immediately reveal the full string.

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

local KEYWORDS = {
    ["and"] = true, ["or"] = true, ["not"] = true, ["return"] = true,
    ["then"] = true, ["else"] = true, ["elseif"] = true, ["do"] = true,
    ["in"] = true, ["until"] = true, ["while"] = true, ["if"] = true,
}

local function prev_significant(tokens, idx)
    for i = idx - 1, 1, -1 do
        local k = tokens[i].kind
        if k ~= "space" and k ~= "comment" then return tokens[i] end
    end
    return nil
end

function M.mutate(tokens, seed)
    local rng = make_rng(seed)
    for i, token in ipairs(tokens) do
        if token.kind == "string" and not token.replacement then
            local raw = token.raw
            local quote = raw:sub(1, 1)
            if (quote == '"' or quote == "'") and #raw >= 10 and not raw:find("\\", 1, true) then
                local prev = prev_significant(tokens, i)
                local is_sugar_call = prev and (
                    (prev.kind == "word" and not KEYWORDS[prev.raw])
                    or prev.raw == ")" or prev.raw == "]" or prev.raw == "}")
                if not is_sugar_call then
                    local inner = raw:sub(2, -2)
                    if #inner >= 8 then
                        local cut1 = rng(math.floor(#inner / 2) - 1) + 1
                        local p1 = inner:sub(1, cut1)
                        local p2 = inner:sub(cut1 + 1)
                        if #inner >= 14 then
                            local cut2 = cut1 + rng(math.floor((#inner - cut1) / 2)) + 1
                            if cut2 < #inner then
                                p2 = inner:sub(cut1 + 1, cut2)
                                local p3 = inner:sub(cut2 + 1)
                                token.replacement = string.format("(%s%s%s..%s%s%s..%s%s%s)",
                                    quote, p1, quote, quote, p2, quote, quote, p3, quote)
                            else
                                token.replacement = string.format("(%s%s%s..%s%s%s)",
                                    quote, p1, quote, quote, p2, quote)
                            end
                        else
                            token.replacement = string.format("(%s%s%s..%s%s%s)",
                                quote, p1, quote, quote, p2, quote)
                        end
                    end
                end
            end
        end
    end
end

return M
