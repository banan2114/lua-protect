-- Numeric literal mangling shared by the source obfuscator and the loader
-- polish. Every non-negative integer it can rewrite exactly is replaced by an
-- arithmetic expression built from the seed, so constant keys and sizes are no
-- longer readable numbers.
local M = {}

function M.mutate(tokens, seed)
    local state = math.floor(seed) % 2147483647
    if state == 0 then state = 1 end
    local function random(limit)
        state = (state * 48271) % 2147483647
        return state % limit + 1
    end
    local max_exact = 9007199254740991

    for i, token in ipairs(tokens) do
        if token.kind == "number" then
            local raw = token.raw
            local next_token = tokens[i + 1]
            local has_ffi_suffix = next_token and next_token.kind == "word" and
                next_token.raw:match("^[uU]?[lL][lL]$")
            local is_integer_spelling = raw:match("^%d+$") or raw:match("^0[xX]%x+$")
            local value = is_integer_spelling and tonumber(raw) or nil
            if value and not has_ffi_suffix and value == math.floor(value) and value >= 0 and
                value <= math.floor((max_exact - 512) / 9) then
                local n = string.format("%.0f", value)
                local scale, offset = random(8) + 1, random(53)
                local salt, shape = random(83) + 6, random(4)
                if shape == 1 then
                    token.replacement = string.format("(((%s+%d)*%d-%d)/%d)", n, offset, scale,
                        offset * scale, scale)
                elseif shape == 2 then
                    token.replacement = string.format("(((%s*%d+%d)-%d)/%d)", n, scale, salt,
                        salt, scale)
                elseif shape == 3 then
                    token.replacement = string.format("(((%s-%d)*%d+%d)/%d)", n, offset, scale,
                        offset * scale, scale)
                else
                    local extra = random(37) + 3
                    token.replacement = string.format("((((%s+%d)*%d+%d)-%d)/%d-%d)",
                        n, extra, scale, salt, salt, scale, extra)
                end
            end
        end
    end
end

return M
