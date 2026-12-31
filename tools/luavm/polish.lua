-- Post-processing for emitted VM source.
-- The VM runtime is generated with readable internal identifiers (__run,
-- __protos, __decode, ...). A stable set of names is a free fingerprint for
-- analysts and pattern-matching tools, so release builds re-run the
-- scope-aware renamer over the whole runtime before it is written out.
local lexer  = require("tools.lexer")
local rename = require("tools.luaobfuscator.rename")

local M = {}

--- Rename every resolvable local/parameter in generated VM source.
--- String literals (embedded compiler source, debug names, error text) are
--- untouched because the lexer keeps them as single tokens.
---
--- With `number_seed` the integer literals are rewritten into arithmetic in the
--- same pass: the caller used to lex the text a second time just for that, and
--- both passes work on the same token stream.
---@param source string
---@param seed number
---@param number_seed number|nil
---@return string source
---@return number renamed
local function rename_runtime_impl(source, seed, number_seed)
    local tokens = lexer.lex(source)
    local renamed = rename.rename(tokens, seed)
    if number_seed then require("tools.luaobfuscator.numbers").mutate(tokens, number_seed) end
    -- The loader is the only text a reader sees in the clear: keep it on one
    -- line (shape, see docs/shape.md); the spaces this drops are re-added by
    -- needs_space where the syntax requires them.
    return lexer.to_source(tokens, { compact = true }), renamed
end

-- Per-process memo. rename_runtime is a pure function of (source, seed,
-- number_seed): the lexer, the renamer and the number mutator draw everything
-- from the explicit seeds, nothing from global or per-process state, so a
-- repeat of the same triple can only produce what the uncached call would.
-- Repeated builds of the same (program, seed, options) re-polish byte-identical
-- runtime and loader texts (~20 KB each), which is ~40-50 ms of the build;
-- the key is the full text itself, so the memo cannot conflate two texts that
-- differ anywhere, and the seeds are covered by their own comparison. Bounded:
-- past POLISH_CACHE_MAX distinct texts the table resets (a build only ever
-- polishes a handful of large texts; keeping them is the win). This is a
-- build-host optimization; it changes no emitted byte.
local polish_cache = {}
local polish_cache_texts = 0
local POLISH_CACHE_MAX = 8
function M.rename_runtime(source, seed, number_seed)
    local inner = polish_cache[source]
    local key = tostring(seed) .. "/" .. tostring(number_seed)
    if inner and inner[key] then
        local hit = inner[key]
        return hit[1], hit[2]
    end
    local out, renamed = rename_runtime_impl(source, seed, number_seed)
    if not inner then
        polish_cache_texts = polish_cache_texts + 1
        if polish_cache_texts > POLISH_CACHE_MAX then
            polish_cache, polish_cache_texts = {}, 1
        end
        inner = {}
        polish_cache[source] = inner
    end
    inner[key] = { out, renamed }
    return out, renamed
end

return M
