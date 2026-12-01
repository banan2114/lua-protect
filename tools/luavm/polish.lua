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
function M.rename_runtime(source, seed, number_seed)
    local tokens = lexer.lex(source)
    local renamed = rename.rename(tokens, seed)
    if number_seed then require("tools.luaobfuscator.numbers").mutate(tokens, number_seed) end
    return lexer.to_source(tokens), renamed
end

return M
