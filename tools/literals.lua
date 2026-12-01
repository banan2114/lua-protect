-- Mixed codecs for the byte strings that end up as Lua literals.
--
-- Every ciphertext in the artifact is a Lua string literal, so the bytes have
-- to be written down in *some* form. Until now there was exactly one form:
-- every byte as `\ddd`. That is a gift to anyone writing a front-end: a regex
-- for three-digit escapes turns the artifact into the ciphertext table, and the
-- shape (one long escaped literal per entry, four characters per byte) is the
-- same in every release.
--
-- This module keeps the same bytes but varies the form, per build and per
-- literal:
--
--   esc    -- every byte as `\ddd` (the old form, still drawn sometimes)
--   raw    -- printable bytes as themselves, the rest as `\ddd`
--   split  -- `esc` cut into chunks joined with `..`
--   mixed  -- chunks of `esc` or `raw`, drawn per literal
--
-- Nothing here is a new cipher: the literal still evaluates to the same string,
-- the decoder does not change. What changes is that one extractor no longer
-- recovers the table, and that two builds do not share its shape.
--
-- All forms stay inside Lua 5.1 syntax on purpose (no `\xNN`): a host that is
-- not LuaJIT would read `\x41` as four literal characters, and a silent
-- corruption is worse than a form an analyst can spell out.

local M = {}

local QUOTE, BACKSLASH = 34, 92

local function is_plain(byte)
    return byte >= 32 and byte <= 126 and byte ~= QUOTE and byte ~= BACKSLASH
end

local function escape_byte(byte)
    return string.format("\\%03d", byte)
end

-- Bodies take the sealed bytes as an array of values (what the ciphers return),
-- not as a string: `\ddd` for every byte, including quotes and backslashes, so
-- the form is unambiguous in any Lua 5.1. This is the shape older releases used.
local function esc_body(bytes)
    local out = {}
    for i = 1, #bytes do out[i] = escape_byte(bytes[i]) end
    return table.concat(out)
end

-- Printable bytes verbatim, everything else escaped. On random ciphertext this
-- is ~2.9 characters per byte instead of 4, and it reads as noise rather than
-- as a table of byte values.
local function raw_body(bytes)
    local out = {}
    for i = 1, #bytes do
        local byte = bytes[i]
        out[i] = is_plain(byte) and string.char(byte) or escape_byte(byte)
    end
    return table.concat(out)
end

local BODIES = { esc = esc_body, raw = raw_body }

-- Cut a body into chunks joined with `..`. Cuts happen on token boundaries
-- only: an escape is four characters, and splitting `\012` into `\01".."2`
-- would quietly change the bytes. Chunk lengths are drawn, so neither the
-- fragment count nor their lengths repeat between builds.
-- Piece count is bounded, not piece length: the parser nests one level per
-- `..` in a chain, and LuaJIT gives up at ~200 of them (measured: a 4 KB
-- literal cut every ten characters made the artifact uncompilable). So a big
-- literal becomes a few dozen pieces, each one long.
local function split_body(body, draw, wanted)
    -- An empty body still has to be a literal: without this the entry would be
    -- `{nonce,nonce,nonce,}` and the decoder would read nil as its payload.
    if #body == 0 then return '""' end
    if wanted < 2 or #body < 24 then return '"' .. body .. '"' end
    local target = math.max(8, math.ceil(#body / wanted))
    local pieces, start, position, count = {}, 1, 1, 0
    local goal = target + draw(math.max(2, math.floor(target / 3))) - 1
    while position <= #body do
        local step = (body:sub(position, position) == "\\") and 4 or 1
        position = position + step
        count = count + step
        if count >= goal and position <= #body then
            pieces[#pieces + 1] = '"' .. body:sub(start, position - 1) .. '"'
            start = position
            count = 0
            goal = target + draw(math.max(2, math.floor(target / 3))) - 1
        end
    end
    if start <= #body then pieces[#pieces + 1] = '"' .. body:sub(start) .. '"' end
    return table.concat(pieces, "..")
end

local FORMS = { "esc", "raw", "split", "mixed" }

-- A coder turns bytes into a Lua expression. It also remembers the forms it
-- draws from, so the build summary can say which ones this release uses.
function M.coder(draw, wanted)
    wanted = wanted or "auto"
    if wanted ~= "auto" and not BODIES[wanted] and wanted ~= "split" and wanted ~= "mixed" then
        error("string_literal must be 'auto', 'esc', 'raw', 'split' or 'mixed'", 3)
    end
    local primary, secondary, share
    if wanted == "auto" then
        -- Two forms per build, the second one on about a third of the literals:
        -- enough that one extractor never covers a whole table, without paying
        -- for a chunk join on every entry.
        primary = FORMS[draw(#FORMS)]
        secondary = FORMS[draw(#FORMS)]
        if secondary == primary then secondary = (primary == "esc") and "raw" or "esc" end
        share = 3
    else
        primary, secondary, share = wanted, wanted, 1
    end

    local function encode(form, bytes)
        if form == "split" then return split_body(esc_body(bytes), draw, 3 + draw(6)) end
        if form == "mixed" then
            local body = (draw(2) == 1) and esc_body(bytes) or raw_body(bytes)
            return split_body(body, draw, 3 + draw(6))
        end
        return '"' .. BODIES[form](bytes) .. '"'
    end

    -- Lua functions cannot carry fields, and the summary wants the label, so
    -- the coder is a callable table.
    return setmetatable({
        forms = { primary, secondary },
        label = (primary == secondary) and primary or (primary .. "+" .. secondary),
    }, {
        __call = function(_, bytes)
            local form = primary
            if secondary ~= primary and draw(share) == 1 then form = secondary end
            return encode(form, bytes)
        end,
    })
end

M.forms = FORMS
M.bodies = BODIES
M.is_plain = is_plain

return M
