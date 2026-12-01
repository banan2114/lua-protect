-- Shape camouflage: print the artifact the way ordinary Lua is printed.
--
-- What this is for: the artifact is a text file, and everything a scanner or a
-- person decides about it before running it comes from its shape. The emitter
-- is a code generator -- the polisher re-lexes the loader and writes it back
-- without whitespace, so a release used to be one 44 KB line of `local
-- __r,__a,__k,...`. One enormous line is a fingerprint on its own: no human
-- writes that, and "this file is one line" is enough for a reader to stop
-- reading it as software and start reading it as a payload.
--
-- So this pass does three things, none of which changes behaviour:
--
--   * line breaks and indentation at block keywords, wrapped to a normal width;
--   * a long string literal is split into `..`-joined pieces, one per line --
--     the payload stops being one 22 KB token and reads as a table of data;
--   * the body is framed as a module with one entry point, so the top of the
--     file reads as a library rather than as a script that starts with
--     `local __r,__a,__k,`.
--
-- What it does *not* do, because saying otherwise would be a lie: it does not
-- stop anyone. The bytecode under it is the same bytecode, `luajit -bl` prints
-- the same thing, and the reader who gets past the first screen sees exactly
-- what they saw before. It raises the cost of the *automated* first pass --
-- shape heuristics, "is this a generated blob" rules, a reviewer's five-second
-- judgement -- and that is all it claims.
--
-- The frame is the only part with a semantic edge: `debug.getinfo(1,'f')`
-- inside the body now answers the entry function instead of the chunk, and the
-- chunk's own `...` becomes the entry function's `...` (passed straight
-- through, so arguments survive). Everything else is whitespace and `..`
-- between two halves of the same string.

local lexer = require("tools.lexer")

local M = {}

M.DEFAULT_WIDTH = 100
M.DEFAULT_CHUNK = 200

-- ---------------------------------------------------------------------------
-- Splitting one quoted literal into pieces, at escape boundaries only.
--
-- The pieces are cut on the raw text, not on the decoded value, so the bytes
-- of the release stay the bytes they were: `\203\104` is never cut between the
-- backslash and its digits, and an escape the Lua 5.1 lexer would have read as
-- `\2` followed by `03` is left exactly as written.
-- ---------------------------------------------------------------------------
local function escape_length(body, at)
    local next_char = body:sub(at + 1, at + 1)
    local digits = body:match("^%d%d?%d?", at + 1)
    if digits then return 1 + #digits end
    if next_char == "x" then
        local hex = body:match("^%x%x?", at + 2)
        if hex then return 2 + #hex end
    end
    return 2
end

--- Split `raw` (a complete quoted literal, quotes included) into pieces of about
--- `chunk` bytes of *literal text* each. Raw, not decoded: `\236` is four bytes
--- on disk for one byte of payload, and a row should be as wide on screen as it
--- is on disk. Short literals come back unchanged.
function M.split_literal(raw, chunk)
    chunk = chunk or M.DEFAULT_CHUNK
    local quote = raw:sub(1, 1)
    if quote ~= '"' and quote ~= "'" then return { raw } end
    local body = raw:sub(2, -2)
    if #body <= chunk then return { raw } end
    local pieces, current, length, at = {}, {}, 0, 1
    while at <= #body do
        local unit
        if body:sub(at, at) == "\\" then
            local size = escape_length(body, at)
            unit = body:sub(at, at + size - 1)
        else
            unit = body:sub(at, at)
        end
        current[#current + 1] = unit
        length = length + #unit
        at = at + #unit
        if length >= chunk and at <= #body then
            pieces[#pieces + 1] = quote .. table.concat(current) .. quote
            current, length = {}, 0
        end
    end
    if #current > 0 then pieces[#pieces + 1] = quote .. table.concat(current) .. quote end
    return pieces
end

-- ---------------------------------------------------------------------------
-- Printing.
--
-- A newline is whitespace to the Lua parser everywhere a token boundary is, so
-- the printer only has to keep tokens intact; the layout is then free to be
-- what ordinary code looks like. Indentation follows the block keywords, and a
-- line is closed when it would pass `width`.
-- ---------------------------------------------------------------------------
local OPENS = { ["do"] = true, ["then"] = true, ["repeat"] = true, ["function"] = true }
local CLOSES = { ["end"] = true, ["until"] = true, ["elseif"] = true, ["else"] = true }
local MAX_INDENT = 6

-- A flat `..` chain of N pieces is N levels of syntax to Lua (`..` is
-- right-associative), and the parser stops at about 200. A 90 KB embedded module
-- is 450 rows, so the rows are grouped into a balanced tree of parenthesised
-- chains: depth log2(N) + chain length, which stays far below the limit while
-- every row still gets its own line.
local MAX_CHAIN = 32

--- Turn split pieces into printer items: `{text, kind, brk}` where `brk` ends
--- the line after the item.
function M.literal_items(pieces)
    local items = {}
    local function rec(lo, hi)
        if hi - lo + 1 <= MAX_CHAIN then
            for i = lo, hi do
                if i > lo then items[#items + 1] = { text = "..", kind = "symbol", brk = true } end
                items[#items + 1] = { text = pieces[i], kind = "string" }
            end
            return
        end
        local mid = math.floor((lo + hi) / 2)
        items[#items + 1] = { text = "(", kind = "symbol" }
        rec(lo, mid)
        items[#items + 1] = { text = ")", kind = "symbol", brk = true }
        items[#items + 1] = { text = "..", kind = "symbol", brk = true }
        items[#items + 1] = { text = "(", kind = "symbol" }
        rec(mid + 1, hi)
        items[#items + 1] = { text = ")", kind = "symbol" }
    end
    rec(1, #pieces)
    return items
end

local function pieces_of(token, chunk)
    local text = token.replacement or token.raw
    if token.kind ~= "string" or #text <= chunk then return nil end
    local split = M.split_literal(text, chunk)
    if #split < 2 then return nil end
    return split
end

--- Print a token stream: `..`-joined literal pieces, block indentation, and
--- lists folded at commas. `base_indent` is in levels.
function M.print(tokens, opts)
    opts = opts or {}
    local width = opts.width or M.DEFAULT_WIDTH
    local chunk = opts.chunk or M.DEFAULT_CHUNK
    local indent = opts.base_indent or 0
    local out, line = {}, {}
    local col, previous = 0, nil
    local parens = 0
    -- One stack entry per `function`: the paren depth its header started at.
    -- The header ends when `)` brings the depth back down to it, and only then
    -- does the body get its extra level (a stack, not a flag: headers nest
    -- inside argument lists).
    local headers = {}

    local function flush()
        if #line == 0 then return end
        out[#out + 1] = string.rep("  ", math.max(0, math.min(indent, MAX_INDENT))) .. table.concat(line)
        -- `previous` must not survive the break: a word after a word needs a
        -- space, and across a newline that space would land at the start of the
        -- next line and shift every level after it.
        line, col, previous = {}, 0, nil
    end

    -- Lua reads a line starting with `(`, `[`, `{` or a string as a call on the
    -- expression above it, so a break in front of one of those is a parse
    -- change, not a layout choice. When the next token is one of them the line
    -- simply continues.
    local function can_break_before(index)
        local next_token = tokens[index + 1]
        if not next_token then return true end
        local head = (next_token.replacement or next_token.raw):sub(1, 1)
        return head ~= "(" and head ~= "[" and head ~= "{" and head ~= '"' and head ~= "'"
    end

    -- `end` closes an expression as often as a block (`(function() ... end)()`),
    -- so it may only take its own line when what follows is not part of the
    -- same expression.
    local CLOSER_FOLLOW = { [")"] = true, ["]"] = true, ["}"] = true, [","] = true,
        [";"] = true, ["."] = true, [":"] = true }
    local function closer_may_stand_alone(index)
        local next_token = tokens[index + 1]
        if not next_token then return true end
        return not CLOSER_FOLLOW[next_token.replacement or next_token.raw]
    end

    local function put(text, kind)
        if previous and lexer.needs_space(
            { raw = previous.text, kind = previous.kind }, { raw = text, kind = kind }) then
            line[#line + 1] = " "
            col = col + 1
        end
        line[#line + 1] = text
        col = col + #text
        previous = { text = text, kind = kind }
    end

    for index, token in ipairs(tokens) do
        local text = token.replacement or token.raw
        local kind = token.kind
        local closer = kind == "word" and CLOSES[text]
        if closer then
            flush()
            indent = math.max(0, indent - 1)
        end
        local pieces
        if kind == "string" and #text > chunk then
            local split = M.split_literal(text, chunk)
            if #split > 1 then pieces = split end
        end
        if pieces then
            -- The join closes the row and is the break: one piece per line is
            -- what turns a 22 KB token into a table of rows.
            for _, item in ipairs(M.literal_items(pieces)) do
                put(item.text, item.kind)
                if item.brk then flush() end
            end
        else
            put(text, kind)
        end
        if kind == "symbol" then
            if text == "(" then
                parens = parens + 1
            elseif text == ")" then
                if parens > 0 then parens = parens - 1 end
                -- A function header ends at its closing `)`; the body starts on
                -- the next line, one level in. Indenting before this point
                -- would indent the header itself.
                local top = headers[#headers]
                if top and parens == top then
                    headers[#headers] = nil
                    if can_break_before(index) then flush() end
                    indent = indent + 1
                end
            end
        end
        if kind == "word" then
            if text == "function" then
                headers[#headers + 1] = parens      -- indent after its `)`
            elseif text == "do" or text == "then" or text == "repeat" then
                if can_break_before(index) then flush() end
                indent = indent + 1
            elseif text == "else" then
                flush()                            -- `else` on its own line
                indent = indent + 1
            end
        end
        if closer and (text == "end" or text == "else") and closer_may_stand_alone(index) then
            flush()
        end
        if kind == "symbol" and text == ";" and can_break_before(index) then flush() end
        -- Lists fold at commas once a line is over the width; arithmetic does
        -- not fold at all -- a break in the middle of `(a*b+c)/d` reads worse
        -- than the long line it would fix.
        if kind == "symbol" and text == "," and col > width then flush() end
    end
    flush()
    return table.concat(out, "\n")
end

--- Frame a printed body as a module with one entry point.
function M.frame(body, opts)
    opts = opts or {}
    local entry = opts.entry or "open"
    local lines = {}
    lines[#lines + 1] = "local M = {}"
    lines[#lines + 1] = ""
    lines[#lines + 1] = "function M." .. entry .. "(...)"
    lines[#lines + 1] = body
    lines[#lines + 1] = "end"
    lines[#lines + 1] = ""
    lines[#lines + 1] = "return M." .. entry .. "(...)"
    return table.concat(lines, "\n") .. "\n"
end

--- The whole pass. `code` is the artifact as the emitter produced it.
function M.skin(code, opts)
    opts = opts or {}
    if type(code) ~= "string" or code == "" then return code end
    local tokens = lexer.lex(code)
    local framed = opts.frame ~= false
    local body = M.print(tokens, {
        width = opts.width,
        chunk = opts.chunk,
        base_indent = framed and 1 or 0,
    })
    if not framed then return body .. "\n" end
    return M.frame(body, { entry = opts.entry })
end

-- ---------------------------------------------------------------------------
-- Shape metrics: the numbers the report quotes, so a claim about "looking like
-- ordinary code" is a measurement and not a feeling.
-- ---------------------------------------------------------------------------
function M.metrics(text)
    local lines, longest, over_200, total = 0, 0, 0, 0
    for line in (text .. "\n"):gmatch("([^\n]*)\n") do
        lines = lines + 1
        local size = #line
        total = total + size
        if size > longest then longest = size end
        if size > 200 then over_200 = over_200 + 1 end
    end
    return {
        bytes = #text,
        lines = lines,
        longest_line = longest,
        lines_over_200 = over_200,
        mean_line = lines > 0 and total / lines or 0,
        -- How much of the file a reader gets through on one screenful of the
        -- longest line: a release that is one line scores 1.0.
        one_line = #text > 0 and longest / #text or 0,
    }
end

return M
