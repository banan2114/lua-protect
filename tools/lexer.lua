-- Shared token-aware Lua lexer.
-- Used by the source obfuscator, the VM output polisher and the tests.
local M = {}

local function fail(message, line, col)
    error(string.format("luaobfuscator:%d:%d: %s", line, col, message), 0)
end

local function lex(source)
    -- A UTF-8 BOM is not valid Lua; strip it instead of failing on it.
    if source:sub(1, 3) == "\239\187\191" then source = source:sub(4) end
    local tokens, i, line, col, n = {}, 1, 1, 1, #source
    local function advance(count)
        local text = source:sub(i, i + count - 1)
        for j = 1, #text do
            if text:sub(j, j) == "\n" then line, col = line + 1, 1 else col = col + 1 end
        end
        i = i + count
        return text
    end
    local function add(kind, raw, value, at_line, at_col)
        tokens[#tokens + 1] = { kind = kind, raw = raw, value = value, line = at_line, col = at_col }
    end
    local function long_open(at)
        local eq = source:match("^%[(=*)%[", at)
        return eq and ("[" .. eq .. "["), eq
    end
    local function scan_quoted(quote, at_line, at_col)
        local start = i
        advance(1)
        while i <= n do
            local c = source:sub(i, i)
            if c == quote then
                advance(1)
                return source:sub(start, i - 1)
            elseif c == "\\" then
                advance(1)
                if i <= n then
                    if source:sub(i, i + 1) == "\r\n" then advance(2)
                    else advance(1) end
                end
            elseif c == "\n" or c == "\r" then
                fail("newline in quoted string", at_line, at_col)
            else
                advance(1)
            end
        end
        fail("unfinished quoted string", at_line, at_col)
    end
    local function scan_long(eq, at_line, at_col)
        local start = i
        local opener = "[" .. eq .. "["
        advance(#opener)
        local closer = "]" .. eq .. "]"
        local at = source:find(closer, i, true)
        if not at then fail("unfinished long string/comment", at_line, at_col) end
        advance(at - i + #closer)
        return source:sub(start, i - 1)
    end
    -- Matching from the token start (string.match with an init position and a
    -- leading `^`) keeps this linear: `source:sub(i)` copies the whole tail and
    -- made lexing quadratic on large inputs.
    local function with_int64_suffix(candidate)
        -- LuaJIT's int64 literals: a decimal or hex integer with `LL`/`ULL`
        -- attached. The suffix is part of the token, not the name next to it:
        -- split in two, `1LL` is "number 1, then a stray identifier LL", which
        -- every consumer here rejects as a syntax error while the host runs it.
        if not candidate then return nil end
        local suffix = source:match("^[uU]?[lL][lL]", i + #candidate)
        if not suffix then return candidate end
        local full = candidate .. suffix
        -- Not every suffix combines with every spelling (`1e10LL` and
        -- `0x1p4LL` are malformed for the host too), so the host is the judge:
        -- if it refuses, the text stays a plain number and the existing error
        -- path keeps the message it had.
        local chunk = loadstring("return " .. full)
        if chunk and pcall(chunk) then return full end
        return candidate
    end
    local function scan_number()
        local patterns = {
            "^(0[xX][%da-fA-F]+%.[%da-fA-F]*[pP][%+%-]?%d+)",
            "^(0[xX][%da-fA-F]+[pP][%+%-]?%d+)",
            "^(0[xX][%da-fA-F]+%.[%da-fA-F]*)",
            "^(0[xX][%da-fA-F]+)",
            "^(%d+%.%d*[eE][%+%-]?%d+)",
            "^(%d+[eE][%+%-]?%d+)",
            "^(%.%d+[eE][%+%-]?%d+)",
        }
        for _, pattern in ipairs(patterns) do
            local candidate = source:match(pattern, i)
            if candidate then return with_int64_suffix(candidate) end
        end
        if source:sub(i, i + 1) ~= ".." then
            local decimal = source:match("^(%d+%.%d*)", i)
            if decimal then return with_int64_suffix(decimal) end
        end
        return with_int64_suffix(source:match("^(%d+)", i) or source:match("^(%.%d+)", i))
    end
    local operators = { "...", "..", "==", "~=", "<=", ">=", "::", "<<", ">>" }

    while i <= n do
        local c = source:sub(i, i)
        if c:match("%s") then
            advance(1)
        elseif i == 1 and source:sub(i, i + 1) == "#!" then
            local eol = source:find("\n", i, true)
            advance(eol and (eol - i) or (n - i + 1))
        elseif source:sub(i, i + 1) == "--" then
            local at_line, at_col = line, col
            advance(2)
            local opener, eq = long_open(i)
            if opener then scan_long(eq, at_line, at_col)
            else
                local eol = source:find("\n", i, true)
                advance(eol and (eol - i) or (n - i + 1))
            end
        elseif c == "'" or c == '"' then
            local at_line, at_col = line, col
            local raw = scan_quoted(c, at_line, at_col)
            add("string", raw, nil, at_line, at_col)
        elseif c == "[" and long_open(i) then
            local at_line, at_col = line, col
            local _, eq = long_open(i)
            local raw = scan_long(eq, at_line, at_col)
            add("longstring", raw, nil, at_line, at_col)
        elseif c:match("[%a_]") then
            local at_line, at_col = line, col
            local raw = source:match("^([%a_][%w_]*)", i)
            advance(#raw)
            add("word", raw, nil, at_line, at_col)
        elseif c:match("%d") or (c == "." and source:sub(i + 1, i + 1):match("%d")) then
            local at_line, at_col = line, col
            local raw = scan_number()
            if not raw then fail("invalid number", at_line, at_col) end
            advance(#raw)
            add("number", raw, nil, at_line, at_col)
        else
            local at_line, at_col = line, col
            local raw
            for _, op in ipairs(operators) do
                if source:sub(i, i + #op - 1) == op then raw = op; break end
            end
            if not raw then
                if c:match("[%+%-%*/%%%^#=<>%(%)%{%}%[%],;:.&|~]") then raw = c
                else fail("unsupported character " .. string.format("%q", c), at_line, at_col) end
            end
            advance(#raw)
            add("symbol", raw, nil, at_line, at_col)
        end
    end
    return tokens
end

local function needs_space(previous, current)
    local left, right = previous.raw, current.raw
    local a, b = left:sub(-1), right:sub(1, 1)
    if a:match("[%w_]") and b:match("[%w_]") then return true end
    if previous.kind == "number" and (b:match("[%w_.]") or right:sub(1, 2) == "..") then return true end
    if (a == "-" and b == "-") or (a == "." and b == ".") or
        (a == ":" and b == ":") or (a == "=" and b == "=") or
        (a == "~" and b == "=") or (a == "<" and (b == "=" or b == "<")) or
        (a == ">" and (b == "=" or b == ">")) or (a == "/" and b == "/") or
        (a == "[" and (b == "[" or b == "=")) then
        return true
    end
    if a == "=" and b == "[" then return true end
    return false
end
--- Serialize tokens back to source, keeping token boundaries intact.
--- Uses token.replacement when present (numeric mangling).
---
--- Line breaks are preserved by default: the compiler records one source line
--- per instruction, and a re-emitted program that is a single line makes every
--- runtime error say `:1`. Text that ends up in the artifact itself (the
--- loader) asks for `compact` instead, because its shape is part of the cover.
---@param tokens table
---@param options table|nil `{ compact = true }` to squeeze everything onto one line
---@return string
function M.to_source(tokens, options)
    local compact = options and options.compact
    -- Start at line 1, not at "whatever the first token says": a script with a
    -- shebang loses that line here (the lexer drops it), and without the offset
    -- every line in the re-emitted text is one short.
    local out, previous, next_line = {}, nil, 1
    for _, token in ipairs(tokens) do
        local text = token.replacement or token.raw
        local current = { raw = text, kind = token.kind }
        local broke = false
        if not compact and token.line and next_line and token.line > next_line then
            out[#out + 1] = string.rep("\n", token.line - next_line)
            broke = true
        end
        if not broke and previous and needs_space(previous, current) then out[#out + 1] = " " end
        out[#out + 1] = text
        previous = current
        if token.line then
            -- A token can carry newlines of its own (long strings and long
            -- comments keep their raw text), so the next expected line is the
            -- token's line plus what it already emitted.
            next_line = token.line
            if text:find("\n", 1, true) then
                next_line = next_line + select(2, text:gsub("\n", ""))
            end
        end
    end
    return table.concat(out)
end

M.lex = lex
M.needs_space = needs_space

return M
