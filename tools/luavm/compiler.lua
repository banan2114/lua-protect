-- Lua 5.1 subset parser and compiler for the custom VM.
-- The parser emits a compact AST; code generation uses stack bytecode and
-- cell-based locals/upvalues so nested closures share captured variables.
local M = {}

local function syntax(token, message)
    error(string.format("luavm:%d:%d: %s", token.line, token.col, message), 0)
end

local function utf8_encode(cp)
    if cp < 0x80 then return string.char(cp)
    elseif cp < 0x800 then return string.char(0xC0 + math.floor(cp / 0x40), 0x80 + cp % 0x40)
    elseif cp < 0x10000 then return string.char(0xE0 + math.floor(cp / 0x1000), 0x80 + math.floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40)
    elseif cp < 0x200000 then return string.char(0xF0 + math.floor(cp / 0x40000), 0x80 + math.floor(cp / 0x1000) % 0x40, 0x80 + math.floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40)
    elseif cp < 0x4000000 then return string.char(0xF8 + math.floor(cp / 0x400000), 0x80 + math.floor(cp / 0x10000) % 0x40, 0x80 + math.floor(cp / 0x1000) % 0x40, 0x80 + math.floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40)
    else return string.char(0xFC + math.floor(cp / 0x4000000), 0x80 + math.floor(cp / 0x100000) % 0x40, 0x80 + math.floor(cp / 0x10000) % 0x40, 0x80 + math.floor(cp / 0x1000) % 0x40, 0x80 + math.floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40) end
end

-- CfxLua backtick hashes: joaat (Jenkins one-at-a-time) over the lowercased
-- bytes, the same signed value GetHashKey returns on the host. Arithmetic
-- only: this compiler also runs embedded (the dynamic compiler), where a
-- host `bit` library may not exist.
local function joaat32(s)
    local function bxor(a, b)
        local r, m = 0, 1
        for _ = 1, 32 do
            local x, y = a % 2, b % 2
            if x ~= y then r = r + m end
            a = (a - x) / 2; b = (b - y) / 2; m = m * 2
        end
        return r
    end
    local MOD = 4294967296
    local h = 0
    local lower = s:lower()
    for i = 1, #lower do
        h = (h + lower:byte(i)) % MOD
        h = (h + (h * 1024) % MOD) % MOD
        h = bxor(h, math.floor(h / 64))
    end
    h = (h + (h * 8) % MOD) % MOD
    h = bxor(h, math.floor(h / 2048))
    h = (h + (h * 32768) % MOD) % MOD
    if h >= 2147483648 then h = h - MOD end
    return h
end

local function lex(source, dialect)
    local luau = dialect == "luau"
    local lua53 = dialect == "lua53" or dialect == "cfxlua"
    local cfx = dialect == "cfxlua"
    -- Editors on Windows happily prepend a UTF-8 BOM; Lua itself never accepts
    -- it, so drop it instead of failing with "unsupported character".
    if source:sub(1, 3) == "\239\187\191" then source = source:sub(4) end
    local out, i, line, col, n = {}, 1, 1, 1, #source
    -- Luau string interpolation: a stack of suspended strings. While a
    -- frame is live the token loop lexes the interpolated expression as
    -- ordinary tokens (brace depth tracked on the frame) until the `}`
    -- that closes it, then lex_string_chunk resumes the literal text.
    local interp = {}
    local function advance(k)
        local s = source:sub(i, i + k - 1)
        for j = 1, #s do
            if s:sub(j, j) == "\n" then line, col = line + 1, 1 else col = col + 1 end
        end
        i = i + k
        return s
    end
    local function add(kind, value, l, c) out[#out + 1] = { kind = kind, value = value, line = l, col = c } end
    -- One literal chunk of a Luau string. Scans until the closing quote
    -- (frame popped) or an interpolation `{` (frame suspended, interp
    -- token emitted; the main loop resumes this frame at the matching
    -- `}`). Backtick strings are multiline; `\{` reaches the escape
    -- fallback below and lands as a literal `{`.
    local function lex_string_chunk(frame, l, cc)
        local buf = {}
        while i <= n do
            local ch = source:sub(i, i)
            if ch == frame.quote then
                advance(1)
                interp[#interp] = nil
                add("string", table.concat(buf), l, cc)
                return
            end
            if ch == "{" then
                advance(1)
                add("string", table.concat(buf), l, cc)
                add("interp", "{", line, col)
                frame.depth = 0
                return
            end
            if ch == "\n" or ch == "\r" then
                -- Luau interpolated strings are single-line, like quoted ones.
                syntax({ line = l, col = cc }, "newline in quoted string")
            end
            if ch ~= "\\" then buf[#buf + 1] = ch; advance(1)
            else
                advance(1)
                if i > n then syntax({ line = l, col = cc }, "unfinished escape") end
                local esc = source:sub(i, i)
                local map = { a="\a", b="\b", f="\f", n="\n", r="\r", t="\t", v="\v", ["\\"]="\\", ["\""]="\"", ["'"]="'" }
                if map[esc] then buf[#buf + 1] = map[esc]; advance(1)
                elseif esc:match("%d") then
                    local digits = source:match("^(%d%d?%d?)", i)
                    local value = tonumber(digits)
                    if value > 255 then syntax({ line=l, col=cc }, "decimal escape out of range") end
                    buf[#buf + 1] = string.char(value); advance(#digits)
                elseif esc == "x" and source:sub(i + 1, i + 2):match("^%x%x$") then
                    buf[#buf + 1] = string.char(tonumber(source:sub(i + 1, i + 2), 16)); advance(3)
                elseif esc == "u" and dialect ~= "lua51" and source:sub(i + 1, i + 1) == "{" then
                    local hex = source:match("^%{(%x+)%}", i + 1)
                    if not hex then syntax({ line = l, col = cc }, "missing '}' in unicode escape") end
                    local cp = tonumber(hex, 16)
                    if cp > 0x7FFFFFFF then syntax({ line = l, col = cc }, "unicode escape out of range") end
                    buf[#buf + 1] = utf8_encode(cp); advance(#hex + 3)
                elseif esc == "z" then
                    advance(1)
                    while i <= n and source:sub(i, i):match("%s") do advance(1) end
                elseif esc == "\n" or esc == "\r" then
                    local follow = source:sub(i + 1, i + 1)
                    if (esc == "\r" and follow == "\n") or (esc == "\n" and follow == "\r") then
                        advance(2)
                    else
                        advance(1)
                    end
                    buf[#buf + 1] = "\n"
                else buf[#buf + 1] = esc; advance(1) end
            end
        end
        syntax({ line = l, col = cc }, "unfinished string")
    end
    local function lex_quoted(quote, l, cc)
        local buf = {}
        while i <= n and source:sub(i, i) ~= quote do
            local ch = source:sub(i, i)
            if ch == "\n" or ch == "\r" then syntax({ line = l, col = cc }, "newline in quoted string") end
            if ch ~= "\\" then buf[#buf + 1] = ch; advance(1)
            else
                advance(1)
                if i > n then syntax({ line = l, col = cc }, "unfinished escape") end
                local esc = source:sub(i, i)
                local map = { a="\a", b="\b", f="\f", n="\n", r="\r", t="\t", v="\v", ["\\"]="\\", ["\""]="\"", ["'"]="'" }
                if map[esc] then buf[#buf + 1] = map[esc]; advance(1)
                elseif esc:match("%d") then
                    local digits = source:match("^(%d%d?%d?)", i)
                    local value = tonumber(digits)
                    if value > 255 then syntax({ line=l, col=cc }, "decimal escape out of range") end
                    buf[#buf + 1] = string.char(value); advance(#digits)
                elseif esc == "x" and source:sub(i + 1, i + 2):match("^%x%x$") then
                    buf[#buf + 1] = string.char(tonumber(source:sub(i + 1, i + 2), 16)); advance(3)
                elseif esc == "u" and dialect ~= "lua51" and source:sub(i + 1, i + 1) == "{" then
                    local hex = source:match("^%{(%x+)%}", i + 1)
                    if not hex then syntax({ line = l, col = cc }, "missing '}' in unicode escape") end
                    local cp = tonumber(hex, 16)
                    if cp > 0x7FFFFFFF then syntax({ line = l, col = cc }, "unicode escape out of range") end
                    buf[#buf + 1] = utf8_encode(cp); advance(#hex + 3)
                elseif esc == "z" then
                    advance(1)
                    while i <= n and source:sub(i, i):match("%s") do advance(1) end
                elseif esc == "\n" or esc == "\r" then
                    local follow = source:sub(i + 1, i + 1)
                    if (esc == "\r" and follow == "\n") or (esc == "\n" and follow == "\r") then
                        advance(2)
                    else
                        advance(1)
                    end
                    buf[#buf + 1] = "\n"
                else buf[#buf + 1] = esc; advance(1) end
            end
        end
        if source:sub(i, i) ~= quote then syntax({ line=l, col=cc }, "unfinished string") end
        advance(1)
        return table.concat(buf)
    end
    local function long_open(at)
        local eq = source:match("^%[(=*)%[", at)
        return eq and ("[" .. eq .. "["), eq
    end
    while i <= n do
        local c = source:sub(i, i)
        if c:match("%s") then
            advance(1)
        elseif i == 1 and source:sub(i, i + 1) == "#!" then
            -- A script that runs as `./tool.lua` starts with a shebang; Lua
            -- skips one on the first line only. It still counts as a line, or
            -- every line number in the artifact is one short -- and without the
            -- numeric pass (which re-emits the source) this lexer is the one
            -- that sees it, where it used to be "unsupported character".
            local eol = source:find("\n", i, true)
            advance(eol and (eol - i) or (n - i + 1))
        elseif source:sub(i, i + 1) == "--" then
            advance(2)
            local opener, eq = long_open(i)
            if opener then
                advance(#opener)
                local closer = "]" .. eq .. "]"
                local at = source:find(closer, i, true)
                if not at then error("luavm: unfinished long comment", 0) end
                advance(at - i + #closer)
            else
                local eol = source:find("\n", i, true)
                advance(eol and (eol - i) or (n - i + 1))
            end
        elseif luau and c == "}" and #interp > 0 and interp[#interp].depth == 0 then
            local frame = interp[#interp]
            local l, cc = line, col
            advance(1)
            add("interp", "}", l, cc)
            lex_string_chunk(frame, l, cc)
        elseif luau and c == "`" then
            local l, cc = line, col
            interp[#interp + 1] = { quote = c, depth = 0 }
            advance(1)
            lex_string_chunk(interp[#interp], l, cc)
        elseif c == "'" or c == '"' or (cfx and c == "`") then
            local l, cc, quote = line, col, c
            advance(1)
            local value = lex_quoted(quote, l, cc)
            add(cfx and quote == "`" and "hash" or "string", value, l, cc)
        elseif c == "[" and long_open(i) then
            local l, cc = line, col
            local opener, eq = long_open(i)
            advance(#opener)
            local closer = "]" .. eq .. "]"
            local at = source:find(closer, i, true)
            if not at then syntax({ line=l, col=cc }, "unfinished long string") end
            local value = source:sub(i, at - 1)
            -- Lua folds every newline form (\r\n, \n\r, \r) to \n in long strings.
            value = value:gsub("\r\n", "\n"):gsub("\n\r", "\n"):gsub("\r", "\n")
            if value:sub(1,1) == "\n" then value = value:sub(2) end
            advance(at - i + #closer)
            add("string", value, l, cc)
        elseif c:match("[%a_]") then
            local l, cc = line, col
            local word = source:match("^([%a_][%w_]*)", i)
            advance(#word)
            if luau and word == "continue" then add("kw", word, l, cc)
            elseif word == "nil" or word == "true" or word == "false" then add("literal", word, l, cc)
            elseif word == "and" or word == "or" or word == "not" then add("op", word, l, cc)
            elseif ({ ["local"]=1, ["function"]=1, ["if"]=1, ["then"]=1, ["elseif"]=1, ["else"]=1, ["end"]=1, ["while"]=1, ["do"]=1, ["break"]=1, ["return"]=1, ["for"]=1, ["in"]=1, ["repeat"]=1, ["until"]=1 })[word] then add("kw", word, l, cc)
            else add("name", word, l, cc) end
        elseif c:match("%d") or (c == "." and source:sub(i+1,i+1):match("%d")) then
            local l, cc = line, col
            if luau or lua53 then
                local raw = source:match("^(0[xX][%x_]*%.?[%x_]*[pP][%+%-]?[%d_]+)", i)
                    or source:match("^(0[xX][%x_]+)", i)
                    or source:match("^(0[bB][01_]+)", i)
                    or source:match("^(%d[%d_]*%.?[%d_]*[eE][%+%-]?[%d_]+)", i)
                    or source:match("^(%.[%d][%d_]*[eE][%+%-]?[%d_]+)", i)
                    or source:match("^(%d[%d_]*%.?[%d_]*)", i)
                    or source:match("^(%.[%d][%d_]*)", i)
                if not raw then syntax({line=l,col=cc}, "invalid number") end
                local clean = raw:gsub("_", "")
                local is_bin = clean:sub(1, 2):lower() == "0b"
                local value
                if is_bin then
                    value = 0
                    for d in clean:sub(3):gmatch("%d") do value = value * 2 + tonumber(d) end
                else
                    value = tonumber(clean)
                end
                if value == nil then syntax({line=l,col=cc}, "invalid number") end
                advance(#raw)
                if lua53 and type(value) == "number" then
                    -- 5.4 keeps integers and floats apart (math.type, the
                    -- result of // and % on them, printing): the payload
                    -- carries the spelling as a marker constant (like the
                    -- LuaJIT __i64 token below) and the host's tonumber
                    -- rebuilds the right type at load time.
                    -- Vanilla Lua 5.4 tonumber() does not accept 0b..., so
                    -- binary literals are decimalized at build time.
                    local spelling = is_bin and string.format("%.0f", value) or clean
                    add("number", { __num = spelling }, l, cc)
                else
                    add("number", value, l, cc)
                end
            else
            local num = source:match("^(0[xX]%x*%.?%x*[pP][%+%-]?%d+)", i)
                or source:match("^(0[xX]%x+)", i)
                or source:match("^(%d+%.?%d*[eE][%+%-]?%d+)", i)
                or source:match("^(%.%d+[eE][%+%-]?%d+)", i)
                or source:match("^(%d+%.?%d*)", i)
                or source:match("^(%.%d+)", i)
            if not num then syntax({line=l,col=cc}, "invalid number") end
            -- LuaJIT's int64 literals (`1LL`, `0x10ULL`) are integers wider than
            -- a double: the value cannot ride in a Lua number, so the token
            -- carries the source digits and the constant table rebuilds the
            -- cdata at load time. The host is the judge of the spelling (`1e10LL`
            -- and `18446744073709551616LL` are malformed for it too).
            local suffix = source:match("^[uU]?[lL][lL]", i + #num)
            if suffix then
                local probe = loadstring("return " .. num .. suffix)
                if probe and pcall(probe) then
                    advance(#num + #suffix)
                    add("number", { __i64 = num, unsigned = suffix:match("^[uU]") ~= nil }, l, cc)
                else
                    advance(#num); add("number", tonumber(num), l, cc)
                end
            else
                advance(#num); add("number", tonumber(num), l, cc)
            end
            end
        else
            local l, cc = line, col
            local three, two = source:sub(i,i+2), source:sub(i,i+1)
            if three == "..." then advance(3); add("punct", three, l, cc)
            elseif luau and three == "..=" then advance(3); add("op", three, l, cc)
            elseif two == "::" then advance(2); add("punct", two, l, cc)
            elseif luau and two == "->" then advance(2); add("punct", two, l, cc)
            elseif lua53 and two == "//" then advance(2); add("op", two, l, cc)
            elseif luau and ({ ["+="]=1, ["-="]=1, ["*="]=1, ["/="]=1, ["%="]=1, ["^="]=1 })[two] then
                advance(2); add("op", two, l, cc)
            elseif two == "==" or two == "~=" or two == "<=" or two == ">=" or two == ".."
                or two == "<<" or two == ">>" then advance(2); add("op", two, l, cc)
            elseif c:match(luau and "[%(%)%{%}%[%],;.=+%-%*/%%%^#<>:&|~?]" or "[%(%)%{%}%[%],;.=+%-%*/%%%^#<>:&|~]") then
                advance(1)
                if luau and #interp > 0 then
                    if c == "{" then interp[#interp].depth = interp[#interp].depth + 1
                    elseif c == "}" then interp[#interp].depth = interp[#interp].depth - 1 end
                end
                local kind = c:match("[%(%)%{%}%[%],;.:]") and "punct" or "op"
                add(kind, c, l, cc)
            else syntax({line=l,col=cc}, "unsupported character " .. string.format("%q", c)) end
        end
    end
    out[#out+1] = { kind="eof", value="<eof>", line=line, col=col }
    return out
end

-- Lua 5.3 levels: bitwise and/or/xor/shift sit between comparison and
-- concatenation, and unary ops (11) just under `^` (12). The gaps matter: the
-- parser places unary operators by level.
local prec = { ["or"]=1, ["and"]=2, ["=="]=3, ["~="]=3, ["<"]=3, [">"]=3, ["<="]=3, [">="]=3,
    ["|"]=4, ["~"]=5, ["&"]=6, ["<<"]=7, [">>"]=7, [".."] = 8,
    ["+"]=9, ["-"]=9, ["*"]=10, ["/"]=10, ["//"]=10, ["%"] = 10, ["^"]=12 }

local function parse(source, dialect)
    local luau = dialect == "luau"
    local cfx = dialect == "cfxlua"
    local ts, p = lex(source, dialect), 1
    local function peek(k) return ts[p+(k or 0)] end
    local function take() local t=ts[p]; p=p+1; return t end
    local function accept(v) if peek().value==v then return take() end end
    local function expect(v) local t=take(); if t.value~=v then syntax(t,"expected '"..v.."', got '"..tostring(t.value).."'") end; return t end
    local expr, block, statement

    -- Luau types are parsed and thrown away (the VM has no types): every
    -- shape the grammar allows in annotation position is skipped here,
    -- including generics (whose closing `>` may arrive fused as `>>`).
    local parse_type
    local function split_gt()
        local t = peek()
        if t and t.value == ">>" then
            ts[p] = { kind = "op", value = ">", line = t.line, col = t.col + 1 }
            table.insert(ts, p + 1, { kind = "op", value = ">", line = t.line, col = t.col })
        end
    end
    local function expect_gt()
        split_gt()
        local t = take()
        if t.value ~= ">" then syntax(t, "expected '>' in type") end
    end
    local function skip_type_params()
        local depth = 1
        while depth > 0 do
            local t = peek()
            if not t or t.kind == "eof" then syntax(t or ts[#ts], "unterminated type parameter list") end
            split_gt()
            t = take()
            if t.value == "<" then depth = depth + 1
            elseif t.value == ">" then depth = depth - 1 end
        end
    end
    local parse_type_primary
    local function parse_type_postfix()
        parse_type_primary()
        while true do
            if peek().value == "?" then
                take() -- optional-type suffix
            elseif peek().value == "<" then
                take()
                if peek().value ~= ">" then
                    repeat parse_type() until not accept(",")
                end
                expect_gt()
            else break end
        end
    end
    local function parse_type_inter()
        parse_type_postfix()
        while accept("&") do parse_type_postfix() end
    end
    parse_type = function()
        parse_type_inter()
        while accept("|") do parse_type_inter() end
    end
    parse_type_primary = function()
        local t = peek()
        if accept("(") then
            -- Parenthesised type or function-type parameters; a following
            -- `->` makes it a function type.
            if peek().value ~= ")" then
                repeat
                    if accept("...") then
                        if accept(":") then parse_type()
                        elseif peek().value ~= ")" and peek().value ~= "," then parse_type() end
                    elseif peek().kind == "name" and peek(1) and peek(1).value == ":" then
                        take(); take(); parse_type()
                    else
                        parse_type()
                    end
                until not accept(",")
            end
            expect(")")
            if accept("->") then parse_type() end
        elseif accept("{") then
            while peek().value ~= "}" do
                if peek().value == "..." then
                    take() -- rest element in a table type: nothing follows it
                elseif accept("[") then
                    parse_type(); expect("]"); expect(":"); parse_type()
                elseif peek().kind == "name" and peek(1) and (peek(1).value == ":" or peek(1).value == "?") then
                    take(); accept("?"); expect(":"); parse_type()
                else
                    -- A bare element type: `{T}` is the array shorthand.
                    parse_type()
                end
                if not accept(",") and not accept(";") then break end
            end
            expect("}")
        elseif t.kind == "name" and t.value == "typeof" and ts[p + 1] and ts[p + 1].value == "(" then
            take(); take(); expr(1); expect(")")
        elseif t.kind == "string" or t.kind == "number" or t.kind == "literal" then
            take()
        elseif t.kind == "name" then
            take()
            while accept(".") do
                local n = take()
                if n.kind ~= "name" then syntax(n, "expected type name") end
            end
        elseif accept("...") then
            local v = peek().value
            if v ~= ")" and v ~= "," and v ~= ">" and v ~= "|" and v ~= "&" and v ~= "}" then parse_type() end
        elseif accept("-") then
            local n = take()
            if n.kind ~= "number" then syntax(n, "expected number in type") end
        else syntax(t, "expected type") end
    end

    local compound_ops = { ["+="]=1, ["-="]=1, ["*="]=1, ["/="]=1, ["%="]=1, ["^="]=1, ["..="]=1 }
    local tmpn = 0

    local function function_body(tok, method)
        if luau and accept("<") then skip_type_params() end
        expect("(")
        local params, vararg = {}, false
        if peek().value ~= ")" then
            repeat
                if accept("...") then vararg=true; if luau and accept(":") then parse_type() end; break end
                local n=take(); if n.kind~="name" then syntax(n,"expected parameter name") end
                params[#params+1]=n.value
                if luau and accept(":") then parse_type() end
            until not accept(",")
        end
        expect(")")
        if luau and accept(":") then parse_type() end
        if method then table.insert(params,1,"self") end
        local body=block({ ["end"]=true })
        expect("end")
        return { tag="Function", params=params, vararg=vararg, body=body, line=tok.line }
    end

    local function args()
        expect("(")
        local xs={}
        if peek().value~=")" then repeat xs[#xs+1]=expr(1) until not accept(",") end
        expect(")")
        return xs
    end

    local table_constructor
    local function call_arguments()
        if peek().value=="(" then return args() end
        if peek().kind=="string" then local t=take(); return {{tag="Literal",value=t.value,line=t.line,col=t.col}} end
        if peek().kind=="punct" and peek().value=="{" then local t=take(); return {table_constructor(t)} end
        syntax(peek(),"expected function arguments")
    end

    table_constructor=function(tok)
        local fields, array_index = {}, 0
        while peek().value~="}" do
            if accept("[") then
                local key=expr(1); expect("]"); expect("=")
                fields[#fields+1]={ key=key, value=expr(1) }
            elseif peek().kind=="name" and peek(1).value=="=" then
                local key=take(); take()
                fields[#fields+1]={ key={tag="Literal",value=key.value,line=key.line,col=key.col}, value=expr(1) }
            else
                array_index=array_index+1
                fields[#fields+1]={ key={tag="Literal",value=array_index,line=tok.line,col=tok.col}, value=expr(1), array=true }
            end
            if not accept(",") and not accept(";") then break end
            if peek().value=="}" then break end
        end
        expect("}")
        return {tag="Table",fields=fields,line=tok.line,col=tok.col}
    end

    local function primary()
        local t=take()
        local node
        if t.kind=="number" then node={tag="Literal",value=t.value,line=t.line,col=t.col}
        elseif t.kind=="string" then
            node={tag="Literal",value=t.value,line=t.line,col=t.col}
            if luau then
                while peek().kind=="interp" and peek().value=="{" do
                    take()
                    local e=expr(1)
                    local close=take(); if close.kind~="interp" then syntax(close,"expected '}' to close interpolation") end
                    local chunk=take(); if not chunk or chunk.kind~="string" then syntax(chunk or t,"expected string chunk after interpolation") end
                    if not (e.tag=="Literal" and type(e.value)=="string") then
                        e={tag="Call",fn={tag="Var",name="tostring",line=e.line,col=e.col},args={e},line=e.line,col=e.col}
                    end
                    node={tag="Binary",op="..",left=node,right=e,line=t.line,col=t.col}
                    node={tag="Binary",op="..",left=node,right={tag="Literal",value=chunk.value,line=chunk.line,col=chunk.col},line=t.line,col=t.col}
                end
            end
        elseif t.kind=="hash" then node={tag="Literal",value=joaat32(t.value),line=t.line,col=t.col}
        elseif t.kind=="literal" then node={tag="Literal",value=(t.value=="nil" and nil or t.value=="true"),is_nil=t.value=="nil",line=t.line,col=t.col}
        elseif t.kind=="name" then node={tag="Var",name=t.value,line=t.line,col=t.col}
        elseif t.value=="..." then node={tag="Vararg",line=t.line,col=t.col}
        elseif t.value=="(" then local inner=expr(1); expect(")"); node={tag="Paren",x=inner,line=t.line,col=t.col}
        elseif t.value=="{" then node=table_constructor(t)
        elseif t.value=="function" then node=function_body(t,false)
        elseif luau and t.value=="if" then
            local branches={}
            local cond=expr(1); expect("then")
            branches[#branches+1]={cond=cond,value=expr(1)}
            while accept("elseif") do cond=expr(1); expect("then"); branches[#branches+1]={cond=cond,value=expr(1)} end
            local other={tag="Literal",is_nil=true,line=t.line,col=t.col}
            if accept("else") then other=expr(1) end
            node={tag="IfExpr",branches=branches,other=other,line=t.line,col=t.col}
        elseif t.value=="-" or t.value=="not" or t.value=="#" or t.value=="~" then node={tag="Unary",op=t.value,x=expr(11),line=t.line,col=t.col}
        else syntax(t,"expected expression") end

        while true do
            if accept("[") then local key=expr(1); expect("]"); node={tag="Index",base=node,key=key,line=t.line,col=t.col}
            elseif accept(".") then local key=take(); if key.kind~="name" then syntax(key,"expected field name") end; node={tag="Index",base=node,key={tag="Literal",value=key.value,line=key.line,col=key.col},line=t.line,col=t.col}
            elseif accept(":") then
                local m=take(); if m.kind~="name" then syntax(m,"expected method name") end
                local fn={tag="Index",base=node,key={tag="Literal",value=m.value,line=m.line,col=m.col},line=m.line,col=m.col}
                node={tag="Call",fn=fn,args=call_arguments(),self=node,line=t.line,col=t.col}
            elseif luau and peek().value=="::" then take(); parse_type()
            elseif peek().value=="(" or peek().kind=="string" or (peek().kind=="punct" and peek().value=="{") then node={tag="Call",fn=node,args=call_arguments(),line=t.line,col=t.col}
            else break end
        end
        return node
    end

    expr=function(minp)
        local left=primary()
        while true do
            local op=peek().value; local level=prec[op]
            if not level or level<minp then break end
            take()
            local right=expr(level+((op=="^" or op=="..") and 0 or 1))
            left={tag="Binary",op=op,left=left,right=right,line=left.line,col=left.col}
        end
        return left
    end

    local function exprlist()
        local xs={expr(1)}
        while accept(",") do xs[#xs+1]=expr(1) end
        return xs
    end

    block=function(ends)
        local xs={}
        while peek().kind~="eof" and not ends[peek().value] do
            xs[#xs+1]=statement()
            accept(";")
        end
        return xs
    end

    statement=function()
        local t=peek()
        if accept(";") then return {tag="Empty",line=t.line,col=t.col}
        elseif accept("local") then
            if accept("function") then
                local name=take(); if name.kind~="name" then syntax(name,"expected local function name") end
                -- The definition name travels on the node: a debug map records
                -- what a debugger would call the function, and the artifact has
                -- no field for it (the runtime record's __F_name is the chunk).
                -- Nothing serialises it -- see compile_function.
                local fn=function_body(name,false); fn.name=name.value
                return {tag="LocalFunction",name=name.value,fn=fn,line=t.line,col=t.col}
            end
            local names, attrs = {}, {}
            repeat local n=take(); if n.kind~="name" then syntax(n,"expected local name") end; names[#names+1]=n.value; if luau and accept(":") then parse_type() end; local at=false; if cfx and peek().value=="<" then take(); local a=take(); if a.kind~="name" or (a.value~="const" and a.value~="close") then syntax(a,"expected 'const' or 'close' in local attribute") end; expect(">"); at=a.value end; attrs[#attrs+1]=at until not accept(",")
            local values=accept("=") and exprlist() or {}
            return {tag="Local",names=names,attrs=attrs,values=values,line=t.line,col=t.col}
        elseif luau and t.kind=="name" and ((t.value=="type" and ts[p+1] and ts[p+1].kind=="name" and ts[p+2] and (ts[p+2].value=="=" or ts[p+2].value=="<"))
            or (t.value=="export" and ts[p+1] and ts[p+1].value=="type" and ts[p+2] and ts[p+2].kind=="name")) then
            -- `type Name<...> = Type` / `export type ...`: erased whole.
            if t.value=="export" then take() end
            take(); take()
            if accept("<") then skip_type_params() end
            expect("="); parse_type(); accept(";")
            return {tag="Empty",line=t.line,col=t.col}
        elseif accept("function") then
            local n=take(); if n.kind~="name" then syntax(n,"expected function name") end
            local target={tag="Var",name=n.value,line=n.line,col=n.col}
            local defined=n.value
            while accept(".") do local k=take(); if k.kind~="name" then syntax(k,"expected field name") end; target={tag="Index",base=target,key={tag="Literal",value=k.value,line=k.line,col=k.col},line=k.line,col=k.col}; defined=k.value end
            local method=false
            if accept(":") then local k=take(); if k.kind~="name" then syntax(k,"expected method name") end; target={tag="Index",base=target,key={tag="Literal",value=k.value,line=k.line,col=k.col},line=k.line,col=k.col}; method=true; defined=k.value end
            local fn=function_body(t,method)
            -- `function a.b.c()` and `function a:b()` name the function they
            -- define, so the map says `c` / `b`. A plain `x = function() end`
            -- is deliberately left unnamed: it desugars to the same assignment
            -- tree as the form above, so naming it would mean deciding from the
            -- target what the source did not say -- and no invented names.
            fn.name=defined
            return {tag="Assign",targets={target},values={fn},line=t.line,col=t.col}
        elseif accept("if") then
            local branches={}
            local cond=expr(1); expect("then"); branches[#branches+1]={cond=cond,body=block({["elseif"]=true, ["else"]=true,["end"]=true})}
            while accept("elseif") do cond=expr(1); expect("then"); branches[#branches+1]={cond=cond,body=block({["elseif"]=true,["else"]=true,["end"]=true})} end
            local other={}; if accept("else") then other=block({["end"]=true}) end
            expect("end"); return {tag="If",branches=branches,other=other,line=t.line,col=t.col}
        elseif accept("while") then
            local cond=expr(1); expect("do"); local body=block({["end"]=true}); expect("end"); return {tag="While",cond=cond,body=body,line=t.line,col=t.col}
        elseif accept("repeat") then
            local body=block({["until"]=true}); expect("until"); return {tag="Repeat",body=body,cond=expr(1),line=t.line,col=t.col}
        elseif accept("do") then local body=block({["end"]=true}); expect("end"); return {tag="Do",body=body,line=t.line,col=t.col}
        elseif accept("for") then
            local n=take(); if n.kind~="name" then syntax(n,"expected for variable") end
            if luau and accept(":") then parse_type() end
            if accept("=") then
                local init=expr(1); expect(","); local limit=expr(1); local step=accept(",") and expr(1) or {tag="Literal",value=1,line=t.line,col=t.col}
                expect("do"); local body=block({["end"]=true}); expect("end")
                return {tag="ForNum",name=n.value,init=init,limit=limit,step=step,body=body,line=t.line,col=t.col}
            end
            local names={n.value}; while accept(",") do local x=take(); if x.kind~="name" then syntax(x,"expected loop variable") end; names[#names+1]=x.value; if luau and accept(":") then parse_type() end end
            expect("in"); local values=exprlist(); expect("do"); local body=block({["end"]=true}); expect("end")
            return {tag="ForIn",names=names,values=values,body=body,line=t.line,col=t.col}
        elseif accept("::") then
            local n=take(); if n.kind~="name" then syntax(n,"expected label name") end
            expect("::"); accept(";")
            return {tag="Label",name=n.value,line=t.line,col=t.col}
        elseif t.kind=="name" and t.value=="goto" and ts[p+1] and ts[p+1].kind=="name" then
            -- `goto` stays an ordinary name everywhere else: `goto = 5` and
            -- `goto(x)` are assignments and calls on a variable called goto,
            -- and scripts written before 5.2 use it that way. Only the
            -- statement form -- the word followed by a label name -- is a jump.
            take(); local n=take(); accept(";")
            return {tag="Goto",name=n.value,line=t.line,col=t.col}
        elseif luau and accept("continue") then return {tag="Continue",line=t.line,col=t.col}
        elseif accept("break") then return {tag="Break",line=t.line,col=t.col}
        elseif accept("return") then
            local values={}
            if not ({["end"]=1,["else"]=1,["elseif"]=1,["until"]=1,[";"]=1,["<eof>"]=1})[peek().value] then values=exprlist() end
            accept(";"); return {tag="Return",values=values,line=t.line,col=t.col}
        end

        local first=expr(1)
        if luau and compound_ops[peek().value] then
            local op=take().value:sub(1,-2)
            local value=expr(1)
            if first.tag=="Var" then
                return {tag="Assign",targets={first},values={{tag="Binary",op=op,
                    left={tag="Var",name=first.name,line=first.line,col=first.col},right=value,line=first.line,col=first.col}},line=t.line,col=t.col}
            elseif first.tag=="Index" then
                tmpn=tmpn+1
                local to, tk = "\1obj"..tmpn, "\1key"..tmpn
                local function ref()
                    return {tag="Index",base={tag="Var",name=to,line=first.line,col=first.col},
                        key={tag="Var",name=tk,line=first.line,col=first.col},line=first.line,col=first.col}
                end
                return {tag="Do",body={
                    {tag="Local",names={to},values={first.base},line=t.line,col=t.col},
                    {tag="Local",names={tk},values={first.key},line=t.line,col=t.col},
                    {tag="Assign",targets={ref()},values={{tag="Binary",op=op,left=ref(),right=value,line=t.line,col=t.col}},line=t.line,col=t.col},
                },line=t.line,col=t.col}
            end
            syntax(t,"compound assignment target is not a variable")
        end
        if peek().value=="=" or peek().value=="," then
            local targets={first}; while accept(",") do targets[#targets+1]=expr(1) end
            expect("="); local values=exprlist()
            for _,target in ipairs(targets) do if target.tag~="Var" and target.tag~="Index" then syntax(t,"assignment target is not a variable") end end
            return {tag="Assign",targets=targets,values=values,line=t.line,col=t.col}
        end
        if first.tag~="Call" then syntax(t,"only function calls may be used as statements") end
        return {tag="CallStmt",call=first,line=t.line,col=t.col}
    end

    local body=block({})
    if peek().kind~="eof" then syntax(peek(),"unexpected token") end
    return body
end

-- Cell identity in loops: locals/upvalues live in heap cells; a loop variable
-- needs a FRESH cell per iteration (NEWCELL) and a hidden counter slot, but only
-- when the body can tell (captures it in a closure or assigns to it) -- else
-- `for i=1,3 do fs[i]=function() return i end end` yields 4,4,4. Other loops
-- keep the three-instruction fast path.

-- Walk every AST table below `node`; stops as soon as `visit` returns true.
local function walk(node, visit)
    if type(node) ~= "table" then return false end
    if visit(node) then return true end
    for key, child in pairs(node) do
        if key ~= "line" and type(child) == "table" then
            if walk(child, visit) then return true end
        end
    end
    return false
end

local function declares(nodes, name)
    for _, node in ipairs(nodes) do
        local tag = node.tag
        if tag == "Local" then
            for _, declared in ipairs(node.names) do if declared == name then return true end end
        elseif tag == "LocalFunction" then
            if node.name == name then return true end
        elseif tag == "ForNum" then
            if node.name == name then return true end
        elseif tag == "ForIn" then
            for _, declared in ipairs(node.names) do if declared == name then return true end end
        end
    end
    return false
end

-- Is `name` referenced inside this function literal as a free variable?
local function uses_free(fn, name)
    if declares(fn.body, name) then return false end
    return walk(fn.body, function(node)
        return node.tag == "Var" and node.name == name
    end)
end

-- Does any closure created in this block capture `name`?
local function block_captures(block, name)
    return walk(block, function(node)
        return node.tag == "Function" and uses_free(node, name)
    end)
end

-- Does this block assign to `name` (outside of nested function literals, where
-- the write goes through an upvalue and is already covered by capturing)?
local function block_assigns(block, name)
    return walk(block, function(node)
        if node.tag ~= "Assign" then return false end
        for _, target in ipairs(node.targets) do
            if target.tag == "Var" and target.name == name then return true end
        end
        return false
    end)
end

local function compile_ast(chunk_body, dialect)
    local protos={}
    -- Set by any prototype that touches a bitwise operator: the runtime carries
    -- the helpers for them only when the program needs them.
    local used_bits=false
    local used_idiv=false
    local used_close=false
    local used_iternorm=false
    local emit_expr, emit_block, compile_function, emit_tail
    local function new_proto()
        local p={code={},lines={},cols={},upvalues={},upvalue_map={},params={},local_names={},vararg=false,vararg_slot=nil}
        protos[#protos+1]=p; p.id=#protos
        return p
    end
    local root=new_proto()
    local function emit(ctx,op,...)
        local ins={op,...}; local p=ctx.proto
        p.code[#p.code+1]=ins; p.lines[#p.lines+1]=ctx.line or 1
        -- Columns ride beside the lines and never reach the artifact: the
        -- packed format has no field for them (docs/pdb.md, step 1).
        p.cols[#p.cols+1]=ctx.col or 0
        return #p.code
    end
    -- An instruction emitted *for* a node after its children have been emitted
    -- (GETTABLE after base and key, ADD after both operands) belongs to the
    -- node, not to the last child: the cursor is put back for that one emit.
    local function emit_at(ctx, line, col, op, ...)
        local keep_line, keep_col = ctx.line, ctx.col
        ctx.line, ctx.col = line, col
        local n = emit(ctx, op, ...)
        ctx.line, ctx.col = keep_line, keep_col
        return n
    end
    local function scope_push(ctx) ctx.scopes[#ctx.scopes+1]={}; ctx.close_scopes[#ctx.close_scopes+1]={}; ctx.attr_scopes[#ctx.attr_scopes+1]={} end
    local function scope_pop(ctx) ctx.scopes[#ctx.scopes]=nil; ctx.close_scopes[#ctx.close_scopes]=nil; ctx.attr_scopes[#ctx.attr_scopes]=nil end
    local function define(ctx,name)
        ctx.next_slot=ctx.next_slot+1; ctx.scopes[#ctx.scopes][name]=ctx.next_slot; ctx.proto.local_names[ctx.next_slot]=name
        return ctx.next_slot
    end
    local function local_slot(ctx,name)
        for i=#ctx.scopes,1,-1 do local s=ctx.scopes[i][name]; if s then return s end end
    end

    -- Lua 5.4 <close>: closing a scope is a compile-time list of the slots
    -- declared with the attribute in the scopes being left, innermost first
    -- (the CLOSE handler pops them off the frame's pending list in that
    -- order; the count is what matters, registration order did the rest).
    local function emit_close_range(ctx, from_depth, to_depth)
        local slots = {}
        for d = to_depth, from_depth, -1 do
            local list = ctx.close_scopes[d]
            if list then for j = #list, 1, -1 do slots[#slots+1] = list[j] end end
        end
        if #slots > 0 then emit(ctx, "CLOSE", slots, 0) end
    end

    -- The attribute of the innermost visible declaration of `name`, if any:
    -- <const> and <close> both forbid later assignment in 5.4.
    local function scope_attr(ctx, name)
        local c = ctx
        while c do
            for i = #c.scopes, 1, -1 do
                local at = c.attr_scopes[i]
                if at and at[name] then return at[name] end
                if c.scopes[i][name] ~= nil then return nil end
            end
            c = c.parent
        end
        return nil
    end
    local function capture(ctx,name)
        if not ctx.parent then return nil end
        local parent_local=local_slot(ctx.parent,name)
        local desc
        if parent_local then desc={kind="local",index=parent_local,name=name}
        else
            local up=capture(ctx.parent,name)
            if not up then return nil end
            desc={kind="upvalue",index=up,name=name}
        end
        local key=desc.kind..":"..desc.index
        if ctx.proto.upvalue_map[key] then return ctx.proto.upvalue_map[key] end
        local i=#ctx.proto.upvalues+1; ctx.proto.upvalues[i]=desc; ctx.proto.upvalue_map[key]=i
        return i
    end
    local function ref_var(ctx,name,line)
        local l=local_slot(ctx,name)
        if l then return "local",l end
        local u=capture(ctx,name)
        if u then return "upvalue",u end
        return "global",name
    end
    local function emit_get(ctx,name,line)
        local kind,i=ref_var(ctx,name,line)
        if kind=="local" then emit(ctx,"GETL",i)
        elseif kind=="upvalue" then emit(ctx,"GETU",i)
        else emit(ctx,"GETG",i) end
    end
    local function emit_ref(ctx,node)
        if node.tag=="Var" then
            local kind,i=ref_var(ctx,node.name,node.line)
            if kind=="local" then emit(ctx,"REFL",i) elseif kind=="upvalue" then emit(ctx,"REFU",i) else emit(ctx,"REFG",i) end
        else emit_expr(ctx,node.base,false); emit_expr(ctx,node.key,false); emit(ctx,"REFT") end
    end
    local function emit_values(ctx,values,multi_last)
        if #values==0 then return 0 end
        for i,x in ipairs(values) do emit_expr(ctx,x,multi_last and i==#values) end
        return #values
    end
    local function max_line(value,seen)
        if type(value)~="table" or seen[value] then return 0 end
        seen[value]=true
        local result=value.line or 0
        for key,child in pairs(value) do if key~="line" then result=math.max(result,max_line(child,seen)) end end
        return result
    end
    compile_function=function(fn,parent)
        local p=new_proto()
        p.linedefined=fn.line or 0; p.lastlinedefined=max_line(fn.body,{})
        -- Only a definition the syntax named carries a name; the chunk pseudo
        -- function and anonymous closures carry none, and pack_payload reads
        -- the *runtime* record's name (the chunk name), never this field.
        if fn.name then p.name=fn.name end
        p.params={}; p.vararg=fn.vararg
        local ctx={proto=p,parent=parent,scopes={},close_scopes={},attr_scopes={},next_slot=0,line=fn.line,col=fn.col,loops={},jumps={}}
        scope_push(ctx)
        for _,name in ipairs(fn.params) do p.params[#p.params+1]=define(ctx,name) end
        p.vararg_slot=nil
        if fn.vararg then p.vararg_slot=define(ctx,"...") end
        emit_block(ctx,fn.body)
        emit(ctx,"RETURN",0)
        p.slots=ctx.next_slot
        return p.id
    end

    emit_expr=function(ctx,node,multi)
        ctx.line=node.line or ctx.line
        ctx.col=node.col or ctx.col
        local at_line, at_col = ctx.line, ctx.col
        local tag=node.tag
        if tag=="Literal" then
            if node.is_nil then emit(ctx,"NIL") else emit(ctx,"CONST",node.value) end
        elseif tag=="Var" then emit_get(ctx,node.name,node.line)
        elseif tag=="Vararg" then if not ctx.proto.vararg then error("luavm:"..node.line..": '...' outside a vararg function",0) end; emit(ctx,multi and "VARARGM" or "VARARG1")
        elseif tag=="Unary" then emit_expr(ctx,node.x,false); if node.op=="~" then used_bits=true end; emit_at(ctx,at_line,at_col,node.op=="-" and "NEG" or node.op=="not" and "NOT" or node.op=="~" and "BNOT" or "LEN")
        elseif tag=="Binary" then
            emit_expr(ctx,node.left,false)
            if node.op=="and" then local j=emit(ctx,"JMPF_KEEP",0); emit_expr(ctx,node.right,false); ctx.proto.code[j][2]=#ctx.proto.code+1
            elseif node.op=="or" then local j=emit(ctx,"JMPTRUE_KEEP",0); emit_expr(ctx,node.right,false); ctx.proto.code[j][2]=#ctx.proto.code+1
            else
                emit_expr(ctx,node.right,false)
                local map={ ["+"]="ADD",["-"]="SUB",["*"]="MUL",["/"]="DIV",["%"]="MOD",["^"]="POW",[".."]="CONCAT",["=="]="EQ",["~="]="NE",["<"]="LT",[">"]="GT",["<="]="LE",[">="]="GE",
                    ["&"]="BAND",["|"]="BOR",["~"]="BXOR",["<<"]="SHL",[">>"]="SHR",["//"]="IDIV" }
                local opcode=map[node.op]
                -- A build that never touches a bitwise operator must not carry
                -- the helpers for them: that block is the same bytes in every
                -- artifact, and identical bytes are what a signature compares.
                if opcode=="BAND" or opcode=="BOR" or opcode=="BXOR" or opcode=="SHL" or opcode=="SHR" then used_bits=true end
                if opcode=="IDIV" then used_idiv=true end
                emit_at(ctx,at_line,at_col,opcode)
            end
        elseif tag=="IfExpr" then
            local exits={}
            for _,branch in ipairs(node.branches) do
                emit_expr(ctx,branch.cond,false); local skip=emit(ctx,"JMPF",0)
                emit_expr(ctx,branch.value,false); exits[#exits+1]=emit(ctx,"JMP",0)
                ctx.proto.code[skip][2]=#ctx.proto.code+1
            end
            emit_expr(ctx,node.other,false)
            for _,j in ipairs(exits) do ctx.proto.code[j][2]=#ctx.proto.code+1 end
        elseif tag=="Paren" then emit_expr(ctx,node.x,false)
        elseif tag=="Index" then emit_expr(ctx,node.base,false); emit_expr(ctx,node.key,false); emit_at(ctx,at_line,at_col,"GETTABLE")
        elseif tag=="Table" then
            emit(ctx,"NEWTABLE")
            for i,field in ipairs(node.fields) do
                emit_expr(ctx,field.key,false)
                local expand=field.array and i==#node.fields
                emit_expr(ctx,field.value,expand)
                emit(ctx,expand and "SETLISTM_KEEP" or "SETTABLE_KEEP")
            end
        elseif tag=="Function" then local id=compile_function(node,ctx); emit_at(ctx,at_line,at_col,"CLOSURE",id)
        elseif tag=="Call" then
            if node.self then
                emit_expr(ctx,node.self,false); emit(ctx,"DUP"); emit_expr(ctx,node.fn.key,false); emit(ctx,"GETTABLE"); emit(ctx,"SWAP")
                for i,arg in ipairs(node.args) do emit_expr(ctx,arg,i==#node.args) end
                emit_at(ctx,at_line,at_col,multi and "CALLM" or "CALL1",#node.args+1)
            else
                emit_expr(ctx,node.fn,false)
                for i,arg in ipairs(node.args) do emit_expr(ctx,arg,i==#node.args) end
                emit_at(ctx,at_line,at_col,multi and "CALLM" or "CALL1",#node.args)
            end
        else error("internal compiler error: expression "..tostring(tag),0) end
    end

    emit_tail=function(ctx,node)
        if node.self then
            emit_expr(ctx,node.self,false); emit(ctx,"DUP"); emit_expr(ctx,node.fn.key,false); emit(ctx,"GETTABLE"); emit(ctx,"SWAP")
            for i,arg in ipairs(node.args) do emit_expr(ctx,arg,i==#node.args) end
            emit(ctx,"TAILCALL",#node.args+1)
        else
            emit_expr(ctx,node.fn,false)
            for i,arg in ipairs(node.args) do emit_expr(ctx,arg,i==#node.args) end
            emit(ctx,"TAILCALL",#node.args)
        end
    end

    -- How many locals are live here: a forward `goto` may not jump over a
    -- declaration, so the label records this number and the goto compares.
    -- Backward jumps only ever leave scopes, which is always legal.
    local function active_locals(ctx)
        local n = 0
        for i = 1, #ctx.scopes do
            for _ in pairs(ctx.scopes[i]) do n = n + 1 end
        end
        return n
    end

    local function resolve_goto(ctx, pending, label)
        if label.pc > pending.pc and label.locals > pending.locals then
            error("luavm:" .. pending.line .. ": goto '" .. pending.name ..
                "' jumps into the scope of a local", 0)
        end
        ctx.proto.code[pending.pc][2] = label.pc
        if pending.close_pc then
            -- Leaving scopes on the way to the label closes their <close>
            -- variables: everything deeper than the label's scope, plus the
            -- ones declared in the label's own scope after the label point.
            -- The goto snapshot was taken when the jump was emitted (a
            -- forward label is not known yet), so the operand is patched here.
            local slots = {}
            for d = pending.depth, label.depth + 1, -1 do
                local l = pending.snap[d]
                if l then for j = #l, 1, -1 do slots[#slots+1] = l[j] end end
            end
            local same = pending.snap[label.depth]
            if same then for j = #same, label.closes + 1, -1 do slots[#slots+1] = same[j] end end
            ctx.proto.code[pending.close_pc][2] = slots
        end
    end

    emit_block=function(ctx,body,new_scope)
        if new_scope then scope_push(ctx) end
        -- Labels are visible in their own block and in blocks nested inside it,
        -- never in a block that ended: one frame per block, and a goto nobody
        -- answered here travels outward (Lua 5.2 rule).
        ctx.jumps[#ctx.jumps+1] = { labels = {}, gotos = {} }
        -- A stray `;` is a statement that produces nothing: drop it here instead
        -- of carrying an empty branch through the dispatch below.
        local statements = {}
        for _,s in ipairs(body) do
            if s.tag ~= "Empty" then statements[#statements+1] = s end
        end
        for _,s in ipairs(statements) do
            ctx.line=s.line or ctx.line
            ctx.col=s.col or ctx.col
            -- The statement's own position, for the instructions it emits
            -- after it has walked its children (a store, a RETURN): those
            -- belong to the statement, not to the last expression inside it.
            local st_line, st_col = ctx.line, ctx.col
            local tag=s.tag
            if tag=="Local" then
                if #s.values>0 then emit_values(ctx,s.values,true) end
                local slots={}
                for _,name in ipairs(s.names) do slots[#slots+1]=define(ctx,name) end
                if #ctx.loops>0 then
                    for i,name in ipairs(s.names) do
                        if block_captures(body,name) then emit(ctx,"NEWCELL",slots[i]) end
                    end
                end
                emit_at(ctx,st_line,st_col,"INITLOCALS",slots,#s.values)
                -- Attributes (cfxlua dialect): <const>/<close> are remembered
                -- for the assignment check; <close> slots are also registered
                -- with the frame's pending list, which validates closability
                -- at declaration exactly like OP_TBC does.
                local close_slots = {}
                for i,name in ipairs(s.names) do
                    local at = s.attrs and s.attrs[i]
                    if at then
                        ctx.attr_scopes[#ctx.scopes][name] = at
                        if at == "close" then
                            close_slots[#close_slots+1] = slots[i]
                            local l = ctx.close_scopes[#ctx.scopes]
                            l[#l+1] = slots[i]
                        end
                    end
                end
                if #close_slots > 0 then used_close = true; emit(ctx, "CLOSE", close_slots, 1) end
            elseif tag=="LocalFunction" then
                local slot=define(ctx,s.name)
                if #ctx.loops>0 and block_captures(body,s.name) then emit(ctx,"NEWCELL",slot) end
                -- bind before compiling body so recursion captures the local cell
                local id=compile_function(s.fn,ctx); emit_at(ctx,st_line,st_col,"CLOSURE",id); emit_at(ctx,st_line,st_col,"SETL",slot)
            elseif tag=="Assign" then
                for _,target in ipairs(s.targets) do
                    if target.tag == "Var" and scope_attr(ctx, target.name) then
                        error("luavm:"..(s.line or target.line or ctx.line)..
                            ": attempt to assign to const variable '"..target.name.."'" ,0)
                    end
                end
                for _,target in ipairs(s.targets) do emit_ref(ctx,target) end
                emit_values(ctx,s.values,true)
                emit_at(ctx,st_line,st_col,"ASSIGN",#s.targets,#s.values)
            elseif tag=="CallStmt" then emit_expr(ctx,s.call,true); emit_at(ctx,st_line,st_col,"POP")
            elseif tag=="Return" then
                -- `return f(...)` in tail position: let the runtime reuse the
                -- frame instead of nesting a call, so deep tail recursion (state
                -- machines, loops written as recursion) behaves like plain Lua.
                if #s.values==1 and s.values[1].tag=="Call" then
                    emit_tail(ctx,s.values[1])
                else
                    emit_values(ctx,s.values,true); emit_at(ctx,st_line,st_col,"RETURN",#s.values)
                end
            elseif tag=="If" then
                local exits={}
                for _,branch in ipairs(s.branches) do
                    emit_expr(ctx,branch.cond,false); local skip=emit(ctx,"JMPF",0)
                    emit_block(ctx,branch.body,true); exits[#exits+1]=emit(ctx,"JMP",0)
                    ctx.proto.code[skip][2]=#ctx.proto.code+1
                end
                if #s.other>0 then emit_block(ctx,s.other,true) end
                for _,j in ipairs(exits) do ctx.proto.code[j][2]=#ctx.proto.code+1 end
            elseif tag=="Do" then emit_block(ctx,s.body,true)
            elseif tag=="While" then
                local start=#ctx.proto.code+1; emit_expr(ctx,s.cond,false); local exit=emit(ctx,"JMPF",0)
                local loop={breaks={},continue_pc=start,depth=#ctx.scopes+1}; ctx.loops[#ctx.loops+1]=loop
                emit_block(ctx,s.body,true); emit(ctx,"JMP",start)
                local finish=#ctx.proto.code+1; ctx.proto.code[exit][2]=finish
                ctx.loops[#ctx.loops]=nil; for _,j in ipairs(loop.breaks) do ctx.proto.code[j][2]=finish end
            elseif tag=="Repeat" then
                local start=#ctx.proto.code+1; scope_push(ctx)
                local loop={breaks={},continues={},depth=#ctx.scopes,repeat_body=true}; ctx.loops[#ctx.loops+1]=loop
                emit_block(ctx,s.body,false); local condpc=#ctx.proto.code+1; emit_expr(ctx,s.cond,false); local back=emit(ctx,"JMPF",0)
                -- The until condition runs inside the body scope; whichever way
                -- out is taken (exit or next iteration), the scope's <close>
                -- variables close first. Breaks land past both copies: their
                -- own closes were emitted at the break site.
                emit_close_range(ctx, #ctx.scopes, #ctx.scopes)
                local done=emit(ctx,"JMP",0)
                ctx.proto.code[back][2]=#ctx.proto.code+1
                emit_close_range(ctx, #ctx.scopes, #ctx.scopes)
                emit(ctx,"JMP",start)
                local finish=#ctx.proto.code+1; ctx.proto.code[done][2]=finish; ctx.loops[#ctx.loops]=nil
                for _,j in ipairs(loop.breaks) do ctx.proto.code[j][2]=finish end
                for _,j in ipairs(loop.continues) do ctx.proto.code[j][2]=condpc end
                scope_pop(ctx)
            elseif tag=="ForNum" then
                scope_push(ctx)
                emit_expr(ctx,s.init,false); emit_expr(ctx,s.limit,false); emit_expr(ctx,s.step,false)
                local own = block_captures(s.body,s.name) or block_assigns(s.body,s.name)
                local ctrl=define(ctx,"(for)"); local lim=define(ctx,"(limit)"); local step=define(ctx,"(step)"); emit(ctx,"FORINIT",ctrl,lim,step)
                local var=ctrl
                if own then
                    var=define(ctx,s.name)
                else
                    -- No closure and no write: the body cannot tell a per-frame
                    -- cell from a per-iteration one, so use the counter directly.
                    ctx.proto.local_names[ctrl]=s.name
                    ctx.scopes[#ctx.scopes][s.name]=ctrl
                end
                local start=#ctx.proto.code+1; local test=emit(ctx,"FORTEST",ctrl,lim,step,0)
                local loop={breaks={},continues={},depth=#ctx.scopes+1}; ctx.loops[#ctx.loops+1]=loop
                if own then emit(ctx,"NEWCELL",var); emit(ctx,"GETL",ctrl); emit(ctx,"SETL",var) end
                emit_block(ctx,s.body,true); local contpc=#ctx.proto.code+1; emit(ctx,"FORINC",ctrl,step); emit(ctx,"JMP",start)
                local finish=#ctx.proto.code+1; ctx.proto.code[test][5]=finish; ctx.loops[#ctx.loops]=nil
                for _,j in ipairs(loop.breaks) do ctx.proto.code[j][2]=finish end
                for _,j in ipairs(loop.continues) do ctx.proto.code[j][2]=contpc end; scope_pop(ctx)
            elseif tag=="ForIn" then
                scope_push(ctx)
                -- Luau's generalized iteration: `for k, v in <bare expression>`
                -- (an expression that is not a call) iterates the table it
                -- evaluates to: a __iter metatable if one is present, the
                -- pairs-equivalent next protocol otherwise; a bare function
                -- keeps the generic-for triple protocol as if it were called.
                -- Only the luau dialect carries that semantics, so the
                -- discriminator is dialect + syntax, resolved here and never at
                -- run time; lua51/lua52/lua53/cfxlua keep the plain generic-for
                -- form (a bare table there is an iterator call on a table,
                -- exactly what PUC/CfxLua do).
                local bare = dialect=="luau" and #s.values==1 and s.values[1].tag~="Call"
                if bare then
                    -- ITERNORM pops the single value and pushes the
                    -- (iterator, state, control) triple as a multi marker, so
                    -- INITLOCALS below binds it exactly as it binds a call's
                    -- results.
                    emit_expr(ctx,s.values[1],false)
                    emit_at(ctx,s.line,s.col,"ITERNORM")
                    used_iternorm=true
                else
                    emit_values(ctx,s.values,true)
                end
                local f,st,ctrl=define(ctx,"(iter-fn)"),define(ctx,"(iter-state)"),define(ctx,"(iter-control)")
                emit(ctx,"INITLOCALS",{f,st,ctrl},#s.values)
                local vars={}; for _,name in ipairs(s.names) do vars[#vars+1]=define(ctx,name) end
                local fresh=false
                for _,name in ipairs(s.names) do
                    if block_captures(s.body,name) then fresh=true end
                end
                local start=#ctx.proto.code+1
                local iter=emit(ctx,fresh and "ITERNF" or "ITERN",#vars,f,st,ctrl,0,vars)
                local loop={breaks={},continue_pc=start,depth=#ctx.scopes+1}; ctx.loops[#ctx.loops+1]=loop
                emit_block(ctx,s.body,true); emit(ctx,"JMP",start)
                local finish=#ctx.proto.code+1; ctx.proto.code[iter][6]=finish; ctx.loops[#ctx.loops]=nil
                for _,j in ipairs(loop.breaks) do ctx.proto.code[j][2]=finish end; scope_pop(ctx)
            elseif tag=="Label" then
                local frame = ctx.jumps[#ctx.jumps]
                if frame.labels[s.name] then
                    error("luavm:"..s.line..": label '"..s.name.."' is already defined in this block",0)
                end
                local label = { pc = #ctx.proto.code + 1, locals = active_locals(ctx), line = s.line,
                    depth = #ctx.scopes, closes = #ctx.close_scopes[#ctx.scopes] }
                frame.labels[s.name] = label
                -- A goto that names this label and sits in the same block was
                -- waiting for it; the ones from nested blocks have already
                -- travelled here.
                for i = #frame.gotos, 1, -1 do
                    local pending = frame.gotos[i]
                    if pending.name == s.name then
                        resolve_goto(ctx, pending, label)
                        table.remove(frame.gotos, i)
                    end
                end
            elseif tag=="Goto" then
                local label
                for i = #ctx.jumps, 1, -1 do
                    label = ctx.jumps[i].labels[s.name]
                    if label then break end
                end
                -- Snapshot the <close> slots live at the jump: a forward
                -- label's depth is unknown yet, so the CLOSE operand is a
                -- placeholder resolve_goto patches once the label is known.
                local snap, any_close = {}, false
                for d = 1, #ctx.close_scopes do
                    local l = ctx.close_scopes[d]
                    if l and #l > 0 then
                        local copy = {}
                        for j = 1, #l do copy[j] = l[j] end
                        snap[d] = copy; any_close = true
                    end
                end
                local close_pc
                if any_close then close_pc = emit(ctx, "CLOSE", {}, 0) end
                local pc = emit(ctx,"JMP",0)
                local pending = { name=s.name, pc=pc, close_pc=close_pc, depth=#ctx.scopes,
                    locals=active_locals(ctx), line=s.line, snap=snap }
                if label then
                    -- Backward jump to a label already compiled: always legal,
                    -- it only leaves scopes.
                    resolve_goto(ctx, pending, label)
                else
                    local frame = ctx.jumps[#ctx.jumps]
                    frame.gotos[#frame.gotos+1] = pending
                end
            elseif tag=="Break" then
                if #ctx.loops==0 then error("luavm:"..s.line..": break outside loop",0) end
                local loop = ctx.loops[#ctx.loops]
                emit_close_range(ctx, loop.depth, #ctx.scopes)
                loop.breaks[#loop.breaks+1]=emit(ctx,"JMP",0)
            elseif tag=="Continue" then
                local loop=ctx.loops[#ctx.loops]
                if not loop then error("luavm:"..s.line..": continue outside loop",0) end
                -- repeat's continue lands on the until condition, which still
                -- runs inside the body scope: no closes there.
                if not loop.repeat_body then emit_close_range(ctx, loop.depth, #ctx.scopes) end
                if loop.continue_pc then emit(ctx,"JMP",loop.continue_pc)
                else loop.continues[#loop.continues+1]=emit(ctx,"JMP",0) end
            else error("internal compiler error: statement "..tostring(tag),0) end
        end
        local frame = table.remove(ctx.jumps)
        for _,pending in ipairs(frame.gotos) do
            local parent = ctx.jumps[#ctx.jumps]
            if not parent then
                error("luavm:"..pending.line..": no visible label '"..pending.name.."' for goto",0)
            end
            parent.gotos[#parent.gotos+1] = pending
        end
        if new_scope then emit_close_range(ctx, #ctx.scopes, #ctx.scopes); scope_pop(ctx) end
    end

    local rootctx={proto=root,parent=nil,scopes={},close_scopes={},attr_scopes={},next_slot=0,line=1,loops={},jumps={}}
    scope_push(rootctx)
    -- The main chunk is a vararg function in Lua: `...` holds the arguments a
    -- loader was called with (script arguments, or whatever dofile passed).
    -- Without this the VM rejected perfectly valid code like `local a = ...`.
    root.vararg = true
    root.vararg_slot = define(rootctx, "...")
    emit_block(rootctx,chunk_body,false); emit(rootctx,"RETURN",0); root.slots=rootctx.next_slot
    return {protos=protos,entry=1,uses_bits=used_bits or nil,uses_idiv=used_idiv or nil,uses_close=used_close or nil,uses_iternorm=used_iternorm or nil}
end

-- Internal hooks for tools/inline.lua (phase 4a) and tools/unroll.lua
-- (phase 4b): the AST in, and a hook to rewrite it before codegen. Not
-- part of the documented API; either may move.
M.parse = parse

function M.compile(source, dialect, inline, unroll, mba)
    if type(source)~="string" then error("source must be a string",2) end
    if dialect ~= nil and dialect ~= "lua51" and dialect ~= "luau"
        and dialect ~= "lua52" and dialect ~= "lua53" and dialect ~= "cfxlua" then
        error("unknown dialect '" .. tostring(dialect) .. "' (want 'lua51', 'lua52', 'lua53', 'luau' or 'cfxlua')", 2)
    end
    local body = parse(source, dialect)
    if inline or unroll or mba then
        -- Phase 4a runs before phase 4b before phase 4d; the order is
        -- fixed (inline first, then unroll on the result, then mba on the
        -- post-unroll program). Unroll never re-triggers inline, so
        -- expansion cannot feed back; mba's output is never re-unrolled
        -- and never re-inlined either. All three passes run on the AST
        -- (never on the emitted text), so the VM backend needs no special
        -- cases. Each flag is either `true` or a table; all are optional.
        -- The passes attach their counters onto the returned program.
        local inline_stats
        if inline then
            inline_stats = require("tools.inline").apply(body, type(inline) == "table" and inline or nil)
        end
        local unroll_stats
        if unroll then
            unroll_stats = require("tools.unroll").apply(body, type(unroll) == "table" and unroll or nil)
        end
        local mba_stats
        if mba then
            -- The VM half always emits raw bitwise operators (they map to
            -- opcodes and the runtime then carries the bit handlers), so
            -- native_bits is forced on; a table argument may carry
            -- .limits and .dialect but not native_bits.
            local mba_opts = { native_bits = true, dialect = dialect }
            if type(mba) == "table" then
                for key, value in pairs(mba) do
                    if key ~= "native_bits" then mba_opts[key] = value end
                end
            end
            mba_stats = require("tools.mba").apply(body, mba_opts)
        end
        local program = compile_ast(body, dialect)
        if inline_stats then program.inline_stats = inline_stats end
        if unroll_stats then program.unroll_stats = unroll_stats end
        if mba_stats then program.mba_stats = mba_stats end
        return program
    end
    return compile_ast(body, dialect)
end

return M
