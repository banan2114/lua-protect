-- Conservative scope-aware renaming for Lua 5.1/LuaJIT source tokens.
local M = {}

local keywords = {
    ["and"] = true, ["break"] = true, ["do"] = true, ["else"] = true,
    ["elseif"] = true, ["end"] = true, ["false"] = true, ["for"] = true,
    ["function"] = true, ["if"] = true, ["in"] = true, ["local"] = true,
    ["nil"] = true, ["not"] = true, ["or"] = true, ["repeat"] = true,
    ["return"] = true, ["then"] = true, ["true"] = true, ["until"] = true,
    ["while"] = true,
}

local precedence = {
    ["or"] = 1, ["and"] = 2,
    ["<"] = 3, [">"] = 3, ["<="] = 3, [">="] = 3, ["~="] = 3, ["=="] = 3,
    ["|"] = 4, ["~"] = 5, ["&"] = 6, ["<<"] = 7, [">>"] = 7,
    [".."] = 8, ["+"] = 9, ["-"] = 9,
    ["*"] = 10, ["/"] = 10, ["%"] = 10,
    ["^"] = 12,
}
local unary = { ["not"] = true, ["#"] = true, ["-"] = true, ["~"] = true }

local function parse(source_tokens)
    local tokens, pos = source_tokens, 1
    local bindings = {}
    -- Function definitions, in source order, with the token range they occupy
    -- and the definition they are nested in. `--vm selective` needs exactly
    -- this: which top-level functions it may lift out of the chunk, and which
    -- outer locals each of them touches (a lifted function cannot carry a
    -- local of the chunk it left).
    local defs, current_def = {}, nil
    local function peek(offset) return tokens[pos + (offset or 0)] end
    local function value(offset) local t = peek(offset); return t and t.raw or "<eof>" end
    local function take() local t = peek(); if t then pos = pos + 1 end; return t end
    local function at(v) return value() == v end
    local function accept(v) if at(v) then return take() end end
    local function error_at(token, message)
        token = token or tokens[#tokens]
        error(string.format("luaobfuscator:%d:%d: %s", token.line or 1, token.col or 1, message), 0)
    end
    local function expect(v)
        local t = take()
        if not t or t.raw ~= v then error_at(t, "expected '" .. v .. "', got '" .. (t and t.raw or "<eof>") .. "'") end
        return t
    end
    local function name_token(token)
        return token and token.kind == "word" and not keywords[token.raw]
    end
    local function expect_name()
        local t = take()
        if not name_token(t) then error_at(t, "expected identifier") end
        return t
    end
    local function new_scope(parent) return { parent = parent, names = {} } end
    local function bind(token, scope, can_rename)
        local binding = { original = token and token.raw or "self", token = token,
            can_rename = can_rename ~= false, owner = current_def }
        bindings[#bindings + 1] = binding
        scope.names[binding.original] = binding
        if token then token.rename_binding = binding end
        return binding
    end
    local function resolve(token, scope)
        local current = scope
        while current do
            local binding = current.names[token.raw]
            if binding then token.rename_binding = binding; return binding end
            current = current.parent
        end
    end

    local parse_expression, parse_block, parse_statement, parse_function_body, open_def, close_def

    local function parse_expression_list(scope)
        parse_expression(1, scope)
        while accept(",") do parse_expression(1, scope) end
    end

    local function parse_table(scope)
        expect("{")
        while not at("}") do
            if at("<eof>") then error_at(peek(), "unfinished table constructor") end
            if accept("[") then
                parse_expression(1, scope); expect("]"); expect("="); parse_expression(1, scope)
            elseif name_token(peek()) and value(1) == "=" then
                take(); take(); parse_expression(1, scope)
            else
                parse_expression(1, scope)
            end
            if not accept(",") and not accept(";") then break end
            if at("}") then break end
        end
        expect("}")
    end

    local function parse_arguments(scope)
        if accept("(") then
            if not at(")") then parse_expression_list(scope) end
            expect(")")
        elseif peek() and (peek().kind == "string" or peek().kind == "longstring") then
            take()
        elseif at("{") then
            parse_table(scope)
        else
            error_at(peek(), "expected function arguments")
        end
    end

    local function parse_prefix(scope)
        if accept("(") then
            parse_expression(1, scope)
            expect(")")
        else
            local token = expect_name()
            resolve(token, scope)
        end
        while true do
            if accept("[") then
                parse_expression(1, scope); expect("]")
            elseif accept(".") then
                expect_name() -- table field, not a local variable reference
            elseif accept(":") then
                expect_name() -- method name, not a local variable reference
                parse_arguments(scope)
            elseif at("(") or (peek() and (peek().kind == "string" or peek().kind == "longstring")) or at("{") then
                parse_arguments(scope)
            else
                break
            end
        end
    end

    parse_function_body = function(parent, method)
        expect("(")
        local scope = new_scope(parent)
        if method then bind(nil, scope, false) end -- implicit self cannot be renamed in colon syntax
        if not at(")") then
            repeat
                if accept("...") then break end
                bind(expect_name(), scope, true)
            until not accept(",")
        end
        expect(")")
        parse_block(scope, { ["end"] = true })
        expect("end")
    end

    local function parse_simple(scope)
        local token = peek()
        if not token then error_at(token, "expected expression") end
        if unary[token.raw] then
            take(); parse_expression(11, scope)
        elseif token.kind == "number" or token.kind == "string" or token.kind == "longstring" or
            token.raw == "nil" or token.raw == "true" or token.raw == "false" or token.raw == "..." then
            take()
        elseif token.raw == "function" then
            local start_index = pos
            take()
            local def = open_def("anonymous", start_index, {}, false)
            parse_function_body(scope, false)
            close_def(def)
        elseif token.raw == "{" then
            parse_table(scope)
        elseif token.raw == "(" or name_token(token) then
            parse_prefix(scope)
        else
            error_at(token, "expected expression")
        end
    end

    parse_expression = function(minimum, scope)
        parse_simple(scope)
        while true do
            local op = value()
            local priority = precedence[op]
            if not priority or priority < minimum then break end
            take()
            local right_associative = op == "^" or op == ".."
            parse_expression(right_associative and priority or (priority + 1), scope)
        end
    end

    local function parse_function_name(scope)
        local first = expect_name()
        resolve(first, scope)
        local names, method = { first }, false
        while at(".") or at(":") do
            if accept(":") then method = true else expect(".") end
            names[#names + 1] = expect_name()
        end
        return method, names
    end

    open_def = function(kind, start_index, names, method)
        local def = { kind = kind, start_index = start_index, names = names,
            method = method, parent = current_def }
        defs[#defs + 1] = def
        current_def = def
        return def
    end
    close_def = function(def)
        def.end_index = pos - 1
        current_def = def.parent
    end

    local function parse_scoped_block(parent, stops)
        local scope = new_scope(parent)
        parse_block(scope, stops)
        return scope
    end

    parse_statement = function(scope)
        if accept(";") then return end
        if accept("do") then
            parse_scoped_block(scope, { ["end"] = true }); expect("end"); return
        elseif accept("while") then
            parse_expression(1, scope); expect("do")
            parse_scoped_block(scope, { ["end"] = true }); expect("end"); return
        elseif accept("repeat") then
            local body_scope = new_scope(scope)
            parse_block(body_scope, { ["until"] = true }); expect("until")
            parse_expression(1, body_scope); return
        elseif accept("if") then
            repeat
                parse_expression(1, scope); expect("then")
                parse_scoped_block(scope, { ["elseif"] = true, ["else"] = true, ["end"] = true })
            until not accept("elseif")
            if accept("else") then parse_scoped_block(scope, { ["end"] = true }) end
            expect("end"); return
        elseif accept("for") then
            local vars = { expect_name() }
            while accept(",") do vars[#vars + 1] = expect_name() end
            if accept("=") then
                parse_expression(1, scope); expect(","); parse_expression(1, scope)
                if accept(",") then parse_expression(1, scope) end
            else
                expect("in"); parse_expression_list(scope)
            end
            expect("do")
            local body_scope = new_scope(scope)
            for _, token in ipairs(vars) do bind(token, body_scope, true) end
            parse_block(body_scope, { ["end"] = true }); expect("end"); return
        elseif accept("function") then
            local start_index = pos - 1
            local method, names = parse_function_name(scope)
            local def = open_def("global", start_index, names, method)
            parse_function_body(scope, method)
            close_def(def); return
        elseif accept("local") then
            if accept("function") then
                local start_index = pos - 2
                local token = expect_name()
                bind(token, scope, true) -- visible recursively in the body
                local def = open_def("local", start_index, { token }, false)
                parse_function_body(scope, false)
                close_def(def)
                return
            end
            local vars = { expect_name() }
            while accept(",") do vars[#vars + 1] = expect_name() end
            if accept("=") then parse_expression_list(scope) end -- RHS sees the previous scope
            for _, token in ipairs(vars) do bind(token, scope, true) end
            return
        elseif accept("return") then
            if not at("end") and not at("else") and not at("elseif") and not at("until") and not at(";") and not at("<eof>") then
                parse_expression_list(scope)
            end
            accept(";"); return
        elseif accept("break") then
            return
        elseif at("continue") and not ({ ["("] = true, ["{"] = true, ["["] = true, ["."] = true, [":"] = true, ["="] = true, [","] = true })[value(1)] and
            not (peek(1) and (peek(1).kind == "string" or peek(1).kind == "longstring")) then
            take(); return -- LuaJIT's context-sensitive continue statement
        elseif accept("::") then
            expect_name() -- label names are not variable bindings
            expect("::"); return
        end

        if not name_token(peek()) and not at("(") then
            error_at(peek(), "unsupported statement for local renaming")
        end
        parse_prefix(scope)
        if accept("=") then
            parse_expression_list(scope)
        elseif accept(",") then
            repeat parse_prefix(scope) until not accept(",")
            expect("="); parse_expression_list(scope)
        end
    end

    parse_block = function(scope, stops)
        while peek() and not stops[value()] do
            local old_pos = pos
            parse_statement(scope)
            if pos == old_pos then error_at(peek(), "parser made no progress") end
        end
    end

    local root = new_scope(nil)
    parse_block(root, {})
    if peek() then error_at(peek(), "unexpected trailing token") end
    return bindings, defs
end

-- Scope analysis without renaming: the bindings (each with the definition that
-- owns it) and the function definitions with their token ranges.
---@param tokens table
---@return table bindings, table defs
function M.analyze(tokens)
    return parse(tokens)
end

function M.rename(tokens, seed)
    local bindings = parse(tokens)
    local used = {}
    for _, token in ipairs(tokens) do if token.kind == "word" then used[token.raw] = true end end
    local alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    local state, counter = (math.floor(math.abs(seed or 1)) % 2147483646) + 1, 0
    local function new_name()
        while true do
            counter = counter + 1
            state = (state * 48271 + counter * 69621) % 2147483647
            local n, chars = state, {}
            for i = 1, 6 do
                chars[i] = alphabet:sub(n % #alphabet + 1, n % #alphabet + 1)
                n = math.floor(n / #alphabet)
                if n == 0 then state = (state * 48271 + counter + i) % 2147483647; n = state end
            end
            local candidate = table.concat(chars)
            if not used[candidate] and not keywords[candidate] then used[candidate] = true; return candidate end
        end
    end
    for _, binding in ipairs(bindings) do
        if binding.can_rename then binding.new_name = new_name() end
    end
    local count = 0
    for _, token in ipairs(tokens) do
        local binding = token.rename_binding
        if binding and binding.new_name then token.raw = binding.new_name; count = count + 1 end
    end
    return count
end

return M
