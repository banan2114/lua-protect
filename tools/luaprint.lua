-- Phase 4a: minimal Lua 5.1 printer for the AST the VM compiler's front end
-- produces (tools/luavm/compiler.lua M.parse). It exists for one caller: the
-- source-level inline path (--vm off builds and the NONE/plain halves of
-- tiered or selective builds), where the inliner runs on the AST and the
-- result has to go back to text for the token-level passes that follow.
--
-- Deliberately not a pretty printer and not a general serializer:
--   * expressions are parenthesized by rule (every non-atomic operand is
--     wrapped), so precedence never has to be modelled;
--   * every string is written as one short quoted literal with every
--     non-printable byte as a \ddd escape;
--   * a statement whose text starts with '(' gets a leading ';' (Lua does
--     not allow a statement to start with '(');
--   * comments and formatting are LOST (the inline path feeds obfuscated
--     builds; to keep the text readable would be a feature nobody needs).
-- Line numbers are not written out; statements emit on their own lines.
-- Unknown tags fail loudly -- an artifact that could not be printed is a
-- build error, never a silent pass.

local M = {}

local KEYWORDS = {
    ["and"] = true, ["break"] = true, ["do"] = true, ["else"] = true,
    ["elseif"] = true, ["end"] = true, ["false"] = true, ["for"] = true,
    ["function"] = true, ["if"] = true, ["in"] = true, ["local"] = true,
    ["nil"] = true, ["not"] = true, ["or"] = true, ["repeat"] = true,
    ["return"] = true, ["then"] = true, ["true"] = true, ["until"] = true,
    ["while"] = true, ["continue"] = true, ["goto"] = true,
}

local function is_identifier(name)
    if type(name) ~= "string" then return false end
    if not name:match("^[%a_][%w_]*$") then return false end
    if KEYWORDS[name] then return false end
    return true
end

local function encode_string(value)
    local buf = {}
    for i = 1, #value do
        local byte = value:byte(i)
        if byte == 34 then buf[#buf + 1] = '\\"'
        elseif byte == 92 then buf[#buf + 1] = "\\\\"
        elseif byte >= 32 and byte <= 126 then buf[#buf + 1] = string.char(byte)
        else buf[#buf + 1] = string.format("\\%03d", byte) end
    end
    return '"' .. table.concat(buf) .. '"'
end

local function encode_number(value)
    -- %.17g round-trips any double; Lua 5.1 has no integer type, so a plain
    -- tonumber() of this text reads the same double back.
    return string.format("%.17g", value)
end

-- Forward declarations (mutually recursive).
local expr, operand, index_text, statement, block

local function atomic(node)
    local tag = node.tag
    return tag == "Var" or tag == "Literal" or tag == "Vararg"
        or tag == "Table" or tag == "Function" or tag == "Paren"
        or tag == "Index"
end

-- Any node that may sit under another operator: atomics bare, everything
-- else parenthesized.
operand = function(node)
    if atomic(node) then return expr(node) end
    return "(" .. expr(node) .. ")"
end

local function call_text(node)
    -- Method syntax is required when node.self is set: the receiver is
    -- evaluated exactly once, and re-printing it as a leading argument would
    -- duplicate side effects. Colon syntax needs an identifier key, which a
    -- colon call always produces (`a:b()` compiles to fn=Index key "b").
    if node.self then
        local key = node.fn.key
        if type(key) ~= "table" or key.tag ~= "Literal"
            or type(key.value) ~= "string" or not is_identifier(key.value) then
            error("luaprint: method call with a non-identifier key on line "
                .. tostring(node.line), 0)
        end
        local parts = {}
        parts[#parts + 1] = operand(node.self)
        parts[#parts + 1] = ":"
        parts[#parts + 1] = key.value
        parts[#parts + 1] = "("
        for i, arg in ipairs(node.args) do
            if i > 1 then parts[#parts + 1] = ", " end
            parts[#parts + 1] = expr(arg)
        end
        parts[#parts + 1] = ")"
        return table.concat(parts)
    end
    local parts = {}
    parts[#parts + 1] = operand(node.fn)
    parts[#parts + 1] = "("
    for i, arg in ipairs(node.args) do
        if i > 1 then parts[#parts + 1] = ", " end
        parts[#parts + 1] = expr(arg)
    end
    parts[#parts + 1] = ")"
    return table.concat(parts)
end

index_text = function(node)
    local key = node.key
    if key.tag == "Literal" and type(key.value) == "string" and is_identifier(key.value) then
        return operand(node.base) .. "." .. key.value
    end
    return operand(node.base) .. "[" .. expr(key) .. "]"
end

expr = function(node)
    if type(node) ~= "table" then error("luaprint: nil node in expression", 0) end
    local tag = node.tag
    if tag == "Var" then
        if not is_identifier(node.name) then
            error("luaprint: invalid identifier '" .. tostring(node.name) .. "'", 0)
        end
        return node.name
    elseif tag == "Literal" then
        if node.is_nil then return "nil" end
        local value = node.value
        local value_type = type(value)
        if value_type == "string" then return encode_string(value) end
        if value_type == "number" then return encode_number(value) end
        if value_type == "boolean" then return value and "true" or "false" end
        return "nil"
    elseif tag == "Vararg" then
        return "..."
    elseif tag == "Paren" then
        return "(" .. expr(node.x) .. ")"
    elseif tag == "Function" then
        local params = {}
        for i, name in ipairs(node.params) do
            if not is_identifier(name) then
                error("luaprint: invalid parameter name", 0)
            end
            params[#params + 1] = name
        end
        if node.vararg then params[#params + 1] = "..." end
        return "function(" .. table.concat(params, ", ") .. ")\n"
            .. block(node.body) .. "end"
    elseif tag == "Call" then
        return call_text(node)
    elseif tag == "Index" then
        return index_text(node)
    elseif tag == "Unary" then
        return node.op .. " " .. operand(node.x)
    elseif tag == "Binary" then
        return operand(node.left) .. " " .. node.op .. " " .. operand(node.right)
    elseif tag == "Table" then
        local fields = {}
        for _, field in ipairs(node.fields) do
            if field.array then
                fields[#fields + 1] = expr(field.value)
            elseif field.key.tag == "Literal" and type(field.key.value) == "string"
                and is_identifier(field.key.value) then
                fields[#fields + 1] = field.key.value .. " = " .. expr(field.value)
            else
                fields[#fields + 1] = "[" .. expr(field.key) .. "] = " .. expr(field.value)
            end
        end
        return "{ " .. table.concat(fields, ", ") .. " }"
    elseif tag == "IfExpr" then
        error("luaprint: if-expressions are a Luau construct; the source-level " ..
            "inline path speaks Lua 5.1 only", 0)
    else
        error("luaprint: unknown expression tag '" .. tostring(tag) .. "'", 0)
    end
end

local function list(items, sep, render)
    local parts = {}
    for i, item in ipairs(items) do
        if i > 1 then parts[#parts + 1] = sep end
        parts[#parts + 1] = render(item)
    end
    return table.concat(parts)
end

statement = function(node, out)
    local tag = node.tag
    if tag == "Empty" then
        return -- nothing to emit
    elseif tag == "Local" then
        for _, at in ipairs(node.attrs or {}) do
            if at ~= false then
                error("luaprint: local attributes are not portable to Lua 5.1", 0)
            end
        end
        local names = list(node.names, ", ", function(n) return n end)
        if #node.values == 0 then
            out[#out + 1] = "local " .. names .. "\n"
        else
            out[#out + 1] = "local " .. names .. " = " .. list(node.values, ", ", expr) .. "\n"
        end
    elseif tag == "LocalFunction" then
        if not is_identifier(node.name) then
            error("luaprint: invalid function name '" .. tostring(node.name) .. "'", 0)
        end
        out[#out + 1] = "local function " .. node.name .. "("
        local params = {}
        for i, name in ipairs(node.fn.params) do params[#params + 1] = name end
        if node.fn.vararg then params[#params + 1] = "..." end
        out[#out + 1] = table.concat(params, ", ") .. ")\n"
        out[#out + 1] = block(node.fn.body)
        out[#out + 1] = "end\n"
    elseif tag == "Assign" then
        local targets = {}
        for _, target in ipairs(node.targets) do
            if target.tag == "Var" then
                targets[#targets + 1] = target.name
            elseif target.tag == "Index" then
                targets[#targets + 1] = index_text(target)
            else
                error("luaprint: unknown assignment target '" .. tostring(target.tag) .. "'", 0)
            end
        end
        out[#out + 1] = list(targets, ", ", function(s) return s end)
            .. " = " .. list(node.values, ", ", expr) .. "\n"
    elseif tag == "CallStmt" then
        local text = call_text(node.call)
        if text:sub(1, 1) == "(" then text = ";" .. text end
        out[#out + 1] = text .. "\n"
    elseif tag == "Return" then
        if #node.values == 0 then
            out[#out + 1] = "return\n"
        else
            out[#out + 1] = "return " .. list(node.values, ", ", expr) .. "\n"
        end
    elseif tag == "If" then
        for i, branch in ipairs(node.branches) do
            local keyword = (i == 1) and "if" or "elseif"
            out[#out + 1] = keyword .. " " .. expr(branch.cond) .. " then\n"
            out[#out + 1] = block(branch.body)
        end
        if #node.other > 0 then
            out[#out + 1] = "else\n"
            out[#out + 1] = block(node.other)
        end
        out[#out + 1] = "end\n"
    elseif tag == "While" then
        out[#out + 1] = "while " .. expr(node.cond) .. " do\n"
        out[#out + 1] = block(node.body)
        out[#out + 1] = "end\n"
    elseif tag == "Repeat" then
        out[#out + 1] = "repeat\n"
        out[#out + 1] = block(node.body)
        out[#out + 1] = "until " .. expr(node.cond) .. "\n"
    elseif tag == "ForNum" then
        local step = ""
        if not (node.step.tag == "Literal" and node.step.value == 1) then
            step = ", " .. expr(node.step)
        end
        out[#out + 1] = "for " .. node.name .. " = " .. expr(node.init)
            .. ", " .. expr(node.limit) .. step .. " do\n"
        out[#out + 1] = block(node.body)
        out[#out + 1] = "end\n"
    elseif tag == "ForIn" then
        out[#out + 1] = "for " .. list(node.names, ", ", function(n) return n end)
            .. " in " .. list(node.values, ", ", expr) .. " do\n"
        out[#out + 1] = block(node.body)
        out[#out + 1] = "end\n"
    elseif tag == "Do" then
        out[#out + 1] = "do\n"
        out[#out + 1] = block(node.body)
        out[#out + 1] = "end\n"
    elseif tag == "Break" then
        out[#out + 1] = "break\n"
    elseif tag == "Continue" then
        out[#out + 1] = "continue\n"
    elseif tag == "Label" then
        out[#out + 1] = "::" .. node.name .. "::\n"
    elseif tag == "Goto" then
        out[#out + 1] = "goto " .. node.name .. "\n"
    else
        error("luaprint: unknown statement tag '" .. tostring(tag) .. "'", 0)
    end
end

block = function(body)
    local out = {}
    for _, stmt in ipairs(body) do statement(stmt, out) end
    return table.concat(out)
end

function M.print(body)
    return block(body)
end

return M
