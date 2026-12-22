-- Dialect auto-detection: guess the source dialect from obvious signs only.
--
-- Used when the caller does not pin a dialect (protect() without `dialect`,
-- or `--dialect auto`). Deliberately NOT used by vm.compile: compile and
-- emit take the dialect separately, so guessing at compile time alone
-- would desynchronise the pair. The contract is
-- deliberately conservative:
--
--   * an explicit dialect always wins (this module is not consulted then);
--   * only hard evidence counts -- syntax that Lua 5.1 cannot parse at all,
--     a `.luau`/`fxmanifest.lua` file name, or host APIs that exist on
--     exactly one host (`Instance.new`, `Citizen.`, ...);
--   * strings and comments are blanked before any pattern runs, so a
--     literal or a comment that *mentions* `+=` or `Instance.new` proves
--     nothing;
--   * when the evidence is missing or ambiguous the answer is `lua51`, the
--     historical default, so a plain 5.1 program builds byte-identically
--     to before detection existed.
--
-- Ambiguous-on-purpose non-signals: `bit32.` (Lua 5.2 *and* Luau ship it),
-- `table.unpack` (the usual 5.1 compat shim spells it too), `_ENV` as a
-- bare read, `game.`/`script.` (variable names on every host), a bare
-- `continue` that is declared or assigned anywhere in the file, and
-- everything the lua51 pipeline already builds correctly -- bitwise
-- operators, `goto`/labels, hex floats, `\x` escapes, `math.type` calls
-- (LuaJIT extensions; detecting them would refuse working default builds).
--
-- Returns (dialect, reason): reason is nil exactly when the answer is the
-- lua51 default with no evidence behind it.

local M = {}

M.VALID = { lua51 = true, lua52 = true, lua53 = true, luau = true, cfxlua = true }

-- Blank source[first..last] out of `clean`, preserving newlines so line-
-- anchored patterns still see the author's line structure.
local function blank(clean, source, first, last)
    for j = first, last do
        local ch = source:sub(j, j)
        clean[#clean + 1] = (ch == "\n" or ch == "\r") and ch or " "
    end
end

-- If source[i] opens a long bracket, return (equals count, index after it).
local function long_open(source, i)
    local j, eq = i + 1, 0
    while source:sub(j, j) == "=" do eq = eq + 1; j = j + 1 end
    if source:sub(j, j) == "[" then return eq, j + 1 end
    return nil
end

local function long_close_at(source, from, eq)
    return (source:find("]" .. string.rep("=", eq) .. "]", from, true))
end

-- One pass producing `clean` (code only) plus two facts only the scan can
-- see: string escape flavours (\x, \u{...}) and backtick literals (whether
-- they interpolate, and their raw text when they do not).
local function scan(source)
    local clean, backticks = {}, {}
    local flags = {}
    local n = #source
    local i = 1
    if source:sub(1, 3) == "\239\187\191" then
        blank(clean, source, 1, 3)
        i = 4
    end
    if source:sub(i, i + 1) == "#!" then
        local nl = source:find("\n", i, true) or (n + 1)
        blank(clean, source, i, nl - 1)
        i = nl
    end
    while i <= n do
        local c = source:sub(i, i)
        local c2 = source:sub(i, i + 1)
        if c2 == "--" then
            local eq, after = long_open(source, i + 2)
            if eq then
                local close = long_close_at(source, after, eq)
                local last = close and (close + eq + 1) or n
                blank(clean, source, i, last)
                i = last + 1
            else
                local nl = source:find("\n", i, true) or (n + 1)
                blank(clean, source, i, nl - 1)
                i = nl
            end
        elseif c == '"' or c == "'" then
            local j = i + 1
            while j <= n do
                local ch = source:sub(j, j)
                if ch == "\\" then
                    local esc = source:sub(j + 1, j + 1)
                    if esc == "x" and source:sub(j + 2, j + 3):match("^%x%x$") then
                        flags.hex_escape = true
                    elseif esc == "u" and source:sub(j + 2, j + 2) == "{" then
                        flags.unicode_escape = true
                    end
                    j = j + 2
                elseif ch == c then
                    j = j + 1
                    break
                elseif ch == "\n" then
                    break -- unterminated: stop the scan here, code so far stands
                else
                    j = j + 1
                end
            end
            blank(clean, source, i, math.min(j - 1, n))
            i = j
        elseif c == "`" then
            -- Backtick literal. `{` outside an escape opens a Luau
            -- interpolation; inside it, quoted/backtick strings are skipped
            -- so their braces do not count.
            local j, interp, closed = i + 1, false, nil
            local depth = 0
            while j <= n do
                local ch = source:sub(j, j)
                if depth == 0 then
                    if ch == "\\" then
                        j = j + 2
                    elseif ch == "`" then
                        closed = j
                        break
                    elseif ch == "{" then
                        interp, depth = true, 1
                        j = j + 1
                    else
                        j = j + 1
                    end
                elseif ch == '"' or ch == "'" or ch == "`" then
                    local quote = ch
                    j = j + 1
                    while j <= n do
                        local e = source:sub(j, j)
                        if e == "\\" then j = j + 2
                        elseif e == quote then j = j + 1 break
                        else j = j + 1 end
                    end
                elseif ch == "{" then
                    depth = depth + 1; j = j + 1
                elseif ch == "}" then
                    depth = depth - 1; j = j + 1
                else
                    j = j + 1
                end
            end
            local last = closed or n
            backticks[#backticks + 1] = {
                interp = interp,
                content = (not interp and closed) and source:sub(i + 1, closed - 1) or nil,
            }
            blank(clean, source, i, last)
            i = last + 1
        elseif c == "[" then
            local eq, after = long_open(source, i)
            if eq then
                local close = long_close_at(source, after, eq)
                local last = close and (close + eq + 1) or n
                blank(clean, source, i, last)
                i = last + 1
            else
                clean[#clean + 1] = c
                i = i + 1
            end
        else
            clean[#clean + 1] = c
            i = i + 1
        end
    end
    return table.concat(clean), flags, backticks
end

-- Is every `continue` in sight a plain variable (declared, assigned, called
-- or read as a value) rather than the Luau loop statement? A bare statement
-- `continue` counts only at statement position (line start, after `;`,
-- `then` or `do`) and followed by `;`, end of line, `end` or `else`.
local function has_bare_continue(code)
    if code:find("local%s+continue[%s,=]") or code:find("for%s+continue[%s,=]")
        or code:find("function%s+continue[%s%(]") or code:find("%(%s*continue[%s,%)]") then
        return false
    end
    local from = 1
    while true do
        local s, e = code:find("continue", from, true)
        if not s then return false end
        from = e + 1
        local before, after = code:sub(s - 1, s - 1), code:sub(e + 1, e + 1)
        if not before:match("[%w_]") and not after:match("[%w_]") then
            local p = s - 1
            while code:sub(p, p) == " " or code:sub(p, p) == "\t" do p = p - 1 end
            local prev_char = code:sub(p, p)
            local prev_word = code:sub(1, p):match("([%a_][%w_]*)%s*$")
            local prev_ok = prev_char == "" or prev_char == "\n" or prev_char == ";"
                or prev_word == "then" or prev_word == "do"
            local q = e + 1
            while code:sub(q, q) == " " or code:sub(q, q) == "\t" do q = q + 1 end
            local next_char = code:sub(q, q)
            local next_word = code:sub(q):match("^([%a_][%w_]*)")
            local next_ok = next_char == "" or next_char == ";" or next_char == "\n"
                or next_word == "end" or next_word == "else"
            if prev_ok and next_ok then return true end
        end
    end
end

local LUAU_HOST = {
    { "Instance%.new%(", "Instance.new" },
    { "UDim2%.", "UDim2" },
    { "Vector3%.", "Vector3" },
    { "Color3%.", "Color3" },
    { "Enum%.", "Enum" },
    { "typeof%(", "typeof" },
}

local CFX_HOST = {
    { "Citizen%.", "Citizen.*" },
    { "RegisterNetEvent%(", "RegisterNetEvent" },
    { "RegisterServerEvent%(", "RegisterServerEvent" },
    { "TriggerServerEvent%(", "TriggerServerEvent" },
    { "TriggerClientEvent%(", "TriggerClientEvent" },
    { "RegisterNUICallback%(", "RegisterNUICallback" },
    { "AddEventHandler%(", "AddEventHandler" },
    { "GetHashKey%(", "GetHashKey" },
    { "joaat%(", "joaat" },
    { "vector3%(", "vector3" },
    { "vector4%(", "vector4" },
    { "fx_version", "fx_version" },
}

local function first_host(code, list)
    for _, host in ipairs(list) do
        if code:find(host[1]) then return host[2] end
    end
    return nil
end

function M.detect(source, name)
    if type(source) ~= "string" or source == "" then return "lua51", nil end
    local code, flags, backticks = scan(source)
    local text = "\n" .. code

    -- Luau syntax: none of this parses as Lua 5.1 at all.
    for _, literal in ipairs(backticks) do
        if literal.interp then return "luau", "backtick string interpolation" end
    end
    if code:find("%-%>") then return "luau", "-> type syntax" end
    for _, op in ipairs({ "+=", "-=", "*=", "/=", "^=", "..=", "//=" }) do
        if code:find(op, 1, true) then return "luau", "compound assignment (" .. op .. ")" end
    end
    if text:find("\n%s*export%s+type%s+") or text:find("\n%s*type%s+[%a_][%w_]*%s*<")
        or text:find("\n%s*type%s+[%a_][%w_]*%s*=") then
        return "luau", "type declaration"
    end
    -- `name: Type` followed by what a type can be followed by. A method
    -- call/definition has `(` there instead, which is exactly the excluded
    -- case; a label has a second `:` where the type would start.
    for _name, _type, follow in code:gmatch("([%a_][%w_]*)%s*:%s*([%a_][%w_]*)%s*([,%)=%[%{%|%.%<;%>}])") do
        if follow then return "luau", "type annotation" end
    end
    if code:find("%):%s*[%a_][%w_]*%s") or code:find("%):%s*[%a_][%w_]*$") then
        return "luau", "return type annotation"
    end
    -- Cast `expr :: Type`: a `::` after an expression that does not close
    -- into a label (`::name::` at statement position is Lua 5.2's, below).
    local from = 1
    while true do
        local s = code:find("::", from, true)
        if not s then break end
        from = s + 2
        local p = s - 1
        while code:sub(p, p) == " " or code:sub(p, p) == "\t" do p = p - 1 end
        local prev = code:sub(p, p)
        -- A closing label `::name::` also has an identifier before its `::`;
        -- that pair is Lua 5.2's, handled below, not a cast.
        local w = p
        while code:sub(w, w):match("[%w_]") do w = w - 1 end
        local q = w
        while code:sub(q, q) == " " or code:sub(q, q) == "\t" do q = q - 1 end
        local is_label_close = code:sub(q - 1, q) == "::"
        if prev:match("[%w_%)%]]") and not is_label_close then
            local rest = code:sub(s + 2):match("^%s*([%a_][%w_]*)%s*")
            local rest_len = rest and #rest or 0
            local after = code:sub(s + 2 + rest_len):match("^%s*")
            local tail = code:sub(s + 2 + rest_len + #after, s + 3 + rest_len + #after)
            if rest and tail ~= "::" then return "luau", ":: cast" end
        end
    end
    if code:find("%f[%w_%.]%d[%w_]*_[%d]") or code:find("%f[%w_%.]0[xX][%x_]*_[%x]") then
        return "luau", "digit separator"
    end
    if has_bare_continue(code) then return "luau", "continue statement" end

    -- CfxLua attributes: `<const>`/`<close>` after a local name. A 5.1
    -- comparison chain spelled exactly like this (`a<const>=b` is not even
    -- that) does not occur in real code.
    if code:find("[%a_][%w_]*%s*<%s*const%s*>%s*=") or code:find("[%a_][%w_]*%s*<%s*close%s*>%s*=")
        or code:find("[%a_][%w_]*%s*<%s*const%s*>%s+in") or code:find("[%a_][%w_]*%s*<%s*close%s*>%s+in") then
        return "cfxlua", "<const>/<close> attribute"
    end

    -- File name: the author's own declaration, stronger than any API name.
    local fname = type(name) == "string" and name:lower() or nil
    if fname then
        if fname:find("%.luau$") or fname:find("%.rbxl") or fname:find("%.rbxm") then
            return "luau", "file name"
        end
        if fname:find("fxmanifest", 1, true) then return "cfxlua", "fxmanifest file name" end
    end

    -- Host APIs that exist on one host only. Luau before the CfxLua backtick
    -- below: a Luau program's plain backtick string is not a joaat hash.
    local luau_host = first_host(code, LUAU_HOST)
    if luau_host then return "luau", "Roblox API (" .. luau_host .. ")" end

    for _, literal in ipairs(backticks) do
        local content = literal.content
        if content and #content >= 2 and content:match("^[%w_%.%-%:/%+]+$") then
            return "cfxlua", "backtick hash"
        end
    end
    local cfx_host = first_host(code, CFX_HOST)
    if cfx_host then return "cfxlua", "FiveM API (" .. cfx_host .. ")" end

    -- Lua 5.3 syntax the lua51 pipeline rejects: `//` (the host parser and
    -- the VM compiler both refuse it) and binary literals (the host takes
    -- them, the compiler does not). Bitwise operators, `0b` lookalikes in
    -- identifiers and `math.type` are deliberately absent: the lua51
    -- pipeline already builds all of them (they are LuaJIT extensions),
    -- so "detecting" them would only turn working default builds into
    -- dialect refusals. Pin --dialect lua53 for exact 5.3 integer
    -- semantics in the artifact.
    if code:find("//", 1, true) then return "lua53", "// operator" end
    if code:find("%f[%w_%.]0[bB][01]") then return "lua53", "0b literal" end

    -- Lua 5.2 syntax the lua51 pipeline builds *wrong*: `\u{...}` escapes
    -- compile to literal text there instead of the code point. `goto`,
    -- labels, hex floats and `\x` escapes need no detection -- the lua51
    -- pipeline already takes them correctly.
    if flags.unicode_escape then return "lua52", "\\u{...} escape" end

    return "lua51", nil
end

return M
