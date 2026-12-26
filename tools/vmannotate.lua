-- Phase 2a, per-function VM tiers: `--@vm(secure|fast|none)` on the line
-- immediately preceding a function-definition statement.
--
--   local function f(...)          -- top level or nested, any depth
--   function a.b(...) / function obj:m(...)
--   name = function(...)           -- including local name = function(...)
--
-- The tier applies to that function only. A nested function inherits the
-- parent tier unless it carries its own attribute, and may switch back.
-- Anything else -- an unknown tier, a malformed attribute, an attribute that
-- is not immediately followed by a supported definition, or a nested
-- `--@vm(none)` inside a subtree that stays in the VM -- is a loud build
-- error, never a silently moved boundary.
--
-- Scope, fixed for 2a (see docs/api.md):
--   * attributes are Lua 5.1 syntax; dialect sources (Luau/52/53/cfxlua)
--     never reach the VM on this path, so the attribute is rejected up front
--     instead of being silently inert;
--   * the literal `--@vm` anywhere outside a string is reserved syntax;
--     prose or a trailing comment containing it is a loud error, not a
--     silently mis-scanned file;
--   * `--vm selective`/`except` cannot be combined with `--@vm`;
--   * `--@vm(none)` on a top-level definition lifts it out of the VM
--     entirely (the `--vm except` splicing machinery). A nested definition
--     cannot leave the proto tree; that case is refused, not faked;
--   * secure in a non-secure build compiles the proto with the per-proto
--     knobs only (fusion catalogue, block shuffle). META, dispatch family,
--     decoy synthesis and every other build-global knob stay build-global
--     -- the attribute does NOT turn a balanced build into a max build.
--
-- Returns resolution tables; the builder decides what to do with them.
-- Byte identity: this module is only consulted when the source carries
-- `--@vm`, and attribute-free builds never see any of its output.
local lexer = require("tools.lexer")
local rename = require("tools.luaobfuscator.rename")

local M = {}

local TIERS = { secure = true, fast = true, none = true }
-- Token that may sit before a statement target and still mean "a statement
-- starts here".
local BOUNDARY = { [";"] = true, ["local"] = true, ["do"] = true, ["then"] = true,
    ["else"] = true, ["elseif"] = true, ["until"] = true, ["end"] = true, ["repeat"] = true }

local function trim(text) return (text:gsub("^%s+", ""):gsub("%s+$", "")) end

-- Lines that are *data* for our purposes, found with a small single-pass
-- scanner that knows Lua's lexical shapes: line comments, long comments,
-- quoted strings and long strings all mask the lines they cover (an
-- attribute-looking construct inside one is data, not a directive). Being
-- self-contained avoids masking a real attribute because a string happened to
-- contain the bytes `--[[` earlier in the file.
local function scan_regions(source)
    local regions = {}
    local i, n, line = 1, #source, 1
    local function advance_line(text) for _ in text:gmatch("\n") do line = line + 1 end end
    while i <= n do
        local c = source:sub(i, i)
        if c == "\n" then
            line = line + 1
            i = i + 1
        elseif source:sub(i, i + 1) == "--" then
            local from_line = line
            local opener = source:match("^%-%-%[=*%[", i)
            if opener then
                local eq = opener:match("%[=*%["):sub(2, -2)
                local closer = "]" .. eq .. "]"
                local at = source:find(closer, i + #opener, true)
                local to = at and (at + #closer - 1) or n
                advance_line(source:sub(i, to))
                regions[#regions + 1] = { from_line = from_line, to_line = line, kind = "comment" }
                i = to + 1
            else
                local eol = source:find("\n", i, true)
                i = eol or (n + 1)
            end
        elseif c == "'" or c == '"' then
            local from_line = line
            local j = i + 1
            while j <= n do
                local sc = source:sub(j, j)
                if sc == "\\" then j = j + 2
                elseif sc == c then j = j + 1; break
                elseif sc == "\n" then break -- unterminated; the host parser refuses it anyway
                else j = j + 1 end
            end
            regions[#regions + 1] = { from_line = from_line, to_line = line, kind = "string" }
            i = j
        elseif c == "[" then
            local opener = source:match("^%[=*%[", i)
            if opener then
                local eq = opener:match("%[=*%["):sub(2, -2)
                local closer = "]" .. eq .. "]"
                local at = source:find(closer, i + #opener, true)
                local to = at and (at + #closer - 1) or n
                local from_line = line
                advance_line(source:sub(i, to))
                regions[#regions + 1] = { from_line = from_line, to_line = line, kind = "string" }
                i = to + 1
            else
                i = i + 1
            end
        else
            i = i + 1
        end
    end
    return regions
end

local function data_lines(source)
    local covered = {}
    for _, region in ipairs(scan_regions(source)) do
        for line = region.from_line, region.to_line do covered[line] = true end
    end
    return covered
end

local function split_lines(source)
    local lines = {}
    local line = 1
    for text in (source .. "\n"):gmatch("([^\n]*)\n") do
        lines[line] = text
        line = line + 1
    end
    return lines
end

local function name_of(def)
    if #def.names > 0 then
        local parts = {}
        for i, token in ipairs(def.names) do parts[i] = token.raw end
        return table.concat(parts, ".")
    end
    return def.assigned or "<anonymous>"
end

-- `name = function`: the token before `function` must be `=`, and the
-- assignment target must be a dotted path that starts a statement
-- (start of line, or a statement boundary to its left). `local x = function`
-- is covered by the `local` boundary. Returns true plus the target spelling,
-- or false.
local function is_assignment_target(ctx, def)
    local prev = ctx.tokens[def.start_index - 1]
    if not prev or prev.raw ~= "=" then return false, nil, nil end
    local i = def.start_index - 2
    local target = {}
    local expect = "word"
    while i >= 1 do
        local token = ctx.tokens[i]
        if expect == "word" then
            if token.kind ~= "word" then return false, nil, nil end
            table.insert(target, 1, token.raw)
            expect = "sep"
            i = i - 1
        else
            if token.raw == "." or token.raw == ":" then
                -- the separator itself must live on the same line as the
                -- words it joins
                if i >= 1 and ctx.tokens[i].line ~= token.line then return false, nil, nil end
                table.insert(target, 1, token.raw)
                expect = "word"
                i = i - 1
            else
                break
            end
        end
    end
    if #target == 0 then return false, nil, nil end
    local index = i + 1
    local before = ctx.tokens[index - 1]
    local boundary = (not before) or before.line < ctx.tokens[index].line
        or BOUNDARY[before.raw] or before.raw == "local"
    if not boundary then return false, nil, nil end
    local parts = {}
    for _, raw in ipairs(target) do
        if raw ~= "." and raw ~= ":" then parts[#parts + 1] = raw end
    end
    return true, table.concat(parts, "."), index
end

--- Resolve the `--@vm` attributes in `source`.
---@param source string
---@param label string|nil  file label for error messages
---@return table|nil resolution  `{ intervals, effective, none_top, attributes }`
---@return string|nil error
function M.resolve(source, label)
    label = label or "input"
    if not source:find("--@vm", 1, true) then
        return nil, nil -- no attributes: nothing to do, byte-identical path
    end

    local tokens = lexer.lex(source)
    local ok, found = pcall(function() local _, defs = rename.analyze(tokens); return defs end)
    if not ok then
        return nil, string.format(
            "%s: cannot analyze the function definitions for --@vm: %s (the attribute is Lua 5.1 only)",
            label, tostring(found))
    end
    local index_of = {}
    for i, token in ipairs(tokens) do index_of[token] = i end
    local in_data = data_lines(source)

    local defs = found
    -- Statement line + support status per def.
    local ctx = { tokens = tokens, index_of = index_of }
    for _, def in ipairs(defs) do
        def.end_line = tokens[def.end_index].line
        def.name = name_of(def)
        def.supported = def.kind == "local" or def.kind == "global"
        -- The line the attribute has to sit above is the start of the
        -- statement: `function`/`local` for statement forms, the assignment
        -- target for `name = function` (the `function` keyword may start on a
        -- later line, and the attribute still belongs above the statement).
        if def.kind == "anonymous" then
            local ok_target, target_name, target_index = is_assignment_target(ctx, def)
            if ok_target then
                def.supported = true
                def.assigned = target_name
                def.name = target_name
                def.stmt_line = tokens[target_index].line
            else
                def.stmt_line = tokens[def.start_index].line
            end
        else
            def.stmt_line = tokens[def.start_index].line
        end
    end

    -- Per line: the defs that a `--@vm` attribute on the previous line could
    -- mean. Zero or one is legal; two or more on one line is ambiguous.
    local supported_at_line = {}
    for _, def in ipairs(defs) do
        if def.supported then
            local list = supported_at_line[def.stmt_line] or {}
            list[#list + 1] = def
            supported_at_line[def.stmt_line] = list
        end
    end

    local attributes, lines = {}, split_lines(source)
    local total = #lines
    for number = 1, total do
        if not in_data[number] then
            local text = lines[number]
            if text:find("--@vm", 1, true) then
                local prefix = text:match("^%s*%-%-@vm")
                if prefix then
                    -- Attribute candidate: full scrutiny.
                    local raw = text:sub(#prefix + 1)
                    local malformed = string.format(
                        "%s:%d: malformed --@vm attribute (expected '--@vm(secure|fast|none)')", label, number)
                    if raw:sub(1, 1) ~= "(" then return nil, malformed end
                    local inner = raw:match("^%((.-)%)%s*$")
                    if not inner then return nil, malformed end
                    inner = trim(inner)
                    if not TIERS[inner] then
                        return nil, string.format("%s:%d: unknown tier '%s' (expected secure, fast or none)",
                            label, number, inner)
                    end
                    local following = lines[number + 1]
                    if following and following:match("^%s*%-%-@vm") then
                        return nil, string.format("%s:%d: duplicated --@vm attribute", label, number)
                    end
                    local candidates = supported_at_line[number + 1]
                    if not candidates then
                        return nil, string.format(
                            "%s:%d: --@vm(%s) is not attached to a supported definition "
                                .. "(local function, function a.b, or name = function)",
                            label, number, inner)
                    elseif #candidates > 1 then
                        local names = {}
                        for i, def in ipairs(candidates) do names[i] = def.name end
                        return nil, string.format(
                            "%s:%d: --@vm(%s) cannot tell which definition on line %d it targets (%s); "
                                .. "one definition per line", label, number, inner, number + 1,
                            table.concat(names, ", "))
                    end
                    local def = candidates[1]
                    if def.tier then
                        return nil, string.format("%s:%d: duplicated --@vm attribute on '%s'", label, number, def.name)
                    end
                    def.tier = inner
                    def.attr_line = number
                    attributes[#attributes + 1] = { line = number, tier = inner, name = def.name, def = def }
                else
                    -- `--@vm` in prose, in a trailing comment, or in a short
                    -- string that spans... a line without the directive on its
                    -- own: never silently tolerated.
                    return nil, string.format(
                        "%s:%d: misplaced --@vm (it is an attribute line of its own: "
                            .. "'--@vm(secure|fast|none)' directly above the definition)", label, number)
                end
            end
        end
    end
    if #attributes == 0 then
        -- The only `--@vm` occurrences live inside strings/long comments:
        -- data, not attributes. Nothing to do, attribute-free path stays.
        return nil, nil
    end

    -- `none` inside a live VM subtree cannot be spliced out of the proto
    -- tree; only a top-level none (or a none nested inside one) is legal in a
    -- VM build. A nested secure/fast inside a none subtree is equally
    -- refused: the plain half is one source build and cannot host VM tiers.
    for _, def in ipairs(defs) do
        if def.tier then
            local had_parent = def.parent ~= nil
            local annotated, cur = nil, def.parent
            while cur do
                if cur.tier then annotated = cur; break end
                cur = cur.parent
            end
            if def.tier == "none" then
                if annotated and annotated.tier ~= "none" then
                    return nil, string.format(
                        "%s:%d: --@vm(none) on '%s' sits inside the %s tier of '%s'; a nested "
                            .. "subtree cannot leave the VM. Move the attribute to the outermost "
                            .. "function, or make the enclosing subtree --@vm(none) too",
                        label, def.attr_line, def.name, annotated.tier, annotated.name)
                elseif not annotated and had_parent then
                    return nil, string.format(
                        "%s:%d: --@vm(none) on '%s' sits inside a VM-compiled function; a nested "
                            .. "subtree cannot leave the VM. Move the attribute to the outermost "
                            .. "function, or split the inner one out", label, def.attr_line, def.name)
                end
            else -- secure / fast
                if annotated and annotated.tier == "none" then
                    return nil, string.format(
                        "%s:%d: --@vm(%s) on '%s' sits inside --@vm(none) on '%s'; the plain half "
                            .. "is one source build and cannot host VM tiers. Move the attribute to an "
                            .. "outer definition, or drop it", label, def.attr_line, def.tier, def.name,
                        annotated.name)
                end
            end
        end
    end

    -- Effective tier per def: own attribute, else the nearest annotated
    -- ancestor's tier. Defs are properly nested, so walking parents is enough.
    local function effective(def)
        local cur, depth = def, 0
        while cur do
            if cur.tier then return cur.tier, cur == def end
            cur, depth = cur.parent, depth + 1
        end
        return nil, false
    end

    local intervals, effective_list, none_top = {}, {}, {}
    for _, def in ipairs(defs) do
        local tier, explicit = effective(def)
        if tier then
            if def.tier then
                intervals[#intervals + 1] = { from = def.stmt_line, ["to"] = def.end_line,
                    tier = def.tier, name = def.name, width = def.end_line - def.stmt_line + 1 }
                if tier == "none" and not def.parent then
                    none_top[#none_top + 1] = { name = def.name, kind = def.kind,
                        simple = def.names[1] and def.names[1].raw or nil }
                end
            end
            effective_list[#effective_list + 1] = { name = def.name, tier = tier,
                explicit = explicit, line = def.stmt_line, top = def.parent == nil }
        end
    end
    table.sort(intervals, function(a, b)
        if a.width == b.width then return a.from < b.from end
        return a.width < b.width
    end)

    return {
        intervals = intervals,
        effective = effective_list,
        none_top = none_top,
        attributes = attributes,
    }
end

--- The cheapest possible detection, for builds that should see zero work.
--- Only gates the module; the full scrutiny happens in resolve().
function M.scan(source)
    return source:find("--@vm", 1, true) ~= nil
end

return M
