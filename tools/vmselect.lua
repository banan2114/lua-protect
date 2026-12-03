-- Selective virtualization: only part of a chunk goes into the VM, and the
-- rest stays ordinary (still obfuscated) Lua, in one artifact.
--
-- Two directions, one artifact each:
--
--   --vm selective   only the functions marked `-- luaprotect: vm` are lifted
--                    into the VM program; everything else stays source-level.
--   --vm except      the whole chunk goes into the VM; the functions marked
--                    `-- luaprotect: plain` are lifted out and called from the
--                    VM as host functions.
--
-- Either way the lifted half must not read a local of the chunk it leaves: on
-- the other side of the boundary that name is a global lookup, and the value is
-- nil at run time. That is the silent semantic change this project must not
-- have, so it is refused with the function and the variable named.
local lexer = require("tools.lexer")
local rename = require("tools.luaobfuscator.rename")

local M = {}

-- `-- luaprotect: vm` on its own line, directly above a definition.
local PRAGMA = "^%s*%-%-%s*luaprotect:%s*([%a_][%w_]*)%s*$"

local function line_starts(source)
    local starts, i = { 1 }, 1
    while true do
        local nl = source:find("\n", i, true)
        if not nl then break end
        starts[#starts + 1] = nl + 1
        i = nl + 1
    end
    return starts
end

local function offset_of(starts, token)
    return (starts[token.line] or 1) + (token.col or 1) - 1
end

local function count_lines(text)
    local n = 0
    for _ in text:gmatch("\n") do n = n + 1 end
    return n
end

local function name_of(def)
    local parts = {}
    for i, token in ipairs(def.names) do parts[i] = token.raw end
    return table.concat(parts, ".")
end

local function simple_name(def)
    return def.names[1] and def.names[1].raw or nil
end

--- Lex and analyze, and return everything both directions need.
local function analyze(source, label)
    local tokens, defs = lexer.lex(source), nil
    local ok, err = pcall(function() local _, found = rename.analyze(tokens); defs = found end)
    if not ok then return nil, tostring(err) end

    local starts = line_starts(source)
    local index_of = {}
    for i, token in ipairs(tokens) do index_of[token] = i end
    local tops = {}
    for _, def in ipairs(defs) do
        if def.parent == nil and (def.kind == "local" or def.kind == "global") then
            tops[#tops + 1] = def
        end
    end
    table.sort(tops, function(a, b) return a.start_index < b.start_index end)
    for _, def in ipairs(tops) do
        local first, last = tokens[def.start_index], tokens[def.end_index]
        def.name = name_of(def)
        def.from = offset_of(starts, first)
        def.to = offset_of(starts, last) + #last.raw - 1
        def.line = first.line
        def.text = source:sub(def.from, def.to)
    end
    if #tops == 0 then
        return nil, label .. ": no top-level function definitions found"
    end
    return {
        source = source, label = label, tokens = tokens, defs = defs, tops = tops,
        starts = starts, index_of = index_of,
    }
end

-- Apply `-- luaprotect:` pragmas and `options.names`, and say which definitions
-- carry which marker. The pragma has to be the last non-blank line above a
-- definition: anything else means the author aimed at a function that is not
-- there, and guessing would move the boundary without saying so.
local function mark(ctx, options)
    local vt, got = {}, {}
    for _, name in ipairs(options.names or {}) do vt[name] = true end
    for _, def in ipairs(ctx.tops) do
        local simple = simple_name(def)
        if vt[def.name] or (simple and vt[simple]) then got[def] = "vm" end
    end

    local line = 1
    for text in (ctx.source .. "\n"):gmatch("([^\n]*)\n") do
        local value = text:match(PRAGMA)
        if value then
            if value ~= "vm" and value ~= "plain" then
                return nil, string.format("%s:%d: unknown marker 'luaprotect: %s' (use vm or plain)",
                    ctx.label, line, value)
            end
            local target, target_line
            for _, def in ipairs(ctx.tops) do
                if def.line > line and (not target_line or def.line < target_line) then
                    target, target_line = def, def.line
                end
            end
            if not target then
                return nil, string.format("%s:%d: 'luaprotect: %s' is not followed by a top-level function",
                    ctx.label, line, value)
            end
            -- A marker inside somebody's body would otherwise attach itself to
            -- the next definition down the file, which is not what it says.
            local at = ctx.starts[line] or 1
            for _, def in ipairs(ctx.tops) do
                if at > def.from and at <= def.to then
                    return nil, string.format(
                        "%s:%d: 'luaprotect: %s' sits inside '%s'; only top-level functions can be split",
                        ctx.label, line, value, def.name)
                end
            end
            for l = line + 1, target_line - 1 do
                local from = ctx.starts[l] or #ctx.source + 1
                local to = (ctx.starts[l + 1] or #ctx.source + 1) - 1
                if ctx.source:sub(from, to):match("%S") then
                    return nil, string.format(
                        "%s:%d: 'luaprotect: %s' must sit directly above a definition (blank lines allowed)",
                        ctx.label, line, value)
                end
            end
            got[target] = value
        end
        line = line + 1
    end
    return got
end

-- Does the body of `def` read a local that is created outside it? `allowed`
-- holds the bindings that travel with it (the other functions on the same side
-- of the boundary, or the chunk's own locals in `except` mode).
local function captures(ctx, def, allowed)
    local last_name = def.names[#def.names]
    local body_start = last_name and (ctx.index_of[last_name] or def.start_index) + 1 or def.start_index + 1
    for i = body_start, def.end_index do
        local token = ctx.tokens[i]
        local binding = token.rename_binding
        if binding and not allowed[binding] then
            local owner = binding.owner
            if owner ~= def then
                return string.format("%s:%d: '%s' cannot cross the VM boundary: it reads the local '%s' "
                        .. "of the chunk it leaves. Pass it as an argument instead, or keep the function "
                        .. "on the other side",
                    ctx.label, token.line or 0, def.name, tostring(binding.original))
            end
        end
    end
    return nil
end

-- Identifiers that are free to use as the bridge between the halves.
-- `t.helper` / `{ helper = 1 }` mention the name without referring to it.
local function field_or_key(ctx, index)
    local prev = ctx.tokens[index - 1]
    local next_token = ctx.tokens[index + 1]
    if prev and (prev.raw == "." or prev.raw == ":") then return true end
    if next_token and next_token.raw == "=" and prev
        and (prev.raw == "{" or prev.raw == "," or prev.raw == ";") then
        return true
    end
    return false
end

local function free_name(ctx, wanted)
    local used = {}
    for _, token in ipairs(ctx.tokens) do
        if token.kind == "word" then used[token.raw] = true end
    end
    local name = wanted
    while used[name] do name = name .. "_" end
    return name
end

local function apply_edits(text, edits)
    table.sort(edits, function(a, b) return a[1] > b[1] end)
    for _, edit in ipairs(edits) do
        text = text:sub(1, edit[1] - 1) .. edit[3] .. text:sub(edit[2] + 1)
    end
    return text
end

-- Every local the body of `def` takes from the chunk it leaves, in the order
-- the body first mentions it.
local function captured_locals(ctx, def)
    local last_name = def.names[#def.names]
    local body_start = last_name and (ctx.index_of[last_name] or def.start_index) + 1 or def.start_index + 1
    local found, order = {}, {}
    for i = body_start, def.end_index do
        local binding = ctx.tokens[i].rename_binding
        if binding and binding.owner ~= def and not found[binding] then
            -- Inside a nested function the owner is that function, which is
            -- itself inside `def`: only a binding from *outside* is a capture.
            local owner = binding.owner
            local inside_owner = owner and owner.start_index >= def.start_index
                and owner.end_index <= def.end_index
            if not inside_owner then
                found[binding] = true
                order[#order + 1] = binding
            end
        end
    end
    return order
end

-- A captured local may be handed to the VM only if it is a value at the moment
-- the definition runs and does not become a different one later: the lifted
-- function receives it as an upvalue of a factory call.
local function capture_ok(ctx, def, binding)
    local token = binding.token
    if not token then return false end
    local at = offset_of(ctx.starts, token)
    if at > def.from then
        return false, string.format("%s:%d: '%s' reads the local '%s', which is declared below it; "
                .. "a function in the VM would capture a value that is still nil",
            ctx.label, token.line or 0, def.name, tostring(binding.original))
    end
    local position = ctx.index_of[token]
    for i, other in ipairs(ctx.tokens) do
        if i ~= position and other.rename_binding == binding then
            local next_token = ctx.tokens[i + 1]
            local prev = ctx.tokens[i - 1]
            if next_token and next_token.raw == "=" and not (prev and
                (prev.raw == "{" or prev.raw == "," or prev.raw == ";")) then
                return false, string.format("%s:%d: '%s' reads the local '%s', which is reassigned; "
                        .. "the VM would keep the old value. Keep the function plain",
                    ctx.label, other.line or 0, def.name, tostring(binding.original))
            end
        end
    end
    return true
end

--- `--vm selective`: lift the marked functions into the VM, leave the rest.
local function build_only(ctx, got, options)
    local chosen = {}
    for _, def in ipairs(ctx.tops) do if got[def] == "vm" then chosen[#chosen + 1] = def end end
    if #chosen == 0 then
        return nil, ctx.label .. ": no function is marked for the VM (use `-- luaprotect: vm` above one, "
            .. "or --vm-fns)"
    end

    local table_name = free_name(ctx, options.table or "__luaprotect_vm_fns")
    local bridge_name = free_name(ctx, options.bridge or "__luaprotect_bridge")
    -- A `local function` lifted by name travels as a local of the VM chunk, so
    -- a reference to one is not a capture: both sides end up in that chunk.
    local lifted = {}
    for _, def in ipairs(chosen) do
        local name_token = def.names[1]
        if def.kind == "local" and name_token and name_token.rename_binding then
            lifted[name_token.rename_binding] = def
        end
    end

    -- Chunk locals the lifted bodies read. The VM chunk cannot see them, so the
    -- plain half hands each one over through a table it fills where the
    -- definition used to be -- that is why they must be values by then and not
    -- be replaced later.
    local bridge, bridge_list = {}, {}
    local function bridge_slot(binding)
        local slot = bridge[binding]
        if not slot then
            slot = #bridge_list + 1
            bridge[binding] = slot
            bridge_list[slot] = binding
        end
        return bridge_name .. "[" .. slot .. "]"
    end

    local vm_parts, exports, edits, names = {}, {}, {}, {}
    for index, def in ipairs(chosen) do
        local text = def.text
        local caps = {}
        for _, binding in ipairs(captured_locals(ctx, def)) do
            if not lifted[binding] then
                local ok, why = capture_ok(ctx, def, binding)
                if not ok then return nil, why end
                caps[#caps + 1] = binding
            end
        end

        -- Rename the captured names to their bridge slots inside the body: the
        -- VM chunk has no way to see the chunk's locals.
        if #caps > 0 then
            local rename_edits = {}
            local last_name = def.names[#def.names]
            local body_start = (ctx.index_of[last_name] or def.start_index) + 1
            local slot_of = {}
            for _, binding in ipairs(caps) do slot_of[binding] = bridge_slot(binding) end
            for i = body_start, def.end_index do
                local token = ctx.tokens[i]
                local replacement = token.rename_binding and slot_of[token.rename_binding]
                if replacement then
                    local at = offset_of(ctx.starts, token) - def.from + 1
                    rename_edits[#rename_edits + 1] = { at, at + #token.raw - 1, replacement }
                end
            end
            text = apply_edits(text, rename_edits)
        end

        local vm_text, export, bind
        if #def.names == 1 then
            -- `function f(` -> `local function f(`: the VM chunk is where it
            -- becomes a local, the plain half keeps only the binding.
            vm_text = def.kind == "local" and text or ("local " .. text)
            export = def.names[1].raw
            bind = (def.kind == "local" and "local " or "") .. def.names[1].raw
                .. " = " .. table_name .. "[" .. index .. "]"
        else
            -- `function a.b(..)` / `function a:b(..)`: the head becomes a field
            -- of a holder table, so the colon form keeps its implicit `self`.
            if #caps > 0 then
                return nil, string.format(
                    "%s:%d: '%s' is a method that reads a local of the chunk; pass the table it "
                        .. "sits on to the method, or keep it plain",
                    ctx.label, def.line, def.name)
            end
            local holder = "__sel_t" .. index
            local last = def.names[#def.names]
            local head_at = offset_of(ctx.starts, def.names[1]) - def.from + 1
            local head_end = offset_of(ctx.starts, last) - def.from + #last.raw
            vm_text = "local " .. holder .. " = {}\n" .. text:sub(1, head_at - 1)
                .. holder .. (def.method and ":" or ".") .. last.raw .. text:sub(head_end + 1)
            export = holder .. "." .. last.raw
            local target = {}
            for i, token in ipairs(def.names) do target[i] = token.raw end
            bind = table.concat(target, ".") .. " = " .. table_name .. "[" .. index .. "]"
        end

        -- The plain half fills the bridge, then binds the name to the VM's
        -- function. Both happen where the definition used to be, so anything
        -- above that point still sees exactly what it saw before.
        local fill = {}
        for _, binding in ipairs(caps) do
            fill[#fill + 1] = bridge_name .. "[" .. bridge[binding] .. "] = " .. tostring(binding.original)
        end
        if #fill > 0 then bind = table.concat(fill, "; ") .. "\n" .. bind end

        vm_parts[#vm_parts + 1] = vm_text
        exports[#exports + 1] = export
        names[#names + 1] = def.name
        -- Keep the line count: an error in the plain half must still name the
        -- line of the file the author wrote.
        edits[#edits + 1] = { def.from, def.to, bind .. string.rep("\n", count_lines(def.text)) }
    end

    local plain = apply_edits(ctx.source, edits)
    -- Our markers are build input, not the author's code, and in the artifact
    -- they would point at exactly the lifted functions.
    local kept = {}
    for text in (plain .. "\n"):gmatch("([^\n]*)\n") do
        if not text:match(PRAGMA) then kept[#kept + 1] = text end
    end
    plain = table.concat(kept, "\n")

    -- The VM chunk receives the bridge through its own `...`, so nothing has to
    -- become a global for this direction.
    local vm_source = "local " .. bridge_name .. " = ...\n"
        .. table.concat(vm_parts, "\n") .. "\nreturn {" .. table.concat(exports, ", ") .. "}"

    -- The plain half is wrapped in one function that runs *after* the VM chunk:
    -- it needs the lifted functions to exist by the time it runs, and it wants
    -- its own lines to stay where the author wrote them. Measured against the
    -- alternative (VM runtime first, plain code after it) this moves a line in
    -- an error from "+64" to "+2".
    local main = "__sel_main"
    return {
        mode = "selective",
        vm = vm_source,
        plain = plain,
        count = #chosen,
        names = names,
        table = table_name,
        bridge = bridge_list and #bridge_list or 0,
        prologue = "local " .. table_name .. "\nlocal " .. bridge_name .. " = {}\n"
            .. "local function " .. main .. "(...)\n",
        middle = "\nend\n" .. table_name .. " = (function(...)\n",
        epilogue = "\nend)(" .. bridge_name .. ")\nreturn " .. main .. "(...)\n",
        global = false,
    }
end

--- `--vm except`: the whole chunk goes into the VM, the marked ones stay out.
local function build_except(ctx, got, options)
    local out = {}
    for _, def in ipairs(ctx.tops) do if got[def] == "plain" then out[#out + 1] = def end end
    if #out == 0 then
        return nil, ctx.label .. ": --vm except needs at least one function marked `-- luaprotect: plain`"
    end

    local table_name = free_name(ctx, options.table or "__luaprotect_plain")
    local lifted, slot, names = {}, {}, {}
    for _, def in ipairs(out) do
        names[#names + 1] = def.name
        -- A dotted name (`function a.b`) needs no slot: it is already a field
        -- of a table, and the VM half reaches it through the environment.
        if #def.names == 1 then
            slot[def.names[1].raw] = {
                text = table_name .. "[" .. (#names) .. "]", def = def,
            }
        end
    end
    for _, def in ipairs(out) do
        local name_token = def.names[1]
        if def.kind == "local" and name_token and name_token.rename_binding then
            lifted[name_token.rename_binding] = true
        end
    end

    -- A kept-out function may not read a chunk local: that local now lives in
    -- the VM half. Its own siblings are fine (they share the host side).
    for _, def in ipairs(out) do
        local err = captures(ctx, def, lifted)
        if err then return nil, err end
    end

    local removed = {}
    for _, def in ipairs(out) do removed[#removed + 1] = { def.from, def.to } end
    local function is_removed(from)
        for _, span in ipairs(removed) do
            if from >= span[1] and from <= span[2] then return true end
        end
        return false
    end

    -- Which slot a mention of `token` refers to, if any.
    local function slot_of(position)
        local token = ctx.tokens[position]
        if token.kind ~= "word" or field_or_key(ctx, position) then return nil end
        local entry = slot[token.raw]
        if not entry then return nil end
        local binding = token.rename_binding
        if binding then
            -- A local with this name is a different thing unless it is the
            -- definition we lifted.
            if not lifted[binding] then return nil end
        elseif entry.def.kind == "local" then
            return nil -- the lifted one was a local; an unbound mention is another name
        end
        return entry.text
    end

    local edits = {}
    for position, token in ipairs(ctx.tokens) do
        if token.kind == "word" and not field_or_key(ctx, position) then
            local from = offset_of(ctx.starts, token)
            if not is_removed(from) then
                local replace = slot_of(position)
                if replace then
                    edits[#edits + 1] = { from, from + #token.raw - 1, replace }
                end
            end
        end
    end
    -- Out of the VM half: the definitions themselves, with their lines, go.
    for _, def in ipairs(out) do
        edits[#edits + 1] = { def.from, def.to, string.rep("\n", count_lines(def.text)) }
    end

    -- Into the host half: the definition, with every mention of a lifted name
    -- rewritten to its slot, so one kept-out function can call another.
    local plain_parts = {}
    for _, def in ipairs(out) do
        local text = def.text
        local head = def.names[1]
        local head_end = offset_of(ctx.starts, head) + #head.raw - 1
        local inner = {}
        for position, token in ipairs(ctx.tokens) do
            local at = offset_of(ctx.starts, token)
            if at > head_end and at <= def.to then
                local replace = slot_of(position)
                if replace then
                    inner[#inner + 1] = { at - def.from + 1, at - def.from + #token.raw, replace }
                end
            end
        end
        text = apply_edits(text, inner)
        local entry = slot[head.raw]
        if entry and entry.def == def then
            -- `local function f(...)` / `function f(...)` -> `slot = function(...)`
            text = entry.text .. " = function" .. text:sub((text:find("(", 1, true) or 1))
        end
        plain_parts[#plain_parts + 1] = text
    end

    local vm_source = apply_edits(ctx.source, edits)
    local kept = {}
    for text in (vm_source .. "\n"):gmatch("([^\n]*)\n") do
        if not text:match(PRAGMA) then kept[#kept + 1] = text end
    end

    return {
        mode = "except",
        vm = table.concat(kept, "\n"),
        plain = table_name .. " = {}\n" .. table.concat(plain_parts, "\n"),
        count = #out,
        names = names,
        table = table_name,
        -- No wrapper here: the VM half is the chunk's tail, so its `...` and
        -- top-level `return` keep meaning what they meant. The host half is a
        -- plain prologue that fills one table in the environment.
        prologue = "",
        epilogue = "",
        global = true,
    }
end

--- Split a source into a VM half and a plain half.
---
--- Markers: `-- luaprotect: vm` above a definition means "virtualize this one";
--- `-- luaprotect: plain` means "keep this one at host speed". In `selective`
--- mode only the marked-vm functions are lifted; in `except` mode only the
--- marked-plain ones stay out. `options.names` marks by name (vm_fns).
---@param source string
---@param options table|nil `{ mode = "selective"|"except", names = {...}, table = "..", name = "file.lua" }`
---@return table|nil parts
---@return string|nil error
function M.split(source, options)
    options = options or {}
    local label = options.name or "input"
    local ctx, err = analyze(source, label)
    if not ctx then return nil, err end

    local got, mark_err = mark(ctx, options)
    if not got then return nil, mark_err end

    if options.mode == "except" then return build_except(ctx, got, options) end
    return build_only(ctx, got, options)
end

return M
