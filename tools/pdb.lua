#!/usr/bin/env luajit
-- PDB explain: turn a crash report back into the author's source location.
--
-- Spec: docs/pdb.md (data model §2, lookup §3, acceptance §5). The map is the
-- `--pdb` sidecar a debug build writes (`<artifact>.pdb.json`), uploaded to the
-- server as `server-data/pdb/<fp>.json` (docs/pdb.md §6). This tool never
-- touches the artifact: a release build carries no names, so everything it can
-- say comes from the map, and what the map does not have it says so.
--
--   luajit tools/pdb.lua explain [--text FILE] [--fp FP] [--map PATH] [--dir DIR]
--                                [--url URL] [--token T] [--curl PATH] [--local]
--
-- Paste what the customer pasted -- the runtime's error line, with or without
-- the traceback, with or without a build mark -- and the tool prints the
-- original location. Inputs it understands (see M.parse):
--
--   luajit: app.lua:34: attempt to index a nil value
--   /usr/bin/luajit: app.lua:34: attempt to index a nil value
--   C:\LuaJIT\luajit.exe: app.lua:34: attempt to index a nil value
--   ERROR: app.lua:34: attempt to index a nil value
--   app.lua:34: attempt to index a nil value (field 'config')
--   ... plus a traceback, which is skipped
--   LP7 1cb3a8adee74 - a762f7d3 - -              <- LP_BUILD_MARK=1
--   at [proto 7, pc 21, fp 1cb3a8adee74]         <- the §6 runtime footer
--   fp=1cb3a8adee74
--
-- Exit codes (docs/pdb.md §3): 0 the original location is printed, 1 the map
-- was found and the report explained but no single location is determined,
-- 2 no map for that build, 3 the text is not a crash report (or names no
-- build). Never a guess: a line, a column or a variable name is printed only
-- when the map (or the error text) carries it.

package.path = "./?.lua;" .. package.path

local M = {}

-- ------------------------------------------------------------------ json --

-- The map is JSON and the repo has no decoder (the builder has the encoder,
-- pdb_json in tools/luaprotect.lua). Objects, arrays, strings, numbers,
-- true/false/null, and the escapes that encoder emits; anything else is an
-- error rather than a silently dropped field.

local function json_fail(text, index, why)
    local line = 1
    for _ in text:sub(1, index):gmatch("\n") do line = line + 1 end
    error(string.format("pdb map is not JSON: %s (line %d)", why, line), 0)
end

local function json_ws(text, index)
    return text:find("[^ \t\r\n]", index) or (#text + 1)
end

local function json_escape(text, index)
    -- `index` is the first of the four hex digits (`^` in a pattern anchors to
    -- the start of the whole string, not to an index, so they are sliced out).
    local code = text:sub(index, index + 3)
    if not code:match("^%x%x%x%x$") then json_fail(text, index, "bad \\u escape") end
    local value = tonumber(code, 16)
    index = index + 4
    -- Control characters are the reason the encoder emits these; encode the
    -- code point as UTF-8 (two or three bytes) so anything else survives too.
    if value < 0x80 then return string.char(value), index end
    if value < 0x800 then
        return string.char(0xC0 + math.floor(value / 0x40), 0x80 + value % 0x40), index
    end
    return string.char(0xE0 + math.floor(value / 0x1000),
        0x80 + math.floor(value / 0x40) % 0x40, 0x80 + value % 0x40), index
end

local function json_string(text, index)
    local out, i = {}, index + 1
    while true do
        local plain = text:find('["\\]', i)
        if not plain then json_fail(text, i, "unterminated string") end
        out[#out + 1] = text:sub(i, plain - 1)
        if text:sub(plain, plain) == '"' then return table.concat(out), plain + 1 end
        local escape = text:sub(plain + 1, plain + 1)
        local map = { ['"'] = '"', ["\\"] = "\\", ["/"] = "/", b = "\b",
            f = "\f", n = "\n", r = "\r", t = "\t" }
        if map[escape] then
            out[#out + 1] = map[escape]
            i = plain + 2
        elseif escape == "u" then
            local char
            char, i = json_escape(text, plain + 2)
            out[#out + 1] = char
        else
            json_fail(text, plain, "bad escape \\" .. escape)
        end
    end
end

local function json_value(text, index)
    index = json_ws(text, index)
    local char = text:sub(index, index)
    if char == "{" then
        local object, i = {}, index + 1
        i = json_ws(text, i)
        if text:sub(i, i) == "}" then return object, i + 1 end
        while true do
            i = json_ws(text, i)
            if text:sub(i, i) ~= '"' then json_fail(text, i, "object key is not a string") end
            local key
            key, i = json_string(text, i)
            i = json_ws(text, i)
            if text:sub(i, i) ~= ":" then json_fail(text, i, "missing :") end
            local value
            value, i = json_value(text, i + 1)
            object[key] = value
            i = json_ws(text, i)
            local next_char = text:sub(i, i)
            if next_char == "}" then return object, i + 1 end
            if next_char ~= "," then json_fail(text, i, "missing , or }") end
            i = i + 1
        end
    elseif char == "[" then
        local list, i = {}, index + 1
        i = json_ws(text, i)
        if text:sub(i, i) == "]" then return list, i + 1 end
        while true do
            local value
            value, i = json_value(text, i)
            list[#list + 1] = value
            i = json_ws(text, i)
            local next_char = text:sub(i, i)
            if next_char == "]" then return list, i + 1 end
            if next_char ~= "," then json_fail(text, i, "missing , or ]") end
            i = i + 1
        end
    elseif char == '"' then
        return json_string(text, index)
    elseif text:find("^true", index) then
        return true, index + 4
    elseif text:find("^false", index) then
        return false, index + 5
    elseif text:find("^null", index) then
        return nil, index + 4
    end
    local number = text:match("^-?%d+%.?%d*[eE]?[-+]?%d*", index)
    if number and #number > 0 then return tonumber(number), index + #number end
    json_fail(text, index, "unexpected character " .. (char ~= "" and char or "<eof>"))
end

function M.decode(text)
    local value, index = json_value(text, 1)
    if json_ws(text, index) <= #text then json_fail(text, index, "trailing text") end
    return value
end

-- ---------------------------------------------------------------- parsing --

-- The runtime's own refusals, not application errors: they are raised by the
-- loader or the VM and name a line of the *artifact*, so the map has nothing
-- for them. Explaining what they mean is still the honest answer -- "no source
-- line" plus why -- and it is what a support desk needs first.
M.refusals = {
    ["damaged payload"] = "the artifact refused its own payload: a frame failed its digest, "
        .. "or the native module would not hand the interpreter over. The shipped file is "
        .. "corrupt (truncated, edited, or damaged in transit), or the host tampered with it "
        .. "at run time. Rebuild and resend the artifact; there is no source line to point at.",
    ["bad payload"] = "the packed payload could not be unpacked: the artifact's bytes were "
        .. "changed after the build. No source line applies.",
    ["native module signature mismatch"] = "the embedded native module failed its Ed25519 check, "
        .. "so the loader refused it before dlopen (--native-embed-sign). The artifact was "
        .. "modified after the build.",
    ["native module not found"] = "the artifact was built without the embedded module and the "
        .. ".so/.dll is missing beside it.",
    ["native module mismatch"] = "the module beside the artifact was built for another build.",
    ["native module cannot be loaded"] = "the OS refused to load the module (wrong architecture, "
        .. "noexec temp directory, or an antivirus holding the file).",
    ["protected chunk needs its host"] = "the host hides pcall/error (a sandboxed or hardened "
        .. "runtime); the artifact cannot start there.",
    ["protected chunk needs loadstring"] = "the host has no loadstring/load (a sandboxed or "
        .. "hardened runtime); the payload cannot be compiled there.",
    ["instruction limit exceeded"] = "the VM's instruction budget ran out: an infinite loop in "
        .. "the application, or a host stepping the interpreter.",
    ["invalid VM opcode"] = "the payload's bytecode did not survive: corrupt artifact or a "
        .. "host feeding the VM modified instructions.",
}

local function trim(text)
    return (text:gsub("^%s+", ""):gsub("%s+$", ""))
end

-- The 12-hex build mark (docs/pdb.md §2), from any shape that carries it.
-- LPREP1's `build=` is the module salt, not the mark -- that one is called out
-- instead of being mistaken for a fingerprint.
function M.build_mark(text)
    local footer_proto, footer_pc, footer_fp =
        text:match("%[proto%s+(%d+),%s*pc%s+(%d+),%s*fp%s+(%x+)%]")
    if footer_fp then
        return footer_fp, { proto = tonumber(footer_proto), pc = tonumber(footer_pc) }
    end
    local marked = text:match("(LP7%s+%x+)")
    if marked then
        local fp = marked:match("^LP7%s+(%x+)$")
        if fp and #fp == 12 then return fp end
    end
    local fp = text:match("fp%s*[=:]%s*\"?(%x+)\"?")
    if fp and #fp == 12 then return fp end
    local report = text:match("LPREP1%s+build=(%x+)")
    if report then
        return nil, "the report is an LPREP1 tamper line: its build= field is the module "
            .. "salt, not the 12-hex build mark the map is keyed by. Ask for "
            .. "LP_BUILD_MARK=1 " .. "<artifact> on the machine that crashed."
    end
    return nil
end

-- The interpreter's own name in front of the error line, which is not part of
-- the file. Interpreter paths are the most common paste shape there is, because
-- that is what a shell script's stderr looks like:
--
--   luajit: app.lua:5: ...                    lua5.1: app.lua:5: ...
--   /usr/bin/luajit: app.lua:5: ...           /opt/homebrew/bin/lua5.4: app.lua:5: ...
--   C:\LuaJIT\luajit.exe: app.lua:5: ...       C:\tools\lua: app.lua:5: ...
--   "C:\Program Files\LuaJIT\luajit.exe": app.lua:5: ...
--   ERROR: app.lua:5: ...
--
-- The rule that keeps a real `app.lua:34: message` intact: a program prefix ends
-- at a colon followed by whitespace and never itself ends in `:number`, while a
-- source line's colon is followed by the line number. What may sit in front of
-- that colon is a path (either separator, a drive letter, a quoted Windows path
-- with spaces) and a program name -- letters, digits, `._-` -- never a
-- `:number` tail, and never a stray byte that a path cannot hold.
local function strip_prefix(line)
    local prefix = line:match("^(.-):%s")
    if not prefix or prefix == "" then return line end
    if prefix:match(":%d+$") then return line end
    if not prefix:find('^["%a/\\%.~]') then return line end
    if prefix:find("[^%w_%.%-/\\:~\"%s]") then return line end
    return trim(line:sub(#prefix + 2))
end

-- One crash report, as people paste it. Returns the fields the map can be
-- queried with, or nil + why the text is not a crash report.
function M.parse(text)
    if type(text) ~= "string" or trim(text) == "" then
        return nil, "nothing to explain: paste the error line the customer sent"
    end
    local fp, mark = M.build_mark(text)
    -- build_mark's second value is the footer's {proto, pc} for a footer, and a
    -- note for an LPREP1 line (whose `build=` is a salt, not the mark).
    local footer = type(mark) == "table" and mark or nil
    local mark_note = type(mark) == "string" and mark or nil
    local result = { fp = fp, proto = footer and footer.proto, pc = footer and footer.pc }
    for line in (text .. "\n"):gmatch("([^\n]*)\n") do
        local body = trim(line)
        -- Traceback furniture: the C frames, the "in function" lines and the
        -- inner chunk the VM compiles (its own `name:1:`). None of it is the
        -- error the program raised, and all of it would match the error shape.
        local skipped = body == "" or body:find("^stack traceback:") or body:find("^%[C%]")
            or body:find("^in function") or body:find("%sin function%s") or body:find("%sin main chunk")
            or body:find("^at%s+%[") or body:find("^LP7%s") or body:find("^LPREP1%s")
            or body:find("^fp%s*[=:]")
        if not skipped then
            local stripped = strip_prefix(body)
            local file, line_number, message = stripped:match("^(.-):(%d+):%s*(.*)$")
            if file and file ~= "" and message ~= "" then
                result.file = file
                result.line = tonumber(line_number)
                result.msg = trim(message)
                break
            end
        end
    end
    if not result.file then
        if mark_note then return nil, mark_note end
        if result.fp then
            return nil, "the text carries the build mark but no error line: paste the line "
                .. "the runtime printed (file:line: message)"
        end
        return nil, "the text is not a crash report: no `file:line: message` line in it"
    end
    -- LuaJIT names the value for some errors -- (local 'x'), (field 'x'),
    -- (global 'x'), (upvalue 'x'), (method 'x'). That name is evidence from
    -- the crash itself, so it is used; without it nothing is assumed.
    local kind, name = result.msg:match("%((%l+)%s+'([^']*)'%)")
    if kind == "local" or kind == "upvalue" or kind == "field" or kind == "global"
        or kind == "method" then
        result.kind, result.name = kind, name
    end
    for _, refusal in ipairs({ "damaged payload", "bad payload",
        "native module signature mismatch", "native module not found",
        "native module mismatch", "protected chunk needs its host",
        "protected chunk needs loadstring", "instruction limit exceeded" }) do
        if result.msg:find(refusal, 1, true) then result.refusal = refusal end
    end
    if result.msg:find("native module cannot be loaded", 1, true) then
        result.refusal = "native module cannot be loaded"
    end
    if result.msg:find("invalid VM opcode", 1, true) then result.refusal = "invalid VM opcode" end
    return result
end

-- ------------------------------------------------------------- the map --

-- One map file, whichever copy this is: the sidecar `--pdb` wrote beside the
-- artifact, or `server-data/pdb/<fp>.json` on the server. `fp` (when given) is
-- checked against the map's own: a file copied to the wrong name would
-- otherwise be reported as another build's symbols.
local function read_map(path, fp)
    local file = io.open(path, "rb")
    if not file then return nil, nil end
    local text = file:read("*a")
    file:close()
    local ok, map = pcall(M.decode, text)
    if not ok then
        return nil, string.format("the pdb at %s is unreadable: %s", path, tostring(map))
    end
    if type(map) ~= "table" or type(map.protos) ~= "table" then
        return nil, string.format("the pdb at %s is not a pdb map (no `protos`)", path)
    end
    if fp and type(map.fp) == "string" and map.fp ~= fp then
        return nil, string.format("the pdb at %s is for build %s, not %s", path, map.fp, fp)
    end
    if not map.fp then map.fp = fp end
    map.path = path
    return map
end

function M.load_map(dir, fp)
    if not dir or dir == "" then return nil, "no map directory given" end
    local path = dir .. "/" .. fp .. ".json"
    local map, err = read_map(path, fp)
    if map then return map end
    if err then return nil, err end
    return nil, string.format("no pdb for build %s (looked for %s)", fp, path)
end

function M.load_file(path)
    if not path or path == "" then return nil, "no map file given" end
    local map, err = read_map(path, nil)
    if map then return map end
    return nil, err or ("no pdb at " .. path)
end

-- GET /admin/pdb/<fp> -- the fetch half of `activate admin pdb-get`, shared so
-- the manager, the CLI and the explain path ask the same question the same
-- way. Returns the map's bytes, or nil + a message that can be printed as-is.
function M.fetch(opts)
    opts = opts or {}
    if not opts.fp or not opts.fp:match("^[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]"
        .. "[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]$") then
        return nil, "a pdb fetch needs the 12-hex build mark (LP_BUILD_MARK=1 <artifact> prints it)"
    end
    if not opts.url or opts.url == "" then
        return nil, "no admin URL: pass --url or set LP_ADMIN_URL"
    end
    if not opts.token or opts.token == "" then
        return nil, "no admin token: pass --token or set ACTIVATION_ADMIN_TOKEN "
            .. "(the admin API is bearer-authenticated)"
    end
    -- The body goes to a file, not through the pipe: what comes back is the
    -- map's bytes verbatim (a `pdb-get --out` has to save exactly what the
    -- server stored), while the pipe carries curl's own diagnostics.
    local body_path = os.tmpname()
    local command = string.format("%s -sS -m 10 -H %q -o %q %q", opts.curl or "curl",
        "Authorization: Bearer " .. opts.token, body_path,
        opts.url .. "/admin/pdb/" .. opts.fp)
    local pipe = io.popen(command .. " 2>&1", "r")
    if not pipe then return nil, "cannot run " .. tostring(opts.curl or "curl") end
    local diagnostics = pipe:read("*a") or ""
    pipe:close()
    local file = io.open(body_path, "rb")
    local body = file and (file:read("*a") or "") or ""
    if file then file:close() end
    os.remove(body_path)
    local answer = trim(body ~= "" and body or diagnostics)
    local api_error = answer:match('"error"%s*:%s*"([^"]*)"')
    if api_error then
        return nil, string.format("no pdb for build %s: %s (a build made without --pdb has "
            .. "no map, and a map that was never uploaded is not on the server)", opts.fp, api_error)
    end
    if not answer:find("^%s*{") then
        local detail = answer:gsub("\n", " "):sub(1, 200)
        return nil, "no pdb answer from " .. opts.url
            .. (detail ~= "" and (": " .. detail)
                or " (is the admin API running, and is the port forwarded?)")
    end
    return body
end

-- --------------------------------------------------------- resolution --

local function basename(path)
    return (tostring(path):gsub("^.*[/\\]", ""))
end

local function same_file(map_file, error_file)
    if map_file == nil or error_file == nil then return false end
    if map_file == error_file then return true end
    -- The runtime names the chunk by the file name the build embedded
    -- (`app.lua`); the map may carry the path the build was given
    -- (`src/app.lua`). The base name is the part both sides agree on.
    return basename(map_file) == basename(error_file)
end

local function proto_ids(map)
    local ids = {}
    for id in pairs(map.protos) do ids[#ids + 1] = tostring(id) end
    table.sort(ids, function(a, b) return (tonumber(a) or 0) < (tonumber(b) or 0) end)
    return ids
end

-- What the map knows about a parsed report. `kind` is the honest maximum:
--   "pc"        the report named proto+pc (the §6 footer) and the map has it
--   "proto"     one prototype is determined (definition line match)
--   "ambiguous" several prototypes share that definition line
--   "refusal"   the runtime's own refusal, not an application error
--   "missing"   the map has no prototype for that location
function M.resolve(map, parsed)
    local outcome = { fp = map.fp or parsed.fp, entry = map.entry, built_at = map.built_at,
        options = map.options, parsed = parsed, path = map.path }
    if parsed.refusal then
        outcome.kind = "refusal"
        outcome.why = M.refusals[parsed.refusal] or "the runtime refused the artifact"
        return outcome
    end
    if parsed.proto and map.protos[tostring(parsed.proto)] or parsed.proto and map.protos[parsed.proto] then
        local proto = map.protos[tostring(parsed.proto)] or map.protos[parsed.proto]
        outcome.kind = parsed.pc and "pc" or "proto"
        outcome.proto, outcome.proto_id = proto, parsed.proto
        if parsed.pc then
            local entry = proto.pc and (proto.pc[tostring(parsed.pc)] or proto.pc[parsed.pc])
            outcome.pc, outcome.pc_entry = parsed.pc, entry
            if not entry then
                -- Sparse map: a pc on the definition line has no entry, and
                -- that is the map saying "this one line", not a missing record.
                outcome.pc_exact = false
            else
                outcome.pc_exact = true
            end
        end
        return outcome
    end
    local matching = {}
    for _, id in ipairs(proto_ids(map)) do
        local proto = map.protos[id]
        local defined = proto.defined or {}
        if defined.line == parsed.line and same_file(defined.file, parsed.file) then
            matching[#matching + 1] = { id = id, proto = proto }
        end
    end
    if #matching == 1 then
        outcome.kind = "proto"
        outcome.proto_id = tonumber(matching[1].id)
        outcome.proto = matching[1].proto
        return outcome
    end
    if #matching > 1 then
        outcome.kind = "ambiguous"
        outcome.candidates = matching
        return outcome
    end
    outcome.kind = "missing"
    -- Anything at all under that file name? Saying so separates "the client
    -- sent the wrong build's error" from "the map has no such function".
    local elsewhere = {}
    for _, id in ipairs(proto_ids(map)) do
        local proto = map.protos[id]
        if same_file((proto.defined or {}).file, parsed.file) then
            elsewhere[#elsewhere + 1] = { id = id, proto = proto }
        end
    end
    outcome.same_file = elsewhere
    return outcome
end

-- ------------------------------------------------------------- rendering --

local function sorted_slots(slots)
    local out = {}
    for slot in pairs(slots or {}) do out[#out + 1] = tonumber(slot) or slot end
    table.sort(out, function(a, b) return (tonumber(a) or 0) < (tonumber(b) or 0) end)
    return out
end

local function name_of(proto)
    return proto.name or "(chunk)"
end

-- The prototype's mapped source lines, as the map has them: sparse entries are
-- exactly the pcs whose line differs from the definition line, so the set of
-- lines here is the honest answer to "which statements could this be".
local function mapped_lines(proto)
    local lines, seen, count = {}, {}, 0
    for _, entry in pairs(proto.pc or {}) do
        count = count + 1
        local line = entry.line
        if line and not seen[line] then
            seen[line] = true
            lines[#lines + 1] = line
        end
    end
    table.sort(lines)
    return lines, count
end

local function where(file, line, col)
    if not file then return "?" end
    local text = tostring(file)
    if line then text = text .. ":" .. tostring(line) end
    if col then text = text .. ":" .. tostring(col) end
    return text
end

-- The explanations above are prose; wrapping them keeps the answer readable in
-- an 80-column terminal without inventing markup.
local function wrap(text, indent, width)
    width = width or 78
    local lines, current = {}, indent
    for word in tostring(text):gmatch("%S+") do
        if #current + 1 + #word > width and current ~= indent then
            lines[#lines + 1] = current
            current = indent .. word
        else
            current = current .. (current == indent and "" or " ") .. word
        end
    end
    if current ~= indent then lines[#lines + 1] = current end
    return lines
end

local function x_pad(text, width)
    text = tostring(text)
    if #text >= width then return text .. " " end
    return text .. string.rep(" ", width - #text)
end

local function explain_nil_hint(proto, parsed, lines, pc_known)
    if parsed.msg and parsed.msg:find("attempt to index", 1, true) then
        local locals, upvalues = proto.locals or {}, proto.upvalues or {}
        if not parsed.kind then
            -- LuaJIT prints (local 'x') only when it can name the value; in the
            -- VM it usually cannot. Saying so beats printing the locals again
            -- as if one of them were the answer.
            lines[#lines + 1] = "  value          the error names no variable: the locals above "
                .. "are the prototype's,"
            if pc_known then
                -- The pc says where, not which name: the map records names and
                -- positions, not the operand an instruction reads.
                lines[#lines + 1] = "                 and the map records names, not which of them "
                    .. "this instruction read."
            else
                lines[#lines + 1] = "                 and without the pc nothing says which one was nil."
            end
            return
        end
        local found
        if parsed.kind == "local" then
            for _, slot in ipairs(sorted_slots(locals)) do
                if locals[slot] == parsed.name or locals[tostring(slot)] == parsed.name then
                    found = string.format("the nil value is local '%s' (slot %s of %s)",
                        parsed.name, tostring(slot), name_of(proto))
                    break
                end
            end
            if not found then
                found = string.format("the error names a local '%s' but this prototype's map "
                    .. "has no such local", parsed.name)
            end
        elseif parsed.kind == "upvalue" then
            for _, index in ipairs(sorted_slots(upvalues)) do
                if upvalues[index] == parsed.name or upvalues[tostring(index)] == parsed.name then
                    found = string.format("the nil value is upvalue '%s' (upvalue %s of %s)",
                        parsed.name, tostring(index), name_of(proto))
                    break
                end
            end
            if not found then
                found = string.format("the error names an upvalue '%s' but this prototype's map "
                    .. "has no such upvalue", parsed.name)
            end
        else
            found = string.format("the error says the value being indexed is a nil %s '%s'; it is "
                .. "not one of this prototype's locals or upvalues", parsed.kind, parsed.name)
        end
        if found then lines[#lines + 1] = "  value          " .. found end
    end
end

-- The rendered answer + exit code. `outcome` comes from M.resolve.
function M.render(outcome, parsed)
    local lines = {}
    local function add(text) lines[#lines + 1] = text end
    local header = "build " .. tostring(outcome.fp or parsed.fp)
    if outcome.entry then header = header .. "   entry " .. tostring(outcome.entry) end
    add(header)
    if outcome.options and outcome.options.preset then
        local options = outcome.options
        add(string.format("  built with preset %s, seed %s, dialect %s",
            tostring(options.preset), tostring(options.seed), tostring(options.dialect)))
    end
    if outcome.kind == "refusal" then
        add("")
        add(string.format("  this is not an application error: the runtime refused the artifact (%s).",
            tostring(parsed.refusal)))
        for _, line in ipairs(wrap(outcome.why, "  ")) do add(line) end
        add("")
        add("  no source line: the file:line in the message is a line of the artifact itself.")
        return table.concat(lines, "\n"), 1
    end
    if outcome.kind == "missing" then
        add("")
        add(string.format("  no prototype in the map is defined at %s.", where(parsed.file, parsed.line)))
        if outcome.same_file and #outcome.same_file > 0 then
            add(string.format("  the map does know %s, at these definition lines:", parsed.file))
            for _, candidate in ipairs(outcome.same_file) do
                local defined = candidate.proto.defined or {}
                add(string.format("    proto %-4s %-20s defined at line %s", candidate.id,
                    name_of(candidate.proto), tostring(defined.line)))
            end
            add("  so the report is from another build of this file, or the line moved since.")
        else
            add("  this map has no prototype under that file name at all: check the mark.")
        end
        return table.concat(lines, "\n"), 1
    end
    if outcome.kind == "ambiguous" then
        add("")
        add(string.format("  %d prototypes are defined at %s -- the line alone does not say which:",
            #outcome.candidates, where(parsed.file, parsed.line)))
        for _, candidate in ipairs(outcome.candidates) do
            add(string.format("    proto %-4s %-20s locals: %s", candidate.id,
                name_of(candidate.proto), table.concat(
                    (function()
                        local names = {}
                        local locals = candidate.proto.locals or {}
                        for _, slot in ipairs(sorted_slots(locals)) do
                            names[#names + 1] = tostring(locals[slot] or locals[tostring(slot)])
                        end
                        return names
                    end)(), ", ")))
        end
        add("  a report carrying [proto N, pc M, fp F] pins one of them.")
        return table.concat(lines, "\n"), 1
    end
    local proto = outcome.proto or {}
    local defined = proto.defined or {}
    add(string.format("  proto %-4s %-20s stage %s", tostring(outcome.proto_id),
        name_of(proto), tostring(proto.stage or 1)))
    if outcome.kind == "pc" and outcome.pc_exact then
        local entry = outcome.pc_entry
        add(string.format("  %s -> %s", x_pad("pc " .. tostring(outcome.pc), 18),
            where(entry.file or defined.file, entry.line or defined.line, entry.col)))
    elseif outcome.kind == "pc" then
        add(string.format("  %s -> %s", x_pad("pc " .. tostring(outcome.pc), 18),
            where(defined.file, defined.line)))
        add("  (the map has no separate entry for that pc: it runs on the definition line)")
    end
    add(string.format("  %s %s   defined at %s", x_pad("function", 18), name_of(proto),
        where(defined.file, defined.line)))
    if outcome.kind == "proto" then
        local mapped, count = mapped_lines(proto)
        add("")
        add("  statement      not determined: the runtime prints the function's definition")
        add("                 line, and this report carries no pc. Not a guess -- the")
        if #mapped > 0 then
            add(string.format("                 map's candidate source lines are %s (%d mapped",
                table.concat(mapped, ", "), count))
            add("                 pcs; every other pc is on the definition line).")
        else
            add("                 map's only mapped line is the definition line.")
        end
        add("                 A report carrying [proto N, pc M, fp F] pins the exact one.")
    end
    local locals = proto.locals or {}
    if next(locals) ~= nil then
        local parts = {}
        for _, slot in ipairs(sorted_slots(locals)) do
            parts[#parts + 1] = string.format("slot %s = %s", tostring(slot),
                tostring(locals[slot] or locals[tostring(slot)]))
        end
        add(string.format("  %s %s", x_pad("locals", 18), table.concat(parts, "   ")))
    end
    local upvalues = proto.upvalues or {}
    if next(upvalues) ~= nil then
        local names = {}
        for _, index in ipairs(sorted_slots(upvalues)) do
            names[#names + 1] = tostring(upvalues[index] or upvalues[tostring(index)])
        end
        add(string.format("  %s %s", x_pad("upvalues", 18), table.concat(names, ", ")))
    end
    explain_nil_hint(proto, parsed, lines, outcome.kind == "pc")
    add("")
    add("  source: " .. tostring(outcome.path or "pdb map"))
    return table.concat(lines, "\n"), 0
end

-- ------------------------------------------------------------- explain --

-- The whole lookup, for the CLI and for the manager: text in, rendered answer
-- + exit code out. `opts` carries what the caller knows (--text, --fp, --dir,
-- --url/--token for the server, `local_only`).
function M.explain(opts)
    opts = opts or {}
    local parsed, why = M.parse(opts.text)
    if not parsed then
        return "pdb: " .. tostring(why), 3
    end
    local fp = opts.fp or parsed.fp
    local map, err
    if opts.map then
        -- The map beside the artifact (the §5 acceptance case): its own fp is
        -- the build, so a report that carries no mark is still explainable.
        -- A --map the user named is not a directory to fall back from: if it
        -- cannot be read, that is the answer, not "no pdb for this build".
        map, err = M.load_file(opts.map)
        if not map then return "pdb: " .. tostring(err), 2 end
        if fp and map.fp and map.fp ~= fp then
            return string.format("pdb: the pdb at %s is for build %s, not %s",
                opts.map, tostring(map.fp), fp), 2
        end
        fp = fp or map.fp
    end
    if not fp then
        return "pdb: the report names no build. Paste the line with the build mark "
            .. "(LP_BUILD_MARK=1 <artifact> prints it), or pass --fp / --map.", 3
    end
    if not fp:match("^[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]"
        .. "[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]$") then
        return "pdb: " .. tostring(fp) .. " is not a build mark (12 lowercase hex digits)", 3
    end
    parsed.fp = fp
    if not map then map, err = M.load_map(opts.dir, fp) end
    local from_server, server_err = false, nil
    if not map and not opts.local_only and opts.url and opts.token then
        local body, fetch_err = M.fetch{ url = opts.url, token = opts.token, fp = fp, curl = opts.curl }
        if body then
            local ok, decoded = pcall(M.decode, body)
            if ok and type(decoded) == "table" and type(decoded.protos) == "table" then
                map, from_server = decoded, true
            else
                server_err = "the server's pdb for build " .. fp .. " is unreadable"
            end
        else
            server_err = fetch_err
        end
    end
    if not map then
        local message = { "pdb: " .. tostring(err or ("no pdb for build " .. fp)) }
        -- The local miss stays the headline (it names the file it looked for);
        -- the server's reason follows, so "not uploaded" and "no token" do not
        -- read the same.
        if server_err then
            for _, line in ipairs(wrap(server_err, "  ")) do message[#message + 1] = line end
        end
        message[#message + 1] = "  a build made without --pdb has no map at all; otherwise upload"
        message[#message + 1] = "  the map the build wrote: activate.lua admin pdb-post --file <map>"
        return table.concat(message, "\n"), 2
    end
    map.fp = map.fp or fp
    local outcome = M.resolve(map, parsed)
    if from_server then outcome.path = "server /admin/pdb/" .. fp end
    return M.render(outcome, parsed)
end

-- ------------------------------------------------------------------ cli --

local function die(message)
    io.stderr:write("pdb: " .. tostring(message) .. "\n")
    os.exit(2)
end

local function read_file(path)
    local file, err = io.open(path, "rb")
    if not file then die("cannot read " .. tostring(path) .. ": " .. tostring(err)) end
    local text = file:read("*a")
    file:close()
    return text
end

local function usage()
    io.write([[
usage: luajit tools/pdb.lua explain [options]

  Turns a crash report from a protected build back into the author's source
  location, using the build's `--pdb` map (docs/pdb.md). Release builds carry
  no names: what the map does not have, the answer says it does not have.

  --text FILE      the report to explain ("-" reads stdin; default stdin)
  --fp FP          the 12-hex build mark, when the report does not carry one
                   (LP_BUILD_MARK=1 <artifact> prints it)
  --map PATH       one map file (<artifact>.pdb.json from the build) instead of
                   the server's directory
  --dir DIR        where the maps are (default server-data/pdb)
  --local          never ask the server, local maps only
  --url URL        admin API base (default $LP_ADMIN_URL)
  --token T        admin bearer token (default $ACTIVATION_ADMIN_TOKEN)
  --curl PATH      curl binary (default "curl")

Exit codes: 0 the original location is printed; 1 the map was found and the
report explained, but no single location is determined; 2 no map for that
build; 3 the text is not a crash report (or names no build).
]])
end

local function main(argv)
    local command = argv[1]
    if not command or command == "-h" or command == "--help" then
        usage()
        return command and 0 or 2
    end
    if command ~= "explain" then
        die("unknown command " .. command .. " (see: luajit tools/pdb.lua --help)")
    end
    local opts = { dir = "server-data/pdb", url = os.getenv("LP_ADMIN_URL"),
        token = os.getenv("ACTIVATION_ADMIN_TOKEN") }
    local i = 2
    while i <= #argv do
        local a = argv[i]
        if a == "--local" then
            opts.local_only = true
            i = i + 1
        elseif a == "--text" or a == "--fp" or a == "--map" or a == "--dir"
            or a == "--url" or a == "--token" or a == "--curl" then
            local value = argv[i + 1]
            if value == nil then die(a .. " needs a value") end
            local key = a:sub(3)
            opts[key == "text" and "text_path" or key] = value
            i = i + 2
        else
            die("unknown option " .. a .. " (see: luajit tools/pdb.lua --help)")
        end
    end
    if opts.text_path and opts.text_path ~= "-" then
        opts.text = read_file(opts.text_path)
    elseif not opts.text then
        opts.text = io.read("*a") or ""
    end
    local text, code = M.explain(opts)
    io.write(text, "\n")
    return code
end

-- Library when required, CLI when run: tests/pdb.lua loads the module, and
-- only a run of this file itself (arg[0] is this path) starts the CLI. The
-- same rule as tools/telemetry.lua, so `--text` cannot be stolen by a require.
local source = debug and debug.getinfo and debug.getinfo(1, "S").source or ""
if source:sub(1, 1) == "@" and arg and arg[0] == source:sub(2) then
    os.exit(main(arg))
end

return M
