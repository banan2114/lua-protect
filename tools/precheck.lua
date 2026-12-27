-- Phase 3b (VM-Improvement-Plan item 8), `--precheck`: designated functions
-- are evaluated by the loader at startup and their return values are folded
-- into the payload key, exactly like the host-binding folds (bind_offset /
-- emu_offset in tools/luavm.lua). The builder executes the same functions in
-- a sandbox at build time and folds what they return there; the loader
-- re-evaluates inline copies at startup and folds what they return in the
-- running host. If the host cannot reproduce the build-time answers the key
-- is wrong and the payload decodes to garbage -- silently. There is no
-- "precheck failed" error: a failing call is indistinguishable from a
-- damaged payload, and the artifact names no mechanism anywhere.
--
-- Declaration: `--precheck name[,name...]` naming plain Lua 5.1 functions
-- (local/global by their simple identifier). No attribute is involved: the
-- fold lives in the payload key, which only the VM loader consults, so the
-- names ride the same option channel as --bind-probe/--bind-expect. A
-- function is called with no arguments, on both sides; marked functions may
-- reference earlier marked functions by name (the option order is the
-- binding order), not later ones, and never themselves (a self-reference
-- returns the function, which cannot canonicalize).
--
-- Scope (refused loudly everywhere else):
--   * VM pipeline only (--vm off ships no payload to gate);
--   * --vm selective/except are refused for the same reason --@vm tiers are;
--   * Lua 5.1 dialect only (dialects never reach the VM path);
--   * the secure tier only: --preset max, --secure-online or --pure-online.
--
-- Build sandbox: a fresh table per capture pass holding ONLY the exact,
-- platform-stable pure standard library (the WHITELIST below, which the
-- loader's host-side environment is built from -- one list, both worlds).
-- No os, io, debug, ffi, package, jit, coroutine, load or math.random.
-- math is limited to exact operations: transcendental results are libm
-- implementation-dependent in the last ulp and would produce artifacts that
-- work on some hosts and refuse others. string.format is fine: LuaJIT
-- formats numbers itself, so %.17g is platform-independent.
--
-- Capture rules:
--   * the function must be a plain definition -- `local function x`,
--     `function x`, `local x = function()`, `x = function()`. Methods
--     (colon syntax, implicit `self`) and dotted targets are not markable.
--   * it is called with ZERO arguments; fixed parameter lists are legal
--     (parameters are nil on both sides), `...` is refused.
--   * any upvalue means a dependency on enclosing state: refused. (The copy
--     is anonymized before loading, so a reference to the function's own
--     name is a free global read of the sandbox binding, never an upvalue.)
--   * returns must canonicalize to nil/boolean/finite number/string;
--     table/userdata/function/thread returns are refused.
--   * the whole pass is run TWICE, in two independent sandboxes; differing
--     canonical results mean non-determinism (addresses, hidden state):
--     refused.
--   * anything else that fails inside the capture is a refusal, never a
--     silently skipped function.
--
-- Canonicalization (identical on both sides; documented in docs/api.md):
--   nil              "n|"
--   boolean          "b1|" / "b0|"
--   finite number    "d" .. string.format("%.17g", value) .. "|"
--   string           "s" .. #value .. ":" .. value .. "|"
-- Multiple returns are concatenated left to right (arity from select('#'));
-- the tuple is what is digested, once per marked function, in option order.
-- Non-finite numbers are refused at build time (their %.17g spelling varies
-- by libc).
local M = {}

local DIGEST_MOD = 2147483647

-- Must produce exactly what luavm.lua's bind_digest_of produces.
local function bind_digest_of(text, salt)
    local h = (2166136261 + salt) % DIGEST_MOD
    for i = 1, #text do
        h = (h * 131 + text:byte(i)) % DIGEST_MOD
    end
    return h
end

-- The exact, platform-stable capture surface. One list, consumed twice: by
-- make_sandbox() below (build time) and by tools/luavm.lua when it emits the
-- environment the loader hands the inlined copies. Adding a member means
-- adding it in both places: the single source of truth is this table.
M.WHITELIST = {
    math = { "floor", "ceil", "abs", "min", "max", "fmod", "modf", "pi", "huge" },
    string = { "sub", "upper", "lower", "byte", "len", "char", "rep",
        "reverse", "find", "match", "gmatch", "gsub", "format" },
    table = { "concat", "insert", "remove", "sort", "unpack" },
    base = { "tostring", "tonumber", "type", "select", "pairs", "ipairs",
        "next", "pcall", "error", "assert", "rawequal", "rawget", "rawset",
        "setmetatable", "getmetatable", "unpack" },
}

-- Canonical fragments. A missing piece (non-finite number, non-scalar
-- return) is a refusal at build time; in the run-time encoder it becomes
-- "?" and simply digests differently -- indistinguishable from damage.
local function frag(value)
    local t = type(value)
    if t == "nil" then return "n|" end
    if t == "boolean" then return value and "b1|" or "b0|" end
    if t == "number" then
        if value ~= value or value == math.huge or value == -math.huge then
            return nil
        end
        return "d" .. string.format("%.17g", value) .. "|"
    end
    if t == "string" then return "s" .. #value .. ":" .. value .. "|" end
    return nil
end

local function canon_frag_list(values, count)
    local out = {}
    for i = 1, count do
        local piece = frag(values[i])
        if not piece then return nil end
        out[#out + 1] = piece
    end
    return table.concat(out)
end

local function pack(...)
    return { n = select("#", ...), ... }
end

-- Build the capture sandbox: a fresh table per pass holding the whitelist
-- bound to the host's functions. References are copied, nothing is mutated,
-- so the marked function cannot poison this build's libraries. Missing keys
-- ERROR instead of reading as nil (a strict __index): a free reference -- a
-- chunk-local of the input the copy cannot see, a host global the sandbox
-- does not provide, a library member outside the exact subset -- is a loud
-- refusal at capture time, never a silent nil.
local function make_sandbox()
    local function strict(what)
        return { __index = function(_, key)
            error("unknown " .. what .. ": " .. tostring(key), 2)
        end }
    end
    local function pick(source, names, what)
        local copy = setmetatable({}, strict(what))
        for _, name in ipairs(names) do
            copy[name] = source and source[name] or nil
        end
        return copy
    end
    local env = setmetatable({
        math = pick(_G.math, M.WHITELIST.math, "math"),
        string = pick(_G.string, M.WHITELIST.string, "string"),
        table = pick(_G.table, M.WHITELIST.table, "table"),
    }, strict("global"))
    for _, name in ipairs(M.WHITELIST.base) do
        env[name] = _G[name]
    end
    env._G = env
    return env
end

local lexer = require("tools.lexer")
local rename = require("tools.luaobfuscator.rename")

local function line_offsets(source)
    local offsets, pos = { 1 }, 1
    while true do
        local nl = source:find("\n", pos, true)
        if not nl then break end
        offsets[#offsets + 1] = nl + 1
        pos = nl + 1
    end
    return offsets
end

local function byte_pos(offsets, line, col)
    local base = offsets[line]
    if not base then return 1 end
    return base + col - 1
end

-- The simple target of `name = function()`. Dotted or method targets are
-- not simple names.
local function anonymous_assignment_target(tokens, def)
    local prev = tokens[def.start_index - 1]
    if not prev or prev.raw ~= "=" then return nil end
    local i = def.start_index - 2
    local target, expect = nil, "word"
    while i >= 1 do
        local token = tokens[i]
        if expect == "word" then
            if token.kind ~= "word" then return nil end
            target = token.raw
            expect = "sep"
            i = i - 1
        elseif token.raw == "." or token.raw == ":" then
            return nil
        else
            break
        end
    end
    return target
end

local function candidates(tokens, defs, name)
    local plain, method_clash = {}, nil
    for _, def in ipairs(defs) do
        def.end_line = def.end_line or tokens[def.end_index].line
        def.start_line = def.start_line or tokens[def.start_index].line
        local found = false
        if def.kind == "local" and #def.names == 1 then
            if def.names[1].raw == name then found = true end
        elseif def.kind == "global" then
            if def.method then
                if def.names[#def.names].raw == name then method_clash = def end
            elseif #def.names == 1 and def.names[1].raw == name then
                found = true
            end
        elseif def.kind == "anonymous" then
            if anonymous_assignment_target(tokens, def) == name then found = true end
        end
        if found then plain[#plain + 1] = def end
    end
    return plain, method_clash
end

-- From the `function` keyword of a def, the parameter list opener is the
-- first "(" in the span: name parts cannot contain one (Lua 5.1 parameter
-- lists are names, dots and commas only).
local function anonymize(source, offsets, def, tokens)
    local keyword = def.start_index
    if def.kind == "local" then keyword = keyword + 1 end -- past `local`
    local start_at = byte_pos(offsets, tokens[keyword].line, tokens[keyword].col)
    local last = tokens[def.end_index]
    local stop_at = byte_pos(offsets, last.line, last.col) + #last.raw - 1
    local span = source:sub(start_at, stop_at)
    local open_paren = span:find("(", #"function" + 1, true)
    if not open_paren then
        return nil, "function keyword has no parameter list"
    end
    local close_paren = span:find(")", open_paren + 1, true)
    local params = close_paren and span:sub(open_paren + 1, close_paren - 1) or ""
    if params:find("%.%.%.") then
        return nil, "variadic parameter ('...') cannot be marked: "
            .. "--precheck calls the function with no arguments"
    end
    return "function" .. span:sub(open_paren)
end

-- One capture pass over the marked names, in option order, with a single
-- shared sandbox: earlier marked functions are visible to later ones, the
-- current one is bound in the sandbox just before it is called (both sides
-- behave the same, so a self-reference deterministically produces a
-- function return, which cannot canonicalize -- refused, loudly).
local function capture_pass(anons, names, label)
    local env = make_sandbox()
    local results = {}
    for i, name in ipairs(names) do
        local load = loadstring("return (" .. anons[name] .. ")", "=s")
        local fn
        if load then
            setfenv(load, env)
            local load_ok, result = pcall(load)
            fn = load_ok and result or nil
        end
        if not fn then
            return nil, string.format("'%s': the captured function does not load", name)
        end
        local deps = {}
        for j = 1, 64 do
            local uname = debug.getupvalue(fn, j)
            if not uname then break end
            deps[#deps + 1] = tostring(uname)
        end
        if #deps > 0 then
            return nil, string.format(
                "'%s' depends on the enclosing scope (upvalue '%s'); "
                    .. "--precheck functions must be self-contained", name, deps[1])
        end
        env[name] = fn
        local result = pack(pcall(fn))
        if not result[1] then
            return nil, string.format("'%s': the call failed: %s", name, tostring(result[2]))
        end
        local values, count = {}, result.n - 1
        for index = 2, result.n do values[index - 1] = result[index] end
        local canon = canon_frag_list(values, count)
        if not canon then
            return nil, string.format(
                "'%s': returns cannot be canonicalized: only nil, boolean, finite number "
                    .. "and string returns are supported", name)
        end
        results[name] = canon
    end
    return results
end

-- Resolve, extract, capture (twice), and fold. Returns
--   { entries = { { name, line, salt, canon, digest, bytes }, ... } }
-- in option order, or nil + a human-readable error naming the function.
-- `seed` fixes the per-function salts (index i in the option order).
function M.prepare(source, seed, names, label)
    label = label or "input"
    if type(names) ~= "table" or #names == 0 then
        return nil, label .. ": --precheck expects a comma-separated list of function names"
    end
    local offsets = line_offsets(source)
    local tokens = lexer.lex(source)
    local ok, found = pcall(function()
        local _, defs = rename.analyze(tokens)
        return defs
    end)
    if not ok then
        return nil, string.format("%s: cannot analyze the function definitions for "
            .. "--precheck: %s", label, tostring(found))
    end
    local defs = found
    local by_name, lines = {}, {}
    for i, name in ipairs(names) do
        local plain, method_clash = candidates(tokens, defs, name)
        if #plain == 0 then
            if method_clash then
                return nil, string.format(
                    "%s:%d: '%s' is a method (colon syntax); --precheck marks plain "
                        .. "functions called with no arguments", label,
                    method_clash.start_line or 1, name)
            end
            return nil, string.format(
                "%s: --precheck '%s' does not name a function definition in the input "
                    .. "(expected 'local function %s', 'function %s', or '%s = function()')",
                label, name, name, name, name)
        end
        if #plain > 1 then
            local at = {}
            for _, def in ipairs(plain) do at[#at + 1] = tostring(def.start_line) end
            return nil, string.format(
                "%s: --precheck '%s' is ambiguous: it names %d definitions (lines %s); "
                    .. "mark only one", label, name, #plain, table.concat(at, ", "))
        end
        local def = plain[1]
        local anon, why = anonymize(source, offsets, def, tokens)
        if not anon then
            return nil, string.format("%s:%d: --precheck '%s': %s", label, def.start_line, name, why)
        end
        by_name[name] = anon
        lines[name] = def.start_line
    end
    local first, why = capture_pass(by_name, names, label)
    if not first then
        local name = why:match("^'([%w_]+)'")
        local line = (name and lines[name]) or 1
        return nil, string.format("%s:%d: --precheck: %s", label, line, why)
    end
    local second, why2 = capture_pass(by_name, names, label)
    if not second then
        return nil, string.format("%s: --precheck: %s", label, why2)
    end
    local entries = {}
    for i, name in ipairs(names) do
        if first[name] ~= second[name] then
            return nil, string.format(
                "%s:%d: --precheck '%s' is non-deterministic: two runs in independent "
                    .. "sandboxes disagreed. Marked functions must compute the same thing "
                    .. "every time", label, lines[name], name)
        end
        local salt = (math.floor(seed or 1) * 2654435761 + i * 40503) % 1000003
        entries[#entries + 1] = {
            name = name,
            line = lines[name],
            salt = salt,
            -- What the loader embeds and evaluates. A self-contained chunk:
            -- chunk 1 builds a shim around the raw function (the shim
            -- reports the return arity with select, which the loader text
            -- may not contain: the entry mask refuses any '...' in the
            -- loader), and the chunk returns raw function AND shim, in
            -- that order. The loader binds the raw function in the copy
            -- environment (same order as the builder capture) and calls
            -- the shim. Varargs never appears in loader text: the shim
            -- carries it inside the quoted chunk.
            bytes = "return (function() local __src = " .. by_name[name]
                .. " return function() local function __pk(...) return select('#', ...), { ... } end return __pk(__src()) end, __src end)()",
            canon = first[name],
            digest = bind_digest_of(first[name], salt),
        }
    end
    -- The sum the loader folds into __rd; computed here so the emitter
    -- needs no new locals at its 200-local ceiling.
    local offset = 0
    for _, entry in ipairs(entries) do
        offset = (offset + entry.digest) % 2147483647
    end
    return { entries = entries, offset = offset }
end

-- The environment the loader hands the inlined copies: a strict whitelist
-- sandbox, spelled as a single self-contained chunk. Static text (derived
-- from M.WHITELIST only), evaluated once by the loader before the first
-- marked function. Runs under pcall there; any failure leaves the copies
-- undecodable and the payload dead, indistinguishable from damage.
local SANDBOX_CHUNK
function M.sandbox_chunk()
    if SANDBOX_CHUNK then return SANDBOX_CHUNK end
    local lines = {
        "return (function()",
        " local function meta_index(_, key) error('unknown global: ' .. tostring(key), 0) end",
        " local meta = { __index = meta_index }",
        " local function pick(src, names)",
        "  local copy = {}",
        "  for _, name in ipairs(names) do copy[name] = src[name] end",
        "  return setmetatable(copy, meta)",
        " end",
    }
    local function list(names)
        local out = {}
        for _, name in ipairs(names) do out[#out + 1] = "'" .. name .. "'" end
        return "{" .. table.concat(out, ",") .. "}"
    end
    lines[#lines + 1] = " local math_copy = pick(math, " .. list(M.WHITELIST.math) .. ")"
    lines[#lines + 1] = " local string_copy = pick(string, " .. list(M.WHITELIST.string) .. ")"
    lines[#lines + 1] = " local table_copy = pick(table, " .. list(M.WHITELIST.table) .. ")"
    lines[#lines + 1] = " local env = setmetatable({ math = math_copy, string = string_copy, table = table_copy }, meta)"
    lines[#lines + 1] = " for _, name in ipairs(" .. list(M.WHITELIST.base) .. ") do env[name] = _G[name] end"
    lines[#lines + 1] = " env._G = env"
    lines[#lines + 1] = " return env"
    lines[#lines + 1] = "end)()"
    SANDBOX_CHUNK = table.concat(lines, "\n")
    return SANDBOX_CHUNK
end

return M
