-- Phase 3c (VM-Improvement-Plan item 9), `--tamper-probes`: designated
-- host-behaviour probes are evaluated by the loader at startup and their
-- OBSERVED answers are folded into the payload key, exactly where the
-- --bind-probe / anti-emulator / --precheck folds land, and exactly as
-- silently. The builder folds the honest expected answer (every probe is a
-- predicate whose honest outcome is `true`, like the anti-emulator checks);
-- the loader folds what the running host actually produces. If any probe
-- disagrees, the key shifts and the payload decodes to garbage -- silently:
-- no error text, no mechanism name, no observable branch. There is no
-- "probe failed" message anywhere, by design. This is NOT --anti-tamper
-- (a runtime integrity check that refuses loudly); that mechanism stays
-- separate and this one names nothing.
--
-- Declaration: `--tamper-probes name[,name...]` naming probes from the
-- fixed menu below. No attribute, no per-function wiring: one flag per
-- artifact, evaluated once per process start, in the loader before the key
-- is used -- the same channel and the same loader order as --precheck.
--
-- Scope (refused loudly everywhere else):
--   * VM pipeline only (--vm off ships no payload to gate);
--   * --vm selective/except refused for the same reason the payload-key
--     fold spans the whole payload;
--   * the secure tier only: --preset max, --secure-online or --pure-online;
--   * the hidden runtime required;
--   * dialects: probes are uneven across hosts, so each probe names the
--     dialects it supports. A probe the user asked for is never silently
--     skipped: it runs, or the build refuses loudly for the dialect.
--
-- Why predicates instead of captured values: raw host answers (clock
-- readings, addresses) differ between the builder's host and any target
-- host, so folding them would refuse every honest host. Each probe reduces
-- to a canonical boolean whose honest outcome is known a priori; the
-- builder folds `true`, the loader folds the observation, and only a host
-- whose behaviour genuinely differs from the honest host's changes the key.
-- Clock probes fold monotonicity / type predicates, never raw readings.
--
-- No new plaintext surface: every probe chunk travels through the same
-- __ld(...) + hidden-runtime envelope the rest of the loader uses, and
-- every host identifier the probes touch is assembled from byte escapes at
-- load (string.char(...)), so no probe name and no probe-table key ever
-- appears in the artifact as text. stderr never names anything either:
-- every emission step is pcall-wrapped and degrades to a wrong digest.
--
-- Per-dialect probe availability (asserted at build time; anything else is
-- a loud refusal, never a silent skip):
--
--   probe               lua51  lua52  lua53  luau   cfxlua
--   islclosure           no     no     no     no     yes
--   debug-info           yes*   yes*   yes*   yes**  yes*
--     * shape check of debug.getinfo (called with 'S')
--     ** existence/type of debug.info only (the Luau call shape is
--        host-version dependent; calling it would false-refuse honest
--        hosts whose debug.info signature differs)
--   getfenv-roundtrip    yes    no     no     no     yes
--   identity             yes    yes    yes    yes    yes
--   clock                yes    yes    yes    yes    yes
--
-- lua51 (the reference host) supports the full menu minus islclosure
-- (an extension of FiveM/GMod, not of 5.1). The other dialects support the
-- documented, named, smaller sets above; choosing the dialect opts into
-- its set, and asking for a probe outside it is refused at build time.
--
-- Canonicalization (identical on both sides; mirrors --precheck): the
-- observed value is reduced to a digest input byte-for-byte: `true`
-- digests as "true" (tostring), `false` as "false", and anything else --
-- including a probe that errored or returned a non-boolean -- as "?".
-- Each probe is digested with the same FNV-style fold the other folds use
-- (h = (h*131 + byte) % 2147483647 from 2166136261 + salt) with
-- salt = (floor(seed)*2654435761 + i*40503) % 1000003 (i = 1-based option
-- order), and the digests sum into the payload key after the
-- --precheck fold.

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

-- Assemble a host identifier from byte escapes so the artifact never
-- carries it as text: string.char(105,115,108, ...).
local function byc(name)
    local bytes = {}
    for i = 1, #name do bytes[#bytes + 1] = tostring(name:byte(i)) end
    return "string.char(" .. table.concat(bytes, ",") .. ")"
end

-- The host-table handles every probe chunk starts from. _G is the one
-- spelling available in every dialect the VM pipeline emits for; host
-- globals are read through it by byte-assembled keys.
local PROLOGUE =
    "local _g = _G\n" ..
    "local _c = string.char\n"

-- Each chunk is a zero-argument function body (as `return (...)` inside an
-- anonymous function the loader mounts) that yields a plain boolean. Every
-- host identifier that could name the mechanism is byte-assembled; the
-- generic stdlib vocabulary (string, table, math, type, pcall, rawequal)
-- is left literal on purpose -- it names no mechanism.
local CHUNKS

do
    local ISLCLOSURE = byc("islclosure")
    local DEBUG = byc("debug")
    local GETINFO = byc("getinfo")
    local INFO = byc("info")
    local GETFENV = byc("getfenv")
    local SETFENV = byc("setfenv")
    local OS = byc("os")
    local CLOCK = byc("clock")
    local STRINGT = byc("string")
    local UPPER = byc("upper")

    CHUNKS = {
        -- FiveM/GMod primitive: islclosure(f) is true for a Lua function,
        -- false for anything else. A host without the primitive fails the
        -- type check; a host whose islclosure lies (constant true, truthy
        -- non-boolean) fails the second comparison.
        islclosure = PROLOGUE ..
            "local f = _g[" .. ISLCLOSURE .. "]\n" ..
            "if type(f) ~= 'function' then return false end\n" ..
            "local up = _g[" .. STRINGT .. "][" .. UPPER .. "]\n" ..
            "return f(up) == true and f(1) == false\n",

        -- lua51/lua52/lua53/cfxlua: debug.getinfo shape. Called with 'S'
        -- on a C function: 'what' is a string, 'linedefined' is a number,
        -- 'short_src' is a string in every 5.x shape.
        ["debug-info:getinfo"] = PROLOGUE ..
            "local d = _g[" .. DEBUG .. "]\n" ..
            "if type(d) ~= 'table' then return false end\n" ..
            "local g = d[" .. GETINFO .. "]\n" ..
            "if type(g) ~= 'function' then return false end\n" ..
            "local ok, i = pcall(g, math.floor, 'S')\n" ..
            "if not ok or type(i) ~= 'table' then return false end\n" ..
            "return type(i.what) == 'string' and type(i.linedefined) == 'number'\n" ..
            "    and type(i.short_src) == 'string'\n",

        -- luau: debug.info is Luau's debug accessor, but its call shape is
        -- host-version dependent, so this probe checks existence and type
        -- only. Calling it would false-refuse honest hosts whose signature
        -- differs; a host without debug.info fails the type check.
        ["debug-info:info"] = PROLOGUE ..
            "local d = _g[" .. DEBUG .. "]\n" ..
            "return type(d) == 'table' and type(d[" .. INFO .. "]) == 'function'\n",

        -- lua51/cfxlua: getfenv/setfenv roundtrip. A setfenv stubbed to a
        -- no-op (or a getfenv that answers with a fresh table) breaks the
        -- equality; a host missing either primitive fails the type check.
        ["getfenv-roundtrip"] = PROLOGUE ..
            "local gf = _g[" .. GETFENV .. "]\n" ..
            "local sf = _g[" .. SETFENV .. "]\n" ..
            "if type(gf) ~= 'function' or type(sf) ~= 'function' then return false end\n" ..
            "local f = function() return 1 end\n" ..
            "local t = {}\n" ..
            "local ok = pcall(sf, f, t)\n" ..
            "if not ok then return false end\n" ..
            "local ok2, e = pcall(gf, f)\n" ..
            "return ok2 and e == t\n",

        -- All dialects: the definitions the host hands out are the objects
        -- they claim to be -- repeated global reads resolve to the same
        -- object (a host whose global table reallocates per read, or whose
        -- stdlib is re-wrapped per access, breaks rawequal twice in a
        -- row). math.pi brackets the true constant without folding it.
        identity = "return type(string) == 'table' and type(table) == 'table'\n" ..
            "    and rawequal(string, string) and rawequal(table, table)\n" ..
            "    and rawequal(math.floor, math.floor) and rawequal(type, type)\n" ..
            "    and rawequal(tostring, tostring) and type(pcall) == 'function'\n" ..
            "    and type(math.pi) == 'number' and math.pi > 3.1415 and math.pi < 3.1416\n",

        -- All dialects: os.clock exists, answers a number and does not run
        -- backwards over a tight loop. Raw readings are never folded; only
        -- the monotonicity predicate is. A frozen clock still passes
        -- (t1 >= t0); a decreasing clock does not. The loop only gives a
        -- coarse clock a chance to advance -- its size changes nothing
        -- about the predicate.
        clock = PROLOGUE ..
            "local o = _g[" .. OS .. "]\n" ..
            "if type(o) ~= 'table' then return false end\n" ..
            "local c = o[" .. CLOCK .. "]\n" ..
            "if type(c) ~= 'function' then return false end\n" ..
            "local t0 = c()\n" ..
            "local n = 0\n" ..
            "for i = 1, 2000 do n = n + (i % 7) end\n" ..
            "local t1 = c()\n" ..
            "return type(t0) == 'number' and type(t1) == 'number' and t1 >= t0 and n > 0\n",
    }
end

-- The probe menu: name -> the dialects the probe supports, and which
-- chunk each dialect runs. A dialect absent from the map is a loud build
-- refusal for that probe, never a silent skip.
local MENU = {
    islclosure = { dialects = { cfxlua = true }, chunk = { default = CHUNKS.islclosure } },
    ["debug-info"] = { dialects = { lua51 = true, lua52 = true, lua53 = true, luau = true, cfxlua = true },
        chunk = { lua51 = CHUNKS["debug-info:getinfo"], lua52 = CHUNKS["debug-info:getinfo"],
            lua53 = CHUNKS["debug-info:getinfo"], luau = CHUNKS["debug-info:info"],
            cfxlua = CHUNKS["debug-info:getinfo"] } },
    ["getfenv-roundtrip"] = { dialects = { lua51 = true, cfxlua = true },
        chunk = { default = CHUNKS["getfenv-roundtrip"] } },
    identity = { dialects = { lua51 = true, lua52 = true, lua53 = true, luau = true, cfxlua = true },
        chunk = { default = CHUNKS.identity } },
    clock = { dialects = { lua51 = true, lua52 = true, lua53 = true, luau = true, cfxlua = true },
        chunk = { default = CHUNKS.clock } },
}

M.MENU = MENU

local function supported(name, dialect)
    local probe = MENU[name]
    if not probe then return nil end
    if probe.dialects[dialect] then return true end
    local names = {}
    for d in pairs(probe.dialects) do names[#names + 1] = d end
    table.sort(names)
    return nil, table.concat(names, ", ")
end

-- The names the CLI help and the docs list; order is the menu order.
M.NAMES = { "islclosure", "debug-info", "getfenv-roundtrip", "identity", "clock" }

--- Validate a requested list against the dialect. Returns the list
--- unchanged on success; on failure returns nil, message. The message
--- names the option, the probe and the dialect -- it is a build-time
--- diagnostic, not part of any artifact.
function M.validate(list, dialect, label)
    label = label or "input"
    if type(list) ~= "table" or #list == 0 then
        return nil, label .. ": --tamper-probes expects a comma-separated list of probe names"
    end
    local seen = {}
    for i, name in ipairs(list) do
        if type(name) ~= "string" or not name:match("^[%a][%w-]*$") then
            return nil, label .. ": --tamper-probes contains an invalid probe name: " .. tostring(name)
        end
        if seen[name] then
            return nil, label .. ": --tamper-probes lists '" .. name .. "' twice"
        end
        seen[name] = true
        local probe = MENU[name]
        if not probe then
            return nil, label .. ": --tamper-probes '" .. name .. "' is not a known probe " ..
                "(known: " .. table.concat(M.NAMES, ", ") .. ")"
        end
        local ok, supported_on = supported(name, dialect)
        if not ok then
            return nil, label .. ": --tamper-probes '" .. name .. "' cannot run on --dialect " ..
                tostring(dialect) .. " (supported: " .. tostring(supported_on) .. "); " ..
                "drop the probe or choose a supported dialect"
        end
    end
    return list
end

--- Build the fold: per-probe salts (option order), the sum the payload
--- key adds, and the entries the emitter inlines. No host evaluation is
--- involved: every honest answer is the predicate's `true`, so the builder
--- folds exactly what an honest host recomputes.
function M.prepare(list, seed)
    if type(list) ~= "table" or #list == 0 then
        return nil, "--tamper-probes expects a comma-separated list of probe names"
    end
    local entries = {}
    local offset = 0
    for i, name in ipairs(list) do
        local salt = (math.floor(seed or 1) * 2654435761 + i * 40503) % 1000003
        offset = (offset + bind_digest_of("true", salt)) % DIGEST_MOD
        entries[#entries + 1] = { name = name, salt = salt }
    end
    return { offset = offset, entries = entries, list = list }
end

--- Chunk for a probe under a dialect (the emitter needs it after the
--- dialect is known). Returns the chunk source, or nil.
function M.chunk(name, dialect)
    local probe = MENU[name]
    if not probe then return nil end
    return probe.chunk[dialect] or probe.chunk.default
end

return M
