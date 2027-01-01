-- Phase 5, item 16: the in-repo dialect corpus.
--
-- The live side of the corpus runs real code on real hosts (Garry's Mod, Roblox)
-- through the tester and the loader work; that cannot live in a checkout. This
-- is the build-side half: sample programs shaped like the code those hosts
-- actually run, one per dialect surface, each built with the dialect it belongs
-- to and -- when the reference interpreter is installed -- *run*, with the
-- artifact's output compared against the plain run of the same source. A sample
-- that only builds proves nothing about semantics; the differential is the test.
--
-- Two things make this a corpus rather than a pile of fixtures.
--
-- 1. THE LEDGER. Every result the outside world gave us is recorded here, with
--    the date, the outcome and one line of lesson, so the next person reads a
--    history instead of rediscovering it:
--
--      live-gmod-2026-12-28   GLua / Garry's Mod   blocked
--        The VM loader needs `loadstring`; GMod's sandbox does not expose it,
--        so a VM build refuses with "protected chunk needs loadstring" before
--        any payload runs. The host compiles code through `CompileString`
--        instead -- routing the loader through it is the open ticket.
--        Lesson: on GLua the loader's entry point is CompileString, not
--        loadstring, and that is a loader change, not a build option.
--
--      live-roblox-2026-12-28  Luau / Roblox       pending
--        No Roblox host in the harness. The build side is covered by the Luau
--        samples below; a live canary needs a Roblox runner first.
--        Lesson: an artifact is only "verified on Roblox" when something
--        actually ran it there -- a Luau interpreter is not a Roblox host.
--
--      live-gmod-2026-12-29   GLua / Garry's Mod   pass, with a known false positive
--        The loader fix landed live, so the v1 blocker is gone. balanced: all
--        nine [LPTEST] lines exact on the server realm and on the client realm,
--        no errors. max: the same nine lines exact on both realms, and then
--        `[ERROR] instrumentation detected` at gmod-canary-max.lua:147 -- the
--        anti-debug hook guard tripping on the ambient GLua debug hook, ticketed
--        to the guard. Recorded as a known false positive, not as a pass: the
--        payload was right, the guard was wrong, and "9/9 so it passed" would
--        hide exactly the thing worth knowing.
--        Lesson: a guard that inspects debug hooks has to expect the host to have
--        one installed already; matching every marker line does not make a run
--        clean.
--
--      live-roblox-2026-12-29  Luau / Roblox       pass
--        Visible builds, both presets: all nine lines exact, no errors (sources
--        roblox-canary-balanced:143 and roblox-canary-max:159). Hidden builds
--        refuse on Roblox by design, per the hoststubs matrix, and Luau has no
--        debug.gethook, so the max guard is inert there rather than armed.
--        Lesson: on that host a hidden build is refused outright instead of being
--        half-guarded -- the honest answer, and the one worth keeping.
--
--      live-gmod-2026-12-31   GLua / Garry's Mod   pass
--        First max run refused with `instrumentation detected`: the loader guard
--        was tripping on the host's own CompileString adapter (GLua has no
--        loadstring/load). bind-digest lives on a forked beta3 build and gets the
--        documented refusal, so the run used --no-bind-digest. After #222 (the
--        same class of guard hardened again in #223): max with anti-debug on,
--        --no-bind-digest, on a live GMod host (build 2026.12.11) -- all nine
--        [LPTEST] lines exact on the server realm and on the client realm, no
--        errors.
--        Lesson: the host's own compile adapter is not instrumentation -- a
--        guard downstream of CompileString has to expect the host's compile path.
--
--      live-roblox-potassium-2026-12-31  Luau / Roblox (Potassium executor)  pass
--        balanced was already 9/9 exact before the fix. max refused with
--        `instrumentation detected` before #223. The tester's probe found that
--        Potassium's debug.getinfo is a polyfill without a `what` field for C
--        functions (debug.info says [C]). After #223: max, anti-debug on,
--        visible Luau build -- all nine [LPTEST] lines exact.
--        Lesson: a missing what field is not evidence -- the guard trips only on
--        a positive non-"C" string.
--
--      live-cs2-metamod-2026-12-31  LuaJIT / CS2 Metamod  pass
--        CS2 with Metamod Lua (LuaJIT 2.1.1797059345): max with --no-bind-digest
--        and anti-debug on, and balanced -- all nine [LPTEST] lines exact. The
--        probe found loadstring/load present, string.dump behaving as stock, no
--        debug library at all (the guard is inert), and no CompileString.
--        Lesson: with no debug library the hook guard is inert, not armed --
--        absence of the library is a clean pass, not a gap.
--
--    Entries are appended, never rewritten: v1 stays under v2, and the suite fails
--    if a later entry is dated before an earlier one. The nine [LPTEST] lines are
--    recorded verbatim in `CANARY_LINES` below ("9/9 exact" means those nine
--    strings in that order); an entry that claims them has to point at them, and
--    the suite fails if a copy is used instead.
--
-- 2. THE CATALOGUE. Syntax the builder cannot honour is *not* silently dropped:
--    each construct is built here and its current outcome is pinned, refusal or
--    build. GMod has no dialect at all, so everything GLua-shaped is catalogued
--    (`&&` is refused, `continue` builds but as the Luau dialect). A gap that
--    stops being a gap leaves this table and becomes a sample that runs: the
--    Luau generalized-iteration entry -- the first thing this corpus found --
--    was pinned here from 2026-12-28 and graduated on 2026-12-29, when the
--    compiler learned to lower a bare iterator expression, into
--    `luau.iter.generalized` plus the generalized forms of the two Roblox
--    samples. The pin was what made the fix checkable; the differential is what
--    keeps it fixed.
--
-- Interpreter policy, the same as `tests/luau.lua` and `tests/cfxlua.lua`: a
-- missing reference binary skips its cases with a printed reason, and CI installs
-- both in hard steps (`.github/workflows/ci.yml`). On Linux CI that skip is
-- enforced as a *failure* by name (`missing_interpreter`), because there it can
-- only mean the setup broke -- a corpus whose differentials all skipped would
-- otherwise be green and prove nothing. Locally, set `LUA54_BIN` / `LUAU_BIN`.
--
-- macOS follows the dialect suites: the corpus is Linux-only in CI (the
-- interpreter setup lives there), and the binary-free validation cases still run
-- everywhere `make test` runs.
package.path = "./?.lua;" .. package.path

local protect = require("tools.luaprotect")

local passed, failed, skipped = 0, 0, 0

local function test(name, fn)
    local ok, err = pcall(fn)
    if ok then
        passed = passed + 1
        print("ok   - " .. name)
    else
        failed = failed + 1
        print("FAIL - " .. name .. ": " .. tostring(err))
    end
end

local function skip(name, why)
    skipped = skipped + 1
    print("skip - " .. name .. " (" .. why .. ")")
end

local function note(text)
    print("note - " .. text)
end

local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-corpus"
os.execute("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")

local function write_file(path, data)
    local file = assert(io.open(path, "wb"))
    file:write(data)
    file:close()
end

local function normalize(text)
    text = text:gsub("\r\n", "\n")
    text = text:gsub("0x[0-9a-fA-F]+", "0xADDR")
    return text
end

-- --------------------------------------------------------------- interpreters --
-- A reference interpreter is only "present" when it answers a probe with the
-- marker we asked for: a binary on PATH that is the wrong version, or a wrapper
-- that eats the script, must not turn into a differential against garbage.
local function find_binary(candidates, probe_source, marker)
    local probe = DIR .. "/probe.lua"
    write_file(probe, probe_source)
    for _, bin in ipairs(candidates) do
        if bin and bin ~= "" then
            local pipe = io.popen("'" .. bin .. "' '" .. probe .. "' 2>&1")
            local text = pipe and (pipe:read("*a") or "") or ""
            if pipe then pipe:close() end
            if text:find(marker) then return bin end
        end
    end
    return nil
end

local LUA54_BIN = find_binary({ os.getenv("LUA54_BIN"), "lua5.4", "lua54" },
    'print(_VERSION)\n', "5%.4")
local LUAU_BIN = find_binary({ os.getenv("LUAU_BIN"), "luau" },
    'print("corpus-luau-ok")\n', "corpus%-luau%-ok")

local INTERP = { cfxlua = LUA54_BIN, luau = LUAU_BIN }
local INTERP_NAME = { cfxlua = "lua5.4", luau = "luau" }
local INTERP_ENV = { cfxlua = "LUA54_BIN", luau = "LUAU_BIN" }

-- On Linux CI the workflow installs both interpreters in hard steps, precisely so
-- that a suite cannot skip its differentials and go green. A skip there means the
-- setup broke, so it is reported as a failure by name; everywhere else a missing
-- binary is a skip with a reason, the dialect suites' rule.
local have_jit, jit = pcall(require, "jit")
local CI_HARD = os.getenv("CI") ~= nil and have_jit and jit.os == "Linux"

local function missing_interpreter(name, dialect)
    if CI_HARD then
        test(name, function()
            error("a missing " .. INTERP_NAME[dialect] .. " interpreter is a failing setup on "
                .. "Linux CI, not a skip: the workflow installs it in a hard step ("
                .. INTERP_ENV[dialect] .. ")", 0)
        end)
    else
        skip(name, "no " .. INTERP_NAME[dialect] .. " interpreter (set " .. INTERP_ENV[dialect] .. ")")
    end
end

local function run_with(bin, path)
    local pipe = io.popen("'" .. bin .. "' '" .. path .. "' 2>&1")
    local text = pipe and (pipe:read("*a") or "") or ""
    if pipe then pipe:close() end
    return normalize(text)
end

-- ------------------------------------------------------------------- samples --
-- Each sample is real-code-shaped, not a syntax demo: the constructs are the ones
-- the surface's own code uses, and anything the host would provide at runtime is
-- guarded, so the sample also runs where that host is absent.
--
--   reference = which interpreter can run the plain source (nil: the plain source
--               is not valid in any interpreter we have -- backtick hashes are a
--               CfxLua extension, so that sample is asserted against its
--               semantics instead, the way tests/cfxlua.lua does for joaat)
--   auto      = the dialect auto-detection should pick for this source (nil when
--               the source has no unmistakable sign and stays lua51 by design --
--               so cfx.vector.guarded is cfxlua because `vector3`/`Citizen.` are
--               host signs, while hook.Add/Vector/Entity in the catalogue below
--               are not signs of anything and stay lua51)
local SAMPLES = {
    {
        id = "cfx.vector.guarded",
        surface = "CfxLua / FiveM client",
        dialect = "cfxlua",
        reference = "cfxlua",
        auto = "cfxlua",
        title = "vector3 and Citizen used defensively",
        expect = { "distance\t25.0", "direct\tspawned" },
        variants = { { preset = "balanced" }, { preset = "max" },
                     { preset = "balanced", string_cipher = "xtea" } },
        source = [==[
-- FiveM client fragment: vector3 and Citizen are CfxLua globals, absent on a
-- server-side or plain host, so every use is guarded and the fallback is plain
-- arithmetic over {x,y,z}.
local function vec(x, y, z)
    if vector3 then return vector3(x, y, z) end
    return { x = x, y = y, z = z }
end

local function distance_sq(a, b)
    local dx, dy, dz = a.x - b.x, a.y - b.y, a.z - b.z
    return dx * dx + dy * dy + dz * dz
end

local spawn = vec(100.0, 200.0, 30.0)
local target = vec(103.0, 204.0, 30.0)
print("distance", string.format("%.1f", distance_sq(spawn, target)))

local function notify(message)
    if Citizen and Citizen.CreateThread then
        Citizen.CreateThread(function() print("threaded", message) end)
    else
        print("direct", message)
    end
end
notify("spawned")
]==],
    },

    {
        id = "cfx.hash.dispatch",
        surface = "CfxLua / FiveM command dispatch",
        dialect = "cfxlua",
        reference = nil,
        auto = "cfxlua",
        title = "backtick joaat hashes as table keys",
        -- Plain Lua cannot parse a backtick hash, so there is no plain run to
        -- compare with: the semantics below are asserted directly, and the hash
        -- *values* are covered against a second implementation in
        -- tests/cfxlua.lua.
        expect = { "hit\tpistol", "case-insensitive\ttrue", "type\tinteger", "guarded\ttrue" },
        variants = { { preset = "balanced" }, { preset = "max" } },
        source = [==[
-- FiveM command table keyed by joaat hashes: the hash is a build-time constant.
local commands = {
    [`WEAPON_PISTOL`] = "pistol",
    [`WEAPON_CARBINERIFLE`] = "rifle",
}
local id = `weapon_pistol`
print("hit", commands[id])
print("case-insensitive", `ABC` == `abc`)
print("type", math.type(`x`))
local function hash(name)
    if GetHashKey then return GetHashKey(name) end
    return `fallback`
end
print("guarded", hash("x") == `fallback`)
]==],
    },

    {
        id = "cfx.resource.consts",
        surface = "CfxLua / FiveM resource",
        dialect = "cfxlua",
        reference = "cfxlua",
        auto = "cfxlua",
        title = "to-be-closed state, <const> limits, integer division and bitwise",
        expect = { "slots\t16\t2\t1\t8", "closed\t5" },
        variants = { { preset = "balanced" }, { preset = "max" } },
        source = [==[
local MAX_SLOTS <const> = 32
-- <close> is what makes __close fire: without it the hook never runs and the
-- sample silently stops testing to-be-closed state.
local counter <close> = setmetatable({ used = 0 }, {
    __close = function(self) print("closed", self.used) end,
})
for _ = 1, 5 do counter.used = counter.used + 1 end
print("slots", MAX_SLOTS // 2, MAX_SLOTS % 5, (MAX_SLOTS & 0x0F) | 1, MAX_SLOTS >> 2)
]==],
    },

    {
        id = "luau.module.typed",
        surface = "Luau / Roblox module",
        dialect = "luau",
        reference = "luau",
        auto = "luau",
        title = "a typed module API with compound assignment, continue and generalized iteration",
        expect = { "stats\t4\t3", "hits 7 of 11" },
        variants = { { preset = "balanced" }, { preset = "max" } },
        source = [==[
-- Roblox-shaped module: a typed table API, compound assignment, `continue`,
-- and generalized iteration over a list of records.
type Stats = { hits: number, misses: number }
type Round = { scored: boolean }

local Stats = {}

function Stats.new(): Stats
    return { hits = 0, misses = 0 }
end

function Stats.record(self: Stats, scored: boolean)
    if scored then
        self.hits += 1
    else
        self.misses += 1
    end
end

function Stats.summary(self: Stats): string
    return `hits {self.hits} of {self.hits + self.misses}`
end

local stats = Stats.new()
for i = 1, 10 do
    if i % 3 == 0 then continue end
    Stats.record(stats, i % 2 == 0)
end
print("stats", stats.hits, stats.misses)

local rounds: { Round } = {
    { scored = true },
    { scored = false },
    { scored = true },
    { scored = true },
}
for _, round in rounds do
    Stats.record(stats, round.scored)
end
print(Stats.summary(stats))
]==],
    },

    {
        id = "luau.loop.tasks",
        surface = "Luau / Roblox task loop",
        dialect = "luau",
        reference = "luau",
        auto = "luau",
        title = "continue, if-expression and interpolation in a task summary",
        expect = { "items:12:3:big", "a-b" },
        variants = { { preset = "balanced" }, { preset = "max" } },
        source = [==[
-- Roblox-shaped loop: skip finished work with `continue`, pick a label with an
-- if-expression, format with interpolation -- over the generalized form the
-- dialect lowers (`for _, v in items do`, a bare expression, not a call).
local function summary(items: { number }, label: string): string
    local total = 0
    local kept = 0
    for _, value in items do
        if value <= 0 then continue end
        total += value
        kept += 1
    end
    local kind = if total > 10 then "big" else "small"
    return `{label}:{total}:{kept}:{kind}`
end

print(summary({ 3, -1, 4, 0, 5 }, "items"))
print(table.concat({ "a", "b" }, "-"))
]==],
    },

    {
        id = "luau.iter.generalized",
        surface = "Luau / Roblox iteration",
        dialect = "luau",
        reference = "luau",
        auto = "luau",
        title = "generalized iteration: bare list, keyed table, member, iterator, __iter",
        expect = { "list\t12\t3", "inventory\t3 kinds, 10 items", "member\t42",
                   "iterator\t1:5,2:10,3:15", "__iter\t324",
                   "refuses number\tfalse\tattempt to iterate over a number value" },
        variants = { { preset = "balanced" }, { preset = "max" } },
        source = [==[
-- Roblox-shaped iteration, written the way game code writes it: a bare list with
-- `continue`, a keyed table summed so the printed value cannot depend on key
-- order, a bare member expression, an iterator function held in a local, a
-- `__iter` table, and the refusal a non-iterable gets.
local function processed_total(list: { number }): number
    local total = 0
    local kept = 0
    for _, value in list do
        if value <= 0 then continue end
        total += value
        kept += 1
    end
    return total, kept
end

local function inventory(counts: { [string]: number }): string
    local kinds = 0
    local items = 0
    for _, count in counts do
        kinds += 1
        items += count
    end
    return `{kinds} kinds, {items} items`
end

local player = { items = { 40, 2 } }
local carried = 0
for _, weight in player.items do carried += weight end

local function tick_source()
    local i = 0
    return function()
        i += 1
        if i > 3 then return nil end
        return i, i * 5
    end
end
local next_tick = tick_source()
local seen = {}
for k, v in next_tick do seen[#seen + 1] = k .. ":" .. v end

local boosted = setmetatable({ 7, 8, 9 }, { __iter = function(self)
    local i = 0
    return function()
        i += 1
        local value = self[i]
        if value == nil then return nil end
        return i, value + 100
    end
end })
local boosted_total = 0
for _, value in boosted do boosted_total += value end

print("list", processed_total({ 3, -1, 4, 0, 5 }))
print("inventory", inventory({ apples = 2, pears = 3, plums = 5 }))
print("member", carried)
print("iterator", table.concat(seen, ","))
print("__iter", boosted_total)

local ok_number, err_number = pcall(function() for _, value in 42 do end end)
print("refuses number", ok_number, tostring(err_number):match("attempt to iterate over a %a+ value"))
]==],
    },
}

-- --------------------------------------------------------------- the build --
-- One place where a sample is built, so the dialect it was asked for and the
-- dialect it got are never two different things by accident.
local counter = 0
local function build(sample, variant)
    counter = counter + 1
    local options = { preset = variant.preset or "balanced", seed = 7,
                      dialect = sample.dialect, name = sample.id .. ".lua" }
    for key, value in pairs(variant) do
        if key ~= "preset" then options[key] = value end
    end
    local artifact, info = protect.protect(sample.source, options)
    local path = DIR .. "/sample" .. counter .. ".lua"
    write_file(path, artifact)
    return artifact, info, path
end

local function variant_label(variant)
    local parts = { variant.preset or "balanced" }
    for key, value in pairs(variant) do
        if key ~= "preset" then parts[#parts + 1] = tostring(key) .. "=" .. tostring(value) end
    end
    table.sort(parts)
    return table.concat(parts, "+")
end

test("the corpus is well formed: unique ids, a surface, a dialect, a source", function()
    local seen = {}
    for _, sample in ipairs(SAMPLES) do
        assert(not seen[sample.id], "duplicate sample id " .. sample.id)
        seen[sample.id] = true
        for _, field in ipairs({ "surface", "dialect", "title", "source", "variants" }) do
            assert(sample[field], sample.id .. " has no " .. field)
        end
        assert(#sample.variants > 0, sample.id .. " has no variants")
        assert(sample.dialect == "cfxlua" or sample.dialect == "luau",
            sample.id .. " names a dialect the corpus does not cover")
        assert(sample.source:find("%S"), sample.id .. " has an empty source")
    end
    note(string.format("corpus: %d samples over %d surfaces, %d variants",
        #SAMPLES, (function()
            local surfaces = {}
            for _, sample in ipairs(SAMPLES) do surfaces[sample.surface] = true end
            local n = 0
            for _ in pairs(surfaces) do n = n + 1 end
            return n
        end)(), (function()
            local n = 0
            for _, sample in ipairs(SAMPLES) do n = n + #sample.variants end
            return n
        end)()))
end)

test("the dialect detector agrees with the corpus on sources that carry signs", function()
    -- Auto-detection is what a user gets when they do not pass --dialect, so the
    -- corpus is a detector test too. Sources without an unmistakable sign stay
    -- lua51 by design and are asserted to do exactly that.
    for _, sample in ipairs(SAMPLES) do
        local ok, _, info = pcall(protect.protect, sample.source,
            { preset = "balanced", seed = 7, name = sample.id .. ".lua" })
        assert(ok, sample.id .. " does not build at all under auto-detection")
        local expected = sample.auto or "lua51"
        assert(info.dialect == expected, string.format(
            "%s: auto-detection chose %s, the corpus records %s",
            sample.id, tostring(info.dialect), expected))
    end
end)

for _, sample in ipairs(SAMPLES) do
    local name = sample.id .. " (" .. sample.title .. ")"
    -- The artifact has to run on a host that speaks the sample's dialect; the
    -- plain run needs the same host, so one binary covers both halves. A sample
    -- with no reference (a backtick hash is not valid plain Lua) still needs its
    -- dialect's host to run the artifact, only its expectation is recorded.
    local bin = INTERP[sample.dialect]
    if not bin then
        missing_interpreter(name, sample.dialect)
    else
        test(name, function()
            local expected
            if sample.reference then
                local source_path = DIR .. "/" .. sample.id .. ".src.lua"
                write_file(source_path, sample.source .. "\n")
                expected = run_with(bin, source_path)
                assert(expected:find("%S"), sample.id .. " printed nothing when run plainly")
                for _, line in ipairs(sample.expect or {}) do
                    assert(expected:find(line, 1, true),
                        sample.id .. ": the plain run does not contain " .. line)
                end
            else
                -- No plain run exists, so the semantics are asserted against the
                -- stated expectation -- and the expectation is still checked for
                -- content, so an accidentally empty list cannot pass.
                assert(#(sample.expect or {}) > 0,
                    sample.id .. " has no plain run and no recorded expectation")
                expected = table.concat(sample.expect, "\n") .. "\n"
            end
            local outputs = {}
            for _, variant in ipairs(sample.variants) do
                local artifact, info, path = build(sample, variant)
                assert(info.dialect == sample.dialect, string.format(
                    "%s (%s): built as dialect %s, not %s", sample.id,
                    variant_label(variant), tostring(info.dialect), sample.dialect))
                assert(#artifact > #sample.source * 2,
                    sample.id .. ": the artifact is not protected at all")
                local got = run_with(bin, path)
                assert(got == expected, string.format(
                    "%s (%s): output differs from %s\n-- expected --\n%s-- artifact --\n%s",
                    sample.id, variant_label(variant),
                    sample.reference and "the plain run" or "the recorded expectation",
                    expected, got))
                outputs[#outputs + 1] = variant_label(variant) .. " " .. #artifact .. "B"
            end
            note(string.format("%s: %d variant(s) match -- %s",
                sample.id, #sample.variants, table.concat(outputs, ", ")))
        end)
    end
end

-- -------------------------------------------------------------- catalogue --
-- Syntax the builder cannot honour, per surface, with the outcome it has *today*.
-- GMod has no builder dialect at all, so everything GLua-shaped is catalogued
-- here; the construct is built, its outcome pinned and its reason written down,
-- so nothing is dropped just because it does not work.
--
--   build = false   the build refuses (the note says which stage refused it)
--   build = true    the build succeeds, for the dialect the note names -- which
--                   is not necessarily the one the code was written for
--
-- This table is also how an entry *leaves*: the Luau gap the corpus found on its
-- first run -- generalized iteration, which built and then died at run time -- was
-- pinned here until the compiler lowered it (2026-12-29), and then moved out into
-- `luau.iter.generalized` as a value-exact differential. A gap that stops being a
-- gap becomes a sample that runs; it does not linger as a note.
--
-- The interesting GLua entry is `continue`: it builds -- as the Luau dialect,
-- because `continue` is one of the Luau signs the detector looks for -- so a GMod
-- file that uses it silently becomes a Luau artifact, which needs `bit32` and a
-- Luau-shaped host. On GMod that is the wrong world, and it is the reason a
-- `glua` dialect has to exist rather than be approximated by auto-detection.
local CATALOGUE = {
    {
        surface = "GLua / Garry's Mod",
        construct = "continue",
        build = true,
        dialect = "luau",
        note = "builds, but as Luau: auto-detection reads `continue` as a Luau sign, "
            .. "and the artifact then expects bit32 and a Luau host -- on GMod that "
            .. "is the wrong world (see the ledger)",
        source = "local log = {}\nfor i = 1, 4 do\n    if i == 2 then continue end\n    log[#log + 1] = i\nend\nprint(#log)\n",
    },
    {
        surface = "GLua / Garry's Mod",
        construct = "&&",
        build = false,
        note = "refused by the VM parser (expected expression), never mis-parsed",
        source = "local a, b = 1, 2\nif a && b then print(1) end\n",
    },
    {
        surface = "GLua / Garry's Mod",
        construct = "||",
        build = false,
        note = "refused by the VM parser (expected expression)",
        source = "local a, b = nil, 2\nlocal c = a || b\nprint(c)\n",
    },
    {
        surface = "GLua / Garry's Mod",
        construct = "!",
        build = false,
        note = "refused by the lexer: unsupported character",
        source = "local x = false\nprint(!x)\n",
    },
    {
        surface = "GLua / Garry's Mod",
        construct = "!=",
        build = false,
        note = "refused by the lexer: unsupported character",
        source = "local a, b = 1, 2\nprint(a != b)\n",
    },
    {
        surface = "GLua / Garry's Mod",
        construct = "/* */ block comment",
        build = false,
        note = "refused: the result does not compile as Lua",
        source = "/* header */\nprint(1)\n",
    },
    {
        surface = "GLua / Garry's Mod",
        construct = "// line comment",
        build = false,
        note = "refused by the VM parser: `//` is division, not a comment",
        source = "// header\nprint(1)\n",
    },
    {
        surface = "GLua / Garry's Mod",
        construct = "#pragma",
        build = false,
        note = "refused by the VM parser: `#` is length, not a directive",
        source = "#pragma once\nprint(1)\n",
    },
    {
        surface = "GLua / Garry's Mod",
        construct = "runtime API (hook.Add, Vector, Entity)",
        build = true,
        dialect = "lua51",
        note = "builds: these are host globals, not syntax -- the gap there is the "
            .. "host, which is the ledger's problem, not the parser's",
        source = "hook.Add(\"Tick\", \"corpus\", function() end)\n"
            .. "local v = Vector(1, 2, 3)\n"
            .. "local ply = Entity(1)\n"
            .. "print(type(v), type(ply))\n",
    },
}

test("the catalogue records today's outcome for every construct", function()
    local rows = {}
    for _, entry in ipairs(CATALOGUE) do
        local ok, artifact, info = pcall(protect.protect, entry.source,
            { preset = "balanced", seed = 7, name = "catalogue.lua" })
        local label = entry.surface .. " / " .. entry.construct
        if entry.build then
            assert(ok, label .. " is catalogued as building but was refused: "
                .. tostring(artifact))
            assert(info.dialect == entry.dialect, string.format(
                "%s: catalogued as building for dialect %s, built as %s",
                label, entry.dialect, tostring(info.dialect)))
            rows[#rows + 1] = string.format("%s -> builds (%s)", entry.construct, info.dialect)
        else
            assert(not ok, label .. " is catalogued as refused but built")
            local message = tostring(artifact):gsub("\n.*", "")
            rows[#rows + 1] = string.format("%s -> refused", entry.construct)
            -- A refusal must say something; an empty reason is a silent drop.
            assert(#message > 10, label .. ": refused without a usable reason")
        end
    end
    note("catalogue: " .. table.concat(rows, "; "))
    for _, entry in ipairs(CATALOGUE) do
        note(string.format("catalogue %s / %s: %s", entry.surface, entry.construct, entry.note))
    end
end)

test("the Luau parser erases `export type`, which Roblox modules use", function()
    -- Build-side only (no Luau binary needed): Roblox modules open with
    -- `export type`, and a corpus that cannot build one is not covering the
    -- surface. Execution of this shape is covered by the two Luau samples.
    local source = "export type Stats = { hits: number }\n"
        .. "local s: Stats = { hits = 1 }\nprint(s.hits)\n"
    local artifact, info = protect.protect(source,
        { preset = "balanced", dialect = "luau", seed = 7, name = "export-type.luau" })
    assert(info.dialect == "luau", "the export-type sample was not built as Luau")
    assert(#artifact > 1000, "the export-type sample built into something tiny")
end)

-- ------------------------------------------------------------- the ledger --
-- The transcript every canary run is measured against, verbatim from the tester
-- (each realm produced the same nine lines). Recording it here is the point: a
-- verdict of "9/9 exact" means these nine strings, in this order, nothing else.
local CANARY_LINES = {
    "[LPTEST] start",
    "[LPTEST] sum=5050",
    "[LPTEST] fib=55",
    "[LPTEST] str=ALPHA-BETA-GAMMA",
    "[LPTEST] counter=4",
    "[LPTEST] tbl=3:42",
    "[LPTEST] pcall=false:string",
    "[LPTEST] floor=3",
    "[LPTEST] done",
}

local LEDGER = {
    {
        id = "live-gmod-2026-12-28",
        surface = "GLua / Garry's Mod",
        date = "2026-12-28",
        outcome = "blocked",
        detail = "the VM loader needs loadstring, and GMod's sandbox does not expose it, "
            .. "so a VM build refuses with 'protected chunk needs loadstring' before any "
            .. "payload runs",
        lesson = "on GLua the loader's entry point is CompileString, not loadstring -- a "
            .. "loader change, not a build option (ticket in flight)",
    },
    {
        id = "live-roblox-2026-12-28",
        surface = "Luau / Roblox",
        date = "2026-12-28",
        outcome = "pending",
        detail = "no Roblox host in the harness; the build side is covered by the Luau "
            .. "samples in this suite",
        lesson = "a Luau interpreter is not a Roblox host: an artifact is only verified "
            .. "on Roblox when a Roblox runner actually ran it",
    },

    -- v2: the same two hosts, re-run after the loader fix, measured against the
    -- transcript above. The v1 entries stay where they are -- a ledger that
    -- overwrote its own history would be a status page.
    {
        id = "live-gmod-2026-12-29",
        surface = "GLua / Garry's Mod",
        date = "2026-12-29",
        outcome = "pass-with-finding",
        lines = CANARY_LINES,
        detail = "the loader fix landed and the v1 blocker is gone: balanced printed all "
            .. "nine lines exact on the server realm and on the client realm, no errors; "
            .. "max printed the same nine lines exact on both realms and then raised "
            .. "`[ERROR] instrumentation detected` at gmod-canary-max.lua:147",
        finding = "the max guard's anti-debug check trips on GLua's ambient debug hook "
            .. "-- a known false positive, ticketed to the guard's owner. The nine lines "
            .. "matched, so this is not a payload failure; the guard spoke, so it is not a "
            .. "pass either",
        lesson = "on GLua a guard that inspects debug hooks has to expect the host to have "
            .. "one installed already; matching every marker line does not make a run clean",
    },
    {
        id = "live-roblox-2026-12-29",
        surface = "Luau / Roblox",
        date = "2026-12-29",
        outcome = "pass",
        lines = CANARY_LINES,
        detail = "visible builds, both presets: all nine lines exact with no errors "
            .. "(sources roblox-canary-balanced:143 and roblox-canary-max:159); hidden "
            .. "builds refuse on Roblox by design, per the hoststubs matrix",
        lesson = "Luau has no debug.gethook, so the max guard cannot arm there -- a hidden "
            .. "build is refused outright rather than half-guarded, which is the honest "
            .. "answer on that host",
    },

    -- v3: three hosts re-run live on 2026-12-31, after the guard fixes landed
    -- (#222, #223). CS2 joins the ledger as a new surface; the two 2026-12-29
    -- entries stay where they are. Append-only, dates never backwards.
    {
        id = "live-gmod-2026-12-31",
        surface = "GLua / Garry's Mod",
        date = "2026-12-31",
        outcome = "pass",
        lines = CANARY_LINES,
        detail = "the first max run refused with 'instrumentation detected': the loader "
            .. "guard was tripping on the host's own CompileString adapter (GLua has no "
            .. "loadstring/load); bind-digest lives on a forked beta3 build and gets the "
            .. "documented refusal, so the run used --no-bind-digest. After #222 (the "
            .. "same class of guard hardened again in #223): max with anti-debug on, "
            .. "--no-bind-digest, on a live GMod host, build 2026.12.11 (GLua) -- all "
            .. "nine lines exact on the server realm and on the client realm, no errors",
        lesson = "the host's own compile adapter is not instrumentation -- a guard "
            .. "downstream of CompileString has to expect the host's compile path",
    },
    {
        id = "live-roblox-potassium-2026-12-31",
        surface = "Luau / Roblox (Potassium executor)",
        date = "2026-12-31",
        outcome = "pass",
        lines = CANARY_LINES,
        detail = "Roblox via the Potassium executor: balanced passed 9/9 exact before "
            .. "the fix; max refused with 'instrumentation detected' before #223. The "
            .. "tester's probe found that Potassium's debug.getinfo is a polyfill "
            .. "without a `what` field for C functions (debug.info says [C]). After "
            .. "#223: max, anti-debug on, visible Luau build -- all nine lines exact",
        lesson = "a missing what field is not evidence -- the guard trips only on a "
            .. "positive non-'C' string",
    },
    {
        id = "live-cs2-metamod-2026-12-31",
        surface = "LuaJIT / CS2 Metamod",
        date = "2026-12-31",
        outcome = "pass",
        lines = CANARY_LINES,
        detail = "CS2 with Metamod Lua (LuaJIT 2.1.1797059345): max with --no-bind-digest "
            .. "and anti-debug on, and balanced -- all nine lines exact. The probe found "
            .. "loadstring/load present, string.dump behaving as stock, no debug library "
            .. "at all (the guard is inert), and no CompileString",
        lesson = "with no debug library the hook guard is inert, not armed -- absence "
            .. "of the library is a clean pass, not a gap",
    },
}

test("the canary transcript is recorded verbatim, and that is what `lines` means", function()
    -- The verdicts below say "9/9 exact"; this is the nine. If the tester's
    -- transcript ever changes shape, the entries that claim it silently stop
    -- meaning anything, so the transcript itself is pinned here.
    assert(#CANARY_LINES == 9, "the canary transcript is not nine lines")
    assert(CANARY_LINES[1] == "[LPTEST] start", "the transcript does not open with start")
    assert(CANARY_LINES[9] == "[LPTEST] done", "the transcript does not close with done")
    local wanted = {
        "[LPTEST] sum=5050", "[LPTEST] fib=55", "[LPTEST] str=ALPHA-BETA-GAMMA",
        "[LPTEST] counter=4", "[LPTEST] tbl=3:42", "[LPTEST] pcall=false:string",
        "[LPTEST] floor=3",
    }
    local seen, duplicates = {}, 0
    for _, line in ipairs(CANARY_LINES) do
        assert(line:match("^%[LPTEST%] %S"), "a transcript line is not an [LPTEST] marker: " .. line)
        if seen[line] then duplicates = duplicates + 1 end
        seen[line] = true
    end
    assert(duplicates == 0, "the transcript repeats a line")
    for _, line in ipairs(wanted) do
        assert(seen[line], "the transcript has lost the line " .. line)
    end
    note("canary transcript: " .. table.concat(CANARY_LINES, " | "))
end)

test("the live ledger is a ledger: dated, attributed, with a lesson, and never rewritten", function()
    assert(#LEDGER > 0, "the ledger is empty")
    -- Outcomes are a closed vocabulary, and each one carries its own obligations:
    -- a run that matched its lines is a `pass`; a run that matched them and still
    -- produced a complaint is a `pass-with-finding` and must say what the complaint
    -- was. The dangerous shape -- "9/9, so call it a pass" while an error sits in
    -- the log -- is the one this pair of rules refuses.
    local outcomes = { blocked = true, pending = true, ok = true, pass = true,
                       ["pass-with-finding"] = true }
    local ids, order = {}, {}
    for index, entry in ipairs(LEDGER) do
        for _, field in ipairs({ "id", "surface", "date", "outcome", "detail", "lesson" }) do
            assert(entry[field] and entry[field] ~= "", entry.id .. " has no " .. field)
        end
        assert(not ids[entry.id], "duplicate ledger id " .. entry.id)
        ids[entry.id] = true
        assert(entry.date:match("^%d%d%d%d%-%d%d%-%d%d$"), entry.id .. " has no ISO date")
        assert(outcomes[entry.outcome], entry.id .. " has an unknown outcome " .. entry.outcome)
        assert(#entry.lesson > 20, entry.id .. " has no lesson worth recording")
        assert(#entry.detail > 40, entry.id .. " does not say what was run")
        if entry.outcome == "pass" then
            assert(not entry.finding,
                entry.id .. " is a pass and carries a finding: one of the two is wrong")
        elseif entry.outcome == "pass-with-finding" then
            assert(entry.finding and #entry.finding > 40,
                entry.id .. " matched its lines but does not say what complained")
        end
        if entry.outcome == "pass" or entry.outcome == "pass-with-finding" then
            -- A verdict of "n of n exact" has to name the transcript it is exact
            -- against, or the number means nothing.
            assert(entry.lines == CANARY_LINES,
                entry.id .. " keeps its own copy of the transcript instead of the recorded one")
        end
        order[entry.surface] = order[entry.surface] or {}
        table.insert(order[entry.surface], { index = index, entry = entry })
    end

    -- Every surface the item was asked to record is present, and its history is
    -- still there: v1 first, v2 after it, dates never going backwards. A later
    -- entry may not be slotted in above an earlier one.
    for _, surface in ipairs({ "GLua / Garry's Mod", "Luau / Roblox" }) do
        local history = order[surface]
        assert(history, "the ledger has no entry for " .. surface)
        assert(#history >= 2, surface .. " has no v1 entry left under its v2 result")
        for i = 2, #history do
            local previous, current = history[i - 1].entry, history[i].entry
            assert(previous.date <= current.date, string.format(
                "%s: %s is dated before %s -- the ledger was rewritten, not appended",
                surface, current.id, previous.id))
        end
        assert(history[#history].entry.date > history[1].entry.date,
            surface .. " has no later entry than its first: nothing was ever re-run")
    end

    for _, entry in ipairs(LEDGER) do
        note(string.format("ledger %s [%s]: %s -- %s", entry.id, entry.outcome,
            entry.surface, entry.lesson))
        if entry.finding then
            note(string.format("ledger %s finding: %s", entry.id, entry.finding))
        end
    end
end)

print(string.format("\n%d/%d corpus tests passed, %d skipped",
    passed, passed + failed, skipped))
os.exit(failed == 0 and 0 or 1)
