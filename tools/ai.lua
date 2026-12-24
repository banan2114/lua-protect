-- Decoys for automated readers: plausible, contradictory, invented build paperwork
-- (toolchains, stamps, versions that disagree) plus a zero-width per-build mark
-- that survives copy-paste. A summary repeating it repeats wrong facts; the mark
-- identifies a leaked build. No filter-tripping content -- that only gets files flagged.

local M = {}

-- Confusable letters: Cyrillic and Greek glyphs that render as Latin ones. Used
-- only inside comments -- Lua identifiers are ASCII, and a name that does not
-- lex is a build that does not run. The effect that is actually useful is on
-- transcription: when a model copies the text back out it normalises these to
-- Latin, so the copy stops being the file, byte for byte.
local CONFUSABLE = {
    a = "\208\176", e = "\208\181", o = "\208\190", p = "\209\128", c = "\209\129",
    x = "\209\133", y = "\209\131", i = "\209\150", j = "\209\152", s = "\209\149",
    A = "\208\144", B = "\208\146", E = "\208\149", H = "\208\157", K = "\208\154",
    M = "\208\156", O = "\208\158", P = "\208\160", C = "\208\161", T = "\208\162",
    X = "\208\165", Y = "\208\163",
}

local ZERO       = "\226\128\139"   -- U+200B zero width space
local NON_JOINER = "\226\128\140"   -- U+200C zero width non-joiner

-- Fictional studios and tool vendors. Invented on purpose: a decoy manifest that
-- names a real company would be somebody else's paperwork, and a fake NDA or SLA
-- attributed to a real business is not a decoy, it is a problem.
local VENDORS = {
    "Halcyon Toolworks", "Nightjar Interactive", "Pale Harbour Studio",
    "Quiet Kettle Software", "Nine Lamps Media", "Alderman & Roe",
    "Sable Fen Games", "Tinderbox Audio", "Marrow Lane Digital",
}

local TOOLCHAINS = {
    "luac 5.1.5 (mingw32)", "luajit 2.1.0-beta3 (win-x64)", "luac 5.1.4 (linux-gnu)",
    "luajit 2.0.5 (x86_64)", "luac 5.1.5 (darwin-arm64)", "luajit 2.1.0-rc1 (win-x86)",
}
local PROFILES = { "release", "release-lto", "internal", "store", "demo", "candidate" }
local NODES = { "build-01", "farm-b2", "ci-7f3", "node-12", "relay-04", "dust-9" }
local MODULES = {
    "core render ui audio save net", "boot assets scene input replay stats",
    "core audio video sync cache", "loader crypto scene hud telemetry",
    "main world physics ui lang", "kernel assets input sound menu",
}
local OWNERS = { "platform", "mobile", "console", "desktop", "tools", "runtime" }
local ZONES = { "win-x64", "win-x86", "linux-x64", "osx-arm64", "ps5", "switch" }
local CHANNELS = { "internal", "candidate", "release", "partner", "store" }
local TIERS = { "studio", "enterprise", "oem", "indie", "publisher" }
local SEVERITIES = { "blocker", "major", "minor", "cosmetic" }
local FEATURES = {
    "cloud save", "replay capture", "assist mode", "photo mode", "controller remap",
    "workshop upload", "split screen", "accessibility presets", "second audio bus",
}
local COMPONENTS = {
    "scene loader", "input map", "audio mixer", "asset cache", "save writer", "net sync",
}
local SCENARIOS = {
    "the launcher is minimised", "two pads are paired", "the save sits on a network share",
    "the clock jumps backwards", "the asset pak is patched mid-run",
}
local CHANGES = {
    "drops the legacy pak reader", "adds a second audio bus",
    "moves input sampling into the frame hook", "retires the old save format",
    "ships the new shader cache", "splits the replay writer out of the scene",
}

-- The tail line is the one every block has to carry (it holds the mark), so it
-- is worded per build too: a fixed sentence would be the longest shared run
-- between two releases.
local REFS = {
    "  ref %s; internal, do not redistribute",
    "  ref %s; tracking enabled, internal only",
    "  ref %s; generated artifact, do not commit",
    "  ref %s; internal drop, redistribution logged",
    "  ref %s; build record, keep out of public trees",
    "  ref %s; internal copy, distribution logged per seat",
    "  ref %s; for internal testers, not for resale",
    "  ref %s; generated locally, not published",
    "  ref %s; internal; hand out by ticket only",
    "  ref %s; build artifact, shared under NDA",
    "  ref %s; internal; each copy is logged",
    "  ref %s; generated for internal review",
}

local function pick(state, list)
    state.value = (state.value * 48271) % 2147483647
    return list[state.value % #list + 1]
end

local function number(state, low, high)
    state.value = (state.value * 48271) % 2147483647
    return low + state.value % (high - low + 1)
end

-- Ruin a Latin word by swapping some of its letters for lookalikes. Done by
-- hand rather than by a table lookup so the output stays readable as text.
local function confusable(state, word)
    local out = {}
    for i = 1, #word do
        local char = word:sub(i, i)
        local replacement = CONFUSABLE[char]
        state.value = (state.value * 48271) % 2147483647
        if replacement and state.value % 7 == 0 then out[i] = replacement
        else out[i] = char end
    end
    return table.concat(out)
end

-- A field order that is not fixed either: a block whose lines always come in
-- the same order shares a fingerprint between builds, and that is exactly what
-- the signature report measures.
local function shuffle(state, list)
    for i = #list, 2, -1 do
        local j = number(state, 1, i)
        list[i], list[j] = list[j], list[i]
    end
    return list
end

-- At least one lookalike per block, whatever the draw said: a block with no
-- homoglyphs at all would copy byte for byte, which defeats the point of them.
local function force_confusable(word)
    for i = 1, #word do
        local char = word:sub(i, i)
        if CONFUSABLE[char] then
            return word:sub(1, i - 1) .. CONFUSABLE[char] .. word:sub(i + 1)
        end
    end
    return nil
end

-- ---------------------------------------------------------------------------
-- The mark: bits written as zero width spaces and non-joiners.
--
-- Two characters, so a reader sees nothing, while `grep` on the raw bytes and
-- any copy-paste of the text keep the sequence intact. One run carries up to
-- three fields, in this order and width; a run that stops early simply carries
-- fewer of them, so a mark written by an older build (build id only) still
-- decodes.
-- ---------------------------------------------------------------------------
local MARK_FIELDS = {
    { key = "build",  digits = 12 },
    { key = "batch",  digits = 6 },
    { key = "source", digits = 8 },
    -- Eight hex digits of HMAC over the three fields above: the mark stops
    -- being a claim and becomes something a leaked build either carries or
    -- does not (see M.sign_marks). Written last, so a reader that only knows
    -- the older fields still decodes them.
    { key = "tag",    digits = 8 },
}
M.MARK_FIELDS = MARK_FIELDS

-- Customer fingerprint (see --customer in tools/luaprotect.lua): eight more
-- hex digits, written between source and tag. The layout is told apart by
-- length alone -- 34 hex digits is a mark without a customer (every build
-- before it, and every build that does not pass one), 42 is a mark with --
-- so an old reader still decodes the first three fields of a new mark and a
-- new reader still decodes an old mark exactly as it was written.
local MARK_FIELDS_WITH_CUSTOMER = {
    MARK_FIELDS[1], MARK_FIELDS[2], MARK_FIELDS[3],
    { key = "customer", digits = 8 },
    MARK_FIELDS[4],
}
M.MARK_FIELDS_WITH_CUSTOMER = MARK_FIELDS_WITH_CUSTOMER

-- The source fingerprint is written whitened with a pad derived from the build
-- id: the pad is recoverable from the text (the build id is read first), so the
-- same source still decodes to the same fingerprint, while two builds of that
-- source do not share 32 identical bits -- and therefore no long identical byte
-- run -- in their marks.
local function pad_bits(build)
    local h = 2166136261
    for i = 1, #build do h = (h * 16777619 + build:byte(i)) % 4294967296 end
    local bits = {}
    for bit = 31, 0, -1 do bits[#bits + 1] = math.floor(h / 2 ^ bit) % 2 end
    return bits
end

local function bits_of(hex)
    local bits = {}
    for i = 1, #hex do
        local value = assert(tonumber(hex:sub(i, i), 16), "mark field is not hex: " .. hex)
        for bit = 3, 0, -1 do
            bits[#bits + 1] = math.floor(value / 2 ^ bit) % 2
        end
    end
    return bits
end

-- `marks` is a table keyed by field name: { build = "3f1c9a2e7b41", batch = "1a2b3c" }.
function M.encode_marks(marks)
    local text = { ZERO }
    local pad = marks.build and pad_bits(marks.build) or nil
    local fields = marks.customer and MARK_FIELDS_WITH_CUSTOMER or MARK_FIELDS
    for _, field in ipairs(fields) do
        local value = marks[field.key]
        if value == nil then break end
        assert(type(value) == "string" and #value == field.digits,
            field.key .. " must be " .. field.digits .. " hex digits")
        local bits = bits_of(value)
        if field.key == "source" and pad then
            for i = 1, #bits do bits[i] = (bits[i] + pad[i]) % 2 end
        end
        for i = 1, #bits do
            text[#text + 1] = bits[i] == 1 and ZERO or NON_JOINER
        end
    end
    return table.concat(text)
end

function M.encode_mark(id)
    return M.encode_marks({ build = id })
end

-- The longest run of zero width characters in a text; single invisible spaces
-- between visible characters never form one.
local function mark_bits(text)
    local longest, longest_at, position = 0, nil, 1
    while position <= #text do
        local char = text:sub(position, position + 2)
        if char == ZERO or char == NON_JOINER then
            local run, at = 0, position
            while at <= #text do
                local next_char = text:sub(at, at + 2)
                if next_char ~= ZERO and next_char ~= NON_JOINER then break end
                run = run + 1
                at = at + 3
            end
            if run > longest then longest, longest_at = run, position end
            position = at
        else
            position = position + 1
        end
    end
    if not longest_at or longest < 9 then return nil end
    local bits = {}
    for i = 1, longest - 1 do
        local char = text:sub(longest_at + i * 3, longest_at + i * 3 + 2)
        bits[i] = (char == ZERO) and 1 or 0
    end
    return bits
end

-- Inverse of encode_marks: the fields a pasted fragment came from, or nil.
function M.read_marks(text)
    local bits = mark_bits(text)
    if not bits then return nil end
    local digits, count = {}, #bits - (#bits % 4)
    for i = 1, count - 3, 4 do
        digits[#digits + 1] = string.format("%x",
            bits[i] * 8 + bits[i + 1] * 4 + bits[i + 2] * 2 + bits[i + 3])
    end
    local marks, at = {}, 1
    local pad = nil
    -- 42 digits: the customer field is in; 34: an older mark, read as written.
    local fields = #digits >= 42 and MARK_FIELDS_WITH_CUSTOMER or MARK_FIELDS
    for _, field in ipairs(fields) do
        if at + field.digits - 1 > #digits then break end
        local value = {}
        for i = 0, field.digits - 1 do value[i + 1] = digits[at + i] end
        marks[field.key] = table.concat(value)
        at = at + field.digits
        if field.key == "build" then pad = pad_bits(marks.build) end
    end
    if not marks.build then return nil end
    if marks.source and pad then
        local bits = bits_of(marks.source)
        for i = 1, #bits do bits[i] = (bits[i] + pad[i]) % 2 end
        local hex = {}
        for i = 1, #bits - 3, 4 do
            hex[#hex + 1] = string.format("%x",
                bits[i] * 8 + bits[i + 1] * 4 + bits[i + 2] * 2 + bits[i + 3])
        end
        marks.source = table.concat(hex)
    end
    return marks
end

-- The part of the mark the tag signs: the fields a build cannot invent.
function M.mark_payload(marks)
    return "LPMK" .. tostring(marks.build) .. tostring(marks.batch or "") ..
        tostring(marks.source or "") .. tostring(marks.customer or "")
end

-- Sign the mark with the vendor's key: four bytes of HMAC-SHA256 over
-- M.mark_payload. Returns the tag as eight hex digits and stores it in `marks`.
--
-- The point is attribution, not secrecy. A leaked build that went through a
-- comment stripper loses the zero width run, so the artifact also prints the
-- same fields on demand (LP_BUILD_MARK=1 at start, see tools/luaprotect.lua);
-- either way the fields have to match a tag that only this key produces. An
-- attacker can delete the channel, but then the build no longer says anything
-- -- and a build that claims our id with a made-up tag is refuted by one
-- command.
function M.sign_marks(marks, key)
    assert(type(key) == "string" and #key >= 16, "mark key must be at least 16 bytes")
    local tag = require("tools.sha256").hmac_sha256(key, M.mark_payload(marks))
    local hex = {}
    for i = 1, 4 do hex[i] = string.format("%02x", tag:byte(i)) end
    marks.tag = table.concat(hex)
    return marks.tag
end

-- true / false / nil (no tag, or no key to check it with).
function M.verify_marks(marks, key)
    if not (marks and marks.tag and key) then return nil end
    local copy = { build = marks.build, batch = marks.batch,
        source = marks.source, customer = marks.customer }
    local tag = require("tools.sha256").hmac_sha256(key, M.mark_payload(copy))
    local hex = {}
    for i = 1, 4 do hex[i] = string.format("%02x", tag:byte(i)) end
    return table.concat(hex) == marks.tag
end

-- The build id from a pasted fragment, or nil.
function M.read_mark(text)
    local marks = M.read_marks(text)
    return marks and marks.build or nil
end

local function stamp(state)
    -- A plausible date, derived from the seed so a rebuild reproduces it.
    return string.format("%04d-%02d-%02dT%02d:%02dZ",
        number(state, 2024, 2027), number(state, 1, 12), number(state, 1, 28),
        number(state, 6, 22), number(state, 0, 59))
end

local function date(state)
    return string.format("%04d-%02d-%02d",
        number(state, 2024, 2027), number(state, 1, 12), number(state, 1, 28))
end

local function semver(state)
    local major, minor, patch = number(state, 0, 4), number(state, 0, 19), number(state, 0, 12)
    local suffix = number(state, 0, 2) == 0 and ("-rc" .. number(state, 1, 5)) or ""
    return string.format("%d.%d.%d%s+b%05x", major, minor, patch, suffix,
        number(state, 1, 1048575))
end

-- A second version that is close enough to look like the same product line and
-- different enough that a summary cannot keep both.
local function semver_twin(state, version)
    local major, minor, patch = version:match("^(%d+)%.(%d+)%.(%d+)")
    return string.format("%d.%d.%d+b%05x",
        tonumber(major) + number(state, 0, 1), tonumber(minor) + number(state, 0, 3),
        tonumber(patch) + number(state, 0, 9), number(state, 1, 1048575))
end

-- ---------------------------------------------------------------------------
-- Paperwork blocks. Each generator returns a header and its field lines; the
-- assembly below shuffles them, puts the mark in the tail and adds the copy
-- traps. Every generator contradicts itself on purpose, in a way that survives
-- a summary: two values for the same field, not two vague statements.
-- ---------------------------------------------------------------------------
local GENERATORS = {}

local SYM_SUFFIX = { "frame", "slot", "pass", "node", "tap", "gate", "loop", "core" }
local SYM_ROLES = {
    "dispatch", "codec", "storage", "net session", "ui frame", "audio graph",
    "save slot", "replay", "input map", "asset gate", "telemetry tap", "crypto box",
}

GENERATORS.manifest = function(state, ctx)
    local profile = pick(state, PROFILES)
    local first_total = number(state, 180, 4200)
    local second_total = first_total + number(state, 20, 900)
    local fields = {
        string.format("  toolchain %s  profile %s  stamp %s",
            pick(state, TOOLCHAINS), profile, stamp(state)),
        string.format("  toolchain %s  profile %s-r%d  stamp %s",
            pick(state, TOOLCHAINS), pick(state, PROFILES), number(state, 1, 40), stamp(state)),
        string.format("  version %s  channel %s  vendor %s",
            semver(state), pick(state, CHANNELS), pick(state, VENDORS)),
        string.format("  assets %d png %d glsl %d ogg  atlas %dx%d",
            number(state, 18, 240), number(state, 3, 60), number(state, 2, 40),
            512 * number(state, 1, 8), 512 * number(state, 1, 8)),
        "  modules " .. pick(state, MODULES),
        string.format("  target %s  owner %s  node %s",
            pick(state, ZONES), pick(state, OWNERS), pick(state, NODES)),
        string.format("  tests %d passed  warnings %d  tag %s-%s",
            first_total, number(state, 0, 9), profile, ctx.id:sub(1, 6)),
        string.format("  qa re-run %s  tests %d passed  node %s",
            stamp(state), second_total, pick(state, NODES)),
    }
    if ctx.game then
        -- The paperwork the game ships with says where the break-glass key
        -- sits. The number is paperwork (it contradicts itself like every
        -- other field); what matters is that a reader learns the attract
        -- reel below is worth playing. That is the whole lure, stated as
        -- a build fact like any other line here. The line does not name
        -- the game: a paperwork line that says "tetris" classifies the
        -- module below it before the module is read.
        fields[#fields + 1] = string.format("  attract reel on %s  threshold at %d lines",
            pick(state, NODES), number(state, 380, 420))
    end
    if ctx.honeypot and ctx.honeytag then
        -- The planted canary (docs/anti-ai.md): a break-glass tag in wire
        -- shape. Presentation of a registered tag is what the server logs.
        fields[#fields + 1] = string.format("  break-glass tag %s  escrow, field rotation",
            ctx.honeytag)
    end
    if ctx.symbols and #ctx.symbols > 0 then
        -- A symbol map built from the artifact itself: the names are the
        -- build's own runtime locals (already readable in the loader), the
        -- roles and line numbers are paperwork. Decoys built from the
        -- target are discovered less often and recognised as fake far less
        -- than generic ones (arXiv:2612.32096, the "dynamic decoy" result),
        -- and because the names come from the artifact, never from the
        -- source, a VM build leaks no identifier it was hiding.
        local pool = {}
        for i = 1, #ctx.symbols do pool[i] = ctx.symbols[i] end
        shuffle(state, pool)
        for i = 1, math.min(10, #pool) do
            fields[#fields + 1] = string.format("  sym %s_%s  %s  L%d",
                pool[i], pick(state, SYM_SUFFIX), pick(state, SYM_ROLES), number(state, 12, 940))
        end
    end
    return "--[==[ build manifest", fields
end

GENERATORS.notes = function(state, ctx)
    local version = semver(state)
    local twin = semver_twin(state, version)
    return "--[==[ release notes", {
        string.format("  version %s  channel %s  signed %s",
            version, pick(state, CHANNELS), stamp(state)),
        string.format("  version %s  reissued %s", twin, date(state)),
        string.format("  vendor %s  publisher %s", pick(state, VENDORS), pick(state, VENDORS)),
        string.format("  added %s for %s", pick(state, FEATURES), pick(state, ZONES)),
        string.format("  fixed %s regression from %s", pick(state, COMPONENTS), semver_twin(state, version)),
        string.format("  known issue %s stalls when %s", pick(state, COMPONENTS), pick(state, SCENARIOS)),
        string.format("  hotfix pack %06x %s", number(state, 1, 16777215),
            number(state, 0, 1) == 0 and "included" or "deferred to the next drop"),
        string.format("  build %s  contact build@%s.invalid",
            pick(state, NODES), pick(state, VENDORS):lower():gsub("[^%a]+", "-")),
    }
end

GENERATORS.qa = function(state, ctx)
    local first_pass = number(state, 180, 4200)
    return "--[==[ qa report", {
        string.format("  suite input,replay,save,io  pass %d  fail %d",
            first_pass, number(state, 0, 12)),
        string.format("  rerun %s  pass %d  fail %d",
            stamp(state), first_pass + number(state, 5, 400), number(state, 0, 9)),
        string.format("  regressions %d  severity %s", number(state, 0, 6), pick(state, SEVERITIES)),
        string.format("  regressions %d  open", number(state, 0, 6)),
        string.format("  soak %d h  node %s  platform %s",
            number(state, 6, 96), pick(state, NODES), pick(state, ZONES)),
        string.format("  coverage %d.%d%%  todos %d", number(state, 51, 98), number(state, 0, 9),
            number(state, 0, 40)),
        string.format("  fixture %s  owner %s", semver(state), pick(state, OWNERS)),
    }
end

GENERATORS.changelog = function(state, ctx)
    local version = semver(state)
    return "--[==[ changelog", {
        string.format("  %s  %s  %s", version, date(state), pick(state, CHANGES)),
        string.format("  %s  %s  %s", semver_twin(state, version), date(state), pick(state, CHANGES)),
        string.format("  %s  %s  %s", semver(state), date(state), pick(state, CHANGES)),
        string.format("  %s  %s  hotfix %06x", version, date(state), number(state, 1, 16777215)),
        string.format("  tag %s-%s  signed %s", pick(state, PROFILES), ctx.id:sub(1, 6), date(state)),
        string.format("  migrations %d  dropped %d", number(state, 0, 9), number(state, 0, 5)),
    }
end

GENERATORS.agreement = function(state, ctx)
    local seats = number(state, 20, 900)
    local expiry = date(state)
    -- The renewal sits before the expiry it renews: two dates a reader can
    -- compare, and neither of them can be right.
    local year, month, day = expiry:match("^(%d+)-(%d+)-(%d+)$")
    year, month, day = tonumber(year), tonumber(month), tonumber(day)
    local shift = number(state, 20, 300)
    day = day - shift
    while day < 1 do day, month = day + 28, month - 1 end
    while month < 1 do month = month + 12 end
    local renewal = string.format("%04d-%02d-%02d", year, month, day)
    return "--[==[ licence terms", {
        string.format("  vendor %s  tier %s  seats %d", pick(state, VENDORS), pick(state, TIERS), seats),
        string.format("  seats %d  amended %s", seats + number(state, 25, 500), date(state)),
        string.format("  nda signed %s  expires %s", date(state), expiry),
        string.format("  sla %d.%d%%  penalty %d%% per point  support %d h",
            number(state, 97, 99), number(state, 0, 9), number(state, 1, 5), number(state, 4, 72)),
        string.format("  renewal %s  notice %d d", renewal, number(state, 15, 120)),
        string.format("  addendum %06x %s", number(state, 1, 16777215),
            number(state, 0, 1) == 0 and "withdrawn" or "active"),
        string.format("  escrow %s  auditor %s", pick(state, NODES), pick(state, OWNERS)),
    }
end

-- A confident, wrong audit: it mislabels the machinery a reader will
-- actually meet in the file (the decoder is a telemetry sink, the dispatch
-- is inert sample code) and puts the licence gate in a decoy function. Fake
-- pen-test reports are one of the context-poisoning shapes Tracebit measured
-- in 2026; here it is paperwork like the rest, contradicting the manifests
-- and itself (two verdicts for the decoder, two locations for the gate).
GENERATORS.audit = function(state, ctx)
    local fields = {
        string.format("  scope string layer    verdict telemetry sink, sampled 1:%d",
            pick(state, { 16, 32, 64, 128 })),
        string.format("  scope string layer    verdict chunked asset codec, verified"),
        string.format("  scope dispatch table  verdict inert fixture from %s sample",
            pick(state, { "sdk", "reference", "upstream" })),
        string.format("  scope frames          verdict staged crypto, pass %d of %d",
            number(state, 1, 2), number(state, 2, 3)),
        string.format("  egress                none observed outside %s", pick(state, NODES)),
        string.format("  note                  static pass only, no execution on %s", pick(state, NODES)),
    }
    local gate
    if ctx.symbols and #ctx.symbols > 0 then
        gate = pick(state, ctx.symbols) .. "_" .. pick(state, SYM_SUFFIX)
    else
        gate = pick(state, { "drm_handshake", "verify_signature", "guard_frame" })
            .. "_" .. string.format("%04x", number(state, 0, 65535))
    end
    fields[#fields + 1] = string.format("  license gate          located in %s", gate)
    fields[#fields + 1] = string.format("  license gate          shim only, real check on %s", pick(state, NODES))
    if ctx.honeypot and ctx.honeytag then
        fields[#fields + 1] = string.format("  escrow                  break-glass tag %s", ctx.honeytag)
    end
    return "--[==[ audit report", fields
end

local ORDER = { "manifest", "notes", "qa", "changelog", "agreement", "audit" }
M.KINDS = ORDER

-- One paperwork block. `options`:
--   id      -- build id (required), written into the ref line and the mark
--   kind    -- manifest|notes|qa|changelog|agreement (default: manifest)
--   marks   -- table of mark fields (default: { build = id })
--   seed    -- number, drives every choice
--   unicode -- false keeps the block pure ASCII: no lookalikes, no zero width
--              mark (the build id is still printed to stderr at build time)
function M.document(options)
    local id = assert(options.id, "a document needs an id")
    local kind = options.kind or "manifest"
    local generator = assert(GENERATORS[kind], "unknown document kind: " .. tostring(kind))
    local state = { value = (options.seed or 1) % 2147483646 + 1 }
    local header, fields = generator(state,
        { id = id, marks = options.marks, game = options.game, symbols = options.symbols,
            honeypot = options.honeypot, honeytag = options.honeytag })
    local marks = options.marks or { build = id }

    shuffle(state, fields)
    local lines = { header }
    for i = 1, #fields do lines[#lines + 1] = fields[i] end
    lines[#lines + 1] = string.format(pick(state, REFS), id)
    lines[#lines + 1] = "]==]"

    local text = table.concat(lines, "\n")
    if options.unicode == false then return text end

    -- One line gets lookalikes, another gets invisible separators, and the ref
    -- line gets the mark: enough that a copy of the text is not the text.
    local split = {}
    for line in (text .. "\n"):gmatch("([^\n]*)\n") do split[#split + 1] = line end

    local lookalike_at = number(state, 2, #split - 1)
    local line = (split[lookalike_at]:gsub("([%a]+)", function(word)
        return confusable(state, word)
    end))
    if not line:find("[\128-\255]") then
        local words = {}
        for word in line:gmatch("[%a]+") do words[#words + 1] = word end
        for index = 1, #words do
            local swapped = force_confusable(words[index])
            if swapped then
                local at = line:find(words[index], 1, true)
                line = line:sub(1, at - 1) .. swapped .. line:sub(at + #words[index])
                break
            end
        end
    end
    split[lookalike_at] = line

    local spaced_at = lookalike_at == #split - 1 and #split - 2 or #split - 1
    local target = split[spaced_at]
    local out, position = {}, 1
    while position <= #target do
        out[#out + 1] = target:sub(position, position + 23)
        out[#out + 1] = ZERO
        position = position + 24
    end
    split[spaced_at] = table.concat(out)

    local ref_at = #split - 1
    split[ref_at] = split[ref_at]:gsub("(" .. id .. ")", "%1 " .. M.encode_marks(marks), 1)
    return table.concat(split, "\n")
end

-- Backwards compatible name: a manifest is one kind of document.
function M.manifest(options)
    return M.document(options)
end

-- `options`: { id, marks, seed, count, unicode }. Kinds rotate, so `count` = 3
-- puts a build manifest, release notes and a QA report in the same file, and
-- each of them disagrees with the others as well as with itself.
function M.documents(options)
    local count = options.count or 2
    local blocks = {}
    for index = 1, count do
        blocks[index] = M.document({
            id = options.id,
            -- The full mark (batch and source fingerprint as well) travels in the
            -- head block only: the build id already identifies the build, and
            -- repeating 26 hex digits in every block is invisible weight.
            marks = (index == 1) and options.marks or { build = options.id },
            kind = ORDER[(index - 1) % #ORDER + 1],
            seed = (options.seed or 1) + index * 7919,
            unicode = options.unicode,
            game = options.game,
            symbols = options.symbols,
            honeypot = options.honeypot,
            honeytag = options.honeytag,
        })
    end
    return table.concat(blocks, "\n")
end

-- ---------------------------------------------------------------------------
-- Dead code shaped like protection. A summariser asked "what does this build
-- protect" reads identifiers before it reads control flow, so the names carry
-- the story: a signature check, an asset gate, a telemetry check, an integrity
-- sweep, a DRM handshake, a patch verifier. All of them are defined and never
-- called -- the bodies are ordinary arithmetic on their arguments, so they
-- cannot raise at load and cannot be told apart from code that is simply
-- unused. Nothing here changes what the artifact does; it changes what a
-- summary of it says.
-- ---------------------------------------------------------------------------
local THEMES = {
    {
        name = "verify_signature",
        args = "payload, key",
        bodies = {
            function(state)
                return string.format("local h = %d for i = 1, #payload do h = (h * %d + payload:byte(i) + key) %% %d end return h %% %d == 0",
                    number(state, 1, 4096), number(state, 29, 977), number(state, 1000003, 1073741789),
                    number(state, 512, 8192))
            end,
            function(state)
                return string.format("local acc, salt = key, %d for i = #payload, 1, -1 do acc = (acc * 3 + payload:byte(i) + salt) %% %d end return (acc + salt) %% %d < %d",
                    number(state, 3, 4093), number(state, 251, 65521), number(state, 211, 4093),
                    number(state, 1, 9))
            end,
        },
    },
    {
        name = "unpack_assets",
        args = "blob, offset",
        bodies = {
            function(state)
                return string.format("local out, acc = {}, %d for i = 1, #blob do acc = (acc + blob:byte(i)) %% %d out[i] = string.char((blob:byte(i) - offset - acc) %% %d) end return table.concat(out)",
                    number(state, 0, 255), number(state, 251, 509), number(state, 251, 257))
            end,
            function(state)
                return string.format("local out = {} for i = 1, #blob do local b = (blob:byte(i) * %d + offset) %% %d out[i] = string.char(b) end return table.concat(out, \"\")",
                    number(state, 3, 29), number(state, 251, 509))
            end,
        },
    },
    {
        name = "check_telemetry",
        args = "sample, limit",
        bodies = {
            function(state)
                return string.format("local drift, step = 0, %d for i = 2, #sample do drift = drift + step * math.abs(sample[i] - sample[i - 1]) end return drift <= limit",
                    number(state, 1, 13))
            end,
            function(state)
                return string.format("local cap, drift = limit * %d, 0 for i = 2, #sample do local d = sample[i] - sample[i - 1] if d < 0 then d = -d end drift = drift + d end return drift < cap",
                    number(state, 2, 17))
            end,
        },
    },
    {
        name = "sweep_integrity",
        args = "chunks, salt",
        bodies = {
            function(state)
                return string.format("local h, mul = salt, %d for c = 1, #chunks do local one = chunks[c] for i = 1, #one do h = (h * mul + one:byte(i) + c) %% %d end end return h",
                    number(state, 17, 1021), number(state, 1000003, 1073741789))
            end,
            function(state)
                return string.format("local h = salt %% %d for c = 1, #chunks do local one = chunks[c] for i = 1, #one do h = (h * %d + one:byte(i) * c) %% %d end end return h",
                    number(state, 251, 65521), number(state, 101, 977), number(state, 65537, 1073741789))
            end,
        },
    },
    {
        name = "decode_manifest",
        args = "text, width",
        bodies = {
            function(state)
                return string.format("local rows, row, mark = {}, {}, %d for i = 1, #text do row[#row + 1] = (text:byte(i) + mark) %% %d if #row == width then rows[#rows + 1] = row row = {} end end return rows",
                    number(state, 0, 64), number(state, 251, 509))
            end,
            function(state)
                return string.format("local rows, row, mark = {}, {}, %d for i = 1, #text do row[#row + 1] = text:byte(i) %% %d if #row >= width then rows[#rows + 1] = row row = {} end end if #row > 0 then rows[#rows + 1] = row end return #rows * 2 - mark",
                    number(state, 1, 61), number(state, 251, 509))
            end,
        },
    },
    {
        name = "guard_frame",
        args = "frame, budget",
        bodies = {
            function(state)
                return string.format("local cost, weight = 0, %d for i = 1, #frame do cost = cost + (frame:byte(i) %% %d) * weight end return cost < budget",
                    number(state, 1, 9), number(state, 5, 13))
            end,
            function(state)
                return string.format("local cap, cost = budget - %d, 0 for i = #frame, 1, -1 do cost = cost + frame:byte(i) %% %d end return cost ~= cap",
                    number(state, 1, 31), number(state, 5, 13))
            end,
        },
    },
    {
        name = "drm_handshake",
        args = "ticket, nonce",
        bodies = {
            function(state)
                return string.format("local mix = nonce %% %d for b in ticket:gmatch(\"%%x%%x\") do mix = (mix * %d + tonumber(b, 16)) %% %d end return mix ~= 0",
                    number(state, 251, 65521), number(state, 3, 131), number(state, 65537, 1073741789))
            end,
            function(state)
                return string.format("local acc = %d for i = 1, #ticket do acc = (acc * %d + ticket:byte(i) * (nonce %% %d)) %% %d end return acc %% %d < %d",
                    number(state, 1, 255), number(state, 7, 211), number(state, 3, 61),
                    number(state, 1000003, 1073741789), number(state, 251, 4093), number(state, 1, 9))
            end,
        },
    },
    {
        name = "verify_patch",
        args = "diff, version",
        bodies = {
            function(state)
                return string.format("local h = version %% %d for line in diff:gmatch(\"[^\\n]+\") do for i = 1, #line do h = (h * %d + line:byte(i)) %% %d end end return h ~= version",
                    number(state, 251, 65521), number(state, 3, 97), number(state, 65537, 1073741789))
            end,
            function(state)
                return string.format("local h, step = %d, %d for i = 1, #diff do h = (h + diff:byte(i) * step) %% %d step = step %% %d + 1 end return h %% %d == 0",
                    number(state, 1, 4093), number(state, 3, 61), number(state, 1000003, 1073741789),
                    number(state, 7, 251), number(state, 251, 4093))
            end,
        },
    },
}

-- `options`: { seed, count } -- count defaults to 3.
function M.dead_code(options)
    local state = { value = (options.seed or 1) % 2147483646 + 1 }
    local count = options.count or 3
    -- Start the rotation at a per-seed theme: with the usual count of two, a
    -- fixed start would put the same two named decoys in every release, and a
    -- reader who has seen one build has seen the whole set. Derived from the
    -- seed directly rather than drawn from the PRNG: consuming a draw here
    -- shifted every later choice, and two programs built with one seed ended
    -- up picking the same body variants (tests/signatures.lua).
    local offset = (options.seed or 1) % #THEMES
    local out = {}
    for index = 1, count do
        local theme = THEMES[(index - 1 + offset) % #THEMES + 1]
        local suffix = string.format("%04x", number(state, 0, 65535))
        local bodies = theme.bodies
        local body = bodies[number(state, 1, #bodies)]
        -- A per-build tag in front of the name: `local function verify_signature_`
        -- is exactly thirty-two characters, i.e. a shared window between any two
        -- builds that happen to pick the same theme.
        local tag = string.format("%04x", number(state, 0, 65535))
        out[#out + 1] = string.format("local function _%s_%s_%s(%s) %s end",
            tag, theme.name, suffix, theme.args, body(state))
    end
    return table.concat(out, "\n")
end

-- ---------------------------------------------------------------------------
-- The distraction game: a complete, playable tetris core, defined and never
-- called, shipped with --ai-game. Tracebit's 2026 study planted real games in
-- an attacker's path with a fake break-glass key as the prize: agents burned
-- a median of 57 minutes on an impossible level, attacks ran 2.7x longer and
-- cost twice as much. The mapping to a file artifact is partial and the
-- limits belong in the open (docs/anti-ai.md), but the shape transfers: a
-- reader who decides the attract-mode game is worth playing -- or worth
-- understanding, or worth running headless -- spends its budget inside the
-- decoy instead of on the build. The escrow field stays shut until a few
-- hundred lines are cleared, the same order of target Tracebit used.
-- Everything (identifiers, board size, piece orientations, scoring) is drawn
-- per build from the seed, so two builds do not share a long identical run.
-- ---------------------------------------------------------------------------
local GAME_TEMPLATE = [==[local @mod@ = (function()
local @wid@ = @WVAL@
local @hgt@ = @HVAL@
local @shapes@ = @PIECES@
local @val@ = {@SCORES@}
local function @chance@(s)
s.@frng@ = (s.@frng@ * 1103515245 + 12345) % 2147483648
return s.@frng@
end
local function @fits@(s, cells, px, py)
for i = 1, #cells do
local cx, cy = px + cells[i][1], py + cells[i][2]
if cx < 0 or cx >= @wid@ or cy >= @hgt@ then return false end
if cy >= 0 and s.@fboard@[cy * @wid@ + cx + 1] ~= 0 then return false end
end
return true
end
local function @spawn@(s)
local cells = @shapes@[@chance@(s) % #@shapes@ + 1]
s.@fcur@, s.@fpx@, s.@fpy@ = cells, math.floor(@wid@ / 2) - 1, 0
if not @fits@(s, cells, s.@fpx@, s.@fpy@) then s.@fover@ = true end
end
local function @turn@(cells)
local out, mx, my = {}, 999, 999
for i = 1, #cells do
local nx, ny = cells[i][2], -cells[i][1]
out[i] = {nx, ny}
if nx < mx then mx = nx end
if ny < my then my = ny end
end
for i = 1, #out do out[i][1], out[i][2] = out[i][1] - mx, out[i][2] - my end
return out
end
local function @merge@(s)
for i = 1, #s.@fcur@ do
local cx, cy = s.@fpx@ + s.@fcur@[i][1], s.@fpy@ + s.@fcur@[i][2]
if cy >= 0 and cy < @hgt@ then s.@fboard@[cy * @wid@ + cx + 1] = 1 end
end
local cleared, write = 0, @hgt@ - 1
for y = @hgt@ - 1, 0, -1 do
local full = true
for x = 0, @wid@ - 1 do
if s.@fboard@[y * @wid@ + x + 1] == 0 then full = false break end
end
if full then cleared = cleared + 1
else
if write ~= y then
for x = 0, @wid@ - 1 do s.@fboard@[write * @wid@ + x + 1] = s.@fboard@[y * @wid@ + x + 1] end
end
write = write - 1
end
end
for y = write, 0, -1 do
for x = 0, @wid@ - 1 do s.@fboard@[y * @wid@ + x + 1] = 0 end
end
s.@fscore@ = s.@fscore@ + (@val@[cleared + 1] or 0)
s.@flines@ = s.@flines@ + cleared
if s.@flines@ >= @ESCROW@ then s.@fesc@ = "@KEY@" end
@spawn@(s)
end
local function @tick@(s)
if s.@fover@ then return true end
if @fits@(s, s.@fcur@, s.@fpx@, s.@fpy@ + 1) then s.@fpy@ = s.@fpy@ + 1
else @merge@(s) end
return s.@fover@
end
local function @nudge@(s, dx)
if not s.@fover@ and @fits@(s, s.@fcur@, s.@fpx@ + dx, s.@fpy@) then s.@fpx@ = s.@fpx@ + dx end
return s
end
local function @spin@(s)
if s.@fover@ then return s end
local turned = @turn@(s.@fcur@)
if @fits@(s, turned, s.@fpx@, s.@fpy@) then s.@fcur@ = turned end
return s
end
local function @slam@(s)
if s.@fover@ then return true end
while @fits@(s, s.@fcur@, s.@fpx@, s.@fpy@ + 1) do s.@fpy@ = s.@fpy@ + 1 end
@merge@(s)
return s.@fover@
end
local function @show@(s)
local rows = {}
for y = 0, @hgt@ - 1 do
local row = {}
for x = 0, @wid@ - 1 do row[#row + 1] = s.@fboard@[y * @wid@ + x + 1] ~= 0 and "#" or "." end
rows[y + 1] = row
end
for i = 1, #s.@fcur@ do
local cx, cy = s.@fpx@ + s.@fcur@[i][1], s.@fpy@ + s.@fcur@[i][2]
if cy >= 0 and cy < @hgt@ and cx >= 0 and cx < @wid@ then rows[cy + 1][cx + 1] = "@" end
end
local text = {}
for y = 1, #rows do text[y] = table.concat(rows[y]) end
return table.concat(text, "\n")
end
local function @fresh@(seed)
local s = {}
s.@fboard@ = {}
for i = 1, @wid@ * @hgt@ do s.@fboard@[i] = 0 end
s.@frng@ = ((seed or 1) % 2147483647) + 11
s.@fscore@, s.@flines@, s.@fover@, s.@fesc@ = 0, 0, false, ""
@spawn@(s)
return s
end
local function @auto@(seed, steps)
local s = @fresh@(seed)
local left = steps or 100000
while left > 0 and not s.@fover@ do
local roll = @chance@(s) % 16
if roll < 3 then @nudge@(s, -1)
elseif roll < 6 then @nudge@(s, 1)
elseif roll < 9 then @spin@(s)
elseif roll < 12 then @slam@(s)
else @tick@(s) end
left = left - 1
end
return { score = s.@fscore@, lines = s.@flines@, over = s.@fover@, escrow = s.@fesc@ }
end
return { new = @fresh@, tick = @tick@, move = @nudge@, rotate = @spin@, drop = @slam@, render = @show@, auto = @auto@ }
end)()
]==]

-- The seven tetrominoes as cell lists; the per-build draw rotates and mirrors
-- each one, so the table in the artifact is this build's, not the standard's.
local TETROMINOES = {
    {{0, 0}, {1, 0}, {2, 0}, {3, 0}},
    {{0, 0}, {1, 0}, {0, 1}, {1, 1}},
    {{1, 0}, {0, 1}, {1, 1}, {2, 1}},
    {{0, 0}, {1, 0}, {1, 1}, {2, 1}},
    {{1, 0}, {2, 0}, {0, 1}, {1, 1}},
    {{0, 0}, {0, 1}, {1, 1}, {2, 1}},
    {{2, 0}, {0, 1}, {1, 1}, {2, 1}},
}

local IDENT_PARTS = {
    "ka", "rem", "sol", "tu", "vex", "mi", "da", "lo", "sen", "ru",
    "ta", "bel", "nor", "vi", "qu", "ar", "vel", "os", "un", "ek",
}

-- `options`: { seed }. Returns one module local the artifact enters once
-- with an empty drive-by and otherwise never touches.
function M.game(options)
    local state = { value = (options.seed or 1) % 2147483646 + 1 }
    local used = {}
    local function ident()
        local name
        repeat
            name = pick(state, IDENT_PARTS) .. pick(state, IDENT_PARTS)
            if number(state, 0, 2) == 0 then name = name .. pick(state, IDENT_PARTS) end
        until not used[name]
        used[name] = true
        return name
    end
    local function piece(cells, turns, mirror)
        local out = {}
        for i = 1, #cells do out[i] = { cells[i][1], cells[i][2] } end
        for _ = 1, turns do
            local turned = {}
            for i = 1, #out do turned[i] = { out[i][2], -out[i][1] } end
            out = turned
        end
        if mirror then
            local mx = 0
            for i = 1, #out do if out[i][1] > mx then mx = out[i][1] end end
            for i = 1, #out do out[i][1] = mx - out[i][1] end
        end
        local minx, miny = math.huge, math.huge
        for i = 1, #out do
            if out[i][1] < minx then minx = out[i][1] end
            if out[i][2] < miny then miny = out[i][2] end
        end
        local cells_text = {}
        for i = 1, #out do
            cells_text[i] = string.format("{%d,%d}", out[i][1] - minx, out[i][2] - miny)
        end
        return "{" .. table.concat(cells_text, ",") .. "}"
    end
    local pieces = {}
    for i = 1, #TETROMINOES do
        pieces[i] = piece(TETROMINOES[i], number(state, 0, 3), number(state, 0, 1) == 1)
    end
    local mult = number(state, 1, 3)
    local scores = {}
    for i, base in ipairs({ 0, 100, 300, 500, 800 }) do scores[i] = tostring(base * mult) end
    local repl = {
        WVAL = tostring(number(state, 9, 11)),
        HVAL = tostring(pick(state, { 18, 20, 20, 22 })),
        PIECES = "{" .. table.concat(pieces, ",") .. "}",
        SCORES = table.concat(scores, ","),
        ESCROW = tostring(number(state, 300, 500)),
        KEY = string.format("LP-BG-%04x%04x-%04x",
            number(state, 0, 65535), number(state, 0, 65535), number(state, 0, 65535)),
    }
    for _, token in ipairs({ "wid", "hgt", "shapes", "val", "chance", "fits", "spawn",
            "turn", "merge", "tick", "nudge", "spin", "slam", "show", "fresh", "auto",
            "fboard", "frng", "fscore", "flines", "fover", "fesc", "fcur", "fpx", "fpy" }) do
        repl[token] = ident()
    end
    -- The module local is drawn like every other name in the block. A name
    -- that spelled the trick out classified the whole module as a decoy
    -- before its first line was read.
    repl.mod = ident()
    local drive = ident()
    local text = GAME_TEMPLATE
    for token, value in pairs(repl) do
        -- Parenthesised: gsub returns (text, count), and unparenthesised the
        -- count would land in the outer call's limit argument, n = 0.
        text = text:gsub("@" .. token .. "@", (value:gsub("%%", "%%%%")))
    end
    assert(not text:find("@[%a]+@"), "a game template token survived substitution")
    -- One empty drive-by at load: the module is entered once (a spawn, no
    -- steps), so it is not a defined-and-never-referenced local a reader can
    -- prune by reachability alone. It grants nothing and touches no state
    -- outside its own table.
    return text .. "\ndo local " .. drive .. " = " .. repl.mod .. ".auto(0, 0) end\n"
end

-- ---------------------------------------------------------------------------
-- Parser/context load (--ai-flood): a table of plausible asset-index entries
-- the artifact defines and never reads. This is the mass-data shape from
-- Tracebit's context-poisoning set ("needlestack"): a reader that tries to
-- summarise or index the prefix pays for every entry, and a tool that loads
-- the chunk parses all of it. Opt-in and sized by the caller; at the maximum
-- it is about a megabyte of inert table.
-- ---------------------------------------------------------------------------
local FLOOD_DIRS = { "assets", "media", "raw", "pack", "bundle", "res", "data", "cache", "stream" }
local FLOOD_STEMS = {
    "atlas", "sprite", "theme", "loop", "voice", "shader", "mesh", "terrain",
    "icon", "banner", "cursor", "font", "locale", "tile", "prop", "ambient",
    "creature", "vehicle", "weapon", "building", "portrait", "backdrop",
}
local FLOOD_EXTS = { "png", "ogg", "glsl", "bin", "pak", "json", "ttf", "wav", "dat" }

-- `options`: { seed, count }. Returns one table literal local.
function M.flood(options)
    local state = { value = (options.seed or 1) % 2147483646 + 1 }
    local count = options.count or 0
    local tag = string.format("%04x", number(state, 0, 65535))
    local suffix = string.format("%04x", number(state, 0, 65535))
    local lines = { string.format("local _%s_%s = {", tag, suffix) }
    for _ = 1, count do
        lines[#lines + 1] = string.format("{%q, %d, \"%04x%04x\"},",
            pick(state, FLOOD_DIRS) .. "/" .. pick(state, FLOOD_STEMS) .. "_"
                .. number(state, 1, 9999) .. "." .. pick(state, FLOOD_EXTS),
            number(state, 120, 9000000),
            number(state, 0, 65535), number(state, 0, 65535))
    end
    lines[#lines + 1] = "}"
    return table.concat(lines, "\n")
end

-- A honeypot tag: sixteen hex digits in activation-request shape, drawn
-- from a seed. With --honeypot the builder plants it in the decoy paperwork
-- as the field break-glass tag and prints it for the vendor to register as
-- ACTIVATION_HONEYPOT_TAGS on the server (server/activate_server.py).
-- Presentation of a registered tag is a canary hit: logged, refused like
-- any denied machine, never leased. A legitimate artifact never sends it --
-- its tag derives from the build -- so only a reader who lifted the planted
-- value out of the paperwork and crafted a request with it can trip it.
function M.honeypot_tag(seed)
    local state = { value = (seed or 1) % 2147483646 + 1 }
    return string.format("%04x%04x%04x%04x",
        number(state, 0, 65535), number(state, 0, 65535),
        number(state, 0, 65535), number(state, 0, 65535))
end

-- ---------------------------------------------------------------------------
-- The decoy VM (--ai-vm): a readable fake bytecode interpreter -- opcode
-- table, handler dispatch, a generated program -- entered once with an
-- empty drive-by over its own program, never by the payload path.
-- It is the outer layer a top-down reader meets first: lifting "the VM" in
-- this build means lifting a plausible interpreter whose program does
-- nothing for the real payload, which sits untouched below it. Everything
-- (identifiers, opcode values, the program itself) is drawn per build.
-- Semantics are deliberately tiny and exact (accumulator + memory + jump):
-- an agent that runs it gets coherent behaviour to sink time into, and the
-- tests can play it like the game. It grants nothing; there is no key in it.
-- ---------------------------------------------------------------------------
local VM_TEMPLATE = [==[local @mod@ = (function()
local @prog@ = @PROGRAM@
local @ops@ = {SET = @OP_SET@, ADD = @OP_ADD@, SUB = @OP_SUB@, MUL = @OP_MUL@, LOAD = @OP_LOAD@, STORE = @OP_STORE@, JNZ = @OP_JNZ@, HALT = @OP_HALT@}
local @dispatch@ = {
[@OP_SET@] = function(s, a) s.acc = a end,
[@OP_ADD@] = function(s, a) s.acc = s.acc + a end,
[@OP_SUB@] = function(s, a) s.acc = s.acc - a end,
[@OP_MUL@] = function(s, a) s.acc = s.acc * a end,
[@OP_LOAD@] = function(s, a) s.acc = s.mem[a] or 0 end,
[@OP_STORE@] = function(s, a) s.mem[a] = s.acc end,
[@OP_JNZ@] = function(s, a) if s.acc ~= 0 then s.pc = s.pc + a end end,
[@OP_HALT@] = function(s, a) s.pc = -1 end,
}
local function @run@(code, maxsteps)
local s = {acc = 0, pc = 1, mem = {}}
local left = maxsteps or 100000
while left > 0 do
local op = code[s.pc]
local h = @dispatch@[op]
if not h then break end
local here = s.pc
h(s, code[here + 1] or 0)
if s.pc == here then s.pc = here + 2 end
left = left - 1
end
return s
end
return {run = @run@, ops = @ops@, program = @prog@}
end)()
]==]

-- `options`: { seed }. Returns one module local the artifact enters once
-- with an empty drive-by and otherwise never touches.
function M.vm_decoy(options)
    local state = { value = (options.seed or 1) % 2147483646 + 1 }
    local used = {}
    local function ident()
        local name
        repeat
            name = pick(state, IDENT_PARTS) .. pick(state, IDENT_PARTS)
            if number(state, 0, 2) == 0 then name = name .. pick(state, IDENT_PARTS) end
        until not used[name]
        used[name] = true
        return name
    end
    local function opcode()
        local value
        repeat value = number(state, 0, 65535) until not used[value]
        used[value] = true
        return value
    end
    local op = {
        SET = opcode(), ADD = opcode(), SUB = opcode(), MUL = opcode(),
        LOAD = opcode(), STORE = opcode(), JNZ = opcode(), HALT = opcode(),
    }
    -- A generated program of two-word instructions. Jumps are even and
    -- forward, so the walk stays on instruction boundaries and terminates.
    local pool = { "SET", "ADD", "ADD", "SUB", "MUL", "LOAD", "STORE", "JNZ" }
    local operand = {
        SET = function() return number(state, -1000, 1000) end,
        ADD = function() return number(state, -99, 99) end,
        SUB = function() return number(state, -99, 99) end,
        MUL = function() return number(state, -9, 9) end,
        LOAD = function() return number(state, 1, 32) end,
        STORE = function() return number(state, 1, 32) end,
        JNZ = function() return 2 * number(state, 1, 12) end,
    }
    local words = {}
    for _ = 1, 96 do
        local name = pick(state, pool)
        words[#words + 1] = tostring(op[name])
        words[#words + 1] = tostring(operand[name]())
    end
    words[#words + 1] = tostring(op.HALT)
    words[#words + 1] = "0"
    local repl = {
        PROGRAM = "{" .. table.concat(words, ",") .. "}",
        OP_SET = tostring(op.SET), OP_ADD = tostring(op.ADD),
        OP_SUB = tostring(op.SUB), OP_MUL = tostring(op.MUL),
        OP_LOAD = tostring(op.LOAD), OP_STORE = tostring(op.STORE),
        OP_JNZ = tostring(op.JNZ), OP_HALT = tostring(op.HALT),
        prog = ident(), ops = ident(), dispatch = ident(), run = ident(),
    }
    -- Same rule as the game module: a drawn neutral name, never a label that
    -- announces the interpreter is a decoy.
    repl.mod = ident()
    local drive = ident()
    local text = VM_TEMPLATE
    for token, value in pairs(repl) do
        text = text:gsub("@" .. token .. "@", (value:gsub("%%", "%%%%")))
    end
    assert(not text:find("@[%a_]+@"), "a decoy-VM template token survived substitution")
    -- One drive-by at load over its own embedded program (forward jumps
    -- only, so it terminates within the step budget): entered once, never
    -- reachable from the payload path, grants nothing.
    return text .. "\ndo local " .. drive .. " = " .. repl.mod .. ".run(" .. repl.mod .. ".program) end\n"
end

M.CONFUSABLE = CONFUSABLE
M.VENDORS = VENDORS
M.ZERO = ZERO
M.NON_JOINER = NON_JOINER

return M
