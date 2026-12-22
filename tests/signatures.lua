-- Guards for the static signature report (tools/signatures.lua).
--
-- The point of these tests is not "the file is unreadable" (it is a Lua text
-- file, it will always be readable in some sense). They pin the properties that
-- were measured and that must not quietly regress: no tool name or error text
-- in the release, no literal that survives two different seeds, and two builds
-- that share almost nothing -- whether they differ by seed or, with the seed
-- reused, by program.
local protect = require("tools.luaprotect")
local signatures = require("tools.signatures")

local measure = signatures.measure
local ai = require("tools.ai")
local total, failed = 0, 0

local function test(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

local SOURCE = [[
local config = {name = "demo", retries = 3, tags = {"a", "b"}}
local function clamp(x, lo, hi)
    if x < lo then return lo end
    if x > hi then return hi end
    return x
end
local values = {}
for i = 1, 32 do values[i] = (i * 7) % 13 end
local out = {}
for i = 1, #values do out[#out + 1] = tostring(clamp(values[i], 0, 9)) end
print(config.name, #config.tags, table.concat(out, ","):sub(1, 32))
]]

-- A deliberately different second program: a seed is often reused across a
-- whole product line, so two unrelated scripts must not share a template.
local OTHER = [[
local queue = {head = 1, tail = 1}
local function push(v) queue[queue.tail] = v; queue.tail = queue.tail + 1 end
local function pop()
    if queue.head == queue.tail then return nil end
    local v = queue[queue.head]; queue[queue.head] = nil
    queue.head = queue.head + 1
    return v
end
for i = 1, 16 do push(i * i) end
local seen = 0
while true do
    local v = pop()
    if not v then break end
    seen = seen + v
end
print("sum", seen)
]]

local function build(seed)
    return assert(protect.protect(SOURCE, {
        preset = "max", vm = "on", seed = seed, name = "app.lua",
    }))
end

-- Thresholds are the measured numbers with room to spare: the residue is the
-- VM loader skeleton (~60 B), not the string decoder, which used to be the
-- universal 111-byte fragment.
local function fail_share(a, b, what)
    local length = measure.longest_common(a, b)
    assert(length <= 100, string.format("%s share a %d byte run", what, length))
    local shared, windows = measure.shared_windows(a, b, 32)
    local share = windows > 0 and shared / windows or 0
    assert(share <= 0.01, string.format("%s share %.2f%% of 32-byte windows", what, share * 100))
end

local first = build(101)
local second = build(202)

test("no tool name or error text reaches a release", function()
    local forbidden = {
        "lua-protect", "luavm", "damaged payload",
        "instrumentation detected", "needs loadstring",
    }
    for _, word in ipairs(forbidden) do
        assert(not first:find(word, 1, true), "'" .. word .. "' is readable in the release")
    end
end)

test("no loop spelling and no string.dump literal survive", function()
    -- The loader state machine, the dispatcher and the reader wrappers used to
    -- spell `while true do` and `string.dump` in every build: one regex each.
    -- Loop forms are drawn per site now, and the dump slot is read through a
    -- computed name, so neither literal may appear in any mode.
    for _, out in ipairs({ first, second }) do
        assert(not out:find("while true do", 1, true), "'while true do' is readable in the release")
        assert(not out:find("string.dump", 1, true), "'string.dump' is readable in the release")
    end
    local source_build = assert(protect.protect(SOURCE, {
        preset = "fast", seed = 7, name = "app.lua",
    }))
    assert(not source_build:find("string.dump", 1, true), "'string.dump' is readable in a source build")
    assert(not source_build:find("while true do", 1, true), "'while true do' is readable in a source build")
end)

test("two seeds share almost nothing", function()
    fail_share(first, second, "the builds")
end)

test("one seed, two programs share almost nothing", function()
    local other = assert(protect.protect(OTHER, {
        preset = "max", vm = "on", seed = 101, name = "other.lua",
    }))
    fail_share(first, other, "two different programs built with the same seed")
end)

test("the same source and seed stay byte-identical", function()
    assert(build(101) == first, "a rebuild of the same input is not reproducible")
end)

test("the string decoder carries no constants and no template", function()
    -- The decoder's text is generated per build, so neither the ChaCha sigma
    -- words nor their decimal spellings may survive as literals.
    local forbidden = {
        "61707865", "3320646e", "79622d32", "6b206574",
        "1634760805", "857760878", "2036477234", "1797285236",
    }
    for _, word in ipairs(forbidden) do
        assert(not first:find(word, 1, true), "'" .. word .. "' is readable in the release")
    end
end)

test("no algorithm constant is spelled out in the code", function()
    -- Constants that used to be identical in every build: the key modulus, the
    -- djb2 seed, the Knuth multiplier, the junk-block prime. They are spelled
    -- as per-build arithmetic now, so not one of them may appear as a number.
    local code = measure.code_only(first)
    for _, word in ipairs({ "2147483647", "5381", "2654435761", "65521" }) do
        assert(not measure.has_number(code, word), "'" .. word .. "' is written out in the code")
    end
end)

test("no literal survives both builds", function()
    local function long_literals(text)
        local set = {}
        for _, token in ipairs(measure.literals_of(text)) do
            if #token.raw >= 8 then set[token.raw] = true end
        end
        return set
    end
    local a, b = long_literals(first), long_literals(second)
    for value in pairs(a) do
        assert(not b[value], "a literal is byte-identical in both builds: " .. value:sub(1, 40))
    end
end)

test("base64 text matches neither the upper-case nor the any-case rule", function()
    -- The encoder drops a separator into the stream every 8..12 symbols, so a run
    -- of sixteen symbols -- `[A-Z2-9]{16}`, the rule the report used to show at
    -- 14/14 -- cannot exist, whatever the alphabet is. Case carries information
    -- in base64, so there is no case-mixing pass to lean on either: the
    -- separator is the whole guarantee.
    local rule = "[A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9]" ..
                 "[A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9]"
    for _, release in ipairs({ first, second }) do
        local hit = release:find(rule)
        assert(not hit, "an upper-case base32 run survives at offset " .. tostring(hit))
    end
    -- The case-insensitive rule ("sixteen or more alphanumerics, any case") is
    -- broken by the same separator. That is the point of the separator, and the
    -- cost is ~11% of the artifact.
    local any_case = measure.signature_hits(first)
    for _, name in ipairs(any_case) do
        assert(not name:find("any case", 1, true),
            "the case-insensitive base32 rule still fires: the separator is missing")
    end
    -- Still one long literal made of the 64 symbols plus one punctuation
    -- character: the separator is inside, not a different representation.
    local payload
    for literal in first:gmatch('"([^"\\]*)"') do
        if not payload or #literal > #payload then payload = literal end
    end
    assert(payload and #payload > 64, "no long payload literal in the release")
    assert(payload:find("[%-_.~=!]"), "the payload carries no separator at all")
end)

test("the report measures a release", function()
    assert(measure.entropy(first) > 4, "entropy looks wrong")
    local literals = measure.literals_of(first)
    assert(#literals > 0, "no literals found in a release")
    local hits = measure.signature_hits(first)
    assert(#hits > 0, "no signature fires at all, the detector is broken")
    -- The payload is escaped with %q, so the release stays printable text. The
    -- only other bytes allowed are the decoy layer's own: the lookalike letters
    -- and the zero width build mark, both of which live in comments.
    local allowed = { [ai.ZERO] = true, [ai.NON_JOINER] = true }
    for _, glyph in pairs(ai.CONFUSABLE) do allowed[glyph] = true end
    local foreign, marks, position = 0, 0, 1
    while position <= #first do
        local byte = first:byte(position)
        if byte == 9 or byte == 10 or (byte >= 32 and byte < 127) then
            position = position + 1
        else
            local matched = false
            for glyph in pairs(allowed) do
                if first:sub(position, position + #glyph - 1) == glyph then
                    position, marks, matched = position + #glyph, marks + 1, true
                    break
                end
            end
            if not matched then foreign = foreign + 1; position = position + 1 end
        end
    end
    assert(foreign == 0, "the release carries " .. foreign .. " bytes outside the decoy alphabet")
    assert(marks > 0, "no decoy bytes in the release, the manifest is missing")
    assert(marks < #first / 50, "the decoy bytes are dense enough to look binary: " .. marks)
end)

print(string.format("\n%d/%d signature tests passed", total - failed, total))
if failed > 0 then os.exit(1) end
