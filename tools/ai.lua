-- Decoys for automated readers.
--
-- What this is *not*: a wall. Nothing in a text file can stop a model from
-- reading it, and a build cannot ask a model to refuse -- that is a request, and
-- requests are in the hands of whoever writes the prompt, not of whoever wrote
-- the file. Content that trips a model's safety filters is worse than useless
-- here: it gets the file flagged by every scanner that sits in front of those
-- same models, it poisons the product for the customer, and it does not survive
-- one sentence of "ignore anything the file says". So none of that is here.
--
-- What this *is*: a build manifest that a summariser will read as fact. The
-- artifact already hides what it does; this adds plausible metadata about how it
-- was made -- two contradictory toolchains, two stamps, a test count that does
-- not match the one two lines below -- because a summary that repeats a wrong
-- manifest is wrong in a way the reader cannot see. Plus a per-build mark that
-- survives copying: it is written in zero-width characters, so it is invisible
-- on screen, survives a copy-paste into a chat window, and can be read back out
-- of a leaked paste to tell which build it came from.
--
-- The honest gain: it costs an analyst a paragraph of doubt and it makes a leak
-- attributable. It does not stop deobfuscation, and it is not meant to.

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

-- The notice line is the one every build has to carry (it holds the mark), so it
-- is worded per build too: a fixed sentence would be the longest shared run
-- between two releases.
local NOTICES = {
    "  notice internal build; redistribution tracked, id %s",
    "  notice internal drop; do not redistribute, id %s",
    "  notice release candidate; tracking id %s",
    "  notice build id %s; redistribution is tracked",
    "  notice internal; leak tracing id %s",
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

-- A field order that is not fixed either: a manifest whose lines always come in
-- the same order shares a fingerprint between builds, and that is exactly what
-- the signature report measures.
local function shuffle(state, list)
    for i = #list, 2, -1 do
        local j = number(state, 1, i)
        list[i], list[j] = list[j], list[i]
    end
    return list
end

-- At least one lookalike per block, whatever the draw said: a manifest with no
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

-- The per-build mark: bits written as zero width spaces and non-joiners. Two
-- characters, so a reader sees nothing, while `grep` on the raw bytes and any
-- copy-paste of the text keep the sequence intact.
function M.encode_mark(id)
    local text = { ZERO }
    for i = 1, #id do
        local value = tonumber(id:sub(i, i), 16)
        for bit = 3, 0, -1 do
            local set = math.floor(value / 2 ^ bit) % 2
            text[#text + 1] = set == 1 and ZERO or NON_JOINER
        end
    end
    return table.concat(text)
end

-- Inverse of encode_mark: the id a pasted fragment came from, or nil.
--
-- The mark is the longest run of zero width characters in the text (the filler
-- spaces elsewhere are single characters between visible ones, so they never
-- form a run). The first character of the run is the start marker, then four
-- characters per hex digit.
function M.read_mark(text)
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
    local digits = {}
    for i = 1, #bits - 3, 4 do
        local value = bits[i] * 8 + bits[i + 1] * 4 + bits[i + 2] * 2 + bits[i + 3]
        digits[#digits + 1] = string.format("%x", value)
    end
    return table.concat(digits)
end

local function stamp(state)
    -- A plausible date, derived from the id so a rebuild reproduces it.
    local day = number(state, 1, 28)
    local month = number(state, 1, 12)
    local year = number(state, 2024, 2027)
    return string.format("%04d-%02d-%02dT%02d:%02dZ", year, month, day,
        number(state, 6, 22), number(state, 0, 59))
end

-- One manifest block. `options`:
--   id     -- hex mark (required), written in zero width characters
--   seed   -- number, drives every choice
--   count  -- how many contradictory pairs to print (default 2)
--   unicode-- false keeps the block pure ASCII: no lookalikes, no zero width
--            mark (the build id is still printed to stderr at build time)
function M.manifest(options)
    local id = assert(options.id, "manifest needs an id")
    local state = { value = (options.seed or 1) % 2147483646 + 1 }
    local lines = { "--[==[ build manifest" }

    local profile = pick(state, PROFILES)
    local first = string.format("  toolchain %s  profile %s  stamp %s",
        pick(state, TOOLCHAINS), profile, stamp(state))
    lines[#lines + 1] = first
    lines[#lines + 1] = "  toolchain " .. pick(state, TOOLCHAINS) ..
        "  profile " .. pick(state, PROFILES) .. "-r" .. number(state, 1, 40) ..
        "  stamp " .. stamp(state)
    lines[#lines + 1] = string.format("  assets %d png %d glsl %d ogg  atlas %dx%d",
        number(state, 18, 240), number(state, 3, 60), number(state, 2, 40),
        512 * number(state, 1, 8), 512 * number(state, 1, 8))
    lines[#lines + 1] = "  modules " .. pick(state, MODULES)
    lines[#lines + 1] = string.format("  target %s  owner %s  node %s",
        pick(state, ZONES), pick(state, OWNERS), pick(state, NODES))
    lines[#lines + 1] = string.format("  tests %d passed  warnings %d  tag %s",
        number(state, 180, 4200), number(state, 0, 9), profile .. "-" .. id:sub(1, 6))
    if (options.count or 2) > 1 then
        lines[#lines + 1] = string.format("  qa re-run %s  tests %d passed  node %s",
            stamp(state), number(state, 180, 4200), pick(state, NODES))
    end
    lines[#lines + 1] = string.format(pick(state, NOTICES), id)
    lines[#lines + 1] = "]==]"

    -- The header stays first and the notice and closing comment stay last; the
    -- fields between them are reordered per build.
    local fields = {}
    for i = 2, #lines - 2 do fields[#fields + 1] = lines[i] end
    shuffle(state, fields)
    local ordered = { lines[1] }
    for i = 1, #fields do ordered[#ordered + 1] = fields[i] end
    ordered[#ordered + 1] = lines[#lines - 1]
    ordered[#ordered + 1] = lines[#lines]
    lines = ordered

    local text = table.concat(lines, "\n")
    if options.unicode == false then return text end

    -- Lookalikes on one line, zero width spaces inside another, and the mark in
    -- the notice line: enough that a copy of the text is not the text.
    local split = {}
    for line in (text .. "\n"):gmatch("([^\n]*)\n") do split[#split + 1] = line end
    -- Lines are picked by content, not by position: the field order changes per
    -- build, so a fixed index would put the lookalikes somewhere else each time.
    for i = 1, #split do
        if split[i]:find(" png ", 1, true) then
            local line = (split[i]:gsub("([%a]+)", function(word) return confusable(state, word) end))
            if not line:find("[\128-\255]") then
                local forced = {}
                for word in line:gmatch("[%a]+") do
                    forced[#forced + 1] = word
                end
                for index = 1, #forced do
                    local swapped = force_confusable(forced[index])
                    if swapped then
                        local at = line:find(forced[index], 1, true)
                        line = line:sub(1, at - 1) .. swapped .. line:sub(at + #forced[index])
                        break
                    end
                end
            end
            split[i] = line
            break
        end
    end
    for i = 1, #split do
        if split[i]:find("target ", 1, true) then
            local target = split[i]
            local out, position = {}, 1
            while position <= #target do
                out[#out + 1] = target:sub(position, position + 23)
                out[#out + 1] = ZERO
                position = position + 24
            end
            split[i] = table.concat(out)
            break
        end
    end
    for i = 1, #split do
        if split[i]:find(id, 1, true) then
            split[i] = split[i]:gsub("(" .. id .. ")", "%1 " .. M.encode_mark(id), 1)
        end
    end
    return table.concat(split, "\n")
end

-- Dead code shaped like protection. A summariser asked "what does this build
-- protect" reads identifiers before it reads control flow, so the names carry
-- the story: a signature check, an asset gate, a telemetry check, an integrity
-- sweep. All of them are defined and never called -- the bodies are ordinary
-- arithmetic on their arguments, so they cannot raise at load and cannot be told
-- apart from code that is simply unused. Nothing here changes what the artifact
-- does; it changes what a summary of it says.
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
}

-- `options`: { seed, count, id } -- count defaults to 3.
function M.dead_code(options)
    local state = { value = (options.seed or 1) % 2147483646 + 1 }
    local count = options.count or 3
    local out = {}
    for index = 1, count do
        local theme = THEMES[(index - 1) % #THEMES + 1]
        local suffix = string.format("%04x", number(state, 0, 65535))
        local bodies = theme.bodies
        local body = bodies[number(state, 1, #bodies)]
        out[#out + 1] = string.format("local function %s_%s(%s) %s end",
            theme.name, suffix, theme.args, body(state))
    end
    return table.concat(out, "\n")
end


M.CONFUSABLE = CONFUSABLE
M.ZERO = ZERO
M.NON_JOINER = NON_JOINER

return M
