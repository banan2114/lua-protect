-- Static signature report for release artifacts.
--
-- The question this answers is not "is the payload encrypted" but "what does a
-- defender see without running anything". A release is a text file, so
-- everything below is computed from the bytes on disk:
--
--   * template vs payload: which literals and numbers survive into every build,
--     i.e. what a YARA rule or a grep would key on;
--   * how much two builds share: the longest common substring and the number of
--     shared 32-byte windows (a release that is 90% template cannot be
--     "unique" no matter how good the payload encryption is);
--   * what `luajit -bl` recovers from the outer chunk, since every analyst
--     starts there.
--
-- Usage: luajit tools/signatures.lua [--bytecode] [--json]
--   --bytecode  also run `luajit -bl` on the largest artifact (needs the jit
--               modules next to the interpreter, i.e. a normal LuaJIT install)
--   --json      machine-readable output instead of the report

local protect = require("tools.luaprotect")
local lexer = require("tools.lexer")

local M = {}

-- ---------------------------------------------------------------------------
-- Inputs and configurations: a one-liner, a routine script, and the demo app,
-- which is the closest thing to a real release.
-- ---------------------------------------------------------------------------
local MEDIUM = [[
local config = {name = "demo", retries = 3, tags = {"a", "b"}}
local function clamp(x, lo, hi)
    if x < lo then return lo end
    if x > hi then return hi end
    return x
end
local function total(t)
    local sum = 0
    for _, v in ipairs(t) do sum = sum + v end
    return sum
end
local values = {}
for i = 1, 32 do values[i] = (i * 7) % 13 end
local out = {}
for i = 1, #values do out[#out + 1] = tostring(clamp(values[i], 0, 9)) end
print(config.name, #config.tags, total(values), table.concat(out, ","):sub(1, 32))
]]

local function demo_source()
    local file = io.open("examples/protected-app/app.lua", "rb")
    if not file then return nil end
    local text = file:read("*a")
    file:close()
    return text
end

local CASES = {
    { name = "tiny/balanced", source = 'print("hi")\n', options = { preset = "balanced" } },
    { name = "tiny/max", source = 'print("hi")\n', options = { preset = "max", vm = "on" } },
    { name = "medium/balanced", source = MEDIUM, options = { preset = "balanced" } },
    { name = "medium/max", source = MEDIUM, options = { preset = "max", vm = "on" } },
    { name = "medium/source", source = MEDIUM, options = { preset = "fast" } },
}
local SEEDS = { 11, 22 }

-- ---------------------------------------------------------------------------
-- Measurements
-- ---------------------------------------------------------------------------
local function entropy(s)
    local counts, total = {}, #s
    if total == 0 then return 0 end
    for i = 1, total do
        local b = s:byte(i)
        counts[b] = (counts[b] or 0) + 1
    end
    local bits = 0
    for _, count in pairs(counts) do
        local p = count / total
        bits = bits - p * math.log(p) / math.log(2)
    end
    return bits
end

local function printable_ratio(s)
    local printable = 0
    for i = 1, #s do
        local b = s:byte(i)
        if b == 9 or b == 10 or b == 13 or (b >= 32 and b < 127) then printable = printable + 1 end
    end
    return printable / math.max(#s, 1)
end

-- Decode a quoted literal the way Lua would: the lexer only reports raw token
-- text, and the difference matters. `\192\011` is *printable* on disk and
-- binary after decoding, so a signature check has to look at both.
local function decode_literal(raw)
    local first = raw:sub(1, 1)
    if first == '"' or first == "'" then
        local body, out, i = raw:sub(2, -2), {}, 1
        while i <= #body do
            local c = body:sub(i, i)
            if c ~= "\\" then
                out[#out + 1] = c
                i = i + 1
            else
                local n = body:sub(i + 1, i + 1)
                local digits = n:match("%d") and body:sub(i + 1, i + 3):match("^%d%d?%d?")
                if digits then
                    out[#out + 1] = string.char(tonumber(digits) % 256)
                    i = i + 1 + #digits
                elseif n == "n" then out[#out + 1] = "\n"; i = i + 2
                elseif n == "t" then out[#out + 1] = "\t"; i = i + 2
                elseif n == "r" then out[#out + 1] = "\r"; i = i + 2
                elseif n == "a" then out[#out + 1] = "\a"; i = i + 2
                elseif n == "b" then out[#out + 1] = "\b"; i = i + 2
                elseif n == "f" then out[#out + 1] = "\f"; i = i + 2
                elseif n == "v" then out[#out + 1] = "\v"; i = i + 2
                elseif n == "x" then
                    local hex = body:sub(i + 2, i + 3):match("^%x%x") or ""
                    out[#out + 1] = string.char(tonumber(hex, 16) or 0)
                    i = i + 2 + #hex
                else
                    out[#out + 1] = n
                    i = i + 2
                end
            end
        end
        return table.concat(out)
    end
    local level = raw:match("^%[(=*)%[")
    if level then return raw:sub(#level + 3, #raw - #level - 2) end
    return raw
end

local function literals_of(text)
    local ok, tokens = pcall(lexer.lex, text)
    if not ok then return {} end
    local out = {}
    for _, token in ipairs(tokens) do
        if token.kind == "string" or token.kind == "longstring" then
            local raw = token.raw or ""
            out[#out + 1] = { raw = raw, value = decode_literal(raw) }
        end
    end
    table.sort(out, function(a, b) return #a.raw > #b.raw end)
    return out
end

-- Code without its data: every string literal is dropped, so a digit run
-- inside a base32 blob cannot be mistaken for a constant in the code. Numbers
-- that matter (key moduli, hash seeds) only ever live in code.
local function code_only(text)
    local ok, tokens = pcall(lexer.lex, text)
    if not ok then return text end
    local out = {}
    for _, token in ipairs(tokens) do
        if token.kind ~= "string" and token.kind ~= "longstring" then out[#out + 1] = token.raw end
    end
    return table.concat(out, " ")
end

local function numbers_of(text)
    local seen, out = {}, {}
    for digits in text:gmatch("%f[%d](%d%d%d%d+)%f[%D]") do
        if not seen[digits] then
            seen[digits] = true
            out[#out + 1] = digits
        end
    end
    return out
end

-- 2^26 - 5: every product stays below 2^53, so the rolling hash is exact in a
-- double (a 32-bit modulus silently loses precision once b*b passes 2^53).
-- Collisions are harmless: a candidate match is confirmed by a comparison.
local HASH_MOD = 67108859

local function pow_mod(base, exp, mod)
    local result, b = 1, base % mod
    while exp > 0 do
        if exp % 2 == 1 then result = (result * b) % mod end
        b = (b * b) % mod
        exp = math.floor(exp / 2)
    end
    return result
end

-- Longest common substring, found by binary search on the length: for a
-- candidate L, hash every L-byte window of A into a set and look for any L-byte
-- window of B in it.
local function longest_common(a, b)
    if #a == 0 or #b == 0 then return 0, "" end
    local function window_hashes(s, len)
        local set, hashes = {}, {}
        if #s < len then return set, hashes end
        local tangent = pow_mod(131, len - 1, HASH_MOD)
        local h = 0
        for i = 1, len do h = (h * 131 + s:byte(i)) % HASH_MOD end
        set[h] = { 1 }
        hashes[1] = h
        for start = 2, #s - len + 1 do
            h = (h - s:byte(start - 1) * tangent) % HASH_MOD
            h = (h * 131 + s:byte(start + len - 1)) % HASH_MOD
            local list = set[h]
            if list then list[#list + 1] = start else set[h] = { start } end
            hashes[start] = h
        end
        return set, hashes
    end
    local function find(len)
        if len == 0 then return nil end
        local set = window_hashes(a, len)
        local _, hashes = window_hashes(b, len)
        for start = 1, #b - len + 1 do
            local candidates = set[hashes[start]]
            if candidates then
                local piece = b:sub(start, start + len - 1)
                for _, other in ipairs(candidates) do
                    if a:sub(other, other + len - 1) == piece then return piece end
                end
            end
        end
        return nil
    end
    local lo, hi, best = 1, math.min(#a, #b), ""
    while lo <= hi do
        local mid = math.floor((lo + hi) / 2)
        local found = find(mid)
        if found then
            best = found
            lo = mid + 1
        else
            hi = mid - 1
        end
    end
    return #best, best
end

local function shared_windows(a, b, size)
    if #a < size or #b < size then return 0, 0 end
    local set = {}
    for i = 1, #a - size + 1 do set[a:sub(i, i + size - 1)] = true end
    local shared = 0
    for i = 1, #b - size + 1 do
        if set[b:sub(i, i + size - 1)] then shared = shared + 1 end
    end
    return shared, #b - size + 1
end

-- ---------------------------------------------------------------------------
-- What a defender would actually write down. Text patterns are matched against
-- the release exactly as it sits on disk; numeric ones only against the code,
-- because a digit run inside a base32 blob is data and would fire at random.
-- ---------------------------------------------------------------------------
local SIGNATURES = {
    { name = "tool name 'lua-protect'", plain = "lua-protect" },
    { name = "compiler chunk name 'luavm'", plain = "luavm" },
    { name = "error text 'damaged payload'", plain = "damaged payload" },
    { name = "error text 'instrumentation detected'", plain = "instrumentation detected" },
    { name = "loader error 'needs loadstring'", plain = "needs loadstring" },
    { name = "key modulus 2147483647", numeric = true, plain = "2147483647" },
    { name = "Knuth constant 2654435761", numeric = true, plain = "2654435761" },
    { name = "djb2 seed 5381", numeric = true, plain = "5381" },
    { name = "base32 run of 16+ alphabet chars",
      pattern = "[A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9]" ..
                "[A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9][A-Z2-9]" },
    -- The upper-case rule above is what the report used to show at 14/14; the
    -- encoder now drops a lower-case letter into every run of base32 text, so it
    -- is gone. The honest successor is this one: the text is still base32, it is
    -- just not written the way the rule assumed. It is kept in the list so the
    -- report says so instead of implying the shape disappeared.
    { name = "alphanumeric run of 16+, any case",
      pattern = "[A-Za-z2-9][A-Za-z2-9][A-Za-z2-9][A-Za-z2-9][A-Za-z2-9][A-Za-z2-9]" ..
                "[A-Za-z2-9][A-Za-z2-9][A-Za-z2-9][A-Za-z2-9][A-Za-z2-9][A-Za-z2-9]" ..
                "[A-Za-z2-9][A-Za-z2-9][A-Za-z2-9][A-Za-z2-9]" },
    { name = "state-machine loader 'while true do'", plain = "while true do" },
    { name = "getfenv", plain = "getfenv" },
    { name = "identifier 'loadstring'", plain = "loadstring" },
    { name = "string.dump", plain = "string.dump" },
    { name = "bit.bxor", plain = "bxor" },
    { name = "chacha constant 61707865", numeric = true, plain = "61707865" },
    { name = "chacha constant 3320646", numeric = true, plain = "3320646" },
}

-- Token-bounded search: `5381` matches as a number of its own, not as part of
-- `153810`.
local function has_number(text, value)
    return text:match("%f[%w]" .. value .. "%f[%W]") ~= nil
end

local function signature_hits(text)
    local hits, code = {}, nil
    for _, sig in ipairs(SIGNATURES) do
        local found
        if sig.numeric then
            code = code or code_only(text)
            found = has_number(code, sig.plain)
        elseif sig.plain then
            found = text:find(sig.plain, 1, true)
        else
            found = text:find(sig.pattern)
        end
        if found then hits[#hits + 1] = sig.name end
    end
    return hits
end

-- ---------------------------------------------------------------------------
-- `luajit -bl` on the artifact: the first thing an analyst runs.
-- ---------------------------------------------------------------------------
local function bytecode_report(text)
    local path = os.tmpname()
    local file = io.open(path, "wb")
    if not file then return nil end
    file:write(text, "\n")
    file:close()
    local pipe = io.popen("luajit -bl " .. path .. " 2>&1")
    local listing = pipe and pipe:read("*a") or ""
    if pipe then pipe:close() end
    os.remove(path)
    if listing:find("unknown luaJIT command", 1, true) or listing:find("cannot open", 1, true) then
        return nil
    end
    local prototypes, instructions, constants = 0, 0, {}
    for line in listing:gmatch("[^\n]+") do
        if line:find("^%-%- BYTECODE") then
            prototypes = prototypes + 1
        elseif line:match("^%d%d%d%d%s") then
            instructions = instructions + 1
            local name = line:match(";%s*\"([^\"]+)\"")
            if name then constants[name] = (constants[name] or 0) + 1 end
        end
    end
    local top = {}
    for name, count in pairs(constants) do top[#top + 1] = { name = name, count = count } end
    table.sort(top, function(a, b) return a.count > b.count end)
    return { prototypes = prototypes, instructions = instructions, constants = top }
end

-- ---------------------------------------------------------------------------
-- Report
-- ---------------------------------------------------------------------------
local function short(text, limit)
    text = tostring(text):gsub("%c", "?")
    if #text > (limit or 56) then return text:sub(1, limit or 56) .. "..." end
    return text
end

local function json_escape(text)
    return (tostring(text):gsub('[%c"\\]', function(c)
        return string.format("\\u%04x", c:byte())
    end))
end

-- ---------------------------------------------------------------------------
-- Shape: what the file looks like to a reader who has not run it yet. The
-- `--stego shape` pass is a layout change, so the honest measurement is a
-- before/after on the same source, seed and preset: the size it costs, and the
-- lines it turns one 44 KB blob into.
-- ---------------------------------------------------------------------------
local SHAPE_CASES = {
    { name = "fast", options = { preset = "fast" } },
    { name = "balanced", options = { preset = "balanced" } },
    { name = "max", options = { preset = "max", vm = "on" } },
    { name = "source", options = { preset = "balanced", vm = "off" } },
}

local function shape_report(source)
    if not source then return nil end
    local shape = require("tools.shape")
    local rows = {}
    for _, case in ipairs(SHAPE_CASES) do
        local plain_options, skin_options = { seed = 1002, name = "app.lua" }, { seed = 1002, name = "app.lua" }
        for key, value in pairs(case.options) do
            plain_options[key], skin_options[key] = value, value
        end
        skin_options.stego = "shape"
        local ok, plain = pcall(protect.protect, source, plain_options)
        local ok2, skinned = pcall(protect.protect, source, skin_options)
        if ok and ok2 and plain and skinned then
            -- Load time: the split rows are `..` joins, so the artifact does a
            -- few hundred concatenations at load. Measure it instead of
            -- assuming it is free.
            -- Best of five rounds: the parse cost is small enough that a
            -- single pass measures the machine's mood as much as the artifact.
            local function load_time(text)
                local best
                for _ = 1, 5 do
                    local started = os.clock()
                    for _ = 1, 20 do
                        local compiled = assert(loadstring(text))
                        assert(type(compiled) == "function", "loadstring returned " .. type(compiled))
                    end
                    local taken = (os.clock() - started) / 20 * 1000
                    if not best or taken < best then best = taken end
                end
                return best
            end
            rows[#rows + 1] = {
                name = case.name,
                before = shape.metrics(plain),
                after = shape.metrics(skinned),
                load_before = load_time(plain),
                load_after = load_time(skinned),
            }
        end
    end
    if #rows == 0 then return nil end
    return rows
end

function M.report(argv)
    local want_bytecode, want_json = false, false
    for _, a in ipairs(argv or {}) do
        if a == "--bytecode" then want_bytecode = true
        elseif a == "--json" then want_json = true end
    end

    local demo = demo_source()
    if demo then
        CASES[#CASES + 1] = { name = "demo/balanced", source = demo, options = { preset = "balanced" } }
        CASES[#CASES + 1] = { name = "demo/max", source = demo, options = { preset = "max", vm = "on" } }
        CASES[#CASES + 1] = { name = "demo/max-native", source = demo,
            options = { preset = "max", vm = "on", native_lib = "native/libox.so" } }
    end

    local built = {}
    for _, case in ipairs(CASES) do
        for _, seed in ipairs(SEEDS) do
            local options = {}
            for key, value in pairs(case.options) do options[key] = value end
            options.seed = seed
            options.name = "app.lua"
            local ok, text = pcall(protect.protect, case.source, options)
            if ok and text then
                local literals = literals_of(text)
                local largest = literals[1]
                local longest_line = 0
                for line in text:gmatch("[^\n]*") do
                    if #line > longest_line then longest_line = #line end
                end
                built[#built + 1] = {
                    case = case.name, seed = seed, text = text,
                    bytes = #text,
                    lines = select(2, text:gsub("\n", "\n")) + 1,
                    longest_line = longest_line,
                    literals = #literals,
                    longest_literal = largest and #largest.raw or 0,
                    blob_entropy = largest and entropy(largest.value) or 0,
                    blob_printable = largest and printable_ratio(largest.value) or 0,
                    entropy = entropy(text),
                    printable = printable_ratio(text),
                    numbers = numbers_of(code_only(text)),
                    hits = signature_hits(text),
                }
            else
                built[#built + 1] = { case = case.name, seed = seed, error = tostring(text) }
            end
        end
    end

    -- Literals and numbers that survive into every VM build: the template.
    local universal, universal_numbers, first = {}, {}, true
    for _, item in ipairs(built) do
        if item.text and not item.case:find("/source") then
            local literals, numbers = {}, {}
            for _, token in ipairs(literals_of(item.text)) do
                if #token.raw >= 8 then literals[token.raw] = true end
            end
            for _, n in ipairs(item.numbers) do numbers[n] = true end
            if first then
                universal, universal_numbers, first = literals, numbers, false
            else
                for value in pairs(universal) do if not literals[value] then universal[value] = nil end end
                for value in pairs(universal_numbers) do if not numbers[value] then universal_numbers[value] = nil end end
            end
        end
    end
    local universal_list = {}
    for value in pairs(universal) do universal_list[#universal_list + 1] = value end
    table.sort(universal_list, function(a, b) return #a > #b end)
    local number_list = {}
    for value in pairs(universal_numbers) do number_list[#number_list + 1] = value end
    table.sort(number_list)

    local function pick(case_name, seed)
        for _, item in ipairs(built) do
            if item.case == case_name and item.seed == seed and item.text then return item end
        end
    end
    local comparisons = {}
    for _, case in ipairs({ "tiny/max", "medium/max", "demo/max", "medium/balanced" }) do
        local a, b = pick(case, SEEDS[1]), pick(case, SEEDS[2])
        if a and b then
            comparisons[#comparisons + 1] = {
                label = string.format("%s seed %d vs %d", case, SEEDS[1], SEEDS[2]), a = a, b = b }
        end
    end
    do
        local a, b = pick("medium/max", SEEDS[1]), pick("demo/max", SEEDS[1])
        if a and b then
            comparisons[#comparisons + 1] = {
                label = string.format("medium vs demo, seed %d", SEEDS[1]), a = a, b = b }
        end
    end

    local similarity = {}
    for _, pair in ipairs(comparisons) do
        local length, piece = longest_common(pair.a.text, pair.b.text)
        local shared, windows = shared_windows(pair.a.text, pair.b.text, 32)
        similarity[#similarity + 1] = {
            label = pair.label, lcs = length, piece = piece,
            shared = shared, windows = windows,
            share = windows > 0 and shared / windows or 0,
        }
    end

    local signature_counts, vm_builds = {}, 0
    for _, sig in ipairs(SIGNATURES) do signature_counts[sig.name] = 0 end
    for _, item in ipairs(built) do
        if item.text and not item.case:find("/source") then
            vm_builds = vm_builds + 1
            for _, name in ipairs(item.hits) do signature_counts[name] = signature_counts[name] + 1 end
        end
    end
    local signature_rows = {}
    for _, sig in ipairs(SIGNATURES) do
        signature_rows[#signature_rows + 1] = { name = sig.name, count = signature_counts[sig.name] }
    end

    local bytecode
    if want_bytecode then
        local largest
        for _, item in ipairs(built) do
            if item.text and (not largest or item.bytes > largest.bytes) then largest = item end
        end
        if largest then bytecode = bytecode_report(largest.text) end
    end

    if want_json then
        local parts = { "{" }
        parts[#parts + 1] = '  "builds": ['
        for i, item in ipairs(built) do
            parts[#parts + 1] = string.format(
                '    {"case":"%s","seed":%d,"bytes":%d,"lines":%d,"literals":%d,' ..
                '"longest_literal":%d,"blob_entropy":%.3f,"entropy":%.3f,"printable":%.3f}%s',
                json_escape(item.case), item.seed, item.bytes or 0, item.lines or 0,
                item.literals or 0, item.longest_literal or 0, item.blob_entropy or 0,
                item.entropy or 0, item.printable or 0, i < #built and "," or "")
        end
        parts[#parts + 1] = '  ],'
        parts[#parts + 1] = '  "signatures": ['
        for i, row in ipairs(signature_rows) do
            parts[#parts + 1] = string.format('    {"name":"%s","builds":%d}%s',
                json_escape(row.name), row.count, i < #signature_rows and "," or "")
        end
        parts[#parts + 1] = '  ],'
        parts[#parts + 1] = '  "similarity": ['
        for i, row in ipairs(similarity) do
            parts[#parts + 1] = string.format(
                '    {"pair":"%s","lcs":%d,"shared_windows":%d,"windows":%d}%s',
                json_escape(row.label), row.lcs, row.shared, row.windows, i < #similarity and "," or "")
        end
        parts[#parts + 1] = '  ]'
        parts[#parts + 1] = "}"
        io.write(table.concat(parts, "\n"), "\n")
        return
    end

    print("== releases ==")
    print(string.format("%-18s %5s %7s %6s %6s %9s %8s %6s %6s",
        "case", "seed", "bytes", "lines", "lits", "max lit", "blob H", "file H", "print"))
    for _, item in ipairs(built) do
        if item.text then
            print(string.format("%-18s %5d %7d %6d %6d %9d %8.2f %6.2f %6.2f",
                item.case, item.seed, item.bytes, item.lines, item.literals,
                item.longest_literal, item.blob_entropy, item.entropy, item.printable))
        else
            print(string.format("%-18s %5d  BUILD FAILED: %s", item.case, item.seed, short(item.error, 60)))
        end
    end

    print("\n== literals present in every VM build (" .. #universal_list .. ") ==")
    for i = 1, math.min(#universal_list, 12) do
        local value = universal_list[i]
        print(string.format("  %6d  %s", #value, short(value, 48)))
    end
    print("\n== numbers present in every VM build ==")
    print("  " .. (table.concat(number_list, " "):gsub("(.{100})", "%1\n  ")))

    print("\n== signatures (" .. vm_builds .. " VM builds) ==")
    for _, row in ipairs(signature_rows) do
        print(string.format("  %-45s %2d/%d", row.name, row.count, vm_builds))
    end

    print("\n== similarity ==")
    for _, row in ipairs(similarity) do
        print(string.format("  %-32s lcs %6d B  shared 32B windows %6d/%6d (%.1f%%)",
            row.label, row.lcs, row.shared, row.windows, row.share * 100))
    end

    local shapes = shape_report(demo)
    if shapes then
        print("\n== shape (--stego shape; same source, same seed) ==")
        print(string.format("  %-9s %7s %6s %7s %7s %6s %13s",
            "build", "bytes", "cost", "lines", "longest", ">200", "parse (ms)"))
        for _, row in ipairs(shapes) do
            print(string.format("  %-9s %7d %5.1f%% %3d->%3d %5d->%5d %3d->%3d %5.2f->%5.2f",
                row.name, row.after.bytes, (row.after.bytes / row.before.bytes - 1) * 100,
                row.before.lines, row.after.lines,
                row.before.longest_line, row.after.longest_line,
                row.before.lines_over_200, row.after.lines_over_200,
                row.load_before, row.load_after))
        end
        print("  layout only: the bytecode under it is the same bytecode (`luajit -bl` unchanged)")
    end

    if want_bytecode then
        print("\n== luajit -bl on the largest release ==")
        if not bytecode then
            print("  unavailable (no jit modules next to this luajit)")
        else
            print(string.format("  prototypes %d, instructions %d", bytecode.prototypes, bytecode.instructions))
            for i = 1, math.min(#bytecode.constants, 12) do
                local row = bytecode.constants[i]
                print(string.format("  %-4d %s", row.count, short(row.name, 56)))
            end
        end
    end
end

-- The pieces the regression tests need; the report is the user-facing part.
M.measure = {
    shape_report = shape_report,
    entropy = entropy,
    literals_of = literals_of,
    signature_hits = signature_hits,
    code_only = code_only,
    has_number = has_number,
    longest_common = longest_common,
    shared_windows = shared_windows,
    signatures = SIGNATURES,
}

if ... ~= "tools.signatures" then M.report(arg) end
return M
