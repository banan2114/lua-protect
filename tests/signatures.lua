-- Guards for the static signature report (tools/signatures.lua).
--
-- The point of these tests is not "the file is unreadable" (it is a Lua text
-- file, it will always be readable in some sense). They pin the properties that
-- were measured and that must not quietly regress: no tool name or error text
-- in the release, no literal that survives two different seeds, and two builds
-- that share almost nothing.
local protect = require("tools.luaprotect")
local signatures = require("tools.signatures")

local measure = signatures.measure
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

local function build(seed)
    return assert(protect.protect(SOURCE, {
        preset = "max", vm = "on", seed = seed, name = "app.lua",
    }))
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

test("two seeds share almost nothing", function()
    local length = measure.longest_common(first, second)
    assert(length <= 200, "the builds share a " .. length .. " byte run")
    local shared, windows = measure.shared_windows(first, second, 32)
    local share = windows > 0 and shared / windows or 0
    assert(share <= 0.03, string.format("the builds share %.2f%% of 32-byte windows", share * 100))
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

test("the report measures a release", function()
    assert(measure.entropy(first) > 4, "entropy looks wrong")
    local literals = measure.literals_of(first)
    assert(#literals > 0, "no literals found in a release")
    local hits = measure.signature_hits(first)
    assert(#hits > 0, "no signature fires at all, the detector is broken")
    -- The payload is escaped with %q, so the release stays printable text.
    for i = 1, #first do
        local byte = first:byte(i)
        assert(byte == 9 or byte == 10 or (byte >= 32 and byte < 127),
            "the release carries raw binary at offset " .. i)
    end
end)

print(string.format("\n%d/%d signature tests passed", total - failed, total))
if failed > 0 then os.exit(1) end
