-- Tests for the shape pass (tools/shape.lua) and for its wiring into the
-- builder (--stego shape).
--
-- The pass only moves whitespace and splits literals, so the tests that matter
-- are the ones that would notice if it ever stopped being only that: the
-- artifact still loads, still returns the same values, still sees the same
-- arguments, and still reports the same error. The rest check the claim the
-- report makes about the shape.
local protect = require("tools.luaprotect")
local shape = require("tools.shape")
local lexer = require("tools.lexer")

local total, failed = 0, 0

local function test(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

local function pack(...) return { n = select("#", ...), ... } end

-- Returns the success flag plus the first two values the chunk produced, which
-- is what the payload's own return value and its argument count need.
local function run(source, ...)
    local chunk, err = loadstring(source, "@shape-test")
    if not chunk then return false, err end
    local results = pack(pcall(chunk, ...))
    if not results[1] then return false, tostring(results[2]) end
    return true, results[2], results[3]
end

local SCRIPT = [[
    local function classify(n)
        if n > 10 then return "big" elseif n > 3 then return "mid" end
        return "small"
    end
    local out = {}
    for i = 1, 4 do out[i] = classify(i * 4) end
    local text = table.concat(out, "/")
    local args = {}
    for i = 1, select("#", ...) do args[#args + 1] = tostring((select(i, ...))) end
    print("shape-test", text, table.concat(args, ","))
    return text, select("#", ...)
]]

-- ---------------------------------------------------------------------------
-- Splitting a literal
-- ---------------------------------------------------------------------------
test("long literal is split, short one is not", function()
    local short = '"abc"'
    assert(#shape.split_literal(short, 10) == 1, "a short literal was split")
    local long = '"' .. string.rep("a", 50) .. '"'
    local pieces = shape.split_literal(long, 10)
    assert(#pieces == 5, "expected 5 pieces, got " .. #pieces)
    for _, piece in ipairs(pieces) do
        assert(piece:sub(1, 1) == '"' and piece:sub(-1) == '"', "piece is not a quoted literal")
        local chunk = loadstring("return " .. piece)
        assert(chunk, "piece does not parse: " .. piece)
        assert(chunk() == string.rep("a", 10), "piece decodes to the wrong value")
    end
end)

test("splitting never cuts an escape sequence", function()
    -- \203\104 is two escapes; a cut inside one turns the release into
    -- different bytes, which is the one failure this pass must not have.
    local body = string.rep("\\203\\104\\098", 20)
    local pieces = shape.split_literal('"' .. body .. '"', 7)
    assert(#pieces > 1, "the literal was not split")
    local joined = {}
    for _, piece in ipairs(pieces) do joined[#joined + 1] = piece:sub(2, -2) end
    assert(table.concat(joined) == body, "splitting changed the raw bytes")
    for _, piece in ipairs(pieces) do
        local chunk = loadstring("return " .. piece)
        assert(chunk, "piece does not parse: " .. piece)
        chunk()
    end
end)

test("quotes and mixed escapes survive the split", function()
    local raw = '"a\\"b\\\\c\\n\\t\\1' .. string.rep("\\065", 12) .. '"'
    local value = assert(loadstring("return " .. raw))()
    local pieces = shape.split_literal(raw, 4)
    assert(#pieces > 1, "the literal was not split")
    local rebuilt = {}
    for _, piece in ipairs(pieces) do rebuilt[#rebuilt + 1] = assert(loadstring("return " .. piece))() end
    assert(table.concat(rebuilt) == value, "the split literal decodes to a different value")
end)

-- ---------------------------------------------------------------------------
-- The printed artifact
-- ---------------------------------------------------------------------------
test("skinned artifact returns what the plain artifact returns", function()
    local plain = protect.protect(SCRIPT, { preset = "balanced", seed = 4242 })
    local skinned = protect.protect(SCRIPT, { preset = "balanced", seed = 4242, stego = "shape" })
    local a, b = pack(run(plain)), pack(run(skinned))
    assert(a[1] and b[1], "an artifact failed to run: " .. tostring(a[2]) .. " / " .. tostring(b[2]))
    assert(a[2] == b[2], "the return value changed: " .. tostring(a[2]) .. " vs " .. tostring(b[2]))
    assert(a[3] == b[3], "the argument count changed")
end)

test("arguments still reach the payload", function()
    local skinned = protect.protect(SCRIPT, { preset = "balanced", seed = 77, stego = "shape" })
    local ok, text, count = run(skinned, "alpha", 7, true)
    assert(ok, "the skinned artifact failed: " .. tostring(text))
    assert(count == 3, "the payload saw the wrong number of arguments: " .. tostring(count))
end)

test("an error from the payload still surfaces", function()
    local skinned = protect.protect("error('boom-42')", { preset = "balanced", seed = 5, stego = "shape" })
    local ok, message = run(skinned)
    assert(not ok, "the artifact did not fail")
    assert(tostring(message):find("boom-42", 1, true), "the message changed: " .. tostring(message))
end)

test("every preset survives the pass and still runs", function()
    for _, preset in ipairs({ "fast", "balanced", "max" }) do
        local skinned = protect.protect(SCRIPT, { preset = preset, seed = 909, stego = "shape" })
        assert(loadstring(skinned), preset .. ": the skinned artifact does not compile")
        local ok, result = run(skinned)
        assert(ok, preset .. " failed: " .. tostring(result))
        assert(result == "mid/mid/big/big", preset .. " changed the result: " .. tostring(result))
    end
end)

test("source mode is skinned too", function()
    local skinned = protect.protect(SCRIPT, { preset = "balanced", vm = "off", seed = 33, stego = "shape" })
    assert(loadstring(skinned), "the skinned source build does not compile")
    local ok, result = run(skinned)
    assert(ok and result == "mid/mid/big/big", "source mode changed the result: " .. tostring(result))
end)

-- ---------------------------------------------------------------------------
-- The shape claim
-- ---------------------------------------------------------------------------
test("no line is a blob and the payload reads as rows", function()
    local plain = protect.protect(SCRIPT, { preset = "balanced", seed = 1234 })
    local skinned = protect.protect(SCRIPT, { preset = "balanced", seed = 1234, stego = "shape" })
    local before, after = shape.metrics(plain), shape.metrics(skinned)
    assert(before.longest_line > 20000, "the control build is not the one-line shape any more")
    assert(after.longest_line < 400, "the skinned build still has a " .. after.longest_line .. " byte line")
    assert(after.lines > 100, "the skinned build has only " .. after.lines .. " lines")
    assert(after.lines_over_200 < after.lines / 2, "most lines are still over 200 bytes")
end)

test("a long literal becomes rows joined with ..", function()
    local literal = string.format("%q", string.rep("payload-", 400))
    local code = "local blob = " .. literal .. "\nreturn #blob"
    local skinned = shape.skin(code)
    local rows = 0
    for line in skinned:gmatch("[^\n]+") do if line:match("%.%.$") then rows = rows + 1 end end
    assert(rows > 5, "the literal was not split into rows: " .. rows)
    assert(assert(loadstring(skinned))() == #string.rep("payload-", 400), "the split literal changed")
end)

test("a very long literal still parses and stays in rows", function()
    -- 40 KB is 200 rows: a flat `..` chain that long is 200 levels of syntax to
    -- Lua and the parser gives up around there ("chunk has too many syntax
    -- levels"), so the rows have to be grouped. This is the regression that
    -- --native-embed hit first: its module hex is ~90 KB.
    local payload = string.rep("x", 40000)
    local code = "local blob = " .. string.format("%q", payload) .. "\nreturn #blob"
    local skinned = shape.skin(code)
    local chunk, err = loadstring(skinned)
    assert(chunk, "the skinned chunk does not parse: " .. tostring(err))
    assert(chunk() == #payload, "the grouped literal changed length")
    for line in skinned:gmatch("[^\n]+") do
        assert(#line < 260, "a row grew to " .. #line .. " bytes")
    end
end)

test("a real artifact ends up with no line over 400 bytes", function()
    local src = io.open("examples/protected-app/app.lua", "rb")
    if not src then return end
    local text = src:read("*a")
    src:close()
    for _, preset in ipairs({ "balanced", "max" }) do
        local skinned = protect.protect(text, { preset = preset, seed = 1002, stego = "shape" })
        local m = shape.metrics(skinned)
        assert(m.longest_line < 400, preset .. ": longest line is " .. m.longest_line .. " bytes")
        assert(m.lines > 200, preset .. ": only " .. m.lines .. " lines")
    end
end)

test("the artifact is framed as a module with one entry point", function()
    local skinned = protect.protect(SCRIPT, { preset = "balanced", seed = 8, stego = "shape" })
    -- The decoy manifests sit above it, so the frame is not the first line of
    -- the file: it is the first statement of the code.
    assert(skinned:find("\nlocal M = {}", 1) ~= nil, "no module table")
    assert(skinned:find("\nfunction M%.open%(%.%.%.%)\n", 1) ~= nil, "no entry function")
    assert(skinned:find("return M%.open%(%.%.%.%)%s*$"), "the entry point is not called at the end")
end)

test("cost stays in single digits and is reported", function()
    local src = io.open("examples/protected-app/app.lua", "rb")
    if not src then return end  -- running outside the repository root
    local text = src:read("*a")
    src:close()
    local plain, info_plain = protect.protect(text, { preset = "balanced", seed = 1002 })
    local skinned, info = protect.protect(text, { preset = "balanced", seed = 1002, stego = "shape" })
    local growth = (#skinned / #plain - 1) * 100
    assert(growth < 15, string.format("shape costs %.1f%% of the artifact", growth))
    assert(info.shape and info.shape.lines > 100, "the build info does not report the shape")
    assert(info_plain.shape == nil, "a build without the flag reported a shape")
end)

test("decoys and the copy mark survive the pass", function()
    local skinned = protect.protect(SCRIPT, { preset = "balanced", seed = 4711, ai_decoys = 2, stego = "shape" })
    local ai = require("tools.ai")
    local marks = ai.decode_marks and ai.decode_marks(skinned) or ai.read_marks(skinned)
    assert(marks and marks.build and #marks.build == 12, "the build mark was lost")
    assert(skinned:find("build manifest", 1, true) ~= nil, "the decoy manifest was lost")
    assert(loadstring(skinned), "the skinned artifact does not compile")
end)

test("the pass is deterministic", function()
    local a = shape.skin("local x = 1 return x")
    local b = shape.skin("local x = 1 return x")
    assert(a == b, "two runs over the same text differ")
end)

test("the pass refuses an invalid mode", function()
    local ok, err = pcall(protect.protect, "return 1", { stego = "invisible" })
    assert(not ok and tostring(err):find("stego must be", 1, true),
        "an unknown mode was accepted: " .. tostring(err))
end)

test("off is the same as no flag", function()
    local a = protect.protect("return 7", { preset = "balanced", seed = 12 })
    local b = protect.protect("return 7", { preset = "balanced", seed = 12, stego = "off" })
    assert(a == b, "--stego off changed the build")
end)

print(string.format("\n%d/%d shape tests passed", total - failed, total))
if failed > 0 then os.exit(1) end
