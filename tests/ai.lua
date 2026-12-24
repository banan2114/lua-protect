-- Tests for the anti-automatic-reader layer (tools/ai.lua + --ai-decoys).
--
-- What is checked here:
--   * the decoy manifests are deterministic per seed and contradictory by
--     construction, so two builds of different sources do not line up;
--   * the zero width build mark round-trips through a copy-paste and survives
--     text around it, while plain text has none;
--   * lookalikes and invisible characters never reach code: only comments
--     carry them, and every identifier in the dead code stays ASCII;
--   * the flag changes bytes only: `--ai-decoys` builds print what the plain
--     build prints, in both VM and source mode, and 0 means byte identical.
local ai = require("tools.ai")
local protect = require("tools.luaprotect")
local total, failed = 0, 0

local function test(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

local function evaluate(source)
    local chunk, err = loadstring(source, "@decoy-test")
    assert(chunk, err)
    return chunk()
end

local ID = "3f1c9a2e7b41"

local APP = [[
local function greet(name) return "hello " .. name end
print(greet("world"))
local numbers = {}
for i = 1, 8 do numbers[i] = i * i end
print(table.concat(numbers, ","), math.max(3, 9))
return "done"
]]

local function non_ascii_count(text)
    return select(2, text:gsub("[\128-\255]", ""))
end

-- Read a block back as plain Latin: drop the invisible characters and map the
-- lookalikes to the letters they imitate, so the text can be compared at all.
local function plain(text)
    local out = text:gsub(ai.ZERO, ""):gsub(ai.NON_JOINER, "")
    for latin, glyph in pairs(ai.CONFUSABLE) do
        out = out:gsub(glyph:gsub("([%%%^%$%(%)%.%[%]%*%+%-%?])", "%%%1"), latin)
    end
    return out
end

-- Everything outside comments, as a crude but sufficient stand-in for "code":
-- drop `--[==[ ... ]==]` blocks, then `--` line comments.
local function code_only(text)
    local stripped = text:gsub("%-%-%[=*%[.-%]=*%]", "")
    stripped = stripped:gsub("%-%-[^\n]*", "")
    return stripped
end

test("a manifest is deterministic per seed and id", function()
    local one = ai.manifest{ id = ID, seed = 21 }
    local two = ai.manifest{ id = ID, seed = 21 }
    assert(one == two, "same seed produced different manifests")
    local three = ai.manifest{ id = ID, seed = 22 }
    assert(one ~= three, "a different seed produced the same manifest")
    local other_id = ai.manifest{ id = "aabbccddeeff", seed = 21 }
    assert(one ~= other_id, "the build id does not reach the manifest")
end)

test("a manifest contradicts itself where a summary would land", function()
    local text = plain(ai.manifest{ id = ID, seed = 3, count = 2 })
    local toolchains = select(2, text:gsub("toolchain", ""))
    assert(toolchains == 2, "expected two conflicting toolchain lines, saw " .. toolchains)
    local totals = {}
    for value in text:gmatch("(%d+) passed") do totals[#totals + 1] = value end
    assert(#totals == 2, "expected two conflicting test totals, saw " .. #totals)
    assert(totals[1] ~= totals[2], "the two test totals agree: " .. table.concat(totals, " / "))
end)

test("a manifest is comments only and parses before or after code", function()
    local text = ai.manifest{ id = ID, seed = 4 }
    assert(text:match("^%-%-%[==%["), "the manifest does not open with a long comment")
    assert(text:match("%]==%]$"), "the manifest does not close with a long comment")
    assert(assert(loadstring(text .. "\nreturn 7"))() == 7, "prefix form does not run")
    assert(assert(loadstring("local x = 1\n" .. text .. "\nreturn x"))() == 1,
        "suffix form does not run")
end)

test("the build mark round-trips and is unique per id", function()
    for _, seed in ipairs{ 1, 2, 3, 97, 250 } do
        local text = ai.manifest{ id = ID, seed = seed }
        assert(ai.read_mark(text) == ID, "seed " .. seed .. " lost the mark")
    end
    local marked = ai.read_mark(ai.manifest{ id = "0123456789ab", seed = 5 })
    assert(marked == "0123456789ab", "the mark is not the build id: " .. tostring(marked))
end)

test("the mark survives a copy-paste with text around it", function()
    local text = ai.manifest{ id = ID, seed = 6 }
    local pasted = "So the build does roughly this:\n\n" .. text .. "\n\nI think.\n"
    assert(ai.read_mark(pasted) == ID, "the mark was lost when embedded in prose")
    local first_line_only = text:match("^(.-)\n")
    assert(ai.read_mark(first_line_only) == nil, "a line without a mark produced one")
    assert(ai.read_mark("") == nil, "empty text produced a mark")
    assert(ai.read_mark(APP) == nil, "plain code produced a mark")
end)

test("sign_marks tags the fields and survives the round trip", function()
    -- P7: the mark is a signature, not a label. The tag is computed from fields
    -- the build does not invent (build/batch/source) and survives encode -> read.
    local key = string.rep("k", 32)
    local marks = { build = ID, batch = "1a2b3c", source = "deadbeef" }
    local tag = ai.sign_marks(marks, key)
    assert(tag == marks.tag, "sign_marks did not store its tag")
    assert(#tag == 8 and tag:match("^%x+$"), "the tag is not eight hex digits")
    local back = assert(ai.read_marks(ai.encode_marks(marks)), "a signed mark does not decode")
    assert(back.tag == tag, "the tag did not survive encode/read")
    assert(back.build == ID and back.batch == "1a2b3c" and back.source == "deadbeef",
        "the fields changed on the way through")
    assert(ai.verify_marks(back, key) == true, "a mark does not verify with its own key")
    -- The signature depends on the fields: same key, different build id -> different tag.
    local other = { build = "0123456789ab", batch = "1a2b3c", source = "deadbeef" }
    assert(ai.sign_marks(other, key) ~= tag, "two builds share a tag")
end)

test("customer field rides the mark and old marks still decode", function()
    -- --customer: 8-char buyer code between source and tag. Included in the
    -- signature so another code cannot be swapped under an existing tag, while
    -- the older layout (without this field) still reads as before.
    local key = string.rep("k", 32)
    local with = { build = ID, batch = "1a2b3c", source = "deadbeef",
        customer = "76d4f649" }
    ai.sign_marks(with, key)
    local back = assert(ai.read_marks(ai.encode_marks(with)), "a customer mark does not decode")
    assert(back.customer == "76d4f649" and back.tag == with.tag,
        "the customer field did not survive encode/read")
    assert(ai.verify_marks(back, key) == true, "a customer mark does not verify")
    back.customer = "39db716e"
    assert(ai.verify_marks(back, key) == false, "a swapped customer still verified")

    local old = { build = ID, batch = "1a2b3c", source = "deadbeef" }
    ai.sign_marks(old, key)
    local back_old = assert(ai.read_marks(ai.encode_marks(old)))
    assert(back_old.customer == nil and back_old.tag == old.tag,
        "a mark without a customer changed shape")
    assert(ai.verify_marks(back_old, key) == true, "an old-layout mark stopped verifying")
end)

test("verify_marks answers nil when it has nothing to check", function()
    local key = string.rep("k", 32)
    local unsigned = { build = ID }
    assert(ai.verify_marks(unsigned, key) == nil, "an unsigned mark verified")
    local signed = { build = ID }
    ai.sign_marks(signed, key)
    assert(ai.verify_marks(signed, nil) == nil, "a missing key still verified")
    assert(ai.verify_marks(signed, string.rep("x", 32)) == false, "a foreign key verified")
    -- Flipping a single bit in a field makes it a different build.
    signed.source = "00000000"
    assert(ai.verify_marks(signed, key) == false, "an edited field still verified")
end)

test("encode_mark and read_mark agree and stay invisible", function()
    local mark = ai.encode_mark(ID)
    assert(non_ascii_count(mark) == #mark, "the mark is not zero width bytes only")
    assert(mark:find("[\32-\126]") == nil, "the mark contains visible characters")
    assert(ai.read_mark("before " .. mark .. " after") == ID, "a bare mark does not decode")
end)

test("lookalikes stay in comments", function()
    local text = ai.manifest{ id = ID, seed = 8, unicode = true }
    local code = code_only(text)
    assert(non_ascii_count(code) == 0, "non-ASCII reached the code part of the manifest")
    assert(non_ascii_count(text) > 0, "the lookalikes are missing entirely")
    local plain = ai.manifest{ id = ID, seed = 8, unicode = false }
    assert(non_ascii_count(plain) == 0, "the plain manifest is not ASCII")
    assert(ai.read_mark(plain) == nil, "the plain manifest still carries an invisible mark")
    assert(plain ~= text, "the plain and lookalike manifests are identical")
end)

test("dead code is ASCII, parses, and never runs", function()
    local code = ai.dead_code{ seed = 12, count = 4 }
    assert(code == ai.dead_code{ seed = 12, count = 4 }, "dead code is not deterministic")
    assert(code ~= ai.dead_code{ seed = 13, count = 4 }, "the seed does not reach dead code")
    assert(non_ascii_count(code) == 0, "dead code contains non-ASCII")
    local names = select(2, code:gsub("local function ([%w_]+)", function(name)
        assert(name:match("^[%w_]+$"), "identifier is not ASCII: " .. name)
        return name
    end))
    assert(names == 4, "expected four decoy functions, saw " .. names)
    local chunk = assert(loadstring(code .. "\nreturn 0"), "dead code does not compile")
    assert(chunk() == 0, "dead code changed what the chunk returns")
end)

test("the build mark follows the build inputs", function()
    local a = protect.build_mark(5, APP, "vm")
    assert(a:match("^%x%x%x%x%x%x%x%x%x%x%x%x$"), "the mark is not twelve hex digits")
    assert(a == protect.build_mark(5, APP, "vm"), "the mark is not reproducible")
    assert(a ~= protect.build_mark(6, APP, "vm"), "the seed does not reach the mark")
    assert(a ~= protect.build_mark(5, APP .. "\n", "vm"), "the source does not reach the mark")
    assert(a ~= protect.build_mark(5, APP, "source"), "the mode does not reach the mark")
end)

test("the default is two manifests in VM mode and none in source mode", function()
    local vm_default, vm_info = protect.protect(APP, { preset = "max", vm = "on", seed = 31 })
    assert(vm_info.ai_decoys == 2, "VM builds do not default to two manifests")
    assert(ai.read_mark(vm_default) == vm_info.ai_mark, "the default VM build has no mark")
    assert(vm_default:find("build manifest", 1, true), "the default VM build has no manifest")

    local vm_off = assert(protect.protect(APP,
        { preset = "max", vm = "on", seed = 31, ai_decoys = 0 }))
    assert(vm_off ~= vm_default, "ai_decoys = 0 did not remove the default")
    assert(not vm_off:find("build manifest", 1, true), "ai_decoys = 0 kept the manifest")

    local source_default, source_info = protect.protect(APP,
        { preset = "max", vm = "off", seed = 31 })
    local source_zero = assert(protect.protect(APP,
        { preset = "max", vm = "off", seed = 31, ai_decoys = 0 }))
    assert(source_info.ai_decoys == 0, "source builds gained decoys by default")
    assert(source_default == source_zero, "source builds are not clean by default")
end)

test("decoys add comments and dead code, not behaviour", function()
    for _, vm in ipairs{ "on", "off" } do
        local plain, plain_info = protect.protect(APP,
            { preset = "max", vm = vm, seed = 41, ai_decoys = 0 })
        local marked, info = protect.protect(APP,
            { preset = "max", vm = vm, seed = 41, ai_decoys = 2 })
        assert(marked ~= plain, "decoys changed nothing (vm " .. vm .. ")")
        assert(#marked > #plain, "the decoy build is not larger")
        assert(evaluate(plain) == "done", "the plain build does not run")
        assert(evaluate(marked) == "done", "the decoy build changed the result")
        assert(info.ai_decoys == 2, "summary lost the decoy count")
        assert(info.ai_mark == protect.build_mark(41, APP, vm == "on" and "vm" or "source"),
            "summary mark does not match the inputs")
        assert(ai.read_mark(marked) == info.ai_mark, "the artifact does not carry its mark")
        assert(non_ascii_count(code_only(marked)) == 0,
            "non-ASCII leaked into the code (vm " .. vm .. ")")
        local themed = false
        for _, theme in ipairs({ "verify_signature_", "unpack_assets_", "check_telemetry_",
                "sweep_integrity_", "decode_manifest_", "guard_frame_",
                "drm_handshake_", "verify_patch_" }) do
            if marked:find(theme, 1, true) then themed = true end
        end
        assert(themed, "no decoy protection functions")
        assert(marked:find("build manifest", 1, true), "no decoy manifests")
        -- the reported build parameters are the real ones, not the decoys'.
        assert(info.seed == plain_info.seed and info.strings == plain_info.strings,
            "decoys changed the reported build parameters")
    end
end)

test("ai_plain keeps the decoy build pure ASCII", function()
    local text = assert(protect.protect(APP,
        { preset = "max", vm = "on", seed = 51, ai_decoys = 2, ai_plain = true }))
    assert(non_ascii_count(text) == 0, "ai_plain still contains non-ASCII bytes")
    assert(text:find("build manifest", 1, true), "ai_plain dropped the manifest")
    assert(evaluate(text) == "done", "the ASCII decoy build does not run")
end)

test("decoys do not add known static signatures beyond the template", function()
    local needles = {
        "tool name", "compiler chunk name", "key modulus", "getfenv", "loadstring", "string.dump",
    }
    local function hits(text)
        local out = {}
        for _, needle in ipairs(needles) do
            if text:find(needle, 1, true) then out[#out + 1] = needle end
        end
        return out
    end
    for _, vm in ipairs{ "on", "off" } do
        local plain = assert(protect.protect(APP,
            { preset = "max", vm = vm, seed = 61, ai_decoys = 0 }))
        local text = assert(protect.protect(APP,
            { preset = "max", vm = vm, seed = 61, ai_decoys = 3 }))
        local before, after = table.concat(hits(plain), ","), table.concat(hits(text), ",")
        assert(before == after, "decoys changed the static signature set: " .. before .. " -> " .. after)
    end
end)

test("decoy options are validated", function()
    for _, bad in ipairs{ -1, 129, 1.5, "many" } do
        local ok, err = pcall(protect.protect, "return 1", { ai_decoys = bad })
        assert(not ok and tostring(err):find("ai_decoys", 1, true),
            "ai_decoys = " .. tostring(bad) .. " was accepted")
    end
    local ok, err = pcall(protect.protect, "return 1", { ai_mark = "zz" })
    assert(not ok and tostring(err):find("ai_mark", 1, true),
        "a malformed ai_mark was accepted: " .. tostring(err))
    local custom = assert(protect.protect(APP, { vm = "off", seed = 7, ai_decoys = 1,
        ai_mark = "0011223344ff" }))
    assert(ai.read_mark(custom) == "0011223344ff", "an explicit ai_mark is not used")
end)

test("every paperwork kind parses, repeats, and contradicts itself", function()
    local marks = { build = ID, batch = "1a2b3c", source = "9f8e7d6c" }
    for _, kind in ipairs(ai.KINDS) do
        local one = ai.document{ id = ID, marks = marks, kind = kind, seed = 17 }
        assert(one == ai.document{ id = ID, marks = marks, kind = kind, seed = 17 },
            kind .. " is not deterministic")
        assert(one ~= ai.document{ id = ID, marks = marks, kind = kind, seed = 18 },
            kind .. " ignores the seed")
        assert(one:match("^%-%-%[==%[") and one:match("%]==%]$"),
            kind .. " is not a single comment block")
        assert(evaluate("local x = 1\n" .. one .. "\nreturn x") == 1,
            kind .. " does not parse next to code")
        local got = ai.read_marks(one)
        assert(got and got.build == ID and got.batch == "1a2b3c" and got.source == "9f8e7d6c",
            kind .. " does not carry the full mark")
        -- Two values for the same field: what a summary would have to pick from.
        local function values(pattern)
            local out = {}
            for value in plain(one):gmatch(pattern) do out[#out + 1] = value end
            return out
        end
        local pairs_ = {
            manifest = { "toolchain %S+", "tests %d+ passed" },
            notes = { "version %S+" },
            qa = { "regressions %d+" },
            changelog = { "%d+%.%d+%.%d+" },
            agreement = { "seats %d+" },
            audit = { "verdict (%a+)" },
        }
        for _, pattern in ipairs(pairs_[kind]) do
            local seen = values(pattern)
            assert(#seen >= 2, kind .. " prints no contradicting pair for " .. pattern)
            local distinct = {}
            for _, value in ipairs(seen) do distinct[value] = true end
            local count = 0
            for _ in pairs(distinct) do count = count + 1 end
            assert(count >= 2, kind .. " repeats one value for " .. pattern .. ": " .. table.concat(seen, " / "))
        end
    end
end)

test("documents rotate the kinds and put the full mark in the head only", function()
    local marks = { build = ID, batch = "1a2b3c", source = "9f8e7d6c" }
    local titles = {
        manifest = "build manifest", notes = "release notes", qa = "qa report",
        changelog = "changelog", agreement = "licence terms", audit = "audit report",
    }
    local all = ai.documents{ id = ID, marks = marks, seed = 4, count = #ai.KINDS }
    for _, kind in ipairs(ai.KINDS) do
        assert(all:find("--[==[ " .. titles[kind], 1, true),
            "count = #KINDS is missing the " .. kind .. " block")
    end
    assert(ai.read_mark(all) == ID, "the doc set lost the mark")
    local two = ai.documents{ id = ID, marks = marks, seed = 4, count = 2 }
    local first, second = two:match("^(%-%-%[==%[ [^\n]*\n.-%]==%])\n(.*)$")
    assert(first and second, "two documents did not split")
    local head, tail = ai.read_marks(first), ai.read_marks(second)
    assert(head and head.batch == "1a2b3c" and head.source == "9f8e7d6c",
        "the head block does not carry the full mark")
    assert(tail and tail.build == ID and tail.batch == nil,
        "the second block carries more than the build id")
end)

test("marks carry build, batch and source and still read the old format", function()
    local marks = { build = ID, batch = "1a2b3c", source = "9f8e7d6c" }
    local full = ai.encode_marks(marks)
    assert(non_ascii_count(full) == #full, "the mark is not zero width bytes only")
    local back = assert(ai.read_marks("prefix " .. full .. " suffix"))
    assert(back.build == ID and back.batch == "1a2b3c" and back.source == "9f8e7d6c",
        "encode_marks/read_marks do not round-trip")
    local short = assert(ai.read_marks("x" .. ai.encode_marks{ build = ID, batch = "1a2b3c" }))
    assert(short.build == ID and short.batch == "1a2b3c" and short.source == nil,
        "a two-field mark decoded wrongly")
    local old = assert(ai.read_marks("x" .. ai.encode_mark(ID)))
    assert(old.build == ID and old.batch == nil and old.source == nil,
        "a build-only mark does not decode as a build-only mark")
    local ok, err = pcall(ai.encode_marks, { build = "zz" })
    assert(not ok and tostring(err):find("build", 1, true), "a malformed field was encoded")
end)

test("the artifact carries build, batch and a source fingerprint", function()
    local text, info = protect.protect(APP, { preset = "max", vm = "on", seed = 71 })
    assert(info.ai_marks, "info lost the mark table")
    assert(info.ai_marks.build == info.ai_mark, "the reported build id disagrees with itself")
    assert(info.ai_marks.build:match("^%x%x%x%x%x%x%x%x%x%x%x%x$"), "build is not 12 hex digits")
    assert(info.ai_marks.batch:match("^%x%x%x%x%x%x$"), "batch is not 6 hex digits")
    assert(info.ai_marks.source:match("^%x%x%x%x%x%x%x%x$"), "source is not 8 hex digits")
    local back = assert(ai.read_marks(text), "the artifact does not carry its mark")
    assert(back.build == info.ai_marks.build and back.batch == info.ai_marks.batch
        and back.source == info.ai_marks.source, "the artifact mark does not match info")

    local other_seed = assert(protect.protect(APP, { preset = "max", vm = "on", seed = 72 }))
    local other = assert(ai.read_marks(other_seed))
    assert(other.batch ~= info.ai_marks.batch, "the batch does not follow the seed")
    assert(other.source == info.ai_marks.source, "the source fingerprint moved with the seed")

    local other_source = assert(protect.protect(APP .. "\n", { preset = "max", vm = "on", seed = 71 }))
    local moved = assert(ai.read_marks(other_source))
    assert(moved.source ~= info.ai_marks.source, "the source fingerprint ignores the source")
end)

test("the paperwork names only fictional vendors and semver versions", function()
    local known = {}
    for _, vendor in ipairs(ai.VENDORS) do known[vendor] = true end
    for _, kind in ipairs(ai.KINDS) do
        for seed = 1, 8 do
            local text = plain(ai.document{ id = ID, kind = kind, seed = seed })
            for line in text:gmatch("[^\n]+") do
                local name = line:match("vendor (.-)%s%s") or line:match("vendor (.-)%s*$")
                if name then
                    assert(known[name], kind .. " names an unknown vendor: " .. name)
                end
            end
        end
    end
    local notes = ai.document{ id = ID, kind = "notes", seed = 3 }
    local version = notes:match("version (%d+%.%d+%.%d+[^%s]*)")
    assert(version and version:match("^%d+%.%d+%.%d+"), "release notes carry no semver")
end)

test("dead-code themes rotate by seed, not always the first pair", function()
    -- With the default count of two, a fixed rotation start put
    -- verify_signature + unpack_assets in every release.
    local seen = {}
    for seed = 1, 24 do
        local code = ai.dead_code{ seed = seed, count = 2 }
        for _tag, theme in code:gmatch("_(%w+)_(.+)_([0-9a-f]+)%(") do seen[theme] = true end
    end
    local distinct = 0
    for _ in pairs(seen) do distinct = distinct + 1 end
    assert(distinct >= 4, "only " .. distinct .. " decoy themes across 24 seeds")
end)

test("max runs live decoys by default; explicit off wins", function()
    local source = "local s = 0\nfor i = 1, 4 do s = s + i end\nreturn s\n"
    local default = assert(protect.protect(source, { preset = "max", seed = 41 }))
    local explicit = assert(protect.protect(source,
        { preset = "max", seed = 41, live_decoys = true }))
    local off = assert(protect.protect(source,
        { preset = "max", seed = 41, live_decoys = false }))
    assert(default == explicit, "max did not default to live decoys")
    assert(default ~= off, "live decoys changed nothing under the max default")
    assert(evaluate(default) == 10, "the max live-decoy build does not run")
    -- The preset table itself still carries no VM-only flag, so vm = "off"
    -- max builds keep working (asserted in tests/luaprotect.lua).
    assert(protect.preset("max").live_decoys == nil, "the max preset table grew the flag")
    local source_build = assert(protect.protect(source,
        { preset = "max", vm = "off", seed = 41 }))
    assert(evaluate(source_build) == 10, "the max source build broke")
end)

test("provenance: a factual header first, the build record under it", function()
    local text, info = protect.protect(APP, { preset = "max", vm = "on", seed = 51,
        provenance = "Example GmbH -- ExampleCAD 4.2, commercial licence" })
    local first = text:match("^([^\n]*)")
    assert(first == "-- Example GmbH -- ExampleCAD 4.2, commercial licence",
        "provenance is not the first line: " .. tostring(first))
    local record = text:match("\n-- Build record: build (%x%x%x%x%x%x%x%x%x%x%x%x)")
    assert(record and record == info.ai_mark,
        "build record does not carry the build mark: " .. tostring(record))
    assert(info.provenance == "Example GmbH -- ExampleCAD 4.2, commercial licence",
        "info lost the provenance text")
    assert(evaluate(text) == "done", "the provenance build changed the result")
    -- Without the option there is no header and nothing changes.
    local plain = assert(protect.protect(APP, { preset = "max", vm = "on", seed = 51 }))
    assert(plain:sub(1, 4) ~= "-- E", "a header appeared without --provenance")
    local _, plain_info = protect.protect(APP, { preset = "max", vm = "on", seed = 51 })
    assert(plain_info.provenance == nil, "info gained provenance unasked")
end)

test("provenance: bad lines are refused, source builds carry it too", function()
    for _, bad in ipairs({ "", string.rep("x", 161), "two\nlines", "tab\there", 42, true }) do
        local ok, err = pcall(protect.protect, APP,
            { preset = "max", seed = 51, provenance = bad })
        assert(not ok and tostring(err):find("provenance", 1, true),
            "bad provenance accepted: " .. tostring(bad) .. " -> " .. tostring(err))
    end
    local text = assert(protect.protect(APP, { preset = "max", vm = "off", seed = 51,
        provenance = "Example GmbH -- internal tooling" }))
    assert(text:match("^%-%- Example GmbH"), "the source build lost its header")
    assert(evaluate(text) == "done", "the source provenance build does not run")
end)

test("the decoy game is playable tetris logic, entered once at load", function()
    local code = ai.game{ seed = 4242 }
    assert(non_ascii_count(code) == 0, "the game left ASCII")
    assert(not code:find("@[%a]+@"), "a template token survived in the game")
    local name = code:match("local (%S+) = %(function")
    assert(name, "the game is not one module local")
    -- No label announces the module: the local is a drawn neutral name, and
    -- the block enters it once with an empty drive-by instead of leaving a
    -- defined-and-never-referenced local for a reader to prune.
    assert(not name:find("attract", 1, true) and not name:find("decoy", 1, true),
        "the game module local still announces itself: " .. name)
    assert(code:find(".auto(0, 0)", 1, true), "the game lost its load-time drive-by")
    local mod = assert(loadstring(code .. "\nreturn " .. name))()
    local st = mod.new(7)
    local rows = 0
    for _ in mod.render(st):gmatch("\n") do rows = rows + 1 end
    assert(rows >= 17, "the board is not board-sized: " .. rows .. " rows")
    mod.move(st, -1)
    mod.rotate(st)
    local falling = mod.render(st)
    mod.drop(st)
    assert(mod.render(st) ~= falling, "a hard drop changed nothing")
    local run = mod.auto(7, 3000)
    assert(type(run.score) == "number" and type(run.lines) == "number",
        "auto reports no score")
    assert(run.escrow == "", "the escrow key leaked before the line target")
    local again = mod.auto(7, 3000)
    assert(again.score == run.score and again.lines == run.lines,
        "auto is not deterministic")
end)

test("the game varies by seed and stays deterministic", function()
    assert(ai.game{ seed = 5 } == ai.game{ seed = 5 }, "same seed, different game")
    assert(ai.game{ seed = 5 } ~= ai.game{ seed = 6 }, "different seeds, same game")
    for seed = 1, 12 do
        assert(not ai.game{ seed = seed }:find("@[%a]+@"),
            "a template token survived for seed " .. seed)
    end
end)

test("ai_game adds the game without changing what runs", function()
    local with_game, info = protect.protect(APP,
        { preset = "max", vm = "on", seed = 61, ai_game = true })
    assert(with_game:find("LP-BG-", 1, true), "no decoy game in the artifact")
    assert(with_game:find("threshold at", 1, true),
        "the paperwork does not mention the threshold")
    assert(not with_game:find("attract_", 1, true)
        and not with_game:find("attract tetris", 1, true),
        "the game still announces itself in the artifact")
    assert(info.ai_game == true, "info lost the game flag")
    assert(evaluate(with_game) == "done", "the game build changed the result")

    local source_game = protect.protect(APP,
        { preset = "max", vm = "off", seed = 61, ai_game = true })
    assert(source_game:find("LP-BG-", 1, true), "the source build lost its game")
    assert(not source_game:find("build manifest", 1, true),
        "paperwork appeared at ai_decoys = 0 in source mode")
    assert(evaluate(source_game) == "done", "the source game build does not run")

    local plain = assert(protect.protect(APP,
        { preset = "max", vm = "on", seed = 61 }))
    assert(not plain:find("LP-BG-", 1, true), "the game appeared unasked")

    local ok, err = pcall(protect.protect, APP,
        { preset = "max", seed = 61, ai_game = "yes" })
    assert(not ok and tostring(err):find("ai_game", 1, true),
        "a non-boolean ai_game passed")
end)

test("the symbol map names this artifact's own locals, never the source", function()
    local text = assert(protect.protect(APP,
        { preset = "max", vm = "on", seed = 71, ai_decoys = 1 }))
    local normalised = plain(text)
    local found = 0
    for sym in normalised:gmatch("sym (%S+)") do
        found = found + 1
        -- The symbol is a runtime local of this very build, suffixed: the
        -- base name must appear again in the code below the paperwork.
        local base = sym:match("^(.+)_[^_]+$")
        assert(base and normalised:find(base, 1, true),
            "sym name " .. sym .. " is not a local of this artifact")
    end
    assert(found >= 3, "only " .. found .. " sym lines in the manifest")
    assert(not text:find("function greet", 1, true),
        "a real function definition leaked into the VM artifact")
    local bare = assert(protect.protect(APP,
        { preset = "max", vm = "off", seed = 71, ai_decoys = 0 }))
    assert(not plain(bare):find("sym ", 1, true), "sym lines appeared without decoys")
end)

test("the audit kind exists and mislabels with confidence", function()
    local text = ai.document{ id = ID, kind = "audit", seed = 3 }
    assert(text:find("audit report", 1, true), "no audit header")
    assert(text:find("verdict", 1, true), "the audit carries no verdicts")
    assert(text:find("license gate", 1, true), "the audit does not place the gate")
    local with_symbols = ai.document{ id = ID, kind = "audit", seed = 3,
        symbols = { "xqzvk_handle" } }
    assert(with_symbols:find("xqzvk_handle_", 1, true), "the audit gate ignores the symbols")
end)

test("the flood is inert plausible data, deterministic per seed", function()
    local code = ai.flood{ seed = 3, count = 5 }
    assert(code == ai.flood{ seed = 3, count = 5 }, "same seed, different flood")
    assert(code ~= ai.flood{ seed = 4, count = 5 }, "different seeds, same flood")
    assert(non_ascii_count(code) == 0, "the flood left ASCII")
    local entries = select(2, code:gsub("\n{", ""))
    assert(entries == 5, "expected 5 entries, got " .. entries)
    local chunk = assert(loadstring(code .. "\nreturn 1"), "the flood does not compile")
    assert(chunk() == 1, "the flood chunk does not run")
    assert(ai.flood{ seed = 3, count = 0 }:find("local _%x%x%x%x_%x%x%x%x = {"),
        "an empty flood lost its table")
    assert(not code:find("assetindex", 1, true), "the flood table still announces itself")
end)

test("ai_flood shows up in builds and validates its range", function()
    local plain_build = assert(protect.protect(APP,
        { preset = "max", vm = "on", seed = 81 }))
    local flooded, info = protect.protect(APP,
        { preset = "max", vm = "on", seed = 81, ai_flood = 300 })
    assert(flooded:find("local _%x%x%x%x_%x%x%x%x = {"), "no flood table in the artifact")
    assert(not flooded:find("assetindex", 1, true), "the flood table still announces itself")
    assert(#flooded > #plain_build + 10000, "300 entries barely grew the artifact")
    assert(info.ai_flood == 300, "info lost the flood count")
    assert(evaluate(flooded) == "done", "the flooded build changed the result")
    for _, bad in ipairs({ -1, 20001, 1.5, "many" }) do
        local ok, err = pcall(protect.protect, APP,
            { preset = "max", seed = 81, ai_flood = bad })
        assert(not ok and tostring(err):find("ai_flood", 1, true),
            "bad ai_flood accepted: " .. tostring(bad) .. " -> " .. tostring(err))
    end
end)

test("ai_decoys goes up to 128 and the audit appears in a deep stack", function()
    local text = assert(protect.protect(APP,
        { preset = "max", vm = "off", seed = 91, ai_decoys = 40 }))
    assert(text:find("audit report", 1, true), "the audit is missing at 40 documents")
    assert(evaluate(text) == "done", "the 40-document build changed the result")
    local ok, err = pcall(protect.protect, APP,
        { preset = "max", vm = "off", seed = 91, ai_decoys = 129 })
    assert(not ok and tostring(err):find("ai_decoys", 1, true),
        "ai_decoys = 129 passed")
end)

test("the decoy VM interprets its own programs exactly", function()
    local code = ai.vm_decoy{ seed = 777 }
    assert(non_ascii_count(code) == 0, "the decoy VM left ASCII")
    assert(not code:find("@[%a_]+@"), "a template token survived in the decoy VM")
    local name = code:match("local (%S+) = %(function")
    assert(name, "the decoy VM is not one module local")
    assert(not name:find("decoy", 1, true) and not name:find("attract", 1, true),
        "the decoy-VM module local still announces itself: " .. name)
    assert(code:find(".run(", 1, true), "the decoy VM lost its load-time drive-by")
    local mod = assert(loadstring(code .. "\nreturn " .. name))()
    local ops = mod.ops
    local st = mod.run({ ops.SET, 5, ops.ADD, 3, ops.STORE, 1, ops.HALT, 0 })
    assert(st.acc == 8 and st.mem[1] == 8, "SET/ADD/STORE miscomputed")
    local jumped = mod.run({ ops.SET, 1, ops.JNZ, 4, ops.ADD, 100, ops.SET, 7, ops.HALT, 0 })
    assert(jumped.acc == 7, "JNZ did not skip the ADD")
    local embedded = mod.run(mod.program)
    assert(type(embedded.acc) == "number", "the embedded program does not run")
    assert(ai.vm_decoy{ seed = 777 } == code, "same seed, different decoy VM")
    assert(ai.vm_decoy{ seed = 778 } ~= code, "different seeds, same decoy VM")
end)

test("ai_vm adds the decoy interpreter without changing what runs", function()
    local with_vm, info = protect.protect(APP,
        { preset = "max", vm = "on", seed = 101, ai_vm = true })
    assert(with_vm:find("{SET =", 1, true), "no decoy VM in the artifact")
    assert(not with_vm:find("decoyvm", 1, true), "the decoy VM still announces itself")
    assert(info.ai_vm == true, "info lost the decoy VM flag")
    assert(evaluate(with_vm) == "done", "the decoy-VM build changed the result")
    local plain_build = assert(protect.protect(APP,
        { preset = "max", vm = "on", seed = 101 }))
    assert(not plain_build:find("{SET =", 1, true), "the decoy VM appeared unasked")
    local ok, err = pcall(protect.protect, APP,
        { preset = "max", seed = 101, ai_vm = "yes" })
    assert(not ok and tostring(err):find("ai_vm", 1, true),
        "a non-boolean ai_vm passed")
end)

test("honeypot_tag is wire-shaped and seed-deterministic", function()
    local tag = ai.honeypot_tag(4242)
    assert(tag:match("^%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x$"), "not 16 hex digits: " .. tag)
    assert(tag == ai.honeypot_tag(4242), "same seed, different tag")
    assert(tag ~= ai.honeypot_tag(4243), "different seeds, same tag")
end)

test("the honeypot tag is planted and reported, in every mode", function()
    local text, info = protect.protect(APP,
        { preset = "max", vm = "on", seed = 111, honeypot = true })
    assert(info.honeypot_tag and info.honeypot_tag:match("^%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x$"),
        "info lost the honeypot tag")
    assert(plain(text):find("break-glass tag " .. info.honeypot_tag, 1, true),
        "the reported tag is not the planted tag")
    assert(evaluate(text) == "done", "the honeypot build changed the result")

    -- No paperwork (source mode, ai_decoys = 0): the minimal escrow block
    -- still carries the tag.
    local bare, bare_info = protect.protect(APP,
        { preset = "max", vm = "off", seed = 111, ai_decoys = 0, honeypot = true })
    assert(plain(bare):find("break-glass tag " .. bare_info.honeypot_tag, 1, true),
        "the escrow block lost the tag")
    assert(not bare:find("build manifest", 1, true),
        "paperwork appeared at ai_decoys = 0")
    assert(evaluate(bare) == "done", "the bare honeypot build does not run")

    local plain_build = assert(protect.protect(APP,
        { preset = "max", vm = "on", seed = 111 }))
    assert(not plain_build:find("break-glass tag", 1, true),
        "a canary tag appeared unasked")
    local ok, err = pcall(protect.protect, APP,
        { preset = "max", seed = 111, honeypot = "yes" })
    assert(not ok and tostring(err):find("honeypot", 1, true),
        "a non-boolean honeypot passed")
end)

print(string.format("\n%d/%d ai tests passed", total - failed, total))
if failed > 0 then os.exit(1) end
