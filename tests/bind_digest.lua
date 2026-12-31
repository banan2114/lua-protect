-- Tests for --bind-digest (opt-in, off by default): the build fingerprints
-- its runtime slices' compiled functions and refuses to run when the
-- host's string.dump does not match (foreign bytecode format, damaged
-- dump, or a tampered dump hook). The fingerprint is djb2 over the dump's
-- byte histogram keyed by runtime_digest_key, which is stable across
-- processes of one host (unlike raw dump bytes, whose constant/local
-- tables come out in a per-process order on LuaJIT).
--
-- What is asserted:
--   * honest end-to-end VM builds with --bind-digest run and produce the
--     right value (seeds 7 and 11), with and without --bind-strings;
--   * the P2a (dump errors) and P2b (constant dump) classes refuse with
--     the "damaged payload" poison, not a crash and not a silent wrong
--     answer — on the hidden runtime the reader sees the frame text
--     byte-flipped, so the VM faults on the magic;
--   * two builds of the same source with the same seed are byte-identical
--     (the digest table rides the normal seeded draw);
--   * full pipeline (protect.protect): balanced and max (second with
--     anti_debug off, so the digest path is what refuses, not the
--     pre-existing anti-debug dump guard) run and print the expected
--     line;
--   * the loud refusals: lua52/lua53/luau/cfxlua dialects, vm = off /
--     selective / except, hide_runtime = false, native_loader /
--     native_runtime / online_payload, payload_stages > 1 — each names
--     bind_digest instead of silently producing a half-checked build.
local vm = require("tools.luavm")
local protect = require("tools.luaprotect")
local total, failed = 0, 0

local function test(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

local E2E = [[
local function greet(name) return "hello " .. name end
local values = {}
for i = 1, 8 do values[i] = (i * 7) % 13 end
local t = {concat = table.concat}
return greet("world") .. "|" .. t.concat(values, ",") .. "|" .. #"pool-probe-content-7432"
]]
local EXPECT = "hello world|7,1,8,2,9,3,10,4|23"

local function build(opts)
    opts = opts or {}
    opts.seed = opts.seed or 7
    local program = vm.compile(E2E)
    return vm.emit(program, "bind-digest.lua", opts)
end

for _, seed in ipairs({ 7, 11 }) do
    test(("end-to-end --bind-digest, seed %d"):format(seed), function()
        local chunk = assert(loadstring(build({ bind_digest = true, seed = seed })))
        assert(chunk() == EXPECT, "unexpected result")
    end)
end

test("end-to-end --bind-digest + --bind-strings, seed 7", function()
    local chunk = assert(loadstring(build({ bind_digest = true, bind_strings = true, seed = 7 })))
    assert(chunk() == EXPECT, "unexpected result")
end)

test("flag-off build is byte-identical to a build without the option", function()
    local a = build({ bind_digest = false, seed = 7 })
    local b = build({ seed = 7 })
    assert(a == b, "bind_digest=false changed the output")
end)

test("same seed, two --bind-digest builds are byte-identical", function()
    local a = build({ bind_digest = true, seed = 7 })
    local b = build({ bind_digest = true, seed = 7 })
    assert(a == b, "--bind-digest builds differ for the same seed")
end)

-- P2a/P2b: stub the host dump and watch the artifact refuse. Both must
-- reach the poisoned frame text, not a Lua error about a table or index.
local function run_with_dump(artifact, dump)
    local saved = string.dump
    string.dump = dump
    local chunk = assert(loadstring(artifact))
    local ok, err = pcall(chunk)
    string.dump = saved
    return ok, err
end

test("P2a: string.dump errors -> damaged payload", function()
    local artifact = build({ bind_digest = true, seed = 7 })
    local ok, err = run_with_dump(artifact, function() return nil, "no dump" end)
    assert(not ok and tostring(err):find("damaged payload", 1, true) ~= nil,
        "expected 'damaged payload', got: " .. tostring(err))
end)

test("P2b: string.dump returns a constant -> damaged payload", function()
    local artifact = build({ bind_digest = true, seed = 7 })
    local ok, err = run_with_dump(artifact, function() return "not a real dump" end)
    assert(not ok and tostring(err):find("damaged payload", 1, true) ~= nil,
        "expected 'damaged payload', got: " .. tostring(err))
end)

test("P2a/P2b on max preset (anti_debug off) -> damaged payload", function()
    local src = "local values = {}\nfor i = 1, 8 do values[i] = (i * 7) % 13 end\n"
        .. "local t = {concat = table.concat}\n"
        .. 'return t.concat(values, ",")\n'
    for _, dump in ipairs({ function() return nil, "no dump" end,
                             function() return "not a real dump" end }) do
        local artifact = protect.protect(src, {
            preset = "max", seed = 7, bind_digest = true,
            anti_debug = false, anti_emulator = false,
            name = "p2-max.lua",
        })
        local saved = string.dump
        string.dump = dump
        local chunk = assert(loadstring(artifact))
        local ok, err = pcall(chunk)
        string.dump = saved
        assert(not ok and tostring(err):find("damaged payload", 1, true) ~= nil,
            "expected 'damaged payload', got: " .. tostring(err))
    end
end)

-- Full pipeline: the artifact prints "sum\t55", both presets, and the max
-- build still honest-runs with the default anti_debug path off.
local PIPELINE_SRC = [[
local s = 0
for i = 1, 10 do s = s + i end
print("sum", s)
]]
local function pipeline_run(preset, extra)
    local opts = { preset = preset, seed = 7, bind_digest = true,
                   anti_debug = false, anti_emulator = false, name = "pipe.lua" }
    for k, v in pairs(extra or {}) do opts[k] = v end
    local artifact = protect.protect(PIPELINE_SRC, opts)
    local printed = {}
    local saved = print
    _G.print = function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[#parts + 1] = tostring(select(i, ...)) end
        printed[#printed + 1] = table.concat(parts, "\t")
    end
    local chunk = assert(loadstring(artifact))
    local ok, err = pcall(chunk)
    _G.print = saved
    return ok, err, printed
end

test("full pipeline balanced, honest run prints the answer", function()
    local ok, err, printed = pipeline_run("balanced")
    assert(ok, "artifact failed: " .. tostring(err))
    assert(printed[1] == "sum\t55", "unexpected output: " .. tostring(printed[1]))
end)

test("full pipeline max, honest run prints the answer", function()
    local ok, err, printed = pipeline_run("max")
    assert(ok, "artifact failed: " .. tostring(err))
    assert(printed[1] == "sum\t55", "unexpected output: " .. tostring(printed[1]))
end)

-- The loud refusals: every one of these used to be a silent no-op or a
-- half-checked build; now each names bind_digest (or its dialect) loudly.
local function expect_error(name, source, opts, needle)
    test(name, function()
        local ok, err = pcall(protect.protect, source, opts)
        assert(not ok, "build unexpectedly succeeded")
        err = tostring(err)
        assert(err:find(needle or "bind_digest", 1, true),
            "error does not mention bind_digest: " .. err)
    end)
end

for _, dialect in ipairs({ "lua52", "lua53", "luau", "cfxlua" }) do
    expect_error("dialect " .. dialect .. " is refused",
        "print(1)", { preset = "balanced", seed = 7, dialect = dialect, bind_digest = true })
end
expect_error("hide_runtime = false is refused",
    "print(1)", { preset = "balanced", seed = 7, hide_runtime = false, bind_digest = true })
expect_error("vm = off is refused",
    "print(1)", { preset = "balanced", seed = 7, vm = "off", bind_digest = true })
expect_error("vm = selective is refused",
    "print(1)", { preset = "balanced", seed = 7, vm = "selective", bind_digest = true })
expect_error("vm = except is refused",
    "print(1)", { preset = "balanced", seed = 7, vm = "except", bind_digest = true })
expect_error("native_loader is refused",
    "print(1)", { preset = "balanced", seed = 7, bind_digest = true,
                  native_loader = true, native_lib = "native/libox.so" })
expect_error("native_runtime is refused",
    "print(1)", { preset = "balanced", seed = 7, bind_digest = true,
                  native_runtime = true, native_lib = "native/libox.so" })
expect_error("online_payload is refused",
    "print(1)", { preset = "balanced", seed = 7, bind_digest = true,
                  online_payload = true, native_lib = "native/libox.so",
                  activate_url = "https://example.com/pkg.lua" })
expect_error("payload_stages > 1 is refused",
    "print(1)", { preset = "balanced", seed = 7, bind_digest = true, payload_stages = 2 })

-- The max preset's default (the "max carries every protection that applies"
-- rule). These pins fail if the default flips back off, and the second one
-- fails if it starts turning inapplicable builds into refusals.
local FLIP_SRC = [[
local s = 0
for i = 1, 10 do s = s + i end
print("sum", s)
]]

test("max preset defaults --bind-digest on (same bytes as the explicit flag)", function()
    local function build_max(extra)
        local opts = { preset = "max", seed = 7, name = "flip.lua" }
        for k, v in pairs(extra or {}) do opts[k] = v end
        return protect.protect(FLIP_SRC, opts)
    end
    local def, on, off = build_max(nil), build_max({ bind_digest = true }), build_max({ bind_digest = false })
    assert(def == on, "the max default is not the explicit flag's build")
    assert(def ~= off, "the max default did not turn --bind-digest on")
end)

test("max default refuses a broken host dump like the explicit flag", function()
    -- anti_debug off so the digest is what refuses, not the pre-existing
    -- dump guard (the same split the P2a/P2b max test above uses).
    local artifact = protect.protect(FLIP_SRC, { preset = "max", seed = 7,
        anti_debug = false, anti_emulator = false, name = "flip2.lua" })
    local ok, err = run_with_dump(artifact, function() return "not a real dump" end)
    assert(not ok and tostring(err):find("damaged payload", 1, true) ~= nil,
        "the defaulted digest did not poison the frame path: " .. tostring(err))
end)

test("max default stays silent where the flag cannot apply", function()
    for _, cell in ipairs({
        { "dialect lua52", { dialect = "lua52" } },
        { "vm off", { vm = "off" } },
        { "vm selective", { vm = "selective" }, "-- luaprotect: vm\n" },
        { "hide_runtime false", { hide_runtime = false } },
        { "payload_stages 2", { payload_stages = 2 } },
    }) do
        local opts = { preset = "max", seed = 7, name = "flip3.lua" }
        for k, v in pairs(cell[2]) do opts[k] = v end
        local off = { preset = "max", seed = 7, name = "flip3.lua", bind_digest = false }
        for k, v in pairs(cell[2]) do off[k] = v end
        local src = (cell[3] or "") .. "function f(a) return a * 7 end\nprint(f(6))\n"
        local ok, artifact = pcall(protect.protect, src, opts)
        assert(ok, "max + " .. cell[1] .. " now refuses: " .. tostring(artifact))
        assert(protect.protect(src, off) == artifact,
            "the default was not silent on " .. cell[1])
    end
end)

print(("%d passed, %d failed"):format(total - failed, failed))
if failed > 0 then os.exit(1) end
