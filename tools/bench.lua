-- Bench: same program in plain LuaJIT / fast / balanced / max, best-of-N by os.clock.
--   luajit tools/bench.lua [--runs N] [--only loop] [--native-num]
--        [--inline] [--unroll] [--mba] [--check|--update]
-- (--native-num builds a module per preset, hence a separate process.)
--
-- --check loads the committed baseline (tools/bench-baseline.lua, written by
--        --update), rebuilds every row it names, prints the measured-vs-baseline
--        table, and exits 1 on any miss. Artifact sizes are a hard budget
--        (deterministic at seed 7: measured may not exceed baseline at all);
--        times are a soft budget (best-of-5; the run gate is the VM-to-plain
--        ratio, +50%, absolute ms printed never gated; load +100%).
-- --update regenerates the baseline from this tree, for a change that moved the
--        numbers on purpose -- commit the result in the same PR and say why.
-- Either flag is an error together with --only/--inline/--unroll/--native-num,
-- which select benchmark rows; the gate row set is fixed.
local protect = require("tools.luaprotect")

local CASES = {
    {
        name = "loop",
        what = "numeric loop, 1e6 iterations",
        source = [[
local s = 0
for i = 1, 1000000 do s = s + i % 7 end
return s
]],
        expected = 2999998,
    },
    {
        name = "calls",
        what = "100,000 function calls",
        source = [[
local function add(a, b) return a + b end
local s = 0
for i = 1, 100000 do s = add(s, i) end
return s
]],
        expected = 5000050000,
    },
    {
        name = "mixed",
        what = "fib(21) and table",
        source = [[
local function fib(n) if n < 2 then return n end return fib(n - 1) + fib(n - 2) end
local t = {}
for i = 1, 200 do t[i] = fib(10) end
return fib(21) + #t
]],
    },
}

local runs = 3
local runs_explicit = false
local mode = "bench"
local only = nil
local numeric = false
local hide = false
local with_inline = false
local with_unroll = false
local with_mba = false
local i = 1
while i <= #arg do
    if arg[i] == "--runs" then runs = tonumber(arg[i + 1]) or runs; runs_explicit = true; i = i + 2
    elseif arg[i] == "--only" then only = arg[i + 1]; i = i + 2
    elseif arg[i] == "--native-num" then numeric = true; i = i + 1
    elseif arg[i] == "--native-num-hide" then numeric, hide = true, true; i = i + 1
    elseif arg[i] == "--inline" then with_inline = true; i = i + 1
    elseif arg[i] == "--unroll" then with_unroll = true; i = i + 1
    elseif arg[i] == "--mba" then with_mba = true; i = i + 1
    elseif arg[i] == "--check" then mode = "check"; i = i + 1
    elseif arg[i] == "--update" then mode = "update"; i = i + 1
    else
        io.stderr:write("usage: luajit tools/bench.lua [--runs N] [--only loop|calls|mixed]" ..
            " [--native-num|--native-num-hide] [--inline] [--unroll] [--mba] [--check|--update]\n")
        os.exit(2)
    end
end

local function best(fn)
    local winner = math.huge
    for _ = 1, runs do
        local t0 = os.clock()
        fn()
        local dt = os.clock() - t0
        if dt < winner then winner = dt end
    end
    return winner
end

local function build(source, preset)
    local started = os.clock()
    local text = protect.protect(source, { preset = preset, seed = 7, anti_debug = false })
    local took = os.clock() - started
    local chunk = assert(loadstring(text, "@bench-" .. preset))
    return chunk, took, #text
end

local function check(label, chunk, expected)
    local value = chunk()
    if expected ~= nil and value ~= expected then
        io.stderr:write(string.format("%s: wrong result %s (expected %s)\n",
            label, tostring(value), tostring(expected)))
        os.exit(1)
    end
    return value
end

-- --native-num needs the module rebuilt per preset, and a process can only hold
-- one version of it, so the timed run happens in a child: the parent builds,
-- asks the module, then asks the child for the number.
local NUM_LIB = "native/libox.so"
local NUM_ARTIFACT = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-bench-num.lua"
local NUM_RUNNER = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-bench-num-run.lua"
local function write_num_runner()
    local text = [==[
-- Loads one artifact and times `runs` calls of it; prints "<best ms>\t<value>".
local path, count = arg[1], tonumber(arg[2])
local file = assert(io.open(path, "rb"))
local source = file:read("*a")
file:close()
local chunk = assert(loadstring(source, "@bench-num"))
local best, value = math.huge, nil
for _ = 1, count do
    local started = os.clock()
    value = chunk()
    local took = os.clock() - started
    if took < best then best = took end
end
print(string.format("%.1f\t%s", best * 1000, tostring(value)))
]==]
    local file = assert(io.open(NUM_RUNNER, "wb"))
    file:write(text)
    file:close()
end
local function run_num_child(path)
    local pipe = assert(io.popen("'" .. ((arg and arg[-1]) or "luajit") .. "' '" .. NUM_RUNNER ..
        "' '" .. path .. "' " .. runs .. " 2>&1"))
    local output = pipe:read("*a")
    pipe:close()
    local ms, value = output:match("^([%d%.]+)\t(.*)%s*$")
    if not ms then return nil, output end
    return tonumber(ms), value
end

-- ---------------------------------------------------------------------------
-- Bench baseline gate (phase 4c, item 15): tools/bench.lua --check
--
-- The benchmark above measures how the current tree behaves; the gate turns
-- that into a budget CI can enforce. Why this shape:
--   * wall times on shared runners are noise -- measured on a healthy tree,
--     `loop|max` swings +27%..+44% across best-of-5 processes (frequency
--     scaling), so an absolute-ms budget cried wolf within an hour of landing.
--     The throughput gate is therefore the VM-to-plain ratio (protected ms /
--     interpreted plain loop in the same process, jit.off), which is what
--     tools/perf.lua already relies on: a slow runner moves both sides.
--     Absolute ms are printed for reference but never fail;
--   * sizes are a hard budget with zero slack -- artifact bytes at seed 7 are
--     deterministic (the examples CI job rebuilds dist/ byte for byte), so a
--     bigger artifact is either a regression or a change that owes the repo a
--     freshly generated baseline in the same PR. Size is the real regression
--     signal; every time is soft on purpose (run ratio +50%, load +100%);
--   * wall times on shared runners are noise, so they are a soft budget:
--     best-of-5, fail only above a wide window -- the failure this exists
--     for is a doubling, not microseconds;
--   * the baseline is a Lua module, not JSON: the tools are LuaJIT-only, and a
--     JSON parser would be the repo's first. `require` reads it with no deps;
--   * times are measured for loop/calls on balanced/max, every case and config
--     gets its size (and load) checked -- 18 builds is seconds, timings are not.
-- The default benchmark path above is untouched; `make bench` prints exactly
-- what it printed before.

local GATE_SIZE_SLACK = 0
-- +50%, not +30%: measured run-to-run jitter of the ratio across best-of-5
-- processes on a healthy tree is -21%/+26% (calls rows consistently high),
-- so the suggested +30% window intermittently failed healthy runs. A +50%
-- window still fails loudly on a real (2x-class) throughput regression.
local GATE_TIME_TOLERANCE = 0.50
-- load_ms is informational below this floor: at a few microseconds os.clock()
-- resolution and timer noise dominate the measurement, so it can never fail,
-- only print (fast-preset artifacts are ~300 B; loadstring is in microseconds).
local GATE_LOAD_FLOOR_MS = 0.05
-- load_ms gets a far wider window than run times: measured best-of-5 loadstring
-- jitters by up to ~+45% on a healthy tree (frequency scaling on shared VMs),
-- so +30% would cry wolf; a doubling is a real regression (the artifact almost
-- never parses twice as slow at the same size) and is what this catches.
local GATE_LOAD_TOLERANCE = 1.00
if mode ~= "bench" and not runs_explicit then runs = 5 end

local GATE_CONFIGS = {
    { preset = "fast", label = "fast" },
    { preset = "balanced", label = "balanced", timed = true },
    { preset = "max", label = "max", timed = true },
    { preset = "balanced", label = "balanced+inline", inline = true },
    { preset = "balanced", label = "balanced+unroll", unroll = true },
    { preset = "max", label = "max+unroll", unroll = true },
}

local function gate_is_timed(case_name, cfg)
    return cfg.timed == true and (case_name == "loop" or case_name == "calls")
end

local function gate_baseline_path()
    local source = debug.getinfo(1, "S").source:sub(2)
    local dir = source:match("^(.*)[/\\][^/\\]*$") or "."
    return dir .. "/bench-baseline.lua"
end

local function gate_rows()
    local rows = {}
    for _, case in ipairs(CASES) do
        for _, cfg in ipairs(GATE_CONFIGS) do
            rows[#rows + 1] = { key = case.name .. "|" .. cfg.label, case = case, cfg = cfg }
        end
    end
    return rows
end

-- The plain yardstick for the ratio gate: the same source, loaded once, jit off
-- (an interpreted host loop, exactly how tools/perf.lua budgets the VM). Both
-- sides of the ratio run in the same process on the same machine, so a slow
-- runner moves both and the ratio does not.
local plain_ms_cache = {}
local function gate_plain_ms(case)
    local cached = plain_ms_cache[case.name]
    if cached then return cached end
    local chunk = assert(loadstring(case.source, "@bench-gate-plain-" .. case.name))
    check("bench-gate/plain/" .. case.name, chunk, case.expected)
    local has_jit, jit = pcall(require, "jit")
    if has_jit and type(jit) == "table" and jit.off then jit.off(chunk) end
    plain_ms_cache[case.name] = best(function() chunk() end) * 1000
    return plain_ms_cache[case.name]
end

local function gate_measure(item)
    local case, cfg = item.case, item.cfg
    local started = os.clock()
    local text = protect.protect(case.source, {
        preset = cfg.preset, seed = 7, anti_debug = false,
        inline = cfg.inline or nil, unroll = cfg.unroll or nil,
    })
    local build_ms = (os.clock() - started) * 1000
    local tag = "@bench-gate-" .. case.name .. "-" .. cfg.label
    local chunk = assert(loadstring(text, tag))
    check("bench-gate/" .. item.key, chunk, case.expected)
    -- load time: the one-time cost of compiling the artifact text, i.e. the
    -- part of "startup" that a build change can actually move.
    local load = math.huge
    for _ = 1, runs do
        local t0 = os.clock()
        assert(loadstring(text, tag .. "-load"))
        local dt = os.clock() - t0
        if dt < load then load = dt end
    end
    local row = { size = #text, load_ms = load * 1000, build_ms = build_ms }
    if gate_is_timed(case.name, cfg) then
        row.ms = best(function() chunk() end) * 1000
        row.ratio = row.ms / math.max(gate_plain_ms(case), 1e-9)
    end
    return row
end

local GATE_HEADER = [[
-- bench-baseline.lua -- committed baseline for the CI bench gate.
-- Generated by `luajit tools/bench.lua --update`; never hand-edit the numbers.
-- Budget rules (implemented in tools/bench.lua):
--   size:    HARD. Artifact bytes at seed 7 are deterministic, so the measured
--            size may not exceed the baseline at all (0 bytes of slack).
--   load_ms: SOFT above 0.05 ms. loadstring() of the artifact, best-of-5;
--            fail above +100% (measured load jitter on a healthy tree reaches
--            ~+45%, so +30% would cry wolf). Below the floor it is
--            informational only.
--   ratio:   SOFT. Run-time ratio of the artifact vs the same-process interpreted
--            plain loop (jit.off), best-of-5; fail above +50% (measured jitter
--            on a healthy tree is -21%/+26%, so +30% cried wolf). Machine speed
--            moves both sides, so the ratio does not drift with the runner.
--   ms:      informational only. Absolute run time, printed never gated.
-- Intentional movement: regenerate in the SAME PR as the change that moved the
-- numbers (`luajit tools/bench.lua --update`), and state before/after sizes
-- and the reason in the PR text. Never bump the baseline alone to make a red
-- gate green. Baseline is a Lua module because the tools are LuaJIT-only;
-- a JSON parser would be the repo's first.
return {
    version = 1,
    seed = 7,
    rows = {
]]

local function gate_write_baseline(path, measured)
    local out = { GATE_HEADER }
    for _, item in ipairs(measured) do
        local row = item.row
        local fields = string.format("size = %d, load_ms = %.3f", row.size, row.load_ms)
        if row.ms then fields = fields .. string.format(", ms = %.3f, ratio = %.4f", row.ms, row.ratio) end
        out[#out + 1] = string.format('        ["%s"] = { %s },\n', item.key, fields)
    end
    out[#out + 1] = "    },\n}\n"
    local file = assert(io.open(path, "wb"))
    file:write(table.concat(out))
    file:close()
end

local function gate_run()
    local path = gate_baseline_path()
    local specs = gate_rows()
    local measured = {}
    for _, item in ipairs(specs) do
        item.row = gate_measure(item)
        measured[#measured + 1] = item
    end
    if mode == "update" then
        gate_write_baseline(path, measured)
        print(string.format("bench-gate: wrote %s (%d rows)", path, #measured))
        return 0
    end

    local loader, load_err = loadfile(path)
    if loader == nil then
        io.stderr:write(string.format("bench-check: FAIL: baseline %s does not load (%s)\n", path, tostring(load_err)))
        return 1
    end
    local ok, baseline = pcall(loader)
    if not ok or type(baseline) ~= "table" or type(baseline.rows) ~= "table" then
        io.stderr:write(string.format("bench-check: FAIL: baseline %s does not return a table with .rows\n", path))
        return 1
    end

    print(string.format(
        "bench-check gate: seed 7, sizes hard (0 slack), times soft (+%.0f%%, best-of-%d)",
        GATE_TIME_TOLERANCE * 100, runs))
    local failures = {}
    local seen = {}
    for _, item in ipairs(measured) do
        local row, key = item.row, item.key
        seen[key] = true
        local base = baseline.rows[key]
        local size_delta = base and row.size - base.size or nil
        local line = string.format(
            "%-18s size %d (base %s, %s)  load %.3f ms (base %s, %s)  build %d ms",
            key, row.size,
            base and tostring(base.size) or "MISSING",
            size_delta and string.format("%+d", size_delta) or "n/a",
            row.load_ms,
            base and string.format("%.3f", base.load_ms or 0) or "MISSING",
            base and base.load_ms and string.format("%+.1f%%", (row.load_ms / base.load_ms - 1) * 100) or "n/a",
            math.floor(row.build_ms + 0.5))
        local verdict = "ok"
        if not base then
            verdict = "FAIL"
            failures[#failures + 1] = string.format("%s: no baseline row (regenerate with --update)", key)
        else
            if row.size > base.size + GATE_SIZE_SLACK then
                verdict = "FAIL"
                failures[#failures + 1] = string.format(
                    "%s: size %d > baseline %d (hard budget: sizes are deterministic at seed 7; 0 bytes of slack)",
                    key, row.size, base.size)
            end
            if base.load_ms and base.load_ms >= GATE_LOAD_FLOOR_MS
                and row.load_ms > base.load_ms * (1 + GATE_LOAD_TOLERANCE) then
                verdict = "FAIL"
                failures[#failures + 1] = string.format(
                    "%s: load %.3f ms > baseline %.3f ms (+100%% soft budget)", key, row.load_ms, base.load_ms)
            end
        end
        if row.ms then
            line = line .. string.format(
                "  time %.1f ms (ratio %.1fx, base %.1fx, %+.1f%%)",
                row.ms, row.ratio,
                base and base.ratio or 0,
                base and base.ratio and (row.ratio / base.ratio - 1) * 100 or 0)
            if base and base.ratio then
                if row.ratio > base.ratio * (1 + GATE_TIME_TOLERANCE) then
                    verdict = "FAIL"
                    failures[#failures + 1] = string.format(
                        "%s: VM/plain ratio %.1fx > baseline %.1fx (+%.0f%% soft budget, best-of-%d)",
                        key, row.ratio, base.ratio, GATE_TIME_TOLERANCE * 100, runs)
                end
            else
                verdict = "FAIL"
                failures[#failures + 1] = string.format("%s: no baseline ratio for a timed row (regenerate with --update)", key)
            end
        end
        local load_note = ""
        if base and base.load_ms and base.load_ms < GATE_LOAD_FLOOR_MS then
            load_note = "  (load below 0.05 ms floor, informational)"
        end
        print(line .. "  " .. verdict .. load_note)
    end
    for key in pairs(baseline.rows) do
        if not seen[key] then
            failures[#failures + 1] = string.format(
                "%s: stale baseline row for a case/config the gate no longer builds (regenerate with --update)", key)
        end
    end
    if #failures > 0 then
        for _, failure in ipairs(failures) do
            io.write("bench-check: FAIL " .. failure .. "\n")
        end
        io.write(string.format("bench-check: FAIL (%d problem(s) over %d rows)\n", #failures, #measured))
        return 1
    end
    io.write(string.format("bench-check: PASS (%d rows)\n", #measured))
    return 0
end

if mode ~= "bench" then
    if only or numeric or with_inline or with_unroll or with_mba then
        io.stderr:write("usage: --check/--update do not take --only/--native-num/--inline/--unroll/--mba\n")
        os.exit(2)
    end
    os.exit(gate_run())
end

print(string.format("%-6s %-10s %10s %10s %8s %8s", "case", "build", "ms", "ratio", "build ms", "size"))
for _, case in ipairs(CASES) do
    if not only or only == case.name then
        local plain_chunk = assert(loadstring(case.source, "@plain-" .. case.name))
        check(case.name .. "/plain", plain_chunk, case.expected)
        local plain = best(function() plain_chunk() end)

        if with_inline then
            -- Phase 4a: small-function inlining, same seed and preset family
            -- as the balanced row, one build each; the point is the delta a
            -- candidate-heavy body sees (the calls case) and that the build
            -- stays correct.
            local started = os.clock()
            local text = protect.protect(case.source, { preset = "balanced", seed = 7, anti_debug = false, inline = true })
            local build_time = os.clock() - started
            local chunk = assert(loadstring(text, "@bench-inline-" .. case.name))
            check(case.name .. "/balanced+inline", chunk, case.expected)
            local dt = best(function() chunk() end)
            print(string.format("%-6s %-10s %10.1f %9.0fx %8.0f %8d",
                case.name, "bal+inl", dt * 1000, dt / math.max(plain, 1e-9), build_time * 1000, #text))
        end

        if with_unroll then
            -- Phase 4b: numeric-for unrolling, same seed and preset family.
            -- All three cases carry constant-bound loops; the loop case is
            -- the hot one (1e6 trips), the calls case nests an inlined-
            -- looking body under the same stride, and mixed unrolls its
            -- 200-iteration outer loop.
            for _, spec in ipairs({ { "balanced", "bal+unr" }, { "max", "max+unr" } }) do
                local preset, label = spec[1], spec[2]
                local started = os.clock()
                local text = protect.protect(case.source, { preset = preset, seed = 7, anti_debug = false, unroll = true })
                local build_time = os.clock() - started
                local chunk = assert(loadstring(text, "@bench-unroll-" .. preset .. "-" .. case.name))
                check(case.name .. "/" .. preset .. "+unroll", chunk, case.expected)
                local dt = best(function() chunk() end)
                print(string.format("%-6s %-10s %10.1f %9.0fx %8.0f %8d",
                    case.name, label, dt * 1000, dt / math.max(plain, 1e-9), build_time * 1000, #text))
            end
        end

        if with_mba then
            -- Phase 4d: MBA rewriting, same seed and preset family. The
            -- author text of all three cases carries no bitwise operators
            -- the pass can trade on, so the honest expectation is parity
            -- (any delta a wash); the rows exist to prove the opt-in build
            -- is correct and cheap enough to ship, not to win.
            for _, spec in ipairs({ { "balanced", "bal+mba" }, { "max", "max+mba" } }) do
                local preset, label = spec[1], spec[2]
                local started = os.clock()
                local text = protect.protect(case.source, { preset = preset, seed = 7, anti_debug = false, mba = true })
                local build_time = os.clock() - started
                local chunk = assert(loadstring(text, "@bench-mba-" .. preset .. "-" .. case.name))
                check(case.name .. "/" .. preset .. "+mba", chunk, case.expected)
                local dt = best(function() chunk() end)
                print(string.format("%-6s %-10s %10.1f %9.0fx %8.0f %8d",
                    case.name, label, dt * 1000, dt / math.max(plain, 1e-9), build_time * 1000, #text))
            end
        end

        for _, preset in ipairs({ "fast", "balanced", "max" }) do
            if numeric and preset ~= "fast" then
                -- The region table is per build and the module is a file: build
                -- with --native-num (which rewrites native/ox_num.inc and runs
                -- `make native`), then time it from a child process.
                local started = os.clock()
                -- --native-num-hide takes the proven regions out of the
                -- payload. A preset that watches itself cannot hide (the checks
                -- count instructions the region does not execute), so the row
                -- is skipped there instead of measured under another build.
                local ok, text = pcall(protect.protect, case.source, {
                    preset = preset, seed = 7, anti_debug = false,
                    native_lib = NUM_LIB, native_num = hide and "hide" or true,
                    native_cc = "make native",
                })
                if not ok then
                    print(string.format("%-6s %-10s %s", case.name, preset .. "+hide", text))
                    goto continue
                end
                local took = os.clock() - started
                local file = assert(io.open(NUM_ARTIFACT, "wb"))
                file:write(text)
                file:close()
                write_num_runner()
                local dt, value = run_num_child(NUM_ARTIFACT)
                if not dt then
                    io.stderr:write(preset .. "/num: " .. tostring(value) .. "\n")
                    os.exit(1)
                end
                if case.expected ~= nil and tonumber(value) ~= case.expected then
                    io.stderr:write(string.format("%s/%s/num: wrong result %s (expected %s)\n",
                        case.name, preset, tostring(value), tostring(case.expected)))
                    os.exit(1)
                end
                print(string.format("%-6s %-10s %10.1f %9.0fx %8.0f %8d",
                    case.name, preset .. (hide and "+hide" or "+num"), dt, dt / math.max(plain * 1000, 1e-9), took * 1000, #text))
                ::continue::
            else
                local chunk, took, size = build(case.source, preset)
                check(case.name .. "/" .. preset, chunk, case.expected)
                local dt = best(function() chunk() end)
                print(string.format("%-6s %-10s %10.1f %9.0fx %8.0f %8d",
                    case.name, preset, dt * 1000, dt / math.max(plain, 1e-9), took * 1000, size))
            end
        end
        print(string.format("%-6s %-10s %10.1f", case.name, "plain", plain * 1000))
    end
end
