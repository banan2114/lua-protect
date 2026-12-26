-- Performance gate: VM-vs-interpreter ratio + artifact size against budgets.
-- Ratio, not wall clock, so a slow runner moves both sides. --report = no fail.
local protect = require("tools.luaprotect")

local ITERATIONS = 20000

-- Measured on the reference machine at v0.2.1: ratio 215-280 for the VM against
-- an interpreted host loop, ~102 KB for the 120-statement input at `balanced`.
-- The budgets leave ~1.5x of room for a slower machine and still catch a
-- doubling, which is the failure this gate exists for.
local BUDGET_RATIO = 450
local BUDGET_SIZE = 160000

-- The max preset (threaded handler-table dispatch, the old `ret`):
-- extra work per instruction, measured at ~460x on the reference machine at
-- v0.5.0 (the 120-statement max artifact there is ~94 KB, so the same size
-- cap keeps the usual ~1.7x of headroom).
local BUDGET_RATIO_MAXRET = 600

local REPORT_ONLY = false
for _, argument in ipairs(arg or {}) do
    if argument == "--report" then REPORT_ONLY = true end
    if argument == "-h" or argument == "--help" then
        io.write("usage: luajit tools/perf.lua [--report]\n")
        return
    end
end

local SOURCE = "local s = 0\nfor i = 1, " .. ITERATIONS .. " do s = s + i % 7 end\nreturn s\n"

local function largest_source(lines)
    local rows = {}
    for i = 1, lines do
        rows[#rows + 1] = string.format("do local a = %d local b = a + %d s = (s or 0) + b end", i, i % 7)
    end
    rows[#rows + 1] = "return s"
    return table.concat(rows, "\n")
end

local function best_of(runs, fn)
    local best = math.huge
    for _ = 1, runs do
        local started = os.clock()
        fn()
        local elapsed = os.clock() - started
        if elapsed < best then best = elapsed end
    end
    return best
end

-- The baseline is the host interpreter, not the JIT: a hot loop is compiled
-- after a few hundred iterations, and how long that takes is a property of this
-- machine, not of the artifact.
local function plain_loop()
    local s = 0
    for i = 1, ITERATIONS do s = s + i % 7 end
    return s
end
local has_jit, jit = pcall(require, "jit")
if has_jit and type(jit) == "table" and jit.off then jit.off(plain_loop) end

local artifact = assert(protect.protect(SOURCE, { preset = "balanced", seed = 2026 }))
local chunk = assert(loadstring(artifact), "the perf build does not load")

local expected = plain_loop()
local got = chunk()
assert(got == expected, string.format("the perf build returned %s, expected %s", tostring(got), tostring(expected)))

local vm_time = best_of(5, chunk)
local host_time = best_of(5, plain_loop)
local ratio = vm_time / math.max(host_time, 1e-6)

local big = assert(protect.protect(largest_source(120), { preset = "balanced", seed = 2027 }))
local size = #big

io.write(string.format(
    "loop %d: host(interp) %.1f ms, VM %.1f ms, ratio %.0fx  (budget %.0fx)\n",
    ITERATIONS, host_time * 1000, vm_time * 1000, ratio, BUDGET_RATIO))
io.write(string.format("artifact, 120 statements: %d bytes  (budget %d)\n", size, BUDGET_SIZE))

-- max + table: the protection-first preset (threaded handler-table
-- dispatch) gets its own ratio budget instead of hiding inside the balanced one.
local max_artifact = assert(protect.protect(SOURCE, { preset = "max", dispatch = "table", seed = 2026 }))
local max_chunk = assert(loadstring(max_artifact), "the max+table perf build does not load")
assert(max_chunk() == expected, "the max+table perf build returned a wrong result")
local max_ratio = best_of(5, max_chunk) / math.max(host_time, 1e-6)

local max_big = assert(protect.protect(largest_source(120), { preset = "max", dispatch = "table", seed = 2027 }))
local max_size = #max_big

io.write(string.format(
    "max+table loop %d: ratio %.0fx  (budget %.0fx)\n", ITERATIONS, max_ratio, BUDGET_RATIO_MAXRET))
io.write(string.format("max+table artifact, 120 statements: %d bytes  (budget %d)\n", max_size, BUDGET_SIZE))

local failed = false
if ratio > BUDGET_RATIO then
    io.write(string.format("perf: the VM is %.0fx the interpreted host, budget is %.0fx\n", ratio, BUDGET_RATIO))
    failed = true
end
if size > BUDGET_SIZE then
    io.write(string.format("perf: the artifact is %d bytes, budget is %d\n", size, BUDGET_SIZE))
    failed = true
end
if max_ratio > BUDGET_RATIO_MAXRET then
    io.write(string.format("perf: max+table is %.0fx the interpreted host, budget is %.0fx\n", max_ratio, BUDGET_RATIO_MAXRET))
    failed = true
end
if max_size > BUDGET_SIZE then
    io.write(string.format("perf: the max+table artifact is %d bytes, budget is %d\n", max_size, BUDGET_SIZE))
    failed = true
end

if failed and not REPORT_ONLY then os.exit(1) end
io.write(failed and "perf: over budget (report only)\n" or "perf: within budget\n")
