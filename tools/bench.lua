-- Bench: same program in plain LuaJIT / fast / balanced / max, best-of-N by os.clock.
--   luajit tools/bench.lua [--runs N] [--only loop] [--native-num]
-- (--native-num builds a module per preset, hence a separate process.)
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
local only = nil
local numeric = false
local hide = false
local with_inline = false
local with_unroll = false
local i = 1
while i <= #arg do
    if arg[i] == "--runs" then runs = tonumber(arg[i + 1]) or runs; i = i + 2
    elseif arg[i] == "--only" then only = arg[i + 1]; i = i + 2
    elseif arg[i] == "--native-num" then numeric = true; i = i + 1
    elseif arg[i] == "--native-num-hide" then numeric, hide = true, true; i = i + 1
    elseif arg[i] == "--inline" then with_inline = true; i = i + 1
    elseif arg[i] == "--unroll" then with_unroll = true; i = i + 1
    else
        io.stderr:write("usage: luajit tools/bench.lua [--runs N] [--only loop|calls|mixed]" ..
            " [--native-num|--native-num-hide] [--inline] [--unroll]\n")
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
