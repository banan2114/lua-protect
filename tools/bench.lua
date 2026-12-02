-- Минимальный стенд для сравнения сборок: одна и та же программа в plain
-- LuaJIT, в `fast` и в VM (`balanced`/`max`). Нужен, чтобы «стало быстрее»
-- после правок интерпретатора было числом, а не ощущением, и чтобы у нативного
-- диспетчера (docs/audit-2026-12-02.md, П2) была база для сравнения.
--
--   luajit tools/bench.lua               # все случаи, по 3 прогона
--   luajit tools/bench.lua --runs 5
--   luajit tools/bench.lua --only loop
--
-- Время — os.clock() вокруг одного вызова, берётся лучший прогон: стенд меряет
-- скорость кода, а не планировщик.
local protect = require("tools.luaprotect")

local CASES = {
    {
        name = "loop",
        what = "численный цикл, 1e6 итераций",
        source = [[
local s = 0
for i = 1, 1000000 do s = s + i % 7 end
return s
]],
        expected = 2999998,
    },
    {
        name = "calls",
        what = "100 000 вызовов функции",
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
        what = "fib(21) и таблица",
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
local i = 1
while i <= #arg do
    if arg[i] == "--runs" then runs = tonumber(arg[i + 1]) or runs; i = i + 2
    elseif arg[i] == "--only" then only = arg[i + 1]; i = i + 2
    else
        io.stderr:write("usage: luajit tools/bench.lua [--runs N] [--only loop|calls|mixed]\n")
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

print(string.format("%-6s %-10s %10s %10s %8s %8s", "case", "build", "ms", "ratio", "build ms", "size"))
for _, case in ipairs(CASES) do
    if not only or only == case.name then
        local plain_chunk = assert(loadstring(case.source, "@plain-" .. case.name))
        check(case.name .. "/plain", plain_chunk, case.expected)
        local plain = best(function() plain_chunk() end)

        for _, preset in ipairs({ "fast", "balanced", "max" }) do
            local chunk, took, size = build(case.source, preset)
            check(case.name .. "/" .. preset, chunk, case.expected)
            local dt = best(function() chunk() end)
            print(string.format("%-6s %-10s %10.1f %9.0fx %8.0f %8d",
                case.name, preset, dt * 1000, dt / math.max(plain, 1e-9), took * 1000, size))
        end
        print(string.format("%-6s %-10s %10.1f", case.name, "plain", plain * 1000))
    end
end
