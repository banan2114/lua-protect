-- Пересобирает protected-app/*.lua из app.lua.
--
--   luajit build.lua                 # из этой папки
--   luajit examples/protected-app/build.lua   # из корня репозитория
--
-- Сиды фиксированы, поэтому повторная сборка даёт те же файлы.

local script = (arg and arg[0]) or "build.lua"
local here = script:match("^(.*)[/\\][^/\\]*$") or "."
local root = here .. "/../.."

package.path = root .. "/?.lua;" .. root .. "/?/init.lua;" .. package.path

local protect = require("tools.luaprotect")

local VARIANTS = {
    { file = "app.fast.lua", preset = "fast", seed = 1001,
      note = "source-level obfuscation only, cached strings" },
    { file = "app.balanced.lua", preset = "balanced", seed = 1002,
      note = "VM + lazy strings (recommended)" },
    { file = "app.max.lua", preset = "max", seed = 1003,
      note = "VM + inline strings + anti-debug" },
    { file = "app.source.lua", preset = "balanced", vm = "off", seed = 1004,
      note = "forced source mode, no VM at all" },
}

local function readfile(path)
    local handle = assert(io.open(path, "rb"))
    local data = handle:read("*a")
    handle:close()
    return data
end

local function writefile(path, data)
    local handle = assert(io.open(path, "wb"))
    handle:write(data)
    handle:close()
end

local source = readfile(here .. "/app.lua")
writefile(here .. "/dist/app.plain.lua", source)
print(string.format("app.plain.lua            %7d B  unprotected reference", #source))

for _, variant in ipairs(VARIANTS) do
    local options = { preset = variant.preset, seed = variant.seed }
    for key, value in pairs(variant) do
        if key ~= "file" and key ~= "preset" and key ~= "seed" and key ~= "note" then
            options[key] = value
        end
    end
    local output, info = protect.protect(source, options)
    writefile(here .. "/dist/" .. variant.file, output)
    print(string.format("%-24s %7d B  %-10s mode=%-6s strings=%d  %s",
        variant.file, #output, variant.preset, tostring(info.mode), info.strings, variant.note))
end
