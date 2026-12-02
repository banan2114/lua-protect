-- Ordinary-looking module code for the top of an artifact.
--
-- A release build is a comment block, about 1.5 KB of loader and two literals of
-- tens of kilobytes. The first impression is "packed blob", and that impression
-- costs a reader nothing: it is made in a second, before any analysis. A screen
-- of plain Lua in front of the blob does not stop anyone, but it moves the
-- question from "what is this blob" to "is there anything here worth reading",
-- which is the question we want asked later rather than sooner.
--
-- Rules this generator follows, each for a reason:
--
--  * locals only, wrapped in `do ... end`: the cover cannot touch the artifact,
--    so a build with it and a build without it behave the same, and scoping
--    keeps its names from shadowing anything the loader uses;
--  * nothing is drawn from the protected source: no identifier, no literal, no
--    size -- otherwise the cover leaks what it is supposed to cover;
--  * every name, number, key set and function choice is drawn per build. A cover
--    that is byte-identical between two releases is a signature in the same
--    class as the blob it hides, and tests/signatures.lua measures exactly that
--    (no 100-byte run shared with another build, under 1% of 32-byte windows).
--    Keep lines short and put a drawn token in each one.
--
-- The text is plain ASCII on purpose: homoglyphs belong in the decoy manifests,
-- where the trick is that a human proofreads them; code that is meant to look
-- ordinary should not carry characters that a compiler and an editor disagree
-- about.

local M = {}

-- Park-Miller: small, deterministic, and every token used below fits in a double.
local function rng(seed)
    local state = math.floor(tonumber(seed) or 1) % 2147483647
    if state <= 0 then state = state + 2147483646 end
    local function next_int()
        state = (state * 16807) % 2147483647
        return state
    end
    local r = {}
    function r.int(low, high) return low + next_int() % (high - low + 1) end
    function r.pick(list) return list[next_int() % #list + 1] end
    function r.chance(percent) return next_int() % 100 < percent end
    -- A name that cannot collide with a Lua keyword or with a global the loader
    -- reaches for: two or three letters, at least one of them upper case, and
    -- never one of the short standard names.
    function r.name(taken)
        local reserved = {
            ["if"] = true, ["do"] = true, ["end"] = true, ["or"] = true,
            ["and"] = true, ["in"] = true, ["not"] = true,
            io = true, os = true, n = true, t = true, io2 = true,
        }
        for _ = 1, 200 do
            local length = r.int(2, 3)
            local letters = {}
            for i = 1, length do
                letters[i] = string.char(r.int(97, 122))
            end
            local position = r.int(1, length)
            letters[position] = string.upper(letters[position])
            local candidate = table.concat(letters)
            if not reserved[candidate] and not taken[candidate] then
                taken[candidate] = true
                return candidate
            end
        end
        error("cover: could not draw a free name")
    end
    return r
end

local MODULES = {
    "ui/prefs", "ui/settings", "hud/layout", "boot/options", "stage/env",
    "menu/config", "view/scale", "client/prefs", "render/limits", "input/axes",
}

local VENDORS = {
    "Halcyon Toolworks", "Marrow Lane Digital", "Nightjar Interactive",
    "Fenwick Atelier", "Pale Harbour Software", "Sundial Interactive",
}

-- One function per entry, each under the name it deserves: a clamp that is
-- actually called `split` is the kind of detail that turns a cover into a tell.
--
-- Two rules shape every body below, both of them from measurements rather than
-- taste: a line of fixed text is kept under about fifty bytes, and every line
-- carries a drawn name. A body that is one long fixed stretch (a regex, a
-- multi-statement loop) is a 200-byte run shared by any two builds that happen
-- to pick it -- tests/signatures.lua allows 100, and the first version of this
-- parser blew through it. Long literals are hoisted into drawn locals so the
-- fixed text is broken up by names.
local BUILDERS = {
    {
        name = "clamp",
        body = function(r, f, a, b, c)
            local low = string.format("%.1f", r.int(5, 20) / 10)
            local high = string.format("%.1f", r.int(25, 60) / 10)
            return {
                "function " .. f .. "(" .. a .. ", " .. b .. ", " .. c .. ")",
                "  if " .. a .. " < " .. b .. " then return " .. b .. " end",
                "  if " .. a .. " > " .. c .. " then return " .. c .. " end",
                "  return " .. a,
                "end",
                "",
                "function " .. f .. "_default(" .. a .. ")",
                "  return " .. f .. "(" .. a .. ", " .. low .. ", " .. high .. ")",
                "end",
            }
        end,
    },
    {
        name = "round",
        body = function(r, f, a, b)
            local step = r.int(2, 8)
            local up = step + r.int(1, 4)
            return {
                "function " .. f .. "(" .. a .. ", " .. b .. ")",
                "  " .. b .. " = " .. b .. " or " .. step,
                "  return math.floor(" .. a .. " / " .. b .. " + 0.5) * " .. b,
                "end",
                "",
                "function " .. f .. "_up(" .. a .. ", " .. b .. ")",
                "  " .. b .. " = " .. b .. " or " .. up,
                "  return math.ceil(" .. a .. " / " .. b .. ") * " .. b,
                "end",
            }
        end,
    },
    {
        name = "split",
        body = function(r, f, a, b, c)
            local sep = r.pick({ '","', '"|"', '";"', '" "' })
            local variant = r.int(1, 3)
            if variant == 1 then
                local pat = r.name({})
                return {
                    "function " .. f .. "(" .. a .. ", " .. b .. ")",
                    "  " .. b .. " = " .. b .. " or " .. sep,
                    "  local " .. pat .. " = \"([^\" .. " .. b .. " .. \"]+)\"",
                    "  local " .. c .. " = {}",
                    "  for part in " .. a .. ":gmatch(" .. pat .. ") do",
                    "    " .. c .. "[#" .. c .. " + 1] = part",
                    "  end",
                    "  return " .. c,
                    "end",
                }
            elseif variant == 2 then
                local at = r.name({})
                return {
                    "function " .. f .. "(" .. a .. ", " .. b .. ")",
                    "  " .. b .. " = " .. b .. " or " .. sep,
                    "  local " .. c .. ", " .. at .. " = {}, 1",
                    "  while true do",
                    "    local stop = " .. a .. ":find(" .. b .. ", " .. at .. ", " .. r.int(1, 3) .. ")",
                    "    if not stop then break end",
                    "    " .. c .. "[#" .. c .. " + 1] = " .. a .. ":sub(" .. at .. ", stop - 1)",
                    "    " .. at .. " = stop + #" .. b .. " + " .. r.int(0, 2),
                    "  end",
                    "  " .. c .. "[#" .. c .. " + 1] = " .. a .. ":sub(" .. at .. ")",
                    "  return " .. c,
                    "end",
                }
            end
            return {
                "function " .. f .. "(" .. a .. ")",
                "  local " .. c .. " = {}",
                "  for part in " .. a .. ":gmatch(\"%S+\") do",
                "    " .. c .. "[#" .. c .. " + 1] = part",
                "  end",
                "  return " .. c,
                "end",
            }
        end,
    },
    {
        name = "parse",
        body = function(r, f, a, b)
            local fallback = string.format("%.2f", r.int(10, 90) / 100)
            local variant = r.int(1, 3)
            local pat, trim = r.name({}), r.name({})
            if variant == 1 then
                return {
                    "function " .. f .. "(" .. a .. ")",
                    "  local " .. b .. ", " .. pat .. " = {}, \"([^\\n]+)\"",
                    "  for line in " .. a .. ":gmatch(" .. pat .. ") do",
                    "    local k, v = line:match(\"^(.-)%s*=%s*(.-)%s*$\")",
                    "    if k then " .. b .. "[k] = tonumber(v) or v end",
                    "  end",
                    "  " .. b .. ".master = " .. b .. ".master or " .. fallback,
                    "  return " .. b,
                    "end",
                }
            elseif variant == 2 then
                return {
                    "function " .. f .. "(" .. a .. ")",
                    "  local " .. b .. " = {}",
                    "  for line in " .. a .. ":gmatch(\"[^\\n]+\") do",
                    "    local eq = line:find(\"=\", 1, true)",
                    "    if eq then",
                    "      " .. b .. "[line:sub(1, eq - 1)] = line:sub(eq + 1)",
                    "    end",
                    "  end",
                    "  " .. b .. ".master = " .. b .. ".master or " .. fallback,
                    "  return " .. b,
                    "end",
                }
            end
            return {
                "function " .. f .. "(" .. a .. ")",
                "  local " .. b .. " = {}",
                "  for k, v in " .. a .. ":gmatch(\"([%w_]+)%s*=%s*([^\\n]+)\") do",
                "    " .. b .. "[k] = tonumber(v) or (v:gsub(\"%s+$\", \"\"))",
                "  end",
                "  " .. b .. ".master = " .. b .. ".master or " .. fallback,
                "  return " .. b,
                "end",
            }
        end,
    },
    {
        name = "lerp",
        body = function(r, f, a, b, c)
            local digits = r.int(2, 4)
            return {
                "function " .. f .. "(" .. a .. ", " .. b .. ", " .. c .. ")",
                "  return " .. a .. " + (" .. b .. " - " .. a .. ") * " .. c,
                "end",
                "",
                "function " .. f .. "_fmt(" .. a .. ")",
                "  return string.format(\"%." .. digits .. "f\", " .. a .. ")",
                "end",
            }
        end,
    },
    {
        name = "join",
        body = function(r, f, a, b, c)
            local sep = r.pick({ ", ", " ", "; " })
            return {
                "function " .. f .. "(" .. a .. ", " .. b .. ")",
                "  local " .. c .. " = {}",
                "  for i = 1, #" .. a .. " do",
                "    " .. c .. "[i] = tostring(" .. a .. "[i])",
                "  end",
                "  return table.concat(" .. c .. ", " .. b .. " or \"" .. sep .. "\")",
                "end",
            }
        end,
    },
    {
        name = "shade",
        body = function(r, f, a, b)
            local gain = string.format("%.2f", r.int(60, 140) / 100)
            return {
                "function " .. f .. "(" .. a .. ", " .. b .. ")",
                "  return " .. a .. " * " .. b .. " * " .. gain,
                "end",
                "",
                "function " .. f .. "_byte(" .. a .. ")",
                "  " .. a .. " = " .. f .. "(" .. a .. ", 1)",
                "  if " .. a .. " < 0 then return 0 end",
                "  if " .. a .. " > 255 then return 255 end",
                "  return math.floor(" .. a .. ")",
                "end",
            }
        end,
    },
}

-- Settings a runner would really have, in ranges where the numbers make sense:
-- "music = 455.0" is the sort of thing that reads as generated.
local SETTINGS = {
    { key = "quality", values = { '"low"', '"medium"', '"high"', '"ultra"' } },
    { key = "scale", number = { 0.75, 2.0, 2 } },
    { key = "music", number = { 0.0, 1.0, 2 } },
    { key = "sfx", number = { 0.0, 1.0, 2 } },
    { key = "master", number = { 0.4, 1.0, 2 } },
    { key = "vsync", bool = true },
    { key = "shadows", bool = true },
    { key = "fov", number = { 60, 110, 0 } },
    { key = "sens", number = { 0.4, 3.2, 1 } },
    { key = "fps", values = { "30", "60", "120", "144" } },
    { key = "lang", values = { '"en"', '"de"', '"fr"', '"es"', '"pl"' } },
    { key = "hud_scale", number = { 0.8, 1.6, 2 } },
}

-- Comment lines are short and drawn, never fixed. A sentence that reads the
-- same in every release is a shared run -- the first version of this file had a
-- 105-byte footer and tests/signatures.lua caught it after 130 bytes of the
-- header chained into it. Every line here is under 46 bytes and carries at
-- least one drawn token, so two releases never pile up 100 bytes of agreement.
local HEADER = {
    function(module, vendor, rev)
        return {
            "--[==[ " .. module .. ".lua -- client settings, build " .. rev .. " ]==]",
            "-- shipped in the assets; store wins (" .. vendor .. ")",
        }
    end,
    function(module, vendor, rev)
        return {
            "--[==[ " .. module .. ".lua -- defaults " .. rev .. " ]==]",
            "-- packed with the assets, " .. vendor .. " overrides at start",
        }
    end,
    function(module, vendor, rev)
        return {
            "--[==[ " .. module .. ".lua -- options, " .. rev .. " ]==]",
            "-- in the assets; the store wins (" .. vendor .. ")",
        }
    end,
}

local FOOTER = {
    function(pack, scheme)
        return {
            "-- assets: " .. scheme .. ", " .. pack,
            "-- unpacked below as needed",
        }
    end,
    function(pack, scheme)
        return {
            "-- asset table (" .. scheme .. ") by " .. pack,
            "-- loader unpacks entries below",
        }
    end,
    function(pack, scheme)
        return {
            "-- " .. pack .. ": " .. scheme .. " assets",
            "-- unpacked one entry at a time",
        }
    end,
}

local PACKERS = { "build/pack.lua", "pack.lua", "tools/pack.lua", "build/assets.lua" }
local SCHEMES = { "lzss + base32", "lzss over base32", "base32 over lzss", "lz + b32" }

local SIZES = {
    light = { functions = 3, settings = 6, state = false },
    full = { functions = 5, settings = 10, state = true },
}

function M.block(options)
    options = options or {}
    local size = options.size or "light"
    local shape = SIZES[size]
    if not shape then error("cover: unknown size '" .. tostring(size) .. "'", 2) end
    local r = rng(options.seed)
    local taken = {}
    local module = r.pick(MODULES)
    local vendor = options.vendor or r.pick(VENDORS)
    local mod = r.name(taken)
    local cfg = r.name(taken)
    local out = {}

    local rev = "r" .. r.int(2, 89)
    for _, line in ipairs(r.pick(HEADER)(module, vendor, rev)) do
        out[#out + 1] = line
    end
    out[#out + 1] = "do"
    local inner = {}
    local function emit(line) inner[#inner + 1] = line end
    emit("local " .. mod .. " = {}")

    -- Distinct functions, in an order drawn per build: a block that always opens
    -- with the same function is the same short shared run in every release.
    local order = {}
    for index = 1, #BUILDERS do order[index] = index end
    for index = #order, 2, -1 do
        local swap = r.int(1, index)
        order[index], order[swap] = order[swap], order[index]
    end
    for index = 1, shape.functions do
        local builder = BUILDERS[order[index]]
        local f = mod .. "." .. builder.name
        local a, b, c = r.name(taken), r.name(taken), r.name(taken)
        emit("")
        for _, line in ipairs(builder.body(r, f, a, b, c)) do
            emit(line)
        end
    end

    emit("")
    emit("local " .. cfg .. " = {")
    local used = {}
    for _ = 1, shape.settings do
        local setting = r.pick(SETTINGS)
        local guard = 0
        while used[setting.key] and guard < 64 do
            setting = r.pick(SETTINGS)
            guard = guard + 1
        end
        if not used[setting.key] then
            used[setting.key] = true
            local value
            if setting.number then
                local low, high, digits = setting.number[1], setting.number[2], setting.number[3]
                local span = high - low
                value = string.format("%." .. digits .. "f", low + span * r.int(0, 40) / 40)
            elseif setting.bool then
                value = r.chance(50) and "true" or "false"
            else
                value = r.pick(setting.values)
            end
            emit("  " .. setting.key .. " = " .. value .. ",")
        end
    end
    emit("}")
    emit(mod .. ".defaults = " .. cfg .. "")

    if shape.state then
        local state = r.name(taken)
        emit("")
        emit("local " .. state .. " = {")
        emit("  frame = 0,")
        emit("  paused = " .. (r.chance(50) and "false" or "true") .. ",")
        emit("  quality = " .. cfg .. ".quality,")
        emit("}")
        emit("function " .. mod .. ".tick()")
        emit("  " .. state .. ".frame = " .. state .. ".frame + 1")
        emit("  return " .. state .. ".frame")
        emit("end")
    end
    -- Indented like the block it sits in: column-zero code under a `do` is the
    -- one thing a reader would notice before reading a single word of it.
    for _, line in ipairs(inner) do
        out[#out + 1] = line == "" and line or ("  " .. line)
    end
    out[#out + 1] = "end"
    out[#out + 1] = ""
    for _, line in ipairs(r.pick(FOOTER)(r.pick(PACKERS), r.pick(SCHEMES))) do
        out[#out + 1] = line
    end
    return table.concat(out, "\n") .. "\n"
end

function M.sizes()
    return { "off", "light", "full" }
end

return M
