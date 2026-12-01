-- Source-level dirt: decoy helpers and entangled constants injected into the
-- program *before* it is virtualized.
--
-- Why here and not next to `junk_blocks`: junk appended to the artifact sits
-- outside the payload, so anybody who unpacks the runtime throws it away
-- without reading it. Dirt injected into the source becomes part of the
-- compiled program, travels through the VM, and is still there in whatever a
-- lift produces -- the reader has to decide, function by function, whether it
-- is real code or filler, and cannot just delete the block that looks unused.
--
-- Two things are injected:
--
--   * helpers: small numeric routines, chained to each other so none of them
--     sits unreferenced, which is what filler usually looks like;
--   * entanglement: a share of the integer literals becomes `(L + __zN)`,
--     where `__zN` is `a(k) - b(k)` for two helpers that compute the same
--     value by deliberately different routes. `__zN` is zero, so behaviour is
--     untouched, but the reader has to run (or prove) both helpers before
--     knowing that, and deleting either one turns a number into a call to nil.
--
-- The pair equality is checked at build time by executing both helpers: if the
-- check ever fails, that pair is dropped rather than emitting code that
-- changes behaviour.

local lexer = require("tools.lexer")

local M = {}

M.LEVELS = { off = 0, light = 1, heavy = 2 }

-- Helpers and entangled sites per level. Kept modest on purpose: every site is
-- real instructions in the payload, and a game script pays for them on load.
local PROFILE = {
    [1] = { pairs = 1, noise = 2, sites = 8 },
    [2] = { pairs = 3, noise = 4, sites = 24 },
}

local STEMS = {
    "mix", "fold", "norm", "blend", "carry", "shade",
    "sift", "weigh", "settle", "drift", "stir", "trim",
}

local function make_rng(seed, salt)
    local state = (math.floor(math.abs(seed)) % 2147483647 + salt * 7919) % 2147483647
    if state == 0 then state = 1 end
    return function(limit)
        state = (state * 48271) % 2147483647
        if limit then return state % limit + 1 end
        return state
    end
end

-- Two helpers that compute the same number in different shapes: one keeps a
-- running sum, the other materialises the terms in a table and folds them back
-- to front. Both are pure, so the difference is exactly zero.
local function pair_sources(name_a, name_b, n, mod)
    local a = string.format(
        "local function %s(q) local s=0 for i=1,%d do s=s+((q*i*i)%%%d) end return s%%%d end",
        name_a, n, mod, mod)
    local b = string.format(
        "local function %s(q) local t={} for i=1,%d do t[i]=((q*i*i)%%%d) end "
        .. "local s=0 for i=%d,1,-1 do s=s+t[i] end return s%%%d end",
        name_b, n, mod, n, mod)
    return a, b
end

-- Returns the value both helpers produce at `k`, or nil when they disagree.
local function check_pair(a, b, name_a, name_b, k)
    local source = a .. ";" .. b .. string.format(";return %s,%s", name_a, name_b)
    local chunk = loadstring(source)
    if not chunk then return nil end
    local ok, fn_a, fn_b = pcall(chunk)
    if not ok or type(fn_a) ~= "function" or type(fn_b) ~= "function" then return nil end
    local ok_a, value_a = pcall(fn_a, k)
    local ok_b, value_b = pcall(fn_b, k)
    if not ok_a or not ok_b or value_a ~= value_b then return nil end
    return value_a
end

local function noise_source(name, callee, r)
    local a, b, c = r(21) + 3, r(13) + 2, r(97) + 11
    local tail
    if callee then
        tail = string.format("return %s(y%%%d)", callee, c)
    else
        tail = "return y%97"
    end
    return string.format(
        "local function %s(x) local y=x*%d+%d if (y*y+y)%%2==0 then y=y+%d else y=y-%d end "
        .. "if y<0 then y=-y end %s end",
        name, a, b, b, b, tail)
end

-- Wraps a program: prepends helpers and entangles a share of its integers.
-- `source` is plain Lua text; the result is plain Lua text with the same
-- behaviour.
function M.apply(source, seed, level)
    local weight = M.LEVELS[level or "off"]
    if not weight or weight == 0 then return source end
    local profile = PROFILE[weight]
    if not profile then return source end
    -- A shebang has to stay on the first line.
    if source:sub(1, 2) == "#!" or #source == 0 then return source end

    local r = make_rng(seed or 1, 17 + weight)
    local tokens = lexer.lex(source)

    local used = {}
    for _, token in ipairs(tokens) do
        if token.kind == "word" then used[token.raw] = true end
    end
    local function fresh()
        local name
        repeat
            name = "__" .. STEMS[r(#STEMS)] .. r(97)
        until not used[name]
        used[name] = true
        return name
    end

    local parts, zeros = {}, {}
    for _ = 1, profile.pairs do
        local name_a, name_b = fresh(), fresh()
        local n, mod, k = r(3) + 2, r(89) + 97, r(37) + 3
        local a, b = pair_sources(name_a, name_b, n, mod)
        if check_pair(a, b, name_a, name_b, k) then
            local zero = fresh()
            parts[#parts + 1] = a
            parts[#parts + 1] = b
            -- Written as a subtraction of two calls, not as `= 0`: the reader
            -- has to resolve both helpers to know this is zero.
            parts[#parts + 1] = string.format("local %s=%s(%d)-%s(%d)", zero, name_a, k, name_b, k)
            zeros[#zeros + 1] = zero
        end
    end
    if #zeros == 0 then return source end

    -- Chained helpers: each calls the next, so none of them is code that a
    -- reader can drop after one glance. Emitted last-first, because a Lua local
    -- only resolves names that were declared before it.
    local names = {}
    for i = 1, profile.noise do names[i] = fresh() end
    for i = profile.noise, 1, -1 do
        parts[#parts + 1] = noise_source(names[i], names[i + 1], r)
    end
    if profile.noise > 0 then
        parts[#parts + 1] = string.format("local %s=%s(1)", fresh(), names[1])
    end

    -- Entangle integer literals. Hex and float forms are left alone: the
    -- numeric pass has already rewritten them, and re-wrapping a mangled
    -- expression buys nothing.
    local candidates = {}
    for _, token in ipairs(tokens) do
        if token.kind == "number" and token.raw:match("^%d+$") and not token.replacement then
            candidates[#candidates + 1] = token
        end
    end
    for i = #candidates, 2, -1 do
        local j = r(i)
        candidates[i], candidates[j] = candidates[j], candidates[i]
    end
    local touched = 0
    for i = 1, math.min(profile.sites, #candidates) do
        local token = candidates[i]
        token.replacement = string.format("(%s+%s)", token.raw, zeros[r(#zeros)])
        touched = touched + 1
    end
    if touched == 0 then return source end

    local prelude = table.concat(parts, ";") .. ";"
    M.last = { level = level or "light", pairs = #zeros, noise = profile.noise, sites = touched,
        prelude = prelude }
    return prelude .. lexer.to_source(tokens)
end

return M
