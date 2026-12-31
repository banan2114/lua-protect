-- Token-aware Lua source obfuscator: minification, scope-safe local renaming,
-- encrypted strings, junk blocks, and optional VM-based flow virtualization.
local M = {}
local lexer  = require("tools.lexer")
local numbers = require("tools.luaobfuscator.numbers")
local chacha = require("tools.chacha")

local lex, to_source = lexer.lex, lexer.to_source
local secure_random_bytes = chacha.random_bytes
local random_seed         = chacha.random_seed
local words_from_bytes    = chacha.words_from_bytes
local nonce_from_bytes    = chacha.nonce_from_bytes
local make_key            = chacha.key_from_seed
local make_nonce          = chacha.nonce_from_seed
local encrypt_bytes       = chacha.encrypt
local xtea                = require("tools.xtea")
local literals            = require("tools.literals")
local bytes_literal       = chacha.bytes_literal

local function fail(message, line, col)
    error(string.format("luaobfuscator:%d:%d: %s", line, col, message), 0)
end


local function decode_quoted(raw, token)
    local out, i, last = {}, 2, #raw
    while i < last do
        local c = raw:sub(i, i)
        if c ~= "\\" then
            out[#out + 1] = c
            i = i + 1
        else
            i = i + 1
            local esc = raw:sub(i, i)
            local map = { a="\a", b="\b", f="\f", n="\n", r="\r", t="\t", v="\v", ["\\"]="\\", ["\""]="\"", ["'"]="'" }
            if map[esc] then
                out[#out + 1] = map[esc]
                i = i + 1
            elseif esc:match("%d") then
                local digits = raw:sub(i):match("^(%d%d?%d?)")
                local value = tonumber(digits)
                if value > 255 then fail("decimal escape out of range", token.line, token.col) end
                out[#out + 1] = string.char(value)
                i = i + #digits
            elseif esc == "x" and raw:sub(i + 1, i + 2):match("^%x%x$") then
                out[#out + 1] = string.char(tonumber(raw:sub(i + 1, i + 2), 16))
                i = i + 3
            elseif esc == "z" then
                i = i + 1
                while i < last and raw:sub(i, i):match("%s") do i = i + 1 end
            elseif esc == "\n" or esc == "\r" then
                local follow = raw:sub(i + 1, i + 1)
                if (esc == "\r" and follow == "\n") or (esc == "\n" and follow == "\r") then i = i + 1 end
                out[#out + 1] = "\n"
                i = i + 1
            else
                -- Lua 5.1 treats an unrecognized escaped character as that character.
                out[#out + 1] = esc
                i = i + 1
            end
        end
    end
    return table.concat(out)
end

local function decode_long(raw)
    local eq = raw:match("^%[(=*)%[")
    local value = raw:sub(#eq + 3, #raw - #eq - 2)
    -- Lua folds \r\n, \n\r and a lone \r to \n inside long strings.
    value = value:gsub("\r\n", "\n"):gsub("\n\r", "\n"):gsub("\r", "\n")
    if value:sub(1, 1) == "\n" then value = value:sub(2) end
    return value
end


local KEYWORDS = {
    ["and"] = true, ["break"] = true, ["do"] = true, ["else"] = true,
    ["elseif"] = true, ["end"] = true, ["false"] = true, ["for"] = true,
    ["function"] = true, ["if"] = true, ["in"] = true, ["local"] = true,
    ["nil"] = true, ["not"] = true, ["or"] = true, ["repeat"] = true,
    ["return"] = true, ["then"] = true, ["true"] = true, ["until"] = true,
    ["while"] = true,
}

-- Digest of the input: the seed decides "how", but two different scripts built
-- with the same seed must not share a template. Mixing this into everything
-- cosmetic (junk blocks, generated helper names) means a reused seed cannot
-- make two unrelated releases look like relatives. The artifact for the same
-- source and seed stays byte-identical.
local function source_digest(s)
    local h = 5381
    for i = 1, #s do h = (h * 31 + s:byte(i)) % 2147483647 end
    return h
end

-- Random identifier factory for generated helpers. Names carry no fixed
-- prefix: a stable `__obf_*` marker would be a free signature for analysts and
-- pattern-matching tools.
local function name_factory(seed, used, min_length, spread)
    min_length = min_length or 4
    spread = spread or 5
    local state = math.floor(math.abs(seed)) % 2147483647
    if state == 0 then state = 1 end
    local alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    local function next_char()
        state = (state * 48271) % 2147483647
        local at = state % #alphabet + 1
        return alphabet:sub(at, at)
    end
    return function()
        while true do
            local length = min_length + state % spread
            local chars = {}
            for i = 1, length do chars[i] = next_char() end
            local name = table.concat(chars)
            if not used[name] and not KEYWORDS[name] then
                used[name] = true
                return name
            end
        end
    end
end

-- A number spelled as an expression with per-build factors. Nothing about it
-- is constant between builds, and LuaJIT folds constant arithmetic at load, so
-- the runtime value and the bytecode stay what they were.
local function spelled(value, rand)
    local factor = rand(900) + 3
    local scale = math.floor(value / factor)
    return string.format("(%d*%d+%d)", factor, scale, value - factor * scale)
end

-- Numbers that are byte-identical in every build (the key modulus, the djb2
-- seed, the Knuth constant) are free signatures. Rewrite them in the finished
-- artifact as arithmetic. Only number tokens in code are touched: string
-- literals carry the payload blobs and comments are copied verbatim.
local SPELLED_CONSTANTS = {
    [2147483647] = true,
    [5381] = true,
    [2654435761] = true,
    [65521] = true,
}

local function spell_constants(text, seed)
    local state = math.floor(math.abs(seed)) % 2147483647
    if state == 0 then state = 1 end
    local function rand(limit)
        state = (state * 48271) % 2147483647
        return state % limit + 1
    end
    local function word_char(c) return c ~= "" and c:match("[%w_%.]") ~= nil end
    local out, i, n = {}, 1, #text
    while i <= n do
        local special = text:find('["' .. "'" .. "%-%[%d]", i)
        if not special then
            out[#out + 1] = text:sub(i)
            break
        end
        if special > i then out[#out + 1] = text:sub(i, special - 1) end
        i = special
        local c = text:sub(i, i)
        if c == '"' or c == "'" then
            local j = i + 1
            while j <= n do
                local ch = text:sub(j, j)
                if ch == "\\" then j = j + 2
                elseif ch == c then j = j + 1 break
                else j = j + 1 end
            end
            out[#out + 1] = text:sub(i, j - 1)
            i = j
        elseif c == "[" then
            local level = text:match("^%[(=*)%[", i)
            if level then
                local close = "]" .. level .. "]"
                local at = text:find(close, i, true)
                local stop = at and (at + #close) or (n + 1)
                out[#out + 1] = text:sub(i, stop - 1)
                i = stop
            else
                out[#out + 1] = c
                i = i + 1
            end
        elseif c == "-" and text:sub(i + 1, i + 1) == "-" then
            local level = text:match("^%-%-%[(=*)%[", i)
            local stop
            if level then
                local at = text:find("]" .. level .. "]", i, true)
                stop = at and (at + #level + 2) or (n + 1)
            else
                local at = text:find("\n", i, true)
                stop = at or (n + 1)
            end
            out[#out + 1] = text:sub(i, stop - 1)
            i = stop
        else
            local digits = text:match("^%d+", i)
            if not digits then
                out[#out + 1] = c
                i = i + 1
            else
                local after = text:sub(i + #digits, i + #digits)
                local value = tonumber(digits)
                if word_char(text:sub(i - 1, i - 1)) or word_char(after) then
                    out[#out + 1] = digits
                elseif SPELLED_CONSTANTS[value] then
                    out[#out + 1] = spelled(value, rand)
                else
                    out[#out + 1] = digits
                end
                i = i + #digits
            end
        end
    end
    return table.concat(out)
end

    -- Decoder text is generated fresh per build (names, spacing, round order, sigma
    -- as arithmetic): no readable template, constants not greppable.
local function xtea_block_lines(p)
    local n, out = p.names, {}
    local b, const, key = p.bit, p.const, p.key
    local function add(text) out[#out + 1] = text end
    local function tobit(text) return b .. ".tobit(" .. text .. ")" end
    local function band(a, c) return n.band .. "(" .. a .. "," .. c .. ")" end
    local function bxor(a, c) return n.bxor .. "(" .. a .. "," .. c .. ")" end
    local function rshift(a, c) return n.rshift .. "(" .. a .. "," .. c .. ")" end
    local function lshift(a, c) return n.lshift .. "(" .. a .. "," .. c .. ")" end
    local function mixh(v)   -- ((v << 4) ^ (v >>> 5)) + v
        return tobit(bxor(lshift(v, 4), rshift(v, 5)) .. "+" .. v)
    end
    local sep = p.stop .. p.gap
    add("local function " .. n.block .. "(" .. n.n0 .. "," .. n.n1 .. "," .. n.n2 .. "," ..
        n.bctr .. ")" .. p.gap)
    add("local " .. n.k1 .. "," .. n.k2 .. "," .. n.k3 .. "," .. n.k4 .. "=" ..
        bxor(key .. "[1]", n.n1) .. "," .. bxor(key .. "[2]", n.n2) .. "," ..
        bxor(key .. "[3]", n.n0) .. "," ..
        bxor(bxor(key .. "[4]", n.n0), bxor(n.n1, n.n2)) .. sep)
    add("local " .. n.keys .. "={" .. n.k1 .. "," .. n.k2 .. "," .. n.k3 .. "," .. n.k4 .. "}" .. sep)
    add("local " .. n.bytes .. "={}" .. sep)
    add("for " .. n.j .. "=1,8 do" .. p.space)
    add("local " .. n.v0 .. "=" .. tobit(n.bctr .. "*8+" .. n.j) .. sep)
    add("local " .. n.v1 .. "=" .. tobit(n.n0 .. "+" .. n.j) .. sep)
    add("local " .. n.sum .. "=0" .. sep)
    add("for " .. n.round .. "=1,32 do" .. p.space)
    -- v0 += (((v1<<4) ^ (v1>>>5)) + v1) ^ (sum + key[sum & 3])
    add("local " .. n.mix .. "=" .. mixh(n.v1) .. sep)
    add(n.v0 .. "=" .. tobit(n.v0 .. "+" .. bxor(n.mix,
        tobit(n.sum .. "+" .. n.keys .. "[" .. band(n.sum, 3) .. "+1]"))) .. sep)
    add(n.sum .. "=" .. tobit(n.sum .. "+" .. const(p.delta)) .. sep)
    -- v1 += (((v0<<4) ^ (v0>>>5)) + v0) ^ (sum + key[(sum>>>11) & 3])
    add(n.mix .. "=" .. mixh(n.v0) .. sep)
    add(n.v1 .. "=" .. tobit(n.v1 .. "+" .. bxor(n.mix,
        tobit(n.sum .. "+" .. n.keys .. "[" .. band(rshift(n.sum, 11), 3) .. "+1]"))) .. sep)
    add("end" .. sep)
    add("for " .. n.byte .. "=0,3 do " .. n.bytes .. "[#" .. n.bytes .. "+1]=" ..
        band(rshift(n.v0, n.byte .. "*8"), 255) .. " end" .. sep)
    add("for " .. n.byte .. "=0,3 do " .. n.bytes .. "[#" .. n.bytes .. "+1]=" ..
        band(rshift(n.v1, n.byte .. "*8"), 255) .. " end" .. sep)
    add("end" .. sep)
    add("return " .. n.bytes .. p.space .. "end" .. sep)
    return out
end

local NATIVE_CDEF = "uint32_t ox_strkey(const uint8_t*,size_t,uint32_t); int ox_guard(void);" ..
    " uint32_t ox_build_expires(void);"

local function byte_numbers(text)
    local out = {}
    for i = 1, #text do out[i] = tostring(text:byte(i)) end
    return out
end

-- Source builds with --native-lib carry no key at all: the module derives it
-- (ox_strkey). The bootstrap below therefore cannot use quoted literals -- they
-- would have to be decrypted by the key it is about to fetch -- so every string
-- here is assembled from byte numbers, and the module is resolved next to the
-- chunk first, then by name (same rule as the VM loader).
local function native_key_bootstrap(names, native_key, guard)
    local out = {}
    local ffi_name, lib = names.module_ffi, names.module_lib
    local function bytes(text)
        return "string.char(" .. table.concat(byte_numbers(text), ",") .. ")"
    end
    local function add(text) out[#out + 1] = text .. ";" end
    add("local " .. ffi_name .. "=require(" .. bytes("ffi") .. ")")
    -- pcall and error are read from the environment before anything else runs,
    -- so a wrapper installed later cannot reach the loader's own calls.
    add("local pcall,error=_G[" .. bytes("pcall") .. "],_G[" .. bytes("error") .. "]")
    add("pcall(" .. ffi_name .. ".cdef," .. bytes(NATIVE_CDEF) .. ")")
    add("local " .. lib)
    add("do local ok,info=pcall(function() return debug.getinfo(1," .. bytes("S") .. ") end)");
    add(" if ok and info and info.source and info.source:sub(1,1)==" .. bytes("@") .. " then");
    add("  local s=info.source");
    add("  for k=#s,1,-1 do local c=s:sub(k,k)");
    add("   if c==" .. bytes("/") .. " or c==" .. bytes("\\") .. " then");
    add("    local ok2,l=pcall(" .. ffi_name .. ".load,s:sub(2,k).." .. bytes(native_key.lib) .. ")");
    add("    if ok2 then " .. lib .. "=l end break");
    add("  end end end end");
    add("if not " .. lib .. " then local ok,l=pcall(" .. ffi_name .. ".load," .. bytes(native_key.lib) .. ") if ok then " .. lib .. "=l end end")
    -- dlopen without a slash searches the system paths, not the working
    -- directory, so the last attempt is the name relative to `.`.
    add("if not " .. lib .. " then local ok,l=pcall(" .. ffi_name .. ".load," .. bytes(".") ..
        ".." .. bytes("/") .. ".." .. bytes(native_key.lib) .. ") if ok then " .. lib .. "=l end end");
    add("if not " .. lib .. " then error(" .. bytes("native module required") .. ") end")
    add(lib .. ".ox_guard()")
    -- Two things end the key here instead of in a readable error: a host that
    -- wraps pcall/error in Lua (string.dump only succeeds on Lua functions, so
    -- the wrapper is visible) and a module whose lease has run out. Either way
    -- the words below are shifted, every literal decrypts to garbage, and the
    -- artifact looks damaged rather than disabled.
    -- A Lua table masquerading as the library (a stub ox_strkey returning
    -- the real words from a closure) is not the module: ffi functions are
    -- cdata. Folding that verdict into __bad poisons the key the same way
    -- the wrapper check below does.
    local bad_expr = "type(" .. lib .. ".ox_strkey)~=" .. bytes("cdata")
    if guard then
        bad_expr = "(" .. bad_expr ..
            " or (type(string[string.char(100,117,109,112)])==\"function\" and (pcall(string[string.char(100,117,109,112)],pcall) or pcall(string[string.char(100,117,109,112)],error))))"
    end
    add("local __bad=" .. bad_expr)
    add("if not __bad then local ok,v=pcall(function() return " .. lib ..
        ".ox_build_expires() end) if ok then local e=tonumber(v) or 0" ..
        " if e~=0 and e<=os.time() then __bad=true end end end")
    local salt = names.module_salt
    add("local " .. salt .. "=" .. bytes(native_key.salt))
    local words = {}
    for i = 1, 8 do words[i] = lib .. ".ox_strkey(" .. salt .. ",16," .. (i - 1) .. ")" end
    add("local " .. names.key .. "={" .. table.concat(words, ",") .. "}")
    add("if __bad then " .. names.key .. "[1]=" .. names.key .. "[1]+1 end")
    return out
end

local function string_decoder(names, key, seed, cipher, native_key, guard, dialect_mode)
    local state = math.floor(math.abs(seed or 1)) % 2147483647
    if state == 0 then state = 1 end
    local function rand(limit)
        state = (state * 48271) % 2147483647
        return state % limit + 1
    end
    local function pick(list) return list[rand(#list)] end
    local function gap() return pick({ "", " ", "  ", "\n", "\n  ", " " }) end
    -- Some joins need at least one space, otherwise `repeat` glues itself to the
    -- next statement and `return x` to the closing `end`.
    local function space() return pick({ " ", "  ", "\n", "\n  " }) end
    local function stop() return pick({ ";", "; ", ";\n", "; " }) end
    local function step(text) return text .. stop() .. gap() end
    local function shuffled(list)
        local copy = {}
        for i = 1, #list do copy[i] = list[i] end
        for i = #copy, 2, -1 do
            local j = rand(i)
            copy[i], copy[j] = copy[j], copy[i]
        end
        return copy
    end
    -- No decimal or hexadecimal constant of the algorithm reaches the artifact.
    local function const(value) return spelled(value, rand) end

    local b, c = names.bit, names.char
    local s, x = names.state, names.words
    local pos, ctr, stream, round = names.pos, names.ctr, names.stream, names.round
    local n0, n1, n2 = names.n0, names.n1, names.n2
    local entry, data, result = names.entry, names.payload, names.bytes
    local index, word = names.index, names.word
    local out = {}
    local function add(text) out[#out + 1] = text end

    add("local " .. c .. "," .. names.concat .. "=string.char,table.concat" .. stop() .. gap())
    -- Arithmetic mod-2^32 twin, shared by the dialects with no builtin bit
    -- library (CfxLua, Lua 5.2/5.3) and by the Lua 5.1 branch on hosts without
    -- LuaJIT's `bit`. The cipher only ever sees unsigned 32-bit words, where
    -- every field below is exact. Every structural choice is drawn per build --
    -- the loop skeleton, the table construction, the member order, the
    -- fallback order (5.1), the constant spellings -- on top of the per-build
    -- local names, so two releases built from different programs share no
    -- skeleton text either (the release gate measures byte runs).
    local ws = function() return pick({ " ", "  ", "\n ", "\n  " }) end
    local u32 = function() return pick({ "4294967296", "2^32", "0x100000000" }) end
    local u32m1 = function() return pick({ "4294967295", "2^32-1", "0xFFFFFFFF" }) end
    local ta, tc, tr, ts2, tx, ty, ti =
        names.twin_a, names.twin_c, names.twin_r, names.twin_s2,
        names.twin_x, names.twin_y, names.twin_i
    local function word_scan(kind)
        local cmp = kind == "band"
            and pick({ tx .. "==1 and " .. ty .. "==1", "1==" .. tx .. " and 1==" .. ty })
            or pick({ tx .. "~=" .. ty, ty .. "~=" .. tx })
        local inner = table.concat({
            "local ", tx, ",", ty, "=", ta, "%2,", tc, "%2 if ", cmp,
            " then ", tr, "=", tr, "+", ts2, " end ",
            ta, "=(", ta, "-", tx, ")/2 ", tc, "=(", tc, "-", ty, ")/2 ", ts2, "=", ts2,
            pick({ "*2", "* 2" }),
        })
        local skeletons = {
            table.concat({ "local ", tr, ",", ts2, "=0,1 for ", ti, "=1,32 do ", inner,
                " end return ", tr, " end" }),
            table.concat({ "local ", tr, ",", ts2, "=0,1 local ", ti, "=32 while ", ti, ">0 do ", ti, "=", ti, "-1 ", inner,
                " end return ", tr, " end" }),
            table.concat({ "local ", tr, ",", ts2, "=0,1 local ", ti, "=0 repeat ", inner, " ", ti, "=", ti, "+1",
                " until ", ti, "==32 return ", tr, " end" }),
        }
        return { kind, "function(" .. ta .. "," .. tc .. ") " .. pick(skeletons) }
    end
    local rp = pick({ "a", "c", "x" })
    local np = pick({ "n", "k", "s" })
    local function rol_text()
        local p1, n32 = u32(), pick({ "32-" .. np, "32 - " .. np })
        local body = pick({
            table.concat({ "((", rp, "*2^", np, ")%", p1, ")+math.floor(", rp, "/2^(", n32, "))" }),
            table.concat({ "math.floor(", rp, "/2^(", n32, "))+((", rp, "*2^", np, ")%", p1, ")" }),
        })
        return { "rol", "function(" .. rp .. "," .. np .. ") return " .. body .. " end" }
    end
    local function rshift_text()
        return { "rshift", "function(" .. rp .. "," .. np .. ") return math.floor(" .. rp .. "/2^" .. np .. ") end" }
    end
    local function lshift_text()
        return { "lshift", "function(" .. rp .. "," .. np .. ") return (" .. rp .. "*2^" .. np .. ")%" .. u32() .. " end" }
    end
    local function tobit_text()
        return { "tobit", "function(" .. rp .. ") return " .. rp .. "%" .. u32() .. " end" }
    end
    -- One of two constructions: a constructor literal with shuffled member
    -- order, or an IIFE that binds members to a table local and returns it.
    local function twin_table()
        local members = { word_scan("band"), word_scan("bxor"), rol_text(), rshift_text(), lshift_text(), tobit_text() }
        if pick({ 1, 2 }) == 1 then
            local parts = {}
            for _, m in ipairs(shuffled(members)) do parts[#parts + 1] = m[1] .. "=" .. m[2] end
            return "{" .. table.concat(parts, ws() .. "," .. ws()) .. ws() .. "}"
        end
        local tbl = names.twin_t
        local lines = { "(function() local ", tbl, "={} " }
        for _, m in ipairs(shuffled(members)) do
            lines[#lines + 1] = tbl .. "." .. m[1] .. "=" .. m[2] .. ws() .. " "
        end
        local return_pairs = {}
        for _, m in ipairs(members) do return_pairs[#return_pairs + 1] = m[1] .. "=" .. tbl .. "." .. m[1] end
        lines[#lines + 1] = "return {" .. table.concat(shuffled(return_pairs), ws() .. "," .. ws()) .. ws() .. "} end)()"
        return table.concat(lines)
    end
    -- A builtin-library shim table (LuaJIT `bit` or Lua 5.2's `bit32`): the
    -- rotation member is spelled for the library in play, the mask constant is
    -- picked per build, and the member order is shuffled per build.
    local function shim_table(lib)
        local rot = lib == "bit32" and "lrotate" or "rol"
        local members = {
            "band=" .. lib .. ".band", "bxor=" .. lib .. ".bxor",
            "rol=" .. lib .. "." .. rot,
            "rshift=" .. lib .. ".rshift", "lshift=" .. lib .. ".lshift",
            "tobit=function(v)return " .. lib .. ".band(v," .. u32m1() .. ")end",
        }
        return "{" .. table.concat(shuffled(members), ws() .. "," .. ws()) .. "}"
    end
    if dialect_mode == "luau" then
        -- A Luau host has bit32, not LuaJIT's bit: same mod-2^32 arithmetic
        -- (both rshift are logical), spelled through a small shim table so
        -- the cipher text below stays exactly as generated. A host without
        -- bit32 (a Lua 5.1 host running this dialect) degrades to `bit`, and
        -- a host with neither to the arithmetic twin below -- the cipher
        -- works everywhere instead of dying on a missing member.
        add("local " .. b .. "=(bit32 and " .. ws() .. shim_table("bit32")
            .. ws() .. "or" .. ws()
            .. "(bit and " .. ws() .. shim_table("bit") .. ws()
            .. "or" .. ws() .. twin_table() .. ")" .. ws() .. ")" .. stop() .. gap())
    elseif dialect_mode == "lua52" or dialect_mode == "lua53" or dialect_mode == "cfxlua" then
        add("local " .. b .. "=" .. twin_table() .. stop() .. gap())
    else
        -- Lua 5.1 hosts are expected to carry LuaJIT's `bit`; a host without
        -- it (a GLua-shaped host that never got the library, a 5.1 with no
        -- bit shim) falls back to bit32 and then to the arithmetic twin --
        -- the cipher must run everywhere a hidden build is expected to. The
        -- fallback order is drawn per build.
        local order = pick({ 1, 2 }) == 1 and { "bit", "bit32" } or { "bit32", "bit" }
        local function chain(slot)
            local lib = order[slot]
            if lib then
                return "(" .. lib .. " and " .. ws() .. shim_table(lib) .. ws() .. "or" .. ws() .. chain(slot + 1) .. ")"
            end
            return twin_table()
        end
        add("local " .. b .. "=" .. chain(1) .. stop() .. gap())
    end

    add("local " .. names.band .. "," .. names.bxor .. "," .. names.rol .. "," .. names.rshift ..
        "=" .. b .. ".band," .. b .. ".bxor," .. b .. ".rol," .. b .. ".rshift" .. stop() .. gap())
    -- The XTEA variant shifts left; bind it only when that cipher is in play so
    -- a ChaCha build does not carry an unused name.
    if (cipher and cipher.kind or "chacha") == "xtea" then
        add("local " .. names.lshift .. "=" .. b .. ".lshift" .. stop() .. gap())
    end
    if native_key then
        for _, line in ipairs(native_key_bootstrap(names, native_key, guard)) do add(line) end
    else
        local key_values = {}
        for i = 1, #key do key_values[i] = const(key[i]) end
        add("local " .. names.key .. "={" .. table.concat(key_values, ",") .. "}" .. stop() .. gap())
    end

    local kind = (cipher and cipher.kind) or "chacha"
    if kind == "xtea" then
        for _, line in ipairs(xtea_block_lines({
            names = names, bit = b, key = names.key, const = const,
            delta = xtea.DELTA, stop = stop(), gap = gap(), space = space(),
        })) do
            add(line)
        end
    end
    if kind ~= "xtea" then
        -- Quarter round: the four add/xor/rotate steps, with the rotations spelled
        -- differently in every build. Only the ChaCha branch uses them.
        local rotations = {
            { "16", "2^4", "4*4", "0x10" },
            { "12", "3*4", "0x0c", "16-4" },
            { "8", "2^3", "4*2", "0x08" },
            { "7", "3+4", "0x07", "14/2" },
        }
        local qa, qb, qc, qd = names.qa, names.qb, names.qc, names.qd
        local function add_step(target, delta)
            return s .. "[" .. target .. "]=" .. b .. ".tobit(" .. s .. "[" .. target .. "]+" ..
                s .. "[" .. delta .. "])"
        end
        local function xor_step(target, source, rotation)
            return s .. "[" .. target .. "]=" .. names.rol .. "(" .. names.bxor .. "(" ..
                s .. "[" .. target .. "]," .. s .. "[" .. source .. "])," .. rotation .. ")"
        end
        add("local function " .. names.qr .. "(" .. s .. "," .. qa .. "," .. qb .. "," .. qc .. "," ..
            qd .. ")" .. gap())
        add(step(add_step(qa, qb)))
        add(step(xor_step(qd, qa, pick(rotations[1]))))
        add(step(add_step(qc, qd)))
        add(step(xor_step(qb, qc, pick(rotations[2]))))
        add(step(add_step(qa, qb)))
        add(step(xor_step(qd, qa, pick(rotations[3]))))
        add(step(add_step(qc, qd)))
        add(xor_step(qb, qc, pick(rotations[4])) .. gap() .. "end" .. stop() .. gap())

        -- One ChaCha20 block: state words, twenty rounds, little-endian output.
        local b0, b1, b2, bctr = names.b0, names.b1, names.b2, names.bctr
        -- 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 ("expand 32-byte k")
        local sigma = (cipher and cipher.constants) or { 1634760805, 857760878, 2036477234, 1797285236 }
        add("local function " .. names.block .. "(" .. b0 .. "," .. b1 .. "," .. b2 .. "," .. bctr .. ")" ..
            gap())
        local words = {}
        for i = 1, 4 do words[i] = const(sigma[i]) end
        for i = 1, #key do words[#words + 1] = names.key .. "[" .. i .. "]" end
        words[#words + 1] = bctr
        words[#words + 1] = b0
        words[#words + 1] = b1
        words[#words + 1] = b2
        if pick({ 1, 2 }) == 1 then
            add("local " .. x .. "={" .. table.concat(words, ",") .. "}" .. stop() .. gap())
        else
            add("local " .. x .. "={}" .. stop() .. gap())
            for _, at in ipairs(shuffled({ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 })) do
                add(x .. "[" .. at .. "]=" .. words[at] .. stop() .. gap())
            end
        end
        -- Relabel the state slots per build: logical word i lives in physical
        -- slot perm[i]. ChaCha is equivariant under relabelling, so the rounds
        -- below run on permuted indices and the feed-forward maps back; the
        -- canonical {1,5,9,13} quadruples never appear in the text, which is
        -- what a reader pattern-matches first.
        local perm = shuffled({ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 })
        add("local " .. names.perm .. "={" .. table.concat(perm, ",") .. "}" .. stop() .. gap())
        add("local " .. s .. "={}" .. stop() .. gap())
        add("for " .. index .. "=1,16 do " .. s .. "[" .. names.perm .. "[" .. index .. "]]=" .. b .. ".tobit(" .. x ..
            "[" .. index .. "]) end" .. stop() .. gap())

        -- Column and diagonal quarter-rounds touch disjoint state slots, so their
        -- order can be shuffled per build without changing the result.
        local columns = { { 1, 5, 9, 13 }, { 2, 6, 10, 14 }, { 3, 7, 11, 15 }, { 4, 8, 12, 16 } }
        local diagonals = { { 1, 6, 11, 16 }, { 2, 7, 12, 13 }, { 3, 8, 9, 14 }, { 4, 5, 10, 15 } }
        local function quarter_rounds()
            local parts = {}
            for _, set in ipairs(shuffled(columns)) do
                parts[#parts + 1] = names.qr .. "(" .. s .. "," .. perm[set[1]] .. "," .. perm[set[2]] .. "," ..
                    perm[set[3]] .. "," .. perm[set[4]] .. ")"
            end
            for _, set in ipairs(shuffled(diagonals)) do
                parts[#parts + 1] = names.qr .. "(" .. s .. "," .. perm[set[1]] .. "," .. perm[set[2]] .. "," ..
                    perm[set[3]] .. "," .. perm[set[4]] .. ")"
            end
            return table.concat(parts, pick({ ";", "; ", ";" }))
        end
        local double_rounds = (cipher and cipher.rounds) or 10
        local rounds = pick({ 1, 2, 3 })
        if rounds == 1 then
            add("for " .. round .. "=1," .. const(double_rounds) .. " do " .. quarter_rounds() .. " end" ..
                stop() .. gap())
        elseif rounds == 2 then
            add("local " .. round .. "=" .. const(double_rounds) .. stop() .. gap())
            add("while " .. round .. ">0 do " .. round .. "=" .. round .. "-1" .. stop() .. gap() ..
                quarter_rounds() .. gap() .. "end" .. stop() .. gap())
        else
            add("for " .. round .. "=0," .. const(double_rounds - 1) .. " do " .. quarter_rounds() .. " end" ..
                stop() .. gap())
        end

        if pick({ 1, 2 }) == 1 then
            add("local " .. result .. "={}" .. stop() .. gap())
            add("for " .. index .. "=1,16 do local " .. word .. "=" .. b .. ".tobit(" .. s .. "[" .. names.perm .. "[" .. index ..
                "]]+" .. b .. ".tobit(" .. x .. "[" .. index .. "]))" .. stop() .. gap())
            add("for " .. names.j .. "=0,3 do " .. result .. "[(" .. index .. "-1)*4+" .. names.j .. "+1]=" ..
                names.band .. "(" .. names.rshift .. "(" .. word .. "," .. names.j .. "*8),255) end" ..
                stop() .. gap() .. "end" .. stop() .. gap())
        else
            add("local " .. result .. "={}" .. stop() .. gap())
            add("for " .. index .. "=1,16 do local " .. word .. "=" .. b .. ".tobit(" .. s .. "[" .. names.perm .. "[" .. index ..
                "]]+" .. b .. ".tobit(" .. x .. "[" .. index .. "]))" .. stop() .. gap())
            for shift = 0, 3 do
                add(result .. "[#" .. result .. "+1]=" .. names.band .. "(" ..
                    (shift == 0 and word or (names.rshift .. "(" .. word .. "," .. shift * 8 .. ")")) ..
                    ",255)" .. stop() .. gap())
            end
            add("end" .. stop() .. gap())
        end
        add("return " .. result .. space() .. "end" .. stop() .. gap())
    end

    -- decode(e): e = {nonce0, nonce1, nonce2, ciphertext}
    add("local function " .. names.decode .. "(" .. entry .. ")" .. gap())
    local layout = pick({ 1, 2, 3 })
    if layout == 1 then
        add("local " .. data .. "=" .. entry .. "[4]" .. stop() .. gap())
        add("local " .. n0 .. "," .. n1 .. "," .. n2 .. "=" .. entry .. "[1]," .. entry .. "[2]," ..
            entry .. "[3]" .. stop() .. gap())
    elseif layout == 2 then
        add("local " .. data .. "," .. n0 .. "," .. n1 .. "," .. n2 .. "=" .. entry .. "[4]," ..
            entry .. "[1]," .. entry .. "[2]," .. entry .. "[3]" .. stop() .. gap())
    else
        add("local " .. n0 .. "=" .. entry .. "[1]" .. stop() .. gap())
        add("local " .. data .. "=" .. entry .. "[4]" .. stop() .. gap())
        add("local " .. n2 .. "=" .. entry .. "[3]" .. stop() .. gap())
        add("local " .. n1 .. "=" .. entry .. "[2]" .. stop() .. gap())
    end
    add("local " .. result .. "," .. pos .. "," .. ctr .. "={},1,0" .. stop() .. gap())
    local inner = pick({ 1, 2 })
    local function keystream()
        local parts = { "local " .. stream .. "=" .. names.block .. "(" .. n0 .. "," .. n1 .. "," .. n2 ..
            "," .. ctr .. ")" .. stop() .. gap() }
        if inner == 1 then
            parts[#parts + 1] = "for " .. index .. "=1,64 do if " .. pos .. ">#" .. data ..
                " then break end" .. stop() .. gap()
            parts[#parts + 1] = result .. "[" .. pos .. "]=" .. c .. "(" .. names.bxor .. "(" .. data ..
                ":byte(" .. pos .. ")," .. stream .. "[" .. index .. "]))" .. stop() .. gap()
            parts[#parts + 1] = pos .. "=" .. pos .. "+1 end" .. stop()
        else
            local count = names.count
            parts[#parts + 1] = "local " .. count .. "=#" .. data .. "-" .. pos .. "+1" .. stop() .. gap()
            parts[#parts + 1] = "if " .. count .. ">64 then " .. count .. "=64 end" .. stop() .. gap()
            parts[#parts + 1] = "for " .. index .. "=1," .. count .. " do " .. result .. "[" .. pos .. "]=" ..
                c .. "(" .. names.bxor .. "(" .. data .. ":byte(" .. pos .. ")," .. stream .. "[" ..
                index .. "]))" .. stop() .. gap()
            parts[#parts + 1] = pos .. "=" .. pos .. "+1 end" .. stop()
        end
        return table.concat(parts)
    end
    local bump = ctr .. "=" .. ctr .. "+1" .. stop()
    if pick({ 1, 2 }) == 1 then
        add("while " .. pos .. "<=#" .. data .. " do" .. space() .. keystream() .. gap() .. bump ..
            gap() .. "end" .. stop() .. gap())
    else
        add("repeat" .. space() .. keystream() .. gap() .. bump .. gap() .. "until " .. pos .. ">#" ..
            data .. stop() .. gap())
    end
    add("return " .. names.concat .. "(" .. result .. ") end" .. stop() .. gap())
    return table.concat(out)
end

-- Ciphertext is stored as a decimal-escaped string literal: compact, and it
-- no longer looks like a numeric byte array that naive tooling treats as data.
local function data_entry(value, nonce, key, bit, cipher, coder)
    -- The cipher is drawn per build (ChaCha with its own round count and state
    -- constants, or XTEA-CTR), so the entry format stays the same while the
    -- bytes behind it do not: one decryptor script does not fit two releases.
    local function seal()
        if cipher.kind == "xtea" then return xtea.encrypt(value, key, nonce, bit) end
        return encrypt_bytes(value, key, nonce, bit, cipher)
    end
    local sealed = seal()
    -- The bytes are the same either way; the form they are written in is drawn
    -- per build (tools/literals.lua), so a `\ddd` extractor no longer reads a
    -- whole table and two releases do not share its shape.
    local text = coder and coder(sealed) or bytes_literal(sealed)
    return string.format("{%d,%d,%d,%s}", nonce[1], nonce[2], nonce[3], text)
end

local function junk_blocks(count, seed, used)
    local out, state = {}, seed % 65521
    local function random(limit)
        state = (state * 25173 + 13849) % 65521
        return state % limit + 1
    end
    local new_name = name_factory(seed, used)
    -- The blocks are strung together by one modulus, so it is spelled once and
    -- referred to by name: repeating `65521` ninety times would be both a
    -- signature and a size hit.
    local modulus = new_name()
    local function modulus_header()
        local header_state = seed % 65521
        local function draw(limit)
            header_state = (header_state * 25173 + 13849) % 65521
            return header_state % limit + 1
        end
        return "local " .. modulus .. "=" .. spelled(65521, draw) .. ";" .. "\n"
    end
    for _ = 1, count do
        local x, gate, fn, index = new_name(), new_name(), new_name(), new_name()
        local a, b, c = random(997) + 3, random(991) + 5, random(983) + 7
        local m, n = random(89) + 7, random(83) + 9
        local variant = random(3)
        if variant == 1 then
            out[#out + 1] = string.format(
                "do local %s=(%d+%d)*%d%%%d;local %s=...;for %s=1,%d do " ..
                "if %s then %s=(%s*%d+%d)%%%d else %s=(%s+%d)%%%d end end;" ..
                "if %s and %s%%%d==%d then %s=(%s*%d+%d)%%%d end end;\n",
                x, a, b, c, 65521, gate, index, random(5) + 2,
                gate, x, x, random(17) + 2, random(97) + 3, 65521,
                x, x, random(127) + 3, 65521,
                gate, x, m, random(m) - 1, x, x, random(13) + 2, random(89) + 5, 65521)
        elseif variant == 2 then
            out[#out + 1] = string.format(
                "do local %s=(%d*%d+%d)%%%d;local %s=...;local %s=%d;repeat " ..
                "%s=(%s*%d+%d)%%%d;%s=%s-1 until %s==0;if %s and %s%%%d~=%d then " ..
                "local function %s(%s)return (%s*%d+%d)%%%d end;%s=%s(%s) end end;\n",
                x, a, b, c, 65521, gate, index, random(4) + 2,
                x, x, random(19) + 2, random(101) + 3, 65521,
                index, index, index,
                gate, x, m, random(m) - 1,
                fn, index, index, random(23) + 2, random(109) + 7, 65521, x, fn, x)
        else
            out[#out + 1] = string.format(
                "do local %s=(%d-%d)*%d%%%d;local %s=...;for %s=%d,%d do " ..
                "%s=(%s+%s*%d+%d)%%%d;if %s and %s==%d then %s=(%s-%d)%%%d end end;" ..
                "if not %s and %s%%%d==%d then %s=(%s*%d+%d)%%%d end end;\n",
                x, a, b, c, 65521, gate, index, random(2), random(4) + 4,
                x, x, index, random(17) + 2, random(97) + 3, 65521,
                gate, index, random(4), x, x, random(131) + 5, 65521,
                gate, x, n, random(n) - 1, x, x, random(17) + 2, random(89) + 3, 65521)
        end
    end
    local text = table.concat(out)
    -- The junk text has no string literals, so the literal modulus can simply
    -- be replaced by the name holding its value.
    text = text:gsub("65521", modulus)
    return modulus_header() .. text
end


function M.obfuscate(source, options)
    assert(type(source) == "string", "source must be a string")
    options = options or {}
    local supplied_seed = tonumber(options.seed)
    if options.seed ~= nil and not supplied_seed then error("seed must be numeric", 2) end
    -- A seed usually means "reproducible build", and then the string key and
    -- nonces are derived from it. Callers that only pin the structure (the
    -- second pass of --native-runtime, which must reproduce the same interpreter
    -- header) ask for fresh key material instead: a 31-bit seed is not a key.
    local reproducible = supplied_seed ~= nil and not options.entropy_keys
    local seed = supplied_seed or random_seed(source)
    seed = math.floor(math.abs(seed)) % 2147483647
    if seed == 0 then seed = 1 end
    local cosmetic_seed = (seed * 131 + source_digest(source)) % 2147483647
    if cosmetic_seed == 0 then cosmetic_seed = 1 end

    -- Phase 3b, --precheck: capture the marked functions against the
    -- pristine source (before any of the rewrites below run), twice, in
    -- sandboxes. The result rides into vm.emit as a build input; the
    -- artifact carries the copies and folds their returns into the
    -- payload key. A capture failure is a loud build error naming the
    -- function, never a silent skip.
    local precheck_result
    if options.precheck and not options.flow then
        error("precheck needs VM mode: the payload is virtualized, " ..
            "source-level obfuscation has nothing to gate", 2)
    end
    if options.precheck then
        local prepared, why = require("tools.precheck").prepare(
            source, seed, options.precheck,
            options.source_name or options.name or "input")
        if not prepared then error(why, 2) end
        precheck_result = prepared
    end

    -- Phase 3c, --tamper-probes: no host evaluation at build time (every
    -- honest answer is the predicate's `true`, folded like the
    -- anti-emulator checks). validate() already ran in resolve_options;
    -- prepare() derives the salts and the sum the payload key adds. The
    -- chunks themselves ride into vm.emit and are resolved per dialect at
    -- emission time.
    local probes_result
    if options.tamper_probes and not options.flow then
        error("tamper-probes need VM mode: the payload is virtualized, " ..
            "source-level obfuscation has nothing to gate", 2)
    end
    if options.tamper_probes then
        local prepared, why = require("tools.probes").prepare(options.tamper_probes, seed)
        if not prepared then error(why, 2) end
        probes_result = prepared
    end

    local mangle_numbers = options.mangle_numbers ~= false
    -- The token-level pre-passes below speak Lua 5.1 only (tools.lexer);
    -- on a Luau source they would choke on types/interpolation. The VM
    -- pipeline spells numbers itself, so skipping them loses cosmetics,
    -- not protection.
    if options.flow and mangle_numbers and options.dialect ~= "luau"
        and options.dialect ~= "lua52" and options.dialect ~= "lua53" and options.dialect ~= "cfxlua" then
        local source_tokens = lex(source)
        numbers.mutate(source_tokens, seed)
        source = to_source(source_tokens)
    end

    local emit_info
    local inline_source_stats
    local unroll_source_stats
    local mba_source_stats
    if options.flow then
        if options.dialect ~= "luau" and options.dialect ~= "lua52"
            and options.dialect ~= "lua53" and options.dialect ~= "cfxlua" then
            -- Dirt goes in before compilation, so it ends up inside the
            -- payload instead of next to it in the wrapper. (Skipped for
            -- Luau: source-level only, the VM carries its own decoys.)
            source = require("tools.luaobfuscator.dirt").apply(source, seed, options.dirt or "light")
        end
        local vm = require("tools.luavm")
        local program = vm.compile(source, options.dialect, options.inline, options.unroll, options.mba)
        source, emit_info = vm.emit(program, options.name or "=(obfuscated)", {
            seed = seed,
            max_steps = options.max_steps,
            debug_symbols = options.debug_symbols,
            dynamic_compiler = options.dynamic_compiler,
            shuffle_blocks = options.shuffle_blocks,
            hide_runtime = options.hide_runtime,
            anti_debug = options.anti_debug,
            line_numbers = options.line_numbers,
            payload_frames = options.payload_frames,
            payload_frame_bytes = options.payload_frame_bytes,
            code_cache = options.code_cache,
            string_cache = options.string_cache,
            strings = options.strings,
            junk_protos = options.junk_protos,
            live_decoys = options.live_decoys,
            layers = options.layers,
            payload_stages = options.payload_stages,
            dialect = options.dialect,
            obfuscate_loader = options.obfuscate_loader,
            bind_probe = options.bind_probe,
            bind_expect = options.bind_expect,
            anti_emulator = options.anti_emulator,
            native = options.native,
            pure_online = options.pure_online,
            secure_online = options.secure_online,
            superops = options.superops,
            dispatch = options.dispatch,
            self_hash = options.self_hash,
            proto_chain = options.proto_chain,
            carry_pct = options.carry_pct,
            carry_hoist = options.carry_hoist,
            -- Plumbing only (VM 1c): the resolved preset reaches the emitter
            -- so the secure tier (max/secure_online/pure_online) can gate
            -- meta-instructions. Never reinterpreted elsewhere.
            preset = options.preset,
            -- Phase 2a: per-proto tier map (innermost interval per line), or
            -- nil for attribute-free builds, which must stay byte-identical.
            tiers = options.tiers,
            -- Phase 3b: the captured marked functions (see above). nil when
            -- --precheck was not passed; the emitter draws nothing then.
            precheck = precheck_result,
            -- Phase 3c: the requested probes with their derived salts and
            -- offset (see above). nil when --tamper-probes was not passed.
            tamper_probes = probes_result,
            -- Phase 3d: the deser loader flag. A plain boolean; the emitter
            -- materializes the serialized loader program only for the
            -- secure tier. nil when --deser-vm was not passed.
            deser_vm = options.deser_vm,
            -- PR-A: bind string decryption to the per-run word. On by
            -- default in the max preset; with it unset the emitted bytes
            -- are exactly what they were before the flag existed.
            bind_strings = options.bind_strings,
            -- --bind-digest: the slice fingerprints, the canaries and the
            -- fetch-time check all live in the VM emission; see luavm.lua.
            bind_digest = options.bind_digest,
            -- PR-C: --stateful-decode, chain pad for the load-time strings
            -- (pool + load-time constants). Opt-in; off by default.
            stateful_decode = options.stateful_decode,
            -- --pdb-footer (docs/pdb.md §6): the runtime footer, and the
            -- build's own mark to print in it. Both are resolved by
            -- luaprotect (the emitter never computes a mark); nil here keeps
            -- the emission byte-identical to a build without the flag.
            pdb_footer = options.pdb_footer,
            pdb_footer_fp = options.pdb_footer_fp,
        })
    end

    -- Phase 4a, source-level inline (NONE/plain halves and --vm off builds):
    -- the pass runs on the compiler AST, then a minimal Lua 5.1 printer
    -- writes the program back. dialect is lua51 here (luaprotect refuses the
    -- combination otherwise). A parse failure is a loud build error: an
    -- inline build that cannot run the pass inlines nothing, silently.
    if options.inline and not options.flow then
        local printed, stats = require("tools.inline").apply_to_source(source, options)
        source = printed
        inline_source_stats = stats
    end

    -- Phase 4b, source-level unroll: same pipeline position, and inline
    -- runs first, unroll second (matching the VM path's fixed order).
    if options.unroll and not options.flow then
        local printed, stats = require("tools.unroll").apply_to_source(source, options)
        source = printed
        unroll_source_stats = stats
    end

    -- Phase 4d, source-level mba: same pipeline position, running after
    -- inline and unroll (matching the VM path's fixed order). Lua 5.1
    -- only, like inline/unroll (luaprotect refuses the combination
    -- otherwise); the rewrites that need bitwise operators are refused
    -- and counted there (skipped_dialect), bnot excepted.
    if options.mba and not options.flow then
        local printed, stats = require("tools.mba").apply_to_source(source, options)
        source = printed
        mba_source_stats = stats
    end

    if options.cff and not options.flow then
        source = require("tools.luaobfuscator.cff").flatten(source, seed)
    end

    if options.opaque_predicates and not options.flow then
        local op = require("tools.luaobfuscator.opaque").generate(seed)
        if source:sub(1, 2) == "#!" then
            local nl = source:find("\n", 1, true)
            if nl then
                source = source:sub(1, nl) .. op .. " " .. source:sub(nl + 1)
            else
                source = source .. "\n" .. op
            end
        else
            source = op .. " " .. source
        end
    end

    if options.proxify and not options.flow then
        local px_tokens = lex(source)
        require("tools.luaobfuscator.proxify").mutate(px_tokens, seed)
        source = to_source(px_tokens)
    end

    if options.split_strings and not options.flow then
        local split_tokens = lex(source)
        require("tools.luaobfuscator.splitstrings").mutate(split_tokens, seed)
        source = to_source(split_tokens)
    end

    local tokens = lex(source)
    if options.rename_locals and not options.flow then
        require("tools.luaobfuscator.rename").rename(tokens, seed)
    end
    if mangle_numbers and not options.flow then numbers.mutate(tokens, seed) end
    local used, values, ids = {}, {}, {}
    local encrypt_strings = options.encrypt_strings or options.encode_strings
    local string_mode = options.string_mode
    if string_mode == nil then string_mode = "lazy" end
    if string_mode == "cached" then string_mode = "cache" end
    if string_mode ~= "inline" and string_mode ~= "cache" and string_mode ~= "lazy" then
        error("string_mode must be 'lazy', 'inline' or 'cache'", 2)
    end
    -- Very large literals dominate the output size (4 escaped bytes per input
    -- byte) and, in flow mode, they are generic runtime payload such as the
    -- embedded compiler. Leave those unencrypted unless the caller insists.
    local max_encrypt_bytes = tonumber(options.max_encrypt_bytes)
    if options.flow and max_encrypt_bytes == nil then max_encrypt_bytes = 4096 end
    for _, token in ipairs(tokens) do
        if token.kind == "word" then used[token.raw] = true end
        if encrypt_strings and (token.kind == "string" or token.kind == "longstring") then
            local value = token.kind == "string" and decode_quoted(token.raw, token) or decode_long(token.raw)
            if not max_encrypt_bytes or #value <= max_encrypt_bytes then
                local id = ids[value]
                if not id then
                    id = #values + 1
                    ids[value], values[id] = id, value
                end
                token.cache_id = id
            end
        end
    end

    local native_key = options.native_key
    if native_key then
        if type(native_key) ~= "table" then
            error("native_key must be a table ({ lib = ..., salt = ..., words = ... })", 2)
        end
        if type(native_key.lib) ~= "string" or native_key.lib == "" then
            error("native_key.lib must be a module name", 2)
        end
        if type(native_key.salt) ~= "string" or #native_key.salt ~= 16 then
            error("native_key.salt must be 16 bytes", 2)
        end
        if type(native_key.words) ~= "table" or #native_key.words ~= 8 then
            error("native_key.words must hold eight words", 2)
        end
        for i = 1, 8 do
            local w = native_key.words[i]
            if type(w) ~= "number" or w < 0 or w > 4294967295 then
                error("native_key.words[" .. i .. "] is out of range", 2)
            end
        end
    end
    local wanted_cipher = options.string_cipher
    if wanted_cipher ~= nil and wanted_cipher ~= "auto" and wanted_cipher ~= "chacha"
        and wanted_cipher ~= "xtea" then
        error("string_cipher must be 'auto', 'chacha' or 'xtea'", 2)
    end
    local wanted_literal = options.string_literal
    if wanted_literal ~= nil and wanted_literal ~= "auto" and not literals.bodies[wanted_literal]
        and wanted_literal ~= "split" and wanted_literal ~= "mixed" then
        error("string_literal must be 'auto', 'esc', 'raw', 'split' or 'mixed'", 2)
    end
    local names, key, bitlib, random_nonces, cipher, literal_coder
    if #values > 0 then
        local ok, module = pcall(require, "bit")
        if not ok then error("ChaCha20 string encryption requires LuaJIT's bit library", 2) end
        bitlib = module
        if native_key then
            -- The module derives the key at run time; the builder only needs the
            -- same bytes to encrypt with. The nonces do not come from the key,
            -- so they are still drawn per build: without this the native-key
            -- path hit a nil nonce source on every unseeded build.
            key = native_key.words
            if not reproducible then
                random_nonces = secure_random_bytes(#values * 12)
                if not random_nonces then error("secure random source unavailable for ChaCha20 nonces", 2) end
            end
        elseif reproducible then
            key = make_key(seed, source)
        else
            local key_bytes = secure_random_bytes(32)
            if not key_bytes then error("secure random source unavailable for ChaCha20 key generation", 2) end
            key = words_from_bytes(key_bytes)
            random_nonces = secure_random_bytes(#values * 12)
            if not random_nonces then error("secure random source unavailable for ChaCha20 nonces", 2) end
        end
        local new_name = name_factory(cosmetic_seed, used)
        local short_name = name_factory(cosmetic_seed + 17, used, 2, 3)
        -- Decoder locals get short per-build names (shared `used` set, no collisions).
        -- Cipher drawn per build (ChaCha rounds/constants or XTEA) unless pinned.
        local draw_state = cosmetic_seed
        local function draw(limit)
            draw_state = (draw_state * 48271) % 2147483647
            return draw_state % limit + 1
        end
        local wanted = options.string_cipher
        cipher = { kind = "chacha", rounds = 10 }
        if wanted == "xtea" or (wanted == nil or wanted == "auto") and draw(2) == 1 then
            cipher = { kind = "xtea" }
        elseif wanted == nil or wanted == "auto" then
            cipher.rounds = ({ 8, 10, 12 })[draw(3)]
            cipher.constants = {}
            for i = 1, 4 do cipher.constants[i] = draw(2147483646) end
        end
        literal_coder = literals.coder(draw, wanted_literal)
        names = {
            char = new_name(), concat = new_name(), bit = new_name(), band = new_name(),
            bxor = new_name(), rol = new_name(), rshift = new_name(), key = new_name(),
            cache = new_name(), qr = new_name(), block = new_name(), decode = new_name(),
            data = new_name(), get = new_name(),
            -- locals of the generated decoder body (short names, see above)
            state = short_name(), words = short_name(), bytes = short_name(),
            pos = short_name(), ctr = short_name(),
            stream = short_name(), word = short_name(), round = short_name(),
            index = short_name(), j = short_name(), count = short_name(),
            n0 = short_name(), n1 = short_name(), n2 = short_name(),
            entry = short_name(), payload = short_name(), qa = short_name(),
            qb = short_name(), qc = short_name(), qd = short_name(),
            b0 = short_name(), b1 = short_name(), b2 = short_name(),
            bctr = short_name(), perm = short_name(),
            -- the arithmetic bit twin (hosts with no bit/bit32): its locals
            -- are per-build names like every other decoder local, so the twin
            -- is exceptional text like the rest of the cipher.
            twin_a = short_name(), twin_c = short_name(), twin_r = short_name(),
            twin_s2 = short_name(), twin_x = short_name(), twin_y = short_name(), twin_i = short_name(), twin_t = short_name(),
            -- XTEA variant (the cipher is chosen per build)
            lshift = new_name(), k1 = short_name(), k2 = short_name(),
            k3 = short_name(), k4 = short_name(), v0 = short_name(),
            v1 = short_name(), sum = short_name(), byte = short_name(),
            mix = short_name(), keys = short_name(),
            -- native bootstrap (source builds with --native-lib)
            module_ffi = new_name(), module_lib = new_name(),
            module_salt = new_name(),
        }
    end

    local out, previous = {}, nil
    if names then
        out[#out + 1] = string_decoder(names, key, cosmetic_seed + 7, cipher, native_key, options.anti_debug,
            (options.dialect == "luau" or options.dialect == "lua52" or options.dialect == "lua53" or options.dialect == "cfxlua") and options.dialect or nil)
        local entries = {}
        for id, value in ipairs(values) do
            local nonce
            if reproducible then
                -- The nonces carry the source digest (cosmetic_seed), not the
                -- bare build seed: two programs built with the same seed would
                -- otherwise encrypt their fixed wrapper strings to identical
                -- header words (seed + id determines the nonce). Same source
                -- and same seed still reproduce byte for byte.
                nonce = make_nonce(cosmetic_seed, id)
            else
                local first = (id - 1) * 12 + 1
                nonce = nonce_from_bytes(random_nonces:sub(first, first + 11))
            end
            entries[id] = data_entry(value, nonce, key, bitlib, cipher, literal_coder)
        end
        out[#out + 1] = "local " .. names.data .. "={" .. table.concat(entries, ",") .. "};"
        -- lazy (default): decrypt a literal once, on first use, then memoize.
        -- cache: decrypt everything at startup (fastest, biggest plaintext
        --        exposure window). inline: decrypt at every use site (slowest,
        --        no plaintext cache at all).
        if string_mode == "cache" then
            out[#out + 1] = "local " .. names.cache .. "={};for i=1,#" .. names.data ..
                " do " .. names.cache .. "[i]=" .. names.decode .. "(" .. names.data .. "[i]) end;"
        elseif string_mode == "lazy" then
            out[#out + 1] = "local " .. names.cache .. "={};local function " .. names.get ..
                "(i)local v=" .. names.cache .. "[i];if v==nil then v=" .. names.decode .. "(" ..
                names.data .. "[i]);" .. names.cache .. "[i]=v end;return v end;"
        end
    end

    local junk_count = tonumber(options.junk_count or options.junk) or 0
    junk_count = math.floor(junk_count)
    if junk_count < 0 or junk_count > 100 then error("junk_count must be between 0 and 100", 2) end
    if junk_count > 0 then out[#out + 1] = junk_blocks(junk_count, cosmetic_seed, used) end

    for _, token in ipairs(tokens) do
        local text
        if token.cache_id and names then
            if string_mode == "cache" then
                text = "(" .. names.cache .. "[" .. token.cache_id .. "])"
            elseif string_mode == "lazy" then
                text = "(" .. names.get .. "(" .. token.cache_id .. "))"
            else
                text = "(" .. names.decode .. "(" .. names.data .. "[" .. token.cache_id .. "]))"
            end
        else
            text = token.replacement or token.raw
        end
        local current = { raw = text, kind = token.kind }
        if previous and lexer.needs_space(previous, current) then out[#out + 1] = " " end
        out[#out + 1] = text
        previous = current
    end

    local info = {
        mode = options.flow and "vm" or "source",
        string_mode = names and string_mode or "off",
        inline_stats = emit_info and emit_info.inline_stats or inline_source_stats or nil,
        unroll_stats = emit_info and emit_info.unroll_stats or unroll_source_stats or nil,
        mba_stats = emit_info and emit_info.mba_stats or mba_source_stats or nil,
        seed = seed,
        reproducible = reproducible,
        strings = #values,
        names = names,
        key = key,
        -- --native-runtime: the C header that carries the interpreter into the
        -- module; the caller writes it next to native/ox.c.
        native_inc = emit_info and emit_info.native_inc or nil,
        payload_inc = emit_info and emit_info.payload_inc or nil,
        payload_data = emit_info and emit_info.payload_data or nil,
        -- --native-num: the region table as C data, plus the digest the module
        -- has to hand back and the count for the build summary.
        num_inc = emit_info and emit_info.num_inc or nil,
        num_regions = emit_info and emit_info.num_regions or nil,
        -- How many of them left the payload (--native-num hide): the build
        -- summary says so, because "no region was hidden" and "the flag was
        -- ignored" would otherwise look the same.
        num_hidden = emit_info and emit_info.num_hidden or nil,
        num_digest = emit_info and emit_info.num_digest or nil,
        -- The digest that header says the module was built with; the builder
        -- compares it with the module after the rebuild it asked for.
        payload_digest = emit_info and emit_info.payload_digest or nil,
        -- Which stream the string decoder got: "chacha" or "xtea" (nil when the
        -- artifact carried no strings at all).
        cipher = cipher and cipher.kind or nil,
        cipher_rounds = cipher and cipher.rounds or nil,
        -- Which literal forms the decoder's ciphertext was written in.
        literal_codes = literal_coder and literal_coder.label or nil,
    }
    -- Algorithm constants that would be byte-identical in every build are
    -- spelled as per-build arithmetic in the finished text.
    return spell_constants(table.concat(out), cosmetic_seed + 23), info
end

M.lex = lex

if ... ~= "tools.luaobfuscator" then
    local input, output, flow, seed, max_steps
    local encrypt_strings, junk_count, rename_locals = true, 8, true
    local string_mode = "lazy"
    local dirt_level
    local debug_symbols, dynamic_compiler, mangle_numbers, shuffle_blocks = false, true, true, true
    local function usage()
        io.stderr:write("Usage: luajit tools/luaobfuscator.lua <input.lua> [-o output.lua] [--seed N] [--junk N] [--flow] [--max-steps N] [--debug-symbols] [--no-dynamic-compiler] [--no-shuffle-blocks] [--no-mangle-numbers] [--string-mode lazy|inline|cache] [--dirt off|light|heavy] [--no-encrypt-strings] [--no-rename-locals]\n")
    end
    local i = 1
    while i <= #arg do
        local a = arg[i]
        if a == "-o" or a == "--output" or a == "--seed" or a == "--junk" or a == "--max-steps" then
            i = i + 1
            if not arg[i] then usage(); os.exit(2) end
            if a == "-o" or a == "--output" then output = arg[i]
            elseif a == "--seed" then seed = tonumber(arg[i]); if not seed then usage(); os.exit(2) end
            elseif a == "--junk" then junk_count = tonumber(arg[i]); if not junk_count then usage(); os.exit(2) end
            else max_steps = tonumber(arg[i]); if not max_steps then usage(); os.exit(2) end end
        elseif a == "--flow" then flow = true
        elseif a == "--dirt" then
            i = i + 1
            if arg[i] ~= "off" and arg[i] ~= "light" and arg[i] ~= "heavy" then usage(); os.exit(2) end
            dirt_level = arg[i]
        elseif a == "--debug-symbols" then debug_symbols = true
        elseif a == "--no-dynamic-compiler" then dynamic_compiler = false
        elseif a == "--no-shuffle-blocks" then shuffle_blocks = false
        elseif a == "--no-mangle-numbers" then mangle_numbers = false
        elseif a == "--mangle-numbers" then mangle_numbers = true
        elseif a == "--string-mode" or a == "--strings" then
            i = i + 1
            if arg[i] ~= "inline" and arg[i] ~= "cache" and arg[i] ~= "lazy" then usage(); os.exit(2) end
            string_mode = arg[i]
        elseif a == "--string-cache" then string_mode = "cache"
        elseif a == "--string-lazy" then string_mode = "lazy"
        elseif a == "--string-inline" then string_mode = "inline"
        elseif a == "--no-encrypt-strings" then encrypt_strings = false
        elseif a == "--encrypt-strings" or a == "--encode-strings" then encrypt_strings = true
        elseif a == "--no-rename-locals" then rename_locals = false
        elseif a == "--rename-locals" then rename_locals = true
        elseif a == "-h" or a == "--help" then usage(); os.exit(0)
        elseif not input then input = a
        else usage(); os.exit(2) end
        i = i + 1
    end
    if not input then usage(); os.exit(2) end
    if junk_count < 0 or junk_count > 100 then io.stderr:write("--junk must be between 0 and 100\n"); os.exit(2) end
    local file, err = io.open(input, "rb")
    if not file then io.stderr:write(tostring(err) .. "\n"); os.exit(1) end
    local source = file:read("*a")
    file:close()
    local ok, result = pcall(M.obfuscate, source, {
        encrypt_strings = encrypt_strings,
        string_mode = string_mode,
        rename_locals = rename_locals,
        junk_count = junk_count,
        dirt = dirt_level,
        flow = flow,
        seed = seed,
        max_steps = max_steps,
        debug_symbols = debug_symbols,
        dynamic_compiler = dynamic_compiler,
        mangle_numbers = mangle_numbers,
        shuffle_blocks = shuffle_blocks,
        name = "@" .. input,
    })
    if not ok then io.stderr:write(tostring(result) .. "\n"); os.exit(1) end
    local target = io.stdout
    if output then
        local output_file, output_err = io.open(output, "wb")
        if not output_file then io.stderr:write(tostring(output_err) .. "\n"); os.exit(1) end
        target = output_file
    end
    target:write(result, "\n")
    if output then target:close() end
end

return M
