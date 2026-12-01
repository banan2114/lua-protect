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
local function name_factory(seed, used)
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
            local length = 4 + state % 5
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

local function string_decoder(names, key)
    local key_values = {}
    for i = 1, #key do key_values[i] = tostring(key[i]) end
    local b, c = names.bit, names.char
    return table.concat({
        "local ", c, ",", names.concat, "=string.char,table.concat;local ", b, "=bit;",
        "local ", names.band, ",", names.bxor, ",", names.rol, ",", names.rshift,
        "=", b, ".band,", b, ".bxor,", b, ".rol,", b, ".rshift;",
        "local ", names.key, "={", table.concat(key_values, ","), "};",
        "local function ", names.qr, "(s,a,b,c,d)",
        "s[a]=", b, ".tobit(s[a]+s[b]);s[d]=", names.rol, "(", names.bxor, "(s[d],s[a]),16);",
        "s[c]=", b, ".tobit(s[c]+s[d]);s[b]=", names.rol, "(", names.bxor, "(s[b],s[c]),12);",
        "s[a]=", b, ".tobit(s[a]+s[b]);s[d]=", names.rol, "(", names.bxor, "(s[d],s[a]),8);",
        "s[c]=", b, ".tobit(s[c]+s[d]);s[b]=", names.rol, "(", names.bxor, "(s[b],s[c]),7) end;",
        "local function ", names.block, "(n0,n1,n2,counter)",
        "local x={0x61707865,0x3320646e,0x79622d32,0x6b206574,",
        names.key, "[1],", names.key, "[2],", names.key, "[3],", names.key, "[4],",
        names.key, "[5],", names.key, "[6],", names.key, "[7],", names.key, "[8],counter,n0,n1,n2};",
        "local s={};for i=1,16 do s[i]=", b, ".tobit(x[i]) end;",
        "for _=1,10 do ", names.qr, "(s,1,5,9,13);", names.qr, "(s,2,6,10,14);",
        names.qr, "(s,3,7,11,15);", names.qr, "(s,4,8,12,16);",
        names.qr, "(s,1,6,11,16);", names.qr, "(s,2,7,12,13);",
        names.qr, "(s,3,8,9,14);", names.qr, "(s,4,5,10,15) end;",
        "local out={};for i=1,16 do local w=", b, ".tobit(s[i]+", b, ".tobit(x[i]));",
        "for j=0,3 do out[(i-1)*4+j+1]=", names.band, "(", names.rshift, "(w,j*8),255) end end;return out end;",
        -- decode(e): e = {nonce0, nonce1, nonce2, ciphertext}
        "local function ", names.decode, "(e)local data=e[4];local n0,n1,n2=e[1],e[2],e[3];",
        "local out,pos,counter={},1,0;while pos<=#data do local stream=",
        names.block, "(n0,n1,n2,counter);for i=1,64 do if pos>#data then break end;",
        "out[pos]=", c, "(", names.bxor, "(data:byte(pos),stream[i]));pos=pos+1 end;",
        "counter=counter+1 end;return ", names.concat, "(out) end;",
    })
end

-- Ciphertext is stored as a decimal-escaped string literal: compact, and it
-- no longer looks like a numeric byte array that naive tooling treats as data.
local function data_entry(value, nonce, key, bit)
    return string.format("{%d,%d,%d,%s}", nonce[1], nonce[2], nonce[3],
        bytes_literal(encrypt_bytes(value, key, nonce, bit)))
end

local function junk_blocks(count, seed, used)
    local out, state = {}, seed % 65521
    local function random(limit)
        state = (state * 25173 + 13849) % 65521
        return state % limit + 1
    end
    local new_name = name_factory(seed, used)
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
    return table.concat(out)
end


function M.obfuscate(source, options)
    assert(type(source) == "string", "source must be a string")
    options = options or {}
    local supplied_seed = tonumber(options.seed)
    if options.seed ~= nil and not supplied_seed then error("seed must be numeric", 2) end
    local reproducible = supplied_seed ~= nil
    local seed = supplied_seed or random_seed(source)
    seed = math.floor(math.abs(seed)) % 2147483647
    if seed == 0 then seed = 1 end
    local cosmetic_seed = (seed * 131 + source_digest(source)) % 2147483647
    if cosmetic_seed == 0 then cosmetic_seed = 1 end

    local mangle_numbers = options.mangle_numbers ~= false
    if options.flow and mangle_numbers then
        local source_tokens = lex(source)
        numbers.mutate(source_tokens, seed)
        source = to_source(source_tokens)
    end

    if options.flow then
        -- Dirt goes in before compilation, so it ends up inside the payload
        -- instead of next to it in the wrapper.
        source = require("tools.luaobfuscator.dirt").apply(source, seed, options.dirt or "light")
        local vm = require("tools.luavm")
        local program = vm.compile(source)
        source = vm.emit(program, options.name or "=(obfuscated)", {
            seed = seed,
            max_steps = options.max_steps,
            debug_symbols = options.debug_symbols,
            dynamic_compiler = options.dynamic_compiler,
            shuffle_blocks = options.shuffle_blocks,
            hide_runtime = options.hide_runtime,
            anti_debug = options.anti_debug,
            line_numbers = options.line_numbers,
            payload_frames = options.payload_frames,
            code_cache = options.code_cache,
            string_cache = options.string_cache,
            strings = options.strings,
            junk_protos = options.junk_protos,
            layers = options.layers,
            obfuscate_loader = options.obfuscate_loader,
            bind_probe = options.bind_probe,
            bind_expect = options.bind_expect,
            anti_emulator = options.anti_emulator,
            native = options.native,
            superops = options.superops,
            dispatch = options.dispatch,
            self_hash = options.self_hash,
            proto_chain = options.proto_chain,
            carry_pct = options.carry_pct,
            carry_hoist = options.carry_hoist,
        })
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

    local names, key, bitlib, random_nonces
    if #values > 0 then
        local ok, module = pcall(require, "bit")
        if not ok then error("ChaCha20 string encryption requires LuaJIT's bit library", 2) end
        bitlib = module
        if reproducible then
            key = make_key(seed, source)
        else
            local key_bytes = secure_random_bytes(32)
            if not key_bytes then error("secure random source unavailable for ChaCha20 key generation", 2) end
            key = words_from_bytes(key_bytes)
            random_nonces = secure_random_bytes(#values * 12)
            if not random_nonces then error("secure random source unavailable for ChaCha20 nonces", 2) end
        end
        local new_name = name_factory(cosmetic_seed, used)
        names = {
            char = new_name(), concat = new_name(), bit = new_name(), band = new_name(),
            bxor = new_name(), rol = new_name(), rshift = new_name(), key = new_name(),
            cache = new_name(), qr = new_name(), block = new_name(), decode = new_name(),
            data = new_name(), get = new_name(),
        }
    end

    local out, previous = {}, nil
    if names then
        out[#out + 1] = string_decoder(names, key)
        local entries = {}
        for id, value in ipairs(values) do
            local nonce
            if reproducible then
                nonce = make_nonce(seed, id)
            else
                local first = (id - 1) * 12 + 1
                nonce = nonce_from_bytes(random_nonces:sub(first, first + 11))
            end
            entries[id] = data_entry(value, nonce, key, bitlib)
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
        seed = seed,
        reproducible = reproducible,
        strings = #values,
        names = names,
        key = key,
    }
    return table.concat(out), info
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
