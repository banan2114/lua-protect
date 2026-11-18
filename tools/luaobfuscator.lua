-- Token-aware Lua source obfuscator: minification, scope-safe local renaming,
-- encrypted strings, junk blocks, and optional VM-based flow virtualization.
local M = {}

local function fail(message, line, col)
    error(string.format("luaobfuscator:%d:%d: %s", line, col, message), 0)
end

local function lex(source)
    local tokens, i, line, col, n = {}, 1, 1, 1, #source
    local function advance(count)
        local text = source:sub(i, i + count - 1)
        for j = 1, #text do
            if text:sub(j, j) == "\n" then line, col = line + 1, 1 else col = col + 1 end
        end
        i = i + count
        return text
    end
    local function add(kind, raw, value, at_line, at_col)
        tokens[#tokens + 1] = { kind = kind, raw = raw, value = value, line = at_line, col = at_col }
    end
    local function long_open(at)
        local eq = source:match("^%[(=*)%[", at)
        return eq and ("[" .. eq .. "["), eq
    end
    local function scan_quoted(quote, at_line, at_col)
        local start = i
        advance(1)
        while i <= n do
            local c = source:sub(i, i)
            if c == quote then
                advance(1)
                return source:sub(start, i - 1)
            elseif c == "\\" then
                advance(1)
                if i <= n then
                    if source:sub(i, i + 1) == "\r\n" then advance(2)
                    else advance(1) end
                end
            elseif c == "\n" or c == "\r" then
                fail("newline in quoted string", at_line, at_col)
            else
                advance(1)
            end
        end
        fail("unfinished quoted string", at_line, at_col)
    end
    local function scan_long(eq, at_line, at_col)
        local start = i
        local opener = "[" .. eq .. "["
        advance(#opener)
        local closer = "]" .. eq .. "]"
        local at = source:find(closer, i, true)
        if not at then fail("unfinished long string/comment", at_line, at_col) end
        advance(at - i + #closer)
        return source:sub(start, i - 1)
    end
    local function scan_number()
        local rest = source:sub(i)
        local patterns = {
            "^(0[xX][%da-fA-F]+%.[%da-fA-F]*[pP][%+%-]?%d+)",
            "^(0[xX][%da-fA-F]+[pP][%+%-]?%d+)",
            "^(0[xX][%da-fA-F]+%.[%da-fA-F]*)",
            "^(0[xX][%da-fA-F]+)",
            "^(%d+%.%d*[eE][%+%-]?%d+)",
            "^(%d+[eE][%+%-]?%d+)",
            "^(%.%d+[eE][%+%-]?%d+)",
        }
        for _, pattern in ipairs(patterns) do
            local candidate = rest:match(pattern)
            if candidate then return candidate end
        end
        if rest:sub(1, 2) ~= ".." then
            local decimal = rest:match("^(%d+%.%d*)")
            if decimal then return decimal end
        end
        return rest:match("^(%d+)") or rest:match("^(%.%d+)")
    end
    local operators = { "...", "..", "==", "~=", "<=", ">=", "::", "<<", ">>" }

    while i <= n do
        local c = source:sub(i, i)
        if c:match("%s") then
            advance(1)
        elseif i == 1 and source:sub(i, i + 1) == "#!" then
            local eol = source:find("\n", i, true)
            advance(eol and (eol - i) or (n - i + 1))
        elseif source:sub(i, i + 1) == "--" then
            local at_line, at_col = line, col
            advance(2)
            local opener, eq = long_open(i)
            if opener then scan_long(eq, at_line, at_col)
            else
                local eol = source:find("\n", i, true)
                advance(eol and (eol - i) or (n - i + 1))
            end
        elseif c == "'" or c == '"' then
            local at_line, at_col = line, col
            local raw = scan_quoted(c, at_line, at_col)
            add("string", raw, nil, at_line, at_col)
        elseif c == "[" and long_open(i) then
            local at_line, at_col = line, col
            local _, eq = long_open(i)
            local raw = scan_long(eq, at_line, at_col)
            add("longstring", raw, nil, at_line, at_col)
        elseif c:match("[%a_]") then
            local at_line, at_col = line, col
            local raw = source:sub(i):match("^([%a_][%w_]*)")
            advance(#raw)
            add("word", raw, nil, at_line, at_col)
        elseif c:match("%d") or (c == "." and source:sub(i + 1, i + 1):match("%d")) then
            local at_line, at_col = line, col
            local raw = scan_number()
            if not raw then fail("invalid number", at_line, at_col) end
            advance(#raw)
            add("number", raw, nil, at_line, at_col)
        else
            local at_line, at_col = line, col
            local raw
            for _, op in ipairs(operators) do
                if source:sub(i, i + #op - 1) == op then raw = op; break end
            end
            if not raw then
                if c:match("[%+%-%*/%%%^#=<>%(%)%{%}%[%],;:.&|~]") then raw = c
                else fail("unsupported character " .. string.format("%q", c), at_line, at_col) end
            end
            advance(#raw)
            add("symbol", raw, nil, at_line, at_col)
        end
    end
    return tokens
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
                if esc == "\r" and raw:sub(i + 1, i + 1) == "\n" then i = i + 1 end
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
    value = value:gsub("\r\n", "\n"):gsub("\r", "\n")
    if value:sub(1, 1) == "\n" then value = value:sub(2) end
    return value
end

local CHACHA_CONSTANTS = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 }

local function next_word(state)
    state.value = (state.value * 48271) % 2147483647
    local high = state.value % 65536
    state.value = (state.value * 48271) % 2147483647
    return high * 65536 + state.value % 65536
end

local function chacha_block(key, nonce, counter, bit)
    local initial = {
        CHACHA_CONSTANTS[1], CHACHA_CONSTANTS[2], CHACHA_CONSTANTS[3], CHACHA_CONSTANTS[4],
        key[1], key[2], key[3], key[4], key[5], key[6], key[7], key[8],
        counter, nonce[1], nonce[2], nonce[3],
    }
    local state = {}
    for i = 1, 16 do state[i] = bit.tobit(initial[i]) end
    local function qr(a, b, c, d)
        state[a] = bit.tobit(state[a] + state[b]); state[d] = bit.rol(bit.bxor(state[d], state[a]), 16)
        state[c] = bit.tobit(state[c] + state[d]); state[b] = bit.rol(bit.bxor(state[b], state[c]), 12)
        state[a] = bit.tobit(state[a] + state[b]); state[d] = bit.rol(bit.bxor(state[d], state[a]), 8)
        state[c] = bit.tobit(state[c] + state[d]); state[b] = bit.rol(bit.bxor(state[b], state[c]), 7)
    end
    for _ = 1, 10 do
        qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15); qr(4, 8, 12, 16)
        qr(1, 6, 11, 16); qr(2, 7, 12, 13); qr(3, 8, 9, 14); qr(4, 5, 10, 15)
    end
    local stream = {}
    for i = 1, 16 do
        local word = bit.tobit(state[i] + bit.tobit(initial[i]))
        for byte = 0, 3 do
            stream[(i - 1) * 4 + byte + 1] = bit.band(bit.rshift(word, byte * 8), 255)
        end
    end
    return stream
end

local ffi_module, ffi_checked, bcrypt_module = nil, false, nil

local function secure_random_bytes(count)
    local file = io.open("/dev/urandom", "rb")
    if file then
        local bytes = file:read(count)
        file:close()
        if bytes and #bytes == count then return bytes end
    end

    if not ffi_checked then
        ffi_checked = true
        local ok, ffi = pcall(require, "ffi")
        if ok then
            ffi_module = ffi
            pcall(ffi.cdef, "int BCryptGenRandom(void*, unsigned char*, unsigned long, unsigned long);")
            local lib_ok, lib = pcall(ffi.load, "bcrypt")
            if lib_ok then bcrypt_module = lib end
        end
    end
    if bcrypt_module then
        local bytes = ffi_module.new("unsigned char[?]", count)
        local ok, status = pcall(function() return bcrypt_module.BCryptGenRandom(nil, bytes, count, 2) end)
        if ok and status == 0 then return ffi_module.string(bytes, count) end
    end
    return nil
end

local function random_seed(source)
    local bytes = secure_random_bytes(4)
    if bytes then
        local value = bytes:byte(1) + bytes:byte(2) * 256 + bytes:byte(3) * 65536 + bytes:byte(4) * 16777216
        if value ~= 0 then return value end
    end
    local entropy = table.concat({ tostring(os.time()), tostring(os.clock()), tostring({}), tostring(source) }, ":")
    local value = 0
    for i = 1, #entropy do value = (value * 131 + entropy:byte(i)) % 2147483647 end
    return value ~= 0 and value or 1
end

local function words_from_bytes(bytes)
    local words = {}
    for i = 1, #bytes, 4 do
        words[#words + 1] = bytes:byte(i) + bytes:byte(i + 1) * 256 + bytes:byte(i + 2) * 65536 + bytes:byte(i + 3) * 16777216
    end
    return words
end

local function nonce_from_bytes(bytes)
    local words = words_from_bytes(bytes)
    return { words[1], words[2], words[3] }
end

local function make_key(seed, context)
    local state, key = { value = seed % 2147483646 + 1 }, {}
    for i = 1, #context do
        state.value = (state.value * 48271 + context:byte(i) + i) % 2147483647
    end
    for i = 1, 8 do key[i] = next_word(state) end
    return key
end

local function make_nonce(seed, index)
    local state = { value = (seed + index * 104729) % 2147483646 + 1 }
    return { next_word(state), next_word(state), next_word(state) }
end

local function encrypt_bytes(value, key, nonce, bit)
    local bytes, offset, counter = {}, 1, 0
    while offset <= #value do
        local stream = chacha_block(key, nonce, counter, bit)
        for i = 1, 64 do
            if offset > #value then break end
            bytes[offset] = bit.bxor(value:byte(offset), stream[i])
            offset = offset + 1
        end
        counter = counter + 1
    end
    return bytes
end

local function fresh_name(base, used)
    local name, suffix = base, 0
    while used[name] do
        suffix = suffix + 1
        name = base .. "_" .. suffix
    end
    used[name] = true
    return name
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
        "local function ", names.decode, "(data,n0,n1,n2)local out,pos,counter={},1,0;",
        "while pos<=#data do local stream=", names.block, "(n0,n1,n2,counter);",
        "for i=1,64 do if pos>#data then break end;out[pos]=", c, "(", names.bxor,
        "(data[pos],stream[i]));pos=pos+1 end;counter=counter+1 end;return ", names.concat, "(out) end;",
    })
end

local function encoded_call(value, nonce, decoder, key, bit)
    local data, out = encrypt_bytes(value, key, nonce, bit), { decoder, "({" }
    for i = 1, #data do
        if i > 1 then out[#out + 1] = "," end
        out[#out + 1] = tostring(data[i])
    end
    out[#out + 1] = "}," .. tostring(nonce[1]) .. "," .. tostring(nonce[2]) .. "," .. tostring(nonce[3]) .. ")"
    return table.concat(out)
end

local function junk_blocks(count, seed, used)
    local out, state = {}, seed % 65521
    local function random(limit)
        state = (state * 25173 + 13849) % 65521
        return state % limit + 1
    end
    local alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    local function opaque_name()
        local chars = { "_" }
        for j = 1, 10 do
            local at = random(#alphabet)
            chars[#chars + 1] = alphabet:sub(at, at)
        end
        return fresh_name(table.concat(chars), used)
    end
    for _ = 1, count do
        local x, gate, fn, index = opaque_name(), opaque_name(), opaque_name(), opaque_name()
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

local function needs_space(previous, current)
    local left, right = previous.raw, current.raw
    local a, b = left:sub(-1), right:sub(1, 1)
    if a:match("[%w_]") and b:match("[%w_]") then return true end
    if previous.kind == "number" and (b:match("[%w_.]") or right:sub(1, 2) == "..") then return true end
    if (a == "-" and b == "-") or (a == "." and b == ".") or
        (a == ":" and b == ":") or (a == "=" and b == "=") or
        (a == "~" and b == "=") or (a == "<" and (b == "=" or b == "<")) or
        (a == ">" and (b == "=" or b == ">")) or (a == "/" and b == "/") or
        (a == "[" and (b == "[" or b == "=")) then
        return true
    end
    if a == "=" and b == "[" then return true end
    return false
end

local function mutate_numeric_tokens(tokens, seed)
    local state = math.floor(seed) % 2147483647
    if state == 0 then state = 1 end
    local function random(limit)
        state = (state * 48271) % 2147483647
        return state % limit + 1
    end
    local max_exact = 9007199254740991

    for i, token in ipairs(tokens) do
        if token.kind == "number" then
            local raw = token.raw
            local next_token = tokens[i + 1]
            local has_ffi_suffix = next_token and next_token.kind == "word" and
                next_token.raw:match("^[uU]?[lL][lL]$")
            local is_integer_spelling = raw:match("^%d+$") or raw:match("^0[xX]%x+$")
            local value = is_integer_spelling and tonumber(raw) or nil
            if value and not has_ffi_suffix and value == math.floor(value) and value >= 0 and
                value <= math.floor((max_exact - 512) / 9) then
                local n = string.format("%.0f", value)
                local scale, offset = random(8) + 1, random(53)
                local salt, shape = random(83) + 6, random(3)
                if shape == 1 then
                    token.replacement = string.format("(((%s+%d)*%d-%d)/%d)", n, offset, scale,
                        offset * scale, scale)
                elseif shape == 2 then
                    token.replacement = string.format("(((%s*%d+%d)-%d)/%d)", n, scale, salt,
                        salt, scale)
                else
                    token.replacement = string.format("(((%s-%d)*%d+%d)/%d)", n, offset, scale,
                        offset * scale, scale)
                end
            end
        end
    end
end

local function tokens_to_source(tokens)
    local out, previous = {}, nil
    for _, token in ipairs(tokens) do
        local text = token.replacement or token.raw
        local current = { raw = text, kind = token.kind }
        if previous and needs_space(previous, current) then out[#out + 1] = " " end
        out[#out + 1] = text
        previous = current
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

    local mangle_numbers = options.mangle_numbers ~= false
    if options.flow and mangle_numbers then
        local source_tokens = lex(source)
        mutate_numeric_tokens(source_tokens, seed)
        source = tokens_to_source(source_tokens)
    end

    if options.flow then
        local vm = require("tools.luavm")
        local program = vm.compile(source)
        source = vm.emit(program, options.name or "=(obfuscated)", {
            seed = seed,
            max_steps = options.max_steps,
            debug_symbols = options.debug_symbols,
            dynamic_compiler = options.dynamic_compiler,
            shuffle_blocks = options.shuffle_blocks,
        })
    end

    local tokens = lex(source)
    if options.rename_locals and not options.flow then
        require("tools.luaobfuscator.rename").rename(tokens, seed)
    end
    if mangle_numbers and not options.flow then mutate_numeric_tokens(tokens, seed) end
    local used, values, ids = {}, {}, {}
    local encrypt_strings = options.encrypt_strings or options.encode_strings
    for _, token in ipairs(tokens) do
        if token.kind == "word" then used[token.raw] = true end
        if encrypt_strings and (token.kind == "string" or token.kind == "longstring") then
            local value = token.kind == "string" and decode_quoted(token.raw, token) or decode_long(token.raw)
            local id = ids[value]
            if not id then
                id = #values + 1
                ids[value], values[id] = id, value
            end
            token.cache_id = id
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
        local nonce = string.format("%x", seed)
        names = {
            char = fresh_name("__obf_char_" .. nonce, used),
            concat = fresh_name("__obf_join_" .. nonce, used),
            bit = fresh_name("__obf_bit_" .. nonce, used),
            band = fresh_name("__obf_band_" .. nonce, used),
            bxor = fresh_name("__obf_xor_" .. nonce, used),
            rol = fresh_name("__obf_rol_" .. nonce, used),
            rshift = fresh_name("__obf_rshift_" .. nonce, used),
            key = fresh_name("__obf_key_" .. nonce, used),
            cache = fresh_name("__obf_cache_" .. nonce, used),
            qr = fresh_name("__obf_round_" .. nonce, used),
            block = fresh_name("__obf_block_" .. nonce, used),
            decode = fresh_name("__obf_decode_" .. nonce, used),
        }
    end

    local cache_init, out, previous = {}, {}, nil
    if names then
        out[#out + 1] = string_decoder(names, key)
        cache_init[1] = "local " .. names.cache .. "={};"
        for id, value in ipairs(values) do
            local nonce
            if reproducible then
                nonce = make_nonce(seed, id)
            else
                local first = (id - 1) * 12 + 1
                nonce = nonce_from_bytes(random_nonces:sub(first, first + 11))
            end
            cache_init[#cache_init + 1] = names.cache .. "[" .. id .. "]=" ..
                encoded_call(value, nonce, names.decode, key, bitlib) .. ";"
        end
    end

    local junk_count = tonumber(options.junk_count or options.junk) or 0
    junk_count = math.floor(junk_count)
    if junk_count < 0 or junk_count > 100 then error("junk_count must be between 0 and 100", 2) end
    if junk_count > 0 then out[#out + 1] = junk_blocks(junk_count, seed, used) end
    if names then out[#out + 1] = table.concat(cache_init) end

    for _, token in ipairs(tokens) do
        local text = token.cache_id and ("(" .. names.cache .. "[" .. token.cache_id .. "])") or token.replacement or token.raw
        local current = { raw = text, kind = token.kind }
        if previous and needs_space(previous, current) then out[#out + 1] = " " end
        out[#out + 1] = text
        previous = current
    end
    return table.concat(out)
end

M.lex = lex

if ... ~= "tools.luaobfuscator" then
    local input, output, flow, seed, max_steps
    local encrypt_strings, junk_count, rename_locals = true, 8, true
    local debug_symbols, dynamic_compiler, mangle_numbers, shuffle_blocks = false, true, true, true
    local function usage()
        io.stderr:write("Usage: luajit tools/luaobfuscator.lua <input.lua> [-o output.lua] [--seed N] [--junk N] [--flow] [--max-steps N] [--debug-symbols] [--no-dynamic-compiler] [--no-shuffle-blocks] [--no-mangle-numbers] [--no-encrypt-strings] [--no-rename-locals]\n")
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
        elseif a == "--debug-symbols" then debug_symbols = true
        elseif a == "--no-dynamic-compiler" then dynamic_compiler = false
        elseif a == "--no-shuffle-blocks" then shuffle_blocks = false
        elseif a == "--no-mangle-numbers" then mangle_numbers = false
        elseif a == "--mangle-numbers" then mangle_numbers = true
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
        rename_locals = rename_locals,
        junk_count = junk_count,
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
