local obfuscator = require("tools.luaobfuscator")
local total, failed = 0, 0

local function test(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

local function evaluate(source)
    local chunk, err = loadstring(source, "@obfuscated.lua")
    assert(chunk, err)
    return chunk()
end

local function same_results(a, b)
    assert(a.n == b.n, "result count changed")
    for i = 1, a.n do assert(a[i] == b[i], "result " .. i .. " changed") end
end

local function pack(...) return { n = select("#", ...), ... } end

test("ChaCha20 block matches the RFC test vector", function()
    local chacha = require("tools.chacha")
    local function u32(a, b, c, d) return a + b * 256 + c * 65536 + d * 16777216 end
    local key = {}
    for i = 0, 7 do key[i + 1] = u32(i * 4, i * 4 + 1, i * 4 + 2, i * 4 + 3) end
    local bytes, hex = chacha.block(key, { 0x09000000, 0x4a000000, 0 }, 1, require("bit")), {}
    for i = 1, #bytes do hex[i] = string.format("%02x", bytes[i]) end
    assert(table.concat(hex) == "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e" ..
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e", "ChaCha20 test vector mismatch")
end)

test("renames locals, parameters, captures, loop variables and shadows safely", function()
    local source = [=[
        local original = 10
        local function fact(n) if n <= 1 then return 1 end; return n * fact(n - 1) end
        local object = { count = 99 }
        local function make(start, ...)
            local current = start
            return function(delta)
                current = current + delta
                return current, object.count
            end
        end
        local step = make(4, "unused")
        local total = 0
        for i = 1, 2 do local value, field = step(i); total = total + value + field end
        for key, value in pairs({ alpha = 1, beta = 2 }) do total = total + value end
        do local original = original + 1; total = total + original end
        repeat local previous = total; total = total - 1 until previous == total + 1
        function object:add(value) local result = self.count + value; return result end
        return total, object:add(original), fact(5)
    ]=]
    local output = obfuscator.obfuscate(source, { rename_locals = true, encrypt_strings = true, seed = 76, junk_count = 2 })
    same_results(pack(evaluate(source)), pack(evaluate(output)))
    assert(not output:find("original", 1, true) and not output:find("current", 1, true) and not output:find("delta", 1, true),
        "local identifiers were not renamed")
    assert(output:find(".count", 1, true), "table field name was incorrectly renamed")
end)

test("renames locals without touching LuaJIT continue statements or labels", function()
    local source = [[
        local sum=0
        for i=1,5 do if i%2==0 then continue end; sum=sum+i end
        ::done::
        return sum
    ]]
    local output = obfuscator.obfuscate(source, { rename_locals = true, seed = 75 })
    assert(evaluate(output) == evaluate(source), "LuaJIT control extension changed")
    assert(not output:find("local sum", 1, true), "local name was not rewritten")
    assert(output:find("::done::", 1, true), "label was modified")

    local continue_source = "local continue=0; for i=1,4 do if i%2==0 then continue end; continue=continue+i end; return continue"
    local continue_output = obfuscator.obfuscate(continue_source, { rename_locals = true, seed = 74 })
    assert(evaluate(continue_output) == evaluate(continue_source), "continue keyword/local-name collision changed behavior")
end)

test("minifies comments and whitespace without changing execution", function()
    local source = [==[
        -- line comment with fake " string and [[ bracket
        local x = 7 -- trailing comment
        --[=[ long comment containing end, ]], and -- tokens ]=]
        local text = [=[long string
kept as-is]=]
        return x + 3, text
    ]==]
    local output = obfuscator.obfuscate(source)
    local original = pack(evaluate(source))
    local compact = pack(evaluate(output))
    same_results(original, compact)
    assert(not output:find("line comment", 1, true) and not output:find("trailing comment", 1, true), "comments were not stripped")
end)

test("encrypts escaped strings without changing their byte values", function()
    local source = [=[
        return 'plain text', 'line\nnext', "zero\000tail", "\255", "\x41", "a\z   b"
    ]=]
    local output = obfuscator.obfuscate(source, { encrypt_strings = true, seed = 77 })
    local original, encrypted = pack(evaluate(source)), pack(evaluate(output))
    same_results(original, encrypted)
    assert(not output:find("plain text", 1, true), "plaintext literal leaked")
end)

test("encrypted string replacement preserves Lua call-sugar syntax", function()
    local source = 'local function identity(value) return value end; return identity "sugar-argument"'
    local output = obfuscator.obfuscate(source, { encrypt_strings = true, seed = 76, junk_count = 0 })
    local fn, err = loadstring(output)
    assert(fn, err)
    assert(fn() == "sugar-argument", "encrypted call-sugar argument changed")
    assert(not output:find("sugar%-argument"), "call-sugar string leaked as plaintext")
end)

test("encrypts long strings across ChaCha blocks and varies by seed", function()
    local long = string.rep("0123456789abcdef", 12)
    local source = "return 'secret-marker', [==[long-bracket-secret]==], [==[" .. long .. "]==], [[]]"
    local first = obfuscator.obfuscate(source, { encrypt_strings = true, seed = 91 })
    local repeat_first = obfuscator.obfuscate(source, { encrypt_strings = true, seed = 91 })
    local second = obfuscator.obfuscate(source, { encrypt_strings = true, seed = 92 })
    same_results(pack(evaluate(source)), pack(evaluate(first)))
    same_results(pack(evaluate(source)), pack(evaluate(second)))
    assert(first == repeat_first, "fixed seed should reproduce output")
    assert(first ~= second, "different seeds should produce different encodings")
    assert(not first:find("secret%-marker") and not first:find("long%-bracket%-secret") and not first:find(long, 1, true),
        "plaintext literal leaked")
end)

test("every ciphertext literal codec round-trips the same bytes", function()
    -- The literal form is decoration: whatever shape the bytes are written in,
    -- the string it evaluates to must be the ciphertext, byte for byte.
    local literals = require("tools.literals")
    local bytes = {}
    for i = 1, 120 do bytes[i] = (i * 37 + 11) % 256 end
    local state = 12345
    local function draw(limit)
        state = (state * 48271) % 2147483647
        return state % limit + 1
    end
    local seen = {}
    for _, form in ipairs({ "esc", "raw", "split", "mixed" }) do
        local coder = literals.coder(draw, form)
        for round = 1, 8 do
            local text = coder(bytes)
            seen[text] = true
            local chunk, err = loadstring("return " .. text)
            assert(chunk, form .. " produced Lua that does not compile: " .. tostring(err))
            local value = chunk()
            assert(#value == #bytes, form .. " changed the length")
            for i = 1, #bytes do
                assert(value:byte(i) == bytes[i],
                    string.format("%s round %d changed byte %d", form, round, i))
            end
        end
    end
    assert(#(function()
        local list = {}
        for text in pairs(seen) do list[#list + 1] = text end
        return list
    end)() > 12, "the codecs produced too few distinct forms")
end)

test("a drawn build mixes the codecs instead of using one", function()
    local source = "return 'codec-一-marker', [==[second literal here]==]"
    local labels = {}
    for seed = 301, 320 do
        local output, info = obfuscator.obfuscate(source, {
            encrypt_strings = true, seed = seed, junk_count = 0,
        })
        local label = assert(info.literal_codes, "the build reports no literal forms")
        labels[label] = (labels[label] or 0) + 1
        assert(not output:find("codec%-一%-marker", 1, true), "a literal leaked in clear")
        same_results(pack(evaluate(source)), pack(evaluate(output)))
    end
    local kinds = 0
    for _ in pairs(labels) do kinds = kinds + 1 end
    assert(kinds >= 3, "the draw produced only " .. kinds .. " form combination(s) over 20 seeds")
end)

test("forcing a literal codec changes the text but not the program", function()
    local source = "return 'forced-codec-check'"
    local esc = assert(obfuscator.obfuscate(source, { encrypt_strings = true, seed = 55, string_literal = "esc" }))
    local raw = assert(obfuscator.obfuscate(source, { encrypt_strings = true, seed = 55, string_literal = "raw" }))
    local split = assert(obfuscator.obfuscate(source, { encrypt_strings = true, seed = 55, string_literal = "split" }))
    same_results(pack(evaluate(source)), pack(evaluate(raw)))
    same_results(pack(evaluate(source)), pack(evaluate(split)))
    local function escapes(text)
        local count = 0
        for _ in text:gmatch("\\%d%d%d") do count = count + 1 end
        return count
    end
    assert(escapes(raw) < escapes(esc), "raw form wrote as many escapes as esc")
    assert(split:find("%.%."), "split form joins no chunks")
    local ok, err = pcall(obfuscator.obfuscate, source, { encrypt_strings = true, string_literal = "nonsense" })
    assert(not ok and tostring(err):find("string_literal", 1, true), "an unknown codec was accepted")
end)

test("inline string mode decrypts at each use site and keeps no plaintext cache", function()
    local source = "local s='same'; for i=1,5 do s=s..'same' end; return s, 'other'"
    local output, info = obfuscator.obfuscate(source, {
        encrypt_strings = true, string_mode = "inline", seed = 78, junk_count = 0,
    })
    assert(info.string_mode == "inline", "inline mode was not selected")
    local names = assert(info.names, "missing generated names metadata")
    local _, calls = output:gsub(names.decode .. "%(" .. names.data .. "%[", "")
    assert(calls == 3, "expected one decryption per literal occurrence, got " .. calls)
    assert(not output:find(names.cache, 1, true), "inline mode must not build a plaintext cache")
    assert(evaluate(output) == "samesamesamesamesamesame", "inline string result changed")
end)

test("lazy string mode is the default and memoizes per literal", function()
    local source = "local s='same'; for i=1,5 do s=s..'same' end; return s, 'other'"
    local output, info = obfuscator.obfuscate(source, { encrypt_strings = true, seed = 78, junk_count = 0 })
    assert(info.string_mode == "lazy", "lazy mode should be the default")
    local names = assert(info.names)
    assert(names.get and names.cache, "lazy mode metadata is incomplete")
    assert(output:find("if v==nil", 1, true), "lazy lookup does not memoize")
    assert(not output:find("for i=1,#" .. names.data, 1, true), "lazy mode must not eagerly decode")
    assert(evaluate(output) == "samesamesamesamesamesame", "lazy string result changed")
end)

test("cache string mode decrypts each distinct literal once at startup", function()
    local source = "local s='same'; for i=1,5 do s=s..'same' end; return s, 'other'"
    local output, info = obfuscator.obfuscate(source, {
        encrypt_strings = true, string_mode = "cache", seed = 78, junk_count = 0,
    })
    assert(info.string_mode == "cache", "cache mode was not selected")
    local names = assert(info.names)
    local _, calls = output:gsub(names.decode .. "%(", "")
    assert(calls == 2, "expected a single startup decryption call, got " .. calls .. " decode occurrences")
    local _, refs = output:gsub(names.cache .. "%[%d+%]", "")
    assert(refs == 3, "expected three cached lookups, got " .. refs)
    assert(evaluate(output) == "samesamesamesamesamesame", "cached string result changed")
end)

test("generated helpers carry no fixed identifier signature", function()
    local output = obfuscator.obfuscate("return 'marker'", {
        encrypt_strings = true, seed = 781, junk_count = 3,
    })
    assert(not output:find("__obf_", 1, true), "fixed helper prefix leaked into output")
    assert(not output:find("decode", 1, true), "descriptive helper name leaked into output")
end)

test("unseeded encryption gets fresh ciphertext each build", function()
    local source = "return 'randomized'"
    local first = obfuscator.obfuscate(source, { encrypt_strings = true, junk_count = 0 })
    local second = obfuscator.obfuscate(source, { encrypt_strings = true, junk_count = 0 })
    assert(first ~= second, "unseeded builds unexpectedly reused key material")
end)

test("fixed-seed key material is bound to the generated source", function()
    local _, a = obfuscator.obfuscate("return 'alpha'", { encrypt_strings = true, seed = 79, junk_count = 0 })
    local _, b = obfuscator.obfuscate("return 'bravo'", { encrypt_strings = true, seed = 79, junk_count = 0 })
    assert(table.concat(a.key, ",") ~= table.concat(b.key, ","), "different sources reused the same deterministic key")
end)

test("injects configurable input-dependent junk blocks without changing results", function()
    local source = "local flag=...; if flag then return 'yes' else return 'no' end"
    local options = { seed = 93, junk_count = 12, encrypt_strings = true }
    local output = obfuscator.obfuscate(source, options)
    local without_junk = obfuscator.obfuscate(source, { seed = 93, junk_count = 0, encrypt_strings = true })
    assert(#output > #without_junk, "junk blocks were not added")
    assert(not output:find("__obf_flow_", 1, true), "junk identifiers expose a recognizable fixed marker")
    local original, transformed = assert(loadstring(source)), assert(loadstring(output))
    assert(original() == transformed(), "junk blocks changed behavior without chunk arguments")
    for _, arg in ipairs({ false, true, 0, "input", {} }) do
        assert(original(arg) == transformed(arg), "junk blocks changed behavior for a chunk argument")
    end
end)

test("VM flow mode virtualizes control flow for the supported subset", function()
    local source = "local function f(n) if n>3 then return 'large' end return 'small' end; return f(5), 6*7"
    local output = obfuscator.obfuscate(source, {
        flow = true, encrypt_strings = true, junk_count = 2, seed = 94,
        name = "flow-test.lua",
    })
    local original, transformed = pack(evaluate(source)), pack(evaluate(output))
    same_results(original, transformed)
end)

test("flow mode forwards release metadata and no-dynamic-compiler options", function()
    local output = obfuscator.obfuscate("local privateName=6; return privateName*7", {
        flow = true, dynamic_compiler = false, debug_symbols = false, seed = 95, junk_count = 0,
    })
    assert(not output:find("__append_program", 1, true), "flow wrapper retained dynamic compiler machinery")
    assert(evaluate(output) == 42, "static-only flow output changed behavior")
end)

test("token boundaries survive minification", function()
    local source = "return 1 .. 2, 3 - -4, ..."
    local output = obfuscator.obfuscate(source)
    local fn, err = loadstring(output)
    assert(fn, err)
    local original = assert(loadstring("return 1 .. 2, 3 - -4, ..."))
    local a, b = fn(19), original(19)
    assert(a == "12" and b == "12")
    local _, _, extra = fn(19)
    assert(extra == 19, "vararg token was changed")
end)

test("decimal and hexadecimal exponent tokens stay intact", function()
    local source = "return 1e3, 0x1p2, 0x1.fp2, .5, 1 .. 2"
    local output = obfuscator.obfuscate(source)
    same_results(pack(evaluate(source)), pack(evaluate(output)))
    assert(output:find("1e3", 1, true) and output:find("0x1p2", 1, true) and output:find("0x1.fp2", 1, true),
        "non-integer numeric spellings should remain unchanged")
end)

test("arithmetically masks safe integer literals and preserves boundary values", function()
    local source = "return 0,1,7,255,65535,-42,900719925474000,1e3,0x1p2"
    local options = { seed = 31415, junk_count = 0, encrypt_strings = false }
    local output = obfuscator.obfuscate(source, options)
    same_results(pack(evaluate(source)), pack(evaluate(output)))
    assert(output:find("/", 1, true), "integer literals were not rewritten into arithmetic")
    local repeat_output = obfuscator.obfuscate(source, options)
    assert(output == repeat_output, "numeric masking should be deterministic for a fixed seed")
    local untouched = obfuscator.obfuscate(source, {
        seed = 31415, junk_count = 0, encrypt_strings = false, mangle_numbers = false,
    })
    assert(not untouched:find("/", 1, true), "mangle_numbers=false did not disable numeric rewrites")
end)

test("numeric masking works before VM compilation", function()
    local source = "local n=19; return n*3+2, -7"
    local options = { flow = true, dynamic_compiler = false, seed = 31416, junk_count = 0 }
    same_results(pack(evaluate(source)), pack(evaluate(obfuscator.obfuscate(source, options))))
    options.mangle_numbers = false
    same_results(pack(evaluate(source)), pack(evaluate(obfuscator.obfuscate(source, options))))
end)

test("LuaJIT bitwise operators remain distinct tokens", function()
    local source = "return 5<<1, 7&3, 4|1, 7~3"
    same_results(pack(evaluate(source)), pack(evaluate(obfuscator.obfuscate(source))))
end)

test("long strings and shebang input remain valid", function()
    local source = "#!/usr/bin/env luajit\nreturn [==[a -- b\n c]==]"
    local output = obfuscator.obfuscate(source)
    assert(evaluate(source) == evaluate(output), "long-string value changed")
end)

test("escaped CRLF continuation in short strings is preserved", function()
    local source = "return \"a" .. string.char(92, 13, 10) .. "b\""
    local original = evaluate(source)
    assert(original == "a\nb", "LuaJIT test input did not produce normalized newline")
    assert(evaluate(obfuscator.obfuscate(source)) == original, "minification changed CRLF string continuation")
    assert(evaluate(obfuscator.obfuscate(source, { encrypt_strings = true, seed = 95 })) == original,
        "encryption changed CRLF string continuation")
end)

-- Source-level dirt: helpers and entangled constants that end up inside the
-- payload instead of next to it.
local dirt = require("tools.luaobfuscator.dirt")

local DIRT_FIXTURES = {
    "local t={} for i=1,20 do t[i]=i*3 end local s=0 for i=1,20 do s=s+t[i] end return s",
    "local a,b=7,5 return a*b+a-b, (a%b)+1",
    "local function f(n) if n<2 then return n end return f(n-1)+f(n-2) end return f(10)",
}

test("dirt is off by default and by request", function()
    local source = DIRT_FIXTURES[1]
    assert(dirt.apply(source, 5, "off") == source, "off changed the source")
    assert(dirt.apply(source, 5, nil) == source, "nil level changed the source")
end)

test("dirt keeps behaviour at both levels", function()
    for _, source in ipairs(DIRT_FIXTURES) do
        local expected = pack(evaluate(source))
        for _, level in ipairs({ "light", "heavy" }) do
            local dirty = dirt.apply(source, 77, level)
            assert(dirty ~= source, level .. " injected nothing")
            assert(dirty:find("__", 1, true), level .. " output has no helpers")
            local got = pack(evaluate(dirty))
            same_results(expected, got)
        end
    end
end)

test("dirt really entangles literals", function()
    local source = "local t={} for i=1,9 do t[i]=i*2 end return t[9]+t[1]"
    dirt.apply(source, 91, "light")
    local info = dirt.last
    assert(info and info.sites > 0, "no literal was entangled")
    local dirty = dirt.apply(source, 91, "light")
    -- A site reads `(L+__z)`, and __z is a local from the prelude: the reader
    -- cannot fold the constant without resolving that helper pair first.
    assert(dirty:find("%(%d+%+__%w+%)"), "entangled site has the wrong shape")
end)

test("deleting the infected prelude breaks the program", function()
    local source = DIRT_FIXTURES[1]
    local dirty = dirt.apply(source, 13, "light")
    local prelude = assert(dirt.last.prelude, "prelude not reported")
    assert(dirty:sub(1, #prelude) == prelude, "prelude is not at the front")
    -- What a reader does first: throw away the block that looks like filler.
    local cleaned = dirty:sub(#prelude + 1)
    local chunk = loadstring(cleaned)
    assert(chunk, "the cleaned chunk does not even compile")
    local ok, err = pcall(chunk)
    assert(not ok, "the program still ran after the helpers were deleted")
    assert(tostring(err):find("nil value", 1, true), "unexpected failure mode: " .. tostring(err))
end)

test("helpers are all referenced, none is dead weight", function()
    local source = DIRT_FIXTURES[2]
    local dirty = dirt.apply(source, 21, "heavy")
    local prelude = dirt.last.prelude
    local count, orphans = 0, {}
    for name in prelude:gmatch("local function (__%w+)%(") do
        count = count + 1
        local _, uses = dirty:gsub(name, "")
        if uses < 2 then orphans[#orphans + 1] = name end
    end
    assert(count > 0, "no helpers were defined")
    assert(#orphans == 0, "helpers nothing calls: " .. table.concat(orphans, ", "))
end)

test("dirt never touches a shebang or hex literals", function()
    local shebang = "#!/usr/bin/env luajit\nreturn 0x10+2"
    assert(dirt.apply(shebang, 5, "heavy") == shebang, "shebang input was rewritten")
    local dirty = dirt.apply("return 0x10", 5, "heavy")
    assert(dirty:find("0x10", 1, true), "hex literal was rewritten or lost")
end)

test("every generated decoder variant decrypts the same text", function()
    -- The decoder's text is generated per build (names, loop shapes, order of
    -- the quarter-rounds, loop layout, arithmetic instead of constants), so a
    -- broken variant would only show up on the seeds that select it.
    local long = string.rep("abcdefghij", 30)
    local values = { "", "a", "hello world", 'quote " and \n newline', long }
    local source = {"local t={"}
    for i = 1, #values do source[#source + 1] = string.format("%q", values[i]) .. "," end
    source[#source + 1] = "}\nlocal out={}\nfor i=1,#t do out[i]=(#t[i])..\":\"..t[i] end\nreturn table.concat(out, \"|\")"
    source = table.concat(source)
    local want = {}
    for i = 1, #values do want[i] = #values[i] .. ":" .. values[i] end
    want = table.concat(want, "|")
    for seed = 1, 48 do
        local artifact = assert(obfuscator.obfuscate(source, { seed = seed, encrypt_strings = true }))
        local got = evaluate(artifact)
        assert(got == want, "seed " .. seed .. " decoded the strings wrong")
    end
    -- The cipher itself is drawn per build now (ChaCha with its own round count
    -- and state constants, or XTEA-CTR), so each variant needs its own run: a
    -- build that only ever draws one of them would hide a broken generator.
    for _, kind in ipairs({ "chacha", "xtea" }) do
        for seed = 1, 12 do
            local artifact = assert(obfuscator.obfuscate(source, {
                seed = seed, encrypt_strings = true, string_cipher = kind,
            }))
            local got = evaluate(artifact)
            assert(got == want, kind .. " seed " .. seed .. " decoded the strings wrong")
        end
    end
    local ok, err = pcall(obfuscator.obfuscate, source, { seed = 1, string_cipher = "rc4" })
    assert(not ok and tostring(err):find("string_cipher", 1, true),
        "unknown cipher accepted: " .. tostring(err))
end)

test("split_strings fragments long literals without breaking call sugar", function()
    local source = [[
        local a = "abcdefghijklmnopqrstuvwxyz"
        local b = '0123456789abcdef'
        local function id(s) return s end
        local c = id "hello_world_sugar"
        return a .. ":" .. b .. ":" .. c
    ]]
    local artifact = assert(obfuscator.obfuscate(source, {
        seed = 77, split_strings = true, encrypt_strings = false,
    }))
    assert(not artifact:find("abcdefghijklmnopqrstuvwxyz", 1, true),
        "long string was not split")
    assert(not artifact:find("0123456789abcdef", 1, true),
        "single-quoted string was not split")
    assert(evaluate(artifact) == "abcdefghijklmnopqrstuvwxyz:0123456789abcdef:hello_world_sugar",
        "split_strings changed runtime value")
end)

test("opaque_predicates injects CFG branches without changing behaviour", function()
    local source = [[
        local function sq(n) return n * n end
        return sq(7)
    ]]
    for seed = 1, 5 do
        local artifact = assert(obfuscator.obfuscate(source, {
            seed = seed, opaque_predicates = true,
        }))
        assert(artifact:find("then", 1, true), "opaque_predicates did not emit branch")
        assert(evaluate(artifact) == 49, "opaque_predicates changed runtime value")
    end
end)

test("cff wraps plain code in a state machine without changing behaviour", function()
    local source = [[
        local function sum(n)
            local s = 0
            for i = 1, n do s = s + i end
            return s
        end
        return sum(10)
    ]]
    for seed = 1, 5 do
        local artifact = assert(obfuscator.obfuscate(source, {
            seed = seed, cff = true,
        }))
        assert(artifact:find("while", 1, true), "cff did not emit while state machine")
        assert(evaluate(artifact) == 55, "cff changed runtime value")
    end
end)

test("proxify wraps local constant initializers without changing behaviour", function()
    local source = [[
        local a = 20
        local b = 22
        local ok = true
        if ok then return a + b end
        return 0
    ]]
    local artifact = assert(obfuscator.obfuscate(source, {
        seed = 99, proxify = true, mangle_numbers = false,
    }))
    assert(artifact:find("setmetatable", 1, true), "proxify did not emit metatable proxy")
    assert(evaluate(artifact) == 42, "proxify changed runtime value")
end)

test("native_key must be a table, not an indexable crash", function()
    -- A non-table native_key used to answer "attempt to index local
    -- 'native_key'" from the field checks below; the table shape is the
    -- option's contract, so say that instead.
    for _, bad in ipairs({ true, 123, "zzz" }) do
        local ok, err = pcall(obfuscator.obfuscate, "return 1", { native_key = bad, seed = 7 })
        assert(not ok, "native_key=" .. tostring(bad) .. " was accepted")
        local want = "native_key must be a table"
        assert(tostring(err):find(want, 1, true),
            "native_key=" .. tostring(bad) .. ": unexpected error: " .. tostring(err))
    end
    local ok, err = pcall(obfuscator.obfuscate, "return 1",
        { native_key = {}, seed = 7 })
    assert(not ok and tostring(err):find("native_key.lib must be a module name", 1, true),
        "empty native_key table: unexpected error: " .. tostring(err))
end)

print(string.format("\n%d/%d obfuscator tests passed", total - failed, total))
if failed > 0 then os.exit(1) end
