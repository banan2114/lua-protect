-- Phase 5, item 17: how much of a build can a *static* reader lift?
--
-- The question: take a build apart with nothing but the artifact's bytes and
-- the published format -- no host, no `loadstring`, no executing the artifact,
-- no runtime extraction -- and measure what comes back. The number this suite
-- pins is the fraction of the payload's own instructions and constants that are
-- recoverable that way, per preset; it may not grow.
--
-- This is a metric, not a fence: item 18 (`tests/mockenv.lua`) runs builds under
-- fake hosts and asks what a *runtime* attacker gets. This suite never runs the
-- artifact at all -- it lexes its source text, evaluates the arithmetic the
-- emitter spells its numbers with, and applies the documented on-disk format
-- (base64 over a per-build alphabet, a xorshift stream, LZSS, varint-packed
-- program description -- all of it readable in `tools/luavm.lua` and in the
-- artifact's own emitted runtime). Anything that needs a host to compute is out
-- of scope by construction, and that is the point of the metric: it measures the
-- artifact's own silence, not the host's.
--
-- Method, stage by stage, per artifact:
--
--   locate    the frame texts (long base64-ish literals) and the arithmetic
--             that spells the frame lengths and digests -- always works;
--   alphabet  rebuild the base64 alphabet the frames are written in. The
--             builder permutes the 64 symbols per build and stores the result as
--             an encrypted constant, so the lifter's plaintext rule finds
--             nothing: the staging step itself is protected;
--   bodies    base64-decode the frames (needs the alphabet);
--   frames    open a frame: xorshift key = build key base + runtime digest,
--             then LZSS, then the frame digest check (needs the alphabet *and* a
--             key);
--   content   parse the packed program description: constants, prototypes,
--             instruction records, local names, opcode names (needs a frame).
--
-- The metric is the last row. Rows above it are reported so a zero is explained
-- ("blocked at the alphabet stage") instead of asserted, and three controls keep
-- the measurement honest:
--
--   1. round trip: the suite's LZSS, base64 and varint code is self-tested on
--      random and structured inputs;
--   2. a *weaker build* the suite writes itself in the documented format --
--      plaintext alphabet, key as a numeric literal -- must be lifted to 100%
--      of its instructions, constants, names and opcodes. This is the proof that
--      the zero on real artifacts is measured, not baked in;
--   3. the same weaker build with the key folded into an unknown runtime digest
--      (`key = base + RD`, exactly the builder's shape) must open 0 frames while
--      the alphabet stage still succeeds -- so the two barriers are measured
--      separately and neither is doing the other's job.
--
-- What a lifter CAN recover today, without inflating it and without deflating
-- it: the artifact's byte size; that the payload travels in frames, how many,
-- and how many base64 symbols each frame's text takes; that the emitter writes
-- its numbers as arithmetic, and how many distinct numeric literals there are
-- (`balanced` 388, `max` 431 at seed 7); that the base64 alphabet is present as
-- nine eight-symbol pieces of which none is printable -- i.e. the alphabet is
-- there, masked, and the pieces are the evidence; and the shape of the emitted
-- runtime. What it cannot: the base64 alphabet itself, and therefore not a
-- single frame byte, and therefore no payload string, number, identifier, opcode
-- name or instruction record. Counts and sizes leak; content does not. The frame
-- lengths and integrity digests do sit in the text as arithmetic, but a reader
-- cannot tell which number is which without a key that makes one of them check
-- out -- so they are counted as content, not as structure, and the control shows
-- what changes when the key is readable.
--
-- Baseline rule (same philosophy as the bench gate): the numbers below were
-- measured at seed 7 and are committed. A change may not make more of a build
-- statically recoverable without the PR that moved it updating this table and
-- saying why (`luajit tests/lifter.lua --update` rewrites it in place). Never
-- bump a baseline to turn a red gate green.
--
-- >>> LIFTER BASELINE (rewritten by `luajit tests/lifter.lua --update`)
local BASELINE = {
    balanced = { instructions = 0, constants = 0, frames_opened = 0, alphabet = 0, names = 0, opcodes = 0 },
    max = { instructions = 0, constants = 0, frames_opened = 0, alphabet = 0, names = 0, opcodes = 0 },
}
-- <<< LIFTER BASELINE
--
-- Denominators: `instructions` is what the builder actually compiled for the VM
-- half (captured by wrapping `tools.luavm.compiler.compile` for the duration of
-- the build, so dirt and number mutation are included); `constants` and `names`
-- are the payload's own planted values, listed below.
package.path = "./?.lua;" .. package.path

local protect = require("tools.luaprotect")
local vm = require("tools.luavm.compiler")
local bit = require("bit")

local passed, failed = 0, 0
local function test(name, fn)
    local ok, err = pcall(fn)
    if ok then
        passed = passed + 1
        print("ok   - " .. name)
    else
        failed = failed + 1
        print("FAIL - " .. name .. ": " .. tostring(err))
    end
end

local function note(text)
    print("note - " .. text)
end

-- ------------------------------------------------------------------ payload --
-- Canaries, mockenv discipline: the sealed pair is used by the payload but never
-- printed or returned, the observable one is the positive control. The names are
-- long on purpose -- a three-letter local would collide with the emitter's own
-- identifier soup and make a "name recovered" hit meaningless.
local SEALED_S = "LIFTER-SEALED-7a1c93d5e0c28b"
local SEALED_N = 874651239
local OBSERVED = "LIFTER-RAN-42beef31c7"
local SEALED_N2 = 61337

local PAYLOAD = table.concat({
    'local sealed_name = "' .. SEALED_S .. '"',
    'local pipeline_token = "' .. OBSERVED .. '-token"',
    'local magic_number = ' .. SEALED_N,
    'local salt_value = ' .. SEALED_N2,
    'local function helper_step(x, n)',
    '  local acc = salt_value',
    '  for i = 1, n do acc = acc + (x * i + magic_number) % 97 end',
    '  if sealed_name == "never" then return -1 end',
    '  return acc',
    'end',
    'local out = {}',
    'for k = 1, 6 do out[k] = helper_step(k, 3) end',
    'print("' .. OBSERVED .. '", out[6], #pipeline_token)',
    'return out',
}, "\n")

local CONSTANTS = { SEALED_S, SEALED_N, SEALED_N2, OBSERVED, OBSERVED .. "-token" }
local NAMES = { "sealed_name", "pipeline_token", "magic_number", "salt_value", "helper_step" }
local OPCODES = { "ADD", "MUL", "MOD", "GETL", "SETL", "CONST", "CALL", "JMP", "FORINIT",
                  "FORTEST", "FORINC", "GETG", "LEN", "NEWTABLE", "SETTABLE", "GETTABLE",
                  "RET", "CLOSURE", "ITERN" }

local SEED = 7
local PRESETS = { "balanced", "max" }

-- ------------------------------------------------------------------- lifter --
-- Everything below is static: string and arithmetic lexing over the artifact's
-- text, then the documented decoding stack. Nothing here loads or runs the
-- artifact, and nothing reads a global the host would provide.
local L = {}

-- All string literals, escapes decoded. The emitter escapes constants a text
-- rule might look for, so decoding the escapes is step zero of any real lift.
function L.literals(src)
    local out, i, n = {}, 1, #src
    local simple = { n = "\n", t = "\t", r = "\r", a = "\a", b = "\b", f = "\f",
                     v = "\v", ["\\"] = "\\", ['"'] = '"', ["'"] = "'" }
    while i <= n do
        local c = src:sub(i, i)
        if c == '"' or c == "'" then
            local buf, j = {}, i + 1
            while j <= n do
                local ch = src:sub(j, j)
                if ch == "\\" then
                    local nx = src:sub(j + 1, j + 1)
                    if simple[nx] then
                        buf[#buf + 1] = simple[nx]; j = j + 2
                    elseif nx:match("%d") then
                        local digits = src:sub(j + 1, j + 3):match("^%d%d?%d?")
                        buf[#buf + 1] = string.char(tonumber(digits) % 256)
                        j = j + 1 + #digits
                    elseif nx == "x" then
                        buf[#buf + 1] = string.char(tonumber(src:sub(j + 2, j + 3), 16) or 0)
                        j = j + 4
                    elseif nx == "\n" then
                        buf[#buf + 1] = "\n"; j = j + 2
                    else
                        buf[#buf + 1] = nx; j = j + 2
                    end
                elseif ch == c then
                    j = j + 1
                    break
                else
                    buf[#buf + 1] = ch; j = j + 1
                end
            end
            out[#out + 1] = { value = table.concat(buf), at = i, stop = j }
            i = j
        else
            i = i + 1
        end
    end
    return out
end

-- Every arithmetic literal, evaluated. The emitter spells a number as an
-- expression of integer operations (`(((5136+20)*7-140)/7)`) precisely so a text
-- rule finds no digits to grep for; evaluating the arithmetic is cheap and is
-- what any static reader does first. Only digits, operators, parentheses and
-- spaces are handed to the evaluator -- no identifiers, no calls -- and the scan
-- is bounded: a base64 frame is full of digits and plus signs, and following
-- those as if they were arithmetic would cost more than the attack is worth.
local MAX_EXPR = 96
function L.numbers(src)
    local out, i, n = {}, 1, #src
    while i <= n do
        if src:sub(i, i):match("%d") then
            local j = i
            while j <= n and j - i < MAX_EXPR
                and src:sub(j, j):match("[%d%+%-%*/%^%(%) ]") do
                j = j + 1
            end
            local run = src:sub(i, j - 1)
            if run:match("^[%d%s%+%-%*/%%%^%(%)]+$") then
                for _ = 1, 12 do
                    if not run:find("%d") then break end
                    local ok, value = pcall(function() return loadstring("return " .. run)() end)
                    if ok and type(value) == "number" and value == value and value < 2 ^ 53 then
                        out[#out + 1] = value
                        break
                    end
                    run = run:sub(1, #run - 1)
                end
            end
            i = j
        else
            i = i + 1
        end
    end
    return out
end

-- The frames: long literals drawn from one small symbol set, separators
-- included. Real builds carry one per frame (the runtime drops each after use).
function L.frames(literals)
    local frames = {}
    for _, literal in ipairs(literals) do
        local value = literal.value
        if #value > 400 then
            local seen, unique = {}, 0
            for i = 1, #value do
                local ch = value:sub(i, i)
                if not seen[ch] then seen[ch] = true; unique = unique + 1 end
            end
            if unique >= 32 and unique <= 70 then
                frames[#frames + 1] = { text = value, symbols = unique,
                                        at = literal.at, stop = literal.stop }
            end
        end
    end
    return frames
end

-- The base64 alphabet, if the artifact states it in plaintext. The builder
-- spells it as 8-symbol chunks joined with `..`, so a reader has to follow the
-- chain; a chain whose symbols are not printable is the masked form and tells
-- the reader nothing.
local function printable(value)
    for i = 1, #value do
        local b = value:byte(i)
        if b < 32 or b > 126 then return false end
    end
    return true
end

function L.chains(literals, source)
    local chains, i = {}, 1
    while i <= #literals do
        local value, j = literals[i].value, i
        if not source:sub(literals[i].stop, literals[i].stop + 1):match("^%s*$") or #value < 64 then
            while j < #literals do
                local gap = source:sub(literals[j].stop, literals[j + 1].at - 1)
                if gap:match("^%s*%.%.%s*$") then
                    j = j + 1
                    value = value .. literals[j].value
                else
                    break
                end
            end
        end
        chains[#chains + 1] = { value = value, parts = j - i + 1, at = literals[i].at }
        i = j + 1
    end
    return chains
end

function L.alphabet(literals, source)
    for _, chain in ipairs(L.chains(literals, source)) do
        local value = chain.value
        if #value >= 64 and #value <= 66 and printable(value) then
            local seen, ok = {}, true
            for i = 1, 64 do
                local ch = value:sub(i, i)
                if seen[ch] or not ch:match("[%w%+/_%.~=!%-]") then ok = false; break end
                seen[ch] = true
            end
            if ok then return value:sub(1, 65) end
        end
    end
    return nil
end

-- How the alphabet's own chunks look, and what attacking them yields. The
-- builder splits the 65-symbol alphabet into 8-symbol pieces and stores each as
-- an encrypted constant; the pieces are in the artifact, the symbols are not.
-- The reader can still try the documented unmaskings on them -- every visible
-- number as a xorshift key (the frame cipher), every single-byte key, and the
-- index-derived mask the constant pool uses -- and see if anything turns into
-- base64 material. Zero hits is a measurement; "not printable" would only be an
-- observation.
local ALPHABET_SYMBOLS = "^[%w%+/_%.~=!%-]+$"

local function alphabet_material(value)
    return printable(value) and value:find(ALPHABET_SYMBOLS) ~= nil
end

function L.chunk_evidence(literals)
    local chunks, shown = {}, 0
    for _, literal in ipairs(literals) do
        if #literal.value == 8 then
            chunks[#chunks + 1] = literal.value
            if printable(literal.value) then shown = shown + 1 end
        end
    end
    return chunks, shown
end

-- A single piece being printable proves nothing (eight random bytes are all
-- printable about one time in ten thousand, and the attack makes thousands of
-- tries). What a reader needs is a *set*: one transform that turns every piece
-- into alphabet material and covers most of the 65 symbols. A real alphabet
-- lands at 56 and up; a random unmasking reaches 8 only when all eight bytes of
-- one piece happen to be symbols, and covers nothing else. That gap is why the
-- gate below is a threshold and not a baseline: an exact count would move with a
-- rebuild and cry wolf, a jump of forty-odd symbols would not.
local function distinct_symbols(pieces)
    local seen, count = {}, 0
    for _, piece in ipairs(pieces) do
        if alphabet_material(piece) then
            for i = 1, #piece do
                local ch = piece:sub(i, i)
                if not seen[ch] then seen[ch] = true; count = count + 1 end
            end
        end
    end
    return count
end

function L.chunk_attack(chunks, numbers)
    local tries, best = 0, 0
    local function attempt(transform)
        tries = tries + 1
        local pieces = {}
        for index, chunk in ipairs(chunks) do
            pieces[index] = transform(chunk)
        end
        local distinct = distinct_symbols(pieces)
        if distinct > best then best = distinct end
    end
    for _, chunk in ipairs(chunks) do
        for _, key in ipairs(numbers) do
            attempt(function(value) return L.xor(value, key) end)
        end
        for key = 0, 255 do
            attempt(function(value)
                local out = {}
                for j = 1, #value do out[j] = string.char(bit.bxor(value:byte(j), key)) end
                return table.concat(out)
            end)
        end
        for index = 1, 40 do
            local key = (7 + index * 37) % 251 + 1
            attempt(function(value)
                local out = {}
                for j = 1, #value do
                    out[j] = string.char((value:byte(j) - key - (j * 11) % 256) % 256)
                end
                return table.concat(out)
            end)
        end
    end
    return best, tries
end

function L.b64(text, alpha)
    local map = {}
    for i = 1, 64 do map[alpha:sub(i, i)] = i - 1 end
    local values = {}
    for i = 1, #text do
        local v = map[text:sub(i, i)]
        if v then values[#values + 1] = v end
    end
    local out = {}
    for i = 1, #values - 3, 4 do
        local v = values[i] * 262144 + values[i + 1] * 4096 + values[i + 2] * 64 + values[i + 3]
        out[#out + 1] = string.char(math.floor(v / 65536) % 256,
            math.floor(v / 256) % 256, v % 256)
    end
    return table.concat(out), #values
end

function L.xor(s, key)
    local bxor, lshift, rshift = bit.bxor, bit.lshift, bit.rshift
    local out, x = {}, key % 4294967296
    if x == 0 then x = 1 end
    for i = 1, #s do
        x = bxor(x, lshift(x, 13)); x = bxor(x, rshift(x, 17)); x = bxor(x, lshift(x, 5))
        out[i] = string.char(bxor(s:byte(i), x % 256))
    end
    return table.concat(out)
end

-- LZSS, exactly as `tools/luavm.lua` writes it: a flag byte per eight tokens,
-- bit set = literal, clear = 12-bit offset in the top bits and a 3..18 length in
-- the bottom four. Returns nil when the stream cannot be read, which is what a
-- wrong key produces most of the time.
function L.unlzss(s, expected)
    local out, pos, n = {}, 1, #s
    while pos <= n do
        local flags = s:byte(pos); pos = pos + 1
        for b = 1, 8 do
            if pos > n then break end
            if math.floor(flags / 2 ^ (8 - b)) % 2 == 1 then
                out[#out + 1] = s:sub(pos, pos); pos = pos + 1
            else
                local hi, lo = s:byte(pos), s:byte(pos + 1)
                if not hi or not lo then return nil end
                pos = pos + 2
                local off = hi * 16 + math.floor(lo / 16)
                local len = lo % 16 + 3
                if off == 0 or off > #out then return nil end
                for _ = 1, len do out[#out + 1] = out[#out - off + 1] end
            end
        end
    end
    if expected and #out ~= expected then return nil end
    return table.concat(out)
end

function L.varint(s, p)
    local v, m = 0, 1
    while true do
        local b = s:byte(p)
        if not b then return nil end
        p = p + 1
        v = v + (b % 128) * m
        if b < 128 then return v, p end
        m = m * 128
        if m > 2 ^ 53 then return nil end
    end
end

-- The packed program description (`pack_payload` in tools/luavm.lua): varint
-- constant count + tagged constants, then one record per prototype -- name, one
-- string per instruction, line pairs, upvalues, params, local names, the shuffle
-- seeds, the definition lines, the flags -- then the two source halves, the
-- opcode name/id pairs and the virtualised-string pool. Gated (secure-tier)
-- builds carry one extra number per prototype (the factory mix), so the reader
-- tries both shapes and keeps the one that consumes the whole blob.
local function proto_reader(s, start)
    local p = start
    local reader = {}
    function reader.varint()
        local value
        value, p = L.varint(s, p)
        return value
    end
    function reader.str()
        local len = reader.varint()
        if not len or p + len - 1 > #s then return nil end
        local value = s:sub(p, p + len - 1)
        p = p + len
        return value
    end
    function reader.byte()
        local value = s:byte(p)
        p = p + 1
        return value
    end
    function reader.pos() return p end
    return reader
end

local function parse_protos(reader, nproto, gated)
    local protos, instructions = {}, 0
    for i = 1, nproto do
        local name = reader.str()
        if name == nil then return nil end
        local ncode = reader.varint()
        if not ncode or ncode > 500000 then return nil end
        local code = {}
        for k = 1, ncode do
            local instruction = reader.str()
            if instruction == nil then return nil end
            code[k] = instruction
        end
        instructions = instructions + ncode
        local count = reader.varint()                    -- line pairs
        if not count or count > 1000000 then return nil end
        for _ = 1, count do if reader.varint() == nil then return nil end end
        count = reader.varint()                          -- upvalues
        if not count or count > 10000 then return nil end
        local upvalues = {}
        for k = 1, count do
            local kind = reader.byte()
            if not kind then return nil end
            local slot = reader.varint()
            local upname = reader.str()
            if slot == nil or upname == nil then return nil end
            upvalues[k] = { kind = kind, slot = slot, name = upname }
        end
        count = reader.varint()                          -- params
        if not count or count > 10000 then return nil end
        for _ = 1, count do if reader.varint() == nil then return nil end end
        count = reader.varint()                          -- local names
        if not count or count > 100000 then return nil end
        local local_names = {}
        for k = 1, count do
            local local_name = reader.str()
            if local_name == nil then return nil end
            local_names[k] = local_name
        end
        local seeds = {}
        for k = 1, 4 do
            seeds[k] = reader.varint()
            if seeds[k] == nil then return nil end
        end
        local vararg = reader.byte()
        if not vararg then return nil end
        local varslot = reader.varint()
        local slots = reader.varint()
        if varslot == nil or slots == nil then return nil end
        local mix = nil
        if gated then
            mix = reader.varint()
            if mix == nil then return nil end
        end
        protos[i] = { name = name, code = code, local_names = local_names,
                      upvalues = upvalues, vararg = vararg == 1, mix = mix,
                      seeds = seeds, varslot = varslot, slots = slots }
    end
    return protos, instructions
end

local function parse_tail(reader)
    local compiler_source = reader.str()
    local append_source = reader.str()
    if compiler_source == nil or append_source == nil then return nil end
    local npairs = reader.varint()
    if not npairs or npairs > 100000 then return nil end
    local opcodes = {}
    for i = 1, npairs do
        local name = reader.str()
        local id = reader.varint()
        if name == nil or id == nil then return nil end
        opcodes[i] = { name = name, id = id }
    end
    local vpool = reader.str()
    if vpool == nil then return nil end
    local nvdesc = reader.varint()
    if not nvdesc or nvdesc > 1000000 then return nil end
    for _ = 1, nvdesc * 2 do if reader.varint() == nil then return nil end end
    return { compiler_source = compiler_source, append_source = append_source,
             opcodes = opcodes, vpool = vpool, stop = reader.pos() }
end

function L.packed(s, gated)
    local shapes = (gated == nil) and { false, true } or { gated }
    local last_why
    for _, shape in ipairs(shapes) do
        local reader = proto_reader(s, 1)
        local nconst = reader.varint()
        if nconst and nconst <= 500000 then
            local constants, broken = {}, false
            for i = 1, nconst do
                local tag = reader.byte()
                if not tag or tag < 1 or tag > 7 then broken = true; break end
                local raw = reader.str()
                if raw == nil then broken = true; break end
                constants[i] = { tag = tag, raw = raw }
            end
            if not broken then
                local nproto = reader.varint()
                if nproto and nproto <= 20000 then
                    local protos, instructions = parse_protos(reader, nproto, shape)
                    if protos then
                        local tail = parse_tail(reader)
                        if tail and tail.stop == #s + 1 then
                            return { constants = constants, protos = protos,
                                     instructions = instructions, opcodes = tail.opcodes,
                                     compiler_source = tail.compiler_source,
                                     append_source = tail.append_source,
                                     vpool = tail.vpool, gated = shape }
                        end
                        last_why = tail and ("tail ends at " .. tostring(tail.stop)
                            .. " of " .. (#s + 1)) or "unreadable tail"
                    else
                        last_why = "unreadable prototype record"
                    end
                else
                    last_why = "no proto count"
                end
            else
                last_why = "bad constant table"
            end
        else
            last_why = "no constant count"
        end
    end
    return nil, last_why or "not a packed program"
end

function L.digest(s, key)
    local h = 5381
    key = key or 0
    for i = 1, #s do h = (h * 31 + s:byte(i) + key) % 2147483647 end
    return h
end

-- One pass of the documented attack over an artifact's text. Returns the stage
-- it reached and what it recovered; `keys` is the candidate key set (the
-- artifact's own numeric literals, plus zero).
function L.attack(source)
    local result = { bytes = #source, frames = 0, frame_bytes = 0, symbols = 0,
                     alphabet = 0, bodies = 0, keys_tried = 0, frames_opened = 0,
                     instructions = 0, constants = 0, names = 0, opcodes = 0,
                     stage = "locate", plaintext = nil }
    local literals = L.literals(source)
    result.literals = #literals
    local frames = L.frames(literals)
    result.frames = #frames
    for _, frame in ipairs(frames) do
        result.frame_bytes = result.frame_bytes + #frame.text
        if frame.symbols > result.symbols then result.symbols = frame.symbols end
    end
    if #frames == 0 then return result, "no frame text found" end
    -- Structure the reader gets before any decoding: the arithmetic literals the
    -- emitter spells its numbers with are readable, and so is the shape of the
    -- alphabet's own chunks. Both are counts, not content -- and one of the
    -- numbers in the text is the packed length of each frame, unidentifiable
    -- without the key that would make it check out.
    local candidates, seen = { 0 }, { [0] = true }
    for _, value in ipairs(L.numbers(source)) do
        if not seen[value] then seen[value] = true; candidates[#candidates + 1] = value end
    end
    result.numbers = #candidates
    local chunks, printable_chunks = L.chunk_evidence(literals)
    result.chunk_literals = #chunks
    result.chunk_printable = printable_chunks
    result.chunk_best, result.chunk_tries = L.chunk_attack(chunks, candidates)
    result.stage = "alphabet"
    local alpha = L.alphabet(literals, source)
    if not alpha then
        return result, string.format(
            "no plaintext alphabet; %d alphabet-sized pieces, best unmasking %d of 65 symbols in %d tries",
            #chunks, result.chunk_best, result.chunk_tries)
    end
    result.alphabet = 1
    result.plaintext = alpha
    result.stage = "bodies"
    local bodies = {}
    for index, frame in ipairs(frames) do
        local body, symbols = L.b64(frame.text, alpha)
        bodies[index] = body
        result.bodies = result.bodies + #body
        result.symbols_seen = symbols
    end
    result.lengths_visible = 0
    for _, body in ipairs(bodies) do
        for candidate = #body - 3, #body do
            if seen[candidate] then
                result.lengths_visible = result.lengths_visible + 1
                break
            end
        end
    end
    result.stage = "frames"
    result.keys_tried = #candidates
    for index, body in ipairs(bodies) do
        for _, key in ipairs(candidates) do
            local cipher = L.xor(body, key)
            local marker = cipher:byte(1)
            if marker == 0 or marker == 1 then
                -- base64 pads its last group to three bytes and the LZSS stream
                -- has no trailer to absorb that, so the reader drops up to two
                -- bytes off the tail -- the same reason the builder sends the
                -- packed length with every frame.
                local plain
                if marker == 1 then
                    for trim = 0, 3 do
                        plain = L.unlzss(cipher:sub(2, #cipher - trim))
                        if plain then break end
                    end
                else
                    plain = cipher:sub(2)
                end
                if plain then
                    local program = L.packed(plain)
                    if program then
                        result.frames_opened = result.frames_opened + 1
                        result.stage = "content"
                        result.instructions = result.instructions + program.instructions
                        result.program = program
                        for _, constant in ipairs(program.constants) do
                            result.constant_values = result.constant_values or {}
                            result.constant_values[#result.constant_values + 1] = constant.raw
                        end
                        break
                    end
                end
            end
        end
    end
    return result, result.frames_opened > 0 and "frames opened" or "no candidate key opened a frame"
end

-- Score a lift against the ground truth: how many of the payload's own
-- instructions, constants, names and opcode names came back.
function L.score(result, truth)
    local score = { instructions = 0, constants = 0, names = 0, opcodes = 0,
                    frames_opened = result.frames_opened, alphabet = result.alphabet,
                    chunk_best = result.chunk_best or 0,
                    keys_tried = result.keys_tried, stage = result.stage }
    if not result.program then return score end
    score.instructions = result.instructions
    local text = {}
    for i, constant in ipairs(result.program.constants) do
        text[#text + 1] = constant.raw
        -- Numbers travel masked (`mask_number` in tools/luavm.lua); the mask is
        -- public, so a lifter that reaches this stage unmaskes them for free.
        if constant.tag == 1 or constant.tag == 7 then
            local unmasked = {}
            for j = 1, #constant.raw do
                local key = (truth.seed + i * 37) % 251 + 1
                unmasked[j] = string.char((constant.raw:byte(j) - key - (j * 11) % 256) % 256)
            end
            text[#text + 1] = table.concat(unmasked)
        end
    end
    for _, proto in ipairs(result.program.protos) do
        text[#text + 1] = proto.name
        for _, name in ipairs(proto.local_names or {}) do text[#text + 1] = name end
        for _, upvalue in ipairs(proto.upvalues or {}) do text[#text + 1] = tostring(upvalue.name) end
        for _, instruction in ipairs(proto.code) do text[#text + 1] = instruction end
    end
    for _, opcode in ipairs(result.program.opcodes or {}) do text[#text + 1] = opcode.name end
    local blob = table.concat(text, "\n")
    for _, constant in ipairs(truth.constants) do
        if blob:find(tostring(constant), 1, true) then score.constants = score.constants + 1 end
    end
    for _, name in ipairs(truth.names) do
        if blob:find("%f[%w_]" .. name .. "%f[^%w_]") then score.names = score.names + 1 end
    end
    for _, opcode in ipairs(truth.opcodes) do
        if blob:find("%f[%w_]" .. opcode .. "%f[^%w_]") then score.opcodes = score.opcodes + 1 end
    end
    return score
end

-- --------------------------------------------------------------- writer side --
-- The suite also writes artifacts, in the same documented format, so the lifter
-- can be proved on something it is *supposed* to break. This is not a second
-- builder: it packs constants and instruction records and nothing else, and it
-- exists to make the zero measurable.
local W = {}

function W.varint(n)
    local out = {}
    repeat
        local b = n % 128
        n = math.floor(n / 128)
        if n > 0 then b = b + 128 end
        out[#out + 1] = string.char(b)
    until n == 0
    return table.concat(out)
end

function W.str(s)
    return W.varint(#s) .. s
end

function W.packed(constants, protos, tail)
    tail = tail or {}
    local out = { W.varint(#constants) }
    for index, constant in ipairs(constants) do
        if constant.tag == 2 then
            out[#out + 1] = "\2" .. W.str(constant.value)
        else
            -- Same mask the builder uses, so the control exercises the unmasking
            -- path and not a shortcut.
            local masked = {}
            local text = string.format("%.17g", constant.value)
            for j = 1, #text do
                local key = (SEED + index * 37) % 251 + 1
                masked[j] = string.char((text:byte(j) + key + (j * 11) % 256) % 256)
            end
            out[#out + 1] = "\1" .. W.str(table.concat(masked))
        end
    end
    out[#out + 1] = W.varint(#protos)
    for _, proto in ipairs(protos) do
        out[#out + 1] = W.str(proto.name or "")
        out[#out + 1] = W.varint(#proto.code)
        for _, instruction in ipairs(proto.code) do out[#out + 1] = W.str(instruction) end
        out[#out + 1] = W.varint(0)                       -- line pairs
        out[#out + 1] = W.varint(0)                       -- upvalues
        out[#out + 1] = W.varint(2) .. W.varint(1) .. W.varint(2)   -- params
        local names = proto.local_names or {}
        out[#out + 1] = W.varint(#names)
        for _, name in ipairs(names) do out[#out + 1] = W.str(name) end
        out[#out + 1] = W.varint(4242) .. W.varint(0) .. W.varint(1) .. W.varint(#proto.code)
        out[#out + 1] = "\0"                             -- not a vararg
        out[#out + 1] = W.varint(3) .. W.varint(8)        -- varslot, slots
    end
    out[#out + 1] = W.str(tail.compiler_source or "")
    out[#out + 1] = W.str(tail.append_source or "")
    local opcodes = tail.opcodes or {}
    out[#out + 1] = W.varint(#opcodes)
    for _, opcode in ipairs(opcodes) do
        out[#out + 1] = W.str(opcode.name) .. W.varint(opcode.id)
    end
    out[#out + 1] = W.str(tail.vpool or "")
    out[#out + 1] = W.varint(0)                           -- no pool descriptors
    return table.concat(out)
end

function W.lzss(s)
    local n = #s
    local out, head, prev = {}, {}, {}
    local function insert(i)
        if i + 2 > n then return end
        local key = (s:byte(i) * 65536 + s:byte(i + 1) * 256 + s:byte(i + 2)) % 8192
        prev[i] = head[key]
        head[key] = i
    end
    local pos = 1
    while pos <= n do
        local flags_at = #out + 1
        out[flags_at] = "\0"
        local flags = 0
        for b = 1, 8 do
            if pos > n then break end
            local best_len, best_off = 0, 0
            if pos + 2 <= n then
                local key = (s:byte(pos) * 65536 + s:byte(pos + 1) * 256 + s:byte(pos + 2)) % 8192
                local cand, chain = head[key], 0
                local maxlen = math.min(18, n - pos + 1)
                while cand and pos - cand <= 4095 and chain < 24 do
                    local len = 0
                    while len < maxlen and s:byte(cand + len) == s:byte(pos + len) do len = len + 1 end
                    if len > best_len then best_len, best_off = len, pos - cand end
                    cand = prev[cand]
                    chain = chain + 1
                end
            end
            if best_len >= 3 then
                out[#out + 1] = string.char(math.floor(best_off / 16), (best_off % 16) * 16 + best_len - 3)
                for k = 0, best_len - 1 do insert(pos + k) end
                pos = pos + best_len
            else
                flags = flags + 2 ^ (8 - b)
                out[#out + 1] = s:sub(pos, pos)
                insert(pos)
                pos = pos + 1
            end
        end
        out[flags_at] = string.char(flags)
    end
    return table.concat(out)
end

function W.b64(s, alpha, sep, gap)
    local out = {}
    for i = 1, #s, 3 do
        local v = (s:byte(i) or 0) * 65536 + (s:byte(i + 1) or 0) * 256 + (s:byte(i + 2) or 0)
        local chunk = {}
        for k = 4, 1, -1 do
            local index = v % 64
            chunk[k] = alpha:sub(index + 1, index + 1)
            v = math.floor(v / 64)
        end
        out[#out + 1] = table.concat(chunk)
    end
    local text = table.concat(out)
    if not gap then return text end
    local spaced = {}
    for i = 1, #text do
        spaced[#spaced + 1] = text:sub(i, i)
        if i % gap == 0 and i < #text then spaced[#spaced + 1] = sep end
    end
    return table.concat(spaced)
end

-- A documented-format artifact: an alphabet literal the reader can see, the
-- frames, and (optionally) the key as a numeric literal. `fold` hides the key
-- behind a runtime digest, exactly as the builder does.
function W.artifact(program, options)
    local alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/!"
    local sep, gap = "!", 9
    local blob = "\1" .. W.lzss(program)
    if #blob > #program then blob = "\0" .. program end
    local cipher = L.xor(blob, options.key)
    local text = W.b64(cipher, alpha:sub(1, 64), sep, gap)
    local lines = {
        "-- a build the suite wrote itself, in the documented format",
        "local __alpha = " .. string.format("%q", alpha),
        options.fold and ("local __blob_key = " .. options.fold .. " + __RD")
            or ("local __blob_key = " .. tostring(options.key)),
        "local __L = { " .. #cipher .. " }",
        "local __frames = { " .. string.format("%q", text) .. " }",
        "return __frames",
    }
    return table.concat(lines, "\n"), #cipher
end

-- ------------------------------------------------------------------- ground truth --
-- What the payload's own VM program looks like, captured from the builder's own
-- compiler call. Not an execution of anything: the builder is being observed.
local captured = {}
local real_compile = vm.compile
local function build_with_truth(preset)
    captured = {}
    vm.compile = function(...)
        local program = real_compile(...)
        if type(program) == "table" and program.protos then captured[#captured + 1] = program end
        return program
    end
    local ok, artifact = pcall(protect.protect, PAYLOAD, { preset = preset, seed = SEED })
    vm.compile = real_compile
    assert(ok, "the " .. preset .. " build failed: " .. tostring(artifact))
    local instructions, protos = 0, 0
    for _, program in ipairs(captured) do
        protos = protos + #program.protos
        for _, proto in ipairs(program.protos) do instructions = instructions + #proto.code end
    end
    return artifact, { instructions = instructions, protos = protos,
                       constants = CONSTANTS, names = NAMES, opcodes = OPCODES, seed = SEED }
end

local cache = {}
local function artifact_of(preset)
    if not cache[preset] then
        local artifact, truth = build_with_truth(preset)
        cache[preset] = { artifact = artifact, truth = truth }
    end
    return cache[preset]
end

-- The canary scan targets PLAINTEXT leaks: a handler table or a string key
-- would appear in the artifact's code text. An encrypted frame blob can spell
-- any three-letter opcode by chance (its symbols include `=` and `+`, both
-- word boundaries), so the located frame spans are masked with spaces before
-- the scans run; everything outside the frames is scanned byte-identically.
local function mask_frame_spans(source)
    local literals = L.literals(source)
    local frames = L.frames(literals)
    if #frames == 0 then return source end
    local spans = {}
    for _, frame in ipairs(frames) do spans[#spans + 1] = { frame.at, frame.stop } end
    table.sort(spans, function(a, b) return a[1] < b[1] end)
    local parts, cursor = {}, 1
    for _, span in ipairs(spans) do
        parts[#parts + 1] = source:sub(cursor, span[1] - 1)
        -- blank the whole literal (quotes included), keeping length and newlines
        parts[#parts + 1] = (source:sub(span[1], span[2] - 1):gsub("[^\n]", " "))
        cursor = span[2]
    end
    parts[#parts + 1] = source:sub(cursor)
    return table.concat(parts)
end

-- The canary scan over one artifact: returns the kind and name of the first
-- leak it finds ("constant", "identifier", "opcode name"), or nil when clean.
local function canary_scan(artifact)
    local masked = mask_frame_spans(artifact)
    for _, constant in ipairs(CONSTANTS) do
        if masked:find(tostring(constant), 1, true) then
            return "constant", tostring(constant)
        end
    end
    for _, name in ipairs(NAMES) do
        if masked:find("%f[%w_]" .. name .. "%f[^%w_]") then
            return "identifier", name
        end
    end
    for _, opcode in ipairs(OPCODES) do
        if masked:find("%f[%w_]" .. opcode .. "%f[^%w_]") then
            return "opcode name", opcode
        end
    end
    return nil
end

local function percent(part, whole)
    if whole == 0 then return 0 end
    return math.floor(part * 1000 / whole + 0.5) / 10
end

-- --------------------------------------------------------------------- tests --
test("the payload's ground truth is what the suite thinks it is", function()
    for _, preset in ipairs(PRESETS) do
        local entry = artifact_of(preset)
        assert(entry.truth.instructions > 20,
            preset .. " compiled only " .. entry.truth.instructions .. " instructions")
        assert(entry.truth.protos >= 2, preset .. " compiled " .. entry.truth.protos .. " protos")
        assert(#entry.artifact > 10000, preset .. " artifact is only " .. #entry.artifact .. " bytes")
        -- And the payload really does run and use its canaries: without this the
        -- denominator could be a program that does nothing.
        local chunk = assert(loadstring(PAYLOAD, "=payload"))
        local printed = {}
        local real_print = print
        print = function(...) printed[#printed + 1] = table.concat({ ... }, "\t") end
        local ok, returned = pcall(chunk)
        print = real_print
        assert(ok, preset .. " payload failed: " .. tostring(returned))
        assert(table.concat(printed, "\n"):find(OBSERVED, 1, true), "the payload did not run")
    end
end)

test("the lifter's own codec round-trips -- the control is not measuring a stub", function()
    math.randomseed(20261228)
    local round_trips = 0
    local function round_trip(blob)
        local packed = "\1" .. W.lzss(blob)
        local plain = L.unlzss(packed:sub(2), #blob)
        assert(plain == blob, "LZSS round trip failed on " .. #blob .. " bytes")
        local alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/!"
        local text = W.b64(packed, alpha:sub(1, 64), "!", 11)
        local body = L.b64(text, alpha)
        assert(body:sub(1, #packed) == packed, "base64 round trip failed on " .. #packed .. " bytes")
        assert(L.xor(L.xor(blob, 1234567), 1234567) == blob, "xorshift is not an involution")
        round_trips = round_trips + 1
    end
    for _ = 1, 60 do
        local pieces = {}
        for i = 1, math.random(1, 40) do pieces[i] = string.char(math.random(0, 255)) end
        round_trip(table.concat(pieces))
    end
    for _ = 1, 60 do
        local pieces = {}
        for i = 1, math.random(1, 200) do pieces[i] = string.rep("abcdef", math.random(1, 3)) end
        round_trip(table.concat(pieces))
    end
    round_trip(string.rep("lua-protect ", 400))
    round_trip(W.packed({ { tag = 2, value = SEALED_S }, { tag = 1, value = SEALED_N, index = 2 } },
        { { name = "helper_step", code = { "ADD", "MUL", "RET" } } }))
    assert(round_trips == 122, "expected 122 round trips, ran " .. round_trips)
    note("codec round trips: " .. round_trips)
end)

-- The control program: the payload's own constants and a program shaped like the
-- compiled one, packed in the documented format.
local function control_program(truth)
    local constants = {}
    for index, value in ipairs(text_source_constants) do
        if type(value) == "number" then
            constants[#constants + 1] = { tag = 1, value = value, index = index }
        else
            constants[#constants + 1] = { tag = 2, value = value }
        end
    end
    local protos = {}
    local names = { "sealed_name", "pipeline_token", "magic_number", "salt_value", "helper_step" }
    local per = math.max(1, math.floor(truth.instructions / 3))
    local produced = 0
    local proto_index = 1
    while produced < truth.instructions do
        local code = {}
        for i = 1, math.min(per, truth.instructions - produced) do
            code[i] = OPCODES[(produced + i) % #OPCODES + 1] .. " " .. (produced + i)
        end
        produced = produced + #code
        protos[proto_index] = {
            name = (proto_index == 1) and "@payload" or ("proto_" .. proto_index),
            code = code,
            local_names = (proto_index == 1) and names or { "tmp_" .. proto_index },
        }
        proto_index = proto_index + 1
    end
    local opcodes = {}
    for index, name in ipairs(OPCODES) do opcodes[index] = { name = name, id = index } end
    return W.packed(constants, protos, { opcodes = opcodes, compiler_source = "" })
end

text_source_constants = { SEALED_S, SEALED_N, SEALED_N2, OBSERVED, OBSERVED .. "-token" }

test("a documented-format artifact the suite wrote is lifted to 100% -- the zero is measured", function()
    local truth = artifact_of("balanced").truth
    local program = control_program(truth)
    -- Control A: the alphabet and the key are both readable.
    local text, body_bytes = W.artifact(program, { key = 90210 })
    local result, why = L.attack(text)
    local score = L.score(result, truth)
    note(string.format(
        "control A: stage=%s frames=%d/%d keys tried=%d body=%d bytes, frame-lengths visible %d/%d",
        result.stage, result.frames_opened, result.frames, result.keys_tried,
        body_bytes, result.lengths_visible or 0, result.frames))
    assert(result.stage == "content", "control A stopped at " .. result.stage .. ": " .. tostring(why))
    assert(result.alphabet == 1, "control A did not find the plaintext alphabet")
    assert(result.frames_opened == result.frames,
        "control A opened " .. result.frames_opened .. " of " .. result.frames .. " frames")
    assert(score.instructions == truth.instructions, string.format(
        "control A recovered %d of %d instructions", score.instructions, truth.instructions))
    assert(score.constants == #truth.constants, string.format(
        "control A recovered %d of %d constants", score.constants, #truth.constants))
    assert(score.names == #truth.names, string.format(
        "control A recovered %d of %d names", score.names, #truth.names))
    assert(score.opcodes == #truth.opcodes, string.format(
        "control A recovered %d of %d opcode names", score.opcodes, #truth.opcodes))
    assert(result.lengths_visible == result.frames, string.format(
        "control A identified %d of %d frame lengths", result.lengths_visible, result.frames))

    -- Control B: same artifact, key folded into a runtime digest. The alphabet
    -- stage still succeeds and the frames still do not open: the two barriers
    -- are independent, and the second one alone is enough.
    local folded = W.artifact(program, { key = 90210, fold = "424242" })
    local result_b, why_b = L.attack(folded)
    local score_b = L.score(result_b, truth)
    assert(result_b.alphabet == 1, "control B lost the alphabet stage")
    assert(result_b.frames_opened == 0,
        "control B opened " .. result_b.frames_opened .. " frames with a folded key")
    assert(score_b.instructions == 0 and score_b.constants == 0,
        "control B recovered content without the key")
    assert(result_b.keys_tried > 20,
        "control B only tried " .. result_b.keys_tried .. " keys -- the search is not real")
    note(string.format("control B: alphabet found, %d keys tried, %d frames opened (%s)",
        result_b.keys_tried, result_b.frames_opened, tostring(why_b)))
end)

-- The real measurement, per preset, against the committed baseline.
local function measure(preset)
    local entry = artifact_of(preset)
    local result, why = L.attack(entry.artifact)
    local score = L.score(result, entry.truth)
    score.total_instructions = entry.truth.instructions
    score.total_constants = #entry.truth.constants
    score.total_names = #entry.truth.names
    score.total_opcodes = #entry.truth.opcodes
    score.why = why
    score.result = result
    return score, entry
end

for _, preset in ipairs(PRESETS) do
    test(preset .. ": a static reader recovers no payload content, and not more than the baseline", function()
        local score, entry = measure(preset)
        local base = BASELINE[preset]
        assert(base, "no baseline for " .. preset)
        note(string.format(
            "%s: stage=%s frames=%d (%d text bytes, %d symbols) alphabet=%d "
            .. "alphabet pieces %d (%d printable, best %d/65 symbols in %d tries) "
            .. "frame-lengths visible %d/%d numeric literals %d",
            preset, score.stage, score.result.frames, score.result.frame_bytes,
            score.result.symbols, score.alphabet,
            score.result.chunk_literals or 0, score.result.chunk_printable or 0,
            score.result.chunk_best or 0, score.result.chunk_tries or 0,
            score.result.lengths_visible or 0, score.result.frames,
            score.result.numbers or 0))
        note(string.format(
            "%s: instructions %d/%d (%.1f%%) constants %d/%d (%.1f%%) names %d/%d opcodes %d/%d [%s]",
            preset,
            score.instructions, score.total_instructions,
            percent(score.instructions, score.total_instructions),
            score.constants, score.total_constants,
            percent(score.constants, score.total_constants),
            score.names, score.total_names, score.opcodes, score.total_opcodes,
            tostring(score.why)))
        -- The gate, one metric at a time so a failure names the one that moved.
        assert(score.instructions <= base.instructions, string.format(
            "%s: statically recoverable instructions grew: %d (baseline %d, of %d total)",
            preset, score.instructions, base.instructions, score.total_instructions))
        assert(score.constants <= base.constants, string.format(
            "%s: statically recoverable constants grew: %d of %d (baseline %d)",
            preset, score.constants, score.total_constants, base.constants))
        assert(score.frames_opened <= base.frames_opened, string.format(
            "%s: frames opened statically grew: %d (baseline %d)",
            preset, score.frames_opened, base.frames_opened))
        assert(score.alphabet <= base.alphabet, string.format(
            "%s: the base64 alphabet is now readable in plaintext (baseline %d)",
            preset, base.alphabet))
        -- Threshold, not baseline: an alphabet needs 56+ of its 65 symbols to be
        -- usable, coincidences land in the low teens, and an exact count would
        -- move with any rebuild. A real leak crosses this line; noise cannot.
        assert(score.chunk_best < 32, string.format(
            "%s: the alphabet's pieces gave up %d of 65 symbols -- a readable alphabet "
            .. "is one transform away (a usable one needs 56+)", preset, score.chunk_best))
        assert(score.names <= base.names, string.format(
            "%s: payload identifiers recovered statically grew: %d of %d (baseline %d)",
            preset, score.names, score.total_names, base.names))
        assert(score.opcodes <= base.opcodes, string.format(
            "%s: opcode names recovered statically grew: %d of %d (baseline %d)",
            preset, score.opcodes, score.total_opcodes, base.opcodes))
        -- And the artifact is where it is: the frames are located and their
        -- sizes are visible, which is the structure the docs admit to.
        assert(score.result.frames >= 1, preset .. ": no frame text was even located")
        assert(entry.truth.instructions > 0)
    end)
end

test("no payload canary, identifier or opcode name appears in either artifact", function()
    for _, preset in ipairs(PRESETS) do
        local artifact = artifact_of(preset).artifact
        local kind, name = canary_scan(artifact)
        assert(kind == nil, preset .. ": " .. tostring(kind) .. " " .. tostring(name) .. " is in the artifact text")
    end
    note("canary/identifier/opcode scan: clean in balanced and max (payload frames masked; code text scanned byte-identically)")
end)

test("the canary scan ignores a coincidence inside a payload frame", function()
    local syms = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_"
    local parts = {}
    for i = 1, 500 do
        parts[#parts + 1] = syms:sub((i * 2654435761) % #syms + 1, (i * 2654435761) % #syms + 1)
    end
    local blob = table.concat(parts)
    local mid = 250
    blob = blob:sub(1, mid) .. "=MOD=" .. blob:sub(mid + 6) -- the exact max seed-7 coincidence
    assert(blob:find("%f[%w_]MOD%f[^%w_]"), "the test blob does not even contain the coincidence")
    local frame_literal = 'local __frame = "' .. blob .. '"'
    assert(L.frames(L.literals(frame_literal))[1] ~= nil, "the synthetic blob is not located as a frame")
    local code_tail = "\nreturn 40 + 2\n"
    local artifact = frame_literal .. code_tail
    local kind, name = canary_scan(artifact)
    assert(kind == nil, "an =MOD= inside a frame blob was read as a leak: " .. tostring(name))
end)

test("the canary scan still trips on plaintext leaks in code text", function()
    local base = 'local __frame = "fnord"\nlocal x = 1\n'
    local cases = {
        { text = base .. 'local s = "MOD"\n', expect = "opcode name", name = "MOD" },
        { text = base .. "local helper_step = 1\n", expect = "identifier", name = "helper_step" },
        { text = base .. 'local s = "LIFTER-SEALED-7a1c93d5e0c28b"\n', expect = "constant", name = "LIFTER-SEALED-7a1c93d5e0c28b" },
    }
    for _, case in ipairs(cases) do
        local kind, name = canary_scan(case.text)
        assert(kind == case.expect and name == case.name,
            "expected a " .. case.expect .. " hit for " .. case.name .. ", got " .. tostring(kind) .. " " .. tostring(name))
    end
end)

test("the gate would bite: a leaked alphabet or a weak build fails the comparison by name", function()
    -- Two sensitivity checks on the gate itself, so a green run cannot mean "the
    -- assertion compares zero with zero and neither side can move".
    local artifact = artifact_of("balanced").artifact
    local alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/!"
    local leaked = artifact .. "\nlocal __alpha = " .. string.format("%q", alpha) .. "\n"
    local result = L.attack(leaked)
    assert(result.alphabet == 1,
        "the lifter did not see a plaintext alphabet sitting in the artifact")
    assert(result.alphabet > BASELINE.balanced.alphabet,
        "the alphabet gate would not have fired on a leaked alphabet")

    local truth = artifact_of("balanced").truth
    local weak = L.score(L.attack(W.artifact(control_program(truth), { key = 90210 })), truth)
    assert(weak.instructions > BASELINE.balanced.instructions,
        "the instruction gate would not have fired on a build the lifter can open")
    assert(weak.constants > BASELINE.balanced.constants,
        "the constant gate would not have fired on a build the lifter can open")
end)

test("the lifter distinguishes a weak build from a real one -- it is not blind by construction", function()
    -- The same lifter that finds nothing in a real artifact finds everything in
    -- the suite's weak one. If this ever passed vacuously (e.g. the alphabet rule
    -- broken so nothing is found anywhere), the baseline above would be a lie.
    local truth = artifact_of("balanced").truth
    local weak = W.artifact(control_program(truth), { key = 90210 })
    local weak_result = L.attack(weak)
    local real_result = L.attack(artifact_of("balanced").artifact)
    assert(weak_result.alphabet == 1 and real_result.alphabet == 0,
        "the alphabet stage did not separate the weak build from the real one")
    assert(weak_result.frames_opened >= 1 and real_result.frames_opened == 0,
        "the frame stage did not separate the weak build from the real one")
end)

-- `--update` rewrites the committed baseline block in place, the way
-- `tools/bench.lua --update` rewrites the bench baseline. Everything else about
-- the run stays the same, so the printed table and the written one agree.
if arg and arg[1] == "--update" then
    local lines = { "local BASELINE = {" }
    for _, preset in ipairs(PRESETS) do
        local score = measure(preset)
        lines[#lines + 1] = string.format(
            "    %s = { instructions = %d, constants = %d, frames_opened = %d, "
            .. "alphabet = %d, names = %d, opcodes = %d },",
            preset, score.instructions, score.constants, score.frames_opened,
            score.alphabet, score.names, score.opcodes)
    end
    lines[#lines + 1] = "}"
    local block = table.concat(lines, "\n")
    local path = (arg[0] or "tests/lifter.lua")
    local file = assert(io.open(path, "rb"))
    local source = file:read("*a"); file:close()
    local first = source:find("local BASELINE = {", 1, true)
    local last = source:find("\n-- <<< LIFTER BASELINE", first, true)
    assert(first and last, "the baseline block markers are gone")
    local updated = source:sub(1, first - 1) .. block .. source:sub(last)
    file = assert(io.open(path, "wb"))
    file:write(updated); file:close()
    print("baseline rewritten in " .. path)
    os.exit(0)
end

print(string.format("\n%d/%d lifter tests passed", passed, failed))
if failed > 0 then os.exit(1) end
