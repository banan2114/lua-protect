#!/usr/bin/env luajit
-- Source-to-bytecode CLI and standalone Lua 5.1 VM emitter.
local compiler = require("tools.luavm.compiler")
local superops = require("tools.luavm.superops")
local numeric = require("tools.luavm.numeric")
local M = {}
local function read_compiler_source()
    local source = debug and debug.getinfo and debug.getinfo(1, "S").source or ""
    local path = source:sub(1, 1) == "@" and source:sub(2) or "tools/luavm.lua"
    local base = path:match("^(.*[/\\])") or "./"
    local file = io.open(base .. "luavm/compiler.lua", "rb")
    if not file then file = io.open("tools/luavm/compiler.lua", "rb") end
    if not file then return nil end
    local text = file:read("*a")
    file:close()
    -- A Windows checkout (no .gitattributes, core.autocrlf=true) ships the
    -- tool sources with CRLF, and every pattern the emitters match against
    -- them counts \n, not \r\n: normalize once so a checkout can never
    -- change what gets embedded.
    return (text:gsub("\r\n", "\n"))
end
local embedded_compiler_source = read_compiler_source()

local function read_tool_source(rel)
    local source = debug and debug.getinfo and debug.getinfo(1, "S").source or ""
    local path = source:sub(1, 1) == "@" and source:sub(2) or "tools/luavm.lua"
    local base = path:match("^(.*[/\\])") or "./"
    for _, candidate in ipairs({ base .. "../" .. rel, "tools/" .. rel }) do
        local file = io.open(candidate, "rb")
        if file then
            local text = file:read("*a")
            file:close()
            -- Same CRLF reason as read_compiler_source above.
            return (text:gsub("\r\n", "\n"))
        end
    end
    return nil
end

-- --native-embed-sign: the verifier that ships inside the loader (sha256 for
-- the digest, ed25519 for the signature, sha512 inside ed25519). Read once at
-- builder load, the same way the dynamic compiler source travels.
local embedded_sha512_source = read_tool_source("sha512.lua")
local embedded_sha256_source = read_tool_source("sha256.lua")
local embedded_ed25519_source = read_tool_source("ed25519.lua")

local function quote(s) return string.format("%q", s) end

-- A global whose name a text rule looks for is read from the environment by a
-- name assembled from bytes, so the identifier never appears in the artifact:
-- `getfenv(1)[string.char(108,111,97,100,...)]` reads the same function.
-- Every byte draws its own decimal-or-hex spelling from the emit stream,
-- passed down by the call sites (emit() is at the 60-upvalue ceiling, so no
-- extra upvalue may be added there). The very same builtin ("pcall",
-- "loadstring", ...) is spelled differently in two builds of two different
-- programs; the fixed decimal operand used to be the one fixed figure in
-- the invocation text.
local name_fallback = 1
local function name_expression(name, rand)
    local numbers = {}
    for i = 1, #name do
        local flip
        if rand then
            flip = rand(2) == 1
        else
            name_fallback = (name_fallback * 48271) % 2147483647
            flip = name_fallback % 2 == 0
        end
        if flip then
            numbers[i] = tostring(name:byte(i))
        else
            numbers[i] = string.format("0x%x", name:byte(i))
        end
    end
    return "string.char(" .. table.concat(numbers, ",") .. ")"
end

    -- Payload is one scrambled, per-build-alphabet base64 literal (+separator
    -- every 8..12 symbols): runtime reassembles it on load. Base64 over base32
    -- for size (+33% vs +60%); the separator breaks the long runs.
local B64_POOL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    -- Separator every `gap` symbols (8..12, per build), skipped by both decoders
    -- (__b64, ox_unpack), so no 16-symbol run can fire. It travels as the 65th
    -- alphabet char and is drawn outside the symbol pool.
local B64_SEPS = { "-", "_", ".", "~", "=", "!" }

    -- The pool descriptor packs three fixed-width fields: the offset (32
    -- bits), the length (13 bits) and the mask byte (8 bits); the three
    -- tile the low 53 bits of an exact double. Which of the six field orders
    -- is used is per-build; widths and the exact-double range stay as they
    -- are. Any tiling fits an exact double: the widest field is the 32-bit
    -- offset at bit 21 (the historic order), and even the "largest possible"
    -- descriptor (8191 in the 13-bit field next to a 32-bit field) stays
    -- below 2^53, so every order packs exactly.
local DESC_PERMS = {
    { 0, 8, 21 },    -- sel, ln, off  (the historic order)
    { 13, 0, 21 },   -- ln, sel, off
    { 0, 40, 8 },    -- sel, off, ln
    { 45, 0, 13 },   -- ln, off, sel
    { 32, 40, 0 },   -- off, sel, ln
    { 45, 32, 0 },   -- off, ln, sel
}

-- ABI version exported by native/ox.c (ox_abi()). Bump both together when the
-- exports or the KDF change: a stale module must be rejected, not misread.
local NATIVE_ABI = 0x00020017
-- The builder reads it too: a module from an older tree only fails at run time
-- ("native module mismatch"), on a machine that cannot rebuild anything, so
-- tools/luaprotect.lua asks the module before it packages it.
M.NATIVE_ABI = NATIVE_ABI

-- Varints are unsigned and must stay inside the exact-integer range; a negative
-- or fractional value used to encode garbage (or spin forever) instead of
-- failing the build.
-- Host gate: the program key is mixed with a digest of a value that only the
-- intended host can produce, so a static parser cannot decode the payload.
local function bind_digest_of(text, salt)
    local h = (2166136261 + salt) % 2147483647
    for i = 1, #text do
        h = (h * 131 + text:byte(i)) % 2147483647
    end
    return h
end

local function put_u(out, value)
    value = math.floor(value)
    if value ~= value or value < 0 or value > 2 ^ 53 then
        error("varint value out of range: " .. tostring(value), 3)
    end
    repeat
        local b = value % 128
        value = math.floor(value / 128)
        if value > 0 then b = b + 128 end
        out[#out+1] = string.char(b)
    until value == 0
end

local function put_str(out, value)
    value = value or ""
    put_u(out, #value)
    out[#out+1] = value
end

-- Same per-index mask the runtime uses for string constants; numbers are
-- stored as masked decimal text instead of plain "%.17g".
local function mask_number(text, index, seed)
    local key = (seed + index * 37) % 251 + 1
    local out = {}
    for j = 1, #text do
        out[j] = string.char((text:byte(j) + key + (j * 11) % 256) % 256)
    end
    return table.concat(out)
end

local function pack_payload(constants, prototypes, compiler_source, append_source, opcode_pairs, seed, vpool, vdesc, exact_lines, lazy)
    local out = {}
    put_u(out, #constants)
    for i = 1, #constants do
        local v = constants[i]
        if type(v) == "number" then
            out[#out+1] = "\1"
            put_str(out, mask_number(string.format("%.17g", v), i, seed or 0))
        elseif type(v) == "table" and v.__num ~= nil then
            -- A Lua 5.4 number spelling (cfxlua dialect): integer and float
            -- are different types there, so the spelling travels and the
            -- host's tonumber rebuilds 7 as an integer and 0x10p2 as a float.
            out[#out+1] = "\7"
            put_str(out, mask_number(v.__num, i, seed or 0))
        elseif type(v) == "string" then
            out[#out+1] = "\2"
            put_str(out, v)
        elseif type(v) == "table" and v.__i64 then
            -- Wider than a double, so the digits travel and the cdata is built
            -- at load time: "%.17g" would have flattened 9223372036854775807.
            out[#out+1] = v.unsigned and "\6" or "\5"
            put_str(out, v.__i64)
        elseif type(v) == "boolean" then
            out[#out+1] = v and "\3" or "\4"
        else
            error("luavm: cannot pack constant of type " .. type(v))
        end
    end
    put_u(out, #prototypes)
    for i = 1, #prototypes do
        local proto = prototypes[i]
        put_str(out, proto.name or "")
        -- One record per instruction, each with its own length. There is no
        -- contiguous stream and no offsets table: a dump of the prototype gives
        -- N independent blobs, and the masks differ per record.
        local code = proto.code or {}
        put_u(out, #code)
        for k = 1, #code do put_str(out, code[k]) end
    -- Line info only where it differs from the proto line (`linedefined`):
    -- proto = no entries, exact = (gap,line) pairs, none = no entries + line 0.
        local line_pairs = {}
        if exact_lines then
            local last_line_token = 0
            for k = 1, #proto.lines do
                local line = proto.lines[k]
                if line and line ~= 0 then
                    line_pairs[#line_pairs + 1] = k - last_line_token
                    line_pairs[#line_pairs + 1] = line
                    last_line_token = k
                end
            end
        end
        put_u(out, #line_pairs)
        for k = 1, #line_pairs do put_u(out, line_pairs[k]) end
        put_u(out, #proto.up)
        for k = 1, #proto.up do
            local up = proto.up[k]
            out[#out+1] = string.char(up[1])
            put_u(out, up[2])
            put_str(out, up[3])
        end
        put_u(out, #proto.params)
        for k = 1, #proto.params do put_u(out, proto.params[k]) end
        put_u(out, #proto.local_names)
        for k = 1, #proto.local_names do put_str(out, proto.local_names[k]) end
        -- One seed instead of the whole successor chain. The runtime rebuilds
        -- the permutation with the same LCG, so the stored order still is not
        -- the execution order -- it is just not written down twice.
        put_u(out, proto.next_seed or 0)
        put_u(out, proto.delta or 0)
        put_u(out, proto.linedefined or 0)
        put_u(out, proto.lastlinedefined or 0)
        out[#out+1] = proto.vararg and "\1" or "\0"
        put_u(out, proto.varslot or 0)
        put_u(out, proto.slots or 0)
        -- Gated (secure-preset) builds carry the factory mix: one number,
        -- material derived from this prototype's own constants. Absent in
        -- every other build, which is what keeps their bytes identical.
        if lazy then put_u(out, proto.mix or 0) end
    end
    put_str(out, compiler_source or "")
    put_str(out, append_source or "")
    put_u(out, #opcode_pairs)
    for i = 1, #opcode_pairs do
        put_str(out, opcode_pairs[i][1])
        put_u(out, opcode_pairs[i][2])
    end
    -- Virtualised strings: one masked pool plus packed descriptors, held
    -- outside the constant table.
    put_str(out, vpool or "")
    put_u(out, vdesc and #vdesc or 0)
    if vdesc then
        for i = 1, #vdesc do
            put_u(out, vdesc[i][1])
            put_u(out, vdesc[i][2])
        end
    end
    return table.concat(out)
end

-- Phase 3d, --deser-vm: the secure tier can carry its program description
-- as a serialized DESER program instead of the legacy direct-read binary.
-- What the loader materializes is identical in both paths: constants,
-- prototypes, the opcode map, the virtualised pool. What differs is who
-- builds the tables: a static, shape-specialised parser embedded as runtime
-- text (unchanged, byte-identical when this option is off), or a tiny,
-- generic stack machine (__unpack_payload in the deser text) that executes
-- the program carried inside the payload itself. The program is data like
-- any other frame content: it is covered by the frame digests, opened only
-- in-order after the key folds, and says nothing on its own.
--
-- Wire layout (LPD): [varint npool][pool strings (varint len + bytes)...]
-- [program ops...], where the program ops are:
--   1  PUSHI    varint                 push a number
--   2  PUSHSTR  varint pool_id         push pool[id]
--   4  PUSHT                           push true
--   5  PUSHF                           push false
--   6  NEWT                            open a table frame (table stack)
--   7  SETK     varint pool_id         t=top frame; v=pop value; t[pool[id]]=v
--   8  SETI                            t=top frame; i=pop; v=pop; t[i]=v
--   9  ENDT                            seal the top frame; push it as a value
--   12 END                             halt; the value stack holds the 7 roots
--   13 MKC                             pop index (number), pop raw (string);
--                                      push __mkconst(raw, index)
-- Fields are addressed by index: the bodies are unrolled with explicit
-- positions, so no loop counter is needed. Table fields carry the same
-- __F_* names as the direct path, so every downstream consumer is untouched.
-- Root order at END: constants, protos, compiler_source, append_source,
-- opcode_map, vpool, vdesc -- then one trailing seed per prototype, in id
-- order (the shuffles' LCG seeds; the loader rebuilds the chains).
local function pack_deser(constants, prototypes, compiler_source, append_source, opcode_pairs, seed, vpool, vdesc, exact_lines, lazy, field_alias)
    -- The program is packed before substitute_fields runs, so the field
    -- names it interns must already be the per-build aliases the emitted
    -- loader text reads -- otherwise the machine stores tables keyed by
    -- names nothing looks up. The caller passes the same map the emitter
    -- aliases with. Never falls back to the raw names.
    assert(type(field_alias) == 'table', "deser pack needs the field aliases")
    local A = function(field) return assert(field_alias[field], "deser pack: unknown field " .. tostring(field)) end
    local prog = {}
    local pool, pool_ids = {}, {}
    local function pbyte(b) prog[#prog + 1] = string.char(b) end
    local function pvar(n) put_u(prog, n) end
    local function intern(s)
        local id = pool_ids[s]
        if not id then
            id = #pool + 1
            pool[id] = s
            pool_ids[s] = id
        end
        return id
    end
    local function push_i(v) pbyte(1); pvar(v) end
    local function push_str(s) pbyte(2); pvar(intern(s)) end
    local function push_t() pbyte(4) end
    local function push_f() pbyte(5) end
    local function newt() pbyte(6) end
    local function setk(key) pbyte(7); pvar(intern(key)) end
    local function setf(field) pbyte(7); pvar(intern(A(field))) end
    local function seti() pbyte(8) end
    local function endt() pbyte(9) end
    local function end_prog() pbyte(12) end
    local function mkc() pbyte(13) end

    -- constants
    newt()
    for i = 1, #constants do
        local v = constants[i]
        local vt = type(v)
        if vt == "number" then
            newt(); push_str(mask_number(string.format("%.17g", v), i, seed or 0)); setf("nummask"); endt()
        elseif vt == "table" and v.__num ~= nil then
            -- Lua 5.4 number spelling (lua53/cfxlua builds): rides the same
            -- masked-string channel the direct format uses.
            newt(); push_str(mask_number(v.__num, i, seed or 0)); setf("nummask"); endt()
        elseif vt == "string" then
            -- {__mkconst(raw, i)}: the masked-constant table the lazy
            -- readers unmask on first read (phase 3a).
            newt(); push_str(v); push_i(i); mkc(); push_i(1); seti(); endt()
        elseif vt == "table" and v.__i64 then
            newt(); push_str(v.__i64); setf("bigint"); if v.unsigned then push_t() else push_f() end; setf("unsigned"); endt()
        elseif vt == "boolean" then
            if v then push_t() else push_f() end
        else
            error("luavm: cannot pack constant of type " .. vt)
        end
        push_i(i); seti()
    end
    endt()

    -- prototypes
    newt()
    for i = 1, #prototypes do
        local proto = prototypes[i]
        newt()
        push_str(proto.name or ""); setf("name")
        -- One record per instruction; the masks differ per record, as in
        -- the direct format.
        local code = proto.code or {}
        newt()
        for k = 1, #code do push_str(code[k]); push_i(k); seti() end
        endt()
        setf("code")
        -- Line info, absolute positions (the direct format stores gaps and
        -- accumulates at load; the table that results is identical).
        local line_pairs = {}
        if exact_lines then
            for k = 1, #proto.lines do
                local line = proto.lines[k]
                if line and line ~= 0 then line_pairs[#line_pairs + 1] = { k, line } end
            end
        end
        newt()
        for _, pair in ipairs(line_pairs) do push_i(pair[2]); push_i(pair[1]); seti() end
        endt()
        setf("lines")
        -- Upvalues: {kind, index, name}, positional.
        local up = proto.up
        newt()
        for k = 1, #up do
            local rec = up[k]
            newt()
            push_i(rec[1]); push_i(1); seti()
            push_i(rec[2]); push_i(2); seti()
            push_str(rec[3]); push_i(3); seti()
            endt()
            push_i(k); seti()
        end
        endt()
        setf("up")
        local params = proto.params
        newt()
        for k = 1, #params do push_i(params[k]); push_i(k); seti() end
        endt()
        setf("params")
        local local_names = proto.local_names
        newt()
        for k = 1, #local_names do push_str(local_names[k]); push_i(k); seti() end
        endt()
        setf("local_names")
        -- The successor chain is not stored: the length is the code length
        -- and the seed reproduces the builder's shuffle. The seeds travel as
        -- trailing values after the seven roots (see END); the loader
        -- rebuilds the chain in a static post-pass, identical math to the
        -- direct path.
        push_i(proto.delta or 0); setf("delta")
        push_i(proto.linedefined or 0); setf("linedefined")
        push_i(proto.lastlinedefined or 0); setf("lastlinedefined")
        if proto.vararg then push_t() else push_f() end; setf("vararg")
        push_i(proto.varslot or 0); setf("varslot")
        push_i(proto.slots or 0); setf("slots")
        -- Gated (secure-preset) builds carry the factory mix, as in the
        -- direct path; absent otherwise.
        if lazy then push_i(proto.mix or 0); setf("mix") end
        push_i(i); setf("id")
        endt()
        push_i(i); seti()
    end
    endt()

    -- compiler and append sources are plain strings on the value stack
    push_str(compiler_source or "")
    push_str(append_source or "")
    -- opcode map: alias -> opcode id
    newt()
    for i = 1, #opcode_pairs do
        push_i(opcode_pairs[i][2])
        setk(opcode_pairs[i][1])
    end
    endt()
    -- virtualised strings: the masked pool and its descriptors
    push_str(vpool or "")
    newt()
    if vdesc then
        for i = 1, #vdesc do
            push_i(vdesc[i][2])
            push_i(vdesc[i][1])
            seti()
        end
    end
    endt()
    -- Trailing seeds: one per prototype, in id order. The deser loader reads
    -- them positionally off the value stack after the roots.
    for i = 1, #prototypes do push_i(prototypes[i].next_seed or 0) end
    end_prog()

    -- Wire layout: [varint npool][pool strings...][program ops...]. The
    -- machine reads the pool first, then runs the program until END, so the
    -- frames decrypt and execute in one pass with nothing staged elsewhere.
    local out = {}
    put_u(out, #pool)
    for i = 1, #pool do put_str(out, pool[i]) end
    for i = 1, #prog do out[#out + 1] = prog[i] end
    return table.concat(out)
end

local function b64_encode(s, alpha, sep, gap)
    local out = {}
    for i = 1, #s, 3 do
        local v = (s:byte(i) or 0) * 65536 + (s:byte(i + 1) or 0) * 256 + (s:byte(i + 2) or 0)
        local chunk = {}
        for k = 4, 1, -1 do
            local idx = v % 64
            chunk[k] = alpha:sub(idx + 1, idx + 1)
            v = math.floor(v / 64)
        end
        out[#out+1] = table.concat(chunk)
    end
    local text = table.concat(out)
    if not (sep and gap) then return text end
    local spaced = {}
    for i = 1, #text do
        spaced[#spaced + 1] = text:sub(i, i)
        if i % gap == 0 and i < #text then spaced[#spaced + 1] = sep end
    end
    return table.concat(spaced)
end

-- The alphabet literal is 64 symbols in a row, which is exactly the run the
-- separator is there to break. Emit it as chunks joined at load time.
local function b64_literal(text)
    local parts = {}
    for i = 1, #text, 8 do parts[#parts + 1] = quote(text:sub(i, i + 7)) end
    return table.concat(parts, "..")
end

local LZ_MIN, LZ_MAX, LZ_WINDOW = 3, 18, 4095
local LZ_BITS = { 128, 64, 32, 16, 8, 4, 2, 1 }

-- Byte-oriented LZSS: flag bytes (8 tokens each), literals and 12-bit
-- back-references with 3..18 byte lengths. Text such as the generated runtime
-- shrinks to ~30%, so the encoding step no longer dominates the artifact.
local function lzss_compress(s)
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
        local flag_index = #out + 1
        out[flag_index] = "\0"
        local flags = 0
        for b = 1, 8 do
            if pos > n then break end
            local best_len, best_off = 0, 0
            if pos + LZ_MIN - 1 <= n then
                local key = (s:byte(pos) * 65536 + s:byte(pos + 1) * 256 + s:byte(pos + 2)) % 8192
                local cand = head[key]
                local chain = 0
                local maxlen = math.min(LZ_MAX, n - pos + 1)
                while cand and pos - cand <= LZ_WINDOW and chain < 24 do
                    local len = 0
                    while len < maxlen and s:byte(cand + len) == s:byte(pos + len) do len = len + 1 end
                    if len > best_len then best_len, best_off = len, pos - cand end
                    cand = prev[cand]
                    chain = chain + 1
                end
            end
            if best_len >= LZ_MIN then
                local off, len = best_off, best_len - 3
                out[#out + 1] = string.char(math.floor(off / 16), (off % 16) * 16 + len)
                for k = 0, best_len - 1 do insert(pos + k) end
                pos = pos + best_len
            else
                flags = flags + LZ_BITS[b]
                out[#out + 1] = s:sub(pos, pos)
                insert(pos)
                pos = pos + 1
            end
        end
        out[flag_index] = string.char(flags)
    end
    return table.concat(out)
end

-- Marker byte: 1 = LZSS follows, 0 = stored raw (incompressible input).
local function pack_blob(raw)
    local packed = lzss_compress(raw)
    if #packed < #raw then return "\1" .. packed end
    return "\0" .. raw
end

local function payload_digest(s, key)
    local h = 5381
    key = key or 0
    for i = 1, #s do h = (h * 31 + s:byte(i) + key) % 2147483647 end
    return h
end

    -- Dynamic-load factory lives inside the payload (schema never in release text)
    -- and receives runtime tables as arguments (no upvalues). Decoder primitives and
    -- per-proto encryption text are shared verbatim with the runtime (ox_step keys).
local STEP_XOR_SOURCE = [==[
local function __xor_stream(s,k)
  local bxor,lshift,rshift
  local __xo=bit or bit32
  if __xo and type(__xo.bxor)=='function' then bxor,lshift,rshift=__xo.bxor,__xo.lshift,__xo.rshift
  else local function bx(a,b) local r,m=0,1 for i=1,32 do local x,y=a%2,b%2 if x~=y then r=r+m end a=(a-x)/2 b=(b-y)/2 m=m*2 end return r end
   bxor=bx lshift=function(a,n) return (a*2^n)%4294967296 end rshift=function(a,n) return math.floor(a/2^n) end end
  local out,n={},0
  local x=k%4294967296
  for i=1,#s do
    x=bxor(x,lshift(x,13))
    x=bxor(x,rshift(x,17))
    x=bxor(x,lshift(x,5))
    n=n+1
    out[n]=bxor(s:byte(i),x%256)
  end
  return string.char(unpack(out,1,n))
end
]==]
-- Arithmetic twin of STEP_XOR_SOURCE for hosts with neither `bit` nor
-- `bit32` (CfxLua): same mod-2^32 unsigned domain, so the builder-side
-- bit-based xor_stream above and this emitted text produce identical bytes.
local STEP_XOR_SOURCE_CFX = [==[
local function __xor_stream(s,k)
  local function bx(a,b) local r,m=0,1 for i=1,32 do local x,y=a%2,b%2 if x~=y then r=r+m end a=(a-x)/2 b=(b-y)/2 m=m*2 end return r end
  local out,n={},0
  local x=k%4294967296
  for i=1,#s do
    x=bx(x,(x*8192)%4294967296)
    x=bx(x,math.floor(x/131072))
    x=bx(x,(x*32)%4294967296)
    n=n+1
    out[n]=bx(s:byte(i),x%256)
  end
  return string.char(unpack(out,1,n))
end
]==]
local xor_stream = assert(loadstring(STEP_XOR_SOURCE .. "\nreturn __xor_stream"))()

local B64_SOURCE = [==[
-- Bytes, not substrings: one string.byte per symbol instead of a substring plus a
-- table lookup, and one string.char per three decoded bytes instead of three. The
-- alphabet is 64 symbols, case-sensitive (A and a are different symbols, that is
-- where the sixth bit goes), and the 65th character, when present, is the
-- separator the encoder drops between runs; it is skipped. A duplicate symbol is
-- refused rather than decoded into garbage.
local function __b64(s,alpha)
  local map={}
  local sep=#alpha>64 and alpha:byte(65) or nil
  for i=1,64 do
    local c=alpha:byte(i)
    if map[c] then error('bad payload') end
    map[c]=i-1
  end
  -- Eight symbols at a time: 48 bits fit a double exactly, so one group emits
  -- six bytes through a single string.char instead of two groups of three. The
  -- tail may hold a half group; the missing symbols count as zero and the caller
  -- truncates by the real length, exactly as it does for the short last group.
  local out,n,p,len={},0,1,#s
  while p<=len do
    local v,got=0,0
    while got<8 do
      local c=s:byte(p)
      if not c then break end
      p=p+1
      if c~=sep then
        local d=map[c]
        if not d then error('bad payload') end
        v=v*64+d
        got=got+1
      end
    end
    -- A short tail keeps its symbols in the low bits: shift them where a full
    -- group would have put them, so the byte extraction below stays aligned.
    while got<8 do v=v*64 got=got+1 end
    n=n+1
    out[n]=string.char(math.floor(v/1099511627776)%256,math.floor(v/4294967296)%256,
      math.floor(v/16777216)%256,math.floor(v/65536)%256,math.floor(v/256)%256,v%256)
  end
  return table.concat(out)
end
]==]

-- Hex for file names derived from build bytes (never a secret: the
-- fingerprint names the build, the salt names the release).
local function native_mod_hex(text)
    return (text:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

    -- --native-embed loading: POSIX via memfd+dlopen("/proc/self/fd/N") (fallback:
    -- mkdtemp 0700 + O_EXCL file, deleted after load); Windows via per-run %TEMP% dir
    -- + LoadLibrary, delete right after load. Two pcalls: losing one platform's group
    -- must not lose the other's.
local EMBED_CDEF = {
    "int memfd_create(const char*,unsigned int);" ..
    " long write(int,const void*,unsigned long); int close(int);" ..
    " int open(const char*,int,...); char* mkdtemp(char*);" ..
    " int unlink(const char*); int rmdir(const char*);",
    "int CreateDirectoryA(const char*,void*);" ..
    " void* CreateFileA(const char*,unsigned long,unsigned long,void*,unsigned long,unsigned long,void*);" ..
    " int WriteFile(void*,const void*,unsigned long,unsigned long*,void*);" ..
    " int CloseHandle(void*); int DeleteFileA(const char*); int RemoveDirectoryA(const char*);",
}

local function embedded_load_source(name, abi, size, check, name32, size32)
    -- Dual-bitness Windows embeds carry a second blob (the x86 DLL beside the
    -- x64 one): most Windows LuaJITs are 32-bit and refuse an x64 DLL outright,
    -- so the loader picks by ffi.arch. `check` is nil or a table
    -- { setup, pub, sig, sig32 } for --native-embed-sign (one signature per
    -- blob, same key). Load failures keep the OS error in __err and surface
    -- it: the bare "cannot be loaded" cost a support round-trip to diagnose
    -- (arch mismatch, AV-eaten temp file and missing boilerplate all read
    -- the same until the OS text is attached).
    local dual = size32 ~= nil
    local head = dual and "local __a32=(__ff.arch=='x86')\n" or ""
    if type(check) == "table" then
        -- --native-embed-sign: the signature covers the packed text together
        -- with the alphabet and the length that decide what it decodes to
        -- (the emitter builds the same string, in that order). It is
        -- checked here, before __unblob sees a byte, so a damaged blob is
        -- refused by signature no matter which byte moved: the LZSS parser
        -- never answers for data no signature has seen. The module bytes
        -- themselves are covered transitively -- unpacking is a pure function
        -- of (alphabet, length, text) -- and the bytes still reach dlopen only
        -- after this check.
        local verifier = dual and
            ("if not __ed.verify(" .. quote(check.pub) .. ",__sha256.sha256(__a..'|'.." ..
             "(__a32 and " .. size32 .. " or " .. size .. ")..'|'.." ..
             "(__a32 and __emb32 or __emb))," ..
             "(__a32 and " .. quote(check.sig32 or "") .. " or " .. quote(check.sig) .. "))")
            or
            ("if not __ed.verify(" .. quote(check.pub) .. ",__sha256.sha256(__a..'|" ..
             size .. "|'..__emb)," .. quote(check.sig) .. ")")
        head = head .. check.setup .. verifier ..
            " then error('native module signature mismatch') end\n"
    end
    if dual then
        head = head ..
            "__nb=__unblob((__a32 and __b64(__emb32,__a) or __b64(__emb,__a)):sub(1,__a32 and " ..
            size32 .. " or " .. size .. "))\n" ..
            "local __nm=__a32 and " .. quote(name32 or name) .. " or " .. quote(name) .. "\n"
    else
        head = head ..
            "__nb=__unblob(__b64(__emb,__a):sub(1," .. size .. "))\n" ..
            "local __nm=" .. quote(name) .. "\n"
    end
    return head .. ([[
__nx=(function(__bd)
 local __C=__ff.C
 local __win=(__ff.os=='Windows')
 local __dir,__file,__lib,__err=nil,nil,nil,nil
 local function __wr(__fd,__d)
  local __p,__l=__ff.cast('const char*',__d),#__d
  while __l>0 do local __n=__C.write(__fd,__p,__l) if not __n or __n<=0 then return false end
   __p=__p+__n __l=__l-__n end
  return true
 end
 if not __win then
  local __ok,__mc=pcall(function() return __C.memfd_create end)
  if __ok and __mc then
   local __fd=__mc('oxlib',1)
   if __fd and __fd>=0 then
    if __wr(__fd,__bd) then local __g,__m=pcall(__ff.load,'/proc/self/fd/'..__fd) if __g then __lib=__m else __err=__m end end
    __C.close(__fd)
   end
  end
  if not __lib then
   local __tmpl=(os.getenv('TMPDIR') or '/tmp')..'/oxXXXXXX'
   local __buf=__ff.new('char[?]',#__tmpl+1,__tmpl)
   local __dp=__C.mkdtemp(__buf)
   if __dp~=nil then
    __dir=__ff.string(__dp) __file=__dir..'/'..__nm
    -- O_WRONLY|O_CREAT|O_EXCL: 193 on Linux (1|64|128). The BSDs use different
    -- values (macOS/FreeBSD: 1|0x0200|0x0800); a wrong mask there never creates
    -- a partial file (the flag set without O_CREAT cannot open a nonexistent
    -- file), so try this platform's first, then the other.
    local __fl=(__ff.os=='Linux') and 193 or 2561
    local __fd=__C.open(__file,__fl,__ff.cast('int',448))
    if not __fd or __fd<0 then __fd=__C.open(__file,(__fl==193) and 2561 or 193,__ff.cast('int',448)) end
    if __fd and __fd>=0 then __wr(__fd,__bd) __C.close(__fd) else __err='cannot create temp file in '..__dir end
   else __err='cannot create temp dir' end
  end
 else
  local __tmp=(os.getenv('TEMP') or os.getenv('TMP') or '.')
  local __seed=(os.time()%%2147483647)+math.floor(os.clock()*1000000)
  for __i=1,16 do
   __seed=(__seed*48271)%%2147483647
   local __cand=__tmp..'\\ox'..string.format('%%08x',__seed)
   if __C.CreateDirectoryA(__cand,nil)~=0 then
    __dir=__cand __file=__cand..'\\'..__nm
    local __h=__C.CreateFileA(__file,0x40000000,0,nil,1,0x80,nil)
    if __h~=nil and __h~=__ff.cast('void*',-1) then
     local __n=__ff.new('unsigned long[1]',0)
     local __p,__l=__ff.cast('const char*',__bd),#__bd
     while __l>0 do if __C.WriteFile(__h,__p,__l,__n,nil)==0 or __n[0]==0 then break end
      __p=__p+__n[0] __l=__l-__n[0] end
     __C.CloseHandle(__h)
    else __err='cannot create temp file in '..__cand end
    break
   end
  end
  if not __file then __err='cannot create temp directory under '..__tmp end
 end
 if not __lib and __file then local __g,__m=pcall(__ff.load,__file) if __g then __lib=__m else __err=__m end end
 if __file then
  if __win then pcall(__C.DeleteFileA,__file) pcall(__C.RemoveDirectoryA,__dir)
  else pcall(__C.unlink,__file) pcall(__C.rmdir,__dir) end
 end
 if not __lib then error('native module cannot be loaded'..(__err and (': '..tostring(__err)) or '')) end
 if type(__lib.ox_abi)~='cdata' then error('native module mismatch') end
 if __lib.ox_abi()~=%d then error('native module mismatch') end
 return __lib
end)(__nb)
]]):format(abi)
end

local DESC_SOURCE = [==[
local function __desc(s,key)
  local bxor,lshift,rshift
  local __xo=bit or bit32
  if __xo and type(__xo.bxor)=='function' then bxor,lshift,rshift=__xo.bxor,__xo.lshift,__xo.rshift
  else local function bx(a,b) local r,m=0,1 for i=1,32 do local x,y=a%2,b%2 if x~=y then r=r+m end a=(a-x)/2 b=(b-y)/2 m=m*2 end return r end
   bxor=bx lshift=function(a,n) return (a*2^n)%4294967296 end rshift=function(a,n) return math.floor(a/2^n) end end
  local out,n,block,bn={},0,{},0
  local x=key%4294967296
  if x==0 then x=1 end
  for i=1,#s do
    x=bxor(x,lshift(x,13))
    x=bxor(x,rshift(x,17))
    x=bxor(x,lshift(x,5))
    bn=bn+1
    block[bn]=bxor(s:byte(i),x%256)
    if bn==256 then
      n=n+1
      out[n]=string.char(unpack(block,1,256))
      block,bn={},0
    end
  end
  if bn>0 then n=n+1; out[n]=string.char(unpack(block,1,bn)) end
  return table.concat(out)
end
local function __dig(s,key) local h=5381; key=key or 0; for i=1,#s do h=(h*31+s:byte(i)+key)%2147483647 end; return h end
]==]

local LZ_SOURCE = [==[
local function __lz(s)
  local out,n,i,len={},0,1,#s
  while i<=len do
    local flags=s:byte(i); i=i+1
    local mask=128
    while mask>=1 and i<=len do
      if flags>=mask then
        flags=flags-mask
        n=n+1
        out[n]=s:sub(i,i); i=i+1
      else
        local b1,b2=s:byte(i,i+1)
        if not b2 then error('bad payload') end
        i=i+2
        local start=n-(b1*16+(b2-b2%16)/16)+1
        if start<1 then error('bad payload') end
        for k=0,b2%16+2 do n=n+1; out[n]=out[start+k] end
      end
      mask=mask/2
    end
  end
  return table.concat(out)
end
local function __unblob(s) if s:byte(1)==1 then return __lz(s:sub(2)) end return s:sub(2) end
]==]

-- Arithmetic twin of DESC_SOURCE for CfxLua hosts (see STEP_XOR_SOURCE_CFX).
local DESC_SOURCE_CFX = [==[
local function __desc(s,key)
  local function bx(a,b) local r,m=0,1 for i=1,32 do local x,y=a%2,b%2 if x~=y then r=r+m end a=(a-x)/2 b=(b-y)/2 m=m*2 end return r end
  local out,n,block,bn={},0,{},0
  local x=key%4294967296
  if x==0 then x=1 end
  for i=1,#s do
    x=bx(x,(x*8192)%4294967296)
    x=bx(x,math.floor(x/131072))
    x=bx(x,(x*32)%4294967296)
    bn=bn+1
    block[bn]=bx(s:byte(i),x%256)
    if bn==256 then
      n=n+1
      out[n]=string.char(unpack(block,1,256))
      block,bn={},0
    end
  end
  if bn>0 then n=n+1; out[n]=string.char(unpack(block,1,bn)) end
  return table.concat(out)
end
local function __dig(s,key) local h=5381; key=key or 0; for i=1,#s do h=(h*31+s:byte(i)+key)%2147483647 end; return h end
]==]

local DECODE_SOURCE = B64_SOURCE .. DESC_SOURCE .. LZ_SOURCE
local DECODE_SOURCE_CFX = B64_SOURCE .. DESC_SOURCE_CFX .. LZ_SOURCE

-- Per-build spellings of the static decode/runtime templates (the mba_*
-- forms inside emit()). File scope on purpose: emit() sits at LuaJIT's
-- 200-local ceiling, so nothing may add a local there. spell_decode_source
-- rewrites __dig's one plain loop; spell_runtime does the same for the
-- frame-chain key and the successor-shuffle step inside the assembled
-- runtime text. Both assert the shape they rewrite is still present -- a
-- silent miss would ship the plain spelling in every build.
local spelled_decode_source = DECODE_SOURCE
-- Handler-table text for the --dispatch table family (threaded code). emit() sits at the 200-local
-- ceiling, so (like spelled_decode_source) this rides a file-scope slot.
local ret_handlers_source = ""
local function spell_decode_source(rand, mba_expr31, mba_fold, whole)
    local src, n = whole:gsub(
        "h=%(h%*31%+s:byte%(i%)%+key%)%%2147483647", function()
            return "h=" .. mba_expr31(rand, mba_fold, "h", "(s:byte(i)+key)", false)
        end, 1)
    assert(n == 1, "internal: __dig loop spelling not found in the decode source")
    return src
end
-- Frame-chain key and successor-shuffle step spelled per build inside the
-- assembled runtime (file-scope helper; emit() has no locals spare).
-- The PR-A scope invariant rides here (file-scope too, for the same reason):
-- every __EK occurrence in the assembled runtime lives inside the chunk whose
-- outermost function declares the trailing __EK parameter (the bind and the
-- stateful-decode builds add it; the plain build carries none). Handler bodies -- superinstruction
-- decoders included -- are closures spliced into that same chunk, so
-- wherever a pad is emitted the parameter is lexically in scope. Checked
-- before substitute_fields and before the renaming pass so the names are the
-- ones the templates use; a scope miss (a handler emitted outside the
-- factory, or the parameter suffix lost) fails the build instead of decoding
-- garbage at run time.
local function spell_runtime(runtime, rand, mba_add, mba_fold, per_run_on)
    local n1, n2
    local ek_hits = select(2, runtime:gsub("__EK", ""))
    if per_run_on then
        assert(runtime:find(",__EK)", 1, true), "per-run build lost the __EK factory parameter")
        -- bind adds at least two pad sites of its own (re-key blocks, pool
        -- bodies, spdecode); stateful-decode alone contributes exactly two
        -- (the factory parameter and the chain-seed read).
        assert(ek_hits >= 2, "per-run build lost its pad sites")
    else
        assert(ek_hits == 0, "non-per-run build emits __EK (breaks byte-identity)")
    end
    runtime, n1 = runtime:gsub("local key = %(__blob_key %+ prev%) %% 2147483647",
        function() return "local key = " .. mba_add("__blob_key", "prev") end, 1)
    runtime, n2 = runtime:gsub("st=%(st%*48271%)%%2147483647", function()
        if rand(2) == 1 then return "st=((st*48271))%2147483647" end
        return "st=" .. mba_fold("(st*48271)")
    end, 1)
    assert(n1 == 1 and n2 == 1, "internal: runtime spelling sites not found")
    return runtime
end

-- (acc + add) % M when the addend is past 2^53 (the Knuth products in the
-- chain keys, ~5.7e18): +c-c wraps and reassociation round there, so only
-- plain, Mersenne fold and doubling survive -- doubling is exact at any
-- magnitude because scaling by 2 commutes with rounding. `add` must be
-- pure: the fold spells it twice.
local function mba_add_big(rand, mba_fold, acc, add)
    local form = rand(3)
    if form == 1 then
        return "(" .. acc .. "+(" .. add .. "))%2147483647"
    elseif form == 2 then
        return mba_fold("(" .. acc .. "+" .. add .. ")")
    end
    return "(((" .. acc .. "*2)+((" .. add .. ")*2))/2)%2147483647"
end

-- Expression spelling of (acc*31 + add) % M for the proto-chain links and
-- __dig's loop. One expression, no temp statement (mba_step's temp form
-- would cost a local per record/byte). The *31 as product, difference or
-- neighbourhood sum; the addend optionally wrapped; the reduction plain
-- or folded. fold_ok=false keeps per-byte sites from spelling add twice.
local function mba_expr31(rand, mba_fold, acc, add, fold_ok)
    local form = rand(fold_ok and 5 or 4)
    if form == 1 then
        return "((" .. acc .. "*31)+" .. add .. ")%2147483647"
    elseif form == 2 then
        return "((" .. acc .. "*32-" .. acc .. ")+" .. add .. ")%2147483647"
    elseif form == 3 then
        return "((" .. acc .. "*30+" .. acc .. ")+" .. add .. ")%2147483647"
    elseif form == 4 then
        local c = rand(2147483646)
        return "((" .. acc .. "*31)+(" .. add .. "+" .. c .. "-" .. c .. "))%2147483647"
    end
    return mba_fold("((" .. acc .. "*31)+" .. add .. ")")
end

-- Phase 3a: score a prototype's own constants into one number. The fold is
-- deterministic, nonzero, and independent of the build seed: it binds a
-- prototype's record keystream to the exact constants that prototype
-- references (the v15.2 factory pattern), so the seed alone does not open it.
-- `refs` carries the interned constant ids referenced by CONST/GETG/SETG/REFG
-- operands; `str_refs` carries the pool descriptor ids of virtualized string
-- constants referenced the same way. Plaintext spelling is %.17g / tostring
-- of the cdata, matching the unpack side's canonical forms.
local function lazy_mix_fold(constants, refs, str_refs, vdesc)
    local h = 5381
    for _, ref in ipairs(refs) do
        local c = constants[ref]
        local t
        if type(c) == "number" then
            t = string.format("%.17g", c)
        elseif type(c) == "table" and c.__i64 then
            t = tostring(c.__i64)
        elseif type(c) == "table" and c.__num ~= nil then
            t = tostring(c.__num)
        elseif type(c) == "string" then
            t = c
        else
            t = tostring(c)
        end
        h = (h * 31 + ref) % 2147483647
        for j = 1, #t do h = (h * 31 + t:byte(j) + ref) % 2147483647 end
    end
    for _, id in ipairs(str_refs) do
        h = (h * 31 + id) % 2147483647
        local d = vdesc and vdesc[id]
        if d then
            local a, b = d[1], d[2]
            h = (h * 31 + (a % 256)) % 2147483647
            h = (h * 31 + (math.floor(a / 256) % 256)) % 2147483647
            h = (h * 31 + (math.floor(a / 65536) % 256)) % 2147483647
            if b then
                h = (h * 31 + (b % 256)) % 2147483647
                h = (h * 31 + (math.floor(b / 256) % 256)) % 2147483647
            end
        end
    end
    if h == 0 then h = 1 end
    return h
end

-- The cfxlua twin of APPEND_SOURCE (built below once the plain source is
-- defined): addconst there also has to turn a {__num=...} spelling marker
-- into the host number instead of storing the table as a string constant.
local APPEND_SOURCE = [[
return function(__protos,__constants,__opcodes,__seed,__debug_symbols,__writeu,__mk_i64)
local function __append_program(program,name)
  local base=#__protos
  for i=1,#program.protos do __protos[base+i]={} end
  local function addconst(v) local id=#__constants+1; if type(v)=='string' then local key=(__seed+id*37)%251+1; local o={} for j=1,#v do o[j]=string.char((v:byte(j)+key+(j*11)%256)%256) end; __constants[id]={table.concat(o)} elseif type(v)=='table' and v.__i64 then __constants[id]={__i64c=__mk_i64(v.__i64,v.unsigned)} else __constants[id]=v end; return id end
  for pi,p in ipairs(program.protos) do
    local chunks={}
    -- Same position-dependent rotation as the static emitter (delta is 0 for
    -- runtime prototypes, so pk comes from the new id alone).
    local pk = ((base + pi) * 13) % __NOPS
    for pc,ins in ipairs(p.code) do
      local op=ins[1]
      local id=__opcodes[op]
      if not id then error('unsupported dynamic opcode '..tostring(op)) end
      local args={}
      for j=2,#ins do
        local v=ins[j]
        if op=='CONST' and j==2 or (op=='GETG' or op=='SETG' or op=='REFG') and j==2 then
          v=addconst(v)
        elseif op=='CLOSURE' and j==2 then
          v=base+v
        end
        args[#args+1]=v
      end
      local stored=(id-((pc*pk)%__NOPS)-1)%__NOPS+1
      local r=(__LAY_OP==2) and {string.char((#args+__ARGB)%256,stored)} or {string.char(stored,(#args+__ARGB)%256)}
      for _,v in ipairs(args) do
        if type(v)=='number' then r[#r+1]=string.char(__TAG_NUM); __writeu(r,v)
        elseif type(v)=='table' then r[#r+1]=string.char(__TAG_TAB); __writeu(r,#v); for _,x in ipairs(v) do __writeu(r,x) end
        else error('bad dynamic operand') end
      end
      chunks[pc]=table.concat(r)
    end
    local next_tokens={}
    for pc=1,#chunks do next_tokens[pc]=pc+1 end
    -- Each record is masked on its own, with a position-dependent keystream
    -- (k = its index, j = byte inside the record), exactly like the static
    -- prototypes.
    local cipher={}
    for k=1,#chunks do local raw=chunks[k]; local o={}
      for j=1,#raw do o[j]=string.char((raw:byte(j)+(__seed+(base+pi)*__MIX_ID+k*__MIX_I+j*__MIX_OFF)%256)%256) end
      cipher[k]=table.concat(o)
    end
    local up={}
    for i,d in ipairs(p.upvalues) do up[i]={d.kind=='local' and 1 or 2,d.index,__debug_symbols and d.name or '(stripped)'} end
    local local_names=p.local_names or {}
    if not __debug_symbols then local_names={}; for i=1,(p.slots or 0) do local_names[i]='(stripped)' end end
    __protos[base+pi]={__F_code=cipher,__F_dyn=1,__F_id=base+pi,__F_lines=p.lines,__F_next=next_tokens,__F_delta=0,__F_up=up,__F_params=p.params,__F_local_names=local_names,__F_linedefined=p.linedefined or 0,__F_lastlinedefined=p.lastlinedefined or 0,__F_vararg=p.vararg or false,__F_varslot=p.vararg_slot or 0,__F_slots=p.slots or 0,__F_name=name}
  end
  return base+1
end
return __append_program
end
]]

-- Phase 3a: factory-keyed twins of the append source. The runtime-mounted
-- prototypes fold the constants they reference into one `mixl` number and
-- key their records with it, exactly like build-time prototypes -- the
-- build seed alone does not open a mounted chunk. `mixl` rides the record
-- as __F_mix; decode reads it from there. Every rewrite is asserted: a
-- silent no-op here would ship unkeyed records.
local function make_lazy_append(base)
    local n
    -- canon helper: plaintext constant -> the text the fold mixes in
    local canon = "  local function __canon(v) if type(v)=='string' then return v elseif type(v)=='number' then return string.format('%%.17g',v) elseif type(v)=='boolean' then return v and 't' or 'f' elseif type(v)=='table' then local s=v.__i64 or v.__num or 'x' return tostring(s) end return '?' end\n"
    base, n = base:gsub("(  local function addconst%(v%)[^\n]*\n)", "%1" .. canon, 1)
    assert(n == 1, "lazy append: addconst anchor")
    -- per-prototype scratch slots, before the per-proto loop
    base, n = base:gsub("  for pi,p in ipairs%(program%.protos%) do\n    local chunks={}\n",
        "  for pi,p in ipairs(program.protos) do\n    local chunks={}\n    local mixrefs={}\n    local mixl=0\n", 1)
    assert(n == 1, "lazy append: proto loop anchor")
    -- collect the material while operands are translated (v is plaintext here)
    base, n = base:gsub("          v=addconst%(v%)\n",
        "          local __cid=addconst(v) mixrefs[#mixrefs+1]={__cid,__canon(v)} v=__cid\n", 1)
    assert(n == 1, "lazy append: addconst call anchor")
    -- fold once, right before the successor-chain rebuild (v is ciphered by then)
    base, n = base:gsub("    local next_tokens={}\n",
        "    do local h=5381 for _,r in ipairs(mixrefs) do h=(h*31+r[1])%%2147483647 local t=r[2] for j=1,#t do h=(h*31+t:byte(j)+r[1])%%2147483647 end end if h==0 then h=1 end mixl=h end\n    local next_tokens={}\n", 1)
    assert(n == 1, "lazy append: fold anchor")
    -- the per-record keystream mixes it in
    base, n = base:gsub("j%*__MIX_OFF%)%%256%)%%256%) end",
        "j*__MIX_OFF+mixl)%%256)%%256) end", 1)
    assert(n == 1, "lazy append: keystream anchor")
    -- and the record carries it to the runtime
    base, n = base:gsub("{__F_code=cipher,__F_dyn=1,",
        "{__F_mix=mixl,__F_code=cipher,__F_dyn=1,", 1)
    assert(n == 1, "lazy append: record anchor")
    return base
end

-- cfxlua variant: addconst also converts {__num=...} spelling markers via
-- the host tonumber. Plain find/sub keeps the base source untouched.
local APPEND_SOURCE_CFX = (function()
    local needle = "elseif type(v)=='table' and v.__i64 then __constants[id]={__i64c=__mk_i64(v.__i64,v.unsigned)}"
    local at = APPEND_SOURCE:find(needle, 1, true)
    assert(at, "APPEND_SOURCE addconst anchor")
    local cut = at + #needle
    return APPEND_SOURCE:sub(1, cut) ..
        " elseif type(v)=='table' and v.__num~=nil then __constants[id]=tonumber(v.__num)" ..
        APPEND_SOURCE:sub(cut + 1)
end)()

-- Gated twins of both: the factory keystream for runtime-mounted prototypes.
local APPEND_SOURCE_LAZY = make_lazy_append(APPEND_SOURCE)
local APPEND_SOURCE_CFX_LAZY = make_lazy_append(APPEND_SOURCE_CFX)

-- Strings are not decoded by a named function: the STR handler rebuilds each
-- literal from the pool inside the dispatch loop, so there is no single
-- function to wrap and log. The pool entry is a packed descriptor
-- (offset, length, per-string selector); decoys sit next to real entries.
local STR_BODY = "local d=__vdesc[a] local c=__vcache[a] " ..
    "if c==nil then local sel=math.floor(d/__DSS)%256 local ln=math.floor(d/__DLN)%8192 local off=math.floor(d/__DOFF)%4294967296 " ..
    "local s=__vpool:sub(off+1,off+ln) local t={} " ..
    "for j=1,ln do t[j]=string.char((s:byte(j)-sel-((off+j)*11)%256)%256) end " ..
    "c=table.concat(t) __vcache[a]=c __vq[#__vq+1]=a " ..
    "if #__vq>__VLIMIT then __vcache[table.remove(__vq,1)]=nil end end push(c)"

-- Same rebuild, but without the cache: nothing decoded survives the
-- instruction, so a dump taken after the program ran holds no clear text.
local STR_BODY_TRANSIENT = "local d=__vdesc[a] local sel=math.floor(d/__DSS)%256 local ln=math.floor(d/__DLN)%8192 local off=math.floor(d/__DOFF)%4294967296 " ..
    "local s=__vpool:sub(off+1,off+ln) local t={} " ..
    "for j=1,ln do t[j]=string.char((s:byte(j)-sel-((off+j)*11)%256)%256) end " ..
    "push(table.concat(t))"

    -- Native decode: pool slice in, finished literal out -- string.char/concat stay
    -- untouched, so dumper hooks log nothing. All module calls go through one helper
    -- when --native-names renames exports (a stale name is an ffi error at runtime).
-- --native-names bookkeeping lives on the superops table, not as new
-- file-scope locals: emit() is already against LuaJIT's 60-upvalue and
-- 200-local ceilings (see the note above superops.bind), and superops is an
-- upvalue it has anyway. The loops that read the declarations are here so the
-- emitter only stores results.
-- Every call this text makes has to be in the map. A map read from a header
-- (--native-names-from) can be older than the build calling it -- a new
-- --secure-online build against a header drawn before those five exports were
-- in the list is exactly this case -- and the artifact would then call one
-- plain name into a module that exports aliases: a missing symbol at the
-- target instead of a refusal here. ox_abi is the documented exception.
local function names_gap(text, names)
    local missing, seen = {}, {}
    for field in text:gmatch("%.(ox_[%w_]+)%(") do
        if field ~= "ox_abi" and not names[field] and not seen[field] then
            seen[field] = true
            missing[#missing + 1] = field
        end
    end
    table.sort(missing)
    return missing
end

-- Which field the adapter table (native/ox_lua.c) is asked for: the alias when
-- this build has a names map, the plain `open` otherwise. It lives on superops
-- for the upvalue budget (see the note above), and it is what makes a plain
-- adapter a refusal rather than a fall back on a renamed build.
superops.adapter_open_field = function(native)
    if native and native.names and native.names.ox_open then
        return "__ox." .. native.names.ox_open
    end
    return "__ox.open"
end

local function rename_native_calls(text, names)
    if not names then return text end
    local missing = names_gap(text, names)
    if #missing > 0 then
        error("native_names: the export map does not cover " .. table.concat(missing, ", ") ..
            " -- this build calls " .. (#missing > 1 and "them" or "it") ..
            ". Draw a map for this build (--native-names) or re-draw the header from " ..
            "the same tree (`luajit tools/native.lua names native/ox_names.h`)", 3)
    end
    -- Any receiver, not just __nx: the interpreter hands the module to its own
    -- chunk under a local whose name the renaming pass has already randomised.
    -- A name the map does not have (ox_abi) is left alone.
    -- %w has no underscore in it: "ox_%w+" stops at the first "_" and matches
    -- nothing, which is why this is spelled out as [%w_].
    return (text:gsub("%.(ox_[%w_]+)%(", function(field)
        local alias = names[field]
        return alias and ("." .. alias .. "(") or nil
    end))
end

local STR_NATIVE_DECODE = "local sel=math.floor(d/__DSS)%256 local ln=math.floor(d/__DLN)%8192 local off=math.floor(d/__DOFF)%4294967296 " ..
    "if __vcap==nil or __vcap<ln then __vcap=ln>0 and ln or 1 __vbuf=__ffi.new('uint8_t[?]',__vcap) " ..
    "__vlen=__ffi.new('size_t[1]') end " ..
    "if __nx.ox_vstr(__vpool,#__vpool,off,ln,sel,__vbuf,__vcap,__vlen)~=0 then error('damaged payload') end "

local STR_CACHE_TAIL = "__vcache[a]=c __vq[#__vq+1]=a " ..
    "if #__vq>__VLIMIT then __vcache[table.remove(__vq,1)]=nil end end push(c)"

local STR_BODY_NATIVE = "local d=__vdesc[a] local c=__vcache[a] if c==nil then " ..
    STR_NATIVE_DECODE .. "c=__ffi.string(__vbuf,tonumber(__vlen[0])) " .. STR_CACHE_TAIL

local STR_BODY_NATIVE_CACHE = "local c=__vcache[a] local d=__vdesc[a] if c==nil then " ..
    STR_NATIVE_DECODE .. "c=__ffi.string(__vbuf,tonumber(__vlen[0])) " .. STR_CACHE_TAIL

local STR_BODY_NATIVE_TRANSIENT = "local d=__vdesc[a] " .. STR_NATIVE_DECODE ..
    "push(__ffi.string(__vbuf,tonumber(__vlen[0])))"

-- Constant-table strings use a per-index key instead of a selector; ox_vstr()
-- takes it as `sel` with offset 0, so one C entry point covers both pools.
-- Phase 3a lazy readers (gated builds). Decoded material is cached in
-- place: marker tables become plain values on first read. The i64 arm
-- converts the marker into the same __i64c template the eager unpack used
-- to build at load, then serves fresh copies -- two reads of the same
-- constant are never rawequal, exactly like the eager path.
-- Phase 3a (decoy transient): the live-decoy startup pass decodes CONST reads
-- so decoy prototypes run with real values, but the pass must not populate the
-- constant pool -- otherwise constants of the copied protos materialize at
-- load, before any real call. These twins decode exactly as the lazy readers do
-- but skip every write-back while __decoy_mode is set. They are only emitted in
-- gated builds with live decoys; everywhere else the base lazy readers (or the
-- eager ones) are used, which is what keeps those builds byte-identical.
local function make_lazy_getconst(base, arms)
    local out = base
    for _, arm in ipairs(arms) do
        local plain, repl, count = arm[1], arm[2], arm[3] or 1
        local at = 1
        local seen = 0
        while true do
            local s, e = out:find(plain, at, true)
            if not s then break end
            out = out:sub(1, s - 1) .. repl .. out:sub(e + 1)
            seen = seen + 1
            at = s + #repl
        end
        assert(seen == count, "lazy getconst arm matched " .. seen .. " times, expected " .. count .. ": " .. plain)
    end
    return "local __decoy_mode=false\n" .. out
end

local LAZY_WRITEBACK_SHARED = {
    -- wide-int marker conversion (both variants)
    { "__constants[i]={__i64c=c}; return __copy_i64(c)",
      "if not __decoy_mode then __constants[i]={__i64c=c} end; return __copy_i64(c)" },
    -- number arm (both variants)
    { "__unmask(v.__F_nummask,i)); __constants[i]=v; return v",
      "__unmask(v.__F_nummask,i)); if not __decoy_mode then __constants[i]=v end; return v" },
}
-- NB: `{unpack(t), extra}` keeps only t[1] (a multi-return in non-final
-- position shrinks to one value), so the shared arms are copied explicitly.
local function merge_arms(extra)
    local t = {}
    for _, arm in ipairs(LAZY_WRITEBACK_SHARED) do t[#t + 1] = arm end
    for _, arm in ipairs(extra) do t[#t + 1] = arm end
    return t
end
local LAZY_WRITEBACK_LUA = merge_arms({
    -- string arm, Lua reader: the `end` after the write-back closes the
    -- `if type(v)=='table'` wrapper, so the guarded form needs one `end` for
    -- the guard and one for the wrapper.
    { "v=table.concat(o); __constants[i]=v end; return v",
      "v=table.concat(o); if not __decoy_mode then __constants[i]=v end end; return v" },
})
local LAZY_WRITEBACK_NATIVE = merge_arms({
    -- string arm, native reader
    { "v=__ffi.string(__vbuf,tonumber(__vlen[0])) __constants[i]=v end return v",
      "v=__ffi.string(__vbuf,tonumber(__vlen[0])) if not __decoy_mode then __constants[i]=v end end return v" },
})

local GETCONST_LUA_LAZY = "local function __getconst(i) local v=__constants[i]; if type(v)=='table' and v.__F_bigint then local c=__mk_i64(v.__F_bigint, v.__F_unsigned == true); __constants[i]={__i64c=c}; return __copy_i64(c) end; if type(v)=='table' and v.__i64c then return __copy_i64(v.__i64c) end; if type(v)=='table' then if v.__F_nummask then v=tonumber(__unmask(v.__F_nummask,i)); __constants[i]=v; return v end; local raw=v[1]; local key=(__seed+i*37)%251+1; local o={} for j=1,#raw do o[j]=string.char((raw:byte(j)-key-(j*11)%256)%256) end; v=table.concat(o); __constants[i]=v end; return v end\n"

local GETCONST_NATIVE_LAZY = "local function __getconst(i) local v=__constants[i]; if type(v)=='table' and v.__F_bigint then local c=__mk_i64(v.__F_bigint, v.__F_unsigned == true); __constants[i]={__i64c=c}; return __copy_i64(c) end; " ..
    "if type(v)=='table' and v.__i64c then return __copy_i64(v.__i64c) end; " ..
    "if type(v)=='table' and v.__F_nummask then v=tonumber(__unmask(v.__F_nummask,i)); __constants[i]=v; return v end; " ..
    "if type(v)=='table' then local raw=v[1] local key=(__seed+i*37)%251+1 local n=#raw " ..
    "if __vcap==nil or __vcap<n then __vcap=n>0 and n or 1 __vbuf=__ffi.new('uint8_t[?]',__vcap) " ..
    "__vlen=__ffi.new('size_t[1]') end " ..
    "if __nx.ox_vstr(raw,n,0,n,key,__vbuf,__vcap,__vlen)~=0 then error('damaged payload') end " ..
    "v=__ffi.string(__vbuf,tonumber(__vlen[0])) __constants[i]=v end return v end\n"

local GETCONST_LUA = "local function __getconst(i) local v=__constants[i]; if type(v)=='table' then if v.__i64c then return __copy_i64(v.__i64c) end; local raw=v[1]; local key=(__seed+i*37)%251+1; local o={} for j=1,#raw do o[j]=string.char((raw:byte(j)-key-(j*11)%256)%256) end; v=table.concat(o); __constants[i]=v end; return v end\n"

-- PR-A (--bind-strings): every string the VM hands out is masked a second
-- time, on top of the per-build mask, with a key derived from a per-run
-- word the hidden loader draws at startup (__ek). The packed bytes travel
-- exactly as before; only the decode changes, and it changes at two sites
-- that agree at run time and disagree in a standalone replay:
--   * the load-time re-key adds the pad to the marker bytes and the pool;
--   * the fetch-time decode subtracts it before the usual per-build unmask.
-- The two sites read the same __ek when the VM runs, so the pads cancel.
-- A carve that extracts the machinery and the ciphertext but not the
-- startup re-key (or the loader that binds it) falls back to __ek=1 at
-- fetch against __ek=0 at load: the pads no longer cancel and the output
-- is garbage. That is a consistency link, not a secret -- the drawn word
-- is r+t (a heap address plus wall time), the effective space is small,
-- an offline sweep is feasible, and the pad arithmetic is exact at drawn
-- magnitudes. Entropy quality never affects correctness -- both sites
-- read one variable. The fetch fallback (nonzero) is deliberately not the
-- load fallback.
-- Number constants are untouched: fuse.secure folds and i64 markers keep
-- the old __unmask path. The --native-strings C reader (ox_vstr) is not
-- bindable from here; this is the Lua-side binding.
local GETCONST_LUA_BIND = "local function __getconst(i) local v=__constants[i]; if type(v)=='table' then if v.__i64c then return __copy_i64(v.__i64c) end; local raw=v[1]; v=__spdecode(raw,i); __constants[i]=v end; return v end\n"
local GETCONST_LUA_LAZY_BIND = "local function __getconst(i) local v=__constants[i]; if type(v)=='table' and v.__F_bigint then local c=__mk_i64(v.__F_bigint, v.__F_unsigned == true); __constants[i]={__i64c=c}; return __copy_i64(c) end; if type(v)=='table' and v.__i64c then return __copy_i64(v.__i64c) end; if type(v)=='table' then if v.__F_nummask then v=tonumber(__unmask(v.__F_nummask,i)); __constants[i]=v; return v end; local raw=v[1]; v=__spdecode(raw,i); __constants[i]=v end; return v end\n"
local LAZY_WRITEBACK_LUA_BIND = merge_arms({
    -- string arm, Lua reader, bound: the lazy template spells the decode as
    -- one call, so the guarded write-back wraps the call itself.
    { "v=__spdecode(raw,i); __constants[i]=v end; return v",
      "v=__spdecode(raw,i); if not __decoy_mode then __constants[i]=v end end; return v" },
})
-- The bound string fetch: the per-build unmask plus the per-run pad. The
-- __ek=1 fallback is what a standalone replay (no loader binding) gets.
local BIND_SPDECODE_SRC = "local function __spdecode(v,i) local key=(__seed+i*37)%251+1; local r=__EK or 1; local o={} for j=1,#v do o[j]=string.char((v:byte(j)-key-(j*11)%256-((r%2147483647*48271+i*40503+j*97+104729)%2147483647)%256)%256) end; return table.concat(o) end\n"
-- The matching load-time re-key, applied once right after __unpack_payload
-- returns and before anything reads the constants or the pool. The __ek=0
-- fallback is the replay-side twin of the fetch fallback. Pool bytes are
-- keyed by pool position only (no i term), matching the STR handler's
-- global (off+j) position keying.
local BIND_REKEY_SRC = "do for i=1,#__constants do local v=__constants[i] if type(v)=='table' and type(v[1])=='string' then local r=__EK or 0; local o={} for j=1,#v[1] do o[j]=string.char((v[1]:byte(j)+((r%2147483647*48271+i*40503+j*97+104729)%2147483647)%256)%256) end v[1]=table.concat(o) end end end\n" ..
    "do if __vpool and #__vpool>0 then local r=__EK or 0; local o={} for j=1,#__vpool do o[j]=string.char((__vpool:byte(j)+((r%2147483647*48271+j*97+104729)%2147483647)%256)%256) end __vpool=table.concat(o) end end\n"
local STR_BODY_BIND = "local d=__vdesc[a] local c=__vcache[a] " ..
    "if c==nil then local sel=math.floor(d/__DSS)%256 local ln=math.floor(d/__DLN)%8192 local off=math.floor(d/__DOFF)%4294967296 " ..
    "local s=__vpool:sub(off+1,off+ln) local t={} " ..
    "for j=1,ln do t[j]=string.char(((s:byte(j)-sel-((off+j)*11)%256-((((__EK or 1)%2147483647*48271+(off+j)*97+104729)%2147483647)%256))%256)) end " ..
    "c=table.concat(t) __vcache[a]=c __vq[#__vq+1]=a " ..
    "if #__vq>__VLIMIT then __vcache[table.remove(__vq,1)]=nil end end push(c)"
local STR_BODY_TRANSIENT_BIND = "local d=__vdesc[a] local sel=math.floor(d/__DSS)%256 local ln=math.floor(d/__DLN)%8192 local off=math.floor(d/__DOFF)%4294967296 " ..
    "local s=__vpool:sub(off+1,off+ln) local t={} " ..
    "for j=1,ln do t[j]=string.char(((s:byte(j)-sel-((off+j)*11)%256-((((__EK or 1)%2147483647*48271+(off+j)*97+104729)%2147483647)%256))%256)) end " ..
    "push(table.concat(t))"
-- PR-C (--stateful-decode): an ordering barrier for the string byte paths.
-- The --bind-strings pad above is a pure function of the byte position, so a
-- replay that reimplements the pad reproduces each position independently.
-- This layer makes the pad a function of the position AND a per-run chain: at
-- VM startup the runtime walks the pool bytes (then the load-time constant
-- bytes, in constant order) advancing
--   s <- (s*48271 + position) % 2147483647
-- from a seed folded out of the per-run word, stores the four bytes of s for
-- every position in an in-memory string (__sdt), and re-masks each byte with
-- the top byte of s. Every fetch subtracts the same top byte, so the layer
-- cancels exactly as the bind layer does -- but only for a consumer that
-- walks the chain from the start of its domain. A carve replaying a single
-- decode, or one out of order, gets garbage; without the per-run word the
-- chain cannot be built at all. Composition with --bind-strings is a CHAIN:
-- the bind pad is added first, the chain pad second, and fetches subtract in
-- the same order (the pads commute). Scope: the load-time pool and the
-- load-time constants. Dynamically mounted (append) constants are NOT on the
-- chain -- their offsets are not known at load; they are bind-only and are
-- documented as outside this layer (consistency holds: neither side applies a
-- chain pad to them). --native-strings builds skip the layer entirely (the
-- C ox_vstr reader cannot see it), the same scope rule --bind-strings uses.
-- Grouped behind superops because emit() sits at LuaJIT's 60-upvalue
-- ceiling (the lazy machinery rides the same table for the same reason).
local SD = {}
SD.state = "local __sdt,__sdco,__sdn=nil,nil,0\n"
SD.pad = "local function __sdp(p) return string.byte(__sdt,(p-1)*4+1) end\n"
-- One pass over both domains; pool first (positions 1..np), then the
-- load-time constants in index order (positions continue). The 4-byte big
-- endian s for every position lands in __sdt; __sdco[i] records the constant
-- byte count before constant i, which is all the fetch needs to locate its
-- chain slice (`__sdn + __sdco[i] + j`); __sdn holds np. Bytes already
-- carry the build-time mask; the re-mask adds the chain pad, and the fetch
-- subtracts it again.
SD.chain = "do local s=__EK or 0 s=s%2147483647 if s==0 then s=1 end\n" ..
    " local np=__vpool and #__vpool or 0 local nc=0 for i=1,#__constants do local v=__constants[i] if type(v)=='table' and type(v[1])=='string' then nc=nc+#v[1] end end\n" ..
    " local parts={} local pb={} local co={} local pos=0 local cb=0\n" ..
    " for i=1,np do pos=i s=(s*48271+i)%2147483647 local p=math.floor(s/16777216)%256 parts[i]=string.char(p,math.floor(s/65536)%256,math.floor(s/256)%256,s%256) pb[i]=string.char((__vpool:byte(i)+p)%256) end\n" ..
    " if __vpool then __vpool=table.concat(pb) end\n" ..
    " for i=1,#__constants do local v=__constants[i] if type(v)=='table' and type(v[1])=='string' then local raw=v[1] co[i]=cb local o={} for j=1,#raw do pos=pos+1 cb=cb+1\n" ..
    "  s=(s*48271+pos)%2147483647 local p=math.floor(s/16777216)%256 parts[pos]=string.char(p,math.floor(s/65536)%256,math.floor(s/256)%256,s%256) o[j]=string.char((raw:byte(j)+p)%256) end v[1]=table.concat(o) end end\n" ..
    " __sdt,__sdco,__sdn=table.concat(parts),co,np end\n"
-- The stateful twin of __spdecode for builds with the chain on. A constant
-- index absent from __sdco (dynamically mounted, or byte-identical tail
-- constants with no pad record) carries no chain pad on either side.
function SD.make_spdecode(bind, sd)
    local ek = bind and "local r=__EK or 1; " or ""
    local pad_bind = bind and "-((r%2147483647*48271+i*40503+j*97+104729)%2147483647)%256" or ""
    local sd_prelude = sd and "local sd0=__sdco and __sdco[i]; " or ""
    local pad_sd = sd and "-((sd0 and __sdp(__sdn+sd0+j)) or 0)" or ""
    return "local function __spdecode(v,i) local key=(__seed+i*37)%251+1; " .. ek .. sd_prelude ..
        "local o={} for j=1,#v do o[j]=string.char((v:byte(j)-key-(j*11)%256" ..
        pad_bind .. pad_sd .. ")%256) end; return table.concat(o) end\n"
end
-- The stateful twin of the STR pool bodies. `cache` picks the cached or the
-- transient spelling; `bind` and `sd` pick the pads (chain: bind first,
-- chain second; the fetch subtracts in the same order).
function SD.make_str_body(bind, sd, cache)
    local pads = (bind and "-((((__EK or 1)%2147483647*48271+(off+j)*97+104729)%2147483647)%256)" or "")
        .. (sd and "-__sdp(off+j)" or "")
    local body = "for j=1,ln do t[j]=string.char(((s:byte(j)-sel-((off+j)*11)%256" .. pads .. ")%256)) end "
    if cache then
        return "local d=__vdesc[a] local c=__vcache[a] if c==nil then local sel=math.floor(d/__DSS)%256 local ln=math.floor(d/__DLN)%8192 local off=math.floor(d/__DOFF)%4294967296 local s=__vpool:sub(off+1,off+ln) local t={} "
            .. body ..
            "c=table.concat(t) __vcache[a]=c __vq[#__vq+1]=a if #__vq>__VLIMIT then __vcache[table.remove(__vq,1)]=nil end end push(c)"
    end
    return "local d=__vdesc[a] local sel=math.floor(d/__DSS)%256 local ln=math.floor(d/__DLN)%8192 local off=math.floor(d/__DOFF)%4294967296 local s=__vpool:sub(off+1,off+ln) local t={} "
        .. body ..
        "push(table.concat(t))"
end
-- Rebinding the runtime appender (the chunk the host loadstring()s) needs
-- the same per-run word, passed as a trailing argument at the call site.
-- Both the signature and the string-marker mask are patched by literal
-- find (not pattern gsub), and asserted: a silent no-op here would ship
-- unbound markers that decode to garbage on the real host.
local function make_bind_append(base)
    local sig_from = "return function(__protos,__constants,__opcodes,__seed,__debug_symbols,__writeu,__mk_i64)"
    local sig_to = "return function(__protos,__constants,__opcodes,__seed,__debug_symbols,__writeu,__mk_i64,__ek)"
    local add_from = "local key=(__seed+id*37)%251+1; local o={} for j=1,#v do o[j]=string.char((v:byte(j)+key+(j*11)%256)%256) end; __constants[id]={table.concat(o)}"
    local add_to = "local key=(__seed+id*37)%251+1; local r=__ek or 0; local o={} for j=1,#v do o[j]=string.char((v:byte(j)+key+(j*11)%256+((r%2147483647*48271+id*40503+j*97+104729)%2147483647)%256)%256) end; __constants[id]={table.concat(o)}"
    for _, pair in ipairs({ { sig_from, sig_to }, { add_from, add_to } }) do
        local at = base:find(pair[1], 1, true)
        assert(at, "bind append anchor missing")
        base = base:sub(1, at - 1) .. pair[2] .. base:sub(at + #pair[1])
    end
    return base
end
local APPEND_SOURCE_BIND = make_bind_append(APPEND_SOURCE)
local APPEND_SOURCE_CFX_BIND = make_bind_append(APPEND_SOURCE_CFX)

superops.sd = SD

local GETCONST_NATIVE = "local function __getconst(i) local v=__constants[i]; if type(v)=='table' and v.__i64c then return __copy_i64(v.__i64c) end; " ..
    "if type(v)=='table' then local raw=v[1] local key=(__seed+i*37)%251+1 local n=#raw " ..
    "if __vcap==nil or __vcap<n then __vcap=n>0 and n or 1 __vbuf=__ffi.new('uint8_t[?]',__vcap) " ..
    "__vlen=__ffi.new('size_t[1]') end " ..
    "if __nx.ox_vstr(raw,n,0,n,key,__vbuf,__vcap,__vlen)~=0 then error('damaged payload') end " ..
    "v=__ffi.string(__vbuf,tonumber(__vlen[0])) __constants[i]=v end return v end\n"

-- emit() is at LuaJIT's 60-upvalue ceiling; the lazy machinery rides the
-- superops table (one existing upvalue), not a new file-scope local.
-- emit() is at the 60-upvalue ceiling, so the deser packer rides the
-- superops table like the lazy machinery above.
superops.deser_pack = pack_deser

superops.lazy = {
    getconst_lua = GETCONST_LUA_LAZY,
    getconst_native = GETCONST_NATIVE_LAZY,
    append = APPEND_SOURCE_LAZY,
    append_cfx = APPEND_SOURCE_CFX_LAZY,
    mix_fold = lazy_mix_fold,
    getconst_lua_decoy = make_lazy_getconst(GETCONST_LUA_LAZY, LAZY_WRITEBACK_LUA),
    getconst_native_decoy = make_lazy_getconst(GETCONST_NATIVE_LAZY, LAZY_WRITEBACK_NATIVE),
    -- --bind-strings twins: decoded with the per-run pad on top of the
    -- per-build mask (see the header comment above GETCONST_LUA_BIND).
    getconst_lua_bind = GETCONST_LUA_LAZY_BIND,
    getconst_lua_bind_decoy = make_lazy_getconst(GETCONST_LUA_LAZY_BIND, LAZY_WRITEBACK_LUA_BIND),
}
-- The --bind-strings bundle referenced from inside emit(). It rides the
-- superops table (an existing upvalue) because emit() sits at LuaJIT's
-- 60-upvalue ceiling; a new file-scope local per template would break it.
superops.bind = {
    getconst_lua = GETCONST_LUA_BIND,
    spdecode = BIND_SPDECODE_SRC,
    rekey = BIND_REKEY_SRC,
    str_body = STR_BODY_BIND,
    str_body_transient = STR_BODY_TRANSIENT_BIND,
    append = APPEND_SOURCE_BIND,
    append_cfx = APPEND_SOURCE_CFX_BIND,
}

-- Bitwise operators. LuaJIT accepts them, so a build that refused them refused
-- whole programs -- hashing, checksums, flag arithmetic. Numbers go through the
-- conversion LuaJIT uses (round half to even, then keep the low 32 bits, with
-- NaN and infinities landing on 0), and the ops themselves use the host's `bit`
-- library when it is there, with an arithmetic fallback for hosts without it.
local BITOPS_SRC = "local __bit=__global_env.bit if type(__bit)~='table' or type(__bit.band)~='function' then __bit=nil end\n" ..
    "local function __b32(x) if x~=x or x==1/0 or x==-1/0 then return 0 end " ..
    "local f=math.floor(x) local d=x-f if d>0.5 or (d==0.5 and f%2~=0) then f=f+1 end " ..
    "local m=f%4294967296 if m>=2147483648 then m=m-4294967296 end return m end\n" ..
    "local function __bt(x) if type(x)~='number' then __host_error('attempt to perform arithmetic on a '..(type(x)=='nil' and 'nil value' or type(x)..' value'),2) end return __b32(x) end\n" ..
    "local function __bnot(a) return __b32(-a-1) end\n" ..
    "local __band,__bor,__bxor,__shl,__shr\n" ..
    "if __bit then\n" ..
    " __band=function(a,b) return __bit.band(a,b) end __bor=function(a,b) return __bit.bor(a,b) end\n" ..
    " __bxor=function(a,b) return __bit.bxor(a,b) end __shl=function(a,b) return __bit.lshift(a,b) end __shr=function(a,b) return __bit.rshift(a,b) end\n" ..
    "else\n" ..
    " local function __bits(a,b,mode) local ua,ub=a%4294967296,b%4294967296 local r,m=0,1\n" ..
    "  for i=1,32 do local x,y=ua%2,ub%2 local keep if mode==1 then keep=(x==1 and y==1) elseif mode==2 then keep=(x==1 or y==1) else keep=(x~=y) end\n" ..
    "   if keep then r=r+m end ua=math.floor(ua/2) ub=math.floor(ub/2) m=m*2 end\n" ..
    "  if r>=2147483648 then r=r-4294967296 end return r end\n" ..
    " __band=function(a,b) return __bits(a,b,1) end __bor=function(a,b) return __bits(a,b,2) end __bxor=function(a,b) return __bits(a,b,3) end\n" ..
    " __shl=function(a,b) local n=b%32 local u=a%4294967296 local h=n>16 and 16 or n\n" ..
    "  u=(u*2^h)%4294967296 u=(u*2^(n-h))%4294967296 return __b32(u) end\n" ..
    " __shr=function(a,b) local n=b%32 return __b32(math.floor((a%4294967296)/2^n)) end\n" ..
    "end\n"

-- CfxLua twin of BITOPS_SRC: the host language has the operators, and they
-- carry Lua 5.4's 64-bit semantics (the arithmetic block above is 32-bit
-- LuaJIT-bit semantics, which would be wrong for user-level `~x`/`>>`).
-- Lua 5.4 to-be-closed variables: one closer with Lua's own error threading.
-- On a normal exit the first __close error becomes the `err` argument of the
-- remaining closes and is what propagates; during unwinding a new error
-- replaces the incoming one. Entries are popped before their __close runs,
-- so a failing closer is never retried by the unwind path.
local CLOSE_SRC_CFX = "local function __tbc_close_one(v,err) if v~=nil then local mt=(debug and debug.getmetatable or getmetatable)(v); local f=mt and rawget(mt,'__close'); if f then local ok,e=__host_pcall(f,v,err); if not ok then return e end end end return err end\n" ..
    "local function __close_pending_from(list,count,err) local cur=err; local stop=count and (#list-count) or 0; while #list>stop do local cell=list[#list]; list[#list]=nil; cur=__tbc_close_one(cell.v,cur) end; return cur end\n"

local BITOPS_SRC_CFX = "local function __bt(x) if type(x)~='number' then __host_error('attempt to perform arithmetic on a '..(type(x)=='nil' and 'nil value' or type(x)..' value'),2) end return x end\n" ..
    "local function __band(a,b) return a & b end local function __bor(a,b) return a | b end\n" ..
    "local function __bxor(a,b) return a ~ b end local function __shl(a,b) return a << b end local function __shr(a,b) return a >> b end\n" ..
    "local function __bnot(a) return ~a end\n"

local base_handlers={
    STR=STR_BODY,
    CONST="push(__getconst(a))", NIL="push(nil)", GETG="push(__getglobal(__frame,__getconst(a)))", SETG="__frame.env[__getconst(a)] = pop()",
    GETL="push(__locals[a].v)", SETL="__locals[a].v = pop()", GETU="push(__up[a].v)", SETU="__up[a].v = pop()",
    REFL="push({k=1,c=__locals[a]})", REFU="push({k=1,c=__up[a]})", REFG="push({k=2,e=__frame.env,n=__getconst(a)})",
    REFT="local k, t = pop(), pop(); push({k=3,t=t,n=k})",
    ASSIGN="__assign(a,b)", INITLOCALS="__initlocals(a,b)", POP="pop()", DUP="push(__stack[__top])", SWAP="local x,y=pop(),pop(); push(x); push(y)",
    NEG="push(-pop())", NOT="push(not pop())", LEN="push(#pop())",
    ADD="local y,x=pop(),pop(); push(x+y)", SUB="local y,x=pop(),pop(); push(x-y)", MUL="local y,x=pop(),pop(); push(x*y)", DIV="local y,x=pop(),pop(); push(x/y)", IDIV="local y,x=pop(),pop(); push(x//y)",
    -- b=1 registers <close> slots (validating closability at declaration,
    -- like OP_TBC); b=0 closes the top #a pending cells on a scope exit.
    CLOSE="if b==1 then for i=1,#a do local cell=__locals[a[i]]; local v=cell.v; if v~=nil then local mt=(debug and debug.getmetatable or getmetatable)(v); if not (mt and rawget(mt,'__close')) then error(\"variable '\"..tostring(__protos[__frame.proto].__F_local_names[a[i]])..\"' got a non-closable value\",0) end end; __pending[#__pending+1]=cell end else local e=__close_pending_from(__pending,#a,nil); if e then error(e,0) end end", MOD="local y,x=pop(),pop(); push(x%y)", POW="local y,x=pop(),pop(); push(x^y)", CONCAT="local y,x=pop(),pop(); push(x..y)",
    BAND="local y,x=pop(),pop(); push(__band(__bt(x),__bt(y)))",
    BOR="local y,x=pop(),pop(); push(__bor(__bt(x),__bt(y)))",
    BXOR="local y,x=pop(),pop(); push(__bxor(__bt(x),__bt(y)))",
    SHL="local y,x=pop(),pop(); push(__shl(__bt(x),__bt(y)))",
    SHR="local y,x=pop(),pop(); push(__shr(__bt(x),__bt(y)))",
    BNOT="push(__bnot(__bt(pop())))",
    EQ="local y,x=pop(),pop(); push(x==y)", NE="local y,x=pop(),pop(); push(x~=y)", LT="local y,x=pop(),pop(); push(x<y)", GT="local y,x=pop(),pop(); push(x>y)", LE="local y,x=pop(),pop(); push(x<=y)", GE="local y,x=pop(),pop(); push(x>=y)",
    GETTABLE="local k,t=pop(),pop(); push(t[k])", NEWTABLE="push({})", SETTABLE_KEEP="local v,k=pop(),pop(); __stack[__top][k]=v", SETLISTM_KEEP="local vs=values(1); local k=pop(); local t=__stack[__top]; for i=1,vs.n do t[k+i-1]=vs[i] end",
    CLOSURE="push(__closure(a))", CALL1="local args=values(a); local fn=pop(); __lapsecheck() push(fn(__unpack(args,1,args.n)))", CALLM="__call(a,true)", VARARG1="push(__varargs[1])", VARARGM="push({tag=__multi_tag,v=__varargs,n=__varargs.n})",
    JMP="__pc=a", JMPF="if not pop() then __pc=a end", JMPF_KEEP="if not __stack[__top] then __pc=a else pop() end", JMPTRUE_KEEP="if __stack[__top] then __pc=a else pop() end",
    FORINIT="__forinit(a,b,c)", FORTEST="if not __fortest(a,b,c) then __pc=d end", FORINC="__locals[a].v=__locals[a].v+__locals[b].v",
    ITERN="if not __itern(a,b,c,d,f) then __pc=e end", ITERNF="if not __iternf(a,b,c,d,f) then __pc=e end",
    -- Luau generalized iteration, `for k, v in <bare expression>`: a function
    -- keeps the generic-for triple, a table iterates pairs-equivalently
    -- (next-based) honoring a raw __iter metatable, anything else refuses
    -- loudly the way Luau does. Emitted only in luau-dialect programs that
    -- use the form (program.uses_iternorm), so builds without it carry the
    -- handler not at all.
    ITERNORM="local v=pop(); local tv=type(v); if tv=='function' then push({tag=__multi_tag,v={v,nil,nil},n=3}); elseif tv=='table' then local mt=getmetatable(v); local it=nil; if type(mt)=='table' then it=rawget(mt,'__iter') end; if it==nil then push({tag=__multi_tag,v={next,v,nil},n=3}) else local r=__pack(it(v)); push({tag=__multi_tag,v={r[1],r[2],r[3]},n=3}) end; else error('attempt to iterate over a '..tv..' value',0) end",
    RETURN="return __return(a)",
    -- Give a slot a new cell, keeping its value: a loop iteration is a new
    -- variable, so closures made in different iterations must not share one.
    NEWCELL="__locals[a]={v=__locals[a].v}",
    -- Tail call: a VM callee takes over this frame (proto, code, locals) instead
    -- of nesting another interpreter, so `return f(...)` recursion has no depth
    -- limit. A host callee is simply returned from.
    TAILCALL="do local args=values(a); local fn=pop(); local st=__vm_functions[fn];" ..
        " if not st then __lapsecheck() return fn(__unpack(args,1,args.n)) end;" ..
        " local np=__protos[st.proto]; __proto=np; __code=__code_of(np);" ..
        " local cache=__ins_cache[np]; if not cache then cache={}; __ins_cache[np]=cache end; __cache=cache;" ..
        " __next=np.__F_next; __delta=np.__F_delta or 0;" ..
        " local nl={}; for i=1,np.__F_slots do nl[i]={v=nil} end;" ..
        " for i=1,#np.__F_params do nl[np.__F_params[i]].v=args[i] end;" ..
        " local va={n=0}; if np.__F_vararg then for i=#np.__F_params+1,args.n do va.n=va.n+1; va[va.n]=args[i] end end;" ..
        " if np.__F_varslot>0 then nl[np.__F_varslot].v=va end; __varargs=va;" ..
        " __budget.steps=__steps; __up=st.up; __locals=nl; __stack={}; __top=0; __pc=1; __steps=__budget.steps or __steps;" ..
        " __frame.proto=st.proto; __frame.env=st.env; __frame.fn=fn; __frame.state=st; __frame.locals=nl; __frame.pc=1; __frame.line=np.__F_lines[1] or np.__F_linedefined or 0 end",
}

-- Fingerprint of the compiled program (instructions only, no names): the seed
-- decides how a build looks, this decides that two different programs never
-- share a template. Same program and seed still produce identical bytes.
local function program_fingerprint(program)
    local h = 5381
    local function mix(text)
        for i = 1, #text do h = (h * 31 + text:byte(i)) % 2147483647 end
    end
    for pi = 1, #program.protos do
        local code = program.protos[pi].code
        for i = 1, #code do
            local ins = code[i]
            mix(tostring(ins[1]))
            for k = 2, #ins do
                local value = ins[k]
                if type(value) == "table" and value.__num ~= nil then
                    mix("n:" .. value.__num)
                elseif type(value) == "table" then
                    for j = 1, #value do mix(tostring(value[j])) end
                else
                    mix(tostring(value))
                end
                mix("\0")
            end
            mix("\1")
        end
        mix("|")
    end
    return h
end

-- --native-runtime: the interpreter leaves the artifact entirely. The packed
-- layers are baked into the module as plain C data (native/ox_rt.inc), keyed by
-- KDF(secret, salt) with a salt that never leaves that binary; the artifact only
-- calls ox_runtime_chunk() and gets one interpreter slice back. Static reading of the
-- .lua therefore finds the program payload and nothing that explains it.
local function c_string(text)
    return '"' .. (text:gsub('[%c"\\]', function(c)
        if c == '"' then return '\\"' end
        if c == "\\" then return "\\\\" end
        return string.format("\\%03o", c:byte())
    end)) .. '"'
end

local function render_runtime_inc(native, blob, alphabet, sizes, digests, digest_key,
                                  slice_first, slice_frames, slice_off)
    -- The C side indexes the flat frame arrays from 0; the builder's tables
    -- (and the artifact's slice table) are 1-based.
    local first0 = {}
    for i = 1, #slice_first do first0[i] = slice_first[i] - 1 end
    slice_first = first0
    local salt = {}
    for i = 1, 16 do salt[i] = tostring(native.rt_salt:byte(i)) end
    local parts = {
        "/* Generated by lua-protect --native-runtime: the interpreter of one build.",
        " * It is keyed to the secret compiled into the module, so it is not",
        " * committed and not shared between builds. */",
        "#define OX_RT_SLICES " .. tostring(#slice_first),
        "#define OX_RT_FRAMES " .. tostring(#sizes),
        "static const unsigned char g_rt_salt[16] = {" .. table.concat(salt, ",") .. "};",
        "static const uint32_t g_rt_digest_key = " .. tostring(digest_key) .. "u;",
        "static const uint32_t g_rt_sizes[" .. tostring(#sizes) .. "] = {" .. table.concat(sizes, ",") .. "};",
        "static const uint32_t g_rt_digests[" .. tostring(#sizes) .. "] = {" .. table.concat(digests, ",") .. "};",
        "static const uint32_t g_rt_slice_first[" .. tostring(#slice_first) .. "] = {" .. table.concat(slice_first, ",") .. "};",
        "static const uint32_t g_rt_slice_frames[" .. tostring(#slice_frames) .. "] = {" .. table.concat(slice_frames, ",") .. "};",
        "static const size_t g_rt_slice_off[" .. tostring(#slice_off) .. "] = {" .. table.concat(slice_off, ",") .. "};",
        "static const char g_rt_alpha[66] = " .. c_string(alphabet) .. ";",
        "static const char g_rt_blob[] =",
    }
    for i = 1, #blob, 120 do
        parts[#parts + 1] = "    " .. c_string(blob:sub(i, i + 119))
    end
    parts[#parts + 1] = "    ;"
    return table.concat(parts, "\n") .. "\n"
end

-- --native-payload: the packed payload as C data. Same idea as the interpreter
-- header above, and the same rules: generated per build, keyed to the module,
-- never committed.
local function render_payload_inc(texts, digest, with_mount)
    local offsets, lens = {}, {}
    local at = 0
    for i = 1, #texts do
        offsets[i] = at
        lens[i] = #texts[i]
        at = at + lens[i]
    end
    local blob = table.concat(texts)
    local parts = {
        "/* Generated by lua-protect --native-payload: the packed payload of one build,",
        " * frame by frame. ox_frame() hands one frame's text over; the artifact then",
        " * decodes that frame, parses it and asks for the next one, so the program is",
        " * never assembled as plaintext and never assembled as text either.",
        " * Keyed to the secret in the module, so the file is not committed and not",
        " * shared between builds. */",
        "static const uint32_t g_payload_count = " .. tostring(#texts) .. "u;",
        "static const uint32_t g_payload_digest = " .. tostring(digest) .. "u;",
    }
    if with_mount then
        -- Nested stages over a compiled-in payload: the module also needs the
        -- mount entry point, and ox.c serves a mounted blob in preference to
        -- the compiled-in one (stage N+1 mounts over stage N).
        table.insert(parts, 1, "#define OX_ONLINE_PAYLOAD 1\n")
    end
    local function numbers(name, list)
        local out = { "static const size_t " .. name .. "[] = {" }
        local line = "    "
        for i = 1, #list do
            local piece = tostring(list[i]) .. ", "
            if #line + #piece > 100 then
                out[#out + 1] = line
                line = "    "
            end
            line = line .. piece
        end
        out[#out + 1] = line:gsub("%s+$", "")
        out[#out + 1] = "};"
        return table.concat(out, "\n")
    end
    parts[#parts + 1] = numbers("g_payload_offsets", offsets)
    parts[#parts + 1] = numbers("g_payload_lens", lens)
    parts[#parts + 1] = "static const char g_payload_blob[] ="
    for i = 1, #blob, 120 do
        parts[#parts + 1] = "    " .. c_string(blob:sub(i, i + 119))
    end
    parts[#parts + 1] = "    ;"
    return table.concat(parts, "\n") .. "\n"
end

-- The same payload as a server-side file (--online-payload): the header the
-- module's ox_payload_mount parses, then the very bytes render_payload_inc
-- would bake in. The server hands the file out after the lease check.
local function render_payload_blob(texts, digest)
    local function le32(v)
        return string.char(v % 256, math.floor(v / 256) % 256,
            math.floor(v / 65536) % 256, math.floor(v / 16777216) % 256)
    end
    local lens, offsets, at = {}, {}, 0
    for i = 1, #texts do
        offsets[i] = at
        lens[i] = #texts[i]
        at = at + lens[i]
    end
    local parts = { "LPP1", le32(#texts), le32(digest) }
    for i = 1, #texts do parts[#parts + 1] = le32(lens[i]) end
    for i = 1, #texts do parts[#parts + 1] = le32(offsets[i]) end
    parts[#parts + 1] = table.concat(texts)
    return table.concat(parts)
end

-- --secure-online: the package the activation server holds and sends.
--
-- Same frames, lengths and digests the Lua decoder would have used, plus the
-- digest key and the base64 alphabet, in one file. What is *not* in it is the
-- frame key: that is the payload key, which the module derives from its own
-- embedded secret when ox_open() runs (see ox_secure_payload_mount() in
-- native/ox.c). A package plus a client's CK therefore still opens nothing --
-- the module is the third part -- and the artifact holds no frame at all.
--
--   "LPS2"  u32le frames  u32le digest_key  u32le alphabet_len
--   u32le blob_len  u32le payload_sum  alphabet  frames*u32le text lengths
--   frames*u32le body lengths  frames*u32le digests  blob
--
-- The decoder needs both lengths per frame: the text length to slice the
-- base64 (separators are skipped, so the count is what bounds the read), and
-- the body length to size the descramble/LZSS passes and to know when the
-- decode is done. The body length is what the artifact also keeps as
-- __plen (it trims the base64 padding with it).
local function render_secure_package(texts, text_lens, lens, digests, digest_key, alphabet, digest)
    local function le32(v)
        return string.char(v % 256, math.floor(v / 256) % 256,
            math.floor(v / 65536) % 256, math.floor(v / 16777216) % 256)
    end
    local blob = table.concat(texts)
    local parts = { "LPS2", le32(#texts), le32(digest_key), le32(#alphabet),
        le32(#blob), le32(digest), alphabet }
    for i = 1, #text_lens do parts[#parts + 1] = le32(text_lens[i]) end
    for i = 1, #lens do parts[#parts + 1] = le32(lens[i]) end
    for i = 1, #digests do parts[#parts + 1] = le32(digests[i]) end
    parts[#parts + 1] = blob
    return table.concat(parts)
end

-- the native module): the artifact carries the two issuer-side modules
-- (SHA-512, Ed25519ph verify) as text, with the LuaJIT `bit` calls replaced
-- by arithmetic primitives below. One implementation everywhere: the shapes
-- bit32 (lua52/luau) returns are signed above 2^31 and 5.3's operators want
-- integers, while `% 2^32` arithmetic wants neither -- the primitives
-- renormalise to unsigned on every call, like the modules' own u32().
-- If a module header moves, the substitutions stop matching and the build
-- fails here instead of shipping a verifier that does not verify.
local PURE_BIT_PRIMS = table.concat({
    "local __m32=4294967296 ",
    "local function __band(a,b) a=a%__m32 b=b%__m32 local r=0 local p=1 while a>0 and b>0 do local x=a%2 local y=b%2 if x==1 and y==1 then r=r+p end a=(a-x)/2 b=(b-y)/2 p=p*2 end return r end ",
    "local function __bor(a,b) a=a%__m32 b=b%__m32 local r=0 local p=1 while a>0 or b>0 do local x=a%2 local y=b%2 if x==1 or y==1 then r=r+p end a=(a-x)/2 b=(b-y)/2 p=p*2 end return r end ",
    "local function __bxor(a,b) a=a%__m32 b=b%__m32 local r=0 local p=1 while a>0 or b>0 do local x=a%2 local y=b%2 if x~=y then r=r+p end a=(a-x)/2 b=(b-y)/2 p=p*2 end return r end ",
    "local function __bnot(a) return 4294967295-(a%__m32) end ",
    "local function __rshift(a,n) return math.floor((a%__m32)/(2^n)) end ",
    "local function __lshift(a,n) return ((a%__m32)*(2^n))%__m32 end ",
})

local function pure_module_source(path, subs)
    local file = io.open(path, "rb")
    if not file then
        error("cannot locate " .. path .. " for the pure-Lua lease verifier", 3)
    end
    local text = file:read("*a")
    file:close()
    -- The patterns below count \n; a CRLF checkout (core.autocrlf=true on
    -- Windows, and this repo has no .gitattributes) would match nothing.
    text = (text:gsub("\r\n", "\n"))
    for _, sub in ipairs(subs) do
        local want = sub.count or 1
        local probe = select(2, text:gsub(sub[1], ""))
        if probe ~= want then
            error("pure-Lua lease verifier: expected " .. want .. " match(es) in " ..
                path .. ", found " .. probe .. " (module header moved?)", 3)
        end
        text = text:gsub(sub[1], sub[2], want)
    end
    return text
end

-- The two module bodies as artifact text: each keeps its own `local M` and
-- `return M`, wrapped in an IIFE that hands the table back.
local function render_pure_crypto()
    local sha = pure_module_source("tools/sha512.lua", {
        { "local bit = require%(\"bit\"%)\n", "" },
        { "local band, bor, bxor, bnot = bit%.band, bit%.bor, bit%.bxor, bit%.bnot\n" ..
            "local rshift, lshift = bit%.rshift, bit%.lshift",
          "local band,bor,bxor,bnot,rshift,lshift=__band,__bor,__bxor,__bnot,__rshift,__lshift" },
    })
    local ed = pure_module_source("tools/ed25519.lua", {
        { "local bit = require%(\"bit\"%)\nlocal sha512 = require%(\"tools%.sha512\"%)\n\nlocal band = bit%.band",
          "local sha512=__sha local band=__band" },
        { "bit%.rshift%(", "__rshift(", count = 1 },
    })
    return "local __sha=(function() " .. sha .. " end)() " ..
        "local __ed=(function() " .. ed .. " end)() "
end

-- Nested stages wrap (--payload-stages, see the call site in emit for the

-- Nested stages wrap (--payload-stages, see the call site in emit for the
-- design): stage N carries stage N+1 as raw data frames behind a marked
-- bootstrap frame, plus a trailing meta frame with the next stage's frame
-- digests. Returns the outermost texts and shape-consistent placeholder
-- digest/length tables (the outer frames are never runtime-decoded).
local function stage_wrap_texts(texts, digests, lens, digest_key, stages)
    for _ = 2, stages do
        local blob = render_payload_blob(texts,
            payload_digest(table.concat(texts), digest_key))
        local meta = ""
        if digests then
            local parts = {}
            for i = 1, #digests do
                parts[i] = tostring(digests[i]) .. ":" .. tostring(lens[i] or 0)
            end
            meta = table.concat(parts, ",") .. ","
        end
        local wrapped = { "LPSTG1:return __lp_stage()(...)" }
        for at = 1, #blob, 16384 do
            wrapped[#wrapped + 1] = blob:sub(at, at + 16383)
        end
        wrapped[#wrapped + 1] = meta
        texts, digests = wrapped, nil
    end
    local out_digests, out_lens = {}, {}
    for i = 1, #texts do
        out_digests[i] = 0
        out_lens[i] = #texts[i]
    end
    return texts, out_digests, out_lens
end

-- --native-num: the region table as C data, masked. Same rules as the payload
-- and interpreter headers: generated per build, keyed to the module, never
-- committed. The plain table is not secret (the same instructions sit in the
-- payload as the fallback), but a flat array of opcodes in .rodata would name
-- the arithmetic of the build without any work at all.
local function render_num_inc(info)
    local parts = {
        "/* Generated by lua-protect --native-num: the numeric regions of one build.",
        " * The ops are masked with a keystream derived from the module secret",
        " * (ox_num_decode in ox.c runs the same one), so the table is not readable",
        " * out of .rodata. Regenerated on every build; not committed, not shared. */",
        "#define OX_NUM_COUNT " .. tostring(info.count),
        "#define OX_NUM_OP_WORDS " .. tostring(info.op_words),
        "#define OX_NUM_CONSTS " .. tostring(info.const_count),
        "static const uint32_t g_num_count = " .. tostring(info.count) .. "u;",
        "static const uint32_t g_num_digest = " .. tostring(info.digest) .. "u;",
        "static const unsigned char g_num_salt[16] = {" ..
            table.concat(info.salt_bytes, ",") .. "};",
    }
    local function numbers(name, list, length)
        local out = { "static const uint32_t " .. name .. "[" .. tostring(math.max(length, 1)) .. "] = {" }
        local line = "    "
        for i = 1, length do
            local piece = tostring(list[i] or 0) .. ", "
            if #line + #piece > 100 then
                out[#out + 1] = line
                line = "    "
            end
            line = line .. piece
        end
        out[#out + 1] = line:gsub("%s+$", "")
        out[#out + 1] = "};"
        return table.concat(out, "\n")
    end
    for _, name in ipairs({ "off", "len", "c_off", "c_len", "s_off", "s_len", "e_off", "e_len" }) do
        parts[#parts + 1] = numbers("g_num_" .. name, info[name], info.count)
    end
    parts[#parts + 1] = numbers("g_num_depth", info.depth, info.count)
    parts[#parts + 1] = numbers("g_num_slots", info.slots, info.slot_count)
    parts[#parts + 1] = numbers("g_num_entry", info.entry, info.entry_count)
    parts[#parts + 1] = numbers("g_num_ops_masked", info.ops, info.op_words)
    -- Constants are 64-bit words (an IEEE double, masked a half at a time).
    local out = { "static const uint64_t g_num_consts_masked[" ..
        tostring(math.max(info.const_count, 1)) .. "] = {" }
    local line = "    "
    for i = 1, info.const_count do
        -- The header stores the double's bit pattern high half first (the same
        -- order ox_num_decode() splits it in), the masked list keeps low first.
        local piece = "0x" .. string.format("%08x%08x", info.consts[i * 2] or 0,
            info.consts[i * 2 - 1] or 0) .. "ull, "
        if #line + #piece > 100 then
            out[#out + 1] = line
            line = "    "
        end
        line = line .. piece
    end
    out[#out + 1] = line:gsub("%s+$", "")
    out[#out + 1] = "};"
    parts[#parts + 1] = table.concat(out, "\n")
    return table.concat(parts, "\n") .. "\n"
end

-- The in-process HTTP transport ("ffi"): one POST in the artifact's own
-- process, body in memory end to end. Windows talks WinHTTP (in the OS, no
-- library next to the artifact, no PATH to trust); everywhere else libcurl
-- through FFI -- the interpreter is LuaJIT whenever the native module is, and
-- a pure-Lua host without FFI simply gets a function that returns nil, so the
-- host callback above it stays the only way in on those dialects. Nothing is
-- written to disk and no shell ever sees the URL or the body: both of those
-- were the curl transport's interception surface, and neither exists here.
local function http_xfer_source()
    return table.concat({
        "local __xfer=(function()",
        " local __ffi=select(2,pcall(require,'ffi')) if type(__ffi)~='table' then return function() return nil end end",
        " local __lib=nil local __mode=nil local __tried=false local __NULL=__ffi.cast('void *',0)",
        " local function __load()",
        "  if __tried then return __lib~=nil end __tried=true",
        "  local __os=type(jit)=='table' and jit.os or ''",
        "  if __os=='Windows' then local __ok,__l=pcall(__ffi.load,'winhttp')",
        "   if __ok and pcall(__ffi.cdef,'void *__stdcall WinHttpOpen(const uint16_t *,unsigned int,const uint16_t *,const uint16_t *,unsigned int);void *__stdcall WinHttpConnect(void *,const uint16_t *,unsigned short,unsigned int);void *__stdcall WinHttpOpenRequest(void *,const uint16_t *,const uint16_t *,const uint16_t *,const uint16_t *,const uint16_t **,unsigned int);int __stdcall WinHttpSetTimeouts(void *,int,int,int,int);int __stdcall WinHttpSendRequest(void *,const uint16_t *,unsigned int,const void *,unsigned int,unsigned int,unsigned int);int __stdcall WinHttpReceiveResponse(void *,void *);int __stdcall WinHttpQueryDataAvailable(void *,unsigned int *);int __stdcall WinHttpReadData(void *,void *,unsigned int,unsigned int *);int __stdcall WinHttpCloseHandle(void *);') then __lib=__l __mode='winhttp' return true end end",
        "  local __names={'libcurl.so.4','libcurl.so','libcurl-gnutls.so.4','libcurl.4.dylib','libcurl.dylib','libcurl.dll','curl.dll'}",
        "  for __i=1,#__names do local __ok,__l=pcall(__ffi.load,__names[__i])",
        "   if __ok and pcall(__ffi.cdef,'void *curl_easy_init(void);int curl_easy_setopt(void *,int,...);int curl_easy_perform(void *);void curl_easy_cleanup(void *);') then __lib=__l __mode='curl' return true end end",
        "  return false",
        " end",
        " local function __wstr(__s) local __b=__ffi.new('uint16_t[?]',#__s+1) for __i=1,#__s do __b[__i-1]=__s:byte(__i) end __b[#__s]=0 return __b end",
        " local function __docurl(__url,__body)",
        "  local __h=__lib.curl_easy_init() if __h==__NULL then return nil end",
        "  local __acc={} local __so=__lib.curl_easy_setopt",
        "  local __cb=__ffi.cast('size_t (*)(void *, size_t, size_t, void *)',function(__p,__sz,__nm) local __n=__sz*__nm __acc[#__acc+1]=__ffi.string(__p,__n) return __n end)",
        "  __so(__h,10002,__ffi.cast('const char *',__url))",
        "  if __body then __so(__h,47,__ffi.cast('long',1)) __so(__h,10015,__ffi.cast('const char *',__body)) __so(__h,60,__ffi.cast('long',#__body)) end",
        "  __so(__h,20011,__cb) __so(__h,10001,__NULL)",
        "  __so(__h,155,__ffi.cast('long',10000)) __so(__h,156,__ffi.cast('long',5000)) __so(__h,172,__ffi.cast('long',1))",
        "  local __rc=__lib.curl_easy_perform(__h) __lib.curl_easy_cleanup(__h)",
        "  if __rc~=0 then return nil end",
        "  return table.concat(__acc)",
        " end",
        " local function __dowinhttp(__url,__body)",
        "  local __scheme,__rest=__url:match('^(%a[%w+.-]*)://(.*)$') if not __scheme then return nil end",
        "  local __auth,__path=__rest:match('^([^/]*)(/.*)$') __path=(__path or '/'):gsub('#.*$','')",
        "  local __host,__port",
        "  if __auth:sub(1,1)=='[' then __host=__auth:match('^%b[]') __port=tonumber(__auth:sub(#__host+2)) __host=__host:sub(2,-2)",
        "  else __host,__port=__auth:match('^([^:]*):(%d+)$') if not __host then __host=__auth end __port=tonumber(__port) end",
        "  __port=__port or (__scheme=='https' and 443 or 80)",
        "  local __flags=__scheme=='https' and 8388608 or 0",
        "  local __s=__lib.WinHttpOpen(__wstr('lua-protect'),0,__NULL,__NULL,0) if __s==__NULL then return nil end",
        "  local __res=nil local __c=__lib.WinHttpConnect(__s,__wstr(__host),__port,0)",
        "  if __c~=__NULL then local __r=__lib.WinHttpOpenRequest(__c,__wstr(__body and 'POST' or 'GET'),__wstr(__path),__NULL,__NULL,__NULL,__flags)",
        "   if __r~=__NULL then __lib.WinHttpSetTimeouts(__r,5000,5000,10000,10000)",
        "    local __ok",
        "    if __body then __ok=__lib.WinHttpSendRequest(__r,__NULL,0,__ffi.cast('const char *',__body),#__body,#__body,0)~=0 else __ok=__lib.WinHttpSendRequest(__r,__NULL,0,__NULL,0,0,0)~=0 end",
        "    if __ok and __lib.WinHttpReceiveResponse(__r,__NULL)~=0 then",
        "     local __acc={} local __total=__ffi.new('uint32_t[1]') local __got=__ffi.new('uint32_t[1]')",
        "     while __lib.WinHttpQueryDataAvailable(__r,__total)~=0 and __total[0]>0 do",
        "      local __buf=__ffi.new('uint8_t[?]',__total[0])",
        "      if __lib.WinHttpReadData(__r,__buf,__total[0],__got)==0 or __got[0]==0 then break end",
        "      __acc[#__acc+1]=__ffi.string(__buf,__got[0])",
        "     end",
        "     __res=table.concat(__acc)",
        "    end",
        "    __lib.WinHttpCloseHandle(__r) end",
        "   __lib.WinHttpCloseHandle(__c) end",
        "  __lib.WinHttpCloseHandle(__s)",
        "  return __res",
        " end",
        " return function(__url,__body) if not __load() then return nil end local __ok,__v=pcall(__mode=='winhttp' and __dowinhttp or __docurl,__url,__body) if __ok then return __v end return nil end",
        "end)()",
    }, "\n")
end

-- --secure-online: the LPACT2 client, as one loader statement.
--
-- Two requests, both to the activation server: /activate for the signed lease
-- v2 and the wrapped CK, then /payload for the package encrypted under keys
-- derived from CK. Every byte of cryptography is in the module -- the artifact
-- builds the request text, moves buffers into ffi arrays and hands the reply
-- over. It never holds CK, the package keys, the frame key or a decoded frame;
-- the second request's proof is a tag ox_secure_pay_auth() computes from the
-- CK inside the module (see native/ox.c).
--
-- The mount itself happens right after ox_open() (see emit(): `__pkg` is called
-- there), because the frames are unpacked with the key ox_open derives. A
-- failure on any step leaves __pkg nil, and the loader refuses the build the
-- same way it refuses a corrupted one -- "damaged payload", with no detail
-- about which check failed.
local function secure_activation_stanza(act)
    -- The transport half is the same three paths the LPACT1 stanza offers,
    -- parameterised by the URL expression and the variable that receives the
    -- reply. `url` is a literal here: the payload endpoint is derived at build
    -- time (refused when the activation URL cannot be turned into it).
    local function post(url_expr, body_var, reply_var)
        if act.transport == "ffi" then
            return table.concat({
                -- Host callback first (a sandboxed host may be the only network
                -- there is), then the in-process POST.
                "  local __fn=rawget(_G,'__lp_activate') if type(__fn)=='function' then",
                "   local __ok,__v=pcall(__fn,", url_expr, ",", body_var, ")",
                "   if __ok and type(__v)=='string' then ", reply_var, "=__v end end",
                "  if not ", reply_var, " then local __ok2,__v2=pcall(__xfer,", url_expr, ",",
                body_var, ")",
                "   if __ok2 and type(__v2)=='string' then ", reply_var, "=__v2 end end",
            })
        elseif act.transport == "curl" then
            return table.concat({
                -- The body carries the hwid: a private temp file (mkstemp is
                -- 0600), removed on every path, never written next to the lease.
                "  local __tmp=select(2,pcall(os.tmpname))",
                "  if __tmp then do local __f=io.open(__tmp,'wb')",
                "   if __f then __f:write(", body_var, ") __f:close()",
                "    local __p=io.popen(string.format('curl -sS -m 10 --data-binary @%q %q',__tmp,",
                url_expr, "))",
                "    if __p then ", reply_var, "=__p:read('*a') __p:close() end",
                "   end",
                "   os.remove(__tmp) end end",
            })
        end
        return table.concat({
            "  local __fn=rawget(_G,'__lp_activate') if type(__fn)=='function' then",
            "   local __ok,__v=pcall(__fn,", url_expr, ",", body_var, ")",
            "   if __ok and type(__v)=='string' then ", reply_var, "=__v end end",
        })
    end
    return table.concat({
        "__gran=0",
        " do local __hn=__ff.new('uint8_t[16]') local __nn=__ff.new('uint8_t[16]')",
        " local __pv=__ff.new('uint8_t[32]') local __pb=__ff.new('uint8_t[32]')",
        " if __nx.ox_hwid(__hn)==0 and __nx.ox_secure_nonce(__nn)==0 and __nx.ox_secure_keypair(__pv,__pb)==0 then",
        "  local function __hx(s) return (s:gsub('.',function(c) return string.format('%02x',c:byte()) end)) end",
        "  local function __ux(s) return (s:gsub('%x%x',function(h) return string.char(tonumber(h,16)) end)) end",
        "  local __fp=", quote(act.fingerprint), " local __tg=", quote(act.tag),
        "  local __now0=os.time()",
        -- epk is the client's ephemeral public key: the server encrypts CK to
        -- it, and the private half never leaves this function's buffer.
        "  local __body='LPACT2 hwid='..__hx(__ff.string(__hn,16))..' fp='..__hx(__fp)",
        "   ..' nonce='..__hx(__ff.string(__nn,16))..' tag='..__hx(__tg)",
        "   ..' epk='..__hx(__ff.string(__pb,32))..' now='..__now0",
        "  local __reply=nil",
        (act.transport == "ffi") and http_xfer_source() or "",
        post(quote(act.url), "__body", "__reply"),
        "  if __reply then",
        "   local __h,__wn,__wc,__wt=__reply:match('^LPACT2%s+lease=(%x+)%s+wnonce=(%x+)%s+wck=(%x+)%s+wtag=(%x+)%s*$')",
        "   if __h and #__h==450 and #__wn==32 and #__wc==64 and #__wt==64 then",
        "    local __ls=__ux(__h) local __w1=__ux(__wn) local __w2=__ux(__wc) local __w3=__ux(__wt)",
        -- The lease, the fingerprint, the digest and the machine are checked in
        -- C; the wrap tag is checked before CK is produced. A refusal here is
        -- the same silence as an absent one.
        "    if __nx.ox_secure_unwrap(__ls,#__ls,__now0,__pv,__pb,__w1,__w2,__w3)==0 then",
        "     __gran=1 __ff.fill(__pv,32,0)",
        -- Second request. nonce and tag come from the module: the tag is an
        -- HMAC under a key derived from CK, so only this activation can ask.
        "     local __pn2=__ff.new('uint8_t[16]') local __pt=__ff.new('uint8_t[32]')",
        "     if __nx.ox_secure_nonce(__pn2)==0 and __nx.ox_secure_pay_auth(__pn2,__now0,__pt)==0 then",
        -- activation_id is bytes 81..96 of the lease (0-based), i.e. hex
        -- characters 163..194 of the signed 450-character line.
        "      local __pbody='LPACT2-PAY aid='..__h:sub(163,194)",
        "       ..' nonce='..__hx(__ff.string(__pn2,16))..' tag='..__hx(__ff.string(__pt,32))..' now='..__now0",
        "      local __prep=nil",
        post(quote(act.payload_url), "__pbody", "__prep"),
        "      if __prep then",
        "       local __nl=__prep:find(string.char(10),1,true)",
        "       local __ln=__nl and __prep:sub(1,__nl-1)",
        "       local __ct=__nl and __prep:sub(__nl+1)",
        "       local __p1,__p2 if __ln then __p1,__p2=__ln:match('^LPACT2PKG%s+nonce=(%x+)%s+tag=(%x+)%s*$') end",
        "       if __p1 and #__p1==32 and #__p2==64 and __ct and #__ct>0 then",
        "        local __mn=__ux(__p1) local __mt=__ux(__p2)",
        -- Deferred: the package keys are CK-derived, but the frames are
        -- unpacked with ox_open()'s key, which does not exist yet.
        "        __pkg=function() local __b=__ff.new('uint8_t[?]',#__ct) __ff.copy(__b,__ct,#__ct)",
        "         local __rc=__nx.ox_secure_payload_mount(__mn,__mt,__b,#__ct)",
        "         __ff.fill(__b,#__ct,0) return __rc end",
        "       end",
        "      end",
        "     end",
        "    end",
        "   end",
        "  end",
        " end end",
    }, "\n")
end

local function pure_activation_stmt(pure, payload_sum)
    if type(pure.sign_public) ~= "string" or #pure.sign_public ~= 32 then
        error("pure_online needs a 32-byte sign_public: without the module " ..
            "there is no secret to check an HMAC with, so only a signed " ..
            "lease can be verified in pure Lua", 3)
    end
    if type(pure.fingerprint) ~= "string" or #pure.fingerprint ~= 8
        or type(pure.tag) ~= "string" or #pure.tag ~= 8
        or type(pure.url) ~= "string" or pure.url == "" then
        error("pure_online needs url, an 8-byte tag and fingerprint", 3)
    end
    local fp_lit, tag_lit = quote(pure.fingerprint), quote(pure.tag)
    local cache_expr = pure.cache and ("  local __cp=" .. quote(pure.cache)) or table.concat({
        "  local __home='.' if __os and __os.getenv then __home=__os.getenv('HOME') or __os.getenv('USERPROFILE') or '.' end",
        "  local __cp=__home..'/'.." .. quote(".lua-protect-" ..
            (pure.fingerprint:gsub(".", function(c)
                return string.format("%02x", c:byte()) end)) .. ".lease"),
    })
    local transport_block
    if pure.transport == "curl" then
        transport_block = table.concat({
            "  if __io and __io.popen then local __tmp=nil",
            "   if __os and __os.tmpname then __tmp=select(2,pcall(__os.tmpname)) end",
            "   if __tmp then do local __f=__io.open(__tmp,'wb')",
            "    if __f then __f:write(__body) __f:close()",
            "     local __p=__io.popen(string.format('curl -sS -m 10 --data-binary @%q %q',__tmp,",
            quote(pure.url), "))",
            "     if __p then __reply=__p:read('*a') __p:close() end",
            "    end",
            "    if __os.remove then __os.remove(__tmp) end end end end",
        })
    elseif pure.transport == "ffi" then
        -- Host callback first (the sandboxed dialects this path exists for
        -- have no FFI and no other network), then the in-process POST. Either
        -- one's failure leaves __reply nil and the cache path below decides.
        transport_block = table.concat({
                "  local __tfn=rawget(_G,'__lp_activate') if type(__tfn)~='function' then __tfn=__lp_activate end if type(__tfn)=='function' then",
                    "   local __tok,__tval=pcall(__tfn,", quote(pure.url), ",__body)",
                    "   if __tok and type(__tval)=='string' then __reply=__tval end end",
                "  if not __reply then local __tok2,__tval2=pcall(__xfer,", quote(pure.url), ",__body)",
                    "   if __tok2 and type(__tval2)=='string' then __reply=__tval2 end end",
        })
    else
        transport_block = table.concat({
                "  local __tfn=rawget(_G,'__lp_activate') if type(__tfn)~='function' then __tfn=__lp_activate end if type(__tfn)=='function' then",
                    "   local __tok,__tval=pcall(__tfn,", quote(pure.url), ",__body)",
                    "   if __tok and type(__tval)=='string' then __reply=__tval end end",
        })
    end
    return table.concat({
        "__gran=0",
        " do local __io=type(io)=='table' and io or nil local __os=type(os)=='table' and os or nil",
        "  local function __hx(s) return (s:gsub('.',function(c) return string.format('%02x',c:byte()) end)) end",
        "  local __fp=", fp_lit, " local __tg=", tag_lit,
                "  local __hw=rawget(_G,'__lp_hwid') if type(__hw)~='string' then __hw=__lp_hwid end if type(__hw)~='string' or #__hw~=16 then __hw=__fp..__fp end",
        "  local __now0=0 if __os and __os.time then __now0=__os.time() end",
        "  local __ck=0 if __os and __os.clock then __ck=math.floor(__os.clock()*1000000) end",
        "  local function __le32(v) v=math.floor(v)%4294967296 return string.char(v%256,math.floor(v/256)%256,math.floor(v/65536)%256,math.floor(v/16777216)%256) end",
        "  local __nn=__le32(__now0)..__le32(__ck)",
        "  local __body='LPACT1 hwid='..__hx(__hw)..' fp='..__hx(__fp)..' nonce='..__hx(__nn)..' tag='..__hx(__tg)..' now='..tostring(__now0)",
        cache_expr,
        "  __pcc=__cp..'.payload'",
        PURE_BIT_PRIMS,
        render_pure_crypto(),
        "  local __pub=", quote(pure.sign_public),
        "  __ps=", tostring(payload_sum),
        "  local function __u32(s,p) return s:byte(p)+s:byte(p+1)*256+s:byte(p+2)*65536+s:byte(p+3)*16777216 end",
        "  local function __verify(__ls,__nnonce)",
        "   if type(__ls)~='string' or #__ls~=140 then return false end",
        "   if __ls:sub(1,3)~='LA1' or __ls:byte(4)~=0 then return false end",
        "   if not __ed.verify(__pub,__ls:sub(1,76),__ls:sub(77,140)) then return false end",
        "   if __ls:sub(13,20)~=__fp or __ls:sub(21,36)~=__hw then return false end",
        "   if __nnonce and __ls:sub(37,44)~=__nnonce then return false end",
        "   local __nbf=__u32(__ls,9) local __exp=__u32(__ls,5)",
        "   if __nbf~=0 and __now0<__nbf then return false end",
        "   if __exp~=0 and __now0>__exp+" .. tostring(math.floor(tonumber(pure.grace) or 0)) .. " then return false end",
        "   return true",
        "  end",
        -- The LPP1 mirror of ox_payload_mount: magic, the pairing
        -- digest against __ps, contiguous offsets, exact total.
        "  __pmnt=function(s)",
        "   if type(s)~='string' or #s<12 or s:sub(1,4)~='LPP1' then return -1 end",
        "   local function __le(p) return s:byte(p)+s:byte(p+1)*256+s:byte(p+2)*65536+s:byte(p+3)*16777216 end",
        "   local __cnt=__le(5) if __le(9)~=__ps or #s<12+__cnt*8 then return -1 end",
        "   local __ls2={} local __os2={} local __off=13+__cnt*8",
        "   for __j=1,__cnt do local __ll=__le(9+__j*4) __ls2[__j]=__ll __os2[__j]=__off __off=__off+__ll end",
        "   if __off-1~=#s then return -1 end",
        "   __pblob=s __pls=__ls2 __pos=__os2 __pn2=__cnt __pmo=1 return 0",
        "  end",
        "  __plp=function(i)",
        "   if not __pmo then",
        "    if __io and __io.open then local __cf=__io.open(__pcc,'rb') if __cf then local __pd=__cf:read('*a') __cf:close() if __pd and __pmnt(__pd)==0 then __pd=nil end end end",
        "   end",
        "   if not __pmo then error('damaged payload') end",
        "   if i>__pn2 then return nil end",
        "   return __pblob:sub(__pos[i],__pos[i]+__pls[i]-1)",
        "  end",
        "  local __reply=nil",
        (pure.transport == "ffi") and http_xfer_source() or "",
        transport_block,
        "  if __reply then",
        "   local __nl=__reply:find(string.char(10),1,true)",
        "   local __ln=__nl and __reply:sub(1,__nl-1)",
        "   local __blob=__nl and __reply:sub(__nl+1)",
        "   local __p,__h if __ln then __p,__h=__ln:match('^(%S+)%s+lease=(%S+)%s*$') end",
        "   if __p=='LPACT1' and __h and (#__h==152 or #__h==280) then",
        "    local __lease=(__h:gsub('%x%x',function(h) return string.char(tonumber(h,16)) end))",
        "    if __verify(__lease,__nn) then __gran=1",
        "     if __io and __io.open then local __cf=__io.open(__pcc,'wb') if __cf then __cf:write(__blob) __cf:close() end",
        "      local __tp=__cp..'.tmp' local __g=__io.open(__tp,'wb')",
        "      if __g then __g:write(__h,string.char(10),tostring(__now0)) __g:close()",
        "       if not (__os and __os.rename and __os.rename(__tp,__cp)) then",
        "        if __os and __os.remove then __os.remove(__tp) end",
        "        local __g2=__io.open(__cp,'wb') if __g2 then __g2:write(__h,string.char(10),tostring(__now0)) __g2:close() end",
        "       end end end",
        "     if __pmnt(__blob)==0 then __blob=nil end",
        "    end end end",
        "  if __gran==0 then",
        "   if __io and __io.open then local __f=__io.open(__cp,'rb') if __f then local __t=__f:read('*a') __f:close()",
        "    local __h=__t and __t:match('^(%x+)')",
        "    if __h and (#__h==152 or #__h==280) then",
        "     local __lease=(__h:gsub('%x%x',function(h) return string.char(tonumber(h,16)) end))",
        "     if __verify(__lease,nil) then __gran=1 end",
        "    end end end end",
        " end",
    })
end

-- Builtin globals the hidden loader may reference in its body. The entry
-- mask binds exactly the ones a build uses; the rest never reach the text.
-- Declared at file scope because the emitter is already at LuaJIT's
-- 200-local ceiling.
local ENTRY_BUILTINS = {}
for _, name in ipairs({
    "string", "table", "math", "type", "unpack", "select",
    "setmetatable", "getmetatable", "rawset", "rawget", "rawequal",
    "pairs", "ipairs", "next", "tostring", "tonumber",
    "assert", "error", "pcall", "xpcall",
    "_G", "debug", "bit", "bit32",
    "loadstring", "load", "loadfile", "dofile",
    "io", "os", "package", "require", "coroutine", "jit",
    "collectgarbage", "gcinfo", "setfenv", "getfenv",
    "newproxy", "module", "arg",
}) do
    ENTRY_BUILTINS[name] = true
end

-- Reserved words and mask-generated names never mix.
local ENTRY_KEYWORDS = {}
for _, word in ipairs({
    "and", "break", "do", "else", "elseif", "end", "false", "for",
    "function", "if", "in", "local", "nil", "not", "or", "repeat",
    "return", "then", "true", "until", "while",
}) do
    ENTRY_KEYWORDS[word] = true
end

-- Entry-arguments masking (hidden builds): the loader no longer captures
-- globals in its body. Every builtin the body references is bound to a
-- parameter of the entry function; parameters and the arguments at the
-- single invocation site are in a per-build order drawn from the same
-- seed RNG (the caller passes its `rand`), and 1 + rand(3) decoy
-- parameters -- never referenced in the body -- are interleaved. The one
-- place the real globals are named is the invocation line; the body can
-- only see them through parameters. Visible builds never reach here (they
-- return the readable artifact before this call).
-- Kept at file scope: emit is already at LuaJIT's 200-local ceiling.
local function mask_entry_args(loader, rand)
    local lexer = require("tools.lexer")
    local tokens = lexer.lex(loader)
    local used = {}
    for _, token in ipairs(tokens) do
        if token.kind == "symbol" and token.raw == "..." then
            -- The body must not capture the main chunk's varargs; the
            -- entry mask would bind them to the builtin list. Refuse to
            -- ship an artifact that would read the wrong varargs.
            error("entry masking: loader still captures varargs", 0)
        end
        if token.kind == "word" then used[token.raw] = true end
    end
    local function is_free_builtin(list, i)
        local token = list[i]
        if token.kind ~= "word" or not ENTRY_BUILTINS[token.raw] then return false end
        if token.rename_binding then return false end
        -- A builtin name in field position is a field of something else, not
        -- a reference to the global: `ffi.load`, `x:pcall(...)`, `t.debug`.
        local prev = list[i - 1]
        local p = prev and prev.raw
        if p == "." or p == ":" then return false end
        -- `{ error = 1 }` -- an identifier used as a constructor key is a
        -- field name, not a reference either.
        local nxt = list[i + 1]
        if nxt and nxt.raw == "=" and (p == "{" or p == ",") then return false end
        return true
    end
    local real, seen = {}, {}
    for i, token in ipairs(tokens) do
        if is_free_builtin(tokens, i) and not seen[token.raw] then
            seen[token.raw] = true
            real[#real + 1] = token.raw
        end
    end
    local alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    local alnum = alphabet .. "0123456789"
    local function random_char(pool)
        local i = rand(#pool)
        return pool:sub(i, i)
    end
    local env_name
    local function fresh_name()
        while true do
            local parts = { random_char(alphabet) }
            for _ = 2, 6 do parts[#parts + 1] = random_char(alnum) end
            local candidate = table.concat(parts)
            if not used[candidate] and not ENTRY_KEYWORDS[candidate] then
                used[candidate] = true
                return candidate
            end
        end
    end
    local entries = {}
    for _, name in ipairs(real) do
        entries[#entries + 1] = { global = name, param = fresh_name() }
    end
    for _ = 1, 1 + rand(3) do
        entries[#entries + 1] = { decoy = true, param = fresh_name() }
    end
    -- A global whose name a text rule looks for is read from the environment
    -- by a name assembled from bytes. The entry tail has no string library to
    -- call (the host may not carry one under that name), so the bytes travel
    -- as fixed-width decimal escapes inside the key literal instead: a string
    -- value, never an identifier.
    -- Two spellings per byte (padded decimal, unpadded decimal) are both
    -- valid in Lua 5.1 and later (and an escape is always followed by a
    -- backslash), so the key literal carries the same bytes under different
    -- text in every build instead of a fixed decimal-escape run. Hex
    -- (\xNN) spellings are deliberately not used: they are rejected by
    -- strict PUC Lua 5.1, which the default lua51 dialect targets.
    local function escape_literal(text)
        local parts = {}
        for i = 1, #text do
            local byte = text:byte(i)
            if rand(2) == 1 then parts[#parts + 1] = string.format("\\%03d", byte)
            else parts[#parts + 1] = "\\" .. tostring(byte) end
        end
        return '"' .. table.concat(parts) .. '"'
    end

    -- Fisher-Yates from the same seed stream (rand), never a new one.
    for i = #entries, 2, -1 do
        local j = rand(i)
        entries[i], entries[j] = entries[j], entries[i]
    end
    env_name = fresh_name()
    local binding = {}
    for _, entry in ipairs(entries) do
        if entry.global then binding[entry.global] = entry.param end
    end
    for i, token in ipairs(tokens) do
        if binding[token.raw] and is_free_builtin(tokens, i) then
            token.raw = binding[token.raw]
        end
    end
    -- Up-front refusal guard. The body may only see its host through the
    -- entry parameters; on a host with no route to the stdlib (an `_G` bag
    -- with no `getfenv` in it, on which neither argument route resolves)
    -- every required parameter would be nil and the body would fault at its
    -- first dereference with no context at all. Refuse deterministically
    -- instead: the first statement checks every binding the body needs
    -- unconditionally and calls the refusal channel with the documented
    -- message. Names whose absence the body itself tolerates (bit32/bit,
    -- debug, the compile-related loaders, _G, getfenv/setfenv) are excluded;
    -- `io` is excluded too -- the body only mentions it in the opt-in canary
    -- preamble, which guards every read, and a stock Luau CLI (a supported
    -- host) carries none. `unpack` is accepted from either global `unpack`
    -- or `table.unpack`, mirroring the body's own fallback. The guard string
    -- carries only parameter names and constants, so it lexes and rewrites
    -- like ordinary tokens.
    local soft = {
        debug = true, bit = true, bit32 = true, getfenv = true, setfenv = true,
        _G = true, loadstring = true, load = true, loadfile = true, dofile = true,
        CompileString = true, jit = true, error = true, io = true,
    }
    local required, required_names = {}, {}
    for _, entry in ipairs(entries) do
        if entry.global and not soft[entry.global] then
            required[#required + 1] = entry
            required_names[entry.global] = true
        end
    end
    if #required > 0 then
        local conditions = {}
        for _, entry in ipairs(required) do
            if entry.global == "unpack" and required_names["table"] then
                conditions[#conditions + 1] = "(" .. entry.param .. "==nil and ("
                    .. binding["table"] .. "==nil or " .. binding["table"] .. ".unpack==nil))"
            else
                conditions[#conditions + 1] = entry.param .. "==nil"
            end
        end
        local err_param = binding["error"] or required[1].param
        local guard = "if " .. table.concat(conditions, " or ")
            .. " then " .. err_param .. "('protected chunk needs its host') end "
        local guard_tokens = lexer.lex(guard)
        local new_tokens = {}
        for _, token in ipairs(guard_tokens) do new_tokens[#new_tokens + 1] = token end
        for _, token in ipairs(tokens) do new_tokens[#new_tokens + 1] = token end
        tokens = new_tokens
    end
    local signature, arguments = {}, {}
    local gf_name = fresh_name()
    for _, entry in ipairs(entries) do
        signature[#signature + 1] = entry.param
        if entry.global then
            -- A hidden artifact carries no plain builtin name anywhere: the
            -- entry is handed the environment entry under a byte-assembled key
            -- instead of the bare word. Two routes, in the order a host is
            -- most likely to answer them:
            --   1. `_G` directly -- the global table on 5.1 hosts, and the
            --      shared bag Luau hosts carry (fresh Luau CLI).
            --   2. the chunk's own environment, captured before the entry is
            --      defined with the getfenv carried by the `_G` route --
            --      where the stdlib actually lives on hosts whose `_G` is a
            --      bag, if the bag carries getfenv. On a bag with no getfenv
            --      there is no route from the artifact to the stdlib at all:
            --      the arguments come out nil, the up-front guard at the top
            --      of the body refuses, and the build fails with the
            --      documented message instead of faulting at a random deref.
            -- `error` additionally gets a faulting closure as its last route:
            -- it is the refusal channel, and a nil one would fault with
            -- "attempt to call a nil value" deep in the dispatcher.
            -- The lookup is written with per-build spacing picks so the
            -- assembly is exceptional text like the rest of the entry tail:
            -- every fixed byte in the invocation is a byte two releases would
            -- share (the release gate measures the longest common run).
            local function wsp() return ({ " ", "  ", "\n" })[rand(3)] end
            local lookup = "((_G and" .. wsp() .. "_G[" .. escape_literal(entry.global) .. "])" .. wsp() .. "or" .. wsp() .. "(" .. env_name .. wsp() .. "and" .. wsp() .. env_name .. "[" .. escape_literal(entry.global) .. "])"
            if entry.global == "error" then
                -- The faulting closure that stands in for a missing `error`:
                -- built per build from per-axis spacing and spelling picks, so
                -- the fallback is exceptional text too instead of one of three
                -- fixed strings (the release gate counts shared 32-byte
                -- windows anywhere in the file). Every axis varies: the
                -- parameter list spelling, the space after `function`, the
                -- spacing around `return`, around the call, and before `end`.
                local sp = wsp
                local fparam = ({ "function(...)", "function (...)" })[rand(2)]
                local dots = ({ "...", " ...", "... ", " ... " })[rand(4)]
                local mid = sp() .. "return" .. sp()
                local call_open = ({ "(nil)(", "(nil) (" })[rand(2)]
                local call_close = ({ ")", " )" })[rand(2)]
                lookup = lookup .. sp() .. "or" .. sp() .. fparam .. mid .. call_open .. dots .. call_close .. sp() .. "end"
            else
                lookup = lookup .. wsp() .. "or" .. wsp() .. "nil"
            end
            arguments[#arguments + 1] = lookup .. ")"
        else
            arguments[#arguments + 1] = "nil"
        end
    end
    local entry_name = fresh_name()
    -- Capture the chunk environment once, before the entry is defined: the
    -- invocation hands every builtin to the entry from these two, so no plain
    -- builtin word ever names a global at the call site. `_G` is tried alone
    -- first (a host that carries nothing else still works), then whatever
    -- `getfenv` it does carry -- looked up under a byte-assembled key in
    -- both `_G` and the chunk environment -- and only then `_G` again.
    local prelude = "local " .. env_name .. "\nlocal " .. gf_name .. "=((_G and _G[" .. escape_literal("getfenv") .. "]) or nil)\n"
        .. env_name .. "=((" .. gf_name .. " and " .. gf_name .. "(0)) or ((_G and _G[" .. escape_literal("getfenv") .. "] and _G[" .. escape_literal("getfenv") .. "](0)) or _G))\n"
    return prelude
        .. "local " .. entry_name .. "=function(" .. table.concat(signature, ",") .. ") "
        .. lexer.to_source(tokens, { compact = true }) .. " end\n"
        .. "return " .. entry_name .. "(" .. table.concat(arguments, ",") .. ")(...)\n"
end

-- PDB collection (docs/pdb.md §2, §6 steps 2-3). The map is a side channel and
-- never an artifact field: tools/luaprotect.lua opens the request before it
-- calls the obfuscator and takes the result afterwards, so no option table has
-- to change and a --pdb build is byte-for-byte the build without it.
--
-- emit() sits at LuaJIT's ceiling of 60 upvalues, so it cannot reference the
-- state (nor this helper) directly: M.compile attaches the live state table to
-- the program it returns, and emit reads `program.__pdb`. A program built any
-- other way simply has no field there, and nothing is collected.

-- One prototype's PDB entry: the pc -> line:col map as the *runtime* numbers
-- the pcs (the token the record lands on, `perm[pc]`), the line the function is
-- defined at, and the local/upvalue names the artifact itself stores as
-- `(stripped)`. Everything comes from the compiler's arrays, so nothing here
-- can disagree with what the shipped file does; `origin` is the source pc each
-- surviving instruction stands for, carried through fusion, the numeric
-- regions, the block shuffle and the meta insertion.
local function pdb_entry(proto, original, perm, count, line_mode)
    if not (proto.lines and proto.origin and original and original.lines) then return nil end
    local defined = line_mode == "none" and 0 or math.max(original.linedefined or 0, 1)
    local pcs = {}
    for pc = 1, count do
        local line = proto.lines[pc]
        local token = perm[pc]
        -- Sparse on purpose (§2): a pc on the function's own definition line
        -- reads as `defined` and needs no entry of its own.
        if line and line ~= defined and token then
            local entry = { line = line }
            local from = proto.origin[pc]
            local col = from and original.cols and original.cols[from]
            -- The column is only claimed when the slot still points at a node
            -- of that same line: an instruction a rewrite left without an
            -- origin says nothing about the column, and a guessed one would
            -- point at a token the pc never executed.
            if col and col > 0 and original.lines[from] == line then entry.col = col end
            pcs[token] = entry
        end
    end
    local locals_map, upvalues = {}, {}
    local names = proto.local_names
    if names then
        local last = proto.slots or #names
        if #names < last then last = #names end
        for slot = 1, last do
            if names[slot] then locals_map[slot] = names[slot] end
        end
    end
    local up = proto.upvalues
    if up then
        for i = 1, #up do
            local d = up[i]
            if type(d) == "table" and d.name then upvalues[i] = d.name end
        end
    end
    -- `code` is the number of instructions this prototype ships: it is not
    -- part of §2, it is what lets a test prove `#pcs <= #code` without a second
    -- copy of the pipeline, and the builder drops it when it writes the file.
    -- `name` is only there when the syntax named the definition (see
    -- compile_function); the chunk pseudo-prototype and anonymous closures
    -- carry none, and a map that guessed one would be worse than a map that
    -- says nothing.
    local entry = { defined = { line = defined }, stage = 1, code = count, pc = pcs,
        locals = locals_map, upvalues = upvalues }
    if original.name then entry.name = original.name end
    return entry
end

-- Meta-instructions (secure tier): pseudo-op records carrying seed-derived
-- transform parameters. The covered instruction is stored pre-transformed, so a
-- sequential decoder without meta state misdecodes it. Placement is drawn from
-- the build RNG (the same stream the rest of the build uses) at a per-build
-- density of 8-13% of eligible instructions; density, placement and the
-- transforms all reproduce from the seed.
-- Eligibility: the victim must not redirect control flow (no JUMP_POS opcode,
-- no RETURN/TAILCALL), must not be a jump target or a NUM exit (computed the
-- same way the block shuffler computes its target set), must not be a fused
-- superinstruction, must carry a number in its first operand (valid varint
-- range), and the instruction before it must have fall-through (it is the
-- producer whose fall-through the meta relies on). A victim can never be the
-- first instruction of the stream, and meta is never a jump target: targets
-- are remapped shift-aware, and the meta sits strictly before its victim.
-- NUM is allowed: the meta is consumed at decode time, before the handler
-- decides whether to fall through or take the region exit.
local function place_meta(code, lines, rand, nops, fused_op, density, origin)
    local n = #code
    if n < 2 then return nil, nil, 0 end
    -- Target set, mirroring shuffled_proto's add_target rule.
    local target = {}
    for pc, ins in ipairs(code) do
        local pos = superops.JUMP_POS[ins[1]]
        if pos then
            local t = ins[pos]
            if type(t) == "number" and t >= 1 and t <= n and not target[t] then
                target[t] = true
            end
        elseif ins[1] == "NUM" then
            local t = ins[3]
            if type(t) == "number" and t >= 1 and t <= n then target[t] = true end
        end
    end
    local unconditional = { JMP = true, RETURN = true, TAILCALL = true }
    local eligible = {}
    for v = 2, n do
        local ins = code[v]
        local op = ins[1]
        if not target[v] and not fused_op[op] and not superops.JUMP_POS[op]
            and op ~= "RETURN" and op ~= "TAILCALL" and type(ins[2]) == "number"
            and ins[2] < 2 ^ 50 and not unconditional[code[v - 1][1]] then
            eligible[#eligible + 1] = v
        end
    end
    if #eligible == 0 then return nil, nil, 0 end
    local flagged = {}
    local count = 0
    for _, v in ipairs(eligible) do
        if rand(100) <= density then
            flagged[v] = { ops = 1 + rand(nops - 1), opa = 1 + rand(255) }
            count = count + 1
        end
    end
    if count == 0 then return nil, nil, 0 end
    -- Prefix count of inserted metas, for the pc-valued operand remap.
    local prefix = {}
    local acc = 0
    for i = 1, n do
        if flagged[i] then acc = acc + 1 end
        prefix[i] = acc
    end
    local function remap(t)
        if t == n + 1 then return n + 1 + acc end
        return t + prefix[t]
    end
    local newc, newl, neworig = {}, {}, origin and {}
    for i = 1, n do
        if flagged[i] then
            newc[#newc + 1] = { "META", flagged[i].ops, flagged[i].opa }
            if lines then newl[#newl + 1] = lines[i] end
            -- The META belongs to the instruction it covers, so it carries the
            -- same source pc.
            if neworig then neworig[#newc] = origin[i] end
        end
        local ins = {}
        for j, value in ipairs(code[i]) do ins[j] = value end
        if flagged[i] then ins.meta = flagged[i] end
        newc[#newc + 1] = ins
        if lines then newl[#newl + 1] = lines[i] end
        if neworig then neworig[#newc] = origin[i] end
    end
    for i = 1, #newc do
        local ins = newc[i]
        if ins[1] ~= "META" then
            local pos = superops.JUMP_POS[ins[1]]
            if pos then ins[pos] = remap(ins[pos]) end
            if ins[1] == "NUM" then ins[3] = remap(ins[3]) end
        end
    end
    return newc, newl, count, neworig
end

local function emit(program, source_name, options)
    options=options or {}
    -- Phase 2a, per-function tier attributes: resolve the --@vm interval map
    -- to a tier per proto once, up front. Attribute-free builds pass no
    -- tiers and take the byte-identical path.
    if options.tiers then
        local tiers = options.tiers
        for _, proto in ipairs(program.protos) do
            local line = proto.linedefined or 0
            for _, interval in ipairs(tiers) do -- innermost (smallest) first
                if line >= interval.from and line <= interval["to"] then
                    proto.tier = interval.tier
                    break
                end
            end
        end
    end
    -- String literals: with the module present the pool rebuild runs in
    -- ox_vstr() instead of Lua (see STR_BODY_NATIVE). native.strings = false
    -- keeps the old Lua path for comparison builds.
    local native_strings = (options.native and options.native.key_base
        and options.native.strings ~= false) and true or false
    local debug_symbols=options.debug_symbols and true or false
    -- --pdb-footer (docs/pdb.md §6): the one part of the PDB feature allowed to
    -- change an artifact, and only when the build asks for it. The footer
    -- prints the build's own mark -- the same 12-hex fp the map is keyed by,
    -- handed in by the builder because the emitter does not compute marks -- so
    -- it can never name a build the map does not know. Read straight off the
    -- option table at each site: emit() sits at Lua's 200-local and 60-upvalue
    -- ceilings, and both are full.
    if options.pdb_footer and (type(options.pdb_footer_fp) ~= "string"
        or #options.pdb_footer_fp ~= 12 or options.pdb_footer_fp:find("%X")) then
        error("pdb_footer needs the build's 12-hex mark (nothing to print)", 0)
    end
    local dynamic_compiler=options.dynamic_compiler
    if dynamic_compiler==nil then
        -- Dialect hosts refuse the dynamic compiler (luaprotect rejects an
        -- explicit true there); an unspecified option stays off for them
        -- instead of embedding a compiler whose runtime availability would
        -- hinge on the host build's loadstring compat macro.
        dynamic_compiler = not (options.dialect=="luau" or options.dialect=="lua52" or options.dialect=="lua53" or options.dialect=="cfxlua")
    end
    local seed=tonumber(options.seed)
    if not seed then seed=math.floor(os.time()+os.clock()*1000000) end
    seed=math.floor(math.abs(seed))%2147483647
    if seed==0 then seed=1 end
    local rng=seed
    -- Mix the program into the stream before the first draw: opcode numbering,
    -- keys, masks, loader names, state numbers and junk placement all become
    -- program-specific, so a seed reused across two scripts does not hand out
    -- the same template twice.
    local fingerprint=program_fingerprint(program)
    rng=(rng*48271+fingerprint*7919)%2147483647
    if rng==0 then rng=1 end
    -- The renamers that polish the generated source take their own seeds.
    local name_seed=(seed+fingerprint*131)%2147483647
    local function rand(max) rng=(rng*48271)%2147483647; return (rng%max)+1 end
    -- Infinite-loop spelling, drawn per site: the literal `while true do` is a
    -- one-regex signature for the loader and the dispatcher, so no build emits
    -- it. `9e999` is +inf in both Lua and LuaJIT.
    local function loop_form(varname)
        local form = rand(3)
        if form == 1 then return "repeat", " until false" end
        if form == 2 then return "while 1 do", " end" end
        return "for " .. varname .. "=1,9e999 do", " end"
    end

    -- Key-path arithmetic spellings (P0-3 remainder). The loader's modular
    -- steps -- the slice-key chain, the bind/emulator accumulators and the
    -- __rd/__d shifts -- used to be spelled identically in every build, so a
    -- static patcher never had to read them. Each site now draws its spelling
    -- per build: the *131 as a direct product, a difference, or a shift-add
    -- network; the addend plain, doubled back, or wrapped around a drawn
    -- constant; and the mod-M reduction plain or folded through 2^31 == 1
    -- (mod M), M being the Mersenne prime 2147483647. Every form is exact in
    -- double arithmetic at these ranges (operands below M, sums below 2^38),
    -- and the builder's own plain arithmetic is unchanged -- the spellings
    -- only have to agree with it. Honest limit: a symbolic simplifier can
    -- verify any one form; what it cannot do is recognise one build's
    -- spelling in the next, and the fold is not one of the linear forms the
    -- off-the-shelf MBA passes eat.
    -- The same treatment covers the proto-chain links (the Knuth xor key
    -- and the *31 accumulations), __dig's loop, the frame-chain key, the
    -- successor shuffle, the self-hash stepper and the bind/emulator
    -- seeds: every emitted mod-M shape is drawn per build now, so no one
    -- spelling has to be read twice. One caution the chain sites taught:
    -- (k*2654435761) is about 5.7e18, past 2^53, where +c-c wraps and
    -- reassociation stop being exact in doubles -- mba_add_big keeps only
    -- the forms that survive there (plain, Mersenne fold, doubling:
    -- scaling by 2 commutes with rounding, so (2a+2b)/2 == a+b bit for
    -- bit, and the fold identity holds for any integer-valued double).
    local function mba_fold(sum)
        return "((" .. sum .. "%2147483648+math.floor(" .. sum ..
            "/2147483648))%2147483647)"
    end
    local function mba_step(acc, add)
        local mul = rand(3)
        local acc_e
        if mul == 1 then
            acc_e = "(" .. acc .. "*131)"
        elseif mul == 2 then
            acc_e = "(" .. acc .. "*132-" .. acc .. ")"
        else
            acc_e = "(" .. acc .. "*128+" .. acc .. "*2+" .. acc .. ")"
        end
        local add_e = add
        local add_form = rand(4)
        if add_form == 2 then
            add_e = "(" .. add .. "*2-" .. add .. ")"
        elseif add_form == 3 then
            local c = rand(2147483646)
            add_e = "(" .. add .. "+" .. c .. "-" .. c .. ")"
        end
        local sum = "(" .. acc_e .. "+" .. add_e .. ")"
        if rand(2) == 1 then return acc .. "=" .. sum .. "%2147483647" end
        -- Statement form with a temp: the folded spelling repeats its sum
        -- twice, and at step sites the sum is the long part (shift-add
        -- network plus a wrapped addend). A temp keeps the emitted line
        -- short enough for the shape skinner and costs nothing measurable
        -- on these cold paths.
        return "local __mt=" .. sum .. " __mt=__mt%2147483648+" ..
            "math.floor(__mt/2147483648) " .. acc .. "=__mt%2147483647"
    end
    local function mba_add(acc, add)
        local form = rand(5)
        local c
        if form == 1 then
            return "(" .. acc .. "+" .. add .. ")%2147483647"
        elseif form == 2 then
            return mba_fold("(" .. acc .. "+" .. add .. ")")
        elseif form == 3 then
            c = rand(2147483646)
            return "(" .. acc .. "+(" .. add .. "+" .. c .. "-" .. c .. "))%2147483647"
        elseif form == 4 then
            -- Reassociation around a drawn constant. Safe while both
            -- operands stay below 2^53 (every mba_add caller but the
            -- Knuth products, which use mba_add_big).
            c = rand(2147483646)
            return "((" .. acc .. "+" .. c .. ")+(" .. add .. "-" .. c .. "))%2147483647"
        end
        -- Doubling: (2a + 2b)/2, exact because the numerator is even and
        -- scaling by 2 commutes with rounding at any magnitude.
        return "(((" .. acc .. "*2)+((" .. add .. ")*2))/2)%2147483647"
    end


    -- Strings are virtualised unless the build asks for the plain constant
    -- table; superinstructions need to know before they are chosen.
    local strings_vm = options.strings ~= "const"
    local string_cache = (tonumber(options.string_cache) or 64) > 0
    -- Superinstructions: the runs that dominate real Lua code collapse into one
    -- opcode, and which of them a build offers comes from this build's RNG, so
    -- two releases do not share an instruction set. `--no-superops` keeps the
    -- plain one-instruction-per-primitive stream for A/B measurement.
    local fuse
    if options.superops == false then
        -- Baseline stream: one instruction per primitive, no fused opcodes in
        -- the dispatch chain at all. Nothing is drawn from the RNG either, so
        -- this reproduces the pre-superinstruction build byte for byte -- the
        -- A/B comparison differs in exactly one variable.
        if tonumber(options.carry_pct) or tonumber(options.carry_hoist) then
            error("luavm: carry_pct/carry_hoist need superops", 0)
        end
        fuse = { rules = {}, handlers = {}, carry_pct = 0, hoist = 0 }
    else
        fuse = superops.catalogue{
            rng = rand,
            pooled = strings_vm,
            cache = string_cache,
            -- PR-A (--bind-strings): superinstruction literal decoders must
            -- subtract the per-run pad like every other pool reader.
            bind = options.bind_strings and not native_strings or nil,
            sd = options.stateful_decode and not native_strings or nil,
            carry_pct = tonumber(options.carry_pct) or (30 + rand(41)),
            hoist = tonumber(options.carry_hoist) or (2 + rand(2)),
            limit = tonumber(options.superops_limit),
            protos = program.protos,
            trace = os.getenv("LUAVM_TRACE") and function(ranked)
                for i, e in ipairs(ranked) do
                    io.stderr:write(string.format("TRACE rank %2d value=%4d cost=%d %s\n",
                        i, e.value, e.cost, table.concat(e.rule.pattern, " ")))
                end
            end or nil,
        }
    end
    -- Operand positions of fused instructions that hold a constant key.
    local carry_decl = ""
    if fuse.handlers.LDCR or fuse.handlers.LDCRU then carry_decl = ",__cr" end
    local key_at = {}
    for op, list in pairs(superops.KEY_POS) do
        local set = {}
        for _, j in ipairs(list) do set[j] = true end
        key_at[op] = set
    end
    -- Operand positions of fused instructions that hold a global name.
    local name_at = {}
    for op, list in pairs(superops.INTERN_POS) do
        local set = {}
        for _, j in ipairs(list) do set[j] = true end
        name_at[op] = set
    end
    fuse.mixrefs, fuse.mixvrefs = {}, {}
    -- PR-C (--stateful-decode): the same per-run reach as --bind-strings, one
    -- flag further; either one (or both, chained) means the runtime threads a
    -- per-run word and every string reader takes a second pad.
    local handlers = {}
    local str_body = (options.bind_strings and not native_strings or options.stateful_decode and not native_strings)
        and ((options.stateful_decode and not native_strings)
            and ((options.bind_strings and not native_strings) and superops.sd.make_str_body(true, true, true) or superops.sd.make_str_body(false, true, true))
            or superops.bind.str_body)
        or native_strings and STR_BODY_NATIVE or STR_BODY
    -- Fused with the meta gate's tier predicate (the meta gate itself is
    -- set further down). This function is at LuaJIT's 200-local ceiling: no
    -- new locals, the lazy machinery rides superops.
    local lazy_secure = options.preset == "max" or options.secure_online ~= nil or options.pure_online ~= nil
    local getconst_src = (options.bind_strings and not native_strings or options.stateful_decode and not native_strings)
        and (lazy_secure
            and ((options.live_decoys and superops.lazy.getconst_lua_bind_decoy)
                or superops.lazy.getconst_lua_bind)
            or superops.bind.getconst_lua)
        or (lazy_secure
            and ((options.live_decoys and (native_strings and superops.lazy.getconst_native_decoy or superops.lazy.getconst_lua_decoy))
                or (native_strings and superops.lazy.getconst_native or superops.lazy.getconst_lua))
            or (native_strings and GETCONST_NATIVE or GETCONST_LUA))
    -- Bitwise handlers only in a build whose program uses them: the helpers they
    -- call are identical bytes in every artifact, and identical bytes are what a
    -- signature compares. A program that never shifts or ands pays nothing.
    local bit_names = { BAND=true, BOR=true, BXOR=true, SHL=true, SHR=true, BNOT=true }
    for name, body in pairs(base_handlers) do
        if not (bit_names[name] and not program.uses_bits) and not (name == "IDIV" and not program.uses_idiv) and not (name == "CLOSE" and not program.uses_close) and not (name == "ITERNORM" and not program.uses_iternorm) then
            handlers[name] = (name == "STR") and str_body or body
        end
    end
    for name, body in pairs(fuse.handlers) do handlers[name] = body end
    -- Meta-instructions are a secure-tier feature: only a build with the
    -- max preset (or secure_online/pure_online) gets the META slot. Every
    -- other build numbers its opcodes exactly as before, so the artifact is
    -- byte-identical to a build without this change. Everything the gate
    -- needs is stashed on `fuse` (this function sits at LuaJIT's 200-local
    -- ceiling, so no new locals are allowed): fuse.secure says which tier,
    -- fuse.meta carries the fused-op name set, the per-build density and the
    -- build's meta statistics.
    if options.preset == "max" or options.secure_online ~= nil or options.pure_online ~= nil then
        fuse.secure = true
        handlers.META = "__frame.__meta={ops=a,opa=b}"
        fuse.meta = { fused_op = {}, stats = { inserted = 0, density = 0, victims = {} } }
        for name in pairs(fuse.handlers) do fuse.meta.fused_op[name] = true end
        fuse.meta.stats.density = 8 + rand(6)
    end

    -- --native-num: a NUM instruction stands in front of every numeric region
    -- and runs it in the module. The region's own instructions stay in the
    -- stream -- they are the fallback, used when a local is not a number or the
    -- step budget is about to run out -- so the handler only has to move `__pc`
    -- past the region when the C side ran it.
    local num_enabled = (options.native and options.native.num) or nil
    local num_hide = num_enabled and options.native.num_hide or nil
    if num_enabled then
        handlers.NUM = "if __numrun(a) then __pc=b end"
    end

    -- Instruction format is build-specific: operand tags, the per-proto stream
    -- key and the operand-count byte all come from this build's RNG, so a
    -- decoder written for one release does not read another.
    local tag_num = rand(255) - 1
    local tag_tab = rand(255) - 1
    while tag_tab == tag_num do tag_tab = rand(255) - 1 end
    local mix_id = rand(251) - 1
    local mix_i = rand(251) - 1
    local mix_off = rand(256) - 1
    -- The arity byte is shifted by a per-build constant: a decoder written
    -- for another release reads the wrong operand count.
    local arg_bias = rand(256) - 1
    -- Instruction layout is per-build too, from the same RNG: the order of the
    -- two header bytes (opcode/arity), the byte order of the operand varints
    -- and the bit positions of the pool descriptor fields. Same seed draws
    -- the same layout every time; no other source of randomness is involved.
    -- One table, not six locals: emit() sits at LuaJIT's 200-local ceiling.
    local layout = { hdr = rand(2) - 1, vord = rand(2) - 1 }
    layout.sel, layout.ln, layout.off = unpack(DESC_PERMS[rand(6)])

    local names={}
    for name in pairs(handlers) do names[#names+1]=name end
    -- Sort before shuffling: LuaJIT randomizes string hashing per process, so
    -- `pairs` order is not stable and a fixed seed would not reproduce a build.
    table.sort(names)
    for i=#names,2,-1 do local j=rand(i); names[i],names[j]=names[j],names[i] end
    local opid={}; for i,name in ipairs(names) do opid[name]=i end

    -- Instruction names appear as string literals in the embedded dynamic
    -- compiler. Give each one a per-build alias and use the alias in the
    -- compiler and in the runtime's name->id map, so a release does not spell
    -- out the VM instruction set.
    local op_alias, used_alias = {}, {}
    local alias_state = (seed * 7 + 13) % 2147483647
    if alias_state == 0 then alias_state = 1 end
    local function alias_name()
        while true do
            alias_state = (alias_state * 48271) % 2147483647
            local n, chars = alias_state, {}
            for i = 1, 6 do
                local at = n % 26 + 1
                chars[i] = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"):sub(at, at)
                n = math.floor(n / 26)
                if n == 0 then
                    alias_state = (alias_state * 48271 + i) % 2147483647
                    n = alias_state
                end
            end
            local candidate = table.concat(chars)
            if not used_alias[candidate] then
                used_alias[candidate] = true
                return candidate
            end
        end
    end
    for _, name in ipairs(names) do op_alias[name] = alias_name() end

    -- Prototype tables are internal, but their field names ("local_names",
    -- "linedefined", ...) describe the schema to anyone reading the release.
    -- Give every field a per-build alias and use the alias everywhere the VM
    -- touches a prototype, including the runtime-built dynamic prototypes.
    local PROTO_FIELDS = {
        "code", "lines", "next", "delta", "up", "params", "local_names", "varslot",
        "vararg", "slots", "linedefined", "lastlinedefined", "name", "id",
        -- marks prototypes built at run time by the embedded compiler: their
        -- code is not encrypted with a per-prototype key
        "dyn",
        -- phase 3a: factory mix, the lazy-stub marker and the lazy constant
        -- markers (numbers and wide integers). Drawn after the historic 16, so a
        -- non-gated build aliases every pre-existing field exactly as before.
        "mix", "lazy", "nummask", "bigint", "unsigned",
    }
    local proto_alias, used_field = {}, {}
    local field_state = (seed * 31 + 17) % 2147483647
    if field_state == 0 then field_state = 1 end
    local function field_alias()
        while true do
            local chars = {}
            for i = 1, 7 do
                field_state = (field_state * 48271 + i) % 2147483647
                local pick = field_state % 52
                if pick < 26 then
                    chars[i] = ("abcdefghijklmnopqrstuvwxyz"):sub(pick + 1, pick + 1)
                else
                    chars[i] = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"):sub(pick - 25, pick - 25)
                end
            end
            local candidate = table.concat(chars)
            if not used_field[candidate] and not used_alias[candidate] then
                used_field[candidate] = true
                return candidate
            end
        end
    end
    for _, field in ipairs(PROTO_FIELDS) do proto_alias[field] = field_alias() end
    local function substitute_fields(source)
        source = source:gsub("__F_([a-z_]+)", function(field)
            local alias = proto_alias[field]
            if not alias then error("luavm: unknown prototype field token __F_" .. field) end
            return alias
        end)
        source = source:gsub("__TAG_NUM", tostring(tag_num))
        source = source:gsub("__TAG_TAB", tostring(tag_tab))
        source = source:gsub("__MIX_ID", tostring(mix_id))
        source = source:gsub("__MIX_I", tostring(mix_i))
        source = source:gsub("__MIX_OFF", tostring(mix_off))
        source = source:gsub("__ARGB", tostring(arg_bias))
        -- Per-build instruction layout, emitted as plain numbers: the two
        -- header byte indices, and the bit positions of the pool descriptor
        -- fields as powers of two. A decoder built from these moves with the
        -- build; no legacy constant is baked in.
        source = source:gsub("__LAY_OP", tostring(layout.hdr == 1 and 2 or 1))
        source = source:gsub("__LAY_ABIT", tostring(layout.hdr == 1 and 1 or 2))
        source = source:gsub("__DSS", tostring(2 ^ layout.sel))
        source = source:gsub("__DLN", tostring(2 ^ layout.ln))
        source = source:gsub("__DOFF", tostring(2 ^ layout.off))
        -- The carry register only exists in builds that offer a carry pair:
        -- with --no-superops the runtime text stays exactly as it was.
        source = source:gsub("__CRDECL", carry_decl)
        return source
    end

    -- Per-record masking: the keystream depends on the record's position in
    -- the prototype, so two records never share a mask and a dumped record
    -- cannot be decoded without knowing where it sits.
    -- Per-record masking: the keystream depends on the record's position in
    -- the prototype, so two records never share a mask and a dumped record
    -- cannot be decoded without knowing where it sits. In gated (secure)
    -- builds a per-prototype `mix` derived from the prototype's own
    -- constants rides along (phase 3a, the factory pattern); `nil` keeps the
    -- legacy keystream byte-for-byte.
    local function encode_record(record, proto_id, slot, mix)
        local out = {}
        local mx = mix or 0
        for j = 1, #record do
            local key = (seed + proto_id * mix_id + slot * mix_i + j * mix_off + mx) % 256
            out[j] = string.char((record:byte(j) + key) % 256)
        end
        return table.concat(out)
    end

    local constants, const_index={},{}
    local function intern(v)
        -- An int64 constant is a descriptor table; `tostring` on it is an
        -- address, which would make the index (and the artifact) depend on the
        -- run. Key it by its digits instead.
        local key = type(v)=="table" and v.__i64 and ("i64:"..(v.unsigned and "u" or "s")..v.__i64)
            or (type(v)=="table" and v.__num~=nil and ("num:"..v.__num))
            or (type(v)..":"..tostring(v))
        if const_index[key] then return const_index[key] end
        local i=#constants+1; constants[i]=v; const_index[key]=i; return i
    end
    local function put_varint(out,value)
        value=math.floor(value)
        if value~=value or value<0 or value>2^53 then error('varint value out of range: '..tostring(value),3) end
        if layout.vord == 1 then
            -- Reversed group order (most significant group first): the same
            -- 7-bit groups, emitted the other way round and folded Horner-style
            -- by the reader. Widths and the exact-double range are unchanged.
            local groups = {}
            repeat
                groups[#groups+1] = value % 128
                value = math.floor(value / 128)
            until value == 0
            for i = #groups, 1, -1 do
                local b = groups[i]
                if i > 1 then b = b + 128 end
                out[#out+1] = string.char(b)
            end
            return
        end
        repeat
            local b=value%128; value=math.floor(value/128)
            if value>0 then b=b+128 end
            out[#out+1]=string.char(b)
        until value==0
    end
    local function encode_operand(out,value)
        if type(value)=="number" then
            out[#out+1]=string.char(tag_num); put_varint(out,value)
        elseif type(value)=="table" then
            if value.__num~=nil or value.__i64 then error("luavm: uninterned numeric constant reached the record encoder", 0) end
            out[#out+1]=string.char(tag_tab); put_varint(out,#value)
            for _,v in ipairs(value) do put_varint(out,v) end
        else error("unexpected VM operand "..type(value)) end
    end
    local function shuffled_proto(proto, fused, proto_id)
        local code, lines = fused.code, fused.lines
        local origin = fused.origin
        local n = #code
        -- Phase 2a: shuffle is per-proto when a tier says so; otherwise the
        -- build option governs everything, exactly as before.
        local shuffle = options.shuffle_blocks
        if proto.tier == "fast" then
            shuffle = false
        elseif proto.tier == "secure" then
            shuffle = true
        end
        if n < 2 or shuffle == false then
            local copy = {}
            for key, value in pairs(proto) do copy[key] = value end
            copy.code, copy.lines, copy.origin = code, lines, origin
            return copy
        end

        local leaders = { [1] = true }
        local function add_target(target)
            if type(target) ~= "number" or target < 1 or target > n + 1 then
                error("invalid VM branch target " .. tostring(target))
            end
            if target <= n then leaders[target] = true end
        end
        for pc, ins in ipairs(code) do
            local pos = superops.JUMP_POS[ins[1]]
            if ins[1] == "NUM" then
                -- NUM's second operand is the region's id, not an address: only
                -- the exit is a target. The next instruction stays reachable by
                -- fallthrough, because that is exactly what a bail does -- the
                -- interpreter runs the region in place.
                add_target(ins[3])
                if pc < n then leaders[pc + 1] = true end
            elseif pos then
                add_target(ins[pos]); if pc < n then leaders[pc + 1] = true end
            elseif ins[1] == "RETURN" and pc < n then
                leaders[pc + 1] = true
            end
        end

        local starts = {}
        for pc in pairs(leaders) do starts[#starts + 1] = pc end
        table.sort(starts)
        local blocks = {}
        for i, start in ipairs(starts) do
            local finish = (starts[i + 1] or (n + 1)) - 1
            blocks[#blocks + 1] = { first = start, last = finish }
        end

        local state = (seed + proto_id * 104729) % 2147483647
        if state == 0 then state = 1 end
        local function random(limit)
            state = (state * 48271) % 2147483647
            return state % limit + 1
        end
        local order = {}
        for i, block in ipairs(blocks) do order[i] = block end
        -- The entry block is fixed at the first position; all other blocks move.
        for i = #order, 3, -1 do
            local j = random(i - 1) + 1
            order[i], order[j] = order[j], order[i]
        end

        local new_pc, needs_fallthrough_jump, cursor = {}, {}, 1
        for i, block in ipairs(order) do
            for pc = block.first, block.last do
                new_pc[pc] = cursor
                cursor = cursor + 1
            end
            local op = code[block.last][1]
            -- NUM does fall through: a region that bails is interpreted in
            -- place, starting with the instruction right after it.
            local has_fallthrough = op ~= "JMP" and op ~= "RETURN"
            local successor = block.last + 1
            local next_block = order[i + 1]
            local must_jump = has_fallthrough and successor <= n and
                (not next_block or next_block.first ~= successor)
            needs_fallthrough_jump[block] = must_jump
            if must_jump then cursor = cursor + 1 end
        end

        local function remap(target)
            if target == n + 1 then return cursor end
            local mapped = new_pc[target]
            if not mapped then error("invalid VM branch target " .. tostring(target)) end
            return mapped
        end
        local shuffled, shuffled_lines, shuffled_origin = {}, {}, origin and {}
        local function append(ins, line, from)
            shuffled[#shuffled + 1] = ins
            shuffled_lines[#shuffled] = line or 0
            -- The block permutation is its own inverse per slot: the pc that
            -- lands on `shuffled[#shuffled]` is the one appended for it.
            if shuffled_origin then shuffled_origin[#shuffled] = from end
        end
        for _, block in ipairs(order) do
            for pc = block.first, block.last do
                local old, ins = code[pc], {}
                for j, value in ipairs(old) do ins[j] = value end
                local pos = superops.JUMP_POS[ins[1]]
                if ins[1] == "NUM" then
                    ins[3] = remap(ins[3])
                elseif pos then
                    ins[pos] = remap(ins[pos])
                end
                append(ins, lines and lines[pc], origin and origin[pc])
            end
            if needs_fallthrough_jump[block] then
                -- A jump the shuffler had to add runs nowhere in the source: it
                -- keeps the line of the block it closes and gets no origin, so
                -- the pdb cannot claim a column for it.
                append({ "JMP", remap(block.last + 1) }, lines and lines[block.last])
            end
        end
        local copy = {}
        for key, value in pairs(proto) do copy[key] = value end
        copy.code, copy.lines, copy.origin = shuffled, shuffled_lines, shuffled_origin
        return copy
    end

    local line_mode = options.line_numbers or "proto"
    if line_mode ~= "exact" and line_mode ~= "proto" and line_mode ~= "none" then
        error("luavm: line_numbers must be 'exact', 'proto' or 'none'", 2)
    end
    -- Handler polymorphism: several equivalent bodies per instruction, picked
    -- per build, so no handler text is a stable signature.
    local binary = {
        ADD = { "+", true }, SUB = { "-", false }, MUL = { "*", true }, DIV = { "/", false },
        MOD = { "%", false }, POW = { "^", false }, CONCAT = { "..", false },
        EQ = { "==", true }, NE = { "~=", true }, LT = { "<", false }, GT = { ">", false },
        LE = { "<=", false }, GE = { ">=", false },
    }
    local variants = {}
    for name, spec in pairs(binary) do
        local op, commutative = spec[1], spec[2]
        local list = {
            "local y,x=pop(),pop(); push(x" .. op .. "y)",
            "local y=pop(); local x=pop(); push(x" .. op .. "y)",
            "local y,x=pop(),pop(); local r=x" .. op .. "y; push(r)",
        }
        if commutative then list[#list + 1] = "local y,x=pop(),pop(); push(y" .. op .. "x)" end
        variants[name] = list
    end
    variants.NEG = { "push(-pop())", "local x=pop(); push(-x)" }
    variants.NOT = { "push(not pop())", "local x=pop(); push(not x)" }
    variants.LEN = { "push(#pop())", "local x=pop(); push(#x)" }
    variants.CONST = { "push(__getconst(a))", "local c=__getconst(a); push(c)" }
    if native_strings then
        variants.STR = { STR_BODY_NATIVE, STR_BODY_NATIVE_CACHE }
    elseif (options.bind_strings and not native_strings or options.stateful_decode and not native_strings) then
        variants.STR = { str_body, str_body }
    else
        variants.STR = { STR_BODY,
            "local c=__vcache[a] local d=__vdesc[a] " ..
            "if c==nil then local sel=math.floor(d/__DSS)%256 local ln=math.floor(d/__DLN)%8192 local off=math.floor(d/__DOFF)%4294967296 " ..
            "local s=__vpool:sub(off+1,off+ln) local t={} " ..
            "for j=1,ln do t[j]=string.char((s:byte(j)-sel-((off+j)*11)%256)%256) end " ..
            "c=table.concat(t) __vcache[a]=c __vq[#__vq+1]=a " ..
            "if #__vq>__VLIMIT then __vcache[table.remove(__vq,1)]=nil end end push(c)" }
    end
    variants.NIL = { "push(nil)", "local n=nil; push(n)" }
    variants.NEWTABLE = { "push({})", "local t={}; push(t)" }
    variants.DUP = { "push(__stack[__top])", "local v=__stack[__top]; push(v)" }
    variants.GETL = { "push(__locals[a].v)", "local s=__locals[a]; push(s.v)" }
    variants.SETL = { "__locals[a].v = pop()", "local p=pop(); __locals[a].v = p" }
    variants.GETU = { "push(__up[a].v)", "local s=__up[a]; push(s.v)" }
    variants.SETU = { "__up[a].v = pop()", "local p=pop(); __up[a].v = p" }
    variants.POP = { "pop()", "local _=pop()" }
    if (tonumber(options.string_cache) or 64) <= 0 then
        local str_transient = (options.bind_strings and not native_strings or options.stateful_decode and not native_strings)
            and ((options.stateful_decode and not native_strings)
                and ((options.bind_strings and not native_strings) and superops.sd.make_str_body(true, true, false) or superops.sd.make_str_body(false, true, false))
                or superops.bind.str_body_transient)
            or native_strings and STR_BODY_NATIVE_TRANSIENT or STR_BODY_TRANSIENT
        variants.STR = { str_transient, str_transient }
    end
    local function handler_body(name)
        local list = variants[name]
        if list then return list[rand(#list)] end
        return handlers[name]
    end

    -- Decoy instructions: their bodies are copies of random real handlers, so a
    -- recovered dispatch chain cannot separate live instructions from dead ones.
    -- No instruction stream ever encodes a decoy id, but the numbering, the
    -- per-proto shift and the slot table all include them.
    -- Every slot is another compare in the dispatch chain, which is walked on
    -- every instruction, so superinstructions replace decoy slots instead of
    -- adding to the chain: the decoding cost per instruction stays where it was.
    local base_count = 0
    for _ in pairs(handlers) do base_count = base_count + 1 end
    local extra = #names - base_count
    local dead_count = math.max(3, math.floor(base_count * 0.22) - extra)
    local slots = {}
    for i, name in ipairs(names) do slots[i] = { id = i, body = handler_body(name) } end
    for i = 1, dead_count do
        slots[#slots + 1] = { id = #names + i, body = handler_body(names[rand(#names)]) }
    end
    local nops = #slots

    -- Virtualised strings: one masked pool and per-string descriptors, so the
    -- literals never sit in the constant table and are rebuilt by the STR
    -- handler. Ids are randomised inside a space that also holds decoys, so a
    -- dumped descriptor table cannot be read as "id -> string" for real ids.
    -- Superinstructions run before the pool (they carry string keys that have
    -- to live there too) but after nothing that draws from the RNG, so the
    -- random stream, and therefore every other build artefact, is unchanged.
    local fused_protos = {}
    for pi, original in ipairs(program.protos) do
        -- The regions are found on the primitive stream and frozen, so fusion
        -- cannot fold `x*y` into one instruction and take the arithmetic out of
        -- the run the C dispatcher can execute. find() runs again afterwards on
        -- the fused stream: what it returns then is what gets a NUM in front of
        -- it, so a region that fusion made unreachable is simply not used.
        -- (The fusion catalogue is build-global; tiered protos take the same
        -- catalogue. --no-superops empties it for the whole build, secure
        -- tier included.)
        local frozen
        if num_enabled then
            local pre = numeric.find(original.code)
            if #pre > 0 then
                frozen = {}
                for _, region in ipairs(pre) do
                    for pc = region.first, region.last do frozen[pc] = true end
                end
            end
        end
        -- For a --pdb build the line array handed to the fusion is a shadow of
        -- pc ids instead of lines: `fuse` keeps `lines[unit.first]` for every
        -- instruction it emits, so what comes back is the source pc of each
        -- fused slot -- the inverse of the fusion, taken without a second call
        -- (a second call would draw from the build's RNG and move every other
        -- byte). No fusion decision reads the line values, so the units, the
        -- carries and the RNG stream are the ones the build would have had.
        local shadow
        if program.__pdb and original.lines then
            shadow = {}
            for pc = 1, #original.code do shadow[pc] = pc end
        end
        local code, lines = superops.fuse(original.code, shadow or original.lines, {
            rules = fuse.rules, rng = rand,
            carry_pct = fuse.carry_pct, hoist = fuse.hoist,
            frozen = frozen,
        })
        local origin
        if shadow then
            local ids = lines
            origin, lines = {}, {}
            for at = 1, #code do
                local from = ids[at] or 0
                origin[at] = from
                lines[at] = original.lines[from] or 0
            end
        end
        fused_protos[pi] = { code = code, lines = original.lines and lines or nil, origin = origin }
    end

    local vpool, vdesc, vid_of = "", {}, {}
    if strings_vm then
        -- A descriptor packs the length in 13 bits, the offset above it and
        -- the mask byte below (bit positions per-build -- see the __DSS/__DLN/
        -- __DOFF substitutions), so a string of 8192 bytes or more cannot be
        -- described: it used to be truncated into the offset field, which surfaced
        -- as a wrong value at 8192..~16k and "bad payload" beyond that. Long
        -- literals stay in the constant table instead, masked like every other
        -- constant table instead, masked like every other constant -- the pool
        -- is an optimisation for the short ones, not a requirement.
        local POOL_MAX = 8191
        local texts, seen = {}, {}
        for _, proto in ipairs(fused_protos) do
            for _, ins in ipairs(proto.code) do
                if ins[1] == "CONST" and type(ins[2]) == "string" and #ins[2] <= POOL_MAX
                    and not seen[ins[2]] then
                    seen[ins[2]] = true
                    texts[#texts + 1] = ins[2]
                end
                local keys = superops.KEY_POS[ins[1]]
                if keys then
                    for _, j in ipairs(keys) do
                        local v = ins[j]
                        if type(v) == "string" and #v <= POOL_MAX and not seen[v] then
                            seen[v] = true
                            texts[#texts + 1] = v
                        end
                    end
                end
            end
        end
        local decoys = math.max(4, math.floor(#texts * 0.15))
        local space = #texts + decoys + 8
        local used_id = {}
        local function take_id()
            local id
            repeat id = rand(space) until not used_id[id]
            used_id[id] = true
            return id
        end
        local parts = {}
        local offset = 0
        for _, text in ipairs(texts) do
            local id = take_id()
            vid_of[text] = id
            local sel = rand(255) - 1
            local length = #text
            local masked = {}
            for j = 1, length do
                offset = offset + 1
                masked[j] = string.char((text:byte(j) + sel + (offset * 11) % 256) % 256)
            end
            parts[#parts + 1] = table.concat(masked)
            vdesc[#vdesc + 1] = { id, (offset - length) * 2 ^ layout.off + length * 2 ^ layout.ln + sel * 2 ^ layout.sel }
            -- A few random bytes between strings: the pool has no readable
            -- boundaries even if the masks were known.
            local gap = rand(4) - 1
            for _ = 1, gap do
                offset = offset + 1
                parts[#parts + 1] = string.char(rand(255))
            end
        end
        for _ = 1, decoys do
            local tail = math.max(1, math.min(offset, rand(64)))
            local start = offset > tail and rand(offset - tail) or 0
            vdesc[#vdesc + 1] = { take_id(),
                start * 2 ^ layout.off + tail * 2 ^ layout.ln + (rand(255) - 1) * 2 ^ layout.sel }
        end
        vpool = table.concat(parts)
    end

    local prototypes={}
    local raw_code_of={}
    -- Cross-key chain. Prototype i is encrypted under a key derived from the
    -- *plaintext* of prototype i-1, and the runtime can only move forward: to
    -- decode id N it must have decoded 1..N-1 first. A dump of one prototype's
    -- ciphertext is therefore useless on its own, and decryption has to walk
    -- the whole program in order instead of jumping to the code that matters.
    -- `chain_base` is drawn unconditionally, so turning the chain off does not
    -- shift the random stream and builds stay comparable.
    local proto_chain = options.proto_chain and true or false
    local chain_base = rand(2147483646)
    if chain_base == 0 then chain_base = 1 end
    local chain_key = chain_base
    local function chain_seal(records, count)
        local text = {}
        for token = 1, count do text[token] = records[token] end
        local digest = payload_digest(table.concat(text), chain_key)
        for token = 1, count do
            records[token] = xor_stream(records[token], (chain_key + token * 2654435761) % 2147483647)
        end
        chain_key = (chain_key * 31 + digest) % 2147483647
        if chain_key == 0 then chain_key = 1 end
    end

    -- Numeric regions: NUM instruction before each C-runnable run; the run's own
    -- instructions stay as fallback. --native-num-hide removes the fallback only
    -- for proven regions (numeric.mark_exact); failure then means wrong module.
    local num_regions = {}
    local num_hidden = 0
    if num_enabled then
        -- What the callers prove about the parameters (numeric.boundary): a
        -- parameter that every call passes a number for is a number at the top
        -- of the function, which is what lets a region reading it be hidden
        -- (see --native-num-hide below).
        local boundary = nil
        if num_hide then
            local protos = {}
            for pi = 1, #fused_protos do
                local proto = program.protos[pi]
                protos[pi] = {
                    code = fused_protos[pi].code,
                    params = proto.params,
                    upvalues = proto.upvalues,
                }
            end
            -- The answer only ever adds hiding, so a proof that cannot run is a
            -- proof that proves nothing: the build stays as it was.
            numeric.use_effects(superops.STACK)
            local ok, proof = pcall(numeric.boundary, protos)
            boundary = ok and proof or nil
        end
        local function insert_regions(fused, proven)
            local found = numeric.find(fused.code)
            local n = #fused.code
            local insert = {}
            for _, region in ipairs(found) do insert[region.first] = region end
            -- A hidden run collapses to its NUM, so nothing may jump into the
            -- middle of it: the jump would land on an instruction that is no
            -- longer there.
            local hidden = {}
            if num_hide then
                local target = {}
                for pc = 1, n do
                    local pos = superops.JUMP_POS[fused.code[pc][1]]
                    local to = pos and fused.code[pc][pos]
                    if type(to) == "number" then
                        target[to] = target[to] or {}
                        local list = target[to]
                        list[#list + 1] = pc
                    end
                end
                numeric.mark_exact(fused.code, found, proven)
                for _, region in ipairs(found) do
                    if region.exact then
                        -- Branches inside the run go away with it; a branch
                        -- from outside into its middle would land on an
                        -- instruction that is no longer there.
                        local clean = true
                        for pc = region.first + 1, region.last do
                            for _, source in ipairs(target[pc] or {}) do
                                if source < region.first or source > region.last then
                                    clean = false break
                                end
                            end
                            if not clean then break end
                        end
                        if clean then
                            region.hidden = true
                            for pc = region.first, region.last do hidden[pc] = region end
                        end
                    end
                end
            end
            local newpc, at = {}, 1
            for pc = 1, n do
                if insert[pc] then newpc[pc] = at; at = at + 1 end
                if not hidden[pc] then
                    if not insert[pc] then newpc[pc] = at end
                    at = at + 1
                end
            end
            newpc[n + 1] = at
            local code, lines, origins = {}, {}, fused.origin and {}
            for pc = 1, n do
                local region = insert[pc]
                if region then
                    region.id = #num_regions + 1
                    num_regions[region.id] = region
                    if region.hidden then num_hidden = num_hidden + 1 end
                    code[#code + 1] = { "NUM", region.id, newpc[region.last + 1] }
                    lines[#lines + 1] = fused.lines and fused.lines[pc] or 0
                    if origins then origins[#code] = fused.origin[pc] end
                end
                if not hidden[pc] then
                    local ins = fused.code[pc]
                    local copy = {}
                    for j = 1, #ins do copy[j] = ins[j] end
                    local jump = superops.JUMP_POS[ins[1]]
                    if jump and type(copy[jump]) == "number" then
                        local mapped = newpc[copy[jump]]
                        if not mapped then error("luavm: invalid branch target " .. tostring(copy[jump])) end
                        copy[jump] = mapped
                    end
                    code[#code + 1] = copy
                    lines[#lines + 1] = fused.lines and fused.lines[pc] or 0
                    if origins then origins[#code] = fused.origin[pc] end
                end
            end
            return { code = code, lines = lines, origin = origins }
        end
        for pi = 1, #program.protos do
            fused_protos[pi] = insert_regions(fused_protos[pi], boundary and boundary[pi])
        end
    end

    -- The region table, in the two forms the build needs: a plain structure for
    -- the C header (written by the caller, which owns the secret) and a Lua
    -- literal for the artifact. The literal carries only slot numbers -- which
    -- locals a region touches -- so it tells a reader nothing the payload does
    -- not already say.
    local num_table, num_literal, num_digest, num_masked, num_inc = nil, "{}", nil, nil, nil
    if num_enabled then
        local CODES = {
            GETL = 1, SETL = 2, CONST = 3, NEG = 4,
            ADD = 5, SUB = 6, MUL = 7, DIV = 8,
            EQ = 9, NE = 10, LT = 11, GT = 12, LE = 13, GE = 14,
            DUP = 15, SWAP = 16, POP = 17, REFL = 18, ASSIGN = 19,
            JMP = 20, JMPF = 21, FORINIT = 22, FORTEST = 23, FORINC = 24,
            GETU = 25, SETU = 26, REFU = 27, MOD = 28,
        }
        local function encode_region(region)
            -- `const_index` above is the emitter's own table of constants; this
            -- one is the region's, so it gets a name of its own.
            local consts, const_at, ops = {}, {}, {}
            -- The id an operand names depends on the instruction (the same index
            -- is a local for GETL and an upvalue for GETU), so the encoder maps
            -- the operand and then the position, never the operand alone.
            local function slot_index(index, kind)
                local slot = (index - 1) * 2 + (kind or 0)
                local at = region.slot_index[slot]
                if not at then
                    error("luavm: a numeric region uses an unmapped slot " .. tostring(slot), 3)
                end
                return at
            end
            for _, ins in ipairs(region.ops) do
                local op = ins[1]
                local code = CODES[op]
                if not code then error("luavm: unknown numeric op " .. tostring(op)) end
                local out = { code }
                if op == "CONST" then
                    local key = tostring(ins[2])
                    local k = const_at[key]
                    if not k then
                        k = #consts + 1
                        consts[k] = ins[2]
                        const_at[key] = k
                    end
                    out[2] = k - 1
                elseif op == "GETL" or op == "SETL" or op == "REFL" then
                    out[2] = slot_index(ins[2])
                elseif op == "GETU" or op == "SETU" or op == "REFU" then
                    out[2] = slot_index(ins[2], 1)
                elseif op == "ASSIGN" then
                    out[2], out[3] = ins[2], ins[3]
                elseif op == "JMP" or op == "JMPF" then
                    local target = region.order[ins[2]]
                    out[2] = target and (target - 1) or #region.ops
                elseif op == "FORINIT" or op == "FORTEST" then
                    out[2], out[3], out[4] = slot_index(ins[2]), slot_index(ins[3]), slot_index(ins[4])
                    if op == "FORTEST" then
                        local target = region.order[ins[5]]
                        out[5] = target and (target - 1) or #region.ops
                    end
                elseif op == "FORINC" then
                    out[2], out[3] = slot_index(ins[2]), slot_index(ins[3])
                end
                ops[#ops + 1] = out
            end
            return {
                ops = ops, consts = consts, len = #ops, depth = region.depth,
                slots = region.slots, entry = region.entry, slot_index = region.slot_index,
                -- Carried through, not recomputed: the literal below is built
                -- from these tables, and a hidden region that loses the flag is
                -- a region the artifact silently skips.
                hidden = region.hidden,
            }
        end
        num_table = {}
        for id, region in ipairs(num_regions) do
            num_table[id] = encode_region(region)
        end
        local parts = {}
        for id, region in ipairs(num_table) do
            local slots, entry = {}, {}
            for i, slot in ipairs(region.slots) do slots[i] = slot end
            for i, slot in ipairs(region.entry) do entry[i] = region.slot_index[slot] + 1 end
            -- The fourth field says the instructions are not in the payload:
            -- the artifact may not fall back, so a region that cannot run is an
            -- error rather than a slower answer.
            parts[id] = "{" .. region.len .. ",{" .. table.concat(slots, ",") .. "},{" ..
                table.concat(entry, ",") .. "}" .. (region.hidden and ",1" or "") .. "}"
        end
        num_literal = "{" .. table.concat(parts, ",") .. "}"
        -- The digest is what the artifact asks the module for at start-up: the
        -- regions of another build would run someone else's arithmetic against
        -- these locals, and that is silent, so it is checked rather than hoped
        -- for.
        local h = 5381
        local function mix(value)
            h = (h * 31 + (math.floor(value) % 2147483647)) % 2147483647
        end
        for _, region in ipairs(num_table) do
            mix(region.len)
            mix(#region.slots)
            mix(#region.entry)
            for _, slot in ipairs(region.slots) do mix(slot) end
            for _, index in ipairs(region.entry) do mix(region.slot_index[index]) end
            for _, op in ipairs(region.ops) do
                for j = 1, #op do mix(op[j]) end
            end
            for _, value in ipairs(region.consts) do
                local whole, frac = math.modf(value)
                mix(whole)
                mix(frac * 4294967296)
            end
        end
        num_digest = h
        -- The op table is masked with a stream seeded from the module secret
        -- (--native-num gives the builder kdf(secret, salt)), so the numbers are
        -- not sitting in .rodata for a hexdump. ox_num_decode() in native/ox.c
        -- runs the same stream, one word per step; a disagreement shows up as a
        -- digest mismatch in the builder, not as wrong arithmetic at run time.
        local ok, bit = pcall(require, "bit")
        local okf, ffi_mod = pcall(require, "ffi")
        if not ok or not okf then
            error("native_num needs the bit and ffi libraries (LuaJIT): the region table is masked", 3)
        end
        -- Reading a double's bits, and writing them back, without a helper that
        -- would be a signature of its own.
        local bd = ffi_mod.new("union { double d; uint64_t u; }")
        local function step32(x)
            x = bit.bxor(x, bit.lshift(x, 13))
            x = bit.bxor(x, bit.rshift(x, 17))
            x = bit.bxor(x, bit.lshift(x, 5))
            if x == 0 then x = 0x9E3779B9 end
            return x
        end
        local state = step32(bit.bxor(options.native.num_key, 0x4E554D31))
        local function mask(word)
            local out = bit.bxor(word, state)
            state = step32(state)
            return out % 4294967296
        end
        num_masked = { ops = {}, consts = {}, op_words = 0, count = #num_table }
        -- Order matters: the module decodes every op word first and then every
        -- constant, so the keystream has to be consumed in that order too.
        for _, region in ipairs(num_table) do
            for _, op in ipairs(region.ops) do
                for j = 1, 5 do
                    num_masked.op_words = num_masked.op_words + 1
                    num_masked.ops[num_masked.op_words] = mask(op[j] or 0)
                end
            end
        end
        for _, region in ipairs(num_table) do
            for _, value in ipairs(region.consts) do
                -- The double's *bit pattern*, masked a 32-bit half at a time: the
                -- C side rebuilds the double from the two halves. Arithmetic on
                -- the value would lose everything above the mantissa's low bits
                -- (a constant 1.0 has the bits of 1, not of 1.0).
                bd.d = value
                local bits = bd.u
                local lo = tonumber(bits % 4294967296ULL)
                local hi = tonumber((bits - bits % 4294967296ULL) / 4294967296ULL)
                num_masked.consts[#num_masked.consts + 1] = mask(lo)
                num_masked.consts[#num_masked.consts + 1] = mask(hi)
            end
        end
    end
    if num_masked then
        local header = {
            count = #num_table,
            digest = num_digest,
            salt_bytes = {},
            off = {}, len = {}, c_off = {}, c_len = {},
            s_off = {}, s_len = {}, e_off = {}, e_len = {}, depth = {},
            slots = {}, entry = {}, slot_count = 0, entry_count = 0,
            ops = num_masked.ops, op_words = num_masked.op_words,
            consts = num_masked.consts, const_count = math.floor(#num_masked.consts / 2),
        }
        for i = 1, 16 do header.salt_bytes[i] = options.native.num_salt:byte(i) end
        local op_at, const_at = 0, 0
        for id, region in ipairs(num_table) do
            header.off[id], header.len[id] = op_at, region.len
            op_at = op_at + region.len
            header.c_off[id], header.c_len[id] = const_at, #region.consts
            const_at = const_at + #region.consts
            header.s_off[id], header.s_len[id] = header.slot_count, #region.slots
            for _, slot in ipairs(region.slots) do
                header.slot_count = header.slot_count + 1
                header.slots[header.slot_count] = slot
            end
            header.e_off[id], header.e_len[id] = header.entry_count, #region.entry
            for _, slot in ipairs(region.entry) do
                header.entry_count = header.entry_count + 1
                header.entry[header.entry_count] = region.slot_index[slot]
            end
            header.depth[id] = region.depth
        end
        num_inc = render_num_inc(header)
    end

    for pi,original_proto in ipairs(program.protos) do
        local proto = shuffled_proto(original_proto, fused_protos[pi], pi)
        if fuse.secure then
            local recode, relines, inserted, rorigin = place_meta(proto.code, proto.lines, rand, nops, fuse.meta.fused_op, fuse.meta.stats.density, proto.origin)
            if recode then
                proto.code, proto.lines, proto.origin = recode, relines, rorigin
                fuse.meta.stats.inserted = fuse.meta.stats.inserted + inserted
                fuse.meta.stats.victims[#fuse.meta.stats.victims + 1] = { proto = pi, count = inserted }
            end
        end
        local count = #proto.code
    -- CFF: instruction slots permuted per proto (31-bit seed reproduces it via the
    -- same LCG in builder and runtime; entry token stays 1). No stored next-table.
        local perm_seed = rand(2147483646)
        local perm = {}
        for i = 1, count do perm[i] = i end
        local state = perm_seed
        for i = count, 3, -1 do
            state = (state * 48271) % 2147483647
            -- Slot 1 is never moved: it holds the entry instruction, and the
            -- dispatch loop starts at token 1. The old code drew rand(i-1)+1,
            -- which lands in [2, i] for the same reason.
            local j = state % (i - 1) + 2
            perm[i], perm[j] = perm[j], perm[i]
        end
        local function token_of(target)
            if target == count + 1 then return 0 end
            local mapped = perm[target]
            if not mapped then error("luavm: invalid branch target " .. tostring(target)) end
            return mapped
        end
        -- Opcode ids are shifted per proto: the same byte means different
        -- instructions in different protos, so one proto's stream does not
        -- yield a global opcode map.
        local delta = rand(nops) - 1
        -- Position-dependent rotation. delta alone is one table for the whole
        -- prototype, so a devirtualizer that recovers the id seen at slot pc
        -- decodes every other slot too. With the extra (pc*pk) term every
        -- position has its own offset, and pk itself comes from delta and the
        -- prototype id, so it is not stored anywhere either.
        local pk = (delta * 7 + pi * 13) % nops
        local records, stored_lines = {}, {}
        if fuse.secure then fuse.mixrefs[pi] = {}; fuse.mixvrefs[pi] = {} end
        local function source_line(pc)
            if line_mode == "none" then return 0 end
            if line_mode == "exact" then return (proto.lines and proto.lines[pc]) or 0 end
            local defined = proto.linedefined or 0
            if defined <= 0 then defined = 1 end -- the main chunk is "defined" at line 0
            return defined
        end
        for pc,ins in ipairs(proto.code) do
            local op=ins[1]; local args={}
            local const_vid = (strings_vm and op == "CONST" and type(ins[2]) == "string")
                and vid_of[ins[2]] or nil
            if const_vid then
                -- The literal is not a constant any more: the instruction names
                -- a pool descriptor and the handler rebuilds the bytes.
                op = "STR"
                args[1] = const_vid
                if fuse.secure then fuse.mixvrefs[pi][#fuse.mixvrefs[pi] + 1] = const_vid end
            end
            -- Fused key operands travel like a CONST operand: a pool descriptor
            -- when strings are virtualised, a plain constant index otherwise.
            local keys = key_at[op]
            local names = name_at[op]
            local jump = superops.JUMP_POS[op]
            for j=2,#ins do
                if op == "STR" then break end
                local v=ins[j]
                if names and names[j] then
                    v=intern(v)
                    if fuse.secure then fuse.mixrefs[pi][#fuse.mixrefs[pi] + 1] = v end
                elseif keys and keys[j] then
                    if superops.POOLED[op] then
                        v=vid_of[v]
                        if v==nil then error("luavm: "..ins[1].." key is missing from the pool",0) end
                        if fuse.secure then fuse.mixvrefs[pi][#fuse.mixvrefs[pi] + 1] = v end
                    else
                        v=intern(v)
                        if fuse.secure then fuse.mixrefs[pi][#fuse.mixrefs[pi] + 1] = v end
                    end
                elseif (op=="CONST" and j==2) or ((op=="GETG" or op=="SETG" or op=="REFG") and j==2) then
                    v=intern(v)
                    if fuse.secure then fuse.mixrefs[pi][#fuse.mixrefs[pi] + 1] = v end
                elseif jump == j or (op == "NUM" and j == 3) then
                    -- NUM's first operand is a region id and stays a plain
                    -- number; only its exit is an address that becomes a token.
                    v=token_of(v)
                end
                args[#args+1]=v
            end
            -- The rotation is keyed by the token the record lands on (the
            -- decoder only knows the token), not by the execution index.
            local token=perm[pc]
            local stored=opid[op]-delta-((token*pk)%nops); stored=(stored-1)%nops+1
            -- A covered instruction is stored pre-transformed; the meta record
            -- that immediately precedes it carries the inverse. The rotation is
            -- applied first, then the meta displacement, matching the decode
            -- order (meta subtract, then rotation removal).
            local m = ins.meta
            if m then stored = (stored - 1 + m.ops) % nops + 1 end
            local record=(layout.hdr == 1)
                and {string.char((#args+arg_bias)%256, stored)}
                or {string.char(stored,(#args+arg_bias)%256)}
            for ai,v in ipairs(args) do
                -- A leftover literal here means some operand kind was not
                -- translated for this opcode; say which one instead of a bare
                -- "unexpected operand" from the encoder.
                local kind=type(v)
                if kind~="number" and kind~="table" then
                    error("luavm: "..ins[1].." operand "..ai.." is a "..kind, 0)
                end
                -- The meta operand displacement: the first operand of a covered
                -- instruction is stored `opa` above its value; the covered
                -- record's predicate guarantees it is a number in range.
                if m and ai == 1 and kind == "number" then v = v + m.opa end
                encode_operand(record,v)
            end
            records[token]=table.concat(record)
            stored_lines[token]=source_line(pc)
        end
        -- Junk tail: plausible-looking bytes glued behind a random record. The
        -- decoder reads exactly as many operands as the arity says, so the tail
        -- is never interpreted; a disassembler walking records runs into it.
        local tail = math.floor(rand(12))
        if tail > 0 then
            local victim = rand(count)
            local extra = {}
            for _ = 1, tail do
                extra[#extra + 1] = (layout.hdr == 1)
                    and string.char((1 + rand(2) + arg_bias) % 256, 1 + rand(nops))
                    or string.char(1 + rand(nops), (1 + rand(2) + arg_bias) % 256)
                for _ = 1, rand(2) do extra[#extra + 1] = string.char(rand(255)) end
            end
            records[victim] = records[victim] .. table.concat(extra)
        end
        -- The plaintext records are kept before the chain seals them: a decoy is
        -- a copy of them, and copying the *sealed* bytes meant sealing them a
        -- second time under the decoy's own chain step. Decoys then decrypted to
        -- garbage -- invisible while nothing ever decoded a decoy (measured in
        -- round 12: in chain builds the decoys were not code at all).
        raw_code_of[pi] = {}
        for token = 1, count do raw_code_of[pi][token] = records[token] end
        if proto_chain then chain_seal(records, count) end
        local up={}; for i,d in ipairs(proto.upvalues) do up[i]={d.kind=="local" and 1 or 2,d.index,debug_symbols and d.name or "(stripped)"} end
        -- §6 step 2: the names are read here, before the artifact's copy is
        -- stripped, so the map keeps what the shipped file no longer says. The
        -- artifact is untouched: `pdb_entry` reads `proto.*`, and the strip
        -- below only rewrites the copy that travels into the payload.
        if program.__pdb then
            program.__pdb.protos[pi] =
                program.__pdb.entry(proto, original_proto, perm, count, line_mode)
        end
        local local_names=proto.local_names or {}
        if not debug_symbols then
            local_names={}
            for i=1,(proto.slots or 0) do local_names[i]="(stripped)" end
        end
        if fuse.secure then
            fuse.last_mix = superops.lazy.mix_fold(constants, fuse.mixrefs[pi] or {}, fuse.mixvrefs[pi] or {}, vdesc)
        end
        local encoded = {}
        for token = 1, count do encoded[token] = encode_record(records[token], pi, token, fuse.secure and fuse.last_mix or nil) end
        -- "proto" reports the enclosing function's line, and the main chunk is
        -- "defined" at line 0, which would read as "unknown": clamp it to 1 the
        -- way the old per-instruction array did.
        local stored_linedefined = line_mode == "none" and 0 or math.max(proto.linedefined or 0, 1)
        prototypes[pi]={code=encoded,mix=fuse.secure and fuse.last_mix or nil,id=pi,lines=stored_lines,next_seed=perm_seed,delta=delta,up=up,params=proto.params,local_names=local_names,linedefined=stored_linedefined,lastlinedefined=proto.lastlinedefined or 0,vararg=proto.vararg and true or false,varslot=proto.vararg_slot or 0,slots=proto.slots or 0,name=source_name}
    end

    -- Decoy prototypes: real-looking functions nobody calls. They carry a
    -- copy of a real prototype's instructions re-encoded for their own id (so
    -- they decode cleanly in a disassembler), plausible frames and the same
    -- chunk name. A reader has to prove they are unreachable instead of just
    -- counting prototypes.
    local junk_protos = options.junk_protos
    if junk_protos == nil then
        junk_protos = math.min(16, math.max(3, math.floor(#prototypes * 0.06)))
    end
    junk_protos = tonumber(junk_protos) or 0
    local real_protos = #prototypes
    -- Copy the cheapest prototypes: a decoy has to look real, not to double the
    -- artifact. Sorting by size keeps the cost at a couple of percent.
    local by_size = {}
    for i = 1, real_protos do by_size[i] = i end
    table.sort(by_size, function(a, b) return #prototypes[a].code < #prototypes[b].code end)
    local cheap = math.max(1, math.floor(real_protos / 2))
    for k = 1, junk_protos do
        local from = prototypes[by_size[rand(cheap)]]
        local id = #prototypes + 1
        local raw = raw_code_of[from.id]
        local code = {}
        if raw then
            -- The stored opcode is rotated by a term that includes the prototype
            -- id ((pc*pk)%nops, pk = delta*7 + id*13), so a plain copy decodes to
            -- a different instruction set under the decoy's own id: measured in
            -- round 12, a decoy of `while true do end` came out as a `for` loop.
            -- The first byte is un-rotated with the source's id and re-rotated
            -- with the decoy's, which is what "a copy of the real code" means.
            local fdelta = from.delta or 0
            local fpk = (fdelta * 7 + from.id * 13) % nops
            local npk = (fdelta * 7 + id * 13) % nops
            local op_pos = layout.hdr == 1 and 2 or 1
            for token = 1, #raw do
                local rec = raw[token]
                local opid = (rec:byte(op_pos) - 1 + fdelta + (token * fpk) % nops) % nops + 1
                local stored = (opid - fdelta - ((token * npk) % nops) - 1) % nops + 1
                code[token] = (op_pos == 1)
                    and string.char(stored, rec:byte(2)) .. rec:sub(3)
                    or string.char(rec:byte(1), stored) .. rec:sub(3)
            end
            -- Decoys sit between real ids, and the runtime walks ids in order,
            -- so a decoy has to decrypt like a real prototype.
            if proto_chain then chain_seal(code, #code) end
            for token = 1, #code do code[token] = encode_record(code[token], id, token, from.mix) end
        else
            code = from.code
        end
        prototypes[id] = {
            code = code,
            mix = from.mix,
            id = id,
            lines = from.lines,
            next_seed = from.next_seed,
            delta = from.delta,
            up = from.up,
            params = from.params,
            local_names = from.local_names,
            linedefined = from.linedefined,
            lastlinedefined = from.lastlinedefined,
            vararg = from.vararg,
            varslot = from.varslot,
            slots = from.slots,
            name = source_name,
        }
    end

    -- --live-decoys: decoy protos are decoded+executed once (sandbox env, instruction
    -- cap) so a trace cannot separate living from dead by "never ran".
    local live_decoys = options.live_decoys and junk_protos > 0 and real_protos > 0
    local decoy_ids = {}
    if live_decoys then
        for id = real_protos + 1, #prototypes do decoy_ids[#decoy_ids + 1] = id end
    end
    -- Drawn per build: the cap only has to beat "a copied loop never ends", it is
    -- not a step budget anyone can lean on.
    local decoy_cap = 600 + rand(1000)

    -- A fixed "__LUAVM_ERROR__" marker (and a generator banner naming the tool)
    -- would be an obvious fingerprint in every release. Randomize the error
    -- prefix per build and emit no banner.
    local alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    local prefix_chars = { "!" }
    for i = 1, 12 do
        local at = rand(#alphabet)
        prefix_chars[#prefix_chars + 1] = alphabet:sub(at, at)
    end
    local error_prefix = table.concat(prefix_chars) .. ":"

    local function alias_opcode_names(source)
        return (source:gsub("(['\"])([A-Z][A-Z0-9_]*)%1", function(quote_char, word)
            local alias = op_alias[word]
            if alias then return quote_char .. alias .. quote_char end
        end))
    end
    local compiler_src=embedded_compiler_source
    if dynamic_compiler and not compiler_src then error("cannot locate tools/luavm/compiler.lua for standalone dynamic compilation") end
    if dynamic_compiler and compiler_src then
        -- "luavm:" would identify the tool in runtime compile errors.
        compiler_src = compiler_src:gsub("luavm:", error_prefix)
        compiler_src = alias_opcode_names(compiler_src)
    end
    if dynamic_compiler and compiler_src and options.rename_runtime ~= false then
        -- The embedded compiler is readable tooling source and an exact match
        -- for the project's public file: an analyst could identify the VM and
        -- its encoding immediately. Rename its locals before embedding, but
        -- only after proving that the hardened copy still loads and compiles.
        local ok, hardened = pcall(require("tools.luavm.polish").rename_runtime, compiler_src, name_seed + 101)
        if ok and hardened ~= compiler_src then
            local chunk = loadstring(hardened, "@compiler")
            if chunk then
                local loaded, module = pcall(chunk)
                if loaded and type(module) == "table" and type(module.compile) == "function"
                    and pcall(module.compile, "return 1") then
                    compiler_src = hardened
                end
            end
        end
    end
    -- In "proto" and "none" mode every instruction of a prototype carries the
    -- same line, so updating it per instruction is wasted work on the hottest
    -- path in the interpreter: set it once when the frame is entered.
    -- The footer needs the pc the error happened at, and the frame only
    -- carries it when something writes it. "proto" stores the definition line
    -- for every pc (source_line), so tracking the pc here does not move the
    -- reported line: the message keeps the prefix it has today, and only the
    -- footer gains the position.
    local emitted_line_tracking = line_mode == "exact"
        and "  __frame.pc=pc; __frame.line=__proto.__F_lines[pc] or __proto.__F_linedefined or 0"
        or (options.pdb_footer and "  __frame.pc=pc" or nil)

    local max_steps=tonumber(options.max_steps) or 0
    if max_steps<0 then error("max_steps must be non-negative") end

    local embedded_name = "@"
    for i = 1, 11 do
        local at = rand(#alphabet)
        embedded_name = embedded_name .. alphabet:sub(at, at)
    end
    local append_chunk_name = "@"
    for i = 1, 9 do
        local at = rand(#alphabet)
        append_chunk_name = append_chunk_name .. alphabet:sub(at, at)
    end

    local runtime_chunk_name = "@"
    for i = 1, 10 do
        local at = rand(#alphabet)
        runtime_chunk_name = runtime_chunk_name .. alphabet:sub(at, at)
    end

    -- Key stream for the payload and the runtime blob. The old form was
    -- (byte + key + (i*17)%256) % 256, which reduces to key%256: an 8-bit key,
    -- so anyone could try 256 values and open a payload without the module,
    -- the licence or the host binding. Every byte now comes from a xorshift32
    -- stream seeded with the whole key, the same primitive the per-prototype
    -- records use, and the C mirror in unpack_core() has to stay identical.
    local function xor_bytes(s,key)
        local bxor,lshift,rshift=bit.bxor,bit.lshift,bit.rshift
        local out={}
        local x=key%4294967296
        if x==0 then x=1 end
        for i=1,#s do
            x=bxor(x,lshift(x,13))
            x=bxor(x,rshift(x,17))
            x=bxor(x,lshift(x,5))
            out[i]=string.char(bxor(s:byte(i),x%256))
        end
        return table.concat(out)
    end
    -- The program payload is split into chained frames: frame i is scrambled
    -- with a key derived from the plaintext digest of frame i-1, so the payload
    -- cannot be unpacked out of order or halfway, and a partial dump is useless.
    -- A minimum, not a count: the cap below decides how many frames a build
    -- really gets, so a small program is one frame and a large one is many.
    local payload_frames = tonumber(options.payload_frames) or 1
    -- Frames exist so the runtime never holds the whole program as plaintext:
    -- it decodes one frame, parses it, drops it, and asks for the next. Four
    -- frames of a 600 KB payload would still be 150 KB apiece, so the count is
    -- also raised until every frame fits this budget. The cost is real and
    -- measured: each frame carries its own LZSS stream (a window that small
    -- finds fewer matches) and its own base64 tail, and the base64 alphabet is
    -- paid once, not per frame.
    local payload_frame_bytes = tonumber(options.payload_frame_bytes) or 16384
    local function frame_payload(serialized, frame_key, digest_key, frames, alpha_chars, symbol_sep, symbol_gap)
        local n = #serialized
        if frames < 1 then frames = 1 end
        if n < 64 then frames = 1 end
        local size = math.ceil(n / frames)
        if payload_frame_bytes > 0 and size > payload_frame_bytes then
            size = payload_frame_bytes
        end
        -- Frame i is keyed by the plaintext digest of frame i-1, so the frames
        -- still only decode in order (the digest of the previous frame is what
        -- the key is built from), but nothing has to be carried between them.
        local texts, digests, lens = {}, {}, {}
        local prev = 0
        local first = 1
        while first <= n do
            local index = #texts + 1
            local slice = serialized:sub(first, first + size - 1)
            first = first + size
            local key = (frame_key + prev) % 2147483647
            if key == 0 then key = 1 end
            local digest = payload_digest(slice, digest_key + index)
            local body = xor_bytes(pack_blob(slice), key)
            texts[index] = b64_encode(body, alpha_chars, symbol_sep, symbol_gap)
            digests[index] = digest
            -- base64 pads its last group to three bytes, and the LZSS stream has
            -- no trailer to absorb that: the length travels with the frame.
            lens[index] = #body
            prev = digest
        end
        -- Frames are encoded one at a time, so the separator rhythm restarts at
        -- every boundary; without this, the tail of one frame and the head of
        -- the next would join into one long run (a dumper's rule for "base64
        -- text" keys on runs, and so does the signature test).
        for i = 1, #texts - 1 do texts[i] = texts[i] .. symbol_sep end
        return texts, digests, lens
    end
    local compiler_payload, append_payload, opcode_pairs = "", "", {}
    if dynamic_compiler then
        compiler_payload = compiler_src or ""
        append_payload = substitute_fields(alias_opcode_names(
            (options.bind_strings and not native_strings)
                and ((options.dialect == "lua53" or options.dialect == "cfxlua") and superops.bind.append_cfx or superops.bind.append)
                or ((options.dialect == "lua53" or options.dialect == "cfxlua") and APPEND_SOURCE_CFX or APPEND_SOURCE))):gsub("__NOPS", tostring(nops))
        for _, name in ipairs(names) do opcode_pairs[#opcode_pairs+1] = { op_alias[name], opid[name] } end
        for id = #names + 1, nops do opcode_pairs[#opcode_pairs+1] = { alias_name(), id } end
    end
    local alphabet_chars={}
    for i=1,#B64_POOL do alphabet_chars[i]=B64_POOL:sub(i,i) end
    for i=#alphabet_chars,2,-1 do local j=rand(i); alphabet_chars[i],alphabet_chars[j]=alphabet_chars[j],alphabet_chars[i] end
    -- The alphabet literal is 64 symbols in a row: the same rule that keys on
    -- payload text matches it too, so it travels as joined chunks, and the
    -- separator rides along as the 65th character.
    local b64_sep = B64_SEPS[rand(#B64_SEPS)]
    local b64_gap = 8 + rand(5)
    local b64_alphabet = table.concat(alphabet_chars) .. b64_sep
    -- In native builds the module already folds its secret into __rd, so the
    -- constant baked into the runtime must be zero: the file adds nothing.
    -- Per-prototype key schedule (native builds only). Declared here because the
    -- runtime source below bakes in whether prototypes are encrypted.
    -- Self-hash: how often (in VM instructions) the runtime re-dumps its own
    -- dispatch loop and checks one slice of the dump. 0 disables the check.
    local self_hash_steps = tonumber(options.self_hash) or 0
    if self_hash_steps < 0 then self_hash_steps = 0 end
    local self_hash_key = rand(2147483646)
    local step_base = options.native and options.native.step_base
    local code_cache_limit = tonumber(options.code_cache) or 256
    if step_base and code_cache_limit > 0 then
        -- The step schedule answers each prototype id once: the key for an
        -- evicted prototype cannot be requested again without breaking the
        -- chain, so a step-locked build keeps the code it already decoded.
        code_cache_limit = 0
    end
    local string_cache_limit = tonumber(options.string_cache) or 64
    if string_cache_limit < 0 then string_cache_limit = 0 end
    local payload_key_base=(options.native and options.native.key_base) or rand(2147483646)
    local runtime_key_base=(options.native and options.native.key_base) and 0 or payload_key_base
    local payload_digest_key=rand(2147483646)

    -- Dispatch switches on a per-build slot key from a shuffled table, via a balanced
    -- comparison tree over scattered keys (not 1,2,3... which pattern-matchers key on).
    -- Phase 1d, per-build dispatcher family: the build option selects the
    -- dispatcher form the artifact carries. "auto" (what the max preset pins)
    -- draws one value from the same build RNG the rest of the emission uses,
    -- right here, so the pick reproduces from the seed; the forced families
    -- ("tree" is what the balanced preset pins) draw nothing from the stream,
    -- so a forced build emits exactly what the pre-1d builder emitted.
    --   tree  - balanced comparison tree over scattered slot keys
    --   table - handler table indexed by the permuted opcode slot keys;
    --           handlers tail-call the fetch step (the old "ret" family)
    --   chain - flat equality chain in shuffled slot order (measurements)
    for i=nops,2,-1 do local j=rand(i); slots[i],slots[j]=slots[j],slots[i] end
    local dispatch_mode = options.dispatch or "auto"
    if dispatch_mode == "ret" then dispatch_mode = "table" end -- alias
    if dispatch_mode == "auto" then
        dispatch_mode = ({ "tree", "table", "chain" })[rand(3)]
    elseif dispatch_mode ~= "tree" and dispatch_mode ~= "table" and dispatch_mode ~= "chain" then
        dispatch_mode = "tree"
    end
    local slot_key={}
    do
        -- Tree keys are spread over a wide, arbitrary set instead of being the
        -- slot numbers 1..nops: the leaves are emitted in key order, so wide
        -- keys also mean the handler bodies appear in a shuffled order. Nothing
        -- is drawn from the RNG here, so every other part of the artefact
        -- stays identical between the two dispatchers.
        local strides={7,11,13,17,19,23,29,31,37,41}
        local stride=strides[seed%#strides+1]
        local base=seed%97+11
        for i=1,nops do
            if dispatch_mode~="chain" then
                slot_key[i]=(slots[i].id-1)*stride+base
            else
                slot_key[i]=i
            end
        end
    end
    local id_list={}
    for i=1,nops do id_list[i]=tostring(slots[i].id) end
    local key_list={}
    for i=1,nops do key_list[i]=tostring(slot_key[i]) end
    local dispatch
    ret_handlers_source=""
    if dispatch_mode=="table" then
        -- TABLE (threaded-code) dispatch, as in real machine-code VMs: there is
        -- no central comparison tree or chain. Each slot is a handler
        -- function in a table keyed by the same scattered slot keys the tree
        -- uses; the fetch step tail-calls the handler for the decoded slot,
        -- and every handler ends by tail-calling the fetch step again, so
        -- control flows handler -> fetch -> handler with no interpreter loop
        -- frame in between (Lua tail calls reuse the frame, so a long run
        -- does not grow the C stack). The handlers are defined inside
        -- __loop, once per __run rather than once per instruction, and
        -- string.dump(__loop) still covers them, so the self-hash sees a
        -- patched handler exactly as it does in the inline tree. RETURN is
        -- the one body that already ends in a return: it hands the program's
        -- results straight out through the tail-call chain. Nothing is drawn
        -- from the RNG, so the rest of the artefact is unchanged.
        local parts={"local __step\nlocal __handlers={"}
        for i=1,nops do
            local body=slots[i].body
            parts[#parts+1]="["..slot_key[i].."]=function(a,b,c,d,e,f) "..body
                ..(body:find("^%s*return%s") and "" or ";return __step()").." end,"
        end
        parts[#parts+1]="}\n"
        ret_handlers_source=table.concat(parts,"\n")
        dispatch="local __h=__handlers[__sp]; if not __h then __bad(__sp) end; return __h(a,b,c,d,e,f)"
    elseif dispatch_mode=="chain" then
        local lines={}
        for i=1,nops do
            lines[i]=string.format("%s __sp == %d then %s",i==1 and "if" or "elseif",slot_key[i],slots[i].body)
        end
        lines[#lines+1]="else __bad(__sp) end"
        dispatch=table.concat(lines,"\n  ")
    else
        local order={}
        for i=1,nops do order[i]=i end
        table.sort(order,function(x,y) return slot_key[x]<slot_key[y] end)
        local function node(lo,hi,depth)
            local pad=string.rep("  ",depth)
            if lo==hi then
                local i=order[lo]
                return string.format("%sif __sp == %d then %s else __bad(__sp) end",pad,slot_key[i],slots[i].body)
            end
            local mid=math.floor((lo+hi)/2)
            return pad..string.format("if __sp <= %d then",slot_key[order[mid]]).."\n"
                ..node(lo,mid,depth+1).."\n"
                ..pad.."else\n"
                ..node(mid+1,hi,depth+1).."\n"
                ..pad.."end"
        end
        dispatch=node(1,nops,1)
    end
    local id_table="local __ids={"..table.concat(id_list,",").."}\nlocal __keys={"..table.concat(key_list,",").."}\nlocal __nops="..nops.."\nlocal __map={}\nfor i=1,__nops do __map[__ids[i]]=__keys[i] end\n"
    -- Chain machinery is emitted only when it is on: a flat build must not
    -- carry dead code that maps out the schema it no longer uses.
    local chain_state, chain_walk, chain_get, chain_unseal, chain_advance, chain_hook = "", "", "", "", "", ""
    if step_base and not proto_chain then
        -- ox_step() is a state machine: it answers ids in order, each call
        -- carrying the key the previous one returned. The runtime therefore has
        -- to decode prototypes in ascending id order, not in the order they run,
        -- and it does that with the same walk the chain uses.
        chain_state = "local __ck_ready=1; local __NPROTOS=" .. tostring(#prototypes) .. "; "
        chain_walk = "local function __chain_to(id) if id>__NPROTOS then id=__NPROTOS end; while __ck_ready<id do local p=__protos[__ck_ready]; if p and not __code_cache[p] then __decode_core(p) end; __ck_ready=__ck_ready+1 end end "
        chain_hook = "if not proto.__F_dyn then __chain_to(proto.__F_id) end; "
    end
    if proto_chain then
        chain_state = "local __ck={[1]=" .. tostring(chain_base) .. "}; local __ck_ready=1; local __NPROTOS=" .. tostring(#prototypes) .. "; "
        chain_get = "if not proto.__F_dyn then ck=__ck[id]; if not ck then error('damaged payload') end end; "
        chain_unseal = "if ck then one=__xor_stream(one," .. mba_add_big(rand, mba_fold, "ck", "(k*2654435761)") ..
            "); for j=1,#one do h=" .. mba_expr31(rand, mba_fold, "h", "(one:byte(j)+ck)", false) .. " end end; "
        chain_advance = "if ck then __ck[id+1]=" .. mba_expr31(rand, mba_fold, "ck", "h", true) ..
            "; if __ck[id+1]==0 then __ck[id+1]=1 end end; "
        chain_walk = "local function __chain_to(id) if id>__NPROTOS then id=__NPROTOS end; while __ck_ready<id do local p=__protos[__ck_ready]; if p and not __code_cache[p] then __decode_core(p) end; __ck_ready=__ck_ready+1 end end "
        chain_hook = "if not proto.__F_dyn then __chain_to(proto.__F_id) end; "
    end
    -- --anti-reader: hooked env at start, or touching our closures (dump/getupvalue/
    -- getinfo/funcbc), or replacing our wrapper -- each taints via ox_taint() and the
    -- payload never opens ("damaged payload"). Cannot un-take a dump already made.
    local reader_block = "local __ours=setmetatable({},{__mode='k'})\n"
    if options.native and options.native.reader then
        reader_block = reader_block .. table.concat({
            "local __watch={} local __tainted=0 local __rtick,__rver=512,0\n",
            "local function __taint(why) if __tainted~=0 then return end __tainted=1 if __TAINT then __TAINT(why) end end\n",
            -- Called from the wrappers themselves: the run stops where the read
            -- happened, with the error a corrupted payload produces, and the key
            -- stays poisoned for whatever comes next in this process.
            "local function __deny(why) __taint(why) error('damaged payload',0) end\n",
            -- Host poll: watched slots must still hold our wrappers, and a
            -- canary swap on the dump/getupvalue slots must come back clean --
            -- installed by the artifact and removed at once, so a foreign
            -- reader firing on those very lines, or racing the restore, taints.
            "local function __verify() if __tainted~=0 then return end for __i=1,#__watch do local __w=__watch[__i] if __w[1]()~=__w[2] then __taint(9) return end end\n" ..
            " local __dt=string local __dn=" .. name_expression("dump", rand) .. " local __cur=__dt[__dn]\n" ..
            " if type(__cur)=='function' then local __fired=0 __dt[__dn]=function(...) __fired=__fired+1 return __cur(...) end __dt[__dn]=__cur if __fired~=0 or __dt[__dn]~=__cur then __taint(10) return end end\n" ..
            " if __host_debug then local __g=__host_debug.getupvalue if type(__g)=='function' then local __f2=0 __host_debug.getupvalue=function(...) __f2=__f2+1 return __g(...) end __host_debug.getupvalue=__g if __f2~=0 or __host_debug.getupvalue~=__g then __taint(10) return end end end end\n",
            -- Layer 2: the wrappers themselves.
            "local __sd=string[" .. name_expression("dump", rand) .. "]\n",
            "if type(__sd)=='function' then string[" .. name_expression("dump", rand) .. "]=function(f) if __ours[f] then __deny(2) end return __sd(f) end\n",
            " __watch[#__watch+1]={function() return string[" .. name_expression("dump", rand) .. "] end,string[" .. name_expression("dump", rand) .. "]} end\n",
            "if __host_debug then\n",
            " local function __w(name,why) local o=__host_debug[name] if type(o)~='function' then return end\n",
            "  local w=function(x,...) if __ours[x] then __deny(why) end return o(x,...) end\n",
            "  __host_debug[name]=w __watch[#__watch+1]={function() return __host_debug[name] end,w} end\n",
            " __w('getupvalue',3) __w('setupvalue',3) __w('getlocal',3) __w('setlocal',3) __w('getinfo',3)\n",
            -- A debug hook sees every line, call and return of the run: it is a
            -- reader by construction, whatever its stated purpose.
            " local __hs=__host_debug.sethook if type(__hs)=='function' then local w=function() __deny(4) end\n",
            "  __host_debug.sethook=w __watch[#__watch+1]={function() return __host_debug.sethook end,w} end\n",
            "end\n",
            "if type(jit)=='table' and type(jit.util)=='table' then\n",
            " for _,n in ipairs({'funcbc','funcinfo'}) do local o=jit.util[n]\n",
            "  if type(o)=='function' then local w=function(f,...) if __ours[f] then __deny(5) end return o(f,...) end\n",
            "   jit.util[n]=w __watch[#__watch+1]={function() return jit.util[n] end,w} end end\n",
            "end\n",
            -- Layer 3: re-check on every prototype decode. Replacing a wrapper is
            -- how a reader gets it out of the way; unnoticed, this would be the
            -- cheapest bypass of the whole block.
            "if __STEP then local __s0=__STEP __STEP=function(i) __verify() return __s0(i) end __ours[__STEP]=true end\n",
            "if __BEAT then __ours[__BEAT]=true end if __CHUNK then __ours[__CHUNK]=true end\n",
        })
    end

    -- A lease is a deadline. This is the one check that runs on every host
    -- call, so a program that spends its time in os.execute/sleep/io and
    -- decodes nothing still stops when the lease dies. Without a lease the
    -- function is empty, so ordinary builds carry no branch at all.
    local LAPSE_CHECK_SOURCE = table.concat({
        "-- A lease that ran out stops a host call, not only a decode.\n",
        "__lapsecheck=(function() if not __LAPSE then return function() end end\n",
        " return function() if __LAPSE() then error('damaged payload') end end end)()\n",
    })
    local __u_open, __u_close = loop_form("__lp")
    -- The legacy __u reader caps a run of continuation groups at 2^49 (up to
    -- 8 groups, values up to 2^53): the per-build pool descriptor can carry
    -- fields in the upper bits now, so the old 2^31 cap (5 groups, 2^35)
    -- rejected valid payloads. Decoding stays exact -- every value the
    -- builder writes is an exact double.
    -- Operand varints decode the other way round in builds with reversed
    -- group order; the legacy body stays byte-for-byte for builds that draw
    -- it. Chosen once at emit time, in place -- no extra local (the
    -- 200-local ceiling), no runtime branch on the hot path.
    local __loop_open, __loop_close = loop_form("__lp")
    local __load_open, __load_close = loop_form("__lp")
    -- Lazy slices: the interpreter text is cut into a dispatcher slice (the
    -- text below, thunks in place of the cold definitions) plus compatibility
    -- slices compiled and fetched only on first use, so a dump of the loader
    -- closure never yields the whole interpreter (docs/lazy-runtime.md).
    -- Cross-slice values travel positionally: SHARED_NAMES is the order of
    -- the table the dispatcher hands each slice, and a slice returns the
    -- functions it defines in a fixed positional order. No identifier has to
    -- agree across slices, which is what lets each slice be renamed on its
    -- own. Slice 0 is the dispatcher; slice 1 the env/debug compatibility
    -- layer; slice 2 (dynamic compiler builds only) the load shims. Keys
    -- derive per slice in the packing section below.
    local sliced = options.hide_runtime ~= false and options.dialect ~= "luau"
        and options.dialect ~= "lua52" and options.dialect ~= "lua53" and options.dialect ~= "cfxlua"
    local SHARED_NAMES = {
        "__protos", "__vm_functions", "__frame_map", "__global_env",
        "__host_pcall", "__host_error", "__host_getfenv", "__host_setfenv",
        "__host_loadstring", "__host_load", "__host_loadfile", "__host_debug",
        "__getframes", "__make_closure", "__ename", "__dynamic_compiler",
        "__append_program", "__vm_loadstring", "__vm_load", "__vm_loadfile",
    }
    local shared_index = {}
    for i, name in ipairs(SHARED_NAMES) do shared_index[name] = i end
    local function shared_array_text()
        return "{" .. table.concat(SHARED_NAMES, ",") .. "}"
    end
    local function make_slice(decls, needs, pieces, returns)
        local pull_names, pull_refs = {}, {}
        for i = 1, #needs do
            pull_names[#pull_names + 1] = needs[i]
            pull_refs[#pull_refs + 1] = "__S[" .. tostring(shared_index[needs[i]]) .. "]"
        end
        local head = "return function(__S)"
        if #pull_names > 0 then
            head = head .. "local " .. table.concat(pull_names, ",") .. "=" .. table.concat(pull_refs, ",") .. "\n"
        end
        if decls ~= "" then head = head .. "local " .. decls .. "\n" end
        return head .. table.concat(pieces) .. "return {" .. returns .. "}\nend\n"
    end
    local inst1_piece =
        "local function __inst1() if __s1done then return end __s1done=1 " ..
        "if not __shared then __shared=" .. shared_array_text() .. " end " ..
        "__getglobal=__FETCH(1)(__shared)[1] end\n" ..
        "__getglobal=function(...) __inst1() return __getglobal(...) end\n"
    local inst2_piece =
        "local function __inst2() if __s2done then return end __s2done=1 " ..
        "if not __shared then __shared=" .. shared_array_text() .. " end " ..
        "local __t=__FETCH(2)(__shared) " ..
        "__vm_loadstring=__t[1] __vm_load=__t[2] __vm_loadfile=__t[3] end\n" ..
        "__vm_loadstring=function(...) __inst2() return __vm_loadstring(...) end\n" ..
        "__vm_load=function(...) __inst2() return __vm_load(...) end\n" ..
        "__vm_loadfile=function(...) __inst2() return __vm_loadfile(...) end\n"
    local chunk1_pieces = {
        "local function __vm_getfenv(x) if x==nil then x=1 end; if type(x)=='number' then if x==0 then return __global_env end; local frames=__getframes(); local f=frames[#frames-x+1]; if f then return f.env end; return __host_getfenv(0) elseif type(x)=='function' then local s=__vm_functions[x]; if s then return s.env end; return __host_getfenv(x) end; return __host_getfenv(x) end\n",
        "local function __vm_setfenv(x,env) if type(env)~='table' then error('table expected',2) end; if type(x)=='function' then local s=__vm_functions[x]; if s then s.env=env; return x end; return __host_setfenv(x,env) elseif type(x)=='number' and x>0 then local frames=__getframes(); local f=frames[#frames-x+1]; if not f then error('invalid stack level',2) end; f.env=env; if f.state then f.state.env=env elseif f.fn and __host_setfenv then pcall(__host_setfenv,f.fn,env) end; return f.fn end; return __host_setfenv(x,env) end\n",
        -- `error()` inside virtualized code must look like Lua: one position tag,
        -- the virtual (not the runtime chunk) name, and non-string objects passed
        -- through untouched so `pcall` users keep their structured errors.
        "local function __vm_error(message,level) level=tonumber(level) or 1; local mt=type(message); if (mt~='string' and mt~='number') or level<=0 then __host_error(message,0) end; local frames=__getframes(); local f=frames[#frames-level+1] or frames[#frames]; local name,line='source',1; if f then local p=__protos[f.proto]; if p then name=p.__F_name or 'source'; line=p.__F_lines[f.pc or 1] or p.__F_linedefined or 0 end end; __host_error(name..':'..line..': '..message,0) end\n",
        "local function __getglobal(frame,key) local v=frame.env[key]; if __host_getfenv and v==__host_getfenv then return __vm_getfenv elseif __host_setfenv and v==__host_setfenv then return __vm_setfenv elseif __host_loadstring and v==__host_loadstring then return __vm_loadstring elseif __host_load and v==__host_load then return __vm_load elseif __host_loadfile and v==__host_loadfile then return __vm_loadfile elseif __host_error and v==__host_error then return __vm_error elseif __host_debug and key=='debug' and v==__host_debug then return __debug_proxy end; return v end\n",
        "local function __vm_debug_getinfo(subject,what,extra) local frame,state; if type(subject)=='thread' then local frames=__frame_map[subject] or {}; local level=what; what=extra; frame=frames[#frames-level+1]; if not frame then return nil end; state=frame.state elseif type(subject)=='number' then local frames=__getframes(); frame=frames[#frames-subject+1]; if not frame then return nil end; state=frame.state elseif type(subject)=='function' then state=__vm_functions[subject] end; if not state and not frame then return __host_debug.getinfo(subject,what,extra) end; local p=__protos[state and state.proto or frame.proto]; local info={source=p.__F_name,short_src=p.__F_name,what=(frame and frame.proto==1) and 'main' or 'Lua',linedefined=p.__F_linedefined or 0,lastlinedefined=p.__F_lastlinedefined or 0,currentline=frame and frame.line or -1,nups=#p.__F_up,nparams=#p.__F_params,isvararg=p.__F_vararg and true or false,func=subject}; if type(what)=='string' and not what:find('S',1,true) then info.source=nil; info.short_src=nil; info.what=nil; info.linedefined=nil; info.lastlinedefined=nil end; if type(what)=='string' and not what:find('l',1,true) then info.currentline=nil end; if type(what)=='string' and not what:find('u',1,true) then info.nups=nil; info.nparams=nil; info.isvararg=nil end; if type(what)=='string' and not what:find('f',1,true) then info.func=nil end; return info end\n",
        "local function __vm_debug_getupvalue(fn,n) local s=__vm_functions[fn]; if not s then return __host_debug.getupvalue(fn,n) end; local p=__protos[s.proto]; local d=p.__F_up[n]; if not d then return nil end; return d[3],s.up[n] and s.up[n].v end\n",
        "local function __vm_debug_setupvalue(fn,n,value) local s=__vm_functions[fn]; if not s then return __host_debug.setupvalue(fn,n,value) end; local p=__protos[s.proto]; local d=p.__F_up[n]; if not d then return nil end; if s.up[n] then s.up[n].v=value end; return d[3] end\n",
        "local function __vm_debug_getlocal(level,n,extra) local frames; if type(level)=='thread' then frames=__frame_map[level] or {}; level,n=n,extra else frames=__getframes() end; local f=frames[#frames-level+1]; if not f then return nil end; local name=__protos[f.proto].__F_local_names[n]; if not name or name:sub(1,1)=='(' then return nil end; return name,f.locals[n] and f.locals[n].v end\n",
        "local function __vm_debug_setlocal(level,n,value,extra) local frames; if type(level)=='thread' then frames=__frame_map[level] or {}; level,n,value=n,value,extra else frames=__getframes() end; local f=frames[#frames-level+1]; if not f then return nil end; local name=__protos[f.proto].__F_local_names[n]; if not name or name:sub(1,1)=='(' then return nil end; if f.locals[n] then f.locals[n].v=value end; return name end\n",
        "local function __vm_traceback(message,level,extra) local frames; if type(message)=='thread' then frames=__frame_map[message] or {}; message,level=level,extra else frames=__getframes() end; local out={}; if message~=nil then out[1]=tostring(message) end; out[#out+1]='stack traceback:'; local skip=tonumber(level) or 1; local first=#frames-skip+1; if first>#frames then first=#frames end; for i=first,1,-1 do local f=frames[i]; local p=__protos[f.proto]; out[#out+1]=string.format('\\n\\t%s:%d: in %s',p.__F_name or 'source',f.line or 0,f.proto==1 and 'main chunk' or 'virtual function') end; return table.concat(out,'\\n') end\n",
        "if __host_debug then __debug_proxy={}; for k,v in pairs(__host_debug) do __debug_proxy[k]=v end; __debug_proxy.getinfo=__vm_debug_getinfo; __debug_proxy.getupvalue=__vm_debug_getupvalue; __debug_proxy.setupvalue=__vm_debug_setupvalue; __debug_proxy.getlocal=__vm_debug_getlocal; __debug_proxy.setlocal=__vm_debug_setlocal; __debug_proxy.traceback=__vm_traceback end\n",
    }
    local chunk2_pieces = {
        dynamic_compiler and "__vm_loadstring=function(src,name,mode,env) if type(src)=='number' then src=tostring(src) end if type(src)~='string' then __host_error(\"bad argument #1 to 'loadstring' (string expected, got \"..type(src)..\")\",2) end if mode~=nil and not (type(mode)=='string' and mode:find('t',1,true)) then return nil,'attempt to load chunk with wrong mode' end if not __dynamic_compiler or not __append_program then return nil,'dynamic compiler unavailable' end local ok,p=__host_pcall(__dynamic_compiler.compile,src) if not ok then return nil,__ename(p,name,src) end local good,id=pcall(__append_program,p,name or '=(loadstring)') if not good then return nil,__ename(id,name,src) end local frames=__getframes() local frame=frames[#frames] return __make_closure(id,type(env)=='table' and env or __global_env,{},frame and frame.budget or {steps=0}) end\n" or "",
        dynamic_compiler and "__vm_load=function(reader,name,mode,env) if type(reader)=='string' or type(reader)=='number' then return __vm_loadstring(reader,name,mode,env) end if type(reader)~='function' then __host_error(\"bad argument #1 to 'load' (function expected, got \"..type(reader)..\")\",2) end local chunks={} " .. __load_open .. " local ok,x=__host_pcall(reader) if not ok then return nil,x end if x==nil then break end if type(x)~='string' then return nil,'reader must return a string' end chunks[#chunks+1]=x" .. __load_close .. " return __vm_loadstring(table.concat(chunks),name or '=(load)',mode,env) end\n" or "",
        dynamic_compiler and "__vm_loadfile=function(path,mode,env) if type(path)~='string' then __host_error(\"bad argument #1 to 'loadfile' (string expected, got \"..type(path)..\")\",2) end local f,e=io.open(path,'rb') if not f then return nil,e end local src=f:read('*a') f:close() return __vm_loadstring(src,'@'..path,mode,env) end\n" or "",
    }
    local chunk1_needs = {
        "__protos", "__vm_functions", "__frame_map", "__global_env",
        "__host_error", "__host_getfenv", "__host_setfenv",
        "__host_loadstring", "__host_load", "__host_loadfile",
        "__host_debug", "__getframes", "__vm_loadstring", "__vm_load",
        "__vm_loadfile",
    }
    local chunk2_needs = {
        "__global_env", "__host_pcall", "__host_error", "__getframes",
        "__make_closure", "__ename", "__dynamic_compiler", "__append_program",
    }

    -- __dig's loop spelled per build into the file-scope slot (emit() is
    -- at the 200-local ceiling; see spell_decode_source).
    spelled_decode_source = spell_decode_source(rand, mba_expr31, mba_fold,
        (options.dialect == "lua52" or options.dialect == "lua53" or options.dialect == "cfxlua") and DECODE_SOURCE_CFX or DECODE_SOURCE)



    local runtime=table.concat({
        "return function(__NF,__G,__L,__RD,__ENV,__CHUNK,__BEAT,__STEP,__nx,__ffi,__TAINT,__LAPSE" .. (sliced and ",__FETCH" or "") .. ",__PLAIN" .. ((options.bind_strings and not native_strings or options.stateful_decode and not native_strings) and ",__EK" or "") .. ")\nlocal __alpha=",
        b64_literal(b64_alphabet),
        ((options.dialect == "lua52" or options.dialect == "lua53" or options.dialect == "cfxlua") and "\nlocal unpack=table.unpack or unpack" or ""),
        "\nlocal __blob_key=" .. mba_add(tostring(runtime_key_base), "__RD") .. "\nif __blob_key==0 then __blob_key=1 end\nlocal __dig_key=", tostring(payload_digest_key), "\n",
        (num_enabled and ("local __numregs=" .. num_literal .. " local __numdigest=" .. num_digest .. "\n") or ""),
        "local __need_step=", tostring(step_base and true or false), "\nlocal __max_steps=", tostring(math.floor(max_steps)), "\nlocal __seed=", tostring(seed), "\nlocal __debug_symbols=", tostring(debug_symbols), "\nlocal __anti=", tostring(options.anti_debug and true or false), "\n",
        "local function __mkconst(v,i) local key=(__seed+i*37)%251+1; local o={} for j=1,#v do o[j]=string.char((v:byte(j)+key+(j*11)%256)%256) end; return table.concat(o) end\n",
        "local function __unmask(v,i) local key=(__seed+i*37)%251+1; local o={} for j=1,#v do o[j]=string.char((v:byte(j)-key-(j*11)%256)%256) end; return table.concat(o) end\n",
        ((options.stateful_decode and not native_strings) and superops.sd.state .. superops.sd.pad or ""),
        ((options.bind_strings and not native_strings or options.stateful_decode and not native_strings) and ((options.stateful_decode and not native_strings) and superops.sd.make_spdecode(options.bind_strings and not native_strings, true) or superops.bind.spdecode) or ""),
        LAPSE_CHECK_SOURCE,
        spelled_decode_source, ((step_base or proto_chain) and ((options.dialect == "lua52" or options.dialect == "lua53" or options.dialect == "cfxlua") and STEP_XOR_SOURCE_CFX or STEP_XOR_SOURCE) or ""),
        (native_strings and "local __vbuf,__vlen,__vcap\n" or ""),
        [[local function __u(s,p) local v,m=0,1; ]] .. __u_open .. [[ local b=s:byte(p); if not b then error('bad payload') end; p=p+1; v=v+(b%128)*m; if b<128 then return v,p end; m=m*128; if m>562949953421312 then error('bad payload') end]] .. __u_close .. [[ end
local function __str(s,p) local n; n,p=__u(s,p); return s:sub(p,p+n-1),p+n end
-- Frames, not a stream. The payload arrives one frame at a time (the loader
-- hands out a frame's text and drops it; with --native-payload the module does
-- the same from C). Frame i decodes with a key built from the plaintext digest
-- of frame i-1, so the frames still open only in order: a dump of one frame
-- says nothing about what the next one is keyed with.
local function __frames(fetch)
  local index, prev = 0, 0
  return function()
    index = index + 1
    local text = fetch(index)
    if not text then return nil end
    -- --secure-online: the module already unpacked this frame (the package
    -- never reaches Lua encoded, and the keys are the module's), so there is
    -- nothing left to decode here. Every other mode decodes as below.
    if __PLAIN then return text end
    local key = (__blob_key + prev) % 2147483647
    if key == 0 then key = 1 end
    local plain = __unblob(__desc(__b64(text, __alpha):sub(1, __L[index]), key))
    if __dig(plain, __dig_key + index) ~= __G[index] then error('damaged payload') end
    prev = __G[index]
    return plain
  end
end
-- The parser below reads with an absolute cursor, so it gets a window instead
-- of a string: the window pulls frames on demand and drops the ones the cursor
-- has left behind, which keeps at most two frames of plaintext alive. That is
-- the whole point of the frame split -- the program is never assembled.
local function __win(fetch)
  local parts, first, total = {}, 1, 0
  local function fill(pos)
    while total < pos do
      local part = fetch()
      if not part then return false end
      if #part > 0 then parts[#parts + 1] = part; total = total + #part end
    end
    return true
  end
  -- Drop the frames the cursor has passed and find the one it is in. Both in
  -- one pass: the window is trimmed against the position that was just asked
  -- for, and the parser only ever asks for a position at or after it.
  local function at(pos)
    while #parts > 1 and first + #parts[1] <= pos do
      first = first + #parts[1]
      table.remove(parts, 1)
    end
    local off, k = pos - first + 1, 1
    while parts[k] and off > #parts[k] do off = off - #parts[k]; k = k + 1 end
    return k, off
  end
  local w = {}
  function w:live() return #parts end
  function w:byte(pos)
    if not fill(pos) then return nil end
    local k, off = at(pos)
    if not k then return nil end
    return parts[k]:byte(off)
  end
  function w:sub(a, b)
    if b < a then return '' end
    if not fill(b) then error('bad payload') end
    local out, want = {}, b - a + 1
    local k, off = at(a)
    while want > 0 do
      if not k then error('bad payload') end
      local chunk = parts[k]:sub(off, off + want - 1)
      out[#out + 1] = chunk
      want, off, k = want - #chunk, 1, k + 1
    end
    return table.concat(out)
  end
  return w
end
-- LuaJIT's `LL`/`ULL` literals hold 64 bits, which a Lua number cannot. The
-- digits travel in the payload and are folded here into two 32-bit halves: every
-- intermediate stays below 2^53, so the conversion is exact, and the halves are
-- written into a uint64 through its own layout (no endianness assumption).
local __i64_little
local function __mk_i64(digits, unsigned)
  local base = 10
  if digits:sub(1,2)=='0x' or digits:sub(1,2)=='0X' then base, digits = 16, digits:sub(3) end
  local lo, hi = 0, 0
  for k = 1, #digits do
    local l = lo * base + tonumber(digits:sub(k, k), base)
    local carry = math.floor(l / 4294967296)
    lo = l - carry * 4294967296
    hi = (hi * base + carry) % 4294967296
  end
  local ok, ffi = pcall(require, 'ffi')
  if not ok then __host_error('int64 constant needs the LuaJIT ffi library', 0) end
  local u = ffi.new('union { uint64_t v; uint32_t w[2]; }')
  if __i64_little == nil then
    local probe = ffi.new('union { uint16_t s; uint8_t b[2]; }')
    probe.s = 1
    __i64_little = probe.b[0] == 1
  end
  if __i64_little then u.w[0], u.w[1] = lo, hi else u.w[0], u.w[1] = hi, lo end
  if unsigned then return ffi.cast('uint64_t', u.v) end
  return ffi.cast('int64_t', u.v)
end
-- LuaJIT builds a fresh cdata for every evaluation of an `LL` literal (two
-- evaluations are not rawequal, and a cdata key in a table never matches). The
-- constant is stored once, so hand out a copy instead of the stored object:
-- same value, same identity rules as the host.
local function __copy_i64(c)
  local ok, ffi = pcall(require, 'ffi')
  if not ok then __host_error('int64 constant needs the LuaJIT ffi library', 0) end
  return ffi.new(ffi.typeof(c), c)
end
]],
        options.deser_vm and [[local function __deser_vm(s, p)
  local pool = {}
  local npool
  npool, p = __u(s, p)
  for i = 1, npool do
    local t
    t, p = __str(s, p)
    pool[i] = t
  end
  local sp, tables = {}, {}
  local spn, tn = 0, 0
  while true do
    local op = s:byte(p)
    if not op then error('bad payload') end
    p = p + 1
    if op == 1 then
      local v
      v, p = __u(s, p)
      spn = spn + 1
      sp[spn] = v
    elseif op == 2 then
      local id
      id, p = __u(s, p)
      local t = pool[id]
      if t == nil then error('bad payload') end
      spn = spn + 1
      sp[spn] = t
    elseif op == 4 then
      spn = spn + 1
      sp[spn] = true
    elseif op == 5 then
      spn = spn + 1
      sp[spn] = false
    elseif op == 6 then
      tn = tn + 1
      tables[tn] = {}
    elseif op == 7 then
      local id
      id, p = __u(s, p)
      local t = tables[tn]
      local k = pool[id]
      if not t or k == nil then error('bad payload') end
      local v = sp[spn]
      spn = spn - 1
      t[k] = v
    elseif op == 8 then
      local t = tables[tn]
      if not t then error('bad payload') end
      local i2 = sp[spn]
      spn = spn - 1
      local v = sp[spn]
      spn = spn - 1
      if i2 == nil then error('bad payload') end
      t[i2] = v
    elseif op == 9 then
      local t = tables[tn]
      if not t then error('bad payload') end
      tables[tn] = nil
      tn = tn - 1
      spn = spn + 1
      sp[spn] = t
    elseif op == 12 then
      return sp, spn
    elseif op == 13 then
      local n = sp[spn]
      local raw = sp[spn - 1]
      if type(n) ~= 'number' or type(raw) ~= 'string' then error('bad payload') end
      spn = spn - 1
      sp[spn] = __mkconst(raw, n)
    else
      error('bad payload')
    end
  end
end
local function __unpack_payload()
  local s=__win(__frames(__NF))
  local sp, spn=__deser_vm(s, 1)
  local constants, protos, compiler_source, append_source, opcode_map, vpool, vdesc = sp[1], sp[2], sp[3], sp[4], sp[5], sp[6], sp[7]
  if type(constants) ~= 'table' or type(protos) ~= 'table'
     or type(opcode_map) ~= 'table' then error('damaged payload') end
  local seed_count = spn - 7
  if seed_count ~= #protos then error('damaged payload') end
  -- The successor chain is not stored: its length is the code length, the
  -- seed reproduces the builder's shuffle, and one pass turns that into the
  -- chain the dispatch loop follows. Identical arithmetic to the direct
  -- path; the fold happens here instead of inline because the program
  -- description carries the seeds, not the chains.
  for i = 1, #protos do
    local proto = protos[i]
    if type(proto) ~= 'table' or type(proto.__F_code) ~= 'table' then error('damaged payload') end
    local nxt = {}
    local cnt = #proto.__F_code
    for k = 1, cnt do nxt[k] = k end
    do local st = sp[7 + i] or 0
      for j = cnt, 3, -1 do st=(st*48271)%2147483647 local j2 = st % (j - 1) + 2 nxt[j], nxt[j2] = nxt[j2], nxt[j] end
    end
    do local chain = {} for pc = 1, cnt do local nx = nxt[pc]; chain[nx] = pc < cnt and nxt[pc + 1] or 0 end nxt = chain end
    proto.__F_next = nxt
  end
  __deser_vm = nil
  return protos, constants, compiler_source, append_source, opcode_map, vpool, vdesc
end
local __protos,__constants,__compiler_source,__append_source,__opcodes,__vpool,__vdesc=__unpack_payload()
__alpha,__blob_key,__G,__L=nil,nil,nil,nil
]]
            or table.concat({
        [[local function __unpack_payload()
  local s=__win(__frames(__NF))
  local p=1
  local cn; cn,p=__u(s,p)
  local constants={}
  for i=1,cn do
    local tag=s:byte(p); p=p+1
    if tag==1 then local t; t,p=__str(s,p); constants[i]=]],(fuse.secure and [[{__F_nummask=t}]] or [[tonumber(__unmask(t,i))]]),[[
    elseif tag==2 then local raw; raw,p=__str(s,p); constants[i]={__mkconst(raw,i)}
    elseif tag==3 then constants[i]=true
    elseif tag==4 then constants[i]=false
    elseif tag==5 then local t; t,p=__str(s,p); constants[i]=]],(fuse.secure and [[{__F_bigint=t, __F_unsigned=false}]] or [[{__i64c=__mk_i64(t,false)}]]),[[
    elseif tag==6 then local t; t,p=__str(s,p); constants[i]=]],(fuse.secure and [[{__F_bigint=t, __F_unsigned=true}]] or [[{__i64c=__mk_i64(t,true)}]]),[[
]],((options.dialect == "lua53" or options.dialect == "cfxlua") and (fuse.secure and [[
    elseif tag==7 then local t; t,p=__str(s,p); constants[i]={__F_nummask=t}]] or [[
    elseif tag==7 then local t; t,p=__str(s,p); constants[i]=tonumber(__unmask(t,i))]]) or ""),[[
    else error('bad payload') end
  end
  local pn; pn,p=__u(s,p)
  local protos={}
  for i=1,pn do
    local name,code,n,lines,nexts,up,params,names,ld,lld,va,vs,slots
    name,p=__str(s,p)
    n,p=__u(s,p); code={}
    for k=1,n do local rec; rec,p=__str(s,p); code[k]=rec end
    n,p=__u(s,p); lines={}
    local at=0
    for k=1,math.floor(n/2) do local gap; gap,p=__u(s,p); local l; l,p=__u(s,p); at=at+gap; lines[at]=l end
    n,p=__u(s,p); up={}
    for k=1,n do local kind=s:byte(p); p=p+1; local idx; idx,p=__u(s,p); local un; un,p=__str(s,p); up[k]={kind,idx,un} end
    n,p=__u(s,p); params={}
    for k=1,n do local v; v,p=__u(s,p); params[k]=v end
    n,p=__u(s,p); names={}
    for k=1,n do local nm; nm,p=__str(s,p); names[k]=nm end
    -- The successor chain is not stored: its length is the code length, the
    -- seed reproduces the builder's shuffle, and one pass turns that into the
    -- chain the dispatch loop follows.
    local nseed; nseed,p=__u(s,p); nxt={}
    local cnt=#code
    for k=1,cnt do nxt[k]=k end
    do local st=nseed for i=cnt,3,-1 do st=(st*48271)%2147483647 local j=st%(i-1)+2 nxt[i],nxt[j]=nxt[j],nxt[i] end end
    do local chain={} for pc=1,cnt do local nx=nxt[pc]; chain[nx]=pc<cnt and nxt[pc+1] or 0 end nxt=chain end
    local delta; delta,p=__u(s,p)
    ld,p=__u(s,p); lld,p=__u(s,p)
    va=s:byte(p)==1; p=p+1
    vs,p=__u(s,p)
    slots,p=__u(s,p)
]],(fuse.secure and [[    local __mix; __mix,p=__u(s,p)
    protos[i]={__F_mix=__mix,__F_code=code,__F_id=i,]] or [[    protos[i]={__F_code=code,__F_id=i,]]),[[__F_lines=lines,__F_next=nxt,__F_delta=delta,__F_up=up,__F_params=params,__F_local_names=names,__F_linedefined=ld,__F_lastlinedefined=lld,__F_vararg=va,__F_varslot=vs,__F_slots=slots,__F_name=name}
  end
  local compiler_source; compiler_source,p=__str(s,p)
  local append_source; append_source,p=__str(s,p)
  local on; on,p=__u(s,p)
  local opcode_map={}
  for k=1,on do local alias; alias,p=__str(s,p); local id; id,p=__u(s,p); opcode_map[alias]=id end
  local vpool; vpool,p=__str(s,p)
  local vn; vn,p=__u(s,p)
  local vdesc={}
  for k=1,vn do local id; id,p=__u(s,p); local d; d,p=__u(s,p); vdesc[id]=d end
  return protos,constants,compiler_source,append_source,opcode_map,vpool,vdesc
end
local __protos,__constants,__compiler_source,__append_source,__opcodes,__vpool,__vdesc=__unpack_payload()
__alpha,__blob_key,__G,__L=nil,nil,nil,nil
]]
        }),
        ((options.bind_strings and not native_strings) and superops.bind.rekey or ""),
        ((options.stateful_decode and not native_strings) and superops.sd.chain or ""),
        "local __unpack=table.unpack or unpack\nlocal function __pack(...) return {n=select('#',...),...} end\n",
        getconst_src,
        (layout.vord == 1)
            and ("local function __readu(s,p) local v,n=0,0; " .. __u_open .. " local b=string.byte(s,p); if not b then error('truncated bytecode') end; p=p+1; n=n+1; if n>8 then error('bad bytecode integer') end; v=v*128+(b%128); if b<128 then return v,p end" .. __u_close .. " end\n")
            or ("local function __readu(s,p) local v,m=0,1; " .. __u_open .. " local b=string.byte(s,p); if not b then error('truncated bytecode') end; p=p+1; v=v+(b%128)*m; if b<128 then return v,p end; m=m*128; if m>562949953421312 then error('bad bytecode integer') end" .. __u_close .. " end\n"),
        (fuse.secure and ("local function __decode(proto,pc,code,m) local s=code[pc]; if not s then return nil end local op=string.byte(s,__LAY_OP); if m then op=(op-1-m.ops)%" .. tostring(nops) .. "+1 end; local abit=string.byte(s,__LAY_ABIT); local p=3; local n=(abit-__ARGB)%256; local a={}; for i=1,n do local tag=string.byte(s,p); p=p+1; if tag==__TAG_NUM then a[i],p=__readu(s,p); if m and i==1 then a[i]=a[i]-m.opa end elseif tag==__TAG_TAB then local len; len,p=__readu(s,p); local xs={}; for j=1,len do xs[j],p=__readu(s,p) end; a[i]=xs else error('bad bytecode operand') end end; return op,a end\n") or "local function __decode(proto,pc,code) local s=code[pc]; if not s then return nil end local op=string.byte(s,__LAY_OP); local abit=string.byte(s,__LAY_ABIT); local p=3; local n=(abit-__ARGB)%256; local a={}; for i=1,n do local tag=string.byte(s,p); p=p+1; if tag==__TAG_NUM then a[i],p=__readu(s,p) elseif tag==__TAG_TAB then local len; len,p=__readu(s,p); local xs={}; for j=1,len do xs[j],p=__readu(s,p) end; a[i]=xs else error('bad bytecode operand') end end; return op,a end\n"),
        "local __code_cache=setmetatable({}, {__mode='k'}); local __code_order={}; local __code_used={}; "
        .. "local __CODE_LIMIT=" .. tostring(code_cache_limit) .. "; "
        .. chain_state
        .. (fuse.secure and "local function __decode_core(proto) local s=proto.__F_code; local id=proto.__F_id; local mx=proto.__F_mix or 0; local key,ck; " or "local function __decode_core(proto) local s=proto.__F_code; local id=proto.__F_id; local key,ck; ")
        .. "if __need_step and not proto.__F_dyn then key=__STEP(id) end; "
        .. chain_get
        .. "if not __need_step then proto.__F_code=nil end; "
        .. "local raw={}; local h=" .. mba_add("0", "5381") .. "; "
        .. "for k=1,#s do local rec=s[k]; "
        .. "if key then rec=__xor_stream(rec," .. mba_add_big(rand, mba_fold, "key", "(k*2654435761)") .. ") end; "
        .. (fuse.secure and "local o,on={},0; for j=1,#rec do on=on+1; o[on]=(rec:byte(j)-((__seed+id*__MIX_ID+k*__MIX_I+j*__MIX_OFF+mx)%256))%256 end; " or "local o,on={},0; for j=1,#rec do on=on+1; o[on]=(rec:byte(j)-((__seed+id*__MIX_ID+k*__MIX_I+j*__MIX_OFF)%256))%256 end; ")
        .. "local one=string.char(unpack(o,1,on)); "
        .. chain_unseal
        .. "raw[k]=one end; "
        .. chain_advance
        .. "local cached=raw; __code_cache[proto]=cached; "
        .. "if __need_step and __CODE_LIMIT>0 then "
        .. "__code_order[#__code_order+1]=proto; local tries=0; "
        .. "while #__code_order>__CODE_LIMIT and tries<8 do "
        .. "local old=table.remove(__code_order,1); tries=tries+1; "
        .. "if __code_used[old] then __code_used[old]=nil; __code_order[#__code_order+1]=old "
        .. "elseif old~=proto then __code_cache[old]=nil end end; "
        .. "if #__code_order>__CODE_LIMIT then local old=table.remove(__code_order,1); if old~=proto then __code_cache[old]=nil end end end; "
        .. "return cached end "
        .. chain_walk
        .. "local function __code_of(proto) local cached=__code_cache[proto]; "
        .. "if cached then if __need_step then __code_used[proto]=true end return cached end; "
        .. chain_hook
        .. "return __decode_core(proto) end\n",
        "local __ins_cache=setmetatable({}, {__mode='k'}); local __INS_LIMIT=64\n",
        "local __vcache={} local __vq={} local __VLIMIT=" .. tostring(string_cache_limit) .. "\n",
        "local function __ename(err, name, src) err=tostring(err) local head,rest=err:match('^([^:\\n]*):(.*)$') if head and (head=='luavm' or head:sub(1,1)=='!') then if name then return name..':'..rest end local shown=src and src:sub(1,40) or '' return '[string \\''..shown:gsub('[\\n\\r]',' ')..'\\']:'..rest end return err end\n" ..
        "local __global_env=_G local __main_frames,__frame_map,__vm_functions={},setmetatable({}, {__mode='k'}),setmetatable({}, {__mode='k'}); local __host_pcall,__host_error=" ..("((__global_env and __global_env[" .. name_expression("pcall", rand) .. "]) or pcall)").."," ..("((__global_env and __global_env[" .. name_expression("error", rand) .. "]) or error)").."; local __self_name=",quote(runtime_chunk_name:sub(2)),"; local __host_getfenv,__host_setfenv=" ..("((__global_env and __global_env[" .. name_expression("getfenv", rand) .. "]) or getfenv)").."," ..("((__global_env and __global_env[" .. name_expression("setfenv", rand) .. "]) or setfenv)").."; local __host_loadfile=loadfile; local __max_frames=1000; local __vm_loadstring,__vm_load,__vm_loadfile,__debug_proxy; local __host_debug=debug; local __host_loadstring,__host_load=" ..("((__global_env and __global_env[" .. name_expression("loadstring", rand) .. "]) or loadstring)").."," ..("((__global_env and __global_env[" .. name_expression("load", rand) .. "]) or load)").."\n",
        sliced and "local __getglobal,__shared,__s1done,__s2done,__run,__make_closure,__dynamic_compiler,__append_program\n" or "",
        -- --pdb-footer: the position the innermost VM frame died at, and the
        -- mark to print beside it. Both live in the runtime's own scope, so no
        -- slice boundary and no host global is involved.
        options.pdb_footer and ("local __pdb_at,__pdb_fp=nil," .. quote(options.pdb_footer_fp) .. "\n") or "",
                -- Lua 5.4's coroutine.running() returns the main thread (plus true), so
        -- the nil test that means "main" on 5.1 needs the second value there.
        ((options.dialect == "lua52" or options.dialect == "lua53" or options.dialect == "cfxlua") and "local function __getframes() local co,__ismain if coroutine then co,__ismain=coroutine.running() end if not co or __ismain then return __main_frames end; local frames=__frame_map[co]; if not frames then frames={}; __frame_map[co]=frames end; return frames end\n" or "local function __getframes() local co=coroutine and coroutine.running(); if not co then return __main_frames end; local frames=__frame_map[co]; if not frames then frames={}; __frame_map[co]=frames end; return frames end\n"),
        sliced and inst1_piece or table.concat(chunk1_pieces),
        program.uses_bits and ((options.dialect == "lua53" or options.dialect == "cfxlua") and BITOPS_SRC_CFX or BITOPS_SRC) or "",
        program.uses_close and CLOSE_SRC_CFX or "",
        reader_block,
        id_table,
        "local __guard_msg=",quote("instrumentation detected"),"\n",
        "local __prefix=",quote(error_prefix),"\n",
        "local function __bad(o) error('invalid VM opcode ' .. tostring(o)) end\n",
        -- Cheap second signal, independent of debug.getinfo: only Lua closures
        -- can be dumped, C functions cannot. A Lua wrapper on string.char or
        -- table.concat (the usual way to harvest decrypted literals) shows up
        -- as dumpable. If the host has no string.dump at all the signal is
        -- skipped instead of turning into a false positive.
        "local __host_dump=string[" .. name_expression("dump", rand) .. "]\n",
        "local function __wrapped() if type(__host_dump)~='function' then return false end if not __host_pcall(__host_dump,function() end) then return false end if __host_pcall(__host_dump,string.char) then return true end if __host_pcall(__host_dump,table.concat) then return true end if __host_pcall(__host_dump,__host_pcall) then return true end if __host_pcall(__host_dump,__host_error) then return true end if type(bit)=='table' and __host_pcall(__host_dump,bit.band) then return true end return false end\n",
        -- debug.gethook is ambient on some hosts (GLua installs one, from the
        -- engine or from an addon). Two families exist: an engine hook, a C
        -- function set with lua_sethook (what debug.getinfo reports as
        -- 'C'), and a debugger hook, a Lua closure a Lua debugger installs
        -- (mobdebug & friends -- 'Lua'). Only the second is instrumentation.
        -- A hook we cannot classify (no getinfo, or it cannot answer) is
        -- refused, exactly as before: silent tolerance would hand every
        -- odd host a free pass around the guard.
        "local function __foreign_hook() if not (__host_debug and __host_debug.gethook) then return false end local ok,h=__host_pcall(__host_debug.gethook); if not ok or h==nil then return false end local gi=__host_debug.getinfo if type(gi)~='function' then return true end local ok2,d=__host_pcall(gi,h,'S'); if ok2 and type(d)=='table' and d.what=='C' then return false end return true end\n",
        "local function __guard() if __foreign_hook() then error(__guard_msg,0) end end\n",
        -- A debug hook stays installed until it is removed, so checking on
        -- every call only burns time: sample it, always including the first
        -- call, and let the instruction counter (every 8192 steps) cover the
        -- rest of the run.
        "local __calls=0\n",
        "local function __guard_sampled() if __calls%32==0 then __guard() end __calls=__calls+1 end\n",
        "local function __guard_core() if __wrapped() then error(__guard_msg,0) end end\n",
        -- Self-hash in slices. Patching a handler used to be invisible: the
        -- guard looked at debug hooks and at foreign wrappers, never at its own
        -- code. Here the loop dumps its own bytecode once, remembers one digest
        -- per slice, and re-dumps one slice at a time: a patched handler is
        -- caught within `slices` checks, while the cost per check stays one
        -- dump plus one small digest.
        "local __self_every=", tostring(math.floor(self_hash_steps)), "\n",
        "local __self_key=", tostring(self_hash_key), "\n",
        -- Randomised cadence: a fixed N-th-step check is a published appointment
        -- (the interval sits in the dumped runtime, and a patcher only has to
        -- land between appointments). The countdown is drawn from a keyed LCG
        -- per build, in [E/2, 3E/2], and persists across __run calls, so the
        -- checks land on total executed steps, not on one invocation's local
        -- counter. First check stays at E so a short run still baselines early.
        "local __self_cd=", tostring(math.floor(self_hash_steps)), "\n",
        "local __self_state=", tostring(self_hash_key % 2147483646 + 1), "\n",
        "local function __self_interval() if __self_every<=0 then return 1073741824 end "
            .. (rand(2) == 1 and "__self_state=((__self_state*48271))%2147483647 "
                or "__self_state=" .. mba_fold("(__self_state*48271)") .. " ")
            .. "return math.floor(__self_every/2)+1+(__self_state%(__self_every+1)) end\n",
        "local __self_slices,__self_len,__self_turn\n",
        "local function __self_check(__lp)\n",
        " if __self_every<=0 then return end\n",
        " if type(__host_dump)~='function' then __self_every=0 return end\n",
        " local ok,text=__host_pcall(__host_dump,__lp,true)\n",
        " if not ok or type(text)~='string' or #text<64 then __self_every=0 return end\n",
        " local n=8\n",
        " local size=math.ceil(#text/n)\n",
        " if not __self_slices then\n",
        "  __self_len=#text __self_slices={}\n",
        "  for i=1,n do __self_slices[i]=__dig(text:sub((i-1)*size+1,math.min(i*size,#text)),__self_key+i) end\n",
        "  return\n",
        " end\n",
        " __self_turn=(__self_turn or 0)%n+1\n",
        " local i=__self_turn\n",
        " if #text~=__self_len or __dig(text:sub((i-1)*size+1,math.min(i*size,__self_len)),__self_key+i)~=__self_slices[i] then error(__guard_msg,0) end\n",
        "end\n",
        sliced and "" or "local __run,__make_closure\n",
        "__run=function(__proto_id,__env,__up,__args,__budget,__fn,__state)\n",
        " if __anti then __guard_sampled() end\n",
        " if __anti and not __core_checked then __core_checked=true; __guard_core() end\n",
        (fuse.secure and " local __frames=__getframes(); local __proto=__protos[__proto_id]; local __stack,__top,__pc__CRDECL={},0,1; local __cache=__ins_cache[__proto] or {}; __ins_cache[__proto]=__cache; if __LAPSE then if __LAPSE() then error('damaged payload') end end; local __code=__code_of(__proto); local __next=__proto.__F_next; local __delta=__proto.__F_delta or 0; local __locals={}; local __multi_tag={}; local __frame={env=__env,fn=__fn,state=__state,budget=__budget,proto=__proto_id,locals=__locals,pc=0,line=__proto.__F_lines[1] or __proto.__F_linedefined or 0}; __frames[#__frames+1]=__frame\n  if #__frames>__max_frames then error('VM call depth exhausted: '..__max_frames..' nested calls (tail calls are not affected)',0) end\n  local __steps=__budget.steps or 0\n"
        or " local __frames=__getframes(); local __proto=__protos[__proto_id]; local __stack,__top,__pc__CRDECL={},0,1; local __cache=__ins_cache[__proto] or {}; __ins_cache[__proto]=__cache; if __LAPSE then if __LAPSE() then error('damaged payload') end end; local __code=__code_of(__proto); local __next=__proto.__F_next; local __delta=__proto.__F_delta or 0; local __locals={}; local __multi_tag={}; local __frame={env=__env,fn=__fn,state=__state,budget=__budget,proto=__proto_id,locals=__locals,pc=0,line=__proto.__F_lines[1] or __proto.__F_linedefined or 0}; __frames[#__frames+1]=__frame\n  if #__frames>__max_frames then error('VM call depth exhausted: '..__max_frames..' nested calls (tail calls are not affected)',0) end\n  local __steps=__budget.steps or 0\n"),
        (program.uses_close and " local __pending={}\n" or ""),
        " for i=1,__proto.__F_slots do __locals[i]={v=nil} end\n",
        " for i=1,#__proto.__F_params do __locals[__proto.__F_params[i]].v=__args[i] end\n",
        " local __varargs={n=0}; if __proto.__F_vararg then for i=#__proto.__F_params+1,__args.n do __varargs.n=__varargs.n+1; __varargs[__varargs.n]=__args[i] end end\n",
        " if __proto.__F_varslot>0 then __locals[__proto.__F_varslot].v=__varargs end\n",
        " local function push(v) __top=__top+1; __stack[__top]=v end\n",
        " local function pop() local v=__stack[__top]; __stack[__top]=nil; __top=__top-1; return v end\n",

        (num_enabled and table.concat({
            " local __numfail='damaged payload'\n",
        " local __numbuf={} local __numran=__ffi.new('uint32_t[1]')",
            -- Same ceiling as OX_NUM_LIMIT_DEFAULT in ox.c: one call may run a
            -- long loop to its end, which is the whole point, but not forever.
            -- The periodic checks are not folded in here: stopping a region at a
            -- boundary would finish the loop in the interpreter, which is slower
            -- than not entering at all. They are paid right after the region
            -- instead (see the end of __numrun): a check is delayed by at most one
            -- region, never skipped.
            " local function __numlimit() local lim=1073741824",
            " if __max_steps>0 then local left=__max_steps-__steps if left<lim then lim=left end end",
            -- A build that watches itself has checks running off the instruction
            -- counter, and a region hides its instructions from that counter. So
            -- such a build stops a region at the next boundary and lets the
            -- interpreter finish the loop: the checks keep their cadence, and a
            -- build without them (the common case) runs the loop to its end in C.
            " if (__anti or __BEAT or __self_every>0) and lim>8192 then lim=8192-(__steps%8192) if lim<1 then lim=8192 end end",
            " return lim end\n",
    -- One region, one call: touched locals go in as doubles and back. A non-number
    -- local (or a mismatched module) falls back to interpreting the region.
            " local __numok local function __numcheck() if __numok==nil then local c=__ffi.new('uint32_t[1]') local d=__ffi.new('uint32_t[1]')",
            " __numok=(__nx.ox_num_info(c,d)==0 and tonumber(d[0])==__numdigest) end return __numok end\n",
            " local function __numrun(id) local r=__numregs[id] if not r then return false end",
            -- A hidden region (field 4 in the table) has no instructions behind
            -- it: every way out of here other than "it ran" is an error, because
            -- the fallback is not in the payload any more.
            " local hidden=r[4] local fail=hidden and __numfail",
            " if not __numcheck() then if hidden then error(fail,0) end return false end",
            " local lim=__numlimit()",
            -- Entering costs the copy of the region's slots in and out, and a
            -- call that stops at the limit is finished by the interpreter (which
            -- never comes back to this instruction, since the region's own back
            -- edge skips it). So a budget too small to pay for the entry is not
            -- worth taking: the artifact behaves exactly as if it had no regions.
            " if not hidden then",
            "  if lim<r[1]*4 then return false end",
            "  if lim<r[1] then return false end",
            " end",
            " local slots,entry=r[2],r[3] local buf=__numbuf[id]",
            " if buf==nil then buf=__ffi.new('double[?]',#slots+1) __numbuf[id]=buf end",
            -- Slot ids carry their kind in the low bit (see numeric.lua): even is
            -- a local, odd an upvalue, so the module gets one flat array and the
            -- artifact decides where each cell lives.
            " local function __nslot(id) if id%2==0 then return __locals[id/2+1] end return __up[(id-1)/2+1] end",
            " for i=1,#entry do local c=__nslot(slots[entry[i]]) if not c or type(c.v)~='number' then",
            "  if hidden then error(fail,0) end return false end end",
            " for i=1,#slots do local c=__nslot(slots[i]) local v=c and c.v if type(v)=='number' then buf[i-1]=v else buf[i-1]=0 end end",
            " local rc=__nx.ox_num(id-1,buf,#slots,lim,__numran)",
            " local ran=tonumber(__numran[0]) __steps=__steps+ran",
            -- A half-run region cannot be resumed (see ox_num in native/ox.c),
            -- so a hidden region that hit the ceiling stops the program. Builds
            -- that hide have no step budget, so the ceiling is this build's own.
            " if rc~=0 then if hidden then",
            "  if rc==2 then error('instruction limit exceeded',0) end",
            "  error(fail,0)",
            " end return false end",
            " for i=1,#slots do __nslot(slots[i]).v=buf[i-1] end",
            " return true end\n",
        }) or ""),
        " local function values(n) local x={n=n}; for i=n,1,-1 do x[i]=pop() end; if n>0 and type(x[n])=='table' and rawget(x[n],'tag')==__multi_tag then local m=x[n]; x[n]=nil; x.n=n-1+m.n; for j=1,m.n do x[n-1+j]=m.v[j] end end; return x end\n",
        " local function assign_ref(r,v) if r.k==1 then r.c.v=v elseif r.k==2 then r.e[r.n]=v else r.t[r.n]=v end end\n",
        " local function __assign(nt,ne) local vs=values(ne); local refs={}; for i=nt,1,-1 do refs[i]=pop() end; for i=nt,1,-1 do assign_ref(refs[i],vs[i]) end end\n",
        " local function __initlocals(slots,ne) local vs=values(ne); for i=1,#slots do __locals[slots[i]].v=vs[i] end end\n",
        -- Every host call goes through here, and a host call is the one
        -- reliable sign of time passing in a program that spends it in
        -- os.execute/io/sleep instead of in instructions. A lease that is
        -- asked about only on decode or every N steps would let such a program
        -- run to the end of its work hours after the lease died.
        " local function __call(n,multi) local args=values(n); local fn=pop(); if __LAPSE and __LAPSE() then error('damaged payload') end; local r=__pack(fn(__unpack(args,1,args.n))); if multi then push({tag=__multi_tag,v=r,n=r.n}) else push(r[1]) end end\n",
        " local function __closure(id) local p=__protos[id]; local up={}; for i,d in ipairs(p.__F_up) do up[i]=d[1]==1 and __locals[d[2]] or __up[d[2]] end; return __make_closure(id,__frame.env,up,__budget) end\n",
        " local function __forinit(v,l,s) local step,limit,init=pop(),pop(),pop(); __locals[v].v=init; __locals[l].v=limit; __locals[s].v=step end\n",
        " local function __fortest(v,l,s) local x,limit,step=__locals[v].v,__locals[l].v,__locals[s].v; return step>=0 and x<=limit or step<0 and x>=limit end\n",
        " local function __itern(n,f,s,c,slots) local fn,state,ctrl=__locals[f].v,__locals[s].v,__locals[c].v; local r=__pack(fn(state,ctrl)); if r[1]==nil then return false end; __locals[c].v=r[1]; for i=1,n do __locals[slots[i]].v=r[i] end; return true end\n",
        -- Same step, but every loop variable gets a new cell: a closure made in
        -- one iteration must not see the next iteration's value.
        " local function __iternf(n,f,s,c,slots) local fn,state,ctrl=__locals[f].v,__locals[s].v,__locals[c].v; local r=__pack(fn(state,ctrl)); if r[1]==nil then return false end; __locals[c].v=r[1]; for i=1,n do __locals[slots[i]]={v=r[i]} end; return true end\n",
        " local function __return(n) local r=values(n); return __unpack(r,1,r.n) end\n",
        -- Declared first and assigned second: `local f = function() ... f ... end`
        -- would not see `f` inside the body (its scope starts after the
        -- statement), and the self-hash would dump a nil.
        (dispatch_mode=="table" and (" local __loop\n __loop=function()\n" .. ret_handlers_source .. "__step=function()\n")
            or (" local __loop\n __loop=function() " .. __loop_open .. "\n")),
        (fuse.secure and "  local pc=__pc; local __m=__frame.__meta; __frame.__meta=nil; local ins=__cache[pc]; if not ins then local __o,__a=__decode(__proto,pc,__code,__m); if not __o then return nil end; __o=(__o-1+__delta+(pc*((__delta*7+(__proto.__F_id or 1)*13)%__nops))%__nops)%__nops+1; local __sp=__map[__o]; if not __sp then __bad(__o) end; ins={__sp,__a}; local __cn=__cache[true] or 0; if __cn>=__INS_LIMIT then __cache={}; __ins_cache[__proto]=__cache; __cn=0 end; __cache[pc]=ins; __cache[true]=__cn+1 end; local __sp=ins[1]; local args=ins[2]; local a,b,c,d,e,f=args[1],args[2],args[3],args[4],args[5],args[6]; __frame.pc=pc; __pc=__next[pc]\n"
        or "  local pc=__pc; local ins=__cache[pc]; if not ins then local __o,__a=__decode(__proto,pc,__code); if not __o then return nil end; __o=(__o-1+__delta+(pc*((__delta*7+(__proto.__F_id or 1)*13)%__nops))%__nops)%__nops+1; local __sp=__map[__o]; if not __sp then __bad(__o) end; ins={__sp,__a}; local __cn=__cache[true] or 0; if __cn>=__INS_LIMIT then __cache={}; __ins_cache[__proto]=__cache; __cn=0 end; __cache[pc]=ins; __cache[true]=__cn+1 end; local __sp=ins[1]; local args=ins[2]; local a,b,c,d,e,f=args[1],args[2],args[3],args[4],args[5],args[6]; __frame.pc=pc; __pc=__next[pc]\n"),
        (emitted_line_tracking or "  __frame.pc=pc"),
        "  __steps=__steps+1; if __max_steps>0 and __steps>__max_steps then error('instruction limit exceeded') end; if __anti and __steps%8192==0 then __guard() if __steps%65536==0 then __guard_core() end end",
        (live_decoys and "; if __budget.cap and __budget.steps>__budget.cap then return nil end" or ""),
        (options.native and options.native.beat and "; if __BEAT and __steps%131072==0 then __BEAT() end" or ""),
        -- Long run without new prototypes: the lease is asked here too, so a
        -- loop that never decodes anything still loses an expired lease.
        (options.native and options.native.activate and
            "; if __LAPSE and __steps%8192==0 then if __LAPSE() then error('damaged payload') end end" or ""),
        (self_hash_steps > 0 and "; __self_cd=__self_cd-1 if __self_cd<=0 then __self_check(__loop); __self_cd=__self_interval() end" or ""),
        (options.native and options.native.reader and
            -- A taint found between two decodes has to stop the run quickly, and
            -- the loop is the hot path: a countdown (one subtraction, one compare)
            -- instead of a modulo, the check every 64 instructions, and the
            -- wrapper re-check every 16th of those (layer 3).
            "; __rtick=__rtick-1 if __rtick<=0 then __rtick=512" ..
            " if __tainted~=0 then error('damaged payload') end" ..
            " __rver=__rver+1 if __rver>=4 then __rver=0 __verify() if __tainted~=0 then error('damaged payload') end end end" or ""),
        "\n",
        "  ",dispatch,"\n",
        (dispatch_mode=="table" and " end return __step() end\n" or (__loop_close .. " end\n")),
        " local __result=__pack(__host_pcall(__loop))\n __budget.steps=__steps\n",
        (program.uses_close and " if __result[1] then local __ce=__close_pending_from(__pending,nil,nil); if __ce then __result[1]=false; __result[2]=__ce; __result.n=2 end else __result[2]=__close_pending_from(__pending,nil,__result[2]) end\n" or ""),
        " __frames[#__frames]=nil\n",
        " if not __result[1] then local err=__result[2]; " .. (options.pdb_footer and "if __pdb_at==nil then __pdb_at={__proto.__F_id,__frame.pc or 1} end " or "") .. "if type(err)~='string' then __host_error(err,0) end; if __self_name~='' and err:sub(1,#__self_name+1)==__self_name..':' then err=err:sub(#__self_name+2):gsub('^%d+: ','',1); local ln=__proto.__F_lines[__frame.pc or 1] or __proto.__F_linedefined or 0; err=(__proto.__F_name or 'source')..':'..ln..': '..err end; err=err:gsub([[(attempt to [%a ]-) ([%a]+) '[^']*' %((a %a+ value)%)]],function(v,k,d) if k=='local' or k=='upvalue' or k=='global' or k=='field' or k=='method' then return v..' '..d end end):gsub([[(attempt to [%a ]-) ([%a]+) '[^']*']],function(v,k) if k=='local' or k=='upvalue' or k=='global' or k=='field' or k=='method' then return v end end); __host_error(err,0) end\n",
        " return __unpack(__result,2,__result.n)\nend\n",
        "__make_closure=function(id,env,up,budget) local state={env=env,up=up,proto=id}; local fn; fn=function(...) return __run(id,state.env,up,__pack(...),budget,fn,state) end; __vm_functions[fn]=state; __ours[fn]=true; return fn end\n",
        live_decoys and ("local __decoy_ids={" .. table.concat(decoy_ids, ",") .. "}\n"
            .. "local function __decoy_pass() local ids=__decoy_ids; "
            -- The decoy pass decodes constants so decoys run with real values,
            -- but it must not populate the constant pool: while it runs, the
            -- transient flag makes the lazy readers skip their write-back. Each
            -- decoy runs inside pcall, so a decoy that errors cannot skip the
            -- reset; the flag is cleared once the pass is over.
            .. (getconst_src:find("__decoy_mode", 1, true) and "__decoy_mode=true; " or "")
            .. "for __i=1,#ids do "
            .. "local __sandbox={} "
            .. "local __env=setmetatable({},{__index=function() return nil end,"
            .. "__newindex=function(__t,__k,__v) __sandbox[__k]=__v end}) "
            .. "__host_pcall(__make_closure(ids[__i],__env,{},{steps=0,cap=" .. tostring(decoy_cap) .. "})) "
            .. "end "
            .. (getconst_src:find("__decoy_mode", 1, true) and "__decoy_mode=false " or "")
            .. "end\n") or "",
        dynamic_compiler and ((sliced and "" or "local __dynamic_compiler; ") .. "if __host_loadstring then local chunk=__host_loadstring(__compiler_source," .. quote(embedded_name) .. "); if chunk then __dynamic_compiler=chunk() end end\n") or "",
        dynamic_compiler and ((layout.vord == 1)
            and "local function __writeu(out,v) v=math.floor(v); local g={}; repeat g[#g+1]=v%128; v=math.floor(v/128) until v==0; for i=#g,1,-1 do local b=g[i]; if i>1 then b=b+128 end; out[#out+1]=string.char(b) end end\n"
            or "local function __writeu(out,v) v=math.floor(v); repeat local b=v%128; v=math.floor(v/128); if v>0 then b=b+128 end; out[#out+1]=string.char(b) until v==0 end\n") or "",
        dynamic_compiler and ((sliced and "" or "local __append_program; ") .. "if __host_loadstring then local __af=__host_loadstring(__append_source," .. quote(append_chunk_name) .. "); if __af then local __mk=__af(); if __mk then __append_program=__mk(__protos,__constants,__opcodes,__seed,__debug_symbols,__writeu,__mk_i64" .. ((options.bind_strings and not native_strings or options.stateful_decode and not native_strings) and ",__EK" or "") .. ") end end end\n") or "",
        sliced and (dynamic_compiler and inst2_piece or "") or table.concat(chunk2_pieces),
        (dynamic_compiler and "" or "local function __disabled_loader() return nil,'dynamic compilation disabled' end; __vm_loadstring=__disabled_loader; __vm_load=__disabled_loader; __vm_loadfile=__disabled_loader\n"),
        "return function(...)\n",
        -- The entry point receives whatever the loader was called with, and the
        -- main chunk is a vararg function in Lua: `local a = ...` must see the
        -- same arguments the plain script would.
        -- Registered here, not where they are defined: __run is declared further
        -- down, and a nil key in __ours is a crash, not a no-op.
        (options.native and options.native.reader) and
            "do __ours[__run]=true __ours[__make_closure]=true __ours[__vm_loadstring]=true" ..
            " __ours[__vm_load]=true __ours[__vm_loadfile]=true __ours[__decode_core]=true end\n" ..
            "__verify()\n" or "",
        "local __argv={n=select('#',...)}\nfor __i=1,__argv.n do __argv[__i]=select(__i,...) end\n",
        -- The anti-debug runtime preamble (dead code behind `__anti=false`):
        -- --anti-debug builds ship it with the getinfo `what` checks strengthened
        -- to require a string before comparing (a Potassium-style `debug.getinfo`
        -- polyfill without `what` must not read as instrumentation); builds
        -- without the flag ship the preamble byte-for-byte as before. The gsub is
        -- counted and asserted so an --anti-debug build can never ship an
        -- unpatched preamble silently. Anonymous function: no extra local at the
        -- 200-local limit.
        (function()
            local preamble = "if __anti and __foreign_hook() then error(__prefix..'instrumentation detected',0) end; if __anti and __host_debug and __host_debug.getinfo then local __gi=__host_debug.getinfo; if __host_loadstring then local __ok,__d=__host_pcall(__gi,__host_loadstring,'S'); if __ok and __d and __d.what~='C' then error(__prefix..'instrumentation detected',0) end end; if __host_load and __host_load~=__host_loadstring then local __ok,__d=__host_pcall(__gi,__host_load,'S'); if __ok and __d and __d.what~='C' then error(__prefix..'instrumentation detected',0) end end; local __pok,__pd=__host_pcall(__gi,pcall,'S'); if __pok and __pd and __pd.what~='C' then error(__prefix..'instrumentation detected',0) end end; local __env=__ENV or __global_env; local __chunk_fn=__CHUNK; local __budget={steps=0}; " .. (options.pdb_footer and "__pdb_at=nil; " or "") .. "local __result=__pack(__host_pcall(__run,1,__env,{}, __argv,__budget,__chunk_fn)); if not __result[1] then " .. (options.pdb_footer and "if __pdb_at and type(__result[2])=='string' then __result[2]=__result[2]..'\\nat [proto '..__pdb_at[1]..', pc '..__pdb_at[2]..', fp '..__pdb_fp..']' end " or "") .. "__host_error(__result[2],0) end; " .. (live_decoys and "__decoy_pass(); " or "") .. "return __unpack(__result,2,__result.n)\n"
            if options.anti_debug then
                local n1, n2
                preamble, n1 = preamble:gsub("__d%.what~='C'", "type(__d.what)=='string' and __d.what~='C'")
                preamble, n2 = preamble:gsub("__pd%.what~='C'", "type(__pd.what)=='string' and __pd.what~='C'")
                if n1 ~= 2 or n2 ~= 1 then
                    error("anti-debug preamble did not patch cleanly", 0)
                end
            end
            return preamble
        end)(),
        "end\nend\n",
    })

    -- Frame-chain key and successor-shuffle step spelled per build inside
    -- the assembled runtime (file-scope helper; emit() has no locals spare).
    runtime = spell_runtime(runtime, rand, mba_add, mba_fold, (options.bind_strings and not native_strings or options.stateful_decode and not native_strings))

    -- Each slice is finished on its own: field substitution, the renaming
    -- pass and the opcode-alias sweep are all whole-text transforms, and no
    -- identifier has to agree across slices (values move positionally).
    local function finish_slice(text)
        text = substitute_fields(text)
        if options.rename_runtime ~= false then
            local ok, polished = pcall(require("tools.luavm.polish").rename_runtime, text, name_seed + 7919)
            -- Renaming is an obfuscation pass: if it ever fails on an emitted
            -- construct, ship the (still functional) unpolished slice rather
            -- than breaking the build.
            if ok then text = polished end
        end
        -- The dynamic-chunk assembler compares emitted instruction names with
        -- single-quoted literals; keep them in sync with the compiler aliases.
        text = text:gsub("'([A-Z][A-Z0-9_]*)'", function(word)
            local alias = op_alias[word]
            if alias then return "'" .. alias .. "'" end
        end)
        return text
    end
    runtime = finish_slice(runtime)
    local slice_texts = { runtime }
    if sliced then
        slice_texts[2] = finish_slice(make_slice("__debug_proxy", chunk1_needs, chunk1_pieces, "__getglobal"))
        if dynamic_compiler then
            slice_texts[3] = finish_slice(make_slice("__vm_loadstring,__vm_load,__vm_loadfile",
                chunk2_needs, chunk2_pieces, "__vm_loadstring,__vm_load,__vm_loadfile"))
        end
    end

    -- Optional host binding: the payload key includes a digest of a value the
    -- running host must produce (game build id, session token, engine version).
    -- Without the expected value the frames decrypt to garbage.
    local bind_probe, bind_expect = options.bind_probe, options.bind_expect
    local bind_salt, bind_offset = 0, 0
    if type(bind_probe) == "string" and bind_probe ~= "" then
        if type(bind_expect) ~= "string" then
            error("bind_expect must be a string when bind_probe is set", 3)
        end
        if options.hide_runtime == false then
            error("host binding needs the hidden runtime (drop --no-hide-runtime)", 3)
        end
        bind_salt = (math.floor(seed or 0) * 2654435761) % 1000003
        bind_offset = bind_digest_of(bind_expect, bind_salt)
        if bind_offset == 0 then bind_offset = 1 end
    end

    -- Anti-emulator battery: every check must return exactly `true` in the
    -- target host. Its digest is mixed into the same payload key, so a sandbox
    -- that fails one check never gets a working decoder and never learns which
    -- check it tripped. The build assumes the honest answer (`true`) for each
    -- check; anything else shifts the key.
    -- Phase 3b (--precheck): the fold rides the payload key below; the sum
    -- is precomputed by the builder (options.precheck.offset) so emitting it
    -- needs no new locals at the 200-local ceiling. With the option off the
    -- term evaluates to 0 and the payload key is bit-identical to a build
    -- without it: the artifact is byte-identical.
    -- Phase 3c (--tamper-probes): the fold rides the same line; the builder
    -- precomputes options.tamper_probes.offset from the honest expected
    -- answers (all predicates returning `true`). Same off-state guarantee.
    local emu_checks, emu_salts, emu_offset = {}, {}, 0
    if options.anti_emulator then
        if options.hide_runtime == false then
            error("anti-emulator checks need the hidden runtime (drop --no-hide-runtime)", 3)
        end
        emu_checks = require("tools.luavm.antiemu").select(options.anti_emulator)
        for index, check in ipairs(emu_checks) do
            local salt = (math.floor(seed or 0) * 2654435761 + index * 40503) % 1000003
            emu_salts[index] = salt
            emu_offset = (emu_offset + bind_digest_of("true", salt)) % 2147483647
        end
    end

    -- Native builds encrypt every prototype's instruction stream with a key
    -- that only the module can derive (ox_step). Deleting the call from the
    -- loader leaves ciphertext behind, so the payload decodes to garbage.
    if step_base then
        local native_step = require("tools.native").step
        for index = 1, #prototypes do
            local proto = prototypes[index]
            local code = proto.code
            if code then
                local key = native_step(step_base, index)
                for k = 1, #code do
                    -- Same per-record mixing the runtime does with __STEP(id).
                    code[k] = xor_stream(code[k], (key + k * 2654435761) % 2147483647)
                end
            end
        end
    end

    if options.hide_runtime == false then
        -- Compatibility escape hatch: hosts without loadstring get the VM as
        -- plain source (the packed payload still hides the program itself).
        local payload_texts, payload_digests, payload_lens = frame_payload((options.deser_vm and superops.deser_pack or pack_payload)(constants, prototypes, compiler_payload, append_payload, opcode_pairs, seed, vpool, vdesc, line_mode == "exact", fuse.secure, proto_alias), payload_key_base, payload_digest_key, payload_frames, b64_alphabet, b64_sep, b64_gap)
        local literals = {}
        for i = 1, #payload_texts do literals[i] = quote(payload_texts[i]) end
        local body = runtime:gsub("^return ", "", 1)
        return table.concat({
            ((options.dialect == "luau" or options.dialect == "lua52" or options.dialect == "lua53" or options.dialect == "cfxlua") and "local unpack = table.unpack or unpack local getfenv = getfenv or function() return _G end local setfenv = setfenv or function(f) return f end\n" or ""),
            ((options.bind_strings and not native_strings or options.stateful_decode and not native_strings) and "local __ek=0; pcall(function() local h=tostring({}):match('0x(%x+)') or '0' local r=tonumber(h,16) or 0 local t=os and os.time and os.time() or 0 __ek=r+t end)\n" or ""),
            "local __env=((type(getfenv)=='function' and getfenv(0)) or _G) if __env==nil then error('protected chunk needs its host') end\n",
            "local __cfn; if type(debug)=='table' and type(debug.getinfo)=='function' then local __i=debug.getinfo(1,'f'); if __i then __cfn=__i.func end end\n",
            -- The same frame contract the loader uses: hand out one text, drop
            -- it, never assemble the payload.
            "local __r={", table.concat(literals, ","), "} local __g={", table.concat(payload_digests, ","),
            "} local __l={", table.concat(payload_lens, ","), "}\n",
            "local __nf=function(i) local t=__r[i] if not t then return nil end __r[i]=nil return t end\n",
            "local __vm=(", body, ")(__nf,__g,__l,0,__env,__cfn" .. ((options.bind_strings and not native_strings or options.stateful_decode and not native_strings) and ",nil,nil,nil,nil,nil,nil,nil,__ek" or "") .. ")\n",
            "return __vm(...)\n",
        })
    end

    -- The VM itself is shipped the same way as the program: base64 with its own
    -- alphabet, scrambled with its own key and fingerprinted. What is left in
    -- the artifact is a loader (decoder + loadstring) and two opaque literals.
    local runtime_alphabet_chars = {}
    for i = 1, #B64_POOL do runtime_alphabet_chars[i] = B64_POOL:sub(i, i) end
    for i = #runtime_alphabet_chars, 2, -1 do
        local j = rand(i)
        runtime_alphabet_chars[i], runtime_alphabet_chars[j] = runtime_alphabet_chars[j], runtime_alphabet_chars[i]
    end
    local runtime_sep = B64_SEPS[rand(#B64_SEPS)]
    local runtime_gap = 8 + rand(5)
    local runtime_alphabet = table.concat(runtime_alphabet_chars) .. runtime_sep

    -- Chained layers: part j+1's key derives from part j's plaintext digest, so
    -- parts decode only in order. (Nested stages --payload-stages wrap the
    -- finished payload instead; measured at ~1.0x/level, see the wrap below.)
    local layers = tonumber(options.layers) or 3
    layers = math.floor(layers)
    if layers < 1 then layers = 1 elseif layers > 8 then layers = 8 end
    for i = 1, #slice_texts do
        slice_texts[i] = rename_native_calls(slice_texts[i], options.native and options.native.names)
    end
    -- --bind-digest: two tiny canary slices are appended after the runtime
    -- slices (before packing, so the same rename passes apply). They exist
    -- only so the loader's classifier can fingerprint two more, distinct
    -- chunks on the host and tell a lying dump (constant, or broken) apart
    -- from a foreign-cell host (working dumps, different bytes) without ever
    -- trusting the host blindly. Their contents are irrelevant to semantics;
    -- fixed per build-tool version, never referenced by the VM.
    if options.bind_digest then
        slice_texts[#slice_texts + 1] = "return function(...) return select('#', ...) end\n"
        slice_texts[#slice_texts + 1] = "return function() local t = {} for i = 1, 3 do t[i] = i * 2 end return t[2] end\n"
    end
    -- --native-runtime: the interpreter itself is baked into the module (the
    -- builder writes native/ox_rt.inc and the module is rebuilt from it), so its
    -- chain key is derived from the module secret instead of a number in the
    -- file. Nothing in the artifact can decode the interpreter, and the artifact
    -- carries no interpreter blob at all.
    local native = options.native
    local native_runtime = (native and native.key_base and native.runtime) or nil
    if native_runtime then
        if options.hide_runtime == false then
            error("native runtime needs the hidden runtime (drop --no-hide-runtime)", 3)
        end
        if type(native.rt_key) ~= "number" or type(native.rt_salt) ~= "string"
            or #native.rt_salt ~= 16 then
            error("native runtime needs native.rt_key and a 16-byte native.rt_salt", 3)
        end
    end
    local runtime_key = native_runtime and native.rt_key or rand(2147483646)
    local runtime_digest_key = rand(2147483646)
    -- --bind-digest: fingerprint the exact function this host compiles each
    -- slice to, plus the two canaries that classify a foreign host. The dumps
    -- are taken here, on the build host, and baked as loader constants; the
    -- runtime recomputes them with the host's string.dump and classifies any
    -- mismatch (see the __bdc helper in the loader). Stored on options because
    -- emit() is at LuaJIT's local ceiling.
    if options.bind_digest then
        if options.secure_online or options.pure_online
            -- payload_stages is normalized further down; at this point it is
            -- the raw option (or nil), which is what resolve enforces.
            or (tonumber(options.payload_stages) or 1) > 1
            or options.hide_runtime == false
            or (options.native and (options.native.loader or options.native.runtime
                or options.native.payload or options.native.online)) then
            -- Refused loudly at option resolution; belt and braces here so a
            -- caller that bypasses resolve_options cannot get half a check.
            error("bind_digest cannot be used with native_loader, native_runtime, "
                .. "native_payload, online builds, payload_stages > 1 or the visible "
                .. "runtime", 3)
        end
        -- Inline, not via a module-level helper: emit() is at LuaJIT's
        -- 60-upvalue ceiling and may not take a new one. Dumps happen here,
        -- after every pass that rewrites slice text, so the fingerprints
        -- match the bytes the host will compile.
        local bake = {}
        for i = 1, #slice_texts do
            local chunk = assert(loadstring(slice_texts[i], "=binddigest" .. i))
            -- The host recompiles the slice from the same bytes, but LuaJIT's
            -- dump orders the string-constant and local tables by a
            -- per-process hash seed, so the raw dump bytes differ between
            -- processes (verified: same host, same binary, same source, two
            -- dump bytes streams of equal length, differing in name order).
            -- Fingerprint the byte histogram instead (djb2 over the bytes in
            -- increasing order, exactly djb2 over the sorted dump): identical
            -- on every process of a given build host. Keys and order are
            -- spelled to match the loader's copy in __bdc.
            local dt = string.dump(chunk, true)
            local cnt = {}
            for j = 1, #dt do local b = dt:byte(j) cnt[b] = (cnt[b] or 0) + 1 end
            local h = 5381
            for b = 0, 255 do
                local n = cnt[b]
                if n then for _ = 1, n do h = (h * 31 + b + runtime_digest_key) % 2147483647 end end
            end
            bake[i] = h
        end
        options.bind_digest_bake = bake
    end
    -- Slice base keys: slice 0 starts at runtime_key, each later slice derives
    -- from the previous by a fixed step (ox_rt_slice_key in native/ox.c mirrors
    -- this). Slices are fetched in an order the builder cannot know, so no
    -- slice may chain from another slice's digest.
    local function rt_slice_key(i)
        local k = runtime_key
        for j = 0, i - 1 do
            k = (k * 131 + (j * 40503 + 7)) % 2147483647
            if k == 0 then k = 1 end
        end
        return k
    end
    local runtime_blobs, runtime_sizes, runtime_digests = {}, {}, {}
    local slice_first, slice_frames, slice_keys, slice_off = {}, {}, {}, {}
    for si, text in ipairs(slice_texts) do
        local packed = pack_blob(text)
        local part_len = math.ceil(#packed / layers)
        local layer_key = rt_slice_key(si - 1)
        local first = #runtime_sizes + 1
        slice_first[si] = first
        slice_keys[si] = layer_key
        for index = 1, layers do
            local from = (index - 1) * part_len + 1
            local part = packed:sub(from, from + part_len - 1)
            if #part > 0 then
                local digest = payload_digest(part, runtime_digest_key)
                -- Each part ends with the separator: the parts are concatenated
                -- into one literal below, and without it the tail segment of
                -- one part (up to gap-1 symbols) merges with the head segment
                -- of the next (up to gap), an alphanumeric run long enough to
                -- trip the very signature the separator exists to break.
                -- Offsets and the runtime digest are computed from these same
                -- strings, and the decoder skips separators, so this is free.
                runtime_blobs[#runtime_blobs + 1] = b64_encode(xor_bytes(part, layer_key), runtime_alphabet, runtime_sep, runtime_gap) .. runtime_sep
                runtime_sizes[#runtime_sizes + 1] = #part
                runtime_digests[#runtime_digests + 1] = digest
                layer_key = (layer_key * 131 + digest) % 2147483647
                if layer_key == 0 then layer_key = 1 end
            end
        end
        slice_frames[si] = #runtime_sizes - first + 1
    end
    local part_off = {}
    do
        local at = 0
        for si = 1, #slice_texts do
            slice_off[si] = at
            for j = slice_first[si], slice_first[si] + slice_frames[si] - 1 do
                part_off[j] = at
                at = at + #runtime_blobs[j]
            end
        end
        slice_off[#slice_texts + 1] = at
        part_off[#runtime_blobs + 1] = at
    end
    local fetch_fullmask = 2 ^ #slice_texts - 1
    local runtime_sum = payload_digest(table.concat(runtime_blobs), runtime_digest_key)
    -- The C header the module is rebuilt from. Written by the caller (it owns
    -- the filesystem), returned here because only the emitter knows the packing.
    local native_inc, payload_inc, payload_data
    if native_runtime then
        native_inc = render_runtime_inc(native, table.concat(runtime_blobs),
            runtime_alphabet, runtime_sizes, runtime_digests, runtime_digest_key,
            slice_first, slice_frames, slice_off)
    end
    -- The program key is derived from the runtime digest: patching one blob
    -- without the other produces garbage instead of a working script.
    local payload_key = (payload_key_base + runtime_sum + bind_offset + emu_offset + (options.precheck and options.precheck.offset or 0) + (options.tamper_probes and options.tamper_probes.offset or 0)) % 2147483647
    if payload_key == 0 then payload_key = 1 end
    local payload_texts, payload_digests, payload_lens = frame_payload((options.deser_vm and superops.deser_pack or pack_payload)(constants, prototypes, compiler_payload, append_payload, opcode_pairs, seed, vpool, vdesc, line_mode == "exact", fuse.secure, proto_alias), payload_key, payload_digest_key, payload_frames, b64_alphabet, b64_sep, b64_gap)
    -- One text per frame in the artifact; the concatenation exists only for
    -- the two consumers that cannot slice by frame: the module header
    -- (--native-payload) and the pairing digest the artifact keeps.
    local payload_blob = table.concat(payload_texts)
    local payload_sum = payload_digest(payload_blob, payload_digest_key)

    -- Nested stages (--payload-stages N): stage N carries stage N+1 as raw
    -- data frames, not as text. Frame 1 of every outer stage is a bootstrap
    -- chunk (marked "LPSTG1:") that calls the loader's __lp_stage(): it
    -- concatenates frames 2..k-1 into the next stage's LPP1 blob, mounts or
    -- parses it, and hands back that stage's first frame -- the next
    -- bootstrap, or the program itself. The last frame carries the next
    -- stage's frame digests (the runtime factory takes them per call, and
    -- the loader cannot recompute them without decoding). The rejected
    -- first implementation carried the inner blob as escaped text inside the
    -- outer chunk source and paid 1.6x per level (47 -> 103 -> 147 -> 221
    -- KB); as data frames a level costs a header, a meta frame and a few
    -- hundred bytes of bootstrap, so the growth is ~1.0x per level.
    -- Normalized into the options table, not a local: emit is at LuaJIT's
    -- 200-local limit and this is not the place to spend one.
    options.payload_stages = math.floor(tonumber(options.payload_stages) or 1)
    if options.payload_stages < 1 then options.payload_stages = 1
    elseif options.payload_stages > 8 then options.payload_stages = 8 end
    if options.payload_stages > 1 then
        payload_texts, payload_digests, payload_lens = stage_wrap_texts(
            payload_texts, payload_digests, payload_lens, payload_digest_key, options.payload_stages)
        payload_blob = table.concat(payload_texts)
        payload_sum = payload_digest(payload_blob, payload_digest_key)
    end

    -- Loader gets the same treatment as the rest (CFF state machine, renames, mangled
    -- literals); with --native-loader the decoder moves into the module instead.
    local native_loader = native and native.key_base and native.loader and not native_runtime
    if native_loader and options.hide_runtime == false then
        error("native loader needs the hidden runtime (drop --no-hide-runtime)", 3)
    end
    -- An embedded module travels compressed (LZSS, then base64 with the
    -- runtime's own alphabet: ~55% of the raw DLL) and the packing happens
    -- here, before the loader statements, because the literal rides with the
    -- decoder that consumes it (see below) instead of with the module plumbing
    -- further down. Nothing here adds a local: emit() is at LuaJIT's 200-local
    -- ceiling, so the results ride on the `native` table.
    -- The signed message is the alphabet, the packed length and the packed
    -- text, separated by '|': exactly the inputs the loader feeds to the
    -- base64 reader (the alphabet's 65th byte is the separator it drops) and to
    -- the LZSS reader (the length is where it stops, since base64 pads the last
    -- group and the LZSS stream has no trailer to absorb it). Unpacking is a
    -- pure function of those three, so the module bytes are covered
    -- transitively, and the loader can verify before __unblob parses a byte --
    -- embedded_load_source builds the same string, in that order.
    if native and native.embedded then
        native.embed_packed = pack_blob(native.embedded)
        native.embed_size = #native.embed_packed
        native.embed_text = b64_encode(native.embed_packed, runtime_alphabet, runtime_sep, runtime_gap)
        native.embed_blob = quote(native.embed_text)
        if native.embed_sign_seed then
            native.embed_sig = require("tools.ed25519").sign(native.embed_sign_seed,
                require("tools.sha256").sha256(runtime_alphabet .. "|" ..
                    tostring(native.embed_size) .. "|" .. native.embed_text))
        end
        if native.embedded32 then
            native.embed_packed32 = pack_blob(native.embedded32)
            native.embed_size32 = #native.embed_packed32
            native.embed_text32 = b64_encode(native.embed_packed32, runtime_alphabet,
                runtime_sep, runtime_gap)
            native.embed_blob32 = quote(native.embed_text32)
            if native.embed_sign_seed then
                native.embed_sig32 = require("tools.ed25519").sign(native.embed_sign_seed,
                    require("tools.sha256").sha256(runtime_alphabet .. "|" ..
                        tostring(native.embed_size32) .. "|" .. native.embed_text32))
            end
        end
    end

    local loader_stmts = {}
    if native_runtime then
        -- No layers, no keys, no sizes: all of that lives in the module now.
        -- The alphabet stays only when the module itself is shipped inside the
        -- artifact and its bytes still travel as base64.
        if native.embedded then
            loader_stmts[#loader_stmts + 1] = "__a=" .. b64_literal(runtime_alphabet)
        end
        loader_stmts[#loader_stmts + 1] = "__d=" .. tostring(runtime_sum)
    else
        loader_stmts[1] = "__r=" .. quote(table.concat(runtime_blobs)) ..
            " __a=" .. b64_literal(runtime_alphabet)
        loader_stmts[2] = "__n={" .. table.concat(runtime_sizes, ",") .. "}" ..
            " __g={" .. table.concat(runtime_digests, ",") .. "}" ..
            " __dk=" .. tostring(runtime_digest_key) .. " __d=" .. tostring(runtime_sum) ..
            " __so={" .. table.concat(slice_first, ",") .. "}" ..
            " __sc={" .. table.concat(slice_frames, ",") .. "}" ..
            " __sk={" .. table.concat(slice_keys, ",") .. "}" ..
            " __bo={" .. table.concat(part_off, ",") .. "}"
    end
    -- `pcall` and `error` are read from the environment under names built from
    -- bytes, before any other statement runs: a wrapper installed by the host
    -- replaces what the loader would otherwise call by its literal name, and a
    -- text rule for the identifier finds nothing either.
    -- `pcall` and `error` are read from the environment under names built from
    -- bytes, before any other statement runs: a wrapper installed by the host
    -- replaces what the loader would otherwise call by its literal name, and a
    -- text rule for the identifier finds nothing either. A host whose `_G`
    -- carries neither -- a Luau-shaped environment, where the stdlib is the
    -- script's own lexical global and not an entry in `_G` -- falls back to the
    -- environment captured by `getfenv(0)`, spelled the same way. The visible
    -- runtime keeps the lexical fallback spelled as the global (plain words
    -- are what a readable build is for); the hidden runtime gets the whole
    -- chain spelled with byte-assembled names and nil-`_G` guards, because a
    -- hidden build binds every free builtin word to a per-build parameter
    -- and the invocation would carry the word to disk. The reference lua51
    -- dialect keeps the original byte-assembled lookup alone when the runtime
    -- is visible (its artifact stays as it was).
    -- The hidden branch assigns __gf/__tp/__env0/__pc/__er without `local`:
    -- after the dispatcher shuffle each loader statement is a sibling branch,
    -- so a local declared here would not be in scope for the branches that
    -- read them. __gf/__tp/__env0 are file-locals of the loader itself
    -- (declared below); __pc/__er always were.
    if options.hide_runtime == false and options.dialect == "lua51" then
        table.insert(loader_stmts, 1,
            "__pc=_G[" .. name_expression("pcall", rand) .. "] __er=_G[" .. name_expression("error", rand) ..
            "] if type(__pc)~='function' or type(__er)~='function' then error('protected chunk needs its host') end")
    elseif options.hide_runtime == false then
        table.insert(loader_stmts, 1,
            "__pc=((_G and _G[" .. name_expression("pcall", rand) .. "]) or pcall) __er=((_G and _G[" .. name_expression("error", rand) ..
            "]) or error) if type(__pc)~='function' or type(__er)~='function' then error('protected chunk needs its host') end")
    else
        table.insert(loader_stmts, 1,
            -- A lying host answers a truthy getfenv: binding the run to it
            -- hands the payload's globals to the lie (mockenv's lying-host
            -- case). When _G carries `type`, veto a getfenv that is not a
            -- function and fall back to the _G route; when _G does not carry
            -- `type` (a bag with only getfenv, the shape this route exists
            -- for) nothing can be disproven, so __gf is trusted as before.
            "__gf=(_G and _G[" .. name_expression("getfenv", rand) .. "]) " ..
            "__tp=(_G and _G[" .. name_expression("type", rand) .. "]) " ..
            "if __gf and __tp and __tp(__gf)~='function' then __gf=nil end " ..
            "__env0=((__gf and __gf(0)) or _G) " ..
            "__pc=((_G and _G[" .. name_expression("pcall", rand) .. "]) or (__env0 and __env0[" .. name_expression("pcall", rand) .. "])) " ..
            "__er=((_G and _G[" .. name_expression("error", rand) .. "]) or (__env0 and __env0[" .. name_expression("error", rand) .. "])) " ..
            -- On an _G-bag host where the stdlib is captured, `type` may not
            -- be reachable yet, so the guard must not call it: raw nil
            -- compares reach the documented refusal without any builtin.
            "if __pc==nil or __er==nil then error('protected chunk needs its host') end")
    end
    -- With the interpreter in the module there is nothing left to decode in
    -- Lua; only an embedded module still needs the base64 reader for its bytes.
    local need_decoders = true
    if native_runtime then
        need_decoders = native.embedded and true or false
    elseif native_loader and not native.embedded then
        need_decoders = false
    end
    if need_decoders then
        -- The embedded module's blob literal rides in the decoder's own
        -- statement: the loader has to authenticate the text before anything
        -- decodes it, and a statement is the unit the loader shuffler moves,
        -- so keeping the two in one statement is what stops a layout pass from
        -- separating the blob from the reader (and from the verifier that runs
        -- between them).
        loader_stmts[#loader_stmts + 1] =
            ((native_loader or native_runtime) and
                ("__b64=(function()\n" .. B64_SOURCE .. "\nreturn __b64 end)()") or
                ("__b64,__desc,__dig,__unblob=(function()\n" .. spelled_decode_source ..
                    "\nreturn __b64,__desc,__dig,__unblob end)()")) ..
            ((native and native.embedded) and
                (" __emb=" .. native.embed_blob ..
                    (native.embed_blob32 and (" __emb32=" .. native.embed_blob32) or "")) or "")
    end
    -- An embedded module travels compressed (LZSS + base64 is smaller than
    -- base64 alone: 25 880 -> ~15 KB for the demo's libox.so), and the native
    -- loader path emits no decoders of its own, so the LZSS pair goes in here.
    if native and native.embedded and (native_loader or native_runtime) then
        loader_stmts[#loader_stmts + 1] =
            "__unblob=(function()\n" .. LZ_SOURCE .. "\nreturn __unblob end)()"
    end
    -- `loadstring` is read from the environment under a name built from bytes,
    -- with `load` as the 5.2+ fallback: a text rule for the identifier finds
    -- nothing, and the read does not look like a plain global access either.
    -- `loadstring` is read from the environment under a name built from bytes,
    -- with `load` as the 5.2+ fallback and, after those, Garry's Mod's
    -- `CompileString(src, identifier, handleErrors)` -- the one string compiler
    -- GLua exposes (loadstring/load do not exist there). Every candidate is
    -- tried as a `_G` entry under a byte-assembled name first, then as a
    -- lexical global (the Luau-shaped environment); the CompileString adapter
    -- matches the GLua contract (a function, or nil plus the compiler's
    -- message) so the rest of the loader cannot tell the shapes apart. Hosts
    -- with no compiler at all keep the loud refusal.
    if options.hide_runtime == false then
        if options.anti_debug then
            -- --anti-debug needs to tell our own CompileString adapter apart
            -- from a host wrapper around loadstring: the adapter is marked
            -- here, in the chunk-scope local the header declares (__ld_adapter);
            -- flatten_loader keeps execution order logical but block-scopes a
            -- `local` to its branch, so the flag cannot be a local in this
            -- statement -- it has to come from the chunk scope.
            loader_stmts[#loader_stmts + 1] =
                "local __adf=(function() local __cs=(_G and _G[" .. name_expression("CompileString", rand) .. "]) or CompileString" ..
                " if type(__cs)=='function' then return function(__s,__n) return __cs(__s,__n or 'chunk',false) end end end)()" ..
                " __ld=((_G and _G[" .. name_expression("loadstring", rand) .. "]) or (_G and _G[" ..
                name_expression("load", rand) .. "]) or loadstring or load or __adf)" ..
                " __ld_adapter=(__adf~=nil and __ld==__adf)" ..
                " if type(__ld)~='function' then error('protected chunk needs loadstring') end"
        else
            loader_stmts[#loader_stmts + 1] =
                "__ld=((_G and _G[" .. name_expression("loadstring", rand) .. "]) or (_G and _G[" ..
                name_expression("load", rand) .. "]) or loadstring or load" ..
                " or (function() local __cs=(_G and _G[" .. name_expression("CompileString", rand) .. "]) or CompileString" ..
                " if type(__cs)=='function' then return function(__s,__n) return __cs(__s,__n or 'chunk',false) end end end)()" ..
                ") if type(__ld)~='function' then error('protected chunk needs loadstring') end"
        end
    else
        -- Hidden builds: every name is byte-assembled and nil-`_G` guarded; a
        -- host without any string compiler gets the documented refusal. The
        -- `getfenv`-captured environment from the first statement is the
        -- fallback for hosts whose stdlib lives there instead of in `_G`.
        if options.anti_debug then
            loader_stmts[#loader_stmts + 1] =
                "local __csf=(function() local __cs=((_G and _G[" .. name_expression("CompileString", rand) .. "]) or (__env0 and __env0[" .. name_expression("CompileString", rand) .. "]))" ..
                " if type(__cs)=='function' then return function(__s,__n) return __cs(__s,__n or 'chunk',false) end end end)() " ..
                "__ld=((_G and _G[" .. name_expression("loadstring", rand) .. "]) or (_G and _G[" .. name_expression("load", rand) .. "])" ..
                " or (__env0 and __env0[" .. name_expression("loadstring", rand) .. "]) or (__env0 and __env0[" .. name_expression("load", rand) .. "]) or __csf)" ..
                " __ld_adapter=(__csf~=nil and __ld==__csf)" ..
                " if type(__ld)~='function' then error('protected chunk needs loadstring') end"
        else
            loader_stmts[#loader_stmts + 1] =
                "local __csf=(function() local __cs=((_G and _G[" .. name_expression("CompileString", rand) .. "]) or (__env0 and __env0[" .. name_expression("CompileString", rand) .. "]))" ..
                " if type(__cs)=='function' then return function(__s,__n) return __cs(__s,__n or 'chunk',false) end end end)() " ..
                "__ld=((_G and _G[" .. name_expression("loadstring", rand) .. "]) or (_G and _G[" .. name_expression("load", rand) .. "])" ..
                " or (__env0 and __env0[" .. name_expression("loadstring", rand) .. "]) or (__env0 and __env0[" .. name_expression("load", rand) .. "]) or __csf)" ..
                " if type(__ld)~='function' then error('protected chunk needs loadstring') end"
        end
    end

    if options.anti_debug then
        -- A host that wraps `pcall` or `error` in Lua sees every message the
        -- runtime raises and can swallow the guard. string.dump only succeeds
        -- on Lua functions, so a wrapper is visible: the key is shifted and the
        -- payload reads as damaged, with no message naming the reason.
        table.insert(loader_stmts, 4,
            "do local __wf=string[" .. name_expression("dump", rand) .. "] if type(__wf)=='function' then"
            .. " if __pc(__wf,__pc) or __pc(__wf,__er) then __d=" .. mba_add("__d", "1") .. " end end end")
    end

    -- Everything the module needs is loaded here, before the digest is taken:
    -- with --native-loader the runtime digest comes back from the module.
    local native_setup = nil
    if native and native.key_base then
        if type(native.salt) ~= "string" or #native.salt ~= 16 then
            error("native.salt must be 16 bytes", 3)
        end
        native_setup = {}
        -- The cdef names only the symbols this build calls. The whole API in
        -- every artifact was a free map: a tracer that dumps the string learns
        -- which entry points exist and what they take, including features the
        -- build does not use. Trimming costs nothing at run time and removes
        -- that map; `ox_lease_until`, which no build called, is gone entirely.
        local cdef = {
            "uint32_t ox_abi(void);",
            "int ox_open(const uint8_t*,size_t,uint32_t,uint32_t*);",
            "int ox_guard(void);",
            "int ox_step(uint32_t,uint32_t*);",
            "int ox_vstr(const uint8_t*,size_t,uint32_t,uint32_t,uint32_t,uint8_t*,size_t,size_t*);",
            "uint32_t ox_build_expires(void);",
        }
        if native.license then
            cdef[#cdef + 1] = "int ox_check(const uint8_t*,size_t,const uint8_t*,size_t);"
            cdef[#cdef + 1] = "int ox_beat(uint32_t);"
        end
        if native.activate then
            cdef[#cdef + 1] = "int ox_hwid(uint8_t*);"
            cdef[#cdef + 1] = "int ox_activation_nonce(uint8_t*);"
            cdef[#cdef + 1] =
                "int ox_activate(const uint8_t*,size_t,uint32_t,const uint8_t*,uint32_t*);"
            cdef[#cdef + 1] =
                "int ox_activate_cached2(const uint8_t*,size_t,uint32_t,uint32_t,uint32_t," ..
                "const uint8_t*,uint32_t*);"
            cdef[#cdef + 1] =
                "int ox_cache_seal(const uint8_t*,size_t,uint32_t,uint32_t,uint8_t*);"
            cdef[#cdef + 1] = "int ox_lease_lapsed(uint32_t);"
        end
        if native.reader then
            cdef[#cdef + 1] = "void ox_taint(uint32_t);"
        end
        if native_loader then
            cdef[#cdef + 1] =
                "int ox_unpack(const uint8_t*,size_t,const uint32_t*,size_t," ..
                "const uint32_t*,const char*,size_t,uint32_t,uint32_t," ..
                "uint8_t*,size_t,size_t*,uint32_t*);"
        end
        if native_runtime then
            cdef[#cdef + 1] = "int ox_runtime_chunk(uint32_t,uint8_t*,size_t,size_t*,uint32_t*);"
        end
        if native.payload then
            cdef[#cdef + 1] = "int ox_frames(uint32_t*,uint32_t*);"
            cdef[#cdef + 1] = "int ox_frame(uint32_t,uint8_t*,size_t,size_t*);"
            if options.payload_stages > 1 then
                -- Staged compiled-in payloads mount the next stage over this
                -- one; the payload header carries OX_ONLINE_PAYLOAD so the
                -- export exists.
                cdef[#cdef + 1] = "int ox_payload_mount(const uint8_t*,size_t);"
            end
        end
        if native.online then
            cdef[#cdef + 1] = "int ox_payload_mount(const uint8_t*,size_t);"
            cdef[#cdef + 1] = "int ox_frames(uint32_t*,uint32_t*);"
            cdef[#cdef + 1] = "int ox_frame(uint32_t,uint8_t*,size_t,size_t*);"
        end
        if native.secure then
            -- --secure-online: the whole LPACT2 exchange is these five calls.
            -- Every key stays on the module's side of them.
            cdef[#cdef + 1] = "int ox_secure_nonce(uint8_t*);"
            cdef[#cdef + 1] = "int ox_secure_keypair(uint8_t*,uint8_t*);"
            cdef[#cdef + 1] =
                "int ox_secure_unwrap(const uint8_t*,size_t,uint32_t," ..
                "const uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*," ..
                "const uint8_t*);"
            cdef[#cdef + 1] =
                "int ox_secure_pay_auth(const uint8_t*,uint32_t,uint8_t*);"
            cdef[#cdef + 1] =
                "int ox_secure_payload_mount(const uint8_t*,const uint8_t*," ..
                "const uint8_t*,size_t);"
        end
        if native.num then
            cdef[#cdef + 1] = "int ox_num_info(uint32_t*,uint32_t*);"
            cdef[#cdef + 1] = "int ox_num(uint32_t,double*,uint32_t,uint32_t,uint32_t*);"
        end
        if native.names then
            -- The module exports the names from ox_names.h, not ox_open & co. The
            -- same map renames these declarations and the calls in the loader, so
            -- the artifact and the module cannot drift apart; a module built
            -- without the header fails the probe below with the same message as
            -- an ABI clash.
            --
            -- rename_native_calls() proves the map covers what the artifact
            -- calls before any of this reaches the loader, so nothing is
            -- renamed here that the module cannot answer.
            for i = 1, #cdef do
                for name, alias in pairs(native.names) do
                    cdef[i] = (cdef[i]:gsub("%f[%w_]" .. name .. "%f[^%w_]", alias))
                end
            end
        end
        native_setup[#native_setup + 1] = table.concat({
            "__ff=require('ffi') if type(__ff)~='table' then error('native module required') end",
            " pcall(__ff.cdef,[[", table.concat(cdef, " "), "]])",
            native.embedded and (" pcall(__ff.cdef,[[" .. EMBED_CDEF[1] ..
                "]]) pcall(__ff.cdef,[[" .. EMBED_CDEF[2] .. "]])") or "",
            " __ns=", quote(native.salt), " __nk=__ff.new('uint32_t[1]')",
        })
        if native.payload or native.online then
            -- The payload lives in the module, one frame per call: the artifact
            -- asks for a frame's length, allocates just that, and never holds
            -- more than one frame's text. The pairing digest is answered by
            -- ox_frames(), so a module from another build is refused before any
            -- frame is read.
            native_setup[#native_setup + 1] = table.concat({
                " __ps=", tostring(payload_sum),
                -- Online (--online-payload): __mount is defined in the
                -- activation stanza below, not here: loader statements are
                -- shuffled into a state machine, and the stanza is the one
                -- place whose internal order (define, then use) is kept.
                -- Everything here is inside the closure on purpose: the loader's
                -- statements are emitted as a shuffled state machine, so a check
                -- written as a statement could run before the module is loaded.
                -- A function body is not reordered, and the first frame is asked
                -- for only after the module is there.
                " __pl=function(i)",
                " local __nc=__ff.new('uint32_t[1]') local __nd=__ff.new('uint32_t[1]')",
                " if not __pn then",
                -- Online fallback: a start that ran on the cached lease never
                -- fetched, so the blob comes from the cache file beside the
                -- lease. Mounted in the activation stanza, this is skipped.
                native.online and table.concat({
                    "  if not __pom then",
                    "   local __cf=io.open(__pcc or '','rb')",
                    "   if __cf then local __pd=__cf:read('*a') __cf:close()",
                    "    if __mount(__pd)==0 then __pom=1 end __pd=nil end end",
                    "  if not __pom then error('damaged payload') end",
                }) or "",
                "  if __nx.ox_frames(__nc,__nd)~=0 then error('native module has no payload') end",
                "  if tonumber(__nd[0])~=__ps then error('damaged payload') end",
                "  __pn=tonumber(__nc[0]) end",
                " if i>__pn then return nil end",
                " local __bc=__ff.new('size_t[1]')",
                " local __rc=__nx.ox_frame(i-1,nil,0,__bc)",
                " if __rc~=2 then error('damaged payload') end",
                " local __bb=__ff.new('uint8_t[?]',tonumber(__bc[0]))",
                " __rc=__nx.ox_frame(i-1,__bb,tonumber(__bc[0]),__bc)",
                " if __rc~=0 then error('damaged payload') end",
                " return __ff.string(__bb,tonumber(__bc[0])) end",
                -- Staged compiled-in payloads mount each next stage over this
                -- one; the module carries ox_payload_mount only when the
                -- payload header defined OX_ONLINE_PAYLOAD (the emitter asks).
                (options.payload_stages > 1 and native.payload and not native.online)
                    and " __mount=function(s) if not __nx.ox_payload_mount then return -1 end local b=__ff.new('uint8_t[?]',#s) __ff.copy(b,s,#s) local rc=__nx.ox_payload_mount(b,#s) __ff.fill(b,#s,0) return rc end" or "",
            })
        end
        if native.embedded then
            -- The blob literal is emitted with the decoders above (the loader
            -- reads it from there); what is left here is the verification and
            -- the module plumbing.
            -- --native-embed-sign: the signature is over the packed text, the
            -- alphabet and the length (computed above, with the packing);
            -- the verifier is the sha256/ed25519 sources, inlined as one local,
            -- with ed25519's require("tools.sha512") bound to the copy beside
            -- it. One signature per blob: a dual embed signs both DLLs. The
            -- sources are module-level reads of tools/ed25519.lua and friends,
            -- so a missing one is a broken checkout, not an option -- a build
            -- that asked for authentication never quietly ships without it.
            if native.embed_sign_seed and not (embedded_ed25519_source
                and embedded_sha256_source and embedded_sha512_source) then
                error("native embed signing needs the inlined verifier sources", 3)
            end
            local check
            if native.embed_sig and native.embed_pub
                and embedded_ed25519_source and embedded_sha256_source
                and embedded_sha512_source then
                local ed_src = embedded_ed25519_source:gsub(
                    'require%("tools%.sha512"%)', "__sha512")
                check = {
                    setup = "local __sha512=(function()" .. embedded_sha512_source .. " end)()\n" ..
                        "local __sha256=(function()" .. embedded_sha256_source .. " end)()\n" ..
                        "local __ed=(function()" .. ed_src .. " end)()\n",
                    pub = native.embed_pub,
                    sig = native.embed_sig,
                    sig32 = native.embed_sig32,
                }
            end
            native_setup[#native_setup + 1] = embedded_load_source(
                native.temp_name or "ox.tmp", NATIVE_ABI, native.embed_size, check,
                native.temp_name32, native.embed_size32)
        else
            -- The module travels next to the artifact, so that is where it is
            -- looked for first: the directory of the running script, the
            -- directory of the chunk (when the host names it), the process
            -- directory, and then -- as a last resort, for trees that keep the
            -- module somewhere else -- the path the build used. The build path
            -- never comes first: a stale module left at the builder's path must
            -- not shadow the one shipped next to the artifact.
            local lib_name = native.lib or "ox"
            local candidates = { "__nq[#__nq+1]='./'..__np" }
            if native.lib32 then
                -- Dual-bitness pair: the last-resort candidate is picked by
                -- the same arch rule as the module name itself.
                local p64 = native.lib_path or lib_name
                local p32 = native.lib_path32 or native.lib32
                candidates[#candidates + 1] = "__nq[#__nq+1]=(__ff.arch=='x86') and "
                    .. quote(p32) .. " or " .. quote(p64)
            elseif native.lib_path and native.lib_path ~= lib_name then
                candidates[#candidates + 1] = "__nq[#__nq+1]=" .. quote(native.lib_path)
            end
            local np_init
            if native.lib32 then
                -- The loader picks by host bitness: most Windows LuaJITs are
                -- 32-bit and refuse an x64 DLL outright. Everything that uses
                -- __np below (the artifact/chunk directory candidates and the
                -- final load) follows the choice automatically.
                np_init = "__np=(__ff.arch=='x86') and " .. quote(native.lib32)
                    .. " or " .. quote(lib_name)
            else
                np_init = "__np=" .. quote(lib_name)
            end
            native_setup[#native_setup + 1] = table.concat({
                np_init, " __nq={}",
                " do local __p0=(type(arg)=='table') and arg[0] or nil",
                " if type(__p0)=='string' then",
                " local __dd=__p0:match('^(.*)[/\\\\]')",
                " if __dd then __nq[#__nq+1]=__dd..'/'..__np end",
                " end",
                " local __g=(type(debug)=='table' and type(debug.getinfo)=='function') and debug.getinfo or nil",
                " if __g then",
                " local __ok,__ii=pcall(__g,1,'S')",
                " if __ok and type(__ii)=='table' and type(__ii.source)=='string'",
                " and __ii.source:sub(1,1)=='@' then",
                " local __dd=__ii.source:sub(2):match('^(.*)[/\\\\]')",
                " if __dd then __nq[#__nq+1]=__dd..'/'..__np end",
                " end",
                " end",
                " " .. table.concat(candidates, " "),
                " end",
                " for __j=1,#__nq do if not __nx then",
                " local __ok3,__l3=pcall(__ff.load,__nq[__j]) if __ok3 then __nx=__l3 end",
                " end end __nq=nil",
                -- One ABI for the exports this artifact calls: a module from a
                -- different tree has to be named as such before any ox_* call,
                -- not fail later on a symbol that happens not to exist.
                -- A Lua table in the library's place is a mock: ffi.load
                -- hands back a userdata whose declared functions are cdata,
                -- never Lua closures. Refusing tables here closes the
                -- run-the-whole-artifact-against-stub-ox_* shortcut; the ABI
                -- number alone proved nothing, because a stub can return it.
                " if __nx and type(__nx.ox_abi)~='cdata' then error('native module mismatch') end",
                " if __nx and __nx.ox_abi()~=", tostring(NATIVE_ABI),
                " then error('native module mismatch') end",
                " if not __nx then local __ok2,__lib=pcall(__ff.load,__np)",
                " if not __ok2 then error('native module not found') end __nx=__lib",
                " if type(__nx.ox_abi)~='cdata' then error('native module mismatch') end",
                " if __nx.ox_abi()~=", tostring(NATIVE_ABI), " then error('native module mismatch') end end",
            })
        end
    end

    if native and native.names then
        -- A module built without ox_names.h has the old exports and the same ABI,
        -- so the version check cannot catch it. One lookup of a name only this
        -- build has turns that into the same clean message rather than a nil call
        -- three steps later -- and it is also what catches a module renamed from
        -- a different map, because the alias is drawn per build.
        native_setup[#native_setup + 1] = " if not __nx then error('native module not found') end" ..
            " if not pcall(function() return __nx." .. native.names.ox_open ..
            " end) then error('native module mismatch') end"
    end

    if native_runtime then
        for _, stmt in ipairs(native_setup) do
            loader_stmts[#loader_stmts + 1] = stmt
        end
        -- The module hands back the interpreter slices it was built with, one
        -- fetch at a time: slice 0 now, the compatibility slices only when
        -- the dispatcher first reaches for them. The digest ox_runtime_chunk
        -- answers with covers the whole packed region, so the pairing check
        -- against `__d` runs on the first fetch and every fetch after it.
        -- `__rd` starts at `__d`: the anti-debug wrapper shift above moves
        -- `__d` itself, so a wrapped host still poisons the payload key.
        loader_stmts[#loader_stmts + 1] = " __nx.ox_guard()"
        loader_stmts[#loader_stmts + 1] =
            "__fetch=function(i) local b=__ff.new('uint8_t[1]') local c=0" ..
            " local l=__ff.new('size_t[1]') local d=__ff.new('uint32_t[1]')" ..
            " local g=function() return __nx.ox_runtime_chunk(i,b,c,l,d) end" ..
            " local rc=g() local t=0" ..
            " while rc==2 and t<4 do t=t+1 c=tonumber(l[0]) if c<1 then c=1 end" ..
            " b=__ff.new('uint8_t[?]',c) rc=g() end" ..
            " if rc~=0 then error('damaged payload') end" ..
            " if tonumber(d[0])~=__d then error('damaged payload') end" ..
            " local __s=__ff.string(b,tonumber(l[0])) __ff.fill(b,tonumber(l[0]),0)" ..
            " local __fn=__ld(__s," .. quote(runtime_chunk_name) .. ") __s=nil return __fn() end" ..
            " __rd=__d"
    elseif native_loader then
        for _, stmt in ipairs(native_setup) do
            loader_stmts[#loader_stmts + 1] = stmt
        end
        -- The guard runs before anything is decoded: a failed check makes
        -- ox_unpack() refuse, so a tracer gets a "damaged payload" rather than
        -- the interpreter.
        loader_stmts[#loader_stmts + 1] = " __nx.ox_guard()"
        loader_stmts[#loader_stmts + 1] = table.concat({
            "__sn=__ff.new('uint32_t[?]',#__n) __sg=__ff.new('uint32_t[?]',#__n)",
            " for __i=1,#__n do __sn[__i-1]=__n[__i] __sg[__i-1]=__g[__i] end",
            " __fetch=function(i) local f=__so[i+1] local c=__sc[i+1]",
            " local bl=__r:sub(__bo[f]+1,__bo[f+c]) local cap=0",
            " for __j=f,f+c-1 do cap=cap+__n[__j] end",
            " local b=__ff.new('uint8_t[?]',cap>0 and cap or 1)",
            " local l=__ff.new('size_t[1]') local dg=__ff.new('uint32_t[1]')",
            " local g=function() return __nx.ox_unpack(bl,#bl,__sn+(f-1),c,__sg+(f-1),__a,#__a,__sk[i+1],__dk,b,cap,l,dg) end",
            " local rc=g() local t=0",
            " while rc==2 and t<4 do t=t+1 cap=tonumber(l[0]) b=__ff.new('uint8_t[?]',cap) rc=g() end",
            " if rc~=0 then error('damaged payload') end",
            " local m=__fmask or 0 local bt=2^i if m%(bt*2)<bt then m=m+bt end __fmask=m",
            " if m==" .. tostring(fetch_fullmask) .. " then __r=nil end",
            " local __s=__ff.string(b,tonumber(l[0])) __ff.fill(b,tonumber(l[0]),0) bl=nil" ..
            " local __fn=__ld(__s," .. quote(runtime_chunk_name) .. ") __s=nil return __fn() end",
            " __rd=__d",
        })
    else
        loader_stmts[#loader_stmts + 1] =
            "__fetch=function(i) local k=__sk[i+1] local p={}" ..
            " for __j=__so[i+1],__so[i+1]+__sc[i+1]-1 do" ..
            " local c=__desc(__b64(__r:sub(__bo[__j]+1,__bo[__j+1]),__a),k):sub(1,__n[__j])" ..
            " if __dig(c,__dk)~=__g[__j] then error('damaged payload') end" ..
            " p[#p+1]=c " .. mba_step("k", "__g[__j]") .. " if k==0 then k=1 end end" ..
            " local m=__fmask or 0 local bt=2^i if m%(bt*2)<bt then m=m+bt end __fmask=m" ..
            " if m==" .. tostring(fetch_fullmask) .. " then __r=nil end" ..
            " local __s=__unblob(table.concat(p)) for __j=1,#p do p[__j]='' end" ..
            " local __fn=__ld(__s," .. quote(runtime_chunk_name) .. ")" ..
            ((options.bind_digest and " if __bd then __bdc(__fn,i+1) end") or "") ..
            " __s=nil return __fn() end" ..
            " __rd=__d"
    end
    if bind_offset ~= 0 then
        -- The probe runs in the host environment and must produce exactly the
        -- value the build was made for; anything else leaves the frames
        -- undecodable, so a static parser cannot open the payload.
        loader_stmts[#loader_stmts + 1] = table.concat({
            "__bf=__ld(" , quote("return (" .. bind_probe .. ")"),
            ") __bv=nil if __bf then local __ok,__v=pcall(__bf) if __ok then __bv=tostring(__v) end end",
            " if __bv==nil then error('damaged payload') end",
            " __bind=" .. mba_add("2166136261", tostring(bind_salt)),
            " for __i=1,#__bv do " .. mba_step("__bind", "__bv:byte(__i)") .. " end",
        })
        loader_stmts[#loader_stmts + 1] = "__rd=" .. mba_add("__rd", "__bind")
    end

    for index, check in ipairs(emu_checks) do
        loader_stmts[#loader_stmts + 1] = table.concat({
            "__af=__ld(", quote("return (" .. check.expr .. ")"),
            ") __ab=nil if __af then local __ok,__v=pcall(__af) if __ok then __ab=tostring(__v) end end",
            " if __ab==nil then __ab='?' end",
            " __ae=" .. mba_add("2166136261", tostring(emu_salts[index])),
            " for __i=1,#__ab do " .. mba_step("__ae", "__ab:byte(__i)") .. " end",
            " __rd=" .. mba_add("__rd", "__ae"),
        })
    end

    if options.precheck then
        local precheck_entries = options.precheck.entries
        -- Phase 3b (--precheck): the marked functions travel as inline copies
        -- the host evaluates at startup; their returns digest into the payload
        -- key exactly like the probe and checks above. Every step degrades to
        -- a wrong digest, never to an error: a host that cannot reproduce the
        -- build-time answers gets a damaged payload, not a diagnostic.
        loader_stmts[#loader_stmts + 1] =
            "local __pe=__ld(" .. quote(require("tools.precheck").sandbox_chunk()) ..
            ") __penv=nil if __pe then" ..
            " local __ok,__e=pcall(__pe)" ..
            " if __ok and type(__e)=='table' then __penv=__e end end"
        for _, entry in ipairs(precheck_entries) do
            local block = table.concat({
                "local __pf=__ld(", quote(entry.bytes), ") local __pv='?'",
                " if __pf and __penv then",
                "  local __ok,__shim,__f=pcall(__pf)",
                "  if __ok and type(__f)=='function' and type(__shim)=='function' then",
                "   local __s=pcall(setfenv,__f,__penv)",
                "   if __s then",
                "    __penv[", quote(entry.name), "]=__f",
                "    local __cok,__rn,__res=pcall(__shim)",
                "    if __cok then",
                "     __pv=''",
                "     for __j=1,__rn do",
                "      local __v=__res[__j]",
                "      local __vt=type(__v)",
                "      if __vt=='nil' then __pv=__pv..'n|'",
                "      elseif __vt=='boolean' then __pv=__pv..(__v and 'b1|' or 'b0|')",
                "      elseif __vt=='number' then",
                "       if __v==__v and __v~=math.huge and __v~=-math.huge then",
                "        __pv=__pv..'d'..string.format('%.17g',__v)..'|'",
                "       end",
                "      elseif __vt=='string' then __pv=__pv..'s'..#__v..':'..__v..'|'",
                "      end",
                "     end",
                "    end",
                "   end",
                "  end",
                " end",
                " local __ph=", mba_add("2166136261", tostring(entry.salt)), " ",
                " for __i=1,#__pv do ", mba_step("__ph", "__pv:byte(__i)"), " end",
                " __rd=", mba_add("__rd", "__ph"),
            })
            loader_stmts[#loader_stmts + 1] = block
        end
    end

    if options.tamper_probes then
        -- Phase 3c (--tamper-probes): each requested probe travels as an
        -- inline chunk the host evaluates at startup; what the host observes
        -- digests into the payload key exactly like the checks above. The
        -- honest answer to every probe is `true`, which is what the builder
        -- folded. Every step degrades to a wrong digest, never to an
        -- error: a host whose behaviour differs gets a damaged payload, not
        -- a diagnostic. No probe text and no host identifier appears in the
        -- artifact (probe bodies byte-assemble every identifier they read).
        local probe_entries = options.tamper_probes.entries
        local probe_mod = require("tools.probes")
        for _, entry in ipairs(probe_entries) do
            local chunk = probe_mod.chunk(entry.name, options.dialect or "lua51")
            if not chunk then
                error("tamper-probes: probe '" .. tostring(entry.name) .. "' has no chunk for --dialect " .. tostring(options.dialect), 3)
            end
            local block = table.concat({
                "local __qf=__ld(", quote("return (function()\n" .. chunk .. "end)()"), ") local __qv='?'",
                " if __qf then local __ok,__v=pcall(__qf) if __ok and type(__v)=='boolean' then __qv=__v and 'true' or 'false' end end",
                " __qe=", mba_add("2166136261", tostring(entry.salt)),
                " for __i=1,#__qv do ", mba_step("__qe", "__qv:byte(__i)"), " end",
                " __rd=", mba_add("__rd", "__qe"),
            })
            loader_stmts[#loader_stmts + 1] = block
        end
    end

    -- Native key holder (native/ox.c). The artifact carries a salt and the
    -- module name, never the key: ox_open() mixes the module's embedded secret
    -- into __rd, and the payload key is that sum. Without the binary the key
    -- cannot be computed, so nothing decodes.
    if native and native.key_base then
        if options.hide_runtime == false then
            error("native key holder needs the hidden runtime (drop --no-hide-runtime)", 3)
        end
        if not native_loader and not native_runtime then
            for _, stmt in ipairs(native_setup) do
                loader_stmts[#loader_stmts + 1] = stmt
            end
        end
        if native.activate then
            -- Online activation (--activate-url). The exchange runs after the
            -- guard and before the key: the module was built for this artifact
            -- with OX_REQUIRE_ACTIVATION, so without an accepted lease ox_open()
            -- poisons the key no matter what this Lua code decides -- deleting
            -- the block below leaves the payload dead instead of open.
            local act = native.activate
            local fp_lit, tag_lit = quote(act.fingerprint), quote(act.tag)
            -- Online (--online-payload): the reply's first line is the lease
            -- line and everything after it is the payload blob. The blob is
            -- cached beside the lease (same ciphertext the embedded mode
            -- bakes into the module) so a start that runs on the cached
            -- lease can still mount it; the stanza mounts it into the module
            -- right after the lease verifies, and the string ref is dropped.
            local reply_block
            if native.online then
                reply_block = table.concat({
                    "  if __reply then",
                    "   local __nl=__reply:find(string.char(10),1,true)",
                    "   local __ln=__nl and __reply:sub(1,__nl-1)",
                    "   local __blob=__nl and __reply:sub(__nl+1)",
                    "   local __p,__h if __ln then __p,__h=__ln:match('^(%S+)%s+lease=(%S+)%s*$') end",
                    "   if __p=='LPACT1' and __h and (#__h==152 or #__h==280) then",
                    "    local __lease=(__h:gsub('%x%x',function(h) return string.char(tonumber(h,16)) end))",
                    "    if __nx.ox_activate(__lease,#__lease,__now0,__nn,__le)==0 then __gran=1",
                    "     local __cf=io.open(__pcc,'wb') if __cf then __cf:write(__blob) __cf:close() end",
                    "     if __mount(__blob)==0 then __pom=1 end __blob=nil",
                    "     __wr(__h,__now0,0,__lease)",
                    "    end end end",
                })
            else
                reply_block = table.concat({
                    "  if __reply then",
                    "   local __p,__h=__reply:match('^(%S+)%s+lease=(%S+)%s*$')",
                    "   if __p=='LPACT1' and __h and (#__h==152 or #__h==280) then",
                    "    local __lease=(__h:gsub('%x%x',function(h) return string.char(tonumber(h,16)) end))",
                    "    if __nx.ox_activate(__lease,#__lease,__now0,__nn,__le)==0 then __gran=1",
                    "     __wr(__h,__now0,0,__lease)",
                    "    end end end",
                })
            end
            loader_stmts[#loader_stmts + 1] = act.secure and secure_activation_stanza(act) or table.concat({
                "__gran=0",
                " do local __hn=__ff.new('uint8_t[16]') local __nn=__ff.new('uint8_t[8]')",
                " if __nx.ox_hwid(__hn)==0 and __nx.ox_activation_nonce(__nn)==0 then",
                "  local function __hx(s) return (s:gsub('.',function(c) return string.format('%02x',c:byte()) end)) end",
                "  local __fp=", fp_lit, " local __tg=", tag_lit, " __le=__ff.new('uint32_t[1]')",
                "  local __body='LPACT1 hwid='..__hx(__ff.string(__hn,16))..' fp='..__hx(__fp)",
                "   ..' nonce='..__hx(__ff.string(__nn,8))..' tag='..__hx(__tg)..' now='..os.time()",
                "  local __home=os.getenv('HOME') or os.getenv('USERPROFILE') or os.getenv('APPDATA') or '.'",
                "  local __cp=__home..'/'..", quote(".lua-protect-" .. native_mod_hex(act.fingerprint) .. ".lease"),
                act.cache and ("  __cp=" .. quote(act.cache)) or "",
                native.online and "  __pcc=__cp..'.payload'" or "",
                -- The mount helper copies into an ffi buffer and wipes it;
                -- the caller's string ref is dropped right after the call.
                native.online and "  __mount=function(s) if not __nx.ox_payload_mount then return -1 end local b=__ff.new('uint8_t[?]',#s) __ff.copy(b,s,#s) local rc=__nx.ox_payload_mount(b,#s) __ff.fill(b,#s,0) return rc end" or "",
                "  local __now0=os.time()",
                -- One writer for both paths: the seal is what makes the offline
                -- counter mean anything (see ox_cache_seal in native/ox.c).
                "  local function __wr(__hh,__ls,__nr,__le2)",
                "   local __q=__ff.new('uint8_t[16]')",
                "   if __nx.ox_cache_seal(__le2,#__le2,__nr,__ls,__q)~=0 then return end",
                "   local __x={} for __i=0,15 do __x[__i+1]=string.format('%02x',__q[__i]) end",
                "   local __tp=__cp..'.tmp' local __g=io.open(__tp,'wb')",
                "   if __g then __g:write(__hh,string.char(10),tostring(__ls),string.char(10),",
                "    tostring(__nr),string.char(10),table.concat(__x)) __g:close()",
                "    if not os.rename(__tp,__cp) then os.remove(__tp) end end",
                "  end",
                "  local __reply=nil",
                (act.transport == "ffi") and http_xfer_source() or "",
                act.transport == "ffi" and table.concat({
                    -- Host callback first (a sandboxed host may be the only
                    -- network there is), then the in-process POST: the body
                    -- never touches a shell or a file on this path.
                    "  local __fn=rawget(_G,'__lp_activate') if type(__fn)=='function' then",
                    "   local __ok,__v=pcall(__fn,", quote(act.url), ",__body)",
                    "   if __ok and type(__v)=='string' then __reply=__v end end",
                    "  if not __reply then local __ok2,__v2=pcall(__xfer,", quote(act.url), ",__body)",
                    "   if __ok2 and type(__v2)=='string' then __reply=__v2 end end",
                }) or act.transport == "curl" and table.concat({
                    -- The body carries the hwid, so it does not go next to the
                    -- lease: os.tmpname() hands out a private file (mkstemp is
                    -- 0600) outside $HOME, and every path removes it again.
                    "  local __tmp=select(2,pcall(os.tmpname))",
                    "  if __tmp then do local __f=io.open(__tmp,'wb')",
                    "   if __f then __f:write(__body) __f:close()",
                    "    local __p=io.popen(string.format('curl -sS -m 10 --data-binary @%q %q',__tmp,", quote(act.url), "))",
                    "    if __p then __reply=__p:read('*a') __p:close() end",
                    "   end",
                    "   os.remove(__tmp) end end",
                }) or table.concat({
                    "  local __fn=rawget(_G,'__lp_activate') if type(__fn)=='function' then",
                    "   local __ok,__v=pcall(__fn,", quote(act.url), ",__body)",
                    "   if __ok and type(__v)=='string' then __reply=__v end end",
                }),
                -- 152 hex digits is a 76-byte lease, 280 a 140-byte signed one:
                -- a build that carries the issuer key refuses the short form, so
                -- the loader must not filter it out before the module sees it.
                -- Written beside the cache and renamed over it: a process
                -- killed mid-write leaves either the old lease or the new one,
                -- never a truncated file the loader has to refuse. A fresh
                -- grant starts the offline count again at zero.
                reply_block,
                "  if __gran==0 then",
                "   local __f=io.open(__cp,'rb') if __f then local __t=__f:read('*a') __f:close()",
                "    local __h,__ls,__nr,__ms=__t:match('^(%x+)%s*(%d+)%s*(%d*)%s*(%x*)')",
                "    if __h and (#__h==152 or #__h==280) then",
                "     local __lease=(__h:gsub('%x%x',function(h) return string.char(tonumber(h,16)) end))",
                "     local __mk=nil",
                "     if __ms and #__ms==32 then __mk=__ff.new('uint8_t[16]') local __i=0",
                "      __ms:gsub('%x%x',function(b) __mk[__i]=tonumber(b,16) __i=__i+1 end) end",
                "     local __lsn=math.min(tonumber(__ls) or 0,4294967295)",
                "     local __rn=math.min(tonumber(__nr) or 0,1000000)",
                "     if __nx.ox_activate_cached2(__lease,#__lease,os.time(),__lsn,__rn,__mk,__le)==0 then",
                -- The module caps the count when it was built with a budget;
                -- counting here is just the bookkeeping half of the same deal.
                "      __gran=1 __wr(__h,__lsn,__rn+1,__lease)",
                "     end",
                "    end end end",
                " end end",
            })
        end
        if native.license then
            -- The verdict never reaches Lua as a flag: a rejected token simply
            -- makes ox_open() derive a wrong key, and the payload dies with the
            -- same "damaged payload" a corrupted build produces.
            loader_stmts[#loader_stmts + 1] = table.concat({
                "__tk=", quote(native.license.token), " __tg=", quote(native.license.tag),
                " __nx.ox_check(__tk,#__tk,__tg,#__tg)",
            })
        end
        -- Anti-debug ALWAYS runs before the key is derived, even in builds
        -- made without --native-guard: ox_open() refuses to derive a usable
        -- key unless the guard has passed (C side: g_guard != 1 poisons the
        -- key). Deleting this call therefore breaks the payload, and a tracer
        -- ends in the same "damaged payload" a corrupted build produces.
        if options.native and options.native.telemetry then
            local tel = options.native.telemetry
            local send = tel.transport == "ffi" and table.concat({
                "local __fn=rawget(_G,'__lp_activate') if type(__fn)=='function' then __fn(",
                quote(tel.url), ",__body) else pcall(__xfer,", quote(tel.url), ",__body) end",
            }) or tel.transport == "curl" and table.concat({
                "local __tmp=select(2,pcall(os.tmpname)) if __tmp then do local __f=io.open(__tmp,'wb')",
                " if __f then __f:write(__body) __f:close() local __p=io.popen(string.format('curl -sS -m 10 --data-binary @%q %q',__tmp,",
                quote(tel.url), ")) if __p then __p:read('*a') __p:close() end end os.remove(__tmp) end end",
            }) or table.concat({
                "local __fn=rawget(_G,'__lp_activate') if type(__fn)=='function' then __fn(",
                quote(tel.url), ",__body) end",
            })
            loader_stmts[#loader_stmts + 1] = table.concat({
                " __REPORT=function(__sensor) local __r=pcall(function()",
                "  local __hn=__ff.new('uint8_t[16]') local __hw='-'",
                "  if __nx.ox_hwid(__hn)==0 then __hw=__ff.string(__hn,16):gsub('.',function(c) return string.format('%02x',c:byte()) end) end",
                "  local __body='LPREP1 build='.." .. quote(tel.build) ..
                    "..' customer='.." .. quote(tel.customer) ..
                    "..' sensor='..__sensor..' hwid='..__hw..' now='..os.time()",
                "  " .. send,
                " end) end",
                " local __grc=__nx.ox_guard() if __grc~=0 then __REPORT('guard'..__grc) end",
            })
        else
            loader_stmts[#loader_stmts + 1] = " __nx.ox_guard()"
        end
        -- The lease travels inside the module. Reading it before the key is
        -- derived makes an artifact stop working on the date it was leased to,
        -- not merely stop being produced: an expired module shifts the frame
        -- key, so the payload reads as damaged.
        loader_stmts[#loader_stmts + 1] = table.concat({
            "__ex=0 do local __ok,__v=__pc(function() return __nx.ox_build_expires() end)",
            " if __ok then __ex=tonumber(__v) or 0 end end",
            " if __ex~=0 and __ex<=os.time() then __d=" .. mba_add("__d", "1") .. " end",
        })
        if options.native and options.native.reader then
            -- The detection is Lua, the refusal is the module's: ox_taint() is
            -- sticky and ox_open()/ox_step() answer with a wrong key afterwards,
            -- so a reader's run ends as "damaged payload" (docs/anti-reader.md).
            loader_stmts[#loader_stmts + 1] = table.concat({
                " __poisoned=false",
                " __taint=function(__why) if __poisoned then return end __poisoned=true",
                "  if __nx and __nx.ox_taint then __pc(function() __nx.ox_taint(__why or 1) end) end" ..
                    ((options.native and options.native.telemetry)
                        and " if __REPORT then __REPORT('reader'..tostring(__why or 1)) end" or "") ..
                    " end",
                -- Layer 1, before the key exists: the stock primitives are C
                -- functions. A Lua closure in their place is a wrapper somebody
                -- installed before the artifact started -- the usual way to record
                -- what a loaded chunk does. Caught here, the payload never opens.
                " do local function __c(f) if type(f)~='function' then return true end",
                "  local __ok,__i=__pc(function() return debug[" .. name_expression("getinfo", rand) .. "](f,'S') end)",
                "  return not (__ok and __i) or __i.what=='C' end",
                "  if type(debug)=='table' then",
                "   if not __c(string[" .. name_expression("dump", rand) .. "]) or not __c(debug[" .. name_expression("getupvalue", rand) .. "]) or not __c(debug[" .. name_expression("sethook", rand) .. "]) or not __c(debug[" .. name_expression("getinfo", rand) .. "]) then __taint(1) end",
                "  end",
                "  if type(jit)=='table' and type(jit.util)=='table' then",
                "   if not __c(jit.util.funcbc) or not __c(jit.util.funcinfo) then __taint(1) end",
                "  end end",
            })
        end
        loader_stmts[#loader_stmts + 1] = table.concat({
            " if __nx.ox_open(__ns,#__ns,__rd,__nk)~=0 then error('damaged payload') end",
            " __rd=tonumber(__nk[0])",
            -- A lease is a deadline, not a one-time ticket: the runtime asks
            -- the module on every prototype decode, so a process that outlives
            -- the lease loses it the same way an expired licence token does.
            -- The check is in C (ox_lease_lapsed) because the Lua half is the
            -- half an attacker rewrites; deleting the call here does not bring
            -- the lease back -- the module has already dropped the grant.
            " __lapsed=function() return __nx.ox_lease_lapsed(os.time())==1 end",
            " __st=__ff.new('uint32_t[1]')",
            " __step=function(i) " .. ((options.native and options.native.reader) and
                "if __poisoned then error('damaged payload') end " or "") ..
                "if __nx.ox_step(i,__st)~=0 then error('damaged payload') end return tonumber(__st[0]) end",
        })
        if native.activate and native.activate.secure then
            -- --secure-online: the package is opened here, after ox_open,
            -- because unpacking it needs the payload key ox_open derives. A nil
            -- __pkg means an activation that did not finish: the same refusal
            -- as a mount that failed, with no hint about which check said no.
            -- The mount lands the package inside the module; the frame reader
            -- refuses to touch ox_frames() until told a payload is mounted.
            -- The LPACT1 block sets __pom in its reply stanza; the secure
            -- block mounts here, after ox_open, so it has to say so here.
            loader_stmts[#loader_stmts + 1] =
                " if not __pkg or __pkg()~=0 then error('damaged payload') end __pkg=nil"
                    .. (native.online and " __pom=1" or "")
        end
        if native.license or native.guard then
            local beat = { "__beat=function()" }
            if native.guard then
                beat[#beat + 1] = " if __nx.ox_guard()~=0 then error('invalid VM opcode') end"
            end
            if native.license then
                beat[#beat + 1] = " if __nx.ox_beat(os.time())~=0 then error('invalid VM opcode') end"
            end
            if options.native and options.native.reader then
                -- A beat reaches the check on a long run that decodes nothing.
                beat[#beat + 1] = " if __nx.ox_guard()~=0 then error('invalid VM opcode') end"
            end
            beat[#beat + 1] = " end"
            loader_stmts[#loader_stmts + 1] = table.concat(beat)
        end
    end

    -- Pure-Lua online activation (dialect hosts, no module): outside the
    -- native block above -- there is no key_base gate here, the stanza's
    -- own __verify is the gate.
    if options.pure_online then
        loader_stmts[#loader_stmts + 1] = pure_activation_stmt(options.pure_online, payload_sum)
    end

    if options.anti_debug then
        local guard_msg = quote("instrumentation detected")
        loader_stmts[#loader_stmts + 1] = table.concat({
            -- Same discriminator as the runtime guard: tolerate an engine's
            -- C hook, refuse a Lua debugger's closure, refuse what cannot be
            -- classified.
            "if type(debug)=='table' then local __hk=debug.gethook; if __hk then local __ok,__h=pcall(__hk); if __ok and __h~=nil then local __tripped=true; local __gi2=debug.getinfo; if __gi2 then local __gok,__gd=pcall(__gi2,__h,'S'); if __gok and type(__gd)=='table' and __gd.what=='C' then __tripped=false end end; if __tripped then error(",
            guard_msg, ",0) end end end; local __gi=debug.getinfo; if __gi then local __ok,__d2=pcall(__gi,__ld,'S'); if __ok and __d2 and type(__d2.what)=='string' and __d2.what~='C' and not __ld_adapter then error(",
            guard_msg, ",0) end; local __ok,__p2=pcall(__gi,pcall,'S'); if __ok and __p2 and type(__p2.what)=='string' and __p2.what~='C' then error(",
            guard_msg, ",0) end end end",
        })
        -- Second signal, independent of debug.getinfo: string.dump only works
        -- on Lua closures, so a Lua wrapper on a C primitive used by the
        -- decoder (string.char, table.concat, bit.*) is dumpable and refused.
        loader_stmts[#loader_stmts + 1] = table.concat({
            "local __dp=string[" .. name_expression("dump", rand) .. "] if type(__dp)=='function' and pcall(__dp,function() end) then if pcall(__dp,string.char) or pcall(__dp,table.concat) or (not __ld_adapter and pcall(__dp,__ld)) or pcall(__dp,pcall) or (type(bit)=='table' and pcall(__dp,bit.band)) then error(",
            guard_msg, ",0) end end",
        })
    end
    -- --bind-digest: the fingerprint table (__bd, one djb2 digest per runtime
    -- slice and per canary) and the classifier __bdc that every fetch calls
    -- with the function the host actually loads. The dispatcher fetch runs
    -- the classifier: it dumps the dispatcher and the two canary slices and
    -- tells a lying host (dump missing, or constant) apart from a
    -- foreign-cell host (working dumps, different bytes) and from tampering.
    -- Lying/tampering poisons __psn (and shifts __rd); the frame provider
    -- then hands out frames that cannot open, and the run ends at the frame
    -- reader as the ordinary damaged payload. A foreign cell is refused
    -- loudly, naming the flag -- never a silent false positive, never a
    -- working program on an unmeasured host.
    if options.bind_digest then
        local bake = options.bind_digest_bake
        local dump_name = name_expression("dump", rand)
        local can_a, can_b = #bake - 2, #bake - 1  -- 0-based fetch indices
        loader_stmts[#loader_stmts + 1] =
            "__bd={" .. table.concat(bake, ",", 1, #bake) .. "}"
        -- Canonical fingerprint: djb2 over the dump's byte histogram (== djb2
        -- over the sorted dump). LuaJIT orders a dump's constant and local
        -- tables by a per-process hash seed, so raw dump bytes differ between
        -- processes with the same length; the histogram does not. This is
        -- deliberately NOT the payload djb2 keyed the same way: it is a
        -- different function with the same loop, spelled to match the bake.
        loader_stmts[#loader_stmts + 1] =
            "__bsd=function(__a,__k)" ..
            " local __c={}" ..
            " for __q=1,#__a do local __b=__a:byte(__q) __c[__b]=(__c[__b] or 0)+1 end" ..
            " local __h=5381" ..
            " for __b=0,255 do" ..
            "  local __n=__c[__b]" ..
            "  if __n then for __x=1,__n do __h=(__h*31+__b+__k)%2147483647 end end" ..
            " end" ..
            " return __h end"
        loader_stmts[#loader_stmts + 1] =
            "__bdc=function(__fn,__i)" ..
            " local __hd=string[" .. dump_name .. "];" ..
            " if __cdl==-1 then" ..                                 -- classifier in progress
            "  if type(__hd)~='function' then __ldd=nil; return end;" ..
            "  local __o,__dt=pcall(__hd,__fn,true);" ..
            "  if not __o or type(__dt)~='string' then __ldd=nil; else __ldd=__dt; end;" ..
            "  return; end;" ..
            " if type(__hd)~='function' then __psn=1; __rd=__rd+1; return end;" ..
            " local __o,__dt=pcall(__hd,__fn,true);" ..
            " if __cdl==nil and __i==1 then" ..                      -- first fetch: classify
            "  __cdl=-1;" ..
            "  local __o1,__a1=__o,__dt;" ..
            "  __fetch(" .. tostring(can_a) .. ");" ..
            "  local __dA=__ldd;" ..
            "  __fetch(" .. tostring(can_b) .. ");" ..
            "  local __dB=__ldd;" ..
            "  if not __o1 or type(__a1)~='string'" ..
            "     or type(__dA)~='string' or type(__dB)~='string' then __cdl=1;" ..
            "  elseif __dA==__dB then __cdl=1;" ..                   -- constant dump
            "  elseif __bsd(__a1,__dk)==__bd[1]" ..
            "     and __bsd(__dA,__dk)==__bd[" .. tostring(can_a + 1) .. "]" ..
            "     and __bsd(__dB,__dk)==__bd[" .. tostring(can_b + 1) .. "] then __cdl=0;" ..
            "  elseif __bsd(__a1,__dk)~=__bd[1]" ..
            "     and __bsd(__dA,__dk)~=__bd[" .. tostring(can_a + 1) .. "]" ..
            "     and __bsd(__dB,__dk)~=__bd[" .. tostring(can_b + 1) .. "] then __cdl=2;" ..  -- foreign cell
            "  else __cdl=1; end; end;" ..                            -- mixed: tamper
            " if __cdl==nil then __cdl=0; end;" ..
            " if __cdl==2 then error('bind digest: host bytecode format mismatch;" ..
            " rebuild on the target host, or without the bind-digest flag',0) end;" ..
            " if __cdl==1 or not __o or type(__fn)~='function' or type(__dt)~='string'" ..
            " or __bsd(__dt,__dk)~=__bd[__i] then __psn=1; __rd=__rd+1; end; end"
    end
    -- Slice 0 (the dispatcher) is fetched and compiled now; the factory
    -- keeps `__fetch` and pulls the compatibility slices on first use.
    loader_stmts[#loader_stmts + 1] = "__mk=assert(__fetch(0))"
    -- Payload frames. `__nf(i)` answers with the text of frame i and forgets
    -- it: the runtime decodes that frame, parses it, and asks for the next one,
    -- so the program is never assembled in one string. With --native-payload
    -- the texts live in the module (`__pl()` hands them over once, in build
    -- order) and the loader slices them by length; without it they are
    -- literals here.
    do
        -- One literal, sliced by frame: a table of literals would hand the
        -- string pooler a pile of ~4 KB strings, and it encrypts what it can
        -- (four escaped bytes per byte) -- the payload text is already
        -- scrambled, so that pass only cost size. Sliding a window over one
        -- string keeps the literals as they were and still gives the runtime a
        -- frame at a time; the string itself is ciphertext.
        local lens, digests = {}, {}
        for i = 1, #payload_texts do lens[i] = tostring(#payload_texts[i]) end
        for i = 1, #payload_digests do digests[i] = tostring(payload_digests[i]) end
        local packed = {}
        for i = 1, #payload_lens do packed[i] = tostring(payload_lens[i]) end
        -- The lengths and digests stay in the artifact either way: the runtime
        -- trims each frame's base64 padding with the first, and the key of frame
        -- i+1 comes from the plaintext digest in the second.
        local common = "__plen={" .. table.concat(packed, ",") ..
            "} __pg={" .. table.concat(digests, ",") .. "}"
        local frames
        if native and (native.payload or native.online) then
            -- The module owns the split: one call per frame, nothing to slice.
            frames = common .. " __nf=__pl"
        elseif options.pure_online then
            -- The fetched blob owns the split: __plp slices frames out of
            -- the string __pmnt parsed (and __pmo says whether it did).
            frames = common .. " __nf=__plp"
        elseif options.payload_stages > 1 then
            -- Staged builds peek frame 1 (bootstrap or program?) and then
            -- may rewind to a shorter stage, so the provider is a table, not
            -- the sequential cursor below.
            frames = common .. " __ptl={" .. table.concat(lens, ",") .. "}" ..
                " __pt=" .. quote(payload_blob) ..
                " __ptab={} do local __p=1 for __j=1,#__ptl do" ..
                " __ptab[__j]=__pt:sub(__p,__p+__ptl[__j]-1) __p=__p+__ptl[__j] end end __pt=nil" ..
                " __nf=function(i) return __ptab[i] end"
        else
            frames = common .. " __ptl={" .. table.concat(lens, ",") .. "}" ..
                " __pt=" .. quote(payload_blob) .. " __po=1" ..
                " __nf=function(i) local l=__ptl[i] if not l then __pt=nil return nil end" ..
                " local t=__pt:sub(__po,__po+l-1) __po=__po+l" ..
                " if __po>#__pt then __pt=nil end" ..
                -- bind_digest: a host that fails the slice fingerprint gets
                -- frames that cannot open, so the failure surfaces at the
                -- frame reader as the ordinary damaged payload, with no
                -- diagnostic naming the check.
                (options.bind_digest and " if __psn then t=(t:byte(1)==66 and 'C' or 'B')..t:sub(2) end" or "") ..
                " return t end"
        end
        loader_stmts[#loader_stmts + 1] = frames
    end
    if options.hide_runtime == false then
        loader_stmts[#loader_stmts + 1] =
            "__env=((type(getfenv)=='function' and getfenv(0)) or _G) if __env==nil then error('protected chunk needs its host') end"
    else
        loader_stmts[#loader_stmts + 1] =
            "__env=((__gf and __gf(0)) or _G) if __env==nil then error('protected chunk needs its host') end"
    end
    loader_stmts[#loader_stmts + 1] =
        "if type(debug)=='table' and type(debug.getinfo)=='function' then __t=debug.getinfo(1,'f') if __t then __cfn=__t.func end end"
    if native and native.activate then
        loader_stmts[#loader_stmts + 1] = " __haslease=1"
    end
    local mk_args = "__nf,__pg,__plen,__rd,__env,__cfn," ..
        ((options.native and options.native.beat) and "__beat" or "nil") ..
        "," .. (step_base and "__step" or "nil") ..
        "," .. (native_strings and "__nx,__ff" or "nil,nil") ..
        "," .. ((options.native and options.native.reader) and "__taint" or "nil") ..
        "," .. ((native and native.activate) and "__lapsed" or "nil") .. (sliced and ",__fetch" or "")
    -- The frame pass-through flag: true only in a secure build, where the
    -- frames arrive decoded from ox_frame() instead of encoded.
    mk_args = mk_args .. (options.secure_online and ",true" or ",nil")
    mk_args = mk_args .. ((options.bind_strings and not native_strings or options.stateful_decode and not native_strings) and ",__ek" or "")
    -- The frame pass-through flag: true only in a secure build, where the
    -- frames arrive decoded from ox_frame() instead of encoded.
    -- Hidden builds wrap the loader in the entry function built below: the
    -- body returns the VM function, and the invocation site passes the main
    -- chunk's varargs through. The visible path never sees this tail.
    local loader_tail = "return __mk(" .. mk_args .. ")\n"
    if options.payload_stages > 1 then
        -- __lp_stage (the bootstrap's only door): collect frames 2..(last-1)
        -- into the next stage's blob, frames' last is its digest meta. In
        -- module modes the blob mounts over the current stage and the
        -- provider cache (__pn/__ps) is repointed at it; in plain mode the
        -- blob is parsed and becomes the provider table. Then frame 1
        -- decides: marked -> next bootstrap (the door stays armed), unmarked
        -- -> the program (the door is removed before it can be seen).
        local le32 = "local function __le(__p) return __blob:byte(__p)+__blob:byte(__p+1)*256+__blob:byte(__p+2)*65536+__blob:byte(__p+3)*16777216 end"
        local collect = "__stage=function()" ..
            " local __texts={} local __i=2" ..
            " while true do local __t=__nf(__i) if not __t then break end __texts[#__texts+1]=__t __i=__i+1 end" ..
            " if #__texts<2 then error('damaged payload') end" ..
            " local __meta=__texts[#__texts] __texts[#__texts]=nil" ..
            " local __blob=table.concat(__texts)" ..
            " local __digests={} local __mlens={} for __dm,__lm in __meta:gmatch('(%d+):(%d+),') do __digests[#__digests+1]=tonumber(__dm) __mlens[#__mlens+1]=tonumber(__lm) end"
        local install
        if native and (native.payload or native.online) then
            install = " if __mount(__blob)~=0 then error('damaged payload') end " .. le32 ..
                " __ps=__le(9) __pn=nil __plen=__mlens"
        else
            install = " if __blob:sub(1,4)~='LPP1' then error('damaged payload') end " .. le32 ..
                " local __cnt=__le(5) local __hlens={} __ptab={} local __off=13+__cnt*8" ..
                " for __j=1,__cnt do __hlens[__j]=__le(9+__j*4) __ptab[__j]=__blob:sub(__off,__off+__hlens[__j]-1) __off=__off+__hlens[__j] end" ..
                " __plen=__mlens" ..
                " if __off-1~=#__blob then error('damaged payload') end"
        end
        loader_stmts[#loader_stmts + 1] = collect .. install ..
            " __pg=__digests" ..
            " local __first=__nf(1)" ..
            " if __first and __first:sub(1,7)=='LPSTG1:' then __env.__lp_stage=__stage local __f=__ld(__first:sub(8)) if not __f then error('damaged payload') end return __f end" ..
            " __env.__lp_stage=nil" ..
            " return __mk(" .. mk_args .. ") end"
        loader_stmts[#loader_stmts + 1] = "__build=function() local __first=__nf(1)" ..
            " if __first and __first:sub(1,7)=='LPSTG1:' then local __f=__ld(__first:sub(8)) if not __f then error('damaged payload') end return __f end" ..
            " return __mk(" .. mk_args .. ") end"
        loader_tail = "__env.__lp_stage=__stage return __build()\n"
    end

    -- Bind the loader's own calls to the early reads, but never inside a string
    -- literal: anti-emulator checks travel as quoted expressions, and rewriting
    -- one of those would leave the check calling a name the host never sees.
    local function bind_calls(text)
        local out, i, n = {}, 1, #text
        local function copy_until(stop)
            out[#out + 1] = text:sub(i, stop)
            i = stop + 1
        end
        while i <= n do
            local c = text:sub(i, i)
            local long = text:match("^%[(=*)%[", i)
            if c == '"' or c == "'" then
                local j = i + 1
                while j <= n do
                    local d = text:sub(j, j)
                    if d == "\\" then j = j + 2
                    elseif d == c then break
                    else j = j + 1 end
                end
                copy_until(math.min(j, n))
            elseif long then
                local close = "]" .. long .. "]"
                local found = text:find(close, i, true)
                copy_until(found and (found + #close - 1) or n)
            elseif (text:sub(i, i + 4) == "pcall" or text:sub(i, i + 4) == "error")
                and not (i > 1 and text:sub(i - 1, i - 1):match("[%w_]")) then
                local word = text:sub(i, i + 4)
                local _, stop = text:find("^" .. word .. " *%(", i)
                if stop then
                    out[#out + 1] = word == "pcall" and "__pc(" or "__er("
                    i = stop + 1
                else
                    copy_until(i)
                end
            else
                copy_until(i)
            end
        end
        return table.concat(out)
    end
    -- PR-A (--bind-strings) / PR-C (--stateful-decode): the per-run word
    -- __ek is drawn before anything else runs (logical statement 1; flatten_loader executes state[1] first).
    -- It is threaded into the VM factory as the trailing argument and bound
    -- inside it; every string decode derives its pad from it. Entropy never
    -- affects correctness -- the loader, the re-key and the fetch fallback
    -- chain are all consistent -- only resistance to guessing. Hidden builds
    -- read the host stdlib under byte-assembled names like their siblings;
    -- visible builds use the plain names the rest of that mode uses. Inserted
    -- at index 1 here because every earlier loader_stmts assignment uses
    -- index 1 or table.insert(..., 1, ...) and would overwrite it otherwise.
    -- The mix is deliberately tiny: the number rewriter expands every literal
    -- into an MBA identity and the shape pass only breaks at block keywords,
    -- folding commas and ';', so each constant here costs one physical line.
    -- Address plus timestamp is the whole budget; any deterministic entropy
    -- works for the pad (correctness never depends on its value).
    if (options.bind_strings and not native_strings or options.stateful_decode and not native_strings) then
        local draw
        if options.hide_runtime == false then
            draw = "__ek=0; pcall(function() local h=tostring({}):match('0x(%x+)') or '0' local r=tonumber(h,16) or 0 local t=os and os.time and os.time() or 0 __ek=r+t end)"
        else
            draw = "__ek=0; pcall(function() local h=((_G and _G[" .. name_expression("tostring", rand) .. "]) and _G[" .. name_expression("tostring", rand) .. "]({}) or ''):match('0x(%x+)') or '0' local r=tonumber(h,16) or 0 local __os=_G and _G[" .. name_expression("os", rand) .. "] local __tm=__os and __os[" .. name_expression("time", rand) .. "] local __t=(__tm and __tm()) or 0 __ek=r+__t end)"
        end
        table.insert(loader_stmts, 1, draw)
    end
    for i = 2, #loader_stmts do loader_stmts[i] = bind_calls(loader_stmts[i]) end

    local function flatten_loader(stmts)
        local n = #stmts
        local used = {}
        local function new_state()
            while true do
                local id = rand(997)
                if not used[id] then used[id] = true; return id end
            end
        end
        local state = {}
        for i = 1, n do state[i] = new_state() end
        -- execution order stays logical; only the branch layout is shuffled
        local physical = {}
        for i = 1, n do physical[i] = i end
        for i = n, 2, -1 do local j = rand(i); physical[i], physical[j] = physical[j], physical[i] end
        local loader_open, loader_close = loop_form("__li")
        local parts = { "local __s=" .. state[1], "\n" .. loader_open .. "\n" }
        local first = true
        for _, index in ipairs(physical) do
            local target = index < n and state[index + 1] or 0
            parts[#parts + 1] = (first and " if " or " elseif ") .. "__s==" .. state[index] ..
                " then " .. stmts[index] .. " __s=" .. target .. "\n"
            first = false
        end
        for _ = 1, math.floor(n / 2) do
            parts[#parts + 1] = " elseif __s==" .. new_state() .. " then __t=nil\n"
        end
        if loader_close == " until false" then
            parts[#parts + 1] = " else __s=0 end until __s==0\n"
        else
            parts[#parts + 1] = " else break end\nend\n"
        end
        return table.concat(parts)
    end

    -- The slice-fetch closure and its tables need loader locals; the buffer
    -- dance scratch lives inside the closure, so no mode needs extra ones.
    local loader_locals = ",__fetch" .. (native_runtime and "" or ",__so,__sc,__sk,__bo,__fmask")
        .. (options.precheck and ",__penv" or "")
        .. ((options.bind_strings and not native_strings or options.stateful_decode and not native_strings) and ",__ek" or "")
        .. (options.bind_digest and ",__psn,__bd,__cdl,__bdc,__ldd,__bsd" or "")
    -- The adapter module (native/ox_lua.c) registers its Lua fields under the
    -- names it was compiled with: `open`/`check`/... in a plain build, the
    -- generated lp<hex> aliases in one built with -DOX_HAS_NAMES. A build that
    -- has a names map has to ask for the alias, or it would accept a plain
    -- adapter it cannot pair with -- and the plain one is the leak the map
    -- exists to close.
    local loader = ((options.dialect == "luau" or options.dialect == "lua52" or options.dialect == "lua53" or options.dialect == "cfxlua") and "local unpack = table.unpack or unpack local getfenv = getfenv or function() return _G end local setfenv = setfenv or function(f) return f end\n" or "") ..
        ((options.native_lib and (options.dialect == "lua52" or options.dialect == "lua53" or options.dialect == "cfxlua")) and string.format("local __ox_fn,__ox_err=package.loadlib(%q,'luaopen_ox') local __ox=__ox_fn and __ox_fn() or require('ox') if not __ox then error('native module mismatch: '..tostring(__ox_err),0) end if not %s then error('native module mismatch: the adapter does not answer the name this build calls',0) end\n", options.native_lib, superops.adapter_open_field(native)) or "") ..
        "local __r,__a,__k,__n,__g,__p,__dk,__d,__rd,__ld,__mk,__env,__cfn,__t,__s,__pc,__er,__ex,__pkg," ..
        "__ff,__nx,__ns,__nk,__np,__nb,__nt,__ne,__tk,__tg,__beat,__st," ..
        "__nf,__pg,__plen,__ptl,__pt,__po,__pn" ..
        (options.hide_runtime ~= false and ",__gf,__tp,__env0" or "") ..
        ((options.native and options.native.key_base) and ",__nq" or "") ..
        ((native and (native.payload or native.online)) and ",__pl,__ps" or "") ..
        ((native and native.online) and ",__pom,__pcc,__mount" or "") ..
        (options.pure_online and ",__plp,__pmo,__pcc,__pmnt,__pblob,__pls,__pos,__pn2,__ps" or "") ..
        ((options.native and options.native.telemetry) and ",__REPORT" or "") ..
        ((options.payload_stages > 1) and ",__stage,__build" or "") ..
        ((options.payload_stages > 1 and not (native and (native.payload or native.online))) and ",__ptab" or "") ..
        ((options.payload_stages > 1 and native and native.payload and not native.online) and ",__mount" or "") ..
        (options.anti_debug and ",__ld_adapter" or "") ..
        loader_locals .. "\n"
    if options.obfuscate_loader == false then
        loader = loader .. table.concat(loader_stmts, "\n") .. "\n" .. loader_tail
    else
        loader = loader .. flatten_loader(loader_stmts) .. loader_tail
    end
    if native and native.names then
        -- The module's exports are this build's secret names, so the calls the
        -- loader emits have to be spelled the same way. Before the renaming pass
        -- below, so it sees the final text.
        loader = rename_native_calls(loader, native.names)
    end
    -- Renaming the runtime and rewriting its integer literals used to be two
    -- separate lex/rewrite/unlex cycles over the same ~20 KB of loader text.
    -- They are the same token stream, so both passes run on one lex when both
    -- are enabled; a failure in either falls back to the single-pass forms.
    if options.rename_runtime ~= false and options.obfuscate_loader ~= false then
        local ok, combined = pcall(require("tools.luavm.polish").rename_runtime,
            loader, name_seed + 313, seed + 991)
        if ok and loadstring(combined) then
            loader = combined
        else
            if options.rename_runtime ~= false then
                local ok2, polished = pcall(require("tools.luavm.polish").rename_runtime, loader, name_seed + 313)
                if ok2 then loader = polished end
            end
            if options.obfuscate_loader ~= false then
                local ok3, mangled = pcall(function()
                    local lexer = require("tools.lexer")
                    local tokens = lexer.lex(loader)
                    require("tools.luaobfuscator.numbers").mutate(tokens, seed + 991)
                    return lexer.to_source(tokens, { compact = true })
                end)
                if ok3 and loadstring(mangled) then loader = mangled end
            end
        end
    else
        if options.rename_runtime ~= false then
            local ok, polished = pcall(require("tools.luavm.polish").rename_runtime, loader, name_seed + 313)
            if ok then loader = polished end
        end
        if options.obfuscate_loader ~= false then
            local ok, mangled = pcall(function()
                local lexer = require("tools.lexer")
                local tokens = lexer.lex(loader)
                require("tools.luaobfuscator.numbers").mutate(tokens, seed + 991)
                return lexer.to_source(tokens, { compact = true })
            end)
            if ok and loadstring(mangled) then loader = mangled end
        end
    end

    if options.hide_runtime ~= false then
        loader = mask_entry_args(loader, rand)
    end

    if native and native.payload then
        payload_inc = render_payload_inc(payload_texts, payload_sum, options.payload_stages > 1)
    end
    if (native and native.online) or options.pure_online then
        -- A secure build hands the server the "LPS2" package (frames, lengths,
        -- digests, digest key and alphabet, no frame key) instead of the LPP1
        -- blob the artifact used to mount itself.
        payload_data = options.secure_online and (function()
            local text_lens = {}
            for i = 1, #payload_texts do text_lens[i] = #payload_texts[i] end
            return render_secure_package(payload_texts, text_lens, payload_lens,
                payload_digests, payload_digest_key, b64_alphabet, payload_sum)
        end)() or
            render_payload_blob(payload_texts, payload_sum)
    end
    local inline_stats = program.inline_stats
    local unroll_stats = program.unroll_stats
    local mba_stats = program.mba_stats
    if native_inc or payload_inc or num_table or options.pure_online or payload_data then
        -- payload_digest is what the module has to hand back: the builder
        -- compares it after the compiler ran, so a module left over from an
        -- earlier build is a build error instead of a "damaged payload" at
        -- start (see apply_native_payload in tools/luaprotect.lua).
        return loader, {
            native_inc = native_inc,
            payload_inc = payload_inc,
            payload_data = payload_data,
            payload_digest = (payload_inc or payload_data) and payload_sum or nil,
            num_regions = num_table,
            num_hidden = num_hidden,
            num_digest = num_digest,
            num_masked = num_masked,
            num_inc = num_inc,
            meta = fuse.meta and fuse.meta.stats or nil,
            inline_stats = inline_stats,
            unroll_stats = unroll_stats,
            mba_stats = mba_stats,
        }
    end
    -- Secure builds report what the meta pass did (count, density, victims);
    -- other builds return exactly what they returned before. An inline build
    -- reports what the inliner did, an unroll build reports what the
    -- unroller did and an mba build reports what the mba pass did; with
    -- all options off the stats are nil and the return shape is exactly
    -- what it was.
    if fuse.secure or inline_stats or unroll_stats or mba_stats then
        return loader, { meta = fuse.meta and fuse.meta.stats or nil, inline_stats = inline_stats, unroll_stats = unroll_stats, mba_stats = mba_stats }
    end
    return loader
end

-- No auto-detection here, on purpose: compile and emit take the dialect
-- separately, so guessing at compile time would desynchronise the pair (a
-- lua53-tagged program under a lua51 emitter is a bad payload, not a build).
-- Detection lives in the builder (tools/luaprotect.lua), where the resolved
-- dialect reaches both the compiler and the emitter.
-- A program remembers whether a PDB was asked for before it was compiled: the
-- state table rides on the program the emitter is handed, which is the only
-- channel that costs emit() no upvalue (see the note at pdb_entry).
local compile_program = compiler.compile
M.compile = function(source, dialect, inline, unroll, mba)
    local program = compile_program(source, dialect, inline, unroll, mba)
    if M.__pdb and type(program) == "table" then program.__pdb = M.__pdb end
    return program
end
M.emit=emit

-- The PDB side channel (docs/pdb.md). `pdb_begin` arms the collector,
-- `pdb_take` disarms it and hands back one entry per prototype (or nil when the
-- emitter was never reached). Nothing else about a build changes: the collector
-- only reads arrays the emitter already had.
function M.pdb_begin()
    M.__pdb = { protos = {}, entry = pdb_entry }
end

function M.pdb_take()
    local state = M.__pdb
    M.__pdb = nil
    if not state then return nil end
    if next(state.protos) == nil then return nil end
    return state.protos
end
if ... == "tools.luavm" then return M end

local function usage()
    io.stderr:write("Usage: luajit tools/luavm.lua <input.lua> [-o output.lua] [--seed N] [--max-steps N] [--debug-symbols] [--no-dynamic-compiler] [--no-shuffle-blocks]\n")
end
local input,output,seed,max_steps
local debug_symbols,dynamic_compiler=false,true
local shuffle_blocks=true
local i=1
while i<=#arg do
    local a=arg[i]
    if a=="-o" or a=="--seed" or a=="--max-steps" then
        i=i+1; if not arg[i] then usage(); os.exit(2) end
        if a=="-o" then output=arg[i] elseif a=="--seed" then seed=tonumber(arg[i]); if not seed then usage(); os.exit(2) end else max_steps=tonumber(arg[i]); if not max_steps then usage(); os.exit(2) end end
    elseif a=="--debug-symbols" then debug_symbols=true
    elseif a=="--no-dynamic-compiler" then dynamic_compiler=false
    elseif a=="--no-shuffle-blocks" then shuffle_blocks=false
    elseif a=="-h" or a=="--help" then usage(); os.exit(0)
    elseif not input then input=a else usage(); os.exit(2) end
    i=i+1
end
if not input then usage(); os.exit(2) end
local f,err=io.open(input,"rb"); if not f then io.stderr:write(tostring(err),"\n"); os.exit(1) end
local source=f:read("*a"); f:close()
local ok,program=pcall(compiler.compile,source); if not ok then io.stderr:write(tostring(program),"\n"); os.exit(1) end
local generated_ok,generated=pcall(emit,program,input:gsub("\\","/"),{seed=seed,max_steps=max_steps,debug_symbols=debug_symbols,dynamic_compiler=dynamic_compiler,shuffle_blocks=shuffle_blocks})
if not generated_ok then io.stderr:write(tostring(generated),"\n"); os.exit(1) end
if output then local out,e=io.open(output,"wb"); if not out then io.stderr:write(tostring(e),"\n"); os.exit(1) end; out:write(generated); out:close() else io.write(generated) end
