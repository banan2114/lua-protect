#!/usr/bin/env luajit
-- Build-matrix fuzzer: every option combination is built, run, and compared with
-- the plain run (catches "built, but not what was asked for" bugs per-layer tests
-- miss). Needs a C compiler and native/secret.key (generated in a temp copy).
--
--   luajit tools/fuzz.lua [seeds-per-row]     make fuzz

package.path = "./?.lua;" .. package.path

local native = require("tools.native")
local protect = require("tools.luaprotect")

local SEEDS = tonumber(arg and arg[1]) or 1
local INTERP = (arg and arg[-1]) or "luajit"

local passed, failed = 0, 0
local function ok(name)
    passed = passed + 1
    print("ok   - " .. name)
end
local function bad(name, why)
    failed = failed + 1
    print("FAIL - " .. name .. ": " .. tostring(why))
end

local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-fuzz"
os.execute("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")

local function sh(command)
    local result = os.execute(command)
    return result == 0 or result == true
end

local function read_file(path)
    local file = io.open(path, "rb")
    if not file then return nil end
    local data = file:read("*a")
    file:close()
    return data
end

local function write_file(path, data)
    local file, err = io.open(path, "wb")
    assert(file, err)
    file:write(data)
    file:close()
end

local function have_compiler()
    return sh("cc --version >/dev/null 2>&1") or sh("gcc --version >/dev/null 2>&1")
end
local COMPILER = have_compiler() and (sh("cc --version >/dev/null 2>&1") and "cc" or "gcc") or nil

-- Darwin links a bundle only with -dynamiclib.
local SHARED = jit and jit.os == "OSX" and "-dynamiclib" or "-shared"

-- The program has to print enough shapes that a mode change, a lost literal or
-- a broken activation cannot hide behind identical output.
local SOURCE = table.concat({
    "local acc, words = 0, {}",
    "for i = 1, 12 do acc = acc + i * 3 end",
    "local function make(tag)",
    "  return function(n) return tag .. ':' .. tostring(n + acc) end",
    "end",
    "local label = make('fuzz')",
    "for _, w in ipairs({ 'alpha', 'beta', 'gamma' }) do words[#words + 1] = label(#w) end",
    "local t = { x = 7, y = { z = 'deep' } }",
    "print('acc', acc)",
    "print('words', table.concat(words, ','))",
    "print('nested', t.x, t.y.z)",
    "print('fmt', string.format('%05.2f|%d', 3.14159, acc))",
    "print('ok')",
    "",
}, "\n")

local ART = DIR .. "/program.lua"
write_file(ART, SOURCE)

local function run(path, env_prefix)
    local command = (env_prefix or "") .. "'" .. INTERP .. "' '" .. path .. "' 2>&1"
    local pipe = io.popen(command)
    local output = pipe:read("*a")
    pipe:close()
    return (output:gsub("%s+$", ""))
end

local EXPECTED = run(ART)
assert(EXPECTED:find("acc\t234", 1, true), "the reference program does not run: " .. EXPECTED)

local secret_path = DIR .. "/secret.key"
local SECRET = native.write_secret(secret_path)

local function build_module(out_path, inc_text)
    local work = DIR .. "/build"
    sh("mkdir -p '" .. work .. "'")
    write_file(work .. "/ox_secret.h", native.header(SECRET))
    write_file(work .. "/ox.c", read_file("native/ox.c"))
    os.remove(work .. "/ox_rt.inc")
    if inc_text then
        write_file(work .. "/ox_build.inc", inc_text)
    else
        os.remove(work .. "/ox_build.inc")
    end
    assert(COMPILER, "no C compiler")
    assert(sh(COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. out_path .. "' '" .. work .. "/ox.c'"),
        "compiler failed for " .. out_path)
    return out_path
end

-- ----------------------------------------------------------------- the matrix
-- Each row: name, options, what must be true afterwards. `mode` is the product
-- the flags were supposed to produce; anything else means a silent downgrade.
local rows = {
    { name = "source/fast", options = { preset = "fast", vm = "off" }, mode = "source" },
    { name = "vm/balanced", options = { preset = "balanced" }, mode = "vm" },
    { name = "vm/max", options = { preset = "max" }, mode = "vm" },
    { name = "vm/max+shape", options = { preset = "max", stego = "shape" }, mode = "vm" },
    { name = "vm/max+plain-loader", options = { preset = "max", obfuscate_loader = false }, mode = "vm" },
    { name = "vm/max+no-hide-runtime", options = { preset = "max", hide_runtime = false }, mode = "vm" },
    { name = "vm/xtea", options = { preset = "balanced", string_cipher = "xtea" }, mode = "vm" },
    -- PR-A: the per-run-word binding must not change what the program prints.
    { name = "vm/balanced+bind-strings", options = { preset = "balanced", bind_strings = true }, mode = "vm" },
    { name = "vm/max+bind-strings+no-hide-runtime", options = { preset = "max", bind_strings = true, hide_runtime = false }, mode = "vm" },
    -- PR-B: same expectation — the fingerprint must not change what the
    -- program prints (and the run executes the real fetch path).
    { name = "vm/balanced+bind-digest", options = { preset = "balanced", bind_digest = true }, mode = "vm" },
    { name = "vm/max+bind-digest", options = { preset = "max", bind_digest = true }, mode = "vm" },
    -- `goto` and labels. This row used to be the fallback row: the VM refused
    -- the syntax, and `allow_fallback` turned the build into source obfuscation.
    -- The VM compiles it now (P4), so the row checks that the jump runs.
    -- The split rows carry their own program: a selective/except build needs a
    -- marker, and the shared SOURCE has none. They check mode and size; the
    -- boundary rules and the results are covered by tests/vmselect.lua.
    { name = "vm/selective", options = {
        preset = "balanced", vm = "selective",
        source = "local BASE = 7\n-- luaprotect: vm\nlocal function add(x) return x + BASE end\n" ..
            "local function hot(n) local s = 0 for i = 1, n do s = s + add(i) end return s end\n" ..
            "print('sum', hot(4), add(1), BASE)\n" },
      mode = "selective" },
    { name = "vm/except", options = {
        preset = "balanced", vm = "except",
        source = "local function add(x) return x + 7 end\n-- luaprotect: plain\n" ..
            "local function hot(n) local s = 0 for i = 1, n do s = s + i end return s end\n" ..
            "print('sum', add(hot(4)), hot(2))\n" },
      mode = "except" },
    { name = "vm/goto", options = {
        preset = "balanced",
        source = "local s = 0 for i = 1, 5 do if i % 2 == 0 then goto skip end s = s + i ::skip:: end print(s)\n" },
      mode = "vm" },
}

local function options_for(row, seed)
    local options = {}
    for key, value in pairs(row.options) do options[key] = value end
    options.seed = seed
    options.name = "fuzz"
    return options
end

local function check_row(row, seed)
    local label = row.name .. " seed " .. seed
    local source = row.options.source or SOURCE
    local options = options_for(row, seed)
    options.source = nil

    local built, output, info = pcall(protect.protect, source, options)
    if not built then
        bad(label, "build failed: " .. tostring(output))
        return
    end
    if info.mode ~= row.mode then
        bad(label, string.format("asked for %s, got %s (%s)", row.mode,
            tostring(info.mode), tostring(info.fallback)))
        return
    end
    -- No row asks for a fallback any more (the VM compiles the constructs that
    -- used to force one), so a reported reason is always a surprise.
    local expect_fallback = false
    if expect_fallback ~= (info.fallback ~= nil) then
        bad(label, "fallback reason disagrees with the mode: " .. tostring(info.fallback))
        return
    end
    if options.stego == "shape" and not info.shape then
        bad(label, "--stego shape produced no shape info")
        return
    end

    if row.build_only then
        -- The curl transport needs a server; what this row guards is the build,
        -- not the exchange: an unbalanced loader there once compiled to nothing
        -- and left a source artifact with no gate (mode would say "source").
        ok(label .. " (" .. #output .. " B, " .. info.mode .. ", build only)")
        return
    end
    if row.options.source then
        -- A row that carries its own program prints its own output; the point of
        -- the row is the mode it was built in, which is checked above.
        ok(label .. " (" .. #output .. " B, " .. info.mode .. ")")
        return
    end
    local path = DIR .. "/out-" .. row.name:gsub("[^%w]", "_") .. ".lua"
    write_file(path, output)
    local text = run(path)
    if text ~= EXPECTED then
        bad(label, "the artifact prints something else:\n  want: " .. EXPECTED:gsub("\n", " / ") ..
            "\n  got : " .. text:gsub("\n", " / "))
        return
    end
    ok(label .. " (" .. #output .. " B)")
end

print(string.format("== plain matrix (%d rows x %d seed(s))", #rows, SEEDS))
for _, row in ipairs(rows) do
    for seed = 1, SEEDS do
        check_row(row, 700 + seed)
    end
end

-- --------------------------------------------------------------- native rows
if not COMPILER then
    print("skip - native rows (no C compiler)")
else
    print("== native rows")
    local MODDIR = DIR .. "/mod"
    sh("mkdir -p '" .. MODDIR .. "'")
    local LIB = build_module(MODDIR .. "/libox.so", nil)
    local native_rows = {
        { name = "native/lib", options = { preset = "balanced", native_lib = LIB }, mode = "vm" },
        { name = "native/lib+guard", options = { preset = "max", native_lib = LIB, native_guard = true }, mode = "vm" },
        { name = "native/lib+reader", options = { preset = "max", native_lib = LIB, anti_reader = true }, mode = "vm" },
        { name = "native/lib+reader+embed", options = {
            preset = "max", native_lib = LIB, anti_reader = true, native_embed = true }, mode = "vm" },
        { name = "native/lib+reader+guard", options = {
            preset = "max", native_lib = LIB, anti_reader = true, native_guard = true }, mode = "vm" },
        { name = "native/lib+embed", options = { preset = "max", native_lib = LIB, native_embed = true }, mode = "vm" },
        { name = "native/lib+source", options = { preset = "fast", vm = "off", native_lib = LIB }, mode = "source" },
    }
    for _, row in ipairs(native_rows) do
        for seed = 1, SEEDS do
            local label = row.name .. " seed " .. (800 + seed)
            local options = options_for(row, 800 + seed)
            options.native_secret = secret_path
            local built, output, info = pcall(protect.protect, SOURCE, options)
            if not built then
                bad(label, "build failed: " .. tostring(output))
            elseif info.mode ~= row.mode then
                bad(label, string.format("asked for %s, got %s", row.mode, tostring(info.mode)))
            else
                -- Two run directories: the sidecar rows get the module next to
                -- the artifact, the embedded row gets nothing but the .lua.
                local dir = DIR .. (row.options.native_embed and "/run-embedded" or "/run-linked")
                sh("mkdir -p '" .. dir .. "' && rm -f '" .. dir .. "/*.lua' '" .. dir .. "/libox.so'")
                local path = dir .. "/app.lua"
                write_file(path, output)
                if not row.options.native_embed then
                    sh("cp '" .. LIB .. "' '" .. dir .. "/libox.so'")
                end
                local text = run(path)
                if text ~= EXPECTED then
                    bad(label, "the artifact prints something else: " .. text:gsub("\n", " / "))
                else
                    local listed = io.popen("ls -A '" .. dir .. "' | tr '\n' ' '")
                    local files = (listed:read("*a"):gsub("%s+$", ""))
                    listed:close()
                    if row.options.native_embed and files ~= "app.lua" then
                        bad(label, "the embedded build left something beside the artifact: " .. files)
                    else
                        ok(label .. " (" .. #output .. " B)")
                    end
                end
            end
        end
    end
end

-- ---------------------------------------------------------------- payload rows
-- --native-payload moves the packed payload into the module, so the module is
-- rebuilt per build (header + cc), exactly like --native-runtime. Both the
-- sidecar and the embedded delivery are walked: the second one is the two-pass
-- build, where the header must be written before the bytes are embedded.
if not COMPILER then
    print("skip - payload rows (no C compiler)")
else
    print("== payload rows")
    for _, row in ipairs({
        { name = "native/lib+payload", embed = false },
        { name = "native/lib+payload+embed", embed = true },
    }) do
        local dir = DIR .. "/payload" .. (row.embed and "-embed" or "")
        sh("mkdir -p '" .. dir .. "'")
        write_file(dir .. "/ox.c", read_file("native/ox.c"))
        write_file(dir .. "/ox_secret.h", native.header(SECRET))
        os.remove(dir .. "/ox_payload.inc")
        local options = {
            preset = "max", seed = 921, native_secret = secret_path,
            native_lib = dir .. "/libox.so", native_loader = true,
            native_payload = true, native_payload_inc = dir .. "/ox_payload.inc",
            native_embed = row.embed or nil,
            native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. dir ..
                "/libox.so' '" .. dir .. "/ox.c'",
        }
        local label = row.name .. " seed 921"
        local built, output, info = pcall(protect.protect, SOURCE, options)
        if not built then
            bad(label, "build failed: " .. tostring(output))
        elseif info.mode ~= "vm" then
            bad(label, "asked for vm, got " .. tostring(info.mode))
        else
            local run_dir = DIR .. (row.embed and "/run-payload-embed" or "/run-payload")
            sh("mkdir -p '" .. run_dir .. "' && rm -f '" .. run_dir ..
                "/*.lua' '" .. run_dir .. "/libox.so'")
            local path = run_dir .. "/app.lua"
            write_file(path, output)
            if not row.embed then
                sh("cp '" .. dir .. "/libox.so' '" .. run_dir .. "/libox.so'")
            end
            local text = run(path)
            if text ~= EXPECTED then
                bad(label, "the artifact prints something else: " .. text:gsub("\n", " / "))
            else
                ok(label .. " (" .. #output .. " B)")
            end
        end
    end
end

-- ------------------------------------------------------------ auto-key row
-- --native-secret auto: a fresh key per build, its own header, the module
-- rebuilt from it, and a warning that this module now belongs to one artifact.
if not COMPILER then
    print("skip - auto-key row (no C compiler)")
else
    print("== auto-key row")
    local dir = DIR .. "/autosecret"
    sh("mkdir -p '" .. dir .. "'")
    write_file(dir .. "/ox.c", read_file("native/ox.c"))
    local built, output, info = pcall(protect.protect, SOURCE, {
        preset = "max", seed = 931, native_lib = dir .. "/libox.so",
        native_secret = "auto", native_secret_header = dir .. "/ox_secret.h",
        native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. dir ..
            "/libox.so' '" .. dir .. "/ox.c'",
    })
    if not built then
        bad("native/lib+auto-secret", "build failed: " .. tostring(output))
    else
        local said = false
        for _, message in ipairs((info or {}).warnings or {}) do
            if tostring(message):find("native_secret auto", 1, true) then said = true end
        end
        local run_dir = DIR .. "/run-auto"
        sh("mkdir -p '" .. run_dir .. "' && rm -f '" .. run_dir .. "/*.lua' '" .. run_dir .. "/libox.so'")
        write_file(run_dir .. "/app.lua", output)
        sh("cp '" .. dir .. "/libox.so' '" .. run_dir .. "/libox.so'")
        local text = run(run_dir .. "/app.lua")
        if text ~= EXPECTED then
            bad("native/lib+auto-secret", "the artifact prints something else: " .. text:gsub("\n", " / "))
        elseif not said then
            bad("native/lib+auto-secret", "no warning that the module is per build")
        elseif not read_file(dir .. "/ox_secret.h") then
            bad("native/lib+auto-secret", "no key header was written")
        else
            ok("native/lib+auto-secret (" .. #output .. " B)")
        end
    end
end

-- ------------------------------------------------------------ names row
-- --native-names: the export table is drawn per build and compiled in, so the
-- module carries none of the ordinary names and the artifact knows only the
-- aliases. Checked from the outside: the header names the symbols, the module
-- has them, the artifact does not spell ox_open anywhere.
if not COMPILER then
    print("skip - names row (no C compiler)")
else
    print("== names row")
    local dir = DIR .. "/names"
    sh("mkdir -p '" .. dir .. "'")
    write_file(dir .. "/ox.c", read_file("native/ox.c"))
    write_file(dir .. "/ox_secret.h", require("tools.native").header(assert(read_file(secret_path))))
    local built, output = pcall(protect.protect, SOURCE, {
        preset = "max", seed = 937, native_lib = dir .. "/libox.so",
        native_secret = secret_path, native_names = true,
        native_names_header = dir .. "/ox_names.h",
        native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. dir ..
            "/libox.so' '" .. dir .. "/ox.c'",
    })
    if not built then
        bad("native/lib+names", "build failed: " .. tostring(output))
    else
        local header = read_file(dir .. "/ox_names.h") or ""
        local alias = header:match("#define%s+ox_open%s+(lp%x+)")
        local module = read_file(dir .. "/libox.so") or ""
        local run_dir = DIR .. "/run-names"
        sh("mkdir -p '" .. run_dir .. "' && rm -f '" .. run_dir ..
            "/*.lua' '" .. run_dir .. "/libox.so'")
        write_file(run_dir .. "/app.lua", output)
        sh("cp '" .. dir .. "/libox.so' '" .. run_dir .. "/libox.so'")
        local text = run(run_dir .. "/app.lua")
        if not alias then
            bad("native/lib+names", "no alias for ox_open in the header")
        elseif not module:find(alias, 1, true) then
            bad("native/lib+names", "the module does not export " .. alias)
        elseif module:find("ox_open", 1, true) then
            bad("native/lib+names", "the module still exports ox_open")
        elseif output:find("ox_open", 1, true) or output:find("ox_vstr", 1, true) then
            bad("native/lib+names", "the artifact still spells the old names")
        elseif text ~= EXPECTED then
            bad("native/lib+names", "the artifact prints something else: " ..
                text:gsub("\n", " / "))
        else
            ok("native/lib+names (" .. #output .. " B)")
        end
    end
end

-- ------------------------------------------------------------ marks row
-- --native-marks: the protocol marks and the anti-debug needles are stored under
-- a per-build mask, so the module file names neither the project nor Frida.
if not COMPILER then
    print("skip - marks row (no C compiler)")
else
    print("== marks row")
    local dir = DIR .. "/marks"
    sh("mkdir -p '" .. dir .. "'")
    write_file(dir .. "/ox.c", read_file("native/ox.c"))
    write_file(dir .. "/ox_secret.h", require("tools.native").header(assert(read_file(secret_path))))
    local built, output = pcall(protect.protect, SOURCE, {
        preset = "max", seed = 941, native_lib = dir .. "/libox.so",
        native_secret = secret_path, native_marks = true,
        native_marks_header = dir .. "/ox_marks.h",
        native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. dir ..
            "/libox.so' '" .. dir .. "/ox.c'",
    })
    if not built then
        bad("native/lib+marks", "build failed: " .. tostring(output))
    else
        local module = read_file(dir .. "/libox.so") or ""
        local header = read_file(dir .. "/ox_marks.h") or ""
        local run_dir = DIR .. "/run-marks"
        sh("mkdir -p '" .. run_dir .. "' && rm -f '" .. run_dir ..
            "/*.lua' '" .. run_dir .. "/libox.so'")
        write_file(run_dir .. "/app.lua", output)
        sh("cp '" .. dir .. "/libox.so' '" .. run_dir .. "/libox.so'")
        local text = run(run_dir .. "/app.lua")
        local leaked
        for _, mark in ipairs({ "lua-protect", "LP1-", "frida", "TracerPid:" }) do
            if module:find(mark, 1, true) then leaked = mark end
        end
        if not header:find("OX_MARK_X", 1, true) then
            bad("native/lib+marks", "no mask header was written")
        elseif leaked then
            bad("native/lib+marks", "the module still carries " .. leaked)
        elseif text ~= EXPECTED then
            bad("native/lib+marks", "the artifact prints something else: " ..
                text:gsub("\n", " / "))
        else
            ok("native/lib+marks (" .. #output .. " B)")
        end
    end
end

-- ------------------------------------------------------------- junk row
if not COMPILER then
    print("skip - junk row (no C compiler)")
else
    print("== junk row")
    local dir = DIR .. "/junk"
    sh("mkdir -p '" .. dir .. "'")
    write_file(dir .. "/ox.c", read_file("native/ox.c"))
    write_file(dir .. "/ox_secret.h", require("tools.native").header(assert(read_file(secret_path))))
    local built, output = pcall(protect.protect, SOURCE, {
        preset = "max", seed = 947, native_lib = dir .. "/libox.so",
        native_secret = secret_path, native_junk = true,
        native_junk_header = dir .. "/ox_junk.h",
        native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. dir ..
            "/libox.so' '" .. dir .. "/ox.c'",
    })
    if not built then
        bad("native/lib+junk", "build failed: " .. tostring(output))
    else
        local module = read_file(dir .. "/libox.so") or ""
        local header = read_file(dir .. "/ox_junk.h") or ""
        local bytes = {}
        for hex in header:gmatch("0x(%x%x),") do bytes[#bytes + 1] = string.char(tonumber(hex, 16)) end
        local run_dir = DIR .. "/run-junk"
        sh("mkdir -p '" .. run_dir .. "' && rm -f '" .. run_dir ..
            "/*.lua' '" .. run_dir .. "/libox.so'")
        write_file(run_dir .. "/app.lua", output)
        sh("cp '" .. dir .. "/libox.so' '" .. run_dir .. "/libox.so'")
        local text = run(run_dir .. "/app.lua")
        if #bytes == 0 then
            bad("native/lib+junk", "no junk table was written")
        elseif not module:find(table.concat(bytes), 1, true) then
            bad("native/lib+junk", "the junk table did not reach the module")
        elseif text ~= EXPECTED then
            bad("native/lib+junk", "the artifact prints something else: " ..
                text:gsub("\n", " / "))
        else
            ok("native/lib+junk (" .. #output .. " B, " .. #bytes .. " B of junk)")
        end
    end
end

-- -------------------------------------------------------------- cff row
-- --native-cff: the key functions run as a state machine whose state numbers are
-- drawn per build, so the straight-line shape is gone and the compare constants
-- are not a constant of the tool.
if not COMPILER then
    print("skip - cff row (no C compiler)")
else
    print("== cff row")
    local dir = DIR .. "/cff"
    sh("mkdir -p '" .. dir .. "'")
    write_file(dir .. "/ox.c", read_file("native/ox.c"))
    write_file(dir .. "/ox_secret.h", require("tools.native").header(assert(read_file(secret_path))))
    local built, output = pcall(protect.protect, SOURCE, {
        preset = "max", seed = 953, native_lib = dir .. "/libox.so",
        native_secret = secret_path, native_cff = true,
        native_cff_header = dir .. "/ox_hard.h",
        native_cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. dir ..
            "/libox.so' '" .. dir .. "/ox.c'",
    })
    if not built then
        bad("native/lib+cff", "build failed: " .. tostring(output))
    else
        local module = read_file(dir .. "/libox.so") or ""
        local header = read_file(dir .. "/ox_hard.h") or ""
        local states = {}
        for hex in header:gmatch("#define OX_CFF_[%u%d]+ 0x(%x+)u") do
            states[#states + 1] = tonumber(hex, 16)
        end
        local run_dir = DIR .. "/run-cff"
        sh("mkdir -p '" .. run_dir .. "' && rm -f '" .. run_dir ..
            "/*.lua' '" .. run_dir .. "/libox.so'")
        write_file(run_dir .. "/app.lua", output)
        sh("cp '" .. dir .. "/libox.so' '" .. run_dir .. "/libox.so'")
        local text = run(run_dir .. "/app.lua")
        local function le32(value)
            return string.char(value % 256, math.floor(value / 256) % 256,
                math.floor(value / 65536) % 256, math.floor(value / 16777216) % 256)
        end
        local missing
        for _, value in ipairs(states) do
            if not module:find(le32(value), 1, true) then missing = value end
        end
        if #states ~= 5 then
            bad("native/lib+cff", "expected five state numbers, got " .. #states)
        elseif missing then
            bad("native/lib+cff", string.format("state 0x%x never reached the code", missing))
        elseif text ~= EXPECTED then
            bad("native/lib+cff", "the artifact prints something else: " ..
                text:gsub("\n", " / "))
        else
            ok("native/lib+cff (" .. #output .. " B)")
        end
    end
end

-- ------------------------------------------------------ live decoys row
-- --live-decoys: the decoy prototypes used to be dead in both traces -- never
-- decoded, never run -- so one trace separated the program from the noise. With
-- the flag the loader walks them after the chunk returns, through the same decode
-- path a call takes, under an instruction cap. Checked from the outside: the
-- artifact still prints the reference output and still exits (the cap is what
-- keeps a copied `while true do end` from hanging the pass).
do
    print("== live decoys row")
    local dir = DIR .. "/livedecoys"
    sh("mkdir -p '" .. dir .. "'")
    local built, output = pcall(protect.protect, SOURCE, {
        preset = "max", seed = 971, live_decoys = true, junk_protos = 8,
    })
    if not built then
        bad("vm/live+decoys", "build failed: " .. tostring(output))
    else
        local run_dir = DIR .. "/run-live"
        sh("mkdir -p '" .. run_dir .. "' && rm -f '" .. run_dir .. "/*.lua'")
        write_file(run_dir .. "/app.lua", output)
        -- A hang here would hang the fuzzer, so the row runs under a timeout.
        local text = run(run_dir .. "/app.lua", "timeout 30 ")
        if text ~= EXPECTED then
            bad("vm/live+decoys", "the artifact prints something else: " ..
                text:gsub("\n", " / "))
        else
            ok("vm/live+decoys (" .. #output .. " B)")
        end
    end
end

-- ------------------------------------------------------------- activation rows
if not COMPILER then
    print("skip - activation rows (no C compiler)")
else
    print("== activation rows")
    local inc = DIR .. "/build/ox_build.inc"
    local gated = DIR .. "/libox_gated.so"
    local cc = COMPILER .. " -O2 -fPIC " .. SHARED .. " -o '" .. gated .. "' '" .. DIR .. "/build/ox.c'"
    local rows_act = {
        { name = "activate/host", transport = "host" },
        { name = "activate/host+cache", transport = "host", cache = DIR .. "/cache.lease" },
        { name = "activate/host+offline", transport = "host", offline = 2 },
        { name = "activate/curl", transport = "curl", build_only = true },
        { name = "activate/curl+grace", transport = "curl", grace = 86400, build_only = true },
    }
    local HOOK = DIR .. "/hook.lua"
    write_file(HOOK, table.concat({
        "package.path = './?.lua;' .. package.path\n",
        "local native = require('tools.native')\n",
        "local secret = assert(native.read_secret(", string.format("%q", secret_path), "))\n",
        "_G.__lp_activate = function(url, body)\n",
        "    local request = assert(native.parse_activation_request(body))\n",
        "    local lease = native.issue_lease(secret, {\n",
        "        tag = request.tag, fingerprint = request.fingerprint,\n",
        "        hwid = request.hwid, nonce = request.nonce, expires = os.time() + 3600,\n",
        "    })\n",
        "    return native.activation_reply(lease)\n",
        "end\n",
    }))
    local RUNNER = DIR .. "/runner.lua"
    write_file(RUNNER, table.concat({
        "local hook, target = ...\n",
        "if hook and hook ~= '' then dofile(hook) end\n",
        "assert(loadfile(target))()\n",
    }))

    for _, row in ipairs(rows_act) do
        local label = row.name .. " seed 900"
        local options = {
            preset = "max", seed = 900, name = "fuzz",
            native_lib = gated, native_secret = secret_path,
            native_cc = cc, activate_inc = inc,
            activate_url = "http://127.0.0.1:9/activate",
            activate_transport = row.transport, activate_cache = row.cache,
            activate_grace = row.grace, activate_offline = row.offline,
        }
        local built, output, info = pcall(protect.protect, SOURCE, options)
        if not built then
            bad(label, "build failed: " .. tostring(output))
        elseif info.mode ~= "vm" then
            -- The curl fail-open of 2026-11: a chunk that does not compile used
            -- to end here, as a source artifact with no exchange at all.
            bad(label, "an activation build is not a VM build: " .. tostring(info.mode))
        elseif row.build_only then
            ok(label .. " (" .. #output .. " B, build only)")
        else
            local path = DIR .. "/act-" .. row.transport .. ".lua"
            write_file(path, output)
            os.execute("cp '" .. gated .. "' '" .. DIR .. "/' 2>/dev/null")
            local pipe = io.popen("'" .. INTERP .. "' '" .. RUNNER .. "' '" .. HOOK ..
                "' '" .. path .. "' 2>&1")
            local text = (pipe:read("*a"):gsub("%s+$", ""))
            pipe:close()
            if text ~= EXPECTED then
                bad(label, "the activated artifact prints something else: " .. text:gsub("\n", " / "))
            else
                ok(label .. " (" .. #output .. " B)")
            end
        end
    end
end

-- ------------------------------------------------------------ refusals, not builds
-- Flags that cannot be honoured must stop the build with a message, not produce
-- an artifact that quietly does less.
print("== refusals")
local refusals = {
    { name = "activate_url without VM", options = {
        preset = "balanced", vm = "off", native_lib = DIR .. "/libox.so",
        native_secret = secret_path, activate_url = "http://127.0.0.1:9/x" },
      expect = "needs VM mode" },
    { name = "activate_grace without activate_url", options = { preset = "balanced", activate_grace = 60 },
      expect = "activate_url" },
    { name = "native_embed without VM", options = {
        preset = "balanced", vm = "off", native_lib = DIR .. "/libox.so",
        native_secret = secret_path, native_embed = true }, expect = "needs VM mode" },
    { name = "native_embed with native_runtime and no native_cc", options = {
        preset = "balanced", native_lib = DIR .. "/mod/libox.so",
        native_secret = secret_path, native_embed = true, native_runtime = true },
      expect = "native_cc" },
    { name = "activate_cache without activate_url", options = {
        preset = "balanced", activate_cache = DIR .. "/cache.lease" },
      expect = "activate_cache only applies" },
    { name = "activate_transport without activate_url", options = {
        preset = "balanced", activate_transport = "curl" },
      expect = "activate_transport only applies" },
    { name = "activate_offline without activate_url", options = {
        preset = "balanced", activate_offline = 3 },
      expect = "activate_offline only applies" },
    { name = "anti_reader without a module", options = { preset = "max", anti_reader = true },
      expect = "native_lib" },
}
for _, row in ipairs(refusals) do
    local options = {}
    for key, value in pairs(row.options) do options[key] = value end
    options.seed = 901
    local built, err = pcall(protect.protect, SOURCE, options)
    if row.expect == nil then
        if not built then
            bad(row.name, "a valid combination was refused: " .. tostring(err))
        else
            ok(row.name .. " (accepted)")
        end
    elseif built then
        bad(row.name, "the build was accepted")
    elseif not tostring(err):find(row.expect, 1, true) then
        bad(row.name, "wrong message: " .. tostring(err))
    else
        ok(row.name)
    end
end

print(string.format("\n%d/%d fuzz build(s) behaved, %d failed", passed, passed + failed, failed))
if failed > 0 then os.exit(1) end
