-- Tests for the end-to-end release builder (tools/luaprotect.lua).
local protect = require("tools.luaprotect")

-- io.popen on Windows runs the line through cmd.exe, which does not understand
-- the MSYS path bash puts in arg[-1] (/d/a/... instead of D:\a\...). Fix the
-- path once here instead of teaching every call site.
local IS_WINDOWS = package.config:sub(1, 1) == "\\"

-- The interpreter sits at the most negative arg index: when launched with -e,
-- arg[-1] is the -e code string and the luajit path is deeper (this is how
-- the Windows runner invokes the suite).
local function interpreter()
    local i, path = -1, nil

    while arg and arg[i] ~= nil do
        path = arg[i]
        i = i - 1
    end

    return path or "luajit"
end

-- Interpreter path formatted for cmd.exe: bash gives /d/a/... while cmd
-- expects D:\a\... and does not append .exe when a directory is present.
local function windows_exe()
    local path = interpreter():gsub("^/(%a)/", "%1:/"):gsub("/", "\\")

    if path:find("\\") and not path:match("%.[A-Za-z0-9]+$") then
        path = path .. ".exe"
    end

    return path
end

-- Where the signer key for the tests below lives: a writable temp location,
-- never the checkout.
--
-- The old helper probed TMP/TEMP/TMPDIR and fell back to ".", so a run with
-- TMPDIR unset wrote luaprotect-test-signer.key into the repo root -- it rode
-- into a commit once. Nothing here may answer the current directory: the temp
-- hints are probed for real (on Windows TMPDIR under git-bash is "/tmp", a
-- drive-relative path that usually does not exist), then os.tmpname(), and if
-- neither gives a writable place the suite stops and names the problem rather
-- than dirtying the tree.
local function signer_key_path()
    local tried = {}

    local function is_absolute(path)
        return path:sub(1, 1) == "/" or path:match("^%a:[/\\]") ~= nil
    end

    local function writable(root)
        local probe = root .. "/.luaprotect-write-probe"
        local handle = io.open(probe, "wb")

        if not handle then return false end
        handle:close()
        os.remove(probe)

        return true
    end

    local counter = 0

    local function unique_key(root)
        counter = counter + 1
        -- Unique without touching the global RNG: the clock alone repeats
        -- across runs on a fast machine, the counter covers this one.
        return root .. "/luaprotect-test-signer-" .. tostring(os.time())
            .. "-" .. tostring(math.floor(os.clock() * 1000000))
            .. "-" .. counter .. ".key"
    end

    -- os.tmpname() names a file in the platform temp dir (absolute on POSIX,
    -- which also creates it; a bare drive-relative name under MinGW, whose
    -- directory cannot be derived).
    local tmpname = os.tmpname()
    os.remove(tmpname)
    local absolute = is_absolute(tmpname)
    local roots = {}

    -- Iterate the *names*, not their values: ipairs stops at the first nil, so
    -- `ipairs({ os.getenv("TMP"), ... })` silently dropped TEMP and TMPDIR
    -- whenever an earlier one was unset (saved on POSIX by the os.tmpname()
    -- fallback, but a MinGW box with TMP unset and TMPDIR set would have been
    -- refused for no reason).
    for _, name in ipairs({ "TMP", "TEMP", "TMPDIR" }) do
        local hint = os.getenv(name)
        local root = hint and hint:gsub("[/\\]+$", "") or ""

        if root ~= "" then roots[#roots + 1] = root end
    end

    for _, root in ipairs(roots) do
        -- A relative hint means "relative to whatever the cwd happens to be",
        -- which is the directory this must never write to: skip it.
        if is_absolute(root) and writable(root) then return unique_key(root) end
        tried[#tried + 1] = is_absolute(root) and root or root .. " (relative)"
    end

    if absolute then
        local folder = tmpname:match("^(.*)[/\\][^/\\]*$")

        if folder and writable(folder) then return tmpname end
        if folder then tried[#tried + 1] = folder end
    end

    error("luaprotect tests: no writable temp directory for the signer key ("
        .. (tried[1] and "tried " .. table.concat(tried, ", ")
            or "TMP, TEMP and TMPDIR are unset or empty, and os.tmpname() "
            .. "gave no usable directory")
        .. "); set TMPDIR to a writable directory -- the key is never written "
        .. "into the checkout", 0)
end

-- Run the CLI in a subprocess and return its output.
--
-- On Windows io.popen goes through cmd.exe, which mishandles quoted paths.
-- Try four invocation forms from safest onward; the first avoids quotes by
-- putting the interpreter directory in PATH. Shell errors are not treated as output.
local SHELL_NOISE = {
    "is not recognized as an internal or external command",
    "operable program or batch file",
    "The filename, directory name, or volume label syntax is incorrect",
    "command not found",
}

local function shell_noise(text)
    for _, marker in ipairs(SHELL_NOISE) do
        if text:find(marker, 1, true) then
            return true
        end
    end

    return false
end

local function sh_quote(text)
    return "'" .. text:gsub("'", [['\'']]) .. "'"
end

-- Returned when the shell could not launch the process at all.
local cli_unavailable = setmetatable({}, { __tostring = function() return "<no process>" end })

local function cli(args)
    local tried, fallback = {}, ""
    local line_args = "tools/luaprotect.lua " .. args .. " 2>&1"
    local lines

    if IS_WINDOWS then
        local dir = windows_exe():match("^(.*)\\[^\\]+$") or "."
        local put_path = dir:find(" ", 1, true)
            and ('set "PATH=' .. dir .. ';%PATH%"&&')
            or ('set PATH=' .. dir .. ';%PATH%&&')

        lines = {
            put_path .. " luajit " .. line_args,
            '""' .. windows_exe() .. '" ' .. line_args .. '"',
            "bash -c " .. sh_quote(interpreter() .. " " .. line_args),
            windows_exe() .. " " .. line_args,
            "luajit " .. line_args,
        }
    else
        lines = { sh_quote(interpreter()) .. " " .. line_args }
    end

    for _, line in ipairs(lines) do
        local pipe = io.popen(line)

        if pipe then
            local text = (pipe:read("*a") or ""):gsub("%s+$", "")
            pipe:close()
            tried[#tried + 1] = line .. " => " .. text

            if text ~= "" and not shell_noise(text) then
                return text, tried
            end

            if fallback == "" and text ~= "" then
                fallback = text
            end
        end
    end

    -- Empty output is not a valid reply: caller receives cli_unavailable and
    -- decides whether to skip or fail.
    return cli_unavailable, tried
end

local total, failed = 0, 0

-- The mode checks below run after the builder has read the module secret, so
-- they must not depend on `native/secret.key` (generated by `make native`, not
-- committed): a fresh clone has no such file.
local KEY = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/luaprotect-test-secret.key"
do
    local native = require("tools.native")
    if not native.read_secret(KEY) then assert(native.write_secret(KEY)) end
end

local function test(name, fn)
    total = total + 1
    local ok, err = pcall(fn)
    if ok then print("ok   - " .. name)
    else failed = failed + 1; print("FAIL - " .. name .. ": " .. tostring(err)) end
end

local function evaluate(source)
    local chunk, err = loadstring(source, "@protected-test")
    assert(chunk, err)
    return chunk()
end

local function pack(...) return { n = select("#", ...), ... } end

local function same_results(a, b)
    assert(a.n == b.n, "result count changed")
    for i = 1, a.n do assert(a[i] == b[i], "result " .. i .. " changed") end
end

-- Deep equality over the stat tables the passes report (flat numerics
-- plus nested counter tables like inline's refused_reasons).
local function stats_equal(a, b)
    if type(a) ~= "table" or type(b) ~= "table" then return a == b end
    local count = 0
    for key, value in pairs(a) do
        if not stats_equal(value, b[key]) then return false end
        count = count + 1
    end
    local count_b = 0
    for _ in pairs(b) do count_b = count_b + 1 end
    return count == count_b
end

local VM_SOURCE = [[
    local function classify(n)
        if n > 10 then return "big" elseif n > 3 then return "mid" end
        return "small"
    end
    local out = {}
    for i = 1, 4 do out[i] = classify(i * 4) end
    return table.concat(out, "|"), "marker-string"
]]

-- Program compiled by the VM: labels/goto are now supported (P4), so the
-- fallback path is tested with a forced compiler failure instead of relying
-- on unsupported syntax.
local UNSUPPORTED_SOURCE = [[
    local total = 0
    for i = 1, 5 do
        if i == 3 then goto continue end
        total = total + i
        ::continue::
    end
    return total
]]

local function with_vm_refusal(fn)
    local luavm = require("tools.luavm")
    local original = luavm.compile
    luavm.compile = function() error("luavm: injected refusal", 0) end
    local ok, err = pcall(fn)
    luavm.compile = original
    if not ok then error(err, 0) end
end

test("default builds hide the VM interpreter, compat builds do not", function()
    local hidden = protect.protect(VM_SOURCE, { preset = "balanced", seed = 88 })
    assert(type(hidden) == "string" and #hidden > 0, "no output")
    assert(not hidden:find("coroutine", 1, true), "release still ships the interpreter")
    assert(not hidden:find("pcall", 1, true), "release still ships the interpreter")

    local compat = protect.protect(VM_SOURCE, { preset = "balanced", seed = 88, hide_runtime = false })
    assert(compat:find("coroutine", 1, true), "compat build should keep the interpreter readable")
    assert(evaluate(compat) == evaluate(hidden), "compat and hidden builds disagree")
end)

test("VM-capable input is virtualized and keeps its behavior", function()
    local output, info = protect.protect(VM_SOURCE, { seed = 101 })
    assert(info.mode == "vm", "expected VM mode, got " .. tostring(info.mode))
    assert(info.fallback == nil, "unexpected fallback reason")
    assert(info.dynamic_compiler == false, "dynamic compiler should be omitted when unused")
    same_results(pack(evaluate(VM_SOURCE)), pack(evaluate(output)))
    assert(not output:find("marker-string", 1, true), "user string leaked as plaintext")
    assert(not output:find("classify", 1, true), "source identifier leaked into VM output")
end)

test("VM output no longer carries generator signatures", function()
    local output = protect.protect(VM_SOURCE, { seed = 102 })
    for _, marker in ipairs({
        "__run", "__protos", "__constants", "__decode", "__enc",
        "__LUAVM_ERROR__", "Generated by", "tools/luavm", "embedded-luavm-compiler",
        "__obf_",
    }) do
        assert(not output:find(marker, 1, true), "signature leaked: " .. marker)
    end
end)

test("a VM refusal fails the build unless the fallback is asked for", function()
    -- A build that cannot be virtualized used to end as a source artifact with
    -- one line in the summary: 8 KB instead of 60 KB and no virtualization,
    -- which is a different product, not a slower build of the same one.
    local ok, err = true, nil
    with_vm_refusal(function() ok, err = pcall(protect.protect, UNSUPPORTED_SOURCE, { seed = 103 }) end)
    assert(not ok, "a silent fallback build was produced")
    err = tostring(err)
    assert(err:find("VM mode failed", 1, true), "wrong message: " .. err)
    assert(err:find("--allow-fallback", 1, true), "the message does not offer the way out: " .. err)

    local output, info
    with_vm_refusal(function()
        output, info = protect.protect(UNSUPPORTED_SOURCE, { seed = 103, allow_fallback = true })
    end)
    assert(info.mode == "source", "expected source mode, got " .. tostring(info.mode))
    assert(type(info.fallback) == "string", "fallback reason was not reported")
    assert(evaluate(output) == evaluate(UNSUPPORTED_SOURCE), "fallback output changed behavior")

    -- Control: without a forced failure the same program compiles into the VM.
    -- Labels and `goto` (ordinary `continue`) are supported (P4).
    local compiled, built = protect.protect(UNSUPPORTED_SOURCE, { seed = 103 })
    assert(built.mode == "vm", "goto no longer compiles in the VM: " .. tostring(built.mode))
    assert(evaluate(compiled) == evaluate(UNSUPPORTED_SOURCE), "goto changed behavior")
end)

test("--@vm(none) fallback after a VM refusal carries the source build's pass stats", function()
    -- The tiered fallback builds the whole program at source level with
    -- the same options; the artifact it ships is a source build, so the
    -- report must say what that build's passes did -- not nothing.
    local source = [[
        --@vm(none)
        local function add(a, b) return a + b end
        local total = 0
        for i = 1, 10 do total = add(total, i) end
        return total + bit.bnot(1)
    ]]
    local output, info
    with_vm_refusal(function()
        output, info = protect.protect(source,
            { seed = 103, allow_fallback = true, inline = true, unroll = true, mba = true })
    end)
    assert(info.mode == "source", "expected source mode, got " .. tostring(info.mode))
    assert(type(info.fallback) == "string", "fallback reason was not reported")
    assert(type(info.inline_stats) == "table", "the fallback build's inline stats are missing")
    assert(type(info.unroll_stats) == "table", "the fallback build's unroll stats are missing")
    assert(type(info.mba_stats) == "table", "the fallback build's mba stats are missing")
    assert(info.inline_stats.inlined >= 1, "inline did not fire in the fallback build")
    assert(info.unroll_stats.unrolled >= 1, "unroll did not fire in the fallback build")
    assert(info.mba_stats.applied_bnot >= 1, "mba did not fire in the fallback build")
    -- All three passes fire on this source, and the counts are exactly
    -- what a direct source build of the same text reports. (--vm off
    -- cannot carry the attribute, so the comparison drops the comment;
    -- comments are not AST.)
    local plain_source = source:gsub("--@vm%(none%)\n", "")
    local _, direct = protect.protect(plain_source,
        { seed = 103, vm = "off", inline = true, unroll = true, mba = true })
    for _, key in ipairs({ "inline_stats", "unroll_stats", "mba_stats" }) do
        assert(stats_equal(info[key], direct[key]),
            key .. " differ between the fallback and a direct source build")
    end
    assert(evaluate(output) == evaluate(plain_source), "the fallback changed the value")
end)

test("--vm selective fallback after a VM refusal carries the source build's pass stats", function()
    local source = [[
        -- luaprotect: vm
        local function add(a, b) return a + b end
        local total = 0
        for i = 1, 10 do total = add(total, i) end
        return total + bit.bnot(1)
    ]]
    local output, info
    with_vm_refusal(function()
        output, info = protect.protect(source,
            { seed = 103, allow_fallback = true, vm = "selective",
              inline = true, unroll = true, mba = true })
    end)
    assert(info.mode == "source", "expected source mode, got " .. tostring(info.mode))
    assert(type(info.fallback) == "string", "fallback reason was not reported")
    assert(type(info.inline_stats) == "table", "the fallback build's inline stats are missing")
    assert(type(info.unroll_stats) == "table", "the fallback build's unroll stats are missing")
    assert(type(info.mba_stats) == "table", "the fallback build's mba stats are missing")
    assert(info.inline_stats.inlined >= 1, "inline did not fire in the fallback build")
    assert(info.unroll_stats.unrolled >= 1, "unroll did not fire in the fallback build")
    assert(info.mba_stats.applied_bnot >= 1, "mba did not fire in the fallback build")
    -- The marker is a comment, so the direct source build sees the same
    -- AST; the counts must match exactly.
    local _, direct = protect.protect(source,
        { seed = 103, vm = "off", inline = true, unroll = true, mba = true })
    for _, key in ipairs({ "inline_stats", "unroll_stats", "mba_stats" }) do
        assert(stats_equal(info[key], direct[key]),
            key .. " differ between the fallback and a direct source build")
    end
    assert(evaluate(output) == evaluate(source), "the fallback changed the value")
end)

test("strict VM policy reports a VM refusal", function()
    local ok, err = true, nil
    with_vm_refusal(function() ok, err = pcall(protect.protect, UNSUPPORTED_SOURCE, { seed = 104, vm = "on" }) end)
    assert(not ok, "vm=on should reject a refused input")
    assert(tostring(err):find("VM mode failed", 1, true), "unexpected error: " .. tostring(err))
end)

test("vm=off produces source-level output that still works", function()
    local output, info = protect.protect(VM_SOURCE, { seed = 105, vm = "off" })
    assert(info.mode == "source", "expected source mode")
    same_results(pack(evaluate(VM_SOURCE)), pack(evaluate(output)))
end)

test("presets choose the documented strategies", function()
    local _, fast = protect.protect(VM_SOURCE, { preset = "fast", seed = 106 })
    assert(fast.mode == "source", "fast preset should stay at source level")
    local _, balanced = protect.protect(VM_SOURCE, { preset = "balanced", seed = 106 })
    assert(balanced.mode == "vm", "balanced preset should use the VM when possible")
    local _, max = protect.protect(VM_SOURCE, { preset = "max", seed = 106 })
    assert(max.mode == "vm", "max preset should use the VM when possible")
    assert(max.string_mode == "lazy", "VM builds must memoize runtime string literals")
    local _, source_max = protect.protect(VM_SOURCE, { preset = "max", seed = 106, vm = "off" })
    assert(source_max.string_mode == "inline", "source-mode max should use inline decoding")
    assert(not pcall(protect.preset, "turbo"), "unknown preset must be rejected")
end)

test("--vm-strings const declares itself a debug layout", function()
    local _, info = protect.protect(VM_SOURCE, { seed = 108, vm_strings = "const" })
    assert(info.vm_strings == "const", "info lost the layout: " .. tostring(info.vm_strings))
    local _, pooled = protect.protect(VM_SOURCE, { seed = 108 })
    assert(pooled.vm_strings == "vm", "default layout is not the pool")

    -- The warning has to reach the person running the CLI, not just the docs.
    local input = os.tmpname() .. ".lua"
    local output = os.tmpname() .. "-const.lua"
    local file = assert(io.open(input, "wb"))
    file:write("print('const layout')\n")
    file:close()
    local text, tried = cli('"' .. input .. '" --preset max --vm on --vm-strings const -o "' .. output .. '"')
    os.remove(input)
    os.remove(output)

    if text == cli_unavailable then
        -- Requires a subprocess. On the Windows runner cmd.exe cannot launch it
        -- (environment limitation, not a build bug); Linux and rock jobs cover --version.
        print("skip - the CLI warning is checked where a second process can start")
        return
    end

    assert(text:find("debug layout", 1, true),
        "no warning in the CLI output: " .. table.concat(tried, " | "))
    assert(text:find("plain constants", 1, true),
        "the warning does not say what leaks: " .. table.concat(tried, " | "))
end)

test("--customer fingerprints the buyer into the seed and the signed mark", function()
    local ai = require("tools.ai")
    local key_path = os.tmpname() .. ".cust.key"
    local key = string.rep("cust-key-", 4)
    local key_file = assert(io.open(key_path, "wb")); key_file:write(key); key_file:close()

    local function build(customer)
        return protect.protect("return 6 * 7", { preset = "balanced", seed = 7,
            anti_debug = false, customer = customer, mark_key = key_path })
    end
    local alice, bob, alice_again = build("alice"), build("bob"), build("alice")
    assert(alice == alice_again, "the same customer and seed did not reproduce the build")
    assert(alice ~= bob, "two customers got the same artifact from one seed")
    assert(not alice:find("alice", 1, true), "the buyer label itself is embedded")
    assert(assert(loadstring(alice))() == 42, "the fingerprinted artifact stopped working")

    local ma = assert(ai.read_marks(alice), "no mark in the customer build")
    local mb = assert(ai.read_marks(bob), "no mark in the second customer build")
    assert(ma.customer and #ma.customer == 8 and ma.customer:match("^%x+$"),
        "the customer code is not eight hex digits: " .. tostring(ma.customer))
    assert(ma.customer ~= mb.customer, "two buyers share a fingerprint code")
    assert(ai.verify_marks(ma, key) == true, "the customer mark does not verify")
    local forged = { build = ma.build, batch = ma.batch, source = ma.source,
        tag = ma.tag, customer = mb.customer }
    assert(ai.verify_marks(forged, key) == false,
        "another buyer's code verifies under this build's tag")

    local plain = protect.protect("return 1", { preset = "balanced", seed = 7,
        anti_debug = false, mark_key = key_path })
    local mp = assert(ai.read_marks(plain), "no mark in the plain build")
    assert(mp.customer == nil, "a build without --customer grew a customer field")

    local ok, err = pcall(protect.protect, "return 1", { customer = "" })
    assert(not ok and tostring(err):find("customer must be", 1, true),
        "an empty customer label was accepted: " .. tostring(err))
    os.remove(key_path)
end)

test("--mark-key signs the build and --read-mark proves it", function()
    -- P7: the mark is a signature, not a label. It lives in a zero-width
    -- comment and in the stamp printed by the artifact, so stripping comments
    -- cannot hide it.
    local ai = require("tools.ai")
    local key_path = os.tmpname() .. ".mark.key"
    local key = string.rep("mark-key-", 4)
    local key_file = assert(io.open(key_path, "wb")); key_file:write(key); key_file:close()

    local input = os.tmpname() .. ".lua"
    local output = os.tmpname() .. ".out.lua"
    local file = assert(io.open(input, "wb"))
    file:write("return 2 + 2\n")
    file:close()

    local built = cli('"' .. input .. '" --preset fast --ai-decoys 2 --ai-mark 3f1c9a2e7b41 ' ..
        '--mark-key "' .. key_path .. '" -o "' .. output .. '"')
    if built == cli_unavailable then
        print("skip - signing needs a second process (see cli)")
        return
    end

    local text = assert(io.open(output, "rb")):read("*a")
    local marks = assert(ai.read_marks(text), "the signed build lost its zero width mark")
    assert(marks.build == "3f1c9a2e7b41", "wrong build id: " .. tostring(marks.build))
    assert(marks.tag, "the mark carries no tag")
    assert(ai.verify_marks(marks, key) == true, "the tag does not verify with its own key")

    local said = cli('--read-mark "' .. output .. '" --mark-key "' .. key_path .. '"')
    assert(said:find("signature ok", 1, true), "the CLI did not confirm the mark: " .. tostring(said))

    -- A foreign key does not verify: the signature is real, not decorative.
    local wrong = os.tmpname() .. ".other.key"
    local wrong_file = assert(io.open(wrong, "wb")); wrong_file:write(string.rep("x", 32)); wrong_file:close()
    local denied = cli('--read-mark "' .. output .. '" --mark-key "' .. wrong .. '"')
    assert(denied:find("signature does not match", 1, true),
        "a wrong key was accepted: " .. tostring(denied))

    -- Comments stripped: the stamp printed by the artifact remains.
    local stripped_path = os.tmpname() .. ".stripped.lua"
    local stripped = text:gsub(ai.ZERO, ""):gsub(ai.NON_JOINER, "")
    local stripped_file = assert(io.open(stripped_path, "wb")); stripped_file:write(stripped); stripped_file:close()
    assert(ai.read_marks(stripped) == nil, "the test did not actually strip the mark")
    local stamped = cli('--read-mark "' .. stripped_path .. '" --mark-key "' .. key_path .. '"')
    assert(stamped:find("mark in artifact stamp", 1, true),
        "the stripped build did not answer its own stamp: " .. tostring(stamped))
    assert(stamped:find("signature ok", 1, true), "the stamp does not verify: " .. tostring(stamped))

    -- Behavior must be unchanged: the stamp is an env-gated branch. The stripped
    -- variant must still run.
    assert(assert(loadstring(stripped))() == 4, "the stripped artifact stopped working")
    assert(assert(loadstring(text))() == 4, "the artifact stopped working")

    for _, path in ipairs({ input, output, key_path, wrong, stripped_path }) do os.remove(path) end
end)

test("VM string pool options are validated and honoured", function()
    local pooled_out = assert(protect.protect(VM_SOURCE, { seed = 108 }))
    local const_out = assert(protect.protect(VM_SOURCE, { seed = 108, vm_strings = "const" }))
    assert(#pooled_out > 0 and #const_out > 0, "string modes must build")
    assert(pooled_out ~= const_out, "vm_strings should change the packed payload")
    assert(not pooled_out:find("marker-string", 1, true), "literal leaked into the pooled artifact")
    assert(assert(loadstring(pooled_out))() == "mid|mid|big|big", "pooled strings broke the program")
    assert(assert(loadstring(const_out))() == "mid|mid|big|big", "const strings broke the program")

    local ok, err = pcall(protect.protect, "return 1", { vm_strings = "wat" })
    assert(not ok and tostring(err):find("vm_strings must be", 1, true),
        "bad vm_strings accepted: " .. tostring(err))
    local ok2, err2 = pcall(protect.protect, "return 1", { string_cache = -1 })
    assert(not ok2 and tostring(err2):find("string_cache must be", 1, true),
        "bad string_cache accepted: " .. tostring(err2))
end)

test("dynamic compiler is embedded only when the input loads code at runtime", function()
    local _, plain = protect.protect(VM_SOURCE, { seed = 107 })
    assert(plain.dynamic_compiler == false, "compiler embedded for a script that never loads code")

    local dynamic = [[
        local chunk = assert(loadstring("return 6 * 7"))
        return chunk()
    ]]
    local output, info = protect.protect(dynamic, { seed = 107 })
    assert(info.mode == "vm" and info.dynamic_compiler == true, "compiler missing for loadstring input")
    assert(evaluate(output) == 42, "virtualized loadstring changed behavior")
end)

test("loader polish is on by default and can be turned off", function()
    local src = "local t = 0 for i = 1, 12 do t = t + i end return t"
    local plain = assert(protect.protect(src, { preset = "balanced", seed = 9, obfuscate_loader = false }))
    protect.validate(plain)
    local polished = assert(protect.protect(src, { preset = "balanced", seed = 9 }))
    protect.validate(polished)
    assert(plain ~= polished, "loader polish did not change the artifact")
    assert(evaluate(polished) == 78, "polished loader changed the result")
    assert(evaluate(plain) == 78, "plain loader changed the result")
end)

test("fixed seed makes the whole build reproducible", function()
    local first = (protect.protect(VM_SOURCE, { seed = 108 }))
    local second = (protect.protect(VM_SOURCE, { seed = 108 }))
    assert(first == second, "fixed seed did not reproduce the artifact")
    local third = (protect.protect(VM_SOURCE, { seed = 109 }))
    assert(first ~= third, "different seeds produced identical output")
end)

test("source mode hides string literals", function()
    local source = [[
        local acc = 0
        for i = 1, 3 do
            if "cache-marker" == "cache-marker" then acc = acc + i end
        end
        return acc
    ]]
    local output = protect.protect(source, { seed = 110, vm = "off" })
    assert(not output:find("cache-marker", 1, true), "plaintext string leaked")
    assert(evaluate(output) == 6, "source mode changed behavior")
end)

test("source mode renames locals and keeps table fields intact", function()
    local source = [[
        local privateCounter = { value = 2 }
        local function bump(delta) privateCounter.value = privateCounter.value + delta end
        bump(3)
        return privateCounter.value
    ]]
    local output = protect.protect(source, { seed = 111, vm = "off" })
    assert(not output:find("privateCounter", 1, true), "local name leaked")
    assert(not output:find("bump", 1, true), "function name leaked")
    assert(output:find(".value", 1, true), "table field was renamed")
    assert(evaluate(output) == 5, "renaming changed behavior")
end)

test("invalid input is rejected loudly, with the author's position", function()
    local ok, err = pcall(protect.protect, "return ((( ", { seed = 112, name = "bad.lua" })
    assert(not ok, "invalid Lua was accepted")
    local text = tostring(err)
    assert(text:find("input does not compile", 1, true), "unexpected error: " .. text)
    -- The pipeline rewrites the source before the VM compiler sees it, so the
    -- old message quoted a column in a synthetic copy. It has to name the file
    -- the author wrote.
    assert(text:find("bad.lua:1:", 1, true), "position does not name the input: " .. text)
end)

test("runtime errors keep the author's line through the whole builder", function()
    local source = table.concat({
        "local function step()",
        "  local t = nil",
        "  return t.value", -- line 3
        "end",
        "return step()",
    }, "\n")
    local output = protect.protect(source, { preset = "balanced", line_numbers = "exact", seed = 117 })
    local ok, err = pcall(assert(loadstring(output)))
    assert(not ok, "step() must raise")
    err = tostring(err)
    -- The builder re-emits the source twice before compiling it (numeric
    -- mangling, dirt). Both used to collapse it to one line, so every error
    -- said :1 no matter what --line-numbers asked for.
    assert(err:find(":3:", 1, true), "exact line lost in the builder: " .. err)
    assert(not err:find("'", 1, true), "an internal identifier leaked: " .. err)

    local coarse = protect.protect(source, { preset = "balanced", seed = 117 })
    local ok2, err2 = pcall(assert(loadstring(coarse)))
    assert(not ok2, "step() must raise")
    -- Default builds report the enclosing function's first line, not the
    -- failing statement: the per-line structure is not in the artifact.
    assert(tostring(err2):find(":1:", 1, true), "proto line lost: " .. tostring(err2))
end)

test("a shebang survives the builder with its line numbers intact", function()
    local source = "#!/usr/bin/env lua\nlocal function boom() error('from line two') end\nreturn boom()\n"
    for _, preset in ipairs({ "balanced", "max" }) do
        local output = protect.protect(source, { preset = preset, line_numbers = "exact", seed = 118 })
        local ok, err = pcall(assert(loadstring(output)))
        assert(not ok, "boom() must raise")
        assert(tostring(err):find(":2:", 1, true),
            "the shebang line was dropped (" .. preset .. "): " .. tostring(err))
    end
end)

test("int64 literals build in both modes and keep their value", function()
    -- `9223372036854775807LL` is valid LuaJIT, but it was rejected by the
    -- obfuscator (source mode) and by the VM compiler alike: neither lexer
    -- treated the suffix as part of the number. The host runs the file, so both
    -- modes have to as well.
    local source = table.concat({
        "local parts = {}",
        "parts[#parts+1] = tostring(9223372036854775807LL)",
        "parts[#parts+1] = tostring(0xFFFFFFFFFFFFFFFFULL)",
        "parts[#parts+1] = tostring(1LL + 2LL)",
        "parts[#parts+1] = tostring(-9223372036854775808LL)",
        "parts[#parts+1] = tostring(rawequal(5LL, 5LL))",
        "return table.concat(parts, '|')",
    }, "\n")
    local expected = "9223372036854775807LL|18446744073709551615ULL|3LL|-9223372036854775808LL|false"
    for _, preset in ipairs({ "fast", "balanced", "max" }) do
        local output = protect.protect(source, { preset = preset, seed = 119 })
        local chunk = assert(loadstring(output))
        assert(chunk() == expected, "int64 literals differ (" .. preset .. ")")
    end
end)

test("lazy constants (phase 3a): wide ints keep their identity rules", function()
    -- Every evaluation of a wide-integer constant must produce a fresh cdata,
    -- exactly like a host `LL` literal; the lazy first-touch path was built
    -- to match the eager one (copy out of the stored marker, never hand out
    -- the marker itself).
    local source = table.concat({
        "local function same(a) return rawequal(a, a) end",
        "return tostring(rawequal(9223372036854775807LL, 9223372036854775807LL)) .. '|' ..",
        "    tostring(same(5LL)) .. '|' ..",
        "    tostring(9223372036854775807LL + 1LL) .. '|' ..",
        "    tostring(0xFFFFFFFFFFFFFFFFULL)",
    }, "\n")
    local expected = "false|true|-9223372036854775808LL|18446744073709551615ULL"
    for _, preset in ipairs({ "balanced", "max" }) do
        local output = assert(protect.protect(source, { preset = preset, seed = 121, vm = "on" }))
        local chunk = assert(loadstring(output))
        local ok, result = pcall(chunk)
        assert(ok and result == expected,
            "lazy i64 path changed semantics (" .. preset .. "): " .. tostring(result))
    end
end)

test("lazy constants (phase 3a): unread constants never enter the load path", function()
    -- Every one of these constants is cold: if the loader eagerly decoded
    -- anything, this build could not start or would materialize plaintext.
    local source = table.concat({
        "local function dead()",
        "    return 1234567890123456.25, 9007199254740993LL, 'xyzzy_unread_marker'",
        "end",
        "local total = 0",
        "for i = 1, 3 do total = total + i * 4 end",
        "return tostring(total)",
    }, "\n")
    for _, preset in ipairs({ "balanced", "max" }) do
        local output = assert(protect.protect(source, { preset = preset, seed = 122, vm = "on" }))
        local chunk = assert(loadstring(output))
        local ok, result = pcall(chunk)
        assert(ok and result == "24",
            "artifact did not run correctly (" .. preset .. "): " .. tostring(result))
    end
end)

test("lazy constants (phase 3a): the live decoy pass does not materialize constants", function()
    -- The live-decoy startup pass executes cheap copies of real prototypes so
    -- a trace cannot tell living code from dead code by "never ran". It must
    -- not leak their constants into the pool: the pass decodes CONST reads to
    -- run the decoys, so those reads have to skip the constant cache.
    -- Preset max, live decoys left at their default. Before the fix this
    -- failed: the returned closure's reachable upvalue chain led to the pool
    -- with 111.111 already decoded, before any real call.
    local source = "local function dead1() return 111.111 end return dead1\n"
    local canary = 111.111
    local output = assert(protect.protect(source, { preset = "max", seed = 122, vm = "on" }))
    local chunk = assert(loadstring(output))
    local fn = chunk()
    assert(type(fn) == "function")
    -- Bounded walk over the closure's reachable upvalues: tables are walked by
    -- key, closures by upvalue, depth 6, and the process-wide tables are
    -- skipped. The walk only reports numeric leaves equal to the canary.
    local function walk(v, seen, depth)
        if depth > 6 then return false end
        local kind = type(v)
        if kind ~= "table" and kind ~= "function" then return false end
        if seen[v] then return false end
        seen[v] = true
        if kind == "function" then
            local i = 1
            while true do
                local name, value = debug.getupvalue(v, i)
                if not name then break end
                if walk(value, seen, depth + 1) then return true end
                i = i + 1
            end
            return false
        end
        for key, value in pairs(v) do
            if key ~= "_G" and key ~= "loaded" then
                if type(value) == "number" and value == canary then return true end
                if walk(value, seen, depth + 1) then return true end
            end
        end
        return false
    end
    assert(not walk(fn, {}, 0),
        "canary constant was decoded before the first real call (live decoy pass populated the pool)")
    assert(fn() == canary, "dead1 returned the wrong value")
    assert(walk(fn, {}, 0),
        "canary constant was not cached after the real call")
end)

test("lazy constants (phase 3a): the format's field names are aliased in gated artifacts", function()
    -- The lazy markers ride the same per-build field substitution as the rest
    -- of the format: a static reader of a gated artifact finds none of the
    -- build-time names, in any tier.
    local source = "local function f() return 3.25 end\nreturn f()\n"
    local output = assert(protect.protect(source, { preset = "max", seed = 123, vm = "on" }))
    for _, marker in ipairs({ "__F_nummask", "__F_bigint", "__F_unsigned", "__F_mix", "__F_lazy",
            "__nummask", "__i64d", "__mix_fold" }) do
        assert(not output:find(marker, 1, true),
            "field name leaked into a gated artifact: " .. marker)
    end
end)

test("option typos are rejected instead of silently ignored", function()
    local cases = {
        { "line_numbers", "weird", "line_numbers must be" },
        { "line_numbers", true, "line_numbers must be" },
        { "payload_frames", "lots", "payload_frames must be" },
        { "payload_frames", 0, "payload_frames must be" },
        { "payload_frames", 33, "payload_frames must be" },
        { "payload_frames", 2.5, "payload_frames must be" },
        { "string_mode", "nope", "string_mode must be" },
        { "vm", "maybe", "vm must be" },
        { "proto_chian", true, "unknown option" },
        -- name/source_name used to reach the VM compiler unchecked (a table
        -- answered from inside luavm.lua; vm = "off" ignored it outright) and
        -- native_key=true indexed a boolean in the obfuscator. Each must name
        -- the option instead (docs/assessment-2026-12-04.md, §6).
        { "name", {}, "name must be a string" },
        { "name", true, "name must be a string" },
        { "name", 123, "name must be a string" },
        { "source_name", {}, "source_name must be a string" },
        { "source_name", true, "source_name must be a string" },
        { "native_key", true, "native_key must be a table" },
        { "native_key", 123, "native_key must be a table" },
        { "native_key", "zzz", "native_key must be a table" },
        { "native_key", {}, "native_key.lib must be a module name" },
    }
    for _, case in ipairs(cases) do
        local ok, err = pcall(protect.protect, "return 1", { [case[1]] = case[2], seed = 113 })
        assert(not ok, "[" .. case[1] .. "=" .. tostring(case[2]) .. "] was accepted")
        assert(tostring(err):find(case[3], 1, true), "unexpected error for " .. case[1] .. ": " .. tostring(err))
    end
    for _, good in ipairs({ 1, 4, 32 }) do
        assert(protect.protect("return 1", { payload_frames = good, seed = 114 }), "valid payload_frames rejected")
    end
    for _, good in ipairs({ "exact", "proto", "none" }) do
        assert(protect.protect("return 1", { line_numbers = good, seed = 115 }), "valid line_numbers rejected")
    end
    for _, good in ipairs({
        { name = "mine.lua" }, { name = "" }, { source_name = "@mine.lua" },
        { name = false, source_name = "mine.lua" },
    }) do
        good.seed = 115
        assert(protect.protect("return 1", good), "valid name/source_name rejected: " .. tostring(good.name))
    end
end)

test("build time grows linearly with input size", function()
    local clock = os.clock
    local function build(kb)
        local rows = {}
        for i = 1, kb * 4 do
            rows[#rows + 1] = "do local a = " .. i .. " local b = a + " .. (i % 7) .. " end"
        end
        rows[#rows + 1] = "return 1"
        local t0 = clock()
        local output = protect.protect(table.concat(rows, "\n"), { preset = "fast", seed = 116 })
        return clock() - t0, #output
    end
    build(16) -- warm the JIT and the module cache
    local small = build(64)
    local large = build(256)
    -- Quadratic lexing made this ratio explode (4x input -> ~16x time); a
    -- linear lexer keeps it near 4 on any machine. The slack absorbs noise.
    assert(large < small * 12 + 1,
        string.format("256 KB build took %.2fs versus %.2fs for 64 KB", large, small))
    assert(small < 8, string.format("64 KB build took %.2fs, expected well under a second", small))
end)

test("host binding keeps the payload sealed outside the expected host", function()
    _G.__luaprotect_host = "build-7f3"
    local output = protect.protect("return 21 * 2", {
        preset = "max", seed = 120, bind_probe = "_G.__luaprotect_host", bind_expect = "build-7f3",
    })
    assert(evaluate(output) == 42, "bound build must run with the expected host value")

    _G.__luaprotect_host = "build-000"
    local ok, err = pcall(assert(loadstring(output)))
    _G.__luaprotect_host = "build-7f3"
    assert(not ok, "a different host value must not decode the payload")
    -- The frame decoded with the wrong key fails the digest check before the
    -- parser ever sees it, so the message is the integrity one. Either text is
    -- a closed failure; what matters is that nothing ran.
    assert(tostring(err):find("payload", 1, true), "unexpected error: " .. tostring(err))

    _G.__luaprotect_host = nil
    local ok2 = pcall(assert(loadstring(output)))
    _G.__luaprotect_host = "build-7f3"
    assert(not ok2, "a missing host value must not decode the payload")
end)

test("bind, emulator and anti-debug key paths run under every drawn spelling", function()
    -- The modular steps of the loader (__bind/__ae accumulators, the __rd
    -- folds, the __d shifts) are spelled per build (P0-3): multiply forms,
    -- addend forms and the Mersenne fold all have to agree with the builder's
    -- plain arithmetic, so a wrong equivalence shows up here as a damaged
    -- payload on some seed. Twelve seeds sample the draw space.
    _G.__luaprotect_host = "build-7f3"
    for seed = 11, 22 do
        local output = protect.protect("return 21 * 2", {
            preset = "max", seed = seed, anti_emulator = true,
            bind_probe = "_G.__luaprotect_host", bind_expect = "build-7f3",
        })
        assert(evaluate(output) == 42,
            "seed " .. seed .. " did not decode under its drawn key-path spellings")
    end
    _G.__luaprotect_host = nil
end)

test("host binding options are validated", function()
    local ok, err = pcall(protect.protect, "return 1", { preset = "max", bind_probe = "_G.x" })
    assert(not ok and tostring(err):find("bind_expect", 1, true), "missing bind_expect accepted: " .. tostring(err))

    local ok2, err2 = pcall(protect.protect, "return 1", { preset = "fast", bind_probe = "_G.x", bind_expect = "y" })
    assert(not ok2 and tostring(err2):find("VM mode", 1, true), "source mode accepted binding: " .. tostring(err2))
end)

test("host roots are the globals the script dereferences, not locals or stdlib", function()
    local roots = protect.host_roots([[
        local cfg, name = {}, "x"
        local function bump(n) return n + 1 end
        cfg.count = bump(#ui.list)
        render.draw(cfg, name)
        return memory.read(4), string.format("%d", 1)
    ]])
    local set = {}
    for _, root in ipairs(roots) do set[root] = true end
    assert(set.ui and set.render and set.memory, "missing host roots: " .. table.concat(roots, ","))
    assert(not set.cfg, "local table leaked into the bind list")
    assert(not set.bump, "local function leaked into the bind list")
    assert(not set.string and not set.format, "standard library leaked into the bind list")
end)

test("unknown-host binding opens only where the script globals exist", function()
    _G.__luaprotect_a, _G.__luaprotect_b = {}, nil
    local output = protect.protect("return 7", {
        preset = "max", seed = 121, bind_roots = { "__luaprotect_a", "__luaprotect_b" },
    })
    local ok = pcall(assert(loadstring(output)))
    assert(not ok, "a missing host global must leave the payload sealed")

    _G.__luaprotect_b = {}
    assert(evaluate(output) == 7, "bound build must run once every global exists")

    local loose = protect.protect("return 7", {
        preset = "max", seed = 121, bind_roots = { "__luaprotect_a", "__luaprotect_b" },
        bind_tolerate = 1,
    })
    _G.__luaprotect_b = nil
    assert(evaluate(loose) == 7, "tolerated global must not seal the payload")
    _G.__luaprotect_a, _G.__luaprotect_b = nil, nil
end)

test("bind_auto without host globals falls back to an explicit error", function()
    local ok, err = pcall(protect.protect, "return string.format('%d', 1)", { preset = "max", bind_auto = true })
    assert(not ok and tostring(err):find("standard library", 1, true),
        "stdlib-only source accepted: " .. tostring(err))
end)

test("bind_roots and bind_tolerate are validated", function()
    local ok, err = pcall(protect.protect, "return 1", { preset = "max", bind_roots = { "1bad" } })
    assert(not ok and tostring(err):find("invalid global name", 1, true), "bad root accepted: " .. tostring(err))

    local ok2, err2 = pcall(protect.protect, "return 1", {
        preset = "max", bind_roots = { "__luaprotect_a" }, bind_tolerate = 1,
    })
    assert(not ok2 and tostring(err2):find("smaller than the number", 1, true),
        "tolerating every root accepted: " .. tostring(err2))

    local ok3, err3 = pcall(protect.protect, "return 1", { preset = "max", bind_tolerate = 1 })
    assert(not ok3 and tostring(err3):find("bind_auto", 1, true), "stray tolerance accepted: " .. tostring(err3))
end)

test("anti-emulator battery passes in a real LuaJIT", function()
    local antiemu = require("tools.luavm.antiemu")
    local results = antiemu.evaluate(true)
    assert(#results >= 10, "battery shrank to " .. #results .. " checks")
    for _, result in ipairs(results) do
        assert(result.ok, "check failed in this host: " .. result.id .. " " .. tostring(result.err))
    end
end)

test("anti-emulator build runs here and seals a sandbox-shaped host", function()
    local output = protect.protect("return 6 * 7", { preset = "max", seed = 122, anti_emulator = true })
    assert(evaluate(output) == 42, "clean host must run the build")

    local saved = os.time
    os.time = function() return 0 end
    local ok, err = pcall(assert(loadstring(output)))
    os.time = saved
    assert(not ok, "frozen clock must leave the payload sealed")
    assert(tostring(err):find("payload", 1, true), "unexpected error: " .. tostring(err))
end)

test("anti-emulator options are validated", function()
    local ok, err = pcall(protect.protect, "return 1", { preset = "max", anti_emulator = "nope" })
    assert(not ok and tostring(err):find("unknown anti_emulator check", 1, true),
        "unknown check id accepted: " .. tostring(err))

    local ok2, err2 = pcall(protect.protect, "return 1", { preset = "max", anti_emulator = 5 })
    assert(not ok2 and tostring(err2):find("anti_emulator must be", 1, true),
        "bad option type accepted: " .. tostring(err2))

    local ok3, err3 = pcall(protect.protect, "return 1", { preset = "fast", anti_emulator = true })
    assert(not ok3 and tostring(err3):find("VM mode", 1, true),
        "source mode accepted anti-emulator: " .. tostring(err3))
end)

test("self-hash catches a patched runtime", function()
    local source = "local s=0 for i=1,300 do s=s+i end return s"
    -- max defaults --bind-digest on since the default flip; this test is
    -- about the self-hash guard, and the digest catches a tampered dump
    -- first (its own refusal is pinned in tests/bind_digest.lua and below).
    local function build(steps)
        return protect.protect(source, { preset = "max", vm = "on", seed = 31,
            anti_debug = false, self_hash = steps, bind_digest = false })
    end
    local watched = assert(build(200), "build with self-hash failed")
    local unwatched = assert(build(0), "build without self-hash failed")

    -- Stand-in for a patcher: the first dump (the baseline the runtime takes
    -- for itself) is honest, every later one is off by one byte.
    local real = string.dump
    local calls = 0
    local function tampered(...)
        local text = real(...)
        calls = calls + 1
        if calls <= 1 then return text end
        return text:sub(1, -2) .. string.char((text:byte(-1) + 1) % 256)
    end

    _G.string.dump = tampered
    calls = 0
    local ok, err = pcall(assert(loadstring(watched)))
    _G.string.dump = tampered
    calls = 0
    local ok_plain = pcall(assert(loadstring(unwatched)))
    _G.string.dump = real

    assert(not ok, "the patched dump was not noticed")
    assert(tostring(err):find("instrumentation detected", 1, true),
        "wrong failure: " .. tostring(err))
    assert(ok_plain, "the same tampering broke a build that has no self-hash")
end)

test("self-hash option is validated", function()
    local ok, err = pcall(protect.protect, "return 1", { preset = "max", self_hash = -5 })
    assert(not ok and tostring(err):find("self_hash", 1, true),
        "negative interval accepted: " .. tostring(err))

    local ok2, err2 = pcall(protect.protect, "return 1", { preset = "max", self_hash = "often" })
    assert(not ok2 and tostring(err2):find("self_hash", 1, true),
        "non-numeric interval accepted: " .. tostring(err2))
end)

test("max defaults: --stateful-decode and --bind-digest on, off where they cannot apply", function()
    local src = "function f(a) return a * 7 end\nprint(f(6))\n"
    local PLAIN = "-- luaprotect: plain\n" .. src
    local MARKED = "-- luaprotect: vm\n" .. src
    local def = protect.protect(src, { preset = "max", seed = 7 })
    local both = protect.protect(src, { preset = "max", seed = 7,
        stateful_decode = true, bind_digest = true })
    local none = protect.protect(src, { preset = "max", seed = 7,
        stateful_decode = false, bind_digest = false })
    assert(def == both, "the max defaults are not the same build as the explicit flags")
    assert(def ~= none, "max did not turn the two protections on")
    assert(none ~= both, "the explicit off forms changed nothing")
    -- Explicit off wins, and fast/balanced are untouched by the flip.
    for _, preset in ipairs({ "fast", "balanced" }) do
        local plain = protect.protect(src, { preset = preset, seed = 7 })
        local pinned = protect.protect(src, { preset = preset, seed = 7,
            stateful_decode = false, bind_digest = false })
        assert(plain == pinned, preset .. " was changed by the max defaults")
    end
    -- --bind-digest's default is silent on every path the flag cannot cover:
    -- the build must still work AND be the same bytes as an explicit off. A
    -- preset default that resolved into a refusal would break the rule.
    for _, cell in ipairs({
        { "vm off", { vm = "off" }, src },
        { "vm selective", { vm = "selective" }, MARKED },
        { "vm except", { vm = "except" }, PLAIN },
        { "hide_runtime false", { hide_runtime = false }, src },
        { "dialect lua52", { dialect = "lua52" }, src },
        { "payload_stages 2", { payload_stages = 2 }, src },
    }) do
        local opts = { preset = "max", seed = 7 }
        for k, v in pairs(cell[2]) do opts[k] = v end
        local off = { preset = "max", seed = 7, bind_digest = false }
        for k, v in pairs(cell[2]) do off[k] = v end
        local ok, artifact = pcall(protect.protect, cell[3], opts)
        assert(ok, "max + " .. cell[1] .. " now refuses: " .. tostring(artifact))
        assert(loadstring(artifact), "max + " .. cell[1] .. " stopped building")
        assert(protect.protect(cell[3], off) == artifact,
            "the bind_digest default was not silent on " .. cell[1])
    end
    -- --stateful-decode's default is scoped like live_decoys: a max build with
    -- the VM off keeps it off, silently. (On --vm selective/except it applies,
    -- because those builds do reach the VM.)
    local vmoff = protect.protect(src, { preset = "max", seed = 7, vm = "off" })
    local vmoff_off = protect.protect(src, { preset = "max", seed = 7, vm = "off",
        stateful_decode = false })
    assert(vmoff == vmoff_off, "the stateful_decode default reached a --vm off build")
end)

test("dirt is validated and needs VM mode", function()
    local ok, err = pcall(protect.protect, "return 1", { preset = "max", dirt = "nope" })
    assert(not ok and tostring(err):find("dirt must be", 1, true),
        "unknown dirt level accepted: " .. tostring(err))

    local ok2, err2 = pcall(protect.protect, "return 1", { preset = "fast", dirt = "light" })
    assert(not ok2 and tostring(err2):find("VM mode", 1, true),
        "dirt without VM mode accepted: " .. tostring(err2))
end)

test("dirt ends up inside the payload", function()
    local source = "local s=0 for i=1,20 do s=s+i*3 end return s"
    local dirt = require("tools.luaobfuscator.dirt")
    local plain = protect.protect(source, { preset = "max", vm = "on", seed = 5, dirt = "off" })
    local light = protect.protect(source, { preset = "max", vm = "on", seed = 5, dirt = "light" })
    local heavy = protect.protect(source, { preset = "max", vm = "on", seed = 5, dirt = "heavy" })
    assert(plain and light and heavy, "a build failed")
    assert(plain ~= light and light ~= heavy, "dirt changed nothing in the artifact")
    -- Artifact size is not a usable signal here: the payload is cut into
    -- frames and each frame is compressed on its own, so a few extra bytes of
    -- program can land on a better boundary and shrink the file. Check the
    -- module's own report instead, and that behaviour survives.
    assert(dirt.last and dirt.last.sites > 0, "the dirt pass did not engage")
    for _, artifact in ipairs({ plain, light, heavy }) do
        local chunk = assert(loadstring(artifact))
        assert(chunk() == 630, "dirt changed the result")
    end
end)

test("dispatch mode is validated", function()
    local ok, err = pcall(protect.protect, "return 1", { preset = "max", dispatch = "nope" })
    assert(not ok and tostring(err):find("dispatch must be", 1, true),
        "unknown dispatch mode accepted: " .. tostring(err))

    for _, mode in ipairs({ "auto", "tree", "table", "chain", "ret" }) do
        local good, out = pcall(protect.protect, "return 1", { preset = "max", dispatch = mode })
        assert(good and out, mode .. " dispatch rejected: " .. tostring(out))
    end
end)

test("presets pin their dispatcher: balanced tree, max auto", function()
    -- Phase 1d, audit ruling: balanced pins the forced tree (zero RNG draw,
    -- byte-identical to pre-1d builds); max keeps the seed-chosen family.
    -- An explicit dispatch always wins over the preset.
    assert(protect.preset("balanced").dispatch == "tree",
        "balanced preset lost its tree dispatch")
    assert(protect.preset("max").dispatch == "auto",
        "max preset lost its auto dispatch")
    -- An explicit choice still wins over the preset.
    local good, out = pcall(protect.protect, "return 6 * 7",
        { preset = "max", dispatch = "tree", seed = 5 })
    assert(good and out, "explicit tree dispatch on max rejected: " .. tostring(out))
    assert(assert(loadstring(out))() == 42, "explicit tree dispatch on max changed execution")
end)

test("the balanced preset emits exactly what dispatch=tree builds", function()
    -- Phase 1d, audit ruling: the balanced pin is byte-for-byte the old
    -- forced tree, so pinned and forced builds must agree exactly.
    local source = "local s = 0\nfor i = 1, 50 do s = s + i end\nreturn s"
    local pinned = protect.protect(source, { preset = "balanced", seed = 7 })
    local forced = protect.protect(source, { preset = "balanced", seed = 7, dispatch = "tree" })
    assert(pinned == forced, "balanced preset diverged from the forced tree build")
    assert(loadstring(pinned)() == 1275, "the pinned balanced build changed execution")
end)

test("native key holder options are validated", function()
    -- Source mode now accepts the module for its string key, but the parts that
    -- need a payload or a VM stay refused.
    local ok, err = pcall(protect.protect, "return 1", {
        preset = "fast", native_lib = "ox.so", native_secret = KEY, native_loader = true,
    })
    assert(not ok and tostring(err):find("VM mode", 1, true),
        "source mode accepted the native loader: " .. tostring(err))
    local ok2, err2 = pcall(protect.protect, "return 1", {
        preset = "fast", native_lib = "ox.so", native_secret = KEY, native_guard = true,
    })
    assert(not ok2 and tostring(err2):find("VM mode", 1, true),
        "source mode accepted the guard: " .. tostring(err2))
    local ok3, err3 = pcall(protect.protect, "return 1", {
        preset = "fast", native_lib = "ox.so", native_secret = KEY,
        license = string.rep("00", 64),
    })
    assert(not ok3 and tostring(err3):find("VM mode", 1, true),
        "source mode accepted a licence: " .. tostring(err3))

    local ok_secret, err_secret = pcall(protect.protect, "return 1", {
        preset = "max", native_lib = "ox.so", native_secret = "does/not/exist.key",
    })
    assert(not ok_secret and tostring(err_secret):find("native module", 1, true),
        "missing secret accepted: " .. tostring(err_secret))

    local ok_embed, err_embed = pcall(protect.protect, "return 1", { preset = "max", native_embed = true })
    assert(not ok_embed and tostring(err_embed):find("native_lib", 1, true),
        "native_embed without native_lib accepted: " .. tostring(err_embed))
end)

test("native guard needs the module and VM mode", function()
    local ok, err = pcall(protect.protect, "return 1", { preset = "max", native_guard = true })
    assert(not ok and tostring(err):find("native_lib", 1, true),
        "guard without a module accepted: " .. tostring(err))

    local ok2, err2 = pcall(protect.protect, "return 1", {
        preset = "fast", native_lib = "ox.so", native_secret = KEY, native_guard = true,
    })
    assert(not ok2 and tostring(err2):find("VM mode", 1, true),
        "source mode accepted the guard: " .. tostring(err2))
end)

test("native loader needs the module and a boolean flag", function()
    local ok, err = pcall(protect.protect, "return 1", { preset = "max", native_loader = true })
    assert(not ok and tostring(err):find("native_lib", 1, true),
        "loader without a module accepted: " .. tostring(err))

    local ok2, err2 = pcall(protect.protect, "return 1", {
        preset = "max", native_lib = "ox.so", native_loader = "yes",
    })
    assert(not ok2 and tostring(err2):find("native_loader must be a boolean", 1, true),
        "bad loader flag accepted: " .. tostring(err2))
end)

test("string cipher option is validated", function()
    local ok, err = pcall(protect.protect, "return 1", { preset = "fast", string_cipher = "rc4" })
    assert(not ok and tostring(err):find("string_cipher", 1, true),
        "unknown string cipher accepted: " .. tostring(err))
    for _, kind in ipairs({ "auto", "chacha", "xtea" }) do
        local out = protect.protect("local s = \"hello\" return s", { preset = "fast", string_cipher = kind })
        assert(type(out) == "string" and #out > 0, kind .. " build produced nothing")
    end
end)

test("activation-only flags are refused without activate_url", function()
    -- A flag that silently does nothing reads like a working feature:
    -- --activate-cache accepted without --activate-url meant the user thought
    -- there was an offline cache behind a build that had no exchange at all.
    for _, options in ipairs({
        { activate_cache = "/tmp/x.lease" },
        { activate_transport = "curl" },
        { activate_grace = 60 },
        { activate_bind = "tag" },
    }) do
        local ok = pcall(protect.protect, "return 1", { preset = "fast" })
        assert(ok, "the control build failed")
        local name = next(options)
        local accepted, message = pcall(protect.protect, "return 1", {
            preset = "fast", [name] = options[name] })
        assert(not accepted, name .. " was silently accepted without activate_url")
        assert(tostring(message):find("only applies with activate_url", 1, true),
            name .. ": wrong message: " .. tostring(message))
    end
end)

test("activate_url off loopback: plain http needs the opt-in", function()
    -- Before --allow-insecure-http existed the builder refused any plain
    -- http outside loopback; the guided build could not produce an artifact
    -- for a bare-IP server at all. The gate itself stays: without the flag
    -- the same refusal, now naming the escape hatch.
    local refused, err = pcall(protect.protect, "return 1", {
        preset = "fast", activate_url = "http://203.0.113.7:8080/activate",
    })
    assert(not refused, "plain http off loopback was accepted without the flag")
    assert(tostring(err):find("allow%-insecure%-http"),
        "refusal does not name --allow-insecure-http: " .. tostring(err))

    -- With the opt-in the url check passes and the build moves on to the
    -- next validation (activate_url needs native_lib). Loopback is
    -- unaffected either way.
    local opted, err2 = pcall(protect.protect, "return 1", {
        preset = "fast", activate_url = "http://203.0.113.7:8080/activate",
        allow_insecure_http = true,
    })
    assert(not opted and tostring(err2):find("native_lib", 1, true),
        "http+flag did not get past the url check: " .. tostring(err2))
    local loopback, err3 = pcall(protect.protect, "return 1", {
        preset = "fast", activate_url = "http://127.0.0.1:8080/activate",
    })
    assert(not loopback and tostring(err3):find("native_lib", 1, true),
        "loopback http broke: " .. tostring(err3))

    -- The opt-in is exactly plain http off loopback and nothing else:
    -- another scheme is the same refusal, flag or no flag.
    local ftp, err4 = pcall(protect.protect, "return 1", {
        preset = "fast", activate_url = "ftp://203.0.113.7:8080/activate",
        allow_insecure_http = true,
    })
    assert(not ftp and tostring(err4):find("activate_url must be https://", 1, true),
        "ftp+flag was not refused with the https message: " .. tostring(err4))

    -- A bracketed IPv6 literal is one host, colons and all: the
    -- bracketed loopback passes the gate with or without a port, and
    -- an off-loopback IPv6 literal keeps the refusal unless the flag is
    -- given.
    local v61, err5 = pcall(protect.protect, "return 1", {
        preset = "fast", activate_url = "http://[::1]:8080/activate",
    })
    assert(not v61 and tostring(err5):find("native_lib", 1, true),
        "[::1] with port did not get past the gate: " .. tostring(err5))
    local v62, err6 = pcall(protect.protect, "return 1", {
        preset = "fast", activate_url = "http://[::1]/activate",
    })
    assert(not v62 and tostring(err6):find("native_lib", 1, true),
        "[::1] without port did not get past the gate: " .. tostring(err6))
    local v63, err7 = pcall(protect.protect, "return 1", {
        preset = "fast", activate_url = "http://[2001:db8::1]:8080/activate",
    })
    assert(not v63 and tostring(err7):find("activate_url must be https://", 1, true),
        "IPv6 off-loopback http was not refused: " .. tostring(err7))
    local v64, err8 = pcall(protect.protect, "return 1", {
        preset = "fast", activate_url = "http://[2001:db8::1]:8080/activate",
        allow_insecure_http = true,
    })
    assert(not v64 and tostring(err8):find("native_lib", 1, true),
        "IPv6 off-loopback http+flag did not get past the gate: " .. tostring(err8))

    -- With the flag on a loopback url the loopback branch answers, not
    -- the opt-in one: the insecure-http warning is absent from a build
    -- that completes. Plain pure-Lua luau builds are used because they
    -- need no native module.
    local native = require("tools.native")
    local SEED = signer_key_path()
    if not native.read_signer(SEED) then assert(native.write_signer(SEED)) end
    local function insecure_warning(url)
        local _, info = protect.protect("return 1", {
            preset = "balanced", dialect = "luau", seed = 3,
            online_payload = true, activate_url = url,
            activate_sign_key = SEED, allow_insecure_http = true,
        })
        for _, w in ipairs(info.warnings or {}) do
            if w:find("plain HTTP off loopback", 1, true) then return true end
        end
        return false
    end
    assert(not insecure_warning("http://[::1]:8080/activate"),
        "loopback with the flag set the insecure-http marker")
    assert(insecure_warning("http://[2001:db8::1]:8080/activate"),
        "off-loopback http+flag did not set the insecure-http marker")
    os.remove(SEED)                    -- a throwaway key, not litter
end)

test("the test signer key is never written into the checkout", function()
    -- Regression, from a run with TMPDIR unset: the old helper fell back to
    -- ".", wrote luaprotect-test-signer.key into the repo root and it rode into
    -- a commit. The chosen path is absolute, and the working directory -- the
    -- repo root when make runs this -- holds no key file once the suite is done.
    local path = signer_key_path()

    assert(path:sub(1, 1) == "/" or path:match("^%a:[/\\]"),
        "the signer key path is not absolute: " .. path)
    assert(not path:find("^%.[/\\]") and path ~= "luaprotect-test-signer.key",
        "the signer key was put at " .. path)

    for _, name in ipairs({ "luaprotect-test-signer.key",
                            "./luaprotect-test-signer.key" }) do
        local handle = io.open(name, "rb")

        assert(not handle, "the suite wrote " .. name .. " into the checkout")
    end
end)

test("native strings need the module and a boolean flag", function()
    local ok, err = pcall(protect.protect, "return 1", { preset = "max", native_strings = true })
    assert(not ok and tostring(err):find("native_lib", 1, true),
        "native strings without a module accepted: " .. tostring(err))

    local ok2, err2 = pcall(protect.protect, "return 1", {
        preset = "max", native_lib = "ox.so", native_strings = "yes",
    })
    assert(not ok2 and tostring(err2):find("native_strings must be a boolean", 1, true),
        "bad native strings flag accepted: " .. tostring(err2))
end)

test("proto_chain is refused with the secure preset and kept elsewhere", function()
    -- Phase 3a: the secure tier decodes prototypes independently, so the chain
    -- (which forces ascending-id decode) is a hard build-time error there, and
    -- max no longer turns it on by itself. Other tiers keep it.
    local source = [[
local function f3(x) return x * 3 end
local function f2(x) return f3(x) + 1 end
local function f4(x) return x - 7 end
local function f5(x) return f2(x) * f4(x) end
local function f6(n) local s = 0 for i = 1, n do s = s + f5(i) end return s end
return f6(9)
]]
    local expected = assert(loadstring(source))()

    -- In the secure tier the option is refused loudly, in the option's name.
    local refused, err = pcall(protect.protect, source,
        { preset = "max", vm = "on", seed = 8, proto_chain = true })
    assert(not refused, "the secure preset accepted proto_chain")
    assert(tostring(err):find("proto_chain", 1, true),
        "the refusal does not name the option: " .. tostring(err))

    -- max therefore builds without the chain by default, and it runs.
    local max_default = assert(protect.protect(source,
        { preset = "max", vm = "on", seed = 8 }))
    assert(assert(loadstring(max_default))() == expected, "the max build changed the result")

    -- secure_online and the pure-Lua online path (online_payload without a
    -- native module, which the builder turns into pure_online) are refused
    -- for the same reason.
    local refused2, err2 = pcall(protect.protect, source,
        { preset = "balanced", vm = "on", seed = 8, proto_chain = true, secure_online = true })
    assert(not refused2 and tostring(err2):find("proto_chain", 1, true),
        "the secure_online refusal does not name the option: " .. tostring(err2))
    local refused3, err3 = pcall(protect.protect, source,
        { preset = "balanced", vm = "on", seed = 8, proto_chain = true, online_payload = true })
    assert(not refused3 and tostring(err3):find("proto_chain", 1, true),
        "the pure-online refusal does not name the option: " .. tostring(err3))

    -- Elsewhere the chain stays available and unchanged.
    local balanced = assert(protect.protect(source,
        { preset = "balanced", vm = "on", seed = 8 }))
    local balanced_on = assert(protect.protect(source,
        { preset = "balanced", vm = "on", seed = 8, proto_chain = true }))
    assert(balanced ~= balanced_on, "balanced ignores proto_chain")
    assert(assert(loadstring(balanced_on))() == expected, "balanced changed the result")
end)

test("proto_chain option is validated", function()
    local ok, err = pcall(protect.protect, "return 1", { preset = "max", proto_chain = "yes" })
    assert(not ok and tostring(err):find("proto_chain", 1, true),
        "a non-boolean chain flag was accepted: " .. tostring(err))
end)

test("live decoys are off unless asked, and only exist with decoys", function()
    local source = [[
local function add(x) return x + 1 end
local s = 0
for i = 1, 4 do s = s + add(i) end
return s
]]
    local expected = assert(loadstring(source))()
    local base = { preset = "max", vm = "on", seed = 21 }
    local with = {}
    for key, value in pairs(base) do with[key] = value end
    with.live_decoys = true
    local live = assert(protect.protect(source, with))
    assert(assert(loadstring(live))() == expected, "the live-decoy build changed the result")

    -- max carries the flag, so a quiet build has to say so explicitly.
    local quiet = {}
    for key, value in pairs(base) do quiet[key] = value end
    quiet.live_decoys = false
    local plain = assert(protect.protect(source, quiet))
    assert(plain ~= live, "live_decoys changed nothing in the artifact")
    -- max must not carry it: the preset also has to work with vm = "off", and a
    -- decoy pass only exists in a payload.
    assert(protect.preset("max").live_decoys == nil, "max carries a VM-only flag")

    local ok, err = pcall(protect.protect, "return 1", {
        preset = "max", live_decoys = "yes" })
    assert(not ok and tostring(err):find("live_decoys", 1, true),
        "a non-boolean flag was accepted: " .. tostring(err))
    local ok2, err2 = pcall(protect.protect, "return 1", {
        preset = "max", vm = "off", live_decoys = true })
    assert(not ok2 and tostring(err2):find("needs VM mode", 1, true),
        "a source build accepted live decoys: " .. tostring(err2))
    local ok3, err3 = pcall(protect.protect, "return 1", {
        preset = "max", junk_protos = 0, live_decoys = true })
    assert(not ok3 and tostring(err3):find("junk_protos", 1, true),
        "a build without decoys accepted the flag: " .. tostring(err3))
end)

test("cover: on by default in VM builds, off in source builds", function()
    local vm = protect.protect(VM_SOURCE, { preset = "balanced", seed = 31 })
    local _, vinfo = protect.protect(VM_SOURCE, { preset = "balanced", seed = 31 })
    assert(vinfo.cover, "a VM build has no cover")
    assert(vinfo.cover.size == "light", "the default is not light: " .. tostring(vinfo.cover.size))
    assert(vinfo.cover.bytes > 500, "the cover is suspiciously small: " .. vinfo.cover.bytes)
    assert(vm:find("do\n  local ", 1, true), "the cover is not in the artifact")

    local _, sinfo = protect.protect(VM_SOURCE, { preset = "fast", seed = 31 })
    assert(sinfo.mode == "source", "fast did not build in source mode")
    assert(sinfo.cover == nil, "a source build got a cover by default")
end)

test("cover: the artifact behaves the same with it and without it", function()
    local with = protect.protect(VM_SOURCE, { preset = "balanced", seed = 32 })
    local without = protect.protect(VM_SOURCE, { preset = "balanced", seed = 32, cover = "off" })
    same_results(pack(evaluate(with)), pack(evaluate(without)))
    assert(#with > #without + 400, "the cover did not make it into the file")
    -- It sits at the top, not in the middle: a reader meets it before the loader.
    local head = with:sub(1, 4096)
    assert(head:find("do\n  local ", 1, true), "the cover is not near the top")
end)

test("cover: drawn per build, not copied", function()
    local cover = require("tools.cover")
    local measure = require("tools.signatures").measure
    local one, two = cover.block({ seed = 11 }), cover.block({ seed = 12 })
    assert(one ~= two, "two seeds drew the same cover")
    assert(loadstring(one) and loadstring(two), "a block does not compile")
    -- tests/signatures.lua holds the whole artifact to 100 bytes and 1% of
    -- windows; a block that alone breaks the first of those cannot be shipped.
    local run = measure.longest_common(one, two)
    assert(run < 100, "the cover is a " .. run .. " byte signature of itself")
    local size = #one
    assert(size > 500 and size < 3000, "unexpected cover size " .. size)
    -- The block must not signpost the loader underneath it: a footer naming
    -- the packing scheme and the unpacking below classified the artifact
    -- before the cover code was even read.
    for _, needle in ipairs({ "unpacked below", "loader unpacks", "lz + b64", "lzss" }) do
        assert(not one:find(needle, 1, true) and not two:find(needle, 1, true),
            "the cover still points at the loader: " .. needle)
    end
end)

test("cover: no draw collides with a keyword or a global it needs", function()
    local cover = require("tools.cover")
    for seed = 1, 60 do
        local block = cover.block({ seed = seed, size = seed % 2 == 0 and "full" or "light" })
        assert(loadstring(block), "block " .. seed .. " does not compile")
        -- `local io = {}` would shadow the standard library for the rest of the
        -- chunk; the names drawn must never be one of those.
        assert(not block:find("local io =", 1, true), "block " .. seed .. " shadows io")
        assert(not block:find("local os =", 1, true), "block " .. seed .. " shadows os")
    end
end)

test("cover option is validated", function()
    local ok, err = pcall(protect.protect, "return 1", { cover = "heavy" })
    assert(not ok, "an unknown cover size was accepted")
    assert(tostring(err):find("cover must be", 1, true), "wrong error: " .. tostring(err))
    local _, info = protect.protect("return 1", { preset = "balanced", seed = 9, cover = false })
    assert(info.cover == nil, "cover = false still produced a cover")
    local _, full = protect.protect("return 1", { preset = "balanced", seed = 9, cover = "full" })
    assert(full.cover and full.cover.size == "full")
end)

test("--version prints the version the rockspec names", function()
    assert(protect._VERSION:match("^%d+%.%d+%.%d+$"), "not a version: " .. tostring(protect._VERSION))
    -- The rockspec tag and the module version drift apart silently: the rock
    -- installs, `--version` says one thing, the source tag says another, and the
    -- bug report arrives with both numbers in it.
    local name = "lua-protect-" .. protect._VERSION .. "-1.rockspec"
    local file = assert(io.open(name, "rb"), "no " .. name .. " next to the tests")
    local text = file:read("*a")
    file:close()
    assert(text:find('version = "' .. protect._VERSION .. '-1"', 1, true),
        name .. " does not declare version " .. protect._VERSION .. "-1")
    assert(text:find('tag = "v' .. protect._VERSION .. '"', 1, true),
        name .. " does not point at tag v" .. protect._VERSION)

    -- And the CLI has to answer without a checkout: same number, own process.
    -- Double quotes, not single: io.popen goes through cmd.exe on Windows, where
    -- single quotes are ordinary characters and the command is simply not found.
    local answer, tried = cli("--version")

    if answer == cli_unavailable then
        print("skip - the CLI process check runs where a second process can start")
        return
    end

    assert(answer:find(protect._VERSION, 1, true),
        "the CLI did not name the version: " .. table.concat(tried, " | "))
end)

-- CLI-level checks: exit codes, message text, stdin and the help groups. Run in
-- this process with os.exit stubbed, because io.popen on Windows goes through
-- cmd.exe and LuaJIT's `close` does not hand back the child's exit code -- a
-- test that cannot see an exit code cannot check one.
local CLI_EXIT = {}

local function cli_inproc(argv, stdin_text)
    local real_exit, real_stdin = os.exit, io.stdin
    local real_stdout, real_stderr = io.stdout, io.stderr
    local out, err, code = {}, {}, nil

    local function sink(target)
        return {
            write = function(_, ...)
                for i = 1, select("#", ...) do target[#target + 1] = tostring((select(i, ...))) end
                return true
            end,
        }
    end

    io.stdin = { read = function() return stdin_text end }
    io.stdout, io.stderr = sink(out), sink(err)
    os.exit = function(value) code = value or 0; error(CLI_EXIT, 0) end

    local ok, raised = pcall(protect.cli, argv)

    os.exit, io.stdin = real_exit, real_stdin
    io.stdout, io.stderr = real_stdout, real_stderr
    if not ok and raised ~= CLI_EXIT then error(raised, 0) end

    return code or 0, table.concat(out), table.concat(err)
end

test("CLI: stdin input and the artifact on stdout", function()
    local code, out, err = cli_inproc({ "-", "--quiet" }, "return 6 * 7")
    assert(code == 0, "a stdin build exited " .. tostring(code) .. ": " .. err)
    assert(evaluate(out) == 42, "the stdin artifact did not run")
end)

test("CLI: --dispatch ret (alias) and --dispatch table both build; a bad choice exits 2", function()
    local code, out, err = cli_inproc({ "-", "--quiet", "--dispatch", "ret", "--seed", "77" },
        "local a=1 local b=2 return a+b")
    assert(code == 0, "--dispatch ret exited " .. tostring(code) .. ": " .. err)
    assert(evaluate(out) == 3, "the ret artifact did not run")
    local code2, out2, err2 = cli_inproc({ "-", "--quiet", "--dispatch", "table", "--seed", "77" },
        "local a=1 local b=2 return a+b")
    assert(code2 == 0, "--dispatch table exited " .. tostring(code2) .. ": " .. err2)
    assert(evaluate(out2) == 3, "the table artifact did not run")
    local bad_code, _, bad_err = cli_inproc({ "-", "--dispatch", "nope" }, "return 1")
    assert(bad_code == 2 and bad_err:find("--dispatch expects", 1, true),
        "a bad dispatch choice was not refused: " .. tostring(bad_code) .. " " .. bad_err)
end)

test("CLI: errors name the argument, not a builder line", function()
    local code, _, err = cli_inproc({ "tests" })
    assert(code == 1, "a directory input exited " .. tostring(code))
    -- "luaprotect: tools/luaprotect.lua:1468: source must be a string" is what
    -- this used to say: the user typed `tests`, so the message has to say so.
    assert(err:find("luaprotect: tests: ", 1, true), "wrong message: " .. err)
    assert(not err:find("luaprotect.lua:%d+"), "message points at the builder: " .. err)

    code, _, err = cli_inproc({ "/nope/missing.lua" })
    assert(code == 1 and err:find("luaprotect: /nope/missing.lua: ", 1, true), err)

    code, _, err = cli_inproc({ "dummy.lua", "-o", "tests" })
    assert(code == 1 and err:find("luaprotect: tests: ", 1, true), err)

    code, _, err = cli_inproc({})
    assert(code == 2 and err:find("no input file", 1, true), err)

    -- A syntax error names the user's file and line, never the builder's.
    local scratch = os.tmpname()
    local scratch_file = assert(io.open(scratch, "wb"))
    -- Invalid in every dialect, `auto` included (`//` alone would now be
    -- detected as lua53 and build fine -- see tests/dialect.lua).
    scratch_file:write("return 1 +")
    scratch_file:close()
    code, _, err = cli_inproc({ scratch, "--quiet" })
    os.remove(scratch)
    assert(code == 1, "a syntax error exited " .. tostring(code))
    assert(err:find("input does not compile", 1, true), err)
    assert(err:find(":1:", 1, true), "the message lost the line number: " .. err)
    assert(not err:find("luaprotect%.lua:%d+"), "the builder's path leaked: " .. err)

    code, _, err = cli_inproc({ "dummy.lua", "--nope" })
    assert(code == 2 and err:find("unexpected argument: --nope", 1, true), err)
    assert(err:find("--help all", 1, true), "the usage hint lost --help all: " .. err)
end)

test("CLI: help is grouped and every group is reachable", function()
    local code, out = cli_inproc({ "--help" })
    assert(code == 0, "bare --help exited " .. tostring(code))
    assert(out:find("Groups:", 1, true), "--help lost its group index")
    for _, group in ipairs({ "build", "vm", "look", "bind", "native", "activation", "debug" }) do
        assert(out:find("--help " .. group, 1, true), "--help does not index " .. group)
    end

    local _, vm = cli_inproc({ "--help", "vm" })
    assert(vm:find("--max-steps", 1, true), "--help vm missed a vm flag")
    assert(not vm:find("--preset", 1, true), "--help vm leaked the build group")

    local _, everything = cli_inproc({ "--help", "all" })
    assert(everything:find("--preset", 1, true) and everything:find("--activate-url", 1, true),
        "--help all lost a flag")

    -- Every flag the help prints has to be one the parser accepts: help that
    -- documents a flag nobody implemented is worse than no help.
    local parsed, seen = {}, {}
    local file = assert(io.open("tools/luaprotect.lua", "rb"))
    local builder = file:read("*a")
    file:close()
    for flag in builder:gmatch('a == "(%-%-[%w%-%.]+)"') do parsed[flag] = true end
    local documented = {}
    for flag in everything:gmatch("\n  (%-%-[%w%-%[%]%.]+)") do
        assert(not seen[flag], "--help prints " .. flag .. " twice")
        seen[flag] = true
        documented[#documented + 1] = flag
    end
    assert(#documented > 80, "the help shrank to " .. #documented .. " flags")

    -- The README and the note above USAGE_GROUPS both quote this number, and
    -- both had drifted (88 and 87 against 96 real flags). Prose that counts
    -- flags goes stale the moment a group grows, so the count is checked.
    for _, target in ipairs({
        { path = "README.md", pattern = "all (%d+) flags" },
        { path = "tools/luaprotect.lua", pattern = "flat list of (%d+) flags" },
    }) do
        local handle = assert(io.open(target.path, "rb"))
        local text = handle:read("*a")
        handle:close()
        local claimed = tonumber(text:match(target.pattern))
        assert(claimed, "no flag count found in " .. target.path)
        assert(claimed == #documented,
            target.path .. " claims " .. claimed .. " flags, the help prints " .. #documented)
    end
    -- --pdb was added to the build without a help line, and the map is the one
    -- output nobody finds unless the help names it: pin the line.
    assert(seen["--pdb"], "--help all does not list --pdb")
    for _, flag in ipairs(documented) do
        if not parsed[flag] then
            -- --[no-]native-strings stands for the pair; both halves exist.
            local left = flag:match("^%-%-%[no%-%](.+)$")
            local ok = left and parsed["--" .. left] and parsed["--no-" .. left]
            assert(ok, "help documents " .. flag .. ", the parser does not know it")
        end
    end
end)

-- The docs quote the frame defaults in prose, and prose drifts: the luavm
-- README still said "4" a whole default after the code moved to 1. Read the
-- numbers out of the code and make every doc line that quotes a default agree.
-- A line that names both options is skipped: one "default" cannot belong to two
-- flags, and the tables keep them on separate lines anyway.
test("docs: quoted payload frame defaults match the code", function()
    local function slurp(path)
        local file = assert(io.open(path, "rb"))
        local text = file:read("*a")
        file:close()
        return text
    end
    local vm = slurp("tools/luavm.lua")
    local frames = tonumber(vm:match("tonumber%(options%.payload_frames%) or (%d+)"))
    local bytes = tonumber(vm:match("tonumber%(options%.payload_frame_bytes%) or (%d+)"))
    assert(frames == 1, "payload_frames default moved: " .. tostring(frames))
    assert(bytes == 16384, "payload_frame_bytes default moved: " .. tostring(bytes))
    local names = {
        { keys = { "payload_frames", "payload-frames" }, value = frames, seen = false },
        { keys = { "payload_frame_bytes", "payload-frame-bytes" }, value = bytes, seen = false },
    }
    for _, path in ipairs({ "README.md", "tools/luavm/README.md", "docs/api.md",
                            "docs/native-module.md", "docs/activation.md" }) do
        for line in slurp(path):gmatch("[^\n]+") do
            local hits = {}
            for _, name in ipairs(names) do
                if line:find(name.keys[1], 1, true) or line:find(name.keys[2], 1, true) then
                    hits[#hits + 1] = name
                end
            end
            -- A line without a default says nothing to contradict; only the
            -- ones that do quote a number are checked.
            if #hits == 1 then
                local said = line:match("по умолчанию%s*(%d+)") or line:match("default[:%s]*(%d+)")
                if said then
                    assert(tonumber(said) == hits[1].value,
                        path .. " quotes default " .. said .. " for " .. hits[1].keys[1] ..
                        ", the code uses " .. hits[1].value .. ": " .. line)
                    hits[1].seen = true
                end
            end
        end
        -- The API reference is where an option has to be findable at all.
        if path == "tools/luavm/README.md" then
            for _, name in ipairs(names) do
                assert(name.seen, path .. " never states " .. name.keys[1])
            end
        end
    end
    for _, name in ipairs(names) do
        assert(name.seen, "no doc quotes " .. name.keys[1])
    end
end)

test("option validation keeps its order and its message", function()
    -- resolve_options validates in a fixed order and each key owns one message.
    -- Both are user-visible: the first complaint names one option, and scripts
    -- and docs quote the wording. The checks themselves are table/family driven
    -- now, so this is the test that notices when a refactor moves one.
    local function message(options)
        local ok, err = pcall(protect.protect, "return 1", options)
        assert(not ok, "expected a refusal, the build succeeded")
        return (tostring(err):gsub("^.-luaprotect%.lua:%d+: ", ""))
    end

    -- A value of the wrong type for each family reports that family's wording.
    local SHAPE = {
        { { proto_chain = 1 }, "proto_chain must be a boolean" },
        { { live_decoys = "yes" }, "live_decoys must be a boolean" },
        { { native_embed = 1 }, "native_embed must be a boolean" },
        { { anti_reader = 0 }, "anti_reader must be a boolean" },
        { { payload_frames = 0 }, "payload_frames must be an integer between 1 and 32" },
        { { payload_frames = 1.5 }, "payload_frames must be an integer between 1 and 32" },
        { { layers = 9 }, "layers must be an integer between 1 and 8" },
        { { junk_protos = -1 }, "junk_protos must be an integer between 0 and 4096 (0 disables decoys)" },
        { { string_cache = -1 }, "string_cache must be an integer between 0 and 100000 (0 keeps no decoded literal)" },
        { { code_cache = 1.5 }, "code_cache must be an integer between 0 and 100000 (0 disables eviction)" },
        { { native_lib = "" }, "native_lib must be a module path" },
        { { native_lib32 = "" }, "native_lib32 must be a module path" },
        { { native_inc = 5 }, "native_inc must be a path" },
        { { native_cc = "" }, "native_cc must be a command" },
        { { native_num = 5 }, "native_num must be a boolean" },
    }
    for _, case in ipairs(SHAPE) do
        -- Prefix, not equality: native_num's message continues with why "hide"
        -- exists, and that explanation is worth keeping.
        local got = message(case[1])
        assert(got:sub(1, #case[2]) == case[2],
            "wrong message for " .. next(case[1]) .. ": " .. got)
    end

    -- When two options are wrong at once, the one validated first wins. These
    -- pairs cross family boundaries on purpose: a table-driven pass that ran
    -- all booleans before all ranges would answer the second one, not the first.
    local ORDER = {
        { { native_guard = 1, native_loader = 1 }, "native_guard" },
        { { native_embed = 1, layers = 99 }, "layers" },
        { { native_cc = 5, native_payload_inc = 5 }, "native_cc" },
        { { native_num = 5, native_num_inc = 5 }, "native_num" },
        { { activate_cache = "/x" }, "activate_cache" },
        { { activate_grace = -1 }, "activate_grace" },
        { { native_junk = 1, native_sealed = 1 }, "native_junk" },
        { { proto_chain = 1, payload_frames = 0 }, "proto_chain" },
    }
    for _, case in ipairs(ORDER) do
        local got = message(case[1])
        assert(got:find(case[2], 1, true),
            "validation order changed: expected " .. case[2] .. ", got " .. got)
    end

    -- native_lib32 without native_lib: refused like embed_sign without embed.
    -- (A sidecar pair, with native_lib, is a build: both DLLs ship side by
    -- side and the loader picks by ffi.arch.)
    local got = message({ native_lib32 = "ox32.dll" })
    assert(got:find("native_lib32 needs native_lib", 1, true),
        "lib32 refusal lost: " .. got)
end)

test("source-only flags refuse or warn instead of doing nothing", function()
    -- cff/opaque_predicates/proxify/split_strings rewrite Lua text. A VM build
    -- compiles the program directly and obfuscates the loader only, so the text
    -- they would rewrite is never rebuilt from the source: before this check the
    -- artifact was byte-identical with and without the flag, and the summary
    -- said nothing (`--preset max --cff` was a silent no-op, exit 0).
    local source = "local t = {} for i = 1, 3 do t[i] = i end return t"
    for _, key in ipairs({ "cff", "opaque_predicates", "proxify", "split_strings" }) do
        -- Explicit --vm on: the mode is already known, so refuse up front.
        local ok, err = pcall(protect.protect, source, { seed = 1, vm = "on", [key] = true })
        assert(not ok, key .. ": vm=on with a source-only flag should be refused")
        assert(tostring(err):find("--" .. key:gsub("_", "-"), 1, true),
            key .. ": the refusal should name the flag: " .. tostring(err))
        -- --vm auto decides late; the warning has to name the same flag.
        local artifact, info = protect.protect(source, { seed = 1, vm = "auto", [key] = true })
        assert(artifact, key .. ": vm=auto should still build")
        if info.mode == "vm" then
            local named = false
            for _, warning in ipairs(info.warnings or {}) do
                if warning:find("--" .. key:gsub("_", "-"), 1, true) then named = true end
            end
            assert(named, key .. ": a VM build should warn that the flag did nothing")
        end
        -- --vm off is where the flag works; it must still build.
        assert(protect.protect(source, { seed = 1, vm = "off", [key] = true }),
            key .. ": vm=off should apply the flag, not refuse it")
    end
end)

test("anti_tamper runs cleanly in normal env and supports source and VM modes", function()
    local source = [[
        local function add(a, b) return a + b end
        return add(20, 22)
    ]]
    for _, mode in ipairs({ "off", "auto" }) do
        local artifact = assert(protect.protect(source, {
            seed = 123, vm = mode, anti_tamper = true,
        }))
        local chunk = assert(loadstring(artifact))
        assert(chunk() == 42, "anti_tamper broke valid execution in vm=" .. mode)
    end
end)

-- T7: --secure-online builder refusals. Each invalid combination must refuse
-- with its own reason (a refusal for the wrong reason would hide a hole).
local function refusal(extra)
    local opts = {
        preset = "balanced", native_lib = "/tmp/lp-t7-x.so", native_secret = "/tmp/lp-t7-s.key",
        activate_url = "https://lic.example.com/activate", activate_sign_key = "/tmp/lp-t7-k",
        secure_online = true,
    }
    -- `false` removes the key: the builder sees the option as unset.
    for k, v in pairs(extra) do
        if v == false then opts[k] = nil else opts[k] = v end
    end
    local ok, err = pcall(protect.protect, "print(1)", opts)
    return ok, tostring(err)
end

test("T7 secure: no signer is refused by name", function()
    local ok, err = refusal({ activate_sign_key = false })
    assert(not ok and err:find("activate_sign_key", 1, true), "accepted or wrong reason: " .. err)
end)

test("T7 secure: pure-Lua dialect is refused, never downgraded", function()
    local ok, err = refusal({ native_lib = false, native_secret = false, dialect = "luau" })
    assert(not ok and err:find("needs native_lib", 1, true), "accepted or wrong reason: " .. err)
end)

test("T7 secure: missing activate_url is refused by name", function()
    local ok, err = refusal({ activate_url = false })
    assert(not ok and err:find("activate_url", 1, true), "accepted or wrong reason: " .. err)
end)

test("T7 secure: host transport without trust is refused", function()
    local ok, err = refusal({ activate_transport = "host" })
    assert(not ok and err:find("trust_host_transport", 1, true), "accepted or wrong reason: " .. err)
end)

test("T7 secure: native_embed is refused", function()
    local ok, err = refusal({ native_embed = true })
    assert(not ok and err:find("native_embed", 1, true), "accepted or wrong reason: " .. err)
end)

test("T7 trust_host_transport without secure_online is refused", function()
    local ok, err = pcall(protect.protect, "print(1)", {
        preset = "balanced", native_lib = "/tmp/lp-t7-x.so", native_secret = "/tmp/lp-t7-s.key",
        secure_online = false, trust_host_transport = true,
    })
    assert(not ok and tostring(err):find("only applies with secure_online", 1, true),
        "accepted or wrong reason: " .. tostring(err))
end)

-- docs/pdb.md §5's fixture, line for line: the body sits on 34..40, the
-- indexing statement on 37, and the literal is a canary that must never reach
-- the map.
local function pdb_source()
    local out = { "-- docs/pdb.md §5 fixture (src/app.lua)" }
    while #out < 32 do out[#out + 1] = "-- filler " .. (#out + 1) end
    out[#out + 1] = "local function read_json(path) return nil end"   -- 33
    out[#out + 1] = "local function load_config(path)"                -- 34
    out[#out + 1] = "    local config = read_json(path)"              -- 35
    out[#out + 1] = "    local defaults = {retries = 3}"              -- 36
    out[#out + 1] = "    local retries = config.retries"              -- 37
    out[#out + 1] = "    defaults.retries = retries"                  -- 38
    out[#out + 1] = "    return defaults"                             -- 39
    out[#out + 1] = "end"                                             -- 40
    out[#out + 1] = ""
    out[#out + 1] = "return load_config(\"CANARY-9f2b7c1d\")"         -- 42
    return table.concat(out, "\n") .. "\n"
end

local function pdb_proto_for(pdb, definition_line)
    for _, proto in pairs(pdb.protos or {}) do
        if proto.defined.line == definition_line then return proto end
    end
end

test("pdb: the §5 build maps the indexing pc to line 37 and keeps `config`", function()
    local source = pdb_source()
    local plain = protect.protect(source, { preset = "balanced", seed = 4211, name = "app.lua" })
    local built, info = protect.protect(source, { preset = "balanced", seed = 4211,
        name = "app.lua", pdb = true, entry = "src/app.lua" })

    -- §1 and the hard rule: the artifact is the release artifact, to the byte.
    assert(built == plain, "--pdb changed the artifact")
    assert(not built:find("src/app.lua", 1, true), "the entry path reached the artifact")
    assert(not built:find("CANARY-9f2b7c1d", 1, true), "a source literal reached the artifact")

    local pdb = info.pdb
    assert(type(pdb) == "table", "no pdb document on info")
    assert(pdb.version == 1, "version is " .. tostring(pdb.version))
    assert(pdb.fp == info.ai_mark, "fp is not the mark the artifact carries")
    assert(pdb.fp == protect.build_marks(4211, source, "vm").build, "fp is not build_marks().build")
    assert(pdb.source_mark == protect.build_marks(4211, source, "vm").source,
        "source_mark is not the seed-independent mark")
    assert(pdb.entry == "src/app.lua", "entry is " .. tostring(pdb.entry))
    assert(pdb.options.preset == "balanced" and pdb.options.dialect == "lua51"
        and pdb.options.stages == 1 and pdb.options.seed == 4211, "options are wrong")
    assert(type(pdb.built_at) == "number", "built_at is not a time")
    assert(not info.pdb_map, "the collector state leaked onto info")

    local proto = pdb_proto_for(pdb, 34)
    assert(proto, "the map has no entry for load_config (defined at 34)")
    -- §2 `name`: the syntax named this definition, so the map says so, and the
    -- helper it calls is named too.
    assert(proto.name == "load_config", "load_config's proto is named " .. tostring(proto.name))
    local helper = pdb_proto_for(pdb, 33)
    assert(helper and helper.name == "read_json",
        "read_json's proto is named " .. tostring(helper and helper.name))
    -- The chunk pseudo-function is anonymous: an id is not a name. It is the
    -- proto at position 1 (§2: the key is the prototype's 1-based position),
    -- and the table is keyed by number until pdb_json writes it.
    local chunk_id, chunk
    for id, entry in pairs(pdb.protos) do
        if not chunk_id or id < chunk_id then chunk_id, chunk = id, entry end
    end
    assert(chunk_id == 1, "proto 1 is not the lowest id: " .. tostring(chunk_id))
    assert(chunk.name == nil, "the chunk proto was given a name: " .. tostring(chunk.name))
    -- No invented names: every name is an identifier the compiled text carries
    -- (the source pass injects its helpers as real `local function __x` lines,
    -- so they are named too, and their names start with `__`).
    for id, entry in pairs(pdb.protos) do
        if entry.name ~= nil then
            assert(type(entry.name) == "string" and entry.name:match("^[%a_][%w_]*$"),
                "proto " .. id .. " has a name that is not an identifier: " .. tostring(entry.name))
        end
    end
    local slots, names = {}, {}
    for _, name in pairs(proto.locals) do slots[name] = true; names[#names + 1] = name end
    assert(slots.config, "the map has no local named config: " .. table.concat(names, ","))
    assert(slots.path, "the map has no parameter named path")
    -- The source pass that runs before the compiler keeps a helper of its own
    -- on the chunk (the folded constant on line 36 reads it), so the upvalue
    -- list is `read_json` plus that helper; both are names the artifact stores
    -- as `(stripped)` and neither is invented here.
    local upvalue_names = {}
    for _, name in pairs(proto.upvalues) do upvalue_names[name] = true end
    assert(upvalue_names.read_json, "the map lost the upvalue load_config closes over")
    local line37, cols = 0, {}
    for _, at in pairs(proto.pc) do
        if at.line == 37 then line37 = line37 + 1; cols[#cols + 1] = at.col end
    end
    assert(line37 > 0, "no pc of load_config resolves to line 37")
    assert(#cols == line37, "a pc on line 37 has no column")
    for _, col in ipairs(cols) do assert(col >= 1, "column 0") end

    -- Sparse: nothing repeats the definition line.
    for _, at in pairs(proto.pc) do
        assert(at.line ~= 34, "a pc on the definition line is not sparse")
    end
    -- §2's sanity numbers: every key is a number, every slot a slot.
    for id, entry in pairs(pdb.protos) do
        local text = tostring(id)
        assert(tonumber(text), "a proto key is not a number: " .. text)
        for slot in pairs(entry.locals) do
            assert(type(slot) == "number" and slot >= 1, "a local key is not a slot")
        end
        assert(entry.defined.line >= 1, "a proto is defined at line 0")
    end

    -- What the runtime already says, against what the map adds: the release
    -- build reports the definition line (34), an exact-lines build reports the
    -- statement the map points at (37).
    local plain_chunk = assert(loadstring(built, "@app.lua"))
    local ok, err = pcall(plain_chunk)
    assert(not ok and tostring(err):find("app.lua:34:", 1, true),
        "the release artifact does not report line 34: " .. tostring(err))
    local exact, exact_info = protect.protect(source, { preset = "balanced", seed = 4211,
        name = "app.lua", pdb = true, line_numbers = "exact" })
    assert(exact_info.pdb, "the exact-lines build lost the map")
    local exact_chunk = assert(loadstring(exact, "@app.lua"))
    local ok2, err2 = pcall(exact_chunk)
    assert(not ok2 and tostring(err2):find("app.lua:37:", 1, true),
        "the exact-lines artifact does not report line 37: " .. tostring(err2))
end)

test("pdb: refused where the map would name the wrong thing", function()
    local source = "return 1\n"
    local cases = {
        { { preset = "fast", pdb = true }, "needs a VM build" },
        { { vm = "off", pdb = true }, "needs a VM build" },
        { { dialect = "luau", pdb = true }, "needs a Lua 5.1 VM build" },
        { { vm = "selective", pdb = true }, "cannot be combined with --vm selective" },
        { { vm = "except", pdb = true }, "cannot be combined with --vm except" },
        { { payload_stages = 2, pdb = true }, "cannot map a --payload-stages build" },
    }
    for _, case in ipairs(cases) do
        local ok, err = pcall(protect.protect, source, case[1])
        assert(not ok, "accepted a build that cannot be mapped: " .. case[2])
        assert(tostring(err):find("--pdb", 1, true),
            "--pdb is not named in: " .. tostring(err))
        assert(tostring(err):find(case[2], 1, true),
            "wrong reason: " .. tostring(err))
    end
end)

test("pdb footer: refused where the footer would name the wrong frame", function()
    local source = "return 1\n"
    local cases = {
        { { preset = "fast", pdb_footer = true }, "needs a VM build" },
        { { vm = "off", pdb_footer = true }, "needs a VM build" },
        { { dialect = "luau", pdb_footer = true }, "needs a Lua 5.1 VM build" },
        { { vm = "selective", pdb_footer = true }, "cannot be combined with --vm selective" },
        { { vm = "except", pdb_footer = true }, "cannot be combined with --vm except" },
    }
    for _, case in ipairs(cases) do
        local ok, err = pcall(protect.protect, source, case[1])
        assert(not ok, "accepted a build whose footer would lie: " .. case[2])
        -- The refusal has to name the flag the caller passed: "--pdb needs a VM
        -- build" for a --pdb-footer build sends them to the wrong option.
        assert(tostring(err):find("--pdb-footer", 1, true),
            "--pdb-footer is not named in: " .. tostring(err))
        assert(tostring(err):find(case[2], 1, true),
            "wrong reason: " .. tostring(err))
    end
end)

test("pdb footer: the two scopes --pdb refuses still build, and say why", function()
    -- A staged build may carry the footer: the footer prints what the runtime
    -- knows, and stage-1 ids are still what the map (once written) describes.
    local staged = protect.protect("return 1\n", { preset = "balanced", seed = 4211,
        payload_stages = 2, pdb_footer = true })
    assert(staged, "a staged footer build was refused")
    -- And the footer is independent of the map: no --pdb, no map file, and the
    -- build still works (the CLI is what writes files, the library returns text).
    local without_map, info = protect.protect("return 1\n", { preset = "balanced",
        seed = 4211, pdb_footer = true })
    assert(without_map and not (info and info.pdb), "a footer build without --pdb lost the artifact")
end)

test("CLI: --pdb writes the map beside the artifact, never inside it", function()
    local output = os.tmpname() .. ".pdb-out.lua"
    local map_path = output .. ".pdb.json"
    os.remove(output); os.remove(map_path)
    local code, _, err = cli_inproc({ "-", "-o", output, "--pdb", "--seed", "31", "--quiet" },
        pdb_source())
    assert(code == 0, "the --pdb build exited " .. tostring(code) .. ": " .. tostring(err))

    local file = assert(io.open(map_path, "rb"), "no map at " .. map_path)
    local text = file:read("*a"); file:close()
    local artifact_file = assert(io.open(output, "rb"))
    local artifact = artifact_file:read("*a"); artifact_file:close()
    os.remove(output); os.remove(map_path)

    assert(text:find('"version":1', 1, true), "the map does not say version 1")
    for _, field in ipairs({ '"fp":', '"source_mark":', '"built_at":', '"entry":', '"protos":' }) do
        assert(text:find(field, 1, true), "the map has no " .. field)
    end
    assert(text:find('"pc":', 1, true) and text:find('"locals":', 1, true),
        "the map has no pc table or no names")
    assert(text:find('"config"', 1, true), "the map does not name the local")
    assert(not text:find("CANARY-9f2b7c1d", 1, true),
        "a source literal reached the map")
    assert(not text:find("(stripped)", 1, true), "the map kept the release placeholder")
    assert(not artifact:find("CANARY-9f2b7c1d", 1, true),
        "a source literal reached the artifact")

    -- No -o, no name for the map: refused before anything is built.
    local code2, out2, err2 = cli_inproc({ "-", "--pdb" }, pdb_source())
    assert(code2 == 2, "no -o exited " .. tostring(code2))
    assert(tostring(err2):find("--pdb", 1, true), "the refusal does not name --pdb")
    assert(out2 == "", "an artifact was written before the refusal")
end)

test("precheck: marked functions fold into the payload key (multi returns, all types, marked calls marked)", function()
    local source = table.concat({
        "local function inner() return 6 end",
        "local function outer() return inner() * 7 end",
        "local function multi() return 1, 'two', true, nil, -3.5 end",
        "local function empty() end",
        "local first, second, third, fourth, fifth = multi()",
        "print('precheck|' .. outer() .. '|' .. tostring(first) .. '|' .. tostring(second) .. '|' ..",
        "    tostring(third) .. '|' .. tostring(fourth) .. '|' .. tostring(fifth) .. '|' ..",
        "    tostring((empty())))",
    }, "\n")
    for _, seed in ipairs({ 7, 1002 }) do
        local output = assert(protect.protect(source,
            { preset = "max", seed = seed, vm = "on", precheck = "inner,outer,multi,empty" }))
        local printed
        local saved_print = print
        print = function(...)
            local parts = {}
            for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
            printed = table.concat(parts, "\t")
        end
        local ok, err = pcall(assert(loadstring(output)))
        print = saved_print
        assert(ok, "precheck artifact did not run (seed " .. seed .. "): " .. tostring(err))
        assert(printed == "precheck|42|1|two|true|nil|-3.5|nil",
            "precheck artifact printed the wrong thing (seed " .. seed .. "): " .. tostring(printed))
    end
end)

test("precheck: a host that cannot reproduce the marked returns gets a damaged payload", function()
    local source = table.concat({
        "local function stamp() return math.floor(6.9) end",
        "local function tag() return string.format('%s-%d', 'pcmarker9x', 424242) end",
        "print('pccanary_' .. stamp() .. '_' .. tag())",
    }, "\n")
    local output = assert(protect.protect(source,
        { preset = "max", seed = 977, vm = "on", precheck = "stamp,tag" }))
    assert(not output:find("pcmarker9x", 1, true), "a marked-function literal reached the artifact")
    assert(not output:find("424242", 1, true), "a marked-function literal reached the artifact")

    local printed
    local saved_print = print
    print = function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
        printed = table.concat(parts, "\t")
    end
    local ok, err = pcall(assert(loadstring(output)))
    print = saved_print
    assert(ok, "the honest artifact did not run: " .. tostring(err))
    assert(printed == "pccanary_6_pcmarker9x-424242",
        "the honest artifact printed the wrong thing: " .. tostring(printed))

    -- Mock host: the marked functions alone cannot reproduce the build-time
    -- answers. Everything else behaves: the loader, the decoder, the VM.
    local saved_floor = math.floor
    local saved_format = string.format
    local captured = {}
    math.floor = function(x) return x == 6.9 and 9 or saved_floor(x) end
    string.format = function(fmt, ...)
        if fmt == "%s-%d" then return "pcmarker9x-0" end
        return saved_format(fmt, ...)
    end
    print = function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
        captured[#captured + 1] = table.concat(parts, "\t")
    end
    local ok2, err2 = pcall(assert(loadstring(output)))
    math.floor = saved_floor
    string.format = saved_format
    print = saved_print
    assert(not ok2, "the mock host ran the payload")
    assert(tostring(err2):find("damaged payload", 1, true),
        "the mock host did not get a damaged payload: " .. tostring(err2))
    assert(#captured == 0,
        "the mock host saw plaintext: " .. table.concat(captured, ","))
    for _, mechanism in ipairs({ "precheck", "stamp", "tag", "marked" }) do
        assert(not tostring(err2):find(mechanism, 1, true),
            "the error names the mechanism (" .. mechanism .. "): " .. tostring(err2))
    end
end)

test("precheck: the marked copies never materialize constants in the mock host", function()
    -- The payload never decodes in the mock host, so no pool constant can
    -- exist; walk whatever the failed artifact left behind anyway (the
    -- returned closure cannot exist, so this reduces to asserting the
    -- marker never shows up in any reachable string).
    local source = table.concat({
        "local function stamp() return math.floor(6.9) end",
        "local dead = 'xyzzy_precheck_pool_marker'",
        "print('pool=' .. tostring(stamp()))",
    }, "\n")
    local output = assert(protect.protect(source,
        { preset = "max", seed = 978, vm = "on", precheck = "stamp" }))
    local saved_floor = math.floor
    local captured = {}
    math.floor = function(x) return x == 6.9 and 9 or saved_floor(x) end
    local saved_print = print
    print = function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
        captured[#captured + 1] = table.concat(parts, "\t")
    end
    local ok, err = pcall(assert(loadstring(output)))
    math.floor = saved_floor
    print = saved_print
    assert(not ok, "the mock host ran the payload")
    assert(tostring(err):find("damaged payload", 1, true), tostring(err))
    for _, chunk in ipairs(captured) do
        assert(not chunk:find("xyzzy_precheck_pool_marker", 1, true),
            "a payload constant materialized in the mock host: " .. chunk)
    end
    assert(#captured == 0, "the mock host printed: " .. table.concat(captured, ","))
end)

test("precheck: refusal list", function()
    local source = "local function stamp() return 42 end\nreturn stamp()\n"
    local cases = {
        { { preset = "balanced", precheck = "stamp" }, "secure tier" },
        { { preset = "fast", precheck = "stamp" }, "VM mode" },
        { { preset = "max", vm = "off", precheck = "stamp" }, "VM mode" },
        { { preset = "max", vm = "selective", precheck = "stamp" }, "--vm selective" },
        { { preset = "max", vm = "except", precheck = "stamp" }, "--vm except" },
        { { preset = "max", dialect = "lua52", precheck = "stamp" }, "lua51" },
        { { preset = "max", dialect = "luau", precheck = "stamp" }, "lua51" },
        { { preset = "max", hide_runtime = false, precheck = "stamp" }, "hidden runtime" },
        { { preset = "max", precheck = "nosuchfn" }, "does not name a function" },
        { { preset = "max", precheck = "stamp," }, "comma-separated" },
        { { preset = "max", precheck = "stamp, stamp" }, "twice" },
        { { preset = "max", precheck = "sta mp" }, "invalid function name" },
    }
    for _, case in ipairs(cases) do
        local ok, err = pcall(protect.protect, source, case[1])
        assert(not ok, "accepted a combination that must refuse: " .. case[2])
        assert(tostring(err):find(case[2], 1, true),
            "wrong reason for " .. case[2] .. ": " .. tostring(err))
    end
end)

test("precheck: a marked function that is not self-contained refuses loudly", function()
    local chunk_local = "local secret = 5\nlocal function leak() return secret * 2 end\nreturn leak()\n"
    local ok, err = pcall(protect.protect, chunk_local,
        { preset = "max", seed = 7, vm = "on", precheck = "leak" })
    assert(not ok, "a chunk-local dependency built successfully")
    assert(tostring(err):find("'leak'", 1, true), "the error does not name the function: " .. tostring(err))

    local variadic = "local function v(...) return 1 end\nreturn v()\n"
    local ok2, err2 = pcall(protect.protect, variadic,
        { preset = "max", seed = 7, vm = "on", precheck = "v" })
    assert(not ok2 and tostring(err2):find("variadic", 1, true),
        "a variadic marked function was accepted: " .. tostring(err2))

    local table_ret = "local function t() return {} end\nreturn 1\n"
    local ok3, err3 = pcall(protect.protect, table_ret,
        { preset = "max", seed = 7, vm = "on", precheck = "t" })
    assert(not ok3 and tostring(err3):find("'t'", 1, true),
        "a table-returning marked function was accepted: " .. tostring(err3))

    local self_ref = "local function cap() return cap end\nreturn 1\n"
    local ok4, err4 = pcall(protect.protect, self_ref,
        { preset = "max", seed = 7, vm = "on", precheck = "cap" })
    assert(not ok4 and tostring(err4):find("'cap'", 1, true),
        "a self-referential marked function was accepted: " .. tostring(err4))

    local later_call = "local function outer() return inner() end\nlocal function inner() return 6 end\nreturn outer()\n"
    local ok5, err5 = pcall(protect.protect, later_call,
        { preset = "max", seed = 7, vm = "on", precheck = "outer,inner" })
    assert(not ok5 and tostring(err5):find("'outer'", 1, true),
        "a marked function calling a later marked function was accepted: " .. tostring(err5))

    local ambiguous = "local function dup() return 1 end\nlocal function dup() return 2 end\nreturn dup()\n"
    local ok6, err6 = pcall(protect.protect, ambiguous,
        { preset = "max", seed = 7, vm = "on", precheck = "dup" })
    assert(not ok6 and tostring(err6):find("ambiguous", 1, true),
        "an ambiguous marked name was accepted: " .. tostring(err6))

    local method = "local obj = {}\nfunction obj:m() return 1 end\nreturn obj:m()\n"
    local ok7, err7 = pcall(protect.protect, method,
        { preset = "max", seed = 7, vm = "on", precheck = "m" })
    assert(not ok7 and tostring(err7):find("method", 1, true),
        "a colon method was accepted as a marked function: " .. tostring(err7))
end)

test("tamper-probes: honest host runs; no probe or mechanism names in the artifact", function()
    local source = table.concat({
        "local acc = 0",
        "for i = 1, 64 do acc = acc + i % 7 end",
        "print('probecanary_' .. acc)",
    }, "\n")
    local output = assert(protect.protect(source,
        { preset = "max", seed = 7, vm = "on",
          tamper_probes = "clock,identity,debug-info,getfenv-roundtrip" }))
    assert(not output:find("xyzzy_probe_never", 1, true))
    for _, word in ipairs({ "tamper", "islclosure", "roundtrip", "getfenv", "setfenv",
                            "debug-info" }) do
        assert(not output:lower():find(word:lower(), 1, true),
            "the artifact mentions '" .. word .. "'")
    end
    local printed
    local saved_print = print
    print = function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
        printed = table.concat(parts, "\t")
    end
    local ok, err = pcall(assert(loadstring(output)))
    print = saved_print
    assert(ok, "the honest probe artifact did not run: " .. tostring(err))
    assert(printed == "probecanary_" .. tostring((function() local a = 0
        for i = 1, 64 do a = a + i % 7 end
        return a end)()))
end)

test("tamper-probes: a host whose observed answers are hooked gets a generic refusal", function()
    local source = table.concat({
        "local dead = 'xyzzy_probe_pool_marker'",
        "local acc = 0",
        "for i = 1, 32 do acc = acc + i end",
        "print('pool=' .. tostring(acc))",
    }, "\n")
    local output = assert(protect.protect(source,
        { preset = "max", seed = 977, vm = "on",
          tamper_probes = "clock,identity,getfenv-roundtrip" }))
    assert(not output:find("xyzzy_probe_pool_marker", 1, true),
        "a pool marker reached the artifact")

    local function run_with(mock)
        local restored = {}
        local function save(t, k) restored[#restored + 1] = { t, k, rawget(t, k) } end
        local captured = {}
        local saved_print = print
        print = function(...)
            local parts = {}
            for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
            captured[#captured + 1] = table.concat(parts, "\t")
        end
        mock(save)
        local ok, err = pcall(assert(loadstring(output)))
        for i = #restored, 1, -1 do
            rawset(restored[i][1], restored[i][2], restored[i][3])
        end
        print = saved_print
        return ok, tostring(err), captured
    end

    local cases = {
        { name = "a no-op setfenv", mock = function(save) save(_G, "setfenv")
            _G.setfenv = function() return 0 end end },
        { name = "an inverted rawequal", mock = function(save) save(_G, "rawequal")
            _G.rawequal = function(a, b) return a ~= b end end },
        { name = "a backwards clock", mock = function(save) save(os, "clock")
            local t = 1000
            os.clock = function() t = t - 1 return t end end },
    }
    for _, case in ipairs(cases) do
        local ok, err, captured = run_with(case.mock)
        assert(not ok, case.name .. ": the payload ran in the lying host")
        -- The surface is generic by contract: the loader names nothing.
        assert(err:find("damaged payload", 1, true) or err:find("instrumentation detected", 1, true),
            case.name .. ": the failure surface was not generic: " .. err)
        assert(#captured == 0,
            case.name .. ": the lying host saw plaintext: " .. table.concat(captured, ","))
        for _, word in ipairs({ "tamper", "probe", "islclosure", "roundtrip", "getfenv", "setfenv",
                                "identity", "clock" }) do
            assert(not err:lower():find(word, 1, true),
                case.name .. ": the error names '" .. word .. "': " .. err)
        end
    end
end)

test("tamper-probes: composition with --precheck, off-state stays byte-identical", function()
    local source = "local function stamp() return math.floor(6.9) end\nprint('pcprobe_' .. stamp())\n"
    local off1 = assert(protect.protect(source,
        { preset = "max", seed = 42, vm = "on", precheck = "stamp" }))
    local off2 = assert(protect.protect(source,
        { preset = "max", seed = 42, vm = "on", precheck = "stamp" }))
    assert(off1 == off2, "precheck-only builds are not deterministic")
    local with_probes = assert(protect.protect(source,
        { preset = "max", seed = 42, vm = "on", precheck = "stamp",
          tamper_probes = "clock,identity" }))
    assert(with_probes ~= off1, "the probe fold changed nothing")
    local printed
    local saved_print = print
    print = function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
        printed = table.concat(parts, "\t")
    end
    local ok, err = pcall(assert(loadstring(with_probes)))
    print = saved_print
    assert(ok, "the precheck+probes artifact did not run: " .. tostring(err))
    assert(printed == "pcprobe_6", "the precheck+probes artifact printed the wrong thing")
end)

test("tamper-probes: refusal list", function()
    local source = "local function stamp() return 42 end\nreturn stamp()\n"
    local cases = {
        { { preset = "balanced", tamper_probes = "clock" }, "secure tier" },
        { { preset = "fast", tamper_probes = "clock" }, "VM mode" },
        { { preset = "max", vm = "off", tamper_probes = "clock" }, "VM mode" },
        { { preset = "max", vm = "selective", tamper_probes = "clock" }, "--vm selective" },
        { { preset = "max", vm = "except", tamper_probes = "clock" }, "--vm except" },
        { { preset = "max", hide_runtime = false, tamper_probes = "clock" }, "hidden runtime" },
        { { preset = "max", dialect = "lua51", tamper_probes = "islclosure" }, "islclosure" },
        { { preset = "max", dialect = "lua52", tamper_probes = "islclosure" }, "islclosure" },
        { { preset = "max", dialect = "luau", tamper_probes = "islclosure" }, "islclosure" },
        { { preset = "max", dialect = "lua52", tamper_probes = "getfenv-roundtrip" }, "getfenv-roundtrip" },
        { { preset = "max", dialect = "lua53", tamper_probes = "getfenv-roundtrip" }, "getfenv-roundtrip" },
        { { preset = "max", dialect = "luau", tamper_probes = "getfenv-roundtrip" }, "getfenv-roundtrip" },
        { { preset = "max", tamper_probes = "nosuchprobe" }, "not a known probe" },
        { { preset = "max", tamper_probes = "clock," }, "comma-separated" },
        { { preset = "max", tamper_probes = "clock, clock" }, "twice" },
        { { preset = "max", tamper_probes = "clo ck" }, "invalid probe name" },
    }
    for _, case in ipairs(cases) do
        local ok, err = pcall(protect.protect, source, case[1])
        assert(not ok, "accepted a combination that must refuse: " .. case[2])
        assert(tostring(err):find(case[2], 1, true),
            "wrong reason for " .. case[2] .. ": " .. tostring(err))
    end
end)

test("deser-vm: the loader VM unpacks and runs, output matches the direct path", function()
    local source = table.concat({
        "local function classify(n)",
        "    if n > 10 then return 'big' elseif n > 3 then return 'mid' end",
        "    return 'small'",
        "end",
        "local out = {}",
        "for i = 1, 4 do out[i] = classify(i * 4) end",
        "print('deser-ok ' .. table.concat(out, '|'))",
    }, "\n")
    local direct = assert(protect.protect(source,
        { preset = "max", seed = 4242, vm = "on" }))
    local loaded = assert(protect.protect(source,
        { preset = "max", seed = 4242, vm = "on", deser_vm = true }))
    assert(loaded ~= direct, "the deser payload was not used")

    local printed = {}
    local saved_print = print
    print = function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
        printed[#printed + 1] = table.concat(parts, "\t")
    end
    local ok1, err1 = pcall(assert(loadstring(direct)))
    local ok2, err2 = pcall(assert(loadstring(loaded)))
    print = saved_print
    assert(ok1, "direct artifact failed: " .. tostring(err1))
    assert(ok2, "deser artifact failed: " .. tostring(err2))
    assert(printed[1] == printed[2],
        "the deser artifact printed '" .. tostring(printed[2]) ..
        "', the direct artifact printed '" .. tostring(printed[1]) .. "'")
    assert(printed[1] == "deser-ok mid|mid|big|big", "unexpected output: " .. tostring(printed[1]))
end)

test("deser-vm: off-state is deterministic and identical at the same options", function()
    local source = "local function answer() return 42 end\nprint('deser-off ' .. answer())\n"
    local a = assert(protect.protect(source, { preset = "max", seed = 99, vm = "on" }))
    local b = assert(protect.protect(source, { preset = "max", seed = 99, vm = "on" }))
    local c = assert(protect.protect(source, { preset = "max", seed = 99, vm = "on", deser_vm = false }))
    assert(a == b, "the same build twice gave different bytes")
    assert(a == c, "an explicit false flag changed the bytes")
end)

test("deser-vm: honest host runs; lying host gets the generic refusal, sees nothing", function()
    local source = table.concat({
        "local function stamp() return math.floor(6.9) + 36 end",
        "local dead = 'xyzzy_deser_pool_marker'",
        "print('deser-ok ' .. stamp())",
    }, "\n")
    local output = assert(protect.protect(source,
        { preset = "max", seed = 977, vm = "on",
          precheck = "stamp", tamper_probes = "clock,identity",
          deser_vm = true }))
    assert(not output:find("xyzzy_deser_pool_marker", 1, true),
        "a payload constant reached the artifact")

    local printed
    local saved_print = print
    local saved_floor = math.floor
    print = function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
        printed = table.concat(parts, "\t")
    end
    -- honest
    local ok, err = pcall(assert(loadstring(output)))
    print = saved_print
    assert(ok, "the honest deser artifact did not run: " .. tostring(err))
    assert(printed == "deser-ok 42", "the honest deser artifact printed the wrong thing")
    -- lying: the marked function's host answers differently
    math.floor = function(x) return x == 6.9 and 9 or saved_floor(x) end
    printed = nil
    print = function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
        printed = table.concat(parts, "\t")
    end
    local ok2, err2 = pcall(assert(loadstring(output)))
    math.floor = saved_floor
    print = saved_print
    assert(not ok2, "the lying host ran the payload")
    assert(tostring(err2):find("damaged payload", 1, true),
        "the lying host did not get a damaged payload: " .. tostring(err2))
    assert(printed == nil,
        "the lying host saw plaintext: " .. tostring(printed))
    for _, word in ipairs({ "deser", "precheck", "tamper", "probe", "stamp", "marked" }) do
        assert(not tostring(err2):lower():find(word, 1, true),
            "the error names '" .. word .. "': " .. tostring(err2))
    end
end)

test("deser-vm: a corrupted frame is refused generically with nothing printed", function()
    -- Flip one byte inside the artifact's encoded regions. Whether the byte
    -- lands in the runtime blob or in a payload frame, the artifact must fail
    -- closed: nothing printed, and no mechanism or payload string in the
    -- error. The precheck fold guarantees the failure surface is the generic
    -- one in the payload case; the runtime case fails earlier, also without
    -- naming anything.
    local source = table.concat({
        "local dead = 'xyzzy_deser_pool_marker'",
        "print('deser-ok ' .. tostring(1 + 1))",
    }, "\n")
    local output = assert(protect.protect(source,
        { preset = "max", seed = 978, vm = "on", deser_vm = true }))
    assert(not output:find("xyzzy_deser_pool_marker", 1, true),
        "a payload constant reached the artifact")
    -- The payload frame bytes travel as a base64 text literal with a
    -- per-build separator; it is the first of the two giant alphabet-
    -- class runs in the artifact (the other is the runtime blob).
    -- Corrupt one symbol inside it: the frame digest then disagrees
    -- and the artifact fails closed.
    local target_a, target_b
    for a, b in output:gmatch("()[A-Za-z0-9+/~=!._-]+()") do
        if b - a >= 1000 then target_a, target_b = a, b - 1 break end
    end
    assert(target_a, "no payload literal found to corrupt")
    local flip = math.floor((target_a + target_b) / 2)
    while not output:sub(flip, flip):match("[A-Za-z0-9]") do
        flip = flip + 1
        assert(flip <= target_b, "no alphabet symbol found to corrupt")
    end
    local ch = output:byte(flip)
    local replacement = (ch == 65) and 66 or 65 -- 'A' <-> 'B'
    output = output:sub(1, flip - 1) .. string.char(replacement) .. output:sub(flip + 1)
    local printed = {}
    local saved_print = print
    print = function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
        printed[#printed + 1] = table.concat(parts, "\t")
    end
    local ok, err = pcall(assert(loadstring(output)))
    print = saved_print
    assert(not ok, "the corrupted artifact ran")
    assert(#printed == 0,
        "the corrupted artifact printed: " .. table.concat(printed, ","))
    assert(not tostring(err):find("xyzzy_deser_pool_marker", 1, true),
        "the error leaked a payload constant")
end)

test("deser-vm: refusal list", function()
    local source = "local function stamp() return 42 end\nreturn stamp()\n"
    local cases = {
        { { preset = "balanced", deser_vm = true }, "secure tier" },
        { { preset = "fast", deser_vm = true }, "VM mode" },
        { { preset = "max", vm = "off", deser_vm = true }, "VM mode" },
        { { preset = "max", vm = "selective", deser_vm = true }, "--vm selective" },
        { { preset = "max", vm = "except", deser_vm = true }, "--vm except" },
        { { preset = "max", hide_runtime = false, deser_vm = true }, "hidden runtime" },
        { { preset = "max", payload_stages = 2, deser_vm = true }, "payload-stages" },
        { { preset = "max", native_lib = "ox.so", deser_vm = true }, "--native-lib" },
        { { preset = "max", native_embed = true, deser_vm = true }, "--native-embed" },
        { { preset = "max", native_embed_sign = true, deser_vm = true }, "--native-embed-sign" },
        { { preset = "max", native_strings = true, deser_vm = true }, "--native-strings" },
        { { preset = "max", native_num = true, deser_vm = true }, "--native-num" },
    }
    for _, case in ipairs(cases) do
        local ok, err = pcall(protect.protect, source, case[1])
        assert(not ok, "accepted a combination that must refuse: " .. case[2])
        assert(tostring(err):find(case[2], 1, true),
            "wrong reason for " .. case[2] .. ": " .. tostring(err))
    end
    -- single-stage staging and non-native builds compose fine
    local ok, err = pcall(protect.protect, source,
        { preset = "max", seed = 7, vm = "on", payload_stages = 1, deser_vm = true })
    assert(ok, "payload_stages=1 with deser_vm refused: " .. tostring(err))
end)

test("deser-vm: dispatch modes compose and run", function()
    local source = "local acc = 0\nfor i = 1, 24 do acc = acc + i * i % 7 end\nprint('deser-ok ' .. acc)\n"
    for _, dispatch in ipairs({ "auto", "tree", "table", "chain" }) do
        local output = assert(protect.protect(source,
            { preset = "max", seed = 4242, vm = "on", dispatch = dispatch, deser_vm = true }))
        local saved_print = print
        print = function() end
        local ok, err = pcall(assert(loadstring(output)))
        print = saved_print
        assert(ok, "dispatch " .. dispatch .. " failed: " .. tostring(err))
    end
end)

test("deser-vm: the dynamic compiler composes (loadstring inside the artifact)", function()
    local source = table.concat({
        "local chunk, err = loadstring('return 6 * 7')",
        "print('deser-dyn ' .. tostring(chunk and chunk() or err))",
    }, "\n")
    local output = assert(protect.protect(source,
        { preset = "max", seed = 4242, vm = "on", deser_vm = true }))
    local printed
    local saved_print = print
    print = function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
        printed = table.concat(parts, "\t")
    end
    local ok, err = pcall(assert(loadstring(output)))
    print = saved_print
    assert(ok, "the deser artifact with dynamic compilation did not run: " .. tostring(err))
    assert(printed == "deser-dyn 42", "the deser artifact printed the wrong thing")
end)

test("deser-vm: the artifact does not name the machine", function()
    local source = "local acc = 0\nfor i = 1, 8 do acc = acc + i end\nprint('deser-ok ' .. acc)\n"
    local output = assert(protect.protect(source,
        { preset = "max", seed = 4242, vm = "on", deser_vm = true }))
    for _, word in ipairs({ "deser_vm", "deser-vm", "__deser", "unpack_payload", "loader program" }) do
        assert(not output:lower():find(word:lower(), 1, true),
            "the artifact mentions '" .. word .. "'")
    end
end)

test("tamper-probes: cfxlua islclosure and luau debug-info are accepted on their dialects", function()
    local source = "return 1 + 1\n"
    local cfx = assert(protect.protect(source,
        { preset = "max", seed = 7, vm = "on", dialect = "cfxlua", tamper_probes = "islclosure,clock" }))
    assert(type(cfx) == "string" and #cfx > 0)
    local luau = assert(protect.protect(source,
        { preset = "max", seed = 7, vm = "on", dialect = "luau", tamper_probes = "debug-info,identity,clock" }))
    assert(type(luau) == "string" and #luau > 0)
    local l52 = assert(protect.protect(source,
        { preset = "max", seed = 7, vm = "on", dialect = "lua52", tamper_probes = "debug-info,identity,clock" }))
    assert(type(l52) == "string" and #l52 > 0)
    local l53 = assert(protect.protect(source,
        { preset = "max", seed = 7, vm = "on", dialect = "lua53", tamper_probes = "debug-info,identity,clock" }))
    assert(type(l53) == "string" and #l53 > 0)
end)

test("tamper-probes: probe chunks evaluate honestly and reject lying hosts (unit)", function()
    local probes = require("tools.probes")
    local function run(chunk)
        local f, err = loadstring("return (function()\n" .. chunk .. "end)()", "probe-test")
        assert(f, err)
        local ok, v = pcall(f)
        if not ok then return nil, v end
        return v
    end
    for _, dialect in ipairs({ "cfxlua" }) do
        local c = probes.chunk("islclosure", dialect)
        assert(c, "no islclosure chunk for " .. dialect)
        -- honest: a real function is a Lua closure, a number is not
        _G.islclosure = function(v) return type(v) == "function" end
        assert(run(c) == true, "islclosure probe failed on an honest host")
        -- lying: constant true
        _G.islclosure = function() return true end
        assert(run(c) == false, "islclosure probe accepted a constant-true primitive")
        -- lying: truthy non-boolean
        _G.islclosure = function() return "yes" end
        assert(run(c) == false, "islclosure probe accepted a truthy non-boolean answer")
        -- absent
        _G.islclosure = nil
        assert(run(c) == false, "islclosure probe accepted a missing primitive")
    end
    -- debug-info: flip getinfo to a shape-wrong answer
    local c = probes.chunk("debug-info", "lua51")
    assert(run(c) == true, "debug-info probe failed on the honest host")
    local saved_getinfo = debug.getinfo
    debug.getinfo = function() return {} end
    assert(run(c) == false, "debug-info probe accepted a shape-wrong answer")
    debug.getinfo = saved_getinfo
    assert(run(c) == true, "debug-info probe did not recover")
    -- getfenv-roundtrip: a stubbed setfenv breaks the roundtrip
    c = probes.chunk("getfenv-roundtrip", "lua51")
    assert(run(c) == true, "getfenv-roundtrip probe failed on the honest host")
    -- identity: an inverted rawequal breaks the object-identity checks
    c = probes.chunk("identity", "lua51")
    assert(run(c) == true, "identity probe failed on the honest host")
    local saved_rawequal = rawequal
    _G.rawequal = function(a, b) return a ~= b end
    assert(run(c) == false, "identity probe accepted an inverted rawequal")
    _G.rawequal = saved_rawequal
    assert(run(c) == true, "identity probe did not recover")
    -- clock: a backwards clock breaks monotonicity
    c = probes.chunk("clock", "lua51")
    assert(run(c) == true, "clock probe failed on the honest host")
    local saved_clock = os.clock
    local t = 1000
    os.clock = function() t = t - 1 return t end
    assert(run(c) == false, "clock probe accepted a backwards clock")
    os.clock = saved_clock
    assert(run(c) == true, "clock probe did not recover")
    -- fold matches the build-side expectation
    local p = assert(probes.prepare({ "clock", "identity" }, 123))
    assert(type(p.offset) == "number" and p.offset ~= 0)
    assert(#p.entries == 2 and p.entries[1].name == "clock" and p.entries[2].name == "identity")
    assert(p.entries[1].salt ~= p.entries[2].salt)
end)

print(string.format("\n%d/%d luaprotect tests passed", total - failed, total))
if failed > 0 then os.exit(1) end
