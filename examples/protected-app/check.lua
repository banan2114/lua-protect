-- Self-check for the protected-app demo.
--
--   luajit check.lua
--
-- Needs nothing but a Lua interpreter (LuaJIT 2.1+, Lua 5.1+): the artifacts in
-- dist/ are plain files, the toolkit is not required. Every line is either
-- "ok" or "FAIL"; the exit code is non-zero if anything failed.

if type(bit) ~= "table" then
    io.stderr:write("this demo needs LuaJIT 2.1+ (the 'bit' module is missing)\n")
    os.exit(2)
end

local unpack = unpack or table.unpack
local load_chunk = loadstring or load
local real_pcall = pcall

local HERE = (arg and arg[0] or "check.lua"):match("^(.*)[/\\][^/\\]*$") or "."
local DIST = HERE .. "/dist"

local ARTIFACTS = {
    { file = "app.fast.lua", vm = false, guarded = false, note = "source mode" },
    { file = "app.balanced.lua", vm = true, guarded = false, note = "VM, lazy strings" },
    { file = "app.max.lua", vm = true, guarded = true, note = "VM, inline strings, anti-debug" },
    { file = "app.source.lua", vm = false, guarded = false, note = "forced source mode" },
}

-- Secrets that live inside app.lua and must not survive into a protected file.
local SECRETS = {
    "ALPHA-2026", "BETA-2026", "cloud-sync", "team-seats", "priority-support",
    "unknown key", "lua-protect demo app",
}

local CASES = {
    { key = "ALPHA-2026", label = "valid alpha key" },
    { key = " beta-2026 ", label = "valid beta key with spaces" },
    { key = "nope", label = "rejected key" },
    { key = "--selftest", label = "selftest" },
    { key = nil, label = "default key" },
}

local total, failed = 0, 0

local function check(name, ok, detail)
    total = total + 1
    if ok then
        print(string.format("ok   - %s", name))
    else
        failed = failed + 1
        print(string.format("FAIL - %s%s", name, type(detail) == "string" and (": " .. detail) or ""))
    end
end

local function readfile(path)
    local handle = io.open(path, "rb")
    if not handle then return nil end
    local data = handle:read("*a")
    handle:close()
    return data
end

-- Run an artifact in this process, capture print() output and the return value.
local function run_source(source, name, key)
    local chunk, load_err = load_chunk(source, "@" .. name)
    if not chunk then return nil, "load error: " .. tostring(load_err) end

    local lines = {}
    local saved_print, saved_arg = _G.print, _G.arg
    _G.print = function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[#parts + 1] = tostring((select(i, ...))) end
        lines[#lines + 1] = table.concat(parts, "\t")
    end
    _G.arg = key and { [0] = name, key } or { [0] = name }

    local started = os.clock()
    local ok, ret = real_pcall(chunk)
    local elapsed = os.clock() - started

    _G.print, _G.arg = saved_print, saved_arg
    if not ok then return nil, tostring(ret), elapsed end
    return { text = table.concat(lines, "\n"), ret = ret }, nil, elapsed
end

local function run_file(path, key)
    local source = readfile(path)
    if not source then return nil, "cannot read " .. path end
    return run_source(source, path, key)
end

-- Longest base32 run in the artifact: that is the encrypted payload. The case
-- of a base32 character carries no information (the builder lowers a letter
-- into every run so an upper-case signature cannot match), so the search is
-- case-insensitive, and the separator the encoder drops between symbols is part
-- of the run.
local function find_payload(source)
    local best_at, best_len = nil, 0
    local start = 1
    while true do
        local s = source:find("%a", start)
        if not s then break end
        local e = s
        while e + 1 <= #source and source:sub(e + 1, e + 1):match("[A-Za-z2-9%-_.~%+/]") do e = e + 1 end
        if e - s + 1 > best_len then best_at, best_len = s, e - s + 1 end
        start = e + 1
    end
    if best_len < 64 then return nil end
    return best_at, best_len
end

local function tamper(source)
    local at, len = find_payload(source)
    if not at then return nil, "no payload found" end
    local index = at + math.floor(len / 2)
    local original = source:sub(index, index)
    -- A different *symbol*, not just a different character: `a` and `A` decode
    -- to the same value now, so swapping the case would not tamper with
    -- anything.
    local replacement = original:lower() == "a" and "B" or "A"
    return source:sub(1, index - 1) .. replacement .. source:sub(index + 1)
end

print("lua-protect demo self-check")
print(string.format("interpreter: %s (%s)", _VERSION, type(jit) == "table" and jit.version or "no JIT"))
print(string.rep("-", 68))

-- 1. Reference behaviour -----------------------------------------------------
local baseline = {}
do
    local ok = true
    for _, case in ipairs(CASES) do
        local result, err = run_file(DIST .. "/app.plain.lua", case.key)
        if not result then ok = false; print("     " .. case.label .. ": " .. tostring(err)) end
        baseline[case.label] = result
    end
    check("app.plain.lua runs and is the reference", ok and baseline["valid alpha key"].text:find("tier    : alpha", 1, true) ~= nil)
end

-- 2. Behaviour parity --------------------------------------------------------
for _, artifact in ipairs(ARTIFACTS) do
    local path = DIST .. "/" .. artifact.file
    local problems = {}
    for _, case in ipairs(CASES) do
        local result, err = run_file(path, case.key)
        local expected = baseline[case.label]
        if not result then
            problems[#problems + 1] = case.label .. ": " .. tostring(err)
        elseif result.text ~= expected.text or result.ret ~= expected.ret then
            problems[#problems + 1] = case.label .. ": output differs from the unprotected build"
        end
    end
    check(string.format("%s behaves exactly like app.lua (%d cases, %s)",
        artifact.file, #CASES, artifact.note), #problems == 0, table.concat(problems, "; "))
end

-- 3. Secret literals ---------------------------------------------------------
for _, artifact in ipairs(ARTIFACTS) do
    local source = readfile(DIST .. "/" .. artifact.file) or ""
    local leaked = {}
    for _, secret in ipairs(SECRETS) do
        if source:find(secret, 1, true) then leaked[#leaked + 1] = secret end
    end
    check(string.format("%s keeps its string literals encrypted", artifact.file), #leaked == 0, table.concat(leaked, ", "))
end

-- 4. Readable source ---------------------------------------------------------
for _, artifact in ipairs(ARTIFACTS) do
    local source = readfile(DIST .. "/" .. artifact.file) or ""
    local leaked = {}
    for _, name in ipairs({ "checksum", "normalize", "activate", "FEATURES", "LICENSE", "selftest" }) do
        if source:find(name, 1, true) then leaked[#leaked + 1] = name end
    end
    check(string.format("%s exposes no original identifiers", artifact.file), #leaked == 0, table.concat(leaked, ", "))
end

-- 5. Tamper detection --------------------------------------------------------
-- Only VM builds ship a checksummed payload; source-mode builds are obfuscation
-- without integrity (a modified string table still runs, by design).
for _, artifact in ipairs(ARTIFACTS) do
    if artifact.vm then
        local source = readfile(DIST .. "/" .. artifact.file)
        local damaged, why = tamper(source or "")
        if not damaged then
            check(string.format("%s rejects a modified payload", artifact.file), false, why)
        else
            local result, err = run_source(damaged, "tampered-" .. artifact.file, "ALPHA-2026")
            local expected = baseline["valid alpha key"]
            local detected = not result
            local silent_wrong = result and (result.text ~= expected.text or result.ret ~= expected.ret)
            check(string.format("%s rejects a modified payload", artifact.file),
                detected and not silent_wrong, result and "modified payload still ran" or tostring(err))
            if detected then print("     reason: " .. tostring(err):gsub("\n.*", "")) end
        end
    else
        print(string.format("--   - %s has no integrity checksum (source mode, expected)", artifact.file))
    end
end

-- 6. Anti-debug: guarded builds must refuse to start under instrumentation ----
for _, artifact in ipairs(ARTIFACTS) do
    if artifact.guarded then
        local source = readfile(DIST .. "/" .. artifact.file)

        debug.sethook(function() end, "", 1000)
        local hooked, hook_err = run_source(source, "hooked", "ALPHA-2026")
        debug.sethook()
        check(string.format("%s refuses to run with a debug hook installed", artifact.file),
            hooked == nil and tostring(hook_err):find("instrumentation detected", 1, true) ~= nil,
            hooked and "ran anyway" or tostring(hook_err))

        _G.pcall = function(...) return real_pcall(...) end
        local wrapped, wrap_err = run_source(source, "wrapped", "ALPHA-2026")
        _G.pcall = real_pcall
        -- The loader spots the wrapper before it decodes anything, so the
        -- refusal usually reads "damaged payload"; the runtime guard says
        -- "instrumentation detected" when the loop gets that far.
        local wrap_message = tostring(wrap_err)
        check(string.format("%s refuses to run with a wrapped pcall", artifact.file),
            wrapped == nil and (wrap_message:find("damaged payload", 1, true) ~= nil or
                wrap_message:find("instrumentation detected", 1, true) ~= nil),
            wrapped and "ran anyway" or wrap_message)

        local real_char = string.char
        _G.string.char = function(...) return real_char(...) end
        local char_wrapped, char_err = run_source(source, "charwrapped", "ALPHA-2026")
        _G.string.char = real_char
        check(string.format("%s refuses to run with a wrapped string.char", artifact.file),
            char_wrapped == nil and tostring(char_err):find("instrumentation detected", 1, true) ~= nil,
            char_wrapped and "ran anyway" or tostring(char_err))

        local plain = readfile(DIST .. "/app.plain.lua")
        debug.sethook(function() end, "", 1000)
        local reference, reference_err = run_source(plain, "plain-hooked", "ALPHA-2026")
        debug.sethook()
        check("app.plain.lua (unprotected) runs fine under the same hook",
            reference ~= nil, tostring(reference_err))
    end
end

-- 7. Size and start-up cost --------------------------------------------------
print(string.rep("-", 68))
local reference_size = #(readfile(DIST .. "/app.plain.lua") or "")
print(string.format("%-20s %10s %10s %10s", "file", "bytes", "x plain", "start ms"))
print(string.format("%-20s %10d %10s %10s", "app.plain.lua", reference_size, "1.0", "-"))
for _, artifact in ipairs(ARTIFACTS) do
    local path = DIST .. "/" .. artifact.file
    local _, _, elapsed = run_file(path, "ALPHA-2026")
    local size = #(readfile(path) or "")
    print(string.format("%-20s %10d %10.1f %10.1f", artifact.file, size, size / reference_size, (elapsed or 0) * 1000))
end

print(string.rep("-", 68))
print(string.format("%d/%d checks passed", total - failed, total))
if failed > 0 then os.exit(1) end
