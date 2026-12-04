#!/usr/bin/env luajit
-- Behaviour snapshot for the release builder.
--
-- Records everything a refactor of tools/luaprotect.lua must not change:
--
--   * the exact error message for every option, in every bad-value shape
--     (wrong type, out of range, half a pair, a flag without its prerequisite);
--   * which message wins when several options are invalid at once (validation
--     order is user-visible -- the first complaint names one option);
--   * a byte hash of the artifact for ~40 option combinations over three
--     scripts, which is what catches "the build still works but changed";
--   * the resolved table of every preset.
--
-- Run it before and after a change and diff the two outputs:
--
--   luajit tools/snapshot.lua > /tmp/before.txt
--   ...edit...
--   luajit tools/snapshot.lua > /tmp/after.txt && diff /tmp/before.txt /tmp/after.txt
--
-- Both files differ only if behaviour differs. Two known sources of noise are
-- pinned here: builds are seed-fixed, and the VM's "invalid value (table) at
-- index N" message (N follows LuaJIT's per-process hash order) is normalised.

package.path = "./?.lua;" .. package.path

local protect = require("tools.luaprotect")

local out = {}
local function say(...)
    local parts = {}
    for i = 1, select("#", ...) do parts[#parts + 1] = tostring((select(i, ...))) end
    out[#out + 1] = table.concat(parts, "\t")
end

-- Strip the source position: a refactor moves lines, and the wording is the
-- contract, not the line number.
local function clean(err)
    local text = tostring(err)
    text = text:gsub("^.-luaprotect%.lua:%d+: ", "")
    text = text:gsub("at index %d+ in table", "at index N in table")
    return text
end

local function attempt(label, options, source)
    local ok, result = pcall(protect.protect, source or "return 1", options)
    if ok then
        say("OK  ", label, "mode=" .. tostring(result and result.mode))
    else
        say("ERR ", label, clean(result))
    end
end

-- 1. Every option, every shape of bad value ---------------------------------
local VALUE_KEYS = {
    "vm", "vm_fns", "string_mode", "line_numbers", "dispatch", "dirt", "self_hash",
    "proto_chain", "payload_frames", "payload_frame_bytes", "layers", "junk_protos",
    "junk_count", "live_decoys", "vm_strings", "string_cache", "code_cache",
    "mangle_numbers", "shuffle_blocks", "encrypt_strings", "rename_locals",
    "superops", "hide_runtime", "string_cipher", "string_literal", "ai_decoys",
    "ai_plain", "ai_mark", "obfuscate_loader", "debug_symbols", "anti_debug",
    "anti_emulator", "anti_tamper", "split_strings", "opaque_predicates", "cff",
    "proxify", "flow", "strings", "seed", "max_steps", "dynamic_compiler",
    "bind_probe", "bind_expect", "bind_auto", "bind_roots", "bind_tolerate",
    "native_lib", "native_secret", "native_embed", "native_guard", "native_loader",
    "native_strings", "native", "native_key", "anti_reader", "native_runtime",
    "native_payload", "native_inc", "native_payload_inc", "native_num",
    "native_num_inc", "native_secret_header", "native_names", "native_names_header",
    "native_marks", "native_marks_header", "native_junk", "native_junk_header",
    "native_cff", "native_cff_header", "native_constants", "native_sealed",
    "native_sealed_header", "native_cc", "native_secret_file", "entropy_keys",
    "license", "license_tag", "activate_url", "activate_grace", "activate_cache",
    "activate_offline", "activate_transport", "activate_bind", "activate_inc",
    "name", "source_name", "validate", "stego", "cover", "allow_fallback", "mark_key",
}
local BAD_VALUES = {
    { "false", false }, { "true", true }, { "zero", 0 }, { "neg", -1 },
    { "huge", 99999999 }, { "float", 1.5 }, { "str", "zzz" }, { "empty", "" },
    { "table", {} }, { "func", function() end },
}
for _, key in ipairs(VALUE_KEYS) do
    for _, bad in ipairs(BAD_VALUES) do
        attempt(key .. "=" .. bad[1], { [key] = bad[2] })
    end
end

-- 2. Cross-option rules, and which one wins when two are wrong --------------
local CROSS = {
    { "vm_fns_without_split", { vm = "auto", vm_fns = { "a" } } },
    { "payload_needs_loader", { native_lib = "x.so", native_payload = true } },
    { "loader_without_lib", { native_loader = true } },
    { "runtime_without_lib", { native_runtime = true } },
    { "names_needs_cc", { native_lib = "x.so", native_names = true, native_embed = true } },
    { "marks_needs_cc", { native_lib = "x.so", native_marks = true } },
    { "cff_needs_cc", { native_lib = "x.so", native_cff = true } },
    { "junk_needs_cc", { native_lib = "x.so", native_junk = true } },
    { "constants_needs_cc", { native_lib = "x.so", native_constants = true } },
    { "sealed_needs_cc", { native_lib = "x.so", native_sealed = true } },
    { "license_without_lib", { license = "tok" } },
    { "license_source_mode", { license = "tok", native_lib = "x.so", vm = "off" } },
    { "dirt_source_mode", { dirt = "light", vm = "off" } },
    { "decoys_source_mode", { live_decoys = true, vm = "off" } },
    { "decoys_without_junk", { live_decoys = true, junk_protos = 0 } },
    { "half_probe", { bind_probe = "x" } },
    { "derived_and_explicit", { bind_auto = true, bind_probe = "x", bind_expect = "y" } },
    { "tolerate_alone", { bind_tolerate = 2 } },
    { "selective_native", { vm = "selective", native_lib = "x.so" } },
    { "except_license", { vm = "except", license = "t" } },
    { "hide_max_steps", { native_lib = "x.so", native_num = "hide", native_cc = "cc", max_steps = 10 } },
    { "hide_guard", { native_lib = "x.so", native_num = "hide", native_cc = "cc", native_guard = true } },
    { "hide_self_hash", { native_lib = "x.so", native_num = "hide", native_cc = "cc", self_hash = 5 } },
    { "cc_alone", { native_cc = "cc" } },
    { "names_with_embed", { native_lib = "x.so", native_names = true, native_embed = true, native_cc = "cc" } },
    { "auto_secret_without_cc", { native_secret = "auto", native_lib = "x.so" } },
    { "url_with_space", { activate_url = "http://x/a b" } },
    { "misspelt_key", { proto_chian = true } },
    { "unknown_preset", { preset = "turbo" } },
    { "vm_fns_bad_name", { vm = "selective", vm_fns = { "1bad" } } },
    { "source_does_not_parse", { seed = 1 }, "return (((" },
    { "bind_roots_bad", { bind_roots = { "1bad" } } },
    { "anti_emu_bad", { anti_emulator = "nope" } },
    { "anti_emu_number", { anti_emulator = 5 } },
    -- Several wrong at once: the one validated first must answer.
    { "order_bool", { native_guard = 1, native_loader = 1 } },
    { "order_bool_range", { native_embed = 1, layers = 99 } },
    { "order_path_path", { native_inc = 5, native_cc = 5 } },
    { "order_num_inc", { native_num = 5, native_num_inc = 5 } },
    { "order_range_range", { payload_frames = 0, layers = 0 } },
    { "order_three", { proto_chain = 1, native_inc = 5, layers = 99 } },
    { "order_activation", { activate_url = "http://x", activate_cache = 5,
                            activate_grace = -1, activate_offline = -1, activate_bind = "zz" } },
    { "order_activation_no_url", { activate_grace = -1, activate_offline = -1, activate_bind = "zz" } },
}
for _, case in ipairs(CROSS) do
    attempt(case[1], case[2], case[3])
end

-- 3. Deterministic builds: the seed pins every random draw ------------------
local APPS = {
    simple = "local x = 6\nprint('rock', x * 7)\n",
    funcs  = "local function hot(n) local s = 0 for i = 1, n do s = s + i end return s end\n" ..
             "local function lic(k) return k == 'A' end\n" ..
             "print(hot(10), lic('A'))\n",
    strs   = "local t = { 'alpha', 'beta', 'gamma' }\nprint(table.concat(t, '-'))\n",
}
local BUILDS = {
    { "fast",            { preset = "fast", seed = 11 } },
    { "balanced",        { preset = "balanced", seed = 12 } },
    { "max",             { preset = "max", seed = 13 } },
    { "vm-off",          { preset = "fast", seed = 14, vm = "off" } },
    { "vm-on",           { preset = "balanced", seed = 15, vm = "on" } },
    { "no-junk",         { preset = "balanced", seed = 16, junk_count = 0 } },
    { "strings-lazy",    { preset = "balanced", seed = 17, string_mode = "lazy" } },
    { "strings-inline",  { preset = "balanced", seed = 18, string_mode = "inline" } },
    { "strings-cache",   { preset = "balanced", seed = 19, string_mode = "cache" } },
    { "no-rename",       { preset = "balanced", seed = 20, rename_locals = false } },
    { "no-mangle",       { preset = "balanced", seed = 21, mangle_numbers = false } },
    { "no-shuffle",      { preset = "balanced", seed = 22, shuffle_blocks = false } },
    { "dirt-light",      { preset = "balanced", seed = 23, dirt = "light" } },
    { "dirt-heavy",      { preset = "max",      seed = 24, dirt = "heavy" } },
    { "frames-1",        { preset = "balanced", seed = 25, payload_frames = 1 } },
    { "frames-4",        { preset = "balanced", seed = 26, payload_frames = 4 } },
    { "frame-bytes",     { preset = "balanced", seed = 27, payload_frame_bytes = 1024 } },
    { "layers-3",        { preset = "balanced", seed = 28, layers = 3 } },
    { "junk-protos-8",   { preset = "balanced", seed = 29, junk_protos = 8 } },
    { "proto-chain",     { preset = "balanced", seed = 30, proto_chain = true } },
    { "selective",       { preset = "balanced", seed = 31, vm = "selective", vm_fns = { "lic" } } },
    { "except",          { preset = "balanced", seed = 32, vm = "except" } },
    { "line-none",       { preset = "balanced", seed = 33, line_numbers = "none" } },
    { "dispatch-chain",  { preset = "balanced", seed = 34, dispatch = "chain" } },
    { "cff",             { preset = "balanced", seed = 35, cff = true } },
    { "proxify",         { preset = "balanced", seed = 36, proxify = true } },
    { "split-strings",   { preset = "balanced", seed = 37, split_strings = true } },
    { "opaque",          { preset = "balanced", seed = 38, opaque_predicates = true } },
    { "anti-tamper",     { preset = "balanced", seed = 39, anti_tamper = true } },
    { "self-hash",       { preset = "balanced", seed = 40, self_hash = 32 } },
    { "max-steps",       { preset = "balanced", seed = 41, max_steps = 100000 } },
    { "no-superops",     { preset = "balanced", seed = 42, superops = false } },
    { "no-dyncompiler",  { preset = "balanced", seed = 43, dynamic_compiler = false } },
    { "plain-loader",    { preset = "balanced", seed = 44, obfuscate_loader = false } },
    { "hide-runtime",    { preset = "balanced", seed = 45, hide_runtime = true } },
    { "stego",           { preset = "balanced", seed = 46, stego = "shape" } },
    { "ai-decoys",       { preset = "balanced", seed = 48, ai_decoys = 2 } },
    { "vm-strings-const",{ preset = "balanced", seed = 49, vm_strings = "const" } },
    { "code-cache-0",    { preset = "balanced", seed = 50, code_cache = 0 } },
    { "string-cache-0",  { preset = "balanced", seed = 51, string_cache = 0 } },
}

local app_names = {}
for name in pairs(APPS) do app_names[#app_names + 1] = name end
table.sort(app_names)
for _, app_name in ipairs(app_names) do
    for _, build in ipairs(BUILDS) do
        local ok, result, info = pcall(protect.protect, APPS[app_name], build[2])
        if ok and type(result) == "string" then
            -- FNV-1a over the artifact: proves the bytes did not move.
            local hash = 2166136261
            for index = 1, #result do
                hash = hash ~ result:byte(index)
                hash = (hash * 16777619) % 4294967296
            end
            say("BUILD", app_name, build[1], #result, string.format("%08x", hash),
                tostring(info and info.mode), tostring(info and info.strings))
        else
            say("BUILDFAIL", app_name, build[1], clean(result))
        end
    end
end

-- 4. What the presets resolve to -------------------------------------------
for _, preset in ipairs({ "fast", "balanced", "max" }) do
    local table_ = protect.preset(preset)
    local keys = {}
    for key in pairs(table_) do keys[#keys + 1] = key end
    table.sort(keys)
    local values = {}
    for _, key in ipairs(keys) do values[#values + 1] = key .. "=" .. tostring(table_[key]) end
    say("PRESET", preset, table.concat(values, " "))
end

print(table.concat(out, "\n"))
