-- lua-protect release builder: protect(source, options) -> output, info.
-- API:  local protect = require("tools.luaprotect"); protect.protect(source, options)
-- CLI:  luajit tools/luaprotect.lua in.lua -o out.lua --preset balanced
do
    local info = debug and debug.getinfo and debug.getinfo(1, "S")
    local source = info and info.source or ""
    if source:sub(1, 1) == "@" then
        local dir = source:sub(2):match("^(.*)[/\\][^/\\]*$")
        -- `tools/x.lua` -> ".", `../tools/x.lua` -> "..", bare `x.lua` -> ".."
        local root = dir and (dir:match("^(.*)[/\\][^/\\]*$") or ".") or ".."
        if root == "" then root = "." end
        local prefix = root .. "/?.lua;" .. root .. "/?/init.lua;"
        if not package.path:find(prefix, 1, true) then
            package.path = prefix .. package.path
        end
    end
end

local M = {}

local obfuscator = require("tools.luaobfuscator")
local lexer = require("tools.lexer")
local dialect_detect = require("tools.dialect")

M._VERSION = "1.1.0"

-- Presets are starting points; explicit options always win.
--   fast     - source level only, cached strings: fastest runtime
--   balanced - VM when possible, lazy string decoding (recommended)
--   max      - VM + inline string decoding: slowest hot loops, no cache
local PRESETS = {
    fast = {
        vm = "off",
        junk_count = 0,
        string_mode = "cache",
        mangle_numbers = false,
    },
    balanced = {
        vm = "auto",
        junk_count = 8,
        string_mode = "lazy",
        mangle_numbers = true,
        hide_runtime = true,
        obfuscate_loader = true,
        -- Balanced pins the scattered-key tree (phase 1d, audit ruling): a
        -- forced family draws nothing from the build RNG, so balanced
        -- artifacts stay byte-identical to the pre-1d builder. max takes
        -- the seed's pick ("auto"); an explicit --dispatch always wins.
        dispatch = "tree",
    },
    max = {
        vm = "auto",
        junk_count = 24,
        -- Production builds take the per-build dispatcher family (phase 1d):
        -- the seed picks between the scattered-key tree, the threaded
        -- handler table and the flat chain; an explicit --dispatch always
        -- wins over the preset. max keeps "auto" (protection first); its
        -- per-family medians are the recorded baseline and the flat 15%
        -- criterion does not apply. balanced pins "tree" above.
        dispatch = "auto",
        string_mode = "inline",
        string_cache = 0,
        mangle_numbers = true,
        debug_symbols = false,
        shuffle_blocks = true,
        hide_runtime = true,
        anti_debug = true,
        self_hash = 131072,
        code_cache = 16,
        -- Phase 3a: the max tier binds each prototype's records to that
        -- prototype's own constants (factory mix), which only works while the
        -- records of one prototype decode independently of the others. The chain
        -- forces ascending-id decode and is refused with the secure tier below.
        proto_chain = false,
        obfuscate_loader = true,
    },
}

function M.preset(name)
    local preset = PRESETS[name]
    if not preset then
        error(string.format("unknown preset %q (expected fast, balanced or max)", tostring(name)), 2)
    end
    local copy = {}
    for key, value in pairs(preset) do copy[key] = value end
    return copy
end

local VERSIONS = { auto = true, on = true, off = true }

-- Every option the builder reads. A misspelt key used to be copied into the
-- table and then ignored, so `{ proto_chian = true }` produced a build that
-- looked configured and was not: the same silent no-op class as a check that
-- disables itself.
local OPTION_KEYS = {}
for _, key in ipairs({
    "vm", "dialect", "vm_fns", "string_mode", "line_numbers", "dispatch", "dirt", "self_hash",
    "proto_chain", "payload_frames", "payload_frame_bytes", "layers", "payload_stages", "junk_protos", "junk_count", "live_decoys",
    "vm_strings", "string_cache", "code_cache", "mangle_numbers", "shuffle_blocks",
    "encrypt_strings", "rename_locals", "superops", "hide_runtime", "string_cipher",
    "string_literal", "ai_decoys", "ai_plain", "ai_mark", "provenance", "ai_game", "ai_flood", "ai_vm", "honeypot",
    "pdb", "pdb_footer", "entry",
    "obfuscate_loader", "debug_symbols", "anti_debug", "anti_emulator", "anti_tamper", "split_strings", "opaque_predicates", "cff", "proxify", "bind_strings", "bind_digest", "stateful_decode",
    "seed", "max_steps", "dynamic_compiler", "bind_probe", "bind_expect",
    "precheck",
    "tamper_probes",
    "deser_vm",
    "inline", "unroll", "mba",
    "bind_auto", "bind_roots", "bind_tolerate", "native_lib", "native_lib32", "native_secret",
    "native_embed", "native_embed_sign", "native_guard", "native_loader", "native_strings", "native", "native_key",
    "anti_reader",
    "native_runtime", "native_payload", "native_inc", "native_payload_inc", "native_num", "native_num_inc",
    "native_secret_header", "native_names", "native_names_header", "native_names_from",
    "native_marks", "native_marks_header", "native_junk", "native_junk_header",
    "native_literals", "native_literals_inc",
    "native_cff", "native_cff_header", "native_constants", "native_sealed", "native_sealed_header",
    "native_cc", "native_secret_file", "entropy_keys", "native_bundle",
    "native_mut", "native_mut_header",
    "native_vm", "native_vm_inc",
    "license",
    "license_tag", "activate_url", "activate_grace", "activate_cache", "activate_offline", "tamper_report",
    "activate_transport", "activate_bind", "activate_inc", "activate_sign_key",
    "online_payload", "online_payload_file",
    "secure_online", "trust_host_transport",
    "name", "source_name", "validate", "stego", "cover", "allow_fallback", "allow_insecure_http",
    "mark_key", "customer",
}) do
    OPTION_KEYS[key] = true
end

local SELECTIVE_NATIVE = {
    "native_lib", "native_loader", "native_runtime", "native_payload", "native_inc",
    "native_embed", "native_guard", "native_names", "native_marks", "native_junk",
    "native_cff", "native_constants", "native_sealed", "native_keys",
}
local SELECTIVE_OFF = {
    "license", "license_tag", "activate_url", "activate_inc", "activate_grace",
    "activate_cache", "activate_offline", "activate_transport", "activate_bind",
    "bind_probe", "bind_auto", "bind_roots", "stego", "cover",
}
-- Source-level rewrites: they transform Lua text, and a VM build compiles the
-- program itself instead of shipping that text. See the check in resolve_options.
local SOURCE_ONLY = { "cff", "opaque_predicates", "proxify", "split_strings" }

-- One-key predicates for the checks that repeat verbatim more than a dozen
-- times each. They take a single option, not a list, on purpose: validation
-- order is user-visible (the first complaint names one option), so each call
-- stays exactly where its hand-written block used to be. The message text is
-- the contract -- tests and docs quote it -- so it is passed in whole.
local function require_boolean(option, value)
    if value ~= nil and type(value) ~= "boolean" then
        error(option .. " must be a boolean", 2)
    end
end

-- Ranges are inclusive and integers are checked without the libc round trip:
-- 1.5 must fail as "between", not pass as "not an integer".
local function require_integer(option, value, low, high)
    if value ~= nil and not (type(value) == "number" and value % 1 == 0
        and value >= low and value <= high) then
        error(string.format("%s must be an integer between %d and %d", option, low, high), 2)
    end
end

-- nil and false both mean "unset" (the name chain below falls through on
-- either); anything else that is not a string is a mistake worth naming.
local function require_string(option, value)
    if value ~= nil and value ~= false and type(value) ~= "string" then
        error(option .. " must be a string", 2)
    end
end

-- Why --bind-digest cannot be applied to this build, or nil when it can.
--
-- One predicate, two call sites: an explicit flag is refused with the returned
-- message, and the max preset's default turns on only when nothing blocks it.
-- Sharing the list is the whole point. The default must never be able to turn
-- a build that resolved cleanly into an error, so it asks the same function the
-- refusal asks; restating the conditions in two places is how the two drift
-- apart, and a drifted default is a build that stops building.
--
---@param resolved table
---@return string|nil
local function bind_digest_blocker(resolved)
    if resolved.dialect ~= "lua51" then
        -- The dialect detector has already run by the time this is asked, so
        -- "auto" never reaches this line.
        return "bind_digest supports --dialect lua51 only (the reference "
            .. "Lua 5.1/LuaJIT host); got '" .. tostring(resolved.dialect) .. "'"
    end
    if resolved.hide_runtime == false then
        return "bind_digest needs the hidden runtime (drop --no-hide-runtime)"
    end
    if resolved.vm == "off" then
        return "bind_digest needs VM mode: the digest poisons the VM's frame path"
    end
    if resolved.vm == "selective" or resolved.vm == "except" then
        return "bind_digest cannot use --vm " .. resolved.vm
            .. ": the source-mode parts would not ride the frames the digest poisons"
    end
    if resolved.native_loader then
        return "bind_digest cannot use native_loader: the digest hook rides "
            .. "the Lua fetch path, not the module"
    end
    if resolved.native_runtime then
        return "bind_digest cannot use native_runtime: the digest hook rides "
            .. "the Lua fetch path, not the module"
    end
    if resolved.native_payload then
        return "bind_digest cannot use native_payload: the frames do not ride "
            .. "the Lua frame provider the digest poisons"
    end
    if resolved.online_payload then
        return "bind_digest cannot use online_payload: the frames do not ride "
            .. "the Lua frame provider the digest poisons"
    end
    if resolved.secure_online then
        return "bind_digest cannot use secure_online: the frames do not ride "
            .. "the Lua frame provider the digest poisons"
    end
    if resolved.pure_online then
        return "bind_digest cannot use pure_online: the frames do not ride "
            .. "the Lua frame provider the digest poisons"
    end
    if (tonumber(resolved.payload_stages) or 1) > 1 then
        return "bind_digest cannot use payload_stages > 1: the staged provider "
            .. "rebuilds the frame table at run time"
    end
    return nil
end

-- The package endpoint: /activate's sibling, /payload, on the same origin.
-- The activation URL is a literal in the artifact, so the swap happens here,
-- where a URL it cannot apply to is a build error rather than a start that
-- fetches the wrong path (a query, a fragment or a trailing slash are all
-- refused by the caller's validation).
local function secure_payload_url(url)
    if type(url) ~= "string" or url == "" then return nil end
    if url:find("[?#]") or url:sub(-1) == "/" then return nil end
    -- One substitution, anchored on the slash: a bare "[^/]*$" also matches the
    -- empty string at the end and would leave "/payloadpayload" behind.
    local swapped = url:gsub("(/)[^/]*$", "%1payload")
    if swapped == url or not swapped:find("/payload$") then return nil end
    return swapped
end

local function resolve_options(options, source)
    options = options or {}
    local resolved = M.preset(options.preset or "balanced")
    -- The name travels with the resolved table: the defaults for max depend on
    -- "is this a max build", and a table that only carries values cannot answer.
    resolved.preset = options.preset or "balanced"
    for key, value in pairs(options) do
        if key ~= "preset" then
            if not OPTION_KEYS[key] then
                error("unknown option '" .. tostring(key) .. "'", 3)
            end
            resolved[key] = value
        end
    end
    -- Dialect: an explicit choice always wins. Unset and "auto" mean the
    -- same thing -- detect from the source (tools/dialect.lua), conserving
    -- the lua51 default whenever the evidence is not obvious. Detection runs
    -- before every dialect-gated check below, so `--preset fast` on Luau
    -- source is refused as a luau build, not silently built as 5.1 source.
    if resolved.dialect == nil or resolved.dialect == "auto" then
        local detected, reason = dialect_detect.detect(source,
            resolved.name or resolved.source_name)
        resolved.dialect = detected
        if reason then resolved.dialect_reason = reason end
    end
    -- --native-bundle: the whole native set behind one switch. Every native
    -- knob used to be opt-in on its own, so a "max" build silently shipped the
    -- shared module, the payload format and the plain export names unless the
    -- author remembered a dozen flags. Explicit options still win: the bundle
    -- only fills what was left nil. It needs --native-cc because half of the
    -- set (names, sealed, CFF, junk, marks, constants) only exists once the
    -- module is recompiled around the generated headers.
    require_boolean("native_bundle", resolved.native_bundle)
    if resolved.native_bundle then
        if resolved.native_lib == nil then
            error("native_bundle needs --native-lib: the bundle hardens the "
                .. "native module, there is nothing to harden without one", 2)
        end
        if resolved.native_cc == nil then
            error("native_bundle needs --native-cc: the module is rebuilt per "
                .. "build around generated headers (names, seal, CFF, junk, "
                .. "marks, constants, runtime, payload); pass the compiler "
                .. "command that builds it from native/ox.c", 2)
        end
        if resolved.native_embed then
            error("native_bundle does not combine with --native-embed: "
                .. "per-build export names and seals are compiled into a "
                .. "module file, and an embedded one is rebuilt around "
                .. "headers of its own; bundle the embed explicitly or drop "
                .. "--native-embed", 2)
        end
        local bundle = {
            native_loader = true, native_payload = not resolved.online_payload,
            native_runtime = true, native_guard = true,
            native_sealed = true, native_names = true,
            native_marks = true, native_junk = true, native_mut = true,
            native_literals = true, native_vm = true,
            native_constants = true, native_cff = true,
            anti_reader = true, anti_emulator = true,
        }
        for key, value in pairs(bundle) do
            if resolved[key] == nil then resolved[key] = value end
        end
        if resolved.native_secret == nil then resolved.native_secret = "auto" end
        if resolved.code_cache == nil then resolved.code_cache = 8 end
    end
    -- --customer TAG: per-buyer fingerprint. Only a hash of the label is ever
    -- embedded (the label itself stays in the builder's order book), the hash
    -- is mixed into the seed -- so every seed-driven choice in the artifact
    -- (opcode tables, handler shapes, decoys, layout) is this customer's --
    -- and carried as an eighth mark field that --mark-key signs, so a leaked
    -- copy names its buyer and a forged name does not verify. Recovery is
    -- --read-mark; diffing two customers' copies localises nothing, because
    -- the seed they were built from differs everywhere, not in one stamp.
    if resolved.customer ~= nil then
        if type(resolved.customer) ~= "string" or resolved.customer == ""
            or #resolved.customer > 128 then
            error("customer must be a non-empty string of at most 128 bytes "
                .. "(a buyer label; only its hash is embedded)", 2)
        end
        local digest = require("tools.sha256").sha256("LPCU:" .. resolved.customer)
        local hex = {}
        for i = 1, 4 do hex[i] = string.format("%02x", digest:byte(i)) end
        resolved.customer_code = table.concat(hex)
        local code = tonumber(resolved.customer_code, 16)
        resolved.seed = (((resolved.seed or 0) % 2147483648) * 48271 + code) % 2147483648
    end
    if not VERSIONS[resolved.vm or "auto"] and resolved.vm ~= "selective"
        and resolved.vm ~= "except" then
        error("vm must be 'auto', 'on', 'off', 'selective' or 'except'", 2)
    end
    if resolved.vm_fns ~= nil then
        local list = resolved.vm_fns
        if type(list) == "string" then
            local split = {}
            for name in tostring(list):gmatch("[^,%s]+") do split[#split + 1] = name end
            list = split
        end
        if type(list) ~= "table" or #list == 0 then
            error("vm_fns must be a non-empty list of function names", 2)
        end
        for _, name in ipairs(list) do
            if type(name) ~= "string" or not name:match("^[%a_][%w_%.]*$") then
                error("vm_fns holds an invalid function name: " .. tostring(name), 2)
            end
        end
        resolved.vm_fns = list
    end
    if resolved.vm_fns and resolved.vm ~= "selective" and resolved.vm ~= "except" then
        error("vm_fns needs --vm selective or --vm except (it names the functions on one side of the split)", 2)
    end
    -- Both split modes carry two halves: one VM payload and one plain chunk.
    -- Flags that move, seal or gate *the* payload cannot describe that yet, and
    -- a build that quietly ignored them would be selling something else.
    if resolved.vm == "selective" or resolved.vm == "except" then
        for _, key in ipairs(SELECTIVE_NATIVE) do
            if resolved[key] then
                error("--" .. key:gsub("_", "-") .. " is not supported with --vm " .. resolved.vm ..
                    ": it moves one VM payload into a native module, and this build has two halves", 2)
            end
        end
        for _, key in ipairs(SELECTIVE_OFF) do
            if resolved[key] then
                error("--" .. key:gsub("_", "-") .. " is not supported with --vm " .. resolved.vm ..
                    ": it gates or wraps the whole chunk, and this build splits it in two", 2)
            end
        end
    end
    -- These flags rewrite plain source, which a VM build never sees (it compiles
    -- the program directly): as silent no-ops they are the misspelt-key class.
    -- Refuse when explicit, warn when auto chose VM.
    if resolved.vm == "on" then
        for _, key in ipairs(SOURCE_ONLY) do
            if resolved[key] then
                error("--" .. key:gsub("_", "-") .. " rewrites the source, and --vm " ..
                    resolved.vm .. " never hands it that source: the flag would do nothing. " ..
                    "Use --vm auto/off, or drop the flag", 2)
            end
        end
    end
    if resolved.string_mode ~= nil and resolved.string_mode ~= "inline"
        and resolved.string_mode ~= "cache" and resolved.string_mode ~= "cached"
        and resolved.string_mode ~= "lazy" then
        error("string_mode must be 'lazy', 'inline' or 'cache'", 2)
    end
    if resolved.line_numbers ~= nil then
        local mode = resolved.line_numbers
        if mode ~= "exact" and mode ~= "proto" and mode ~= "none" then
            error("line_numbers must be 'exact', 'proto' or 'none'", 2)
        end
    end
    if resolved.dispatch ~= nil then
        if resolved.dispatch == "ret" then resolved.dispatch = "table" end -- documented alias
        local mode = resolved.dispatch
        if mode ~= "auto" and mode ~= "tree" and mode ~= "table" and mode ~= "chain" then
            error("dispatch must be 'auto', 'tree', 'table' or 'chain'" ..
                " ('ret' is accepted as an alias for 'table')", 2)
        end
    end
    if resolved.dirt ~= nil and resolved.dirt ~= "off" and resolved.dirt ~= "light"
        and resolved.dirt ~= "heavy" then
        error("dirt must be 'off', 'light' or 'heavy'", 2)
    end
    if resolved.dirt and resolved.dirt ~= "off" and resolved.vm == "off" then
        error("dirt needs VM mode: it is injected into the program, not the wrapper", 2)
    end
    if resolved.self_hash ~= nil then
        local steps = resolved.self_hash
        if type(steps) ~= "number" or steps % 1 ~= 0 or steps < 0 then
            error("self_hash must be a non-negative integer (0 disables the check)", 2)
        end
    end
    require_boolean("proto_chain", resolved.proto_chain)
    if resolved.proto_chain and (resolved.preset == "max" or resolved.secure_online or resolved.pure_online
        or (resolved.online_payload and resolved.native_lib == nil)) then
        -- Phase 3a: the secure tier keys each prototype's records with a factory
        -- mix folded from that prototype's own constants (and, in native builds,
        -- with the ox_step state machine). The successor chain seals records with
        -- a key the previous prototype derived, which would put the chain itself
        -- in the decode path -- and the secure tier promises independent decode.
        error("proto_chain cannot be used with the secure preset (--preset max): "
            .. "the secure tier decodes prototypes independently, and the chain is "
            .. "refused rather than half-working (option 'proto_chain')", 2)
    end
    require_integer("payload_frames", resolved.payload_frames, 1, 32)
    -- The budget is what bounds the plaintext the runtime holds at once:
    -- 0 turns it off (frames then come from payload_frames alone).
    require_integer("payload_frame_bytes", resolved.payload_frame_bytes, 0, 1048576)
    require_integer("layers", resolved.layers, 1, 8)
    require_integer("payload_stages", resolved.payload_stages, 1, 8)
    if resolved.dialect ~= nil and resolved.dialect ~= "auto" and resolved.dialect ~= "lua51" and resolved.dialect ~= "luau"
        and resolved.dialect ~= "lua52" and resolved.dialect ~= "lua53" and resolved.dialect ~= "cfxlua" then
        error("dialect must be 'lua51', 'lua52', 'lua53', 'luau', 'cfxlua' or 'auto'", 2)
    end
    if resolved.dialect == "luau" or resolved.dialect == "lua52" or resolved.dialect == "lua53" or resolved.dialect == "cfxlua" then
        -- A dialect host has no ffi, and the loadstring-contract paths
        -- (dynamic compiler, nested stages, sliced runtime) do not hold
        -- there: everything that needs either is rejected here instead of
        -- building an artifact that dies on load. The VM itself is pure
        -- Lua and runs on both.
        if resolved.vm == "off" then
            error("dialect '" .. resolved.dialect .. "' needs VM mode: source mode has no dialect parser", 2)
        end
        if resolved.vm == "selective" or resolved.vm == "except" then
            error("dialect '" .. resolved.dialect .. "' cannot use --vm " .. resolved.vm ..
                ": the source splitter is a Lua 5.1 lexer/parser", 2)
        end
        if resolved.bind_auto then
            error("dialect '" .. resolved.dialect .. "' cannot use bind_auto: host-root scanning " ..
                "uses the Lua 5.1 lexer (pass bind_roots explicitly instead)", 2)
        end
        for _, key in ipairs({ "native", "native_lib", "native_runtime", "native_payload",
                "native_loader", "native_embed", "native_strings",
                "dynamic_compiler", "bind_probe", "bind_expect", "bind_digest" }) do
            if resolved[key] then
                error("dialect '" .. resolved.dialect .. "' cannot use " .. key ..
                    ": unavailable on a dialect host (ffi/loadstring paths)", 2)
            end
        end
        -- online_payload is the exception: a dialect host has no native
        -- module path (native_lib is refused above), so it takes the
        -- pure-Lua path -- the lease signature is verified against the issuer
        -- public key in the artifact. The pure path needs that key -- an
        -- HMAC-only lease has no secret to check against -- which the
        -- online_payload validation below enforces; here it is only
        -- refused when neither path can run.
        if resolved.online_payload and resolved.native_lib == nil
            and resolved.activate_sign_key == nil then
            error("dialect '" .. resolved.dialect .. "' cannot use online_payload " ..
                "without activate_sign_key: the pure-Lua path verifies the lease " ..
                "signature against the issuer public key", 2)
        end
        if (tonumber(resolved.payload_stages) or 1) > 1 then
            error("dialect '" .. resolved.dialect .. "' cannot use payload_stages > 1: stages load through loadstring", 2)
        end
    end
    if resolved.precheck ~= nil then
        local list = resolved.precheck
        if type(list) == "string" then
            local names = {}
            local pos = 1
            while true do
                local s = list:find(",", pos, true)
                local part = list:sub(pos, s and s - 1 or #list)
                part = part:gsub("^%s+", ""):gsub("%s+$", "")
                names[#names + 1] = part
                if not s then break end
                pos = s + 1
            end
            for _, name in ipairs(names) do
                if not name:match("^[%a_][%w_]*$") then
                    if name == "" then
                        error("precheck must be a comma-separated list of function names " ..
                            "(no empty entries)", 2)
                    end
                    error("precheck contains an invalid function name: " .. tostring(name), 2)
                end
            end
            list = names
            resolved.precheck = list
        end
        if type(list) ~= "table" or #list == 0 then
            error("precheck must be a comma-separated list of function names", 2)
        end
        local seen = {}
        for _, name in ipairs(list) do
            if type(name) ~= "string" or not name:match("^[%a_][%w_]*$") then
                error("precheck contains an invalid function name: " .. tostring(name), 2)
            end
            if seen[name] then
                error("precheck lists '" .. name .. "' twice", 2)
            end
            seen[name] = true
        end
        -- The fold lives in the payload key, which only the VM loader
        -- derives; there is nothing to gate in source mode, and the
        -- secure tier is the tier the payload-key schedule is built for.
        if resolved.vm == "off" then
            error("precheck needs VM mode: the fold lives in the payload key", 2)
        end
        if resolved.vm == "selective" or resolved.vm == "except" then
            error("precheck cannot use --vm " .. resolved.vm ..
                ": the fold spans the whole payload", 2)
        end
        local secure = resolved.preset == "max" or resolved.secure_online
            or resolved.pure_online
        if not secure then
            error("precheck needs the secure tier: --preset max, " ..
                "--secure-online or --pure-online", 2)
        end
        if resolved.dialect ~= "lua51" then
            error("precheck supports --dialect lua51 only (the reference " ..
                "Lua 5.1 host); got '" .. tostring(resolved.dialect) .. "'", 2)
        end
        if resolved.hide_runtime == false then
            error("precheck needs the hidden runtime (drop --no-hide-runtime)", 2)
        end
    end
    if resolved.tamper_probes ~= nil then
        local list = resolved.tamper_probes
        if type(list) == "string" then
            local names = {}
            local pos = 1
            while true do
                local s = list:find(",", pos, true)
                local part = list:sub(pos, s and s - 1 or #list)
                part = part:gsub("^%s+", ""):gsub("%s+$", "")
                names[#names + 1] = part
                if not s then break end
                pos = s + 1
            end
            for _, name in ipairs(names) do
                if name == "" then
                    error("tamper-probes must be a comma-separated list of probe names " ..
                        "(no empty entries)", 2)
                end
                if not name:match("^[%a][%w-]*$") then
                    error("tamper-probes contains an invalid probe name: " .. tostring(name), 2)
                end
            end
            list = names
            resolved.tamper_probes = list
        end
        if type(list) ~= "table" or #list == 0 then
            error("tamper-probes must be a comma-separated list of probe names", 2)
        end
        -- The fold lives in the payload key, which only the VM loader
        -- derives; there is nothing to gate in source mode, and the
        -- secure tier is the tier the payload-key schedule is built for.
        if resolved.vm == "off" then
            error("tamper-probes needs VM mode: the fold lives in the payload key", 2)
        end
        if resolved.vm == "selective" or resolved.vm == "except" then
            error("tamper-probes cannot use --vm " .. resolved.vm ..
                ": the fold spans the whole payload", 2)
        end
        local secure = resolved.preset == "max" or resolved.secure_online
            or resolved.pure_online
        if not secure then
            error("tamper-probes needs the secure tier: --preset max, " ..
                "--secure-online or --pure-online", 2)
        end
        if resolved.hide_runtime == false then
            error("tamper-probes needs the hidden runtime (drop --no-hide-runtime)", 2)
        end
        local dialect = resolved.dialect or "lua51"
        local validated, why = require("tools.probes").validate(list, dialect,
            resolved.source_name or resolved.name or "input")
        if not validated then error(why, 2) end
    end

    if resolved.deser_vm then
        -- The deser machine is a loader for the packed payload; source mode
        -- has nothing to unpack and the fold-less call sites are VM-only.
        if resolved.vm == "off" then
            error("deser-vm needs VM mode: the loader VM unpacks the payload, " ..
                "source-level obfuscation has nothing to unpack", 2)
        end
        if resolved.vm == "selective" or resolved.vm == "except" then
            error("deser-vm cannot use --vm " .. resolved.vm ..
                ": the loader unpacks the whole payload", 2)
        end
        local secure = resolved.preset == "max" or resolved.secure_online
            or resolved.pure_online
        if not secure then
            error("deser-vm needs the secure tier: --preset max, " ..
                "--secure-online or --pure-online", 2)
        end
        if resolved.hide_runtime == false then
            error("deser-vm needs the hidden runtime (drop --no-hide-runtime)", 2)
        end
        -- Payload stages re-run the stage loader with a mounted blob; the
        -- deser unpack expects the frames it was given. Refuse rather than
        -- silently drop either.
        if resolved.payload_stages ~= nil and tonumber(resolved.payload_stages) ~= nil
            and tonumber(resolved.payload_stages) > 1 then
            error("deser-vm does not support --payload-stages " ..
                tostring(resolved.payload_stages) ..
                ": the loader unpacks the payload in one pass", 2)
        end
        -- The whole native family (key holder, embedded module, strings,
        -- regions, sealed text) is untested with the deser loader. Refuse
        -- loudly rather than ship a composition nobody verified.
        for key, value in pairs(resolved) do
            if type(key) == "string"
                and (key == "native" or key:match("^native_"))
                and value ~= nil and value ~= false then
                error("deser-vm does not compose with --" ..
                    key:gsub("_", "-") ..
                    " yet (the native boundary is untested with the deser " ..
                    "loader, so it refuses instead of breaking)", 2)
            end
        end
    end
    require_boolean("live_decoys", resolved.live_decoys)
    require_boolean("inline", resolved.inline)
    require_boolean("unroll", resolved.unroll)
    require_boolean("mba", resolved.mba)
    -- vm off + unroll/mba parses the whole program with the Lua 5.1
    -- compiler front end (tools.unroll / tools.mba); the token-level
    -- source passes then run on the printed result. Non-5.1 syntax is a
    -- build error, not a silent pass-through, and other dialects get no
    -- source-level path at all.
    if (resolved.inline or resolved.unroll or resolved.mba) and resolved.vm == "off"
        and (resolved.dialect or "lua51") ~= "lua51" then
        error("--inline/--unroll/--mba with --vm off supports only --dialect lua51", 2)
    end
    if resolved.live_decoys and resolved.vm == "off" then
        error("live_decoys needs VM mode: decoys are prototypes of the payload", 2)
    end
    if resolved.live_decoys and resolved.junk_protos == 0 then
        error("live_decoys needs decoys to run: junk_protos is 0", 2)
    end
    if resolved.junk_protos ~= nil then
        local count = resolved.junk_protos
        if type(count) ~= "number" or count % 1 ~= 0 or count < 0 or count > 4096 then
            error("junk_protos must be an integer between 0 and 4096 (0 disables decoys)", 2)
        end
    end
    if resolved.vm_strings ~= nil and resolved.vm_strings ~= "vm" and resolved.vm_strings ~= "const" then
        error("vm_strings must be 'vm' or 'const'", 2)
    end
    if resolved.string_cache ~= nil and not (type(resolved.string_cache) == "number"
        and resolved.string_cache % 1 == 0 and resolved.string_cache >= 0
        and resolved.string_cache <= 100000) then
        error("string_cache must be an integer between 0 and 100000 (0 keeps no decoded literal)", 2)
    end
    if resolved.code_cache ~= nil and not (type(resolved.code_cache) == "number"
        and resolved.code_cache % 1 == 0 and resolved.code_cache >= 0
        and resolved.code_cache <= 100000) then
        error("code_cache must be an integer between 0 and 100000 (0 disables eviction)", 2)
    end
    local probe, expect = resolved.bind_probe, resolved.bind_expect
    if (probe == nil) ~= (expect == nil) then
        error("bind_probe and bind_expect must be set together", 2)
    end
    if probe ~= nil then
        if type(probe) ~= "string" or probe == "" then
            error("bind_probe must be a non-empty Lua expression", 2)
        end
        if type(expect) ~= "string" then
            error("bind_expect must be a string", 2)
        end
    end
    require_boolean("bind_auto", resolved.bind_auto)
    if resolved.bind_roots ~= nil then
        local roots = resolved.bind_roots
        if type(roots) == "string" then
            local list = {}
            for name in roots:gmatch("[^,%s]+") do list[#list + 1] = name end
            resolved.bind_roots = list
            roots = list
        end
        if type(roots) ~= "table" or #roots == 0 then
            error("bind_roots must be a list of global names", 2)
        end
        for _, name in ipairs(roots) do
            if type(name) ~= "string" or not name:match("^[%a_][%w_]*$") then
                error("bind_roots contains an invalid global name: " .. tostring(name), 2)
            end
        end
    end
    if resolved.bind_tolerate ~= nil then
        local tolerate = resolved.bind_tolerate
        if type(tolerate) ~= "number" or tolerate % 1 ~= 0 or tolerate < 0 then
            error("bind_tolerate must be a non-negative integer", 2)
        end
        if not (resolved.bind_auto or resolved.bind_roots ~= nil) then
            error("bind_tolerate needs bind_auto or bind_roots", 2)
        end
    end
    if (resolved.bind_auto or resolved.bind_roots ~= nil) and resolved.bind_probe ~= nil then
        error("bind_auto/bind_roots derive the probe themselves; do not combine them with bind_probe", 2)
    end
    if resolved.anti_emulator ~= nil and resolved.anti_emulator ~= false then
        if resolved.anti_emulator ~= true and type(resolved.anti_emulator) ~= "string"
            and type(resolved.anti_emulator) ~= "table" then
            error("anti_emulator must be true, false, 'all' or a list of check ids", 2)
        end
        -- Validates the ids now, so a typo does not silently weaken the build.
        require("tools.luavm.antiemu").select(resolved.anti_emulator)
    end
    if resolved.native_lib ~= nil and (type(resolved.native_lib) ~= "string"
        or resolved.native_lib == "") then
        error("native_lib must be a module path", 2)
    end
    if resolved.native_lib32 ~= nil and (type(resolved.native_lib32) ~= "string"
        or resolved.native_lib32 == "") then
        error("native_lib32 must be a module path", 2)
    end
    if resolved.native_lib32 and not resolved.native_lib then
        error("native_lib32 needs native_lib: the pair is one x64 and one x86 " ..
            "module", 2)
    end
    if resolved.native_secret ~= nil and type(resolved.native_secret) ~= "string" then
        error("native_secret must be a path or \"auto\"", 2)
    end
    if resolved.native_secret_header ~= nil then
        if type(resolved.native_secret_header) ~= "string" or resolved.native_secret_header == "" then
            error("native_secret_header must be a path", 2)
        end
        if resolved.native_secret == nil and not resolved.native_constants
            and resolved.native_lib == nil then
            error("native_secret_header only applies with native_secret (\"auto\" or a " ..
                "path), native_constants or native_lib: nothing generates a header " ..
                "otherwise", 2)
        end
    end
    -- The key file --native-secret auto writes. It is read by key_file_for(),
    -- which this build calls with the raw option table, so nothing else would
    -- ever look at it: a number, a table or an empty string used to sail through
    -- and fail later as a plain "cannot write <junk>".
    if resolved.native_secret_file ~= nil then
        if type(resolved.native_secret_file) ~= "string" or resolved.native_secret_file == "" then
            error("native_secret_file must be a path", 2)
        end
        if resolved.native_secret ~= "auto" then
            error("native_secret_file only applies with native_secret \"auto\": nothing else " ..
                "writes a key file", 2)
        end
    end
    require_boolean("native_names", resolved.native_names)
    if resolved.native_names and resolved.native_lib == nil then
        error("native_names needs native_lib: the names are the module's exports", 2)
    end
    -- --native-names-from: pair this artifact with a module somebody else
    -- built. The header is the whole map, so nothing is drawn and nothing is
    -- rebuilt -- which is what makes a script-built DLL (build-windows.bat,
    -- build-windows.sh) usable: those draw the map with
    -- `luajit tools/native.lua names` before they compile, so the file on disk
    -- and the artifact have to agree by construction, and the checks below
    -- prove they do. --native-embed is allowed here and only here: the module
    -- is already final, so capturing it into the artifact cannot beat the
    -- rename the way a post-capture rebuild would.
    if resolved.native_names_from ~= nil then
        if type(resolved.native_names_from) ~= "string" or resolved.native_names_from == "" then
            error("native_names_from must be a path to a generated ox_names.h", 2)
        end
        if resolved.native_names_header ~= nil then
            error("native_names_from and native_names_header disagree: one reads a map " ..
                "that exists, the other names where a drawn one is written", 2)
        end
        if resolved.native_names == false then
            error("native_names_from contradicts --no-native-names: the map is the point " ..
                "of the option", 2)
        end
        resolved.native_names = true
        if resolved.native_lib == nil then
            error("native_names_from needs native_lib: the map describes one module's " ..
                "exports, and the artifact has to call that module", 2)
        end
    end
    if resolved.native_names and resolved.native_embed and not resolved.native_names_from then
        error("native_names cannot be combined with native_embed: the module is copied " ..
            "into the artifact while it is being built, before it is rebuilt with the " ..
            "new names, so the embedded copy would export the old ones " ..
            "(with --native-names-from the module is already final and embedding is fine)", 2)
    end
    require_boolean("native_marks", resolved.native_marks)
    if resolved.native_marks and resolved.native_lib == nil then
        error("native_marks needs native_lib: the marks live in the module", 2)
    end
    require_boolean("native_cff", resolved.native_cff)
    if resolved.native_cff and resolved.native_lib == nil then
        error("native_cff needs native_lib: the flattened functions live in the module", 2)
    end
    if resolved.native_cff and not resolved.native_cc then
        error("native_cff needs native_cc: the module is rebuilt with the header", 2)
    end
    if resolved.native_cff_header ~= nil then
        if type(resolved.native_cff_header) ~= "string" or resolved.native_cff_header == "" then
            error("native_cff_header must be a path", 2)
        end
        if not resolved.native_cff then
            error("native_cff_header only applies with native_cff: the state numbers " ..
                "are generated there", 2)
        end
    end
    require_boolean("native_junk", resolved.native_junk)
    if resolved.native_junk and resolved.native_lib == nil then
        error("native_junk needs native_lib: the bytes go into the module", 2)
    end
    if resolved.native_junk and not resolved.native_cc then
        error("native_junk needs native_cc: the module is rebuilt with the bytes", 2)
    end
    if resolved.native_junk_header ~= nil then
        if type(resolved.native_junk_header) ~= "string" or resolved.native_junk_header == "" then
            error("native_junk_header must be a path", 2)
        end
        if not resolved.native_junk then
            error("native_junk_header only applies with native_junk: the bytes are " ..
                "generated there", 2)
        end
    end
    if resolved.native_marks and not resolved.native_cc then
        error("native_marks needs native_cc: the module is rebuilt with the mask, " ..
            "and a module without it keeps its marks in clear text", 2)
    end
    if resolved.native_marks_header ~= nil then
        if type(resolved.native_marks_header) ~= "string" or resolved.native_marks_header == "" then
            error("native_marks_header must be a path", 2)
        end
        if not resolved.native_marks then
            error("native_marks_header only applies with native_marks: the mask is " ..
                "generated there", 2)
        end
    end
    require_boolean("native_literals", resolved.native_literals)
    if resolved.native_literals and resolved.native_lib == nil then
        error("native_literals needs native_lib: the literals are the module's own", 2)
    end
    if resolved.native_literals and not resolved.native_cc then
        error("native_literals needs native_cc: the module is rebuilt from the " ..
            "literal table, and a module built without it keeps its strings in " ..
            ".rodata", 2)
    end
    if resolved.native_literals_inc ~= nil then
        if type(resolved.native_literals_inc) ~= "string"
            or resolved.native_literals_inc == "" then
            error("native_literals_inc must be a path", 2)
        end
        if not resolved.native_literals then
            error("native_literals_inc only applies with native_literals: the table " ..
                "is generated there", 2)
        end
    end
    require_boolean("native_mut", resolved.native_mut)
    if resolved.native_mut and resolved.native_lib == nil then
        error("native_mut needs native_lib: the fold it draws lives in the module", 2)
    end
    if resolved.native_mut and not resolved.native_cc then
        error("native_mut needs native_cc: the module is rebuilt with the drawn "
            .. "arithmetic, and a module without it folds through the stock "
            .. "multipliers every build shares", 2)
    end
    if resolved.native_mut_header ~= nil then
        if type(resolved.native_mut_header) ~= "string" or resolved.native_mut_header == "" then
            error("native_mut_header must be a path", 2)
        end
        if not resolved.native_mut then
            error("native_mut_header only applies with native_mut: the arithmetic is "
                .. "generated there", 2)
        end
    end
    require_boolean("native_vm", resolved.native_vm)
    if resolved.native_vm and resolved.native_lib == nil then
        error("native_vm needs native_lib: the machine runs inside the module", 2)
    end
    if resolved.native_vm and not resolved.native_cc then
        error("native_vm needs native_cc: the module is recompiled around the " ..
            "generated programs, and a module built without them keeps the C loops " ..
            "(--native-vm is not a runtime switch)", 2)
    end
    if resolved.native_vm_inc ~= nil then
        if type(resolved.native_vm_inc) ~= "string" or resolved.native_vm_inc == "" then
            error("native_vm_inc must be a path", 2)
        end
        if not resolved.native_vm then
            error("native_vm_inc only applies with native_vm: the programs are " ..
                "generated there", 2)
        end
    end
    require_boolean("native_constants", resolved.native_constants)
    if resolved.native_constants and resolved.native_lib == nil then
        error("native_constants needs native_lib: the tables it hides live in the module", 2)
    end
    if resolved.native_constants and not resolved.native_cc then
        error("native_constants needs native_cc: the masked tables are written into the " ..
            "secret header and the module has to be rebuilt from it, or the stock tables " ..
            "stay in the file and nothing was hidden", 2)
    end
    require_boolean("native_sealed", resolved.native_sealed)
    if resolved.native_sealed and resolved.native_lib == nil then
        error("native_sealed needs native_lib: the digest is of the module's own code", 2)
    end
    if resolved.native_sealed and not resolved.native_cc then
        error("native_sealed needs native_cc: the digest is of a linked file, so the " ..
            "module has to be compiled here (twice: once to measure, once to seal)", 2)
    end
    if resolved.native_sealed_header ~= nil then
        if type(resolved.native_sealed_header) ~= "string" or resolved.native_sealed_header == "" then
            error("native_sealed_header must be a path", 2)
        end
        if not resolved.native_sealed then
            error("native_sealed_header only applies with native_sealed: the digest is " ..
                "written there", 2)
        end
    end
    -- The test entry points (ox_test_key reads the module's key, ox_test_tamper
    -- forces a sensor verdict) must not reach a shipped module, and a --native-cc
    -- that compiles them in is the one way to get them there. Refused here, at
    -- the option, so the message names the flag rather than a compiler run.
    if type(resolved.native_cc) == "string" and resolved.native_cc:find("OX_TEST", 1, true) then
        error("native_cc must not compile with -DOX_TEST: that ships the test entry points " ..
            "(ox_test_key reads this module's key, ox_test_tamper forces the sensor " ..
            "verdicts) in a release module. Drop it from the command; tests/native.lua " ..
            "builds its own module with it", 2)
    end
    if resolved.native_names and not resolved.native_cc and not resolved.native_names_from then
        error("native_names needs native_cc: the module is rebuilt with the generated " ..
            "header, and a module without it still exports the old names " ..
            "(or pass --native-names-from with the header that module was built from)", 2)
    end
    if resolved.native_names_header ~= nil then
        if type(resolved.native_names_header) ~= "string" or resolved.native_names_header == "" then
            error("native_names_header must be a path", 2)
        end
        if not resolved.native_names then
            error("native_names_header only applies with native_names: the header is " ..
                "generated there", 2)
        end
    end
    if resolved.native_secret == "auto" and not resolved.native_cc then
        error("native_secret auto needs native_cc: the module has to be rebuilt with the " ..
            "new key, or every artifact built with it fails at \"bad payload\"", 2)
    end
    require_boolean("native_embed", resolved.native_embed)
    if resolved.native_embed and resolved.native_lib == nil then
        error("native_embed needs native_lib", 2)
    end
    require_boolean("native_embed_sign", resolved.native_embed_sign)
    if resolved.native_embed_sign and not resolved.native_embed then
        error("native_embed_sign only applies with native_embed: there is no "
            .. "embedded blob to authenticate", 2)
    end
    -- --native-lib32 without --native-embed is legal: a sidecar build ships
    -- both DLLs side by side (the loader picks by ffi.arch), the same as
    -- with --secure-online. Embed carries both bitnesses inside the file;
    -- a sidecar pair carries them next to it.
    require_boolean("allow_insecure_http", resolved.allow_insecure_http)
    require_boolean("tamper_report", resolved.tamper_report)
    if resolved.tamper_report and resolved.activate_url == nil then
        error("tamper_report needs --activate-url: the report travels over the "
            .. "activation transport to the same endpoint (LPREP1 lines, see "
            .. "tools/telemetry.lua)", 2)
    end
    if resolved.license_tag ~= nil and type(resolved.license_tag) ~= "string" then
        error("license_tag must be a string", 2)
    end
    if resolved.license ~= nil and resolved.native_lib == nil then
        error("a license token is verified by the native module: pass native_lib too", 2)
    end
    if resolved.license ~= nil and resolved.vm == "off" then
        error("license needs VM mode: a token gates the payload key, and " ..
            "source mode has no payload", 2)
    end
    require_boolean("native_guard", resolved.native_guard)
    require_boolean("native_loader", resolved.native_loader)
    if resolved.native_loader and resolved.native_lib == nil then
        error("native_loader needs native_lib: the decoder lives in the module", 2)
    end
    require_boolean("native_runtime", resolved.native_runtime)
    require_boolean("native_payload", resolved.native_payload)
    if resolved.native_payload and resolved.native_lib == nil then
        error("native_payload needs native_lib: the payload lives in the module", 2)
    end
    if resolved.native_payload and not resolved.native_loader then
        error("native_payload needs native_loader: the bytes are decoded by ox_unpack", 2)
    end
    require_boolean("secure_online", resolved.secure_online)
    require_boolean("trust_host_transport", resolved.trust_host_transport)
    if resolved.trust_host_transport and not resolved.secure_online then
        error("trust_host_transport only applies with secure_online (--trust-host-transport "
            .. "is the explicit opt-in for the host callback in a secure build)", 2)
    end
    if resolved.secure_online then
        -- --secure-online is LPACT2: a secure lease and CK wrapped under an
        -- ephemeral X25519 key, for the online payload only. It implies
        -- --online-payload and has no fallback to the LPACT1 bearer lease.
        resolved.online_payload = true
        if resolved.native_lib == nil then
            -- The pure-Lua path has no X25519 and no constant-time module
            -- primitives to unwrap CK with. Refused; never silently downgraded.
            error("secure_online needs native_lib: pure-Lua builds (dialect host "
                .. "without the module) cannot unwrap the LPACT2 key, and refusing "
                .. "is the only alternative to a silent downgrade", 2)
        end
        if resolved.activate_sign_key == nil then
            error("secure_online needs activate_sign_key (--activate-sign-key): a "
                .. "secure lease is always signed and the build compiles the key in", 2)
        end
        if resolved.activate_url == nil then
            error("secure_online needs activate_url: the reply comes from the "
                .. "activation endpoint (the server's /activate, with ACTIVATION_SECURE=1)", 2)
        end
        if resolved.activate_transport == "host" and not resolved.trust_host_transport then
            error("secure_online with activate_transport host needs "
                .. "trust_host_transport (--trust-host-transport): the host callback "
                .. "would see the ephemeral request and the reply", 2)
        end
        if resolved.native_embed then
            error("secure_online does not combine with native_embed: the server holds "
                .. "the payload", 2)
        end
        if resolved.native_cc == nil then
            -- The module carries the package digest (OX_BUILD_DIGEST) and has to
            -- be rebuilt once the package bytes exist. A module that was not
            -- rebuilt from this build refuses every mount, which is a start-time
            -- failure on a customer's machine -- so it is a build-time error.
            error("secure_online needs native_cc: the module carries the package "
                .. "digest and is rebuilt once the package exists; pass the "
                .. "compiler command that builds it from native/ox.c", 2)
        end
        if secure_payload_url(resolved.activate_url) == nil then
            error("secure_online needs an activate_url whose last path segment can "
                .. "be swapped for /payload (the package endpoint): pass the full "
                .. "https URL of /activate, without a query, a fragment or a "
                .. "trailing slash", 2)
        end
        if (tonumber(resolved.payload_stages) or 1) > 1 then
            -- Staged payloads mount an LPP1 blob per stage inside the same
            -- process. A secure build has one package, fetched once, and its
            -- frames are unpacked by the module; stacking stages over that is
            -- not implemented, so it is refused instead of half-working.
            error("secure_online does not combine with payload_stages: a secure "
                .. "build fetches one package and the module unpacks it", 2)
        end
    end
    require_boolean("online_payload", resolved.online_payload)
    if resolved.online_payload then
        -- --online-payload (launcher mode): the payload is not shipped at
        -- all. The artifact asks the activation endpoint (POST /payload) and
        -- the server hands over the packed blob only after the machine and
        -- the build check out; the module mounts it in memory. Nothing to
        -- analyse offline, nothing to replay an oracle against without a
        -- server-approved machine.
        if resolved.native_payload == true then
            error("online_payload conflicts with native_payload: the payload "
                .. "either ships inside the module or is fetched from the server", 2)
        end
        if resolved.native_lib == nil then
            -- Dialect hosts without the module take the pure-Lua path: the
            -- artifact verifies the (signed) lease and mounts the blob
            -- itself. Lua 5.1 has no such path -- its online builds mount
            -- through the module -- and a dialect build without the issuer
            -- key has nothing to verify a signature against.
            local dialect = resolved.dialect
            local pure_ok = dialect == "luau" or dialect == "lua52"
                or dialect == "lua53" or dialect == "cfxlua"
            if not pure_ok then
                error("online_payload needs native_lib: the fetched blob is mounted "
                    .. "and decoded by the module", 2)
            end
            if resolved.activate_sign_key == nil then
                error("online_payload on a dialect host needs activate_sign_key: "
                    .. "without the native module the lease signature is verified in "
                    .. "pure Lua against the issuer public key (--activate-sign-key)", 2)
            end
        end
        if resolved.activate_url == nil then
            error("online_payload needs activate_url: the payload is fetched "
                .. "from the activation endpoint (point it at the server's "
                .. "/payload, e.g. https://lic.example.com/payload)", 2)
        end
        if resolved.native_embed then
            error("online_payload does not combine with native_embed: there is "
                .. "no module payload to embed, the server holds it", 2)
        end
    end
    if resolved.online_payload_file ~= nil then
        if not resolved.online_payload then
            error("online_payload_file only applies with online_payload: it "
                .. "names where the server blob is written", 2)
        end
        if type(resolved.online_payload_file) ~= "string"
            or resolved.online_payload_file == "" then
            error("online_payload_file must be a path", 2)
        end
    end
    if resolved.native_inc ~= nil and (type(resolved.native_inc) ~= "string"
        or resolved.native_inc == "") then
        error("native_inc must be a path", 2)
    end
    if resolved.native_cc ~= nil and (type(resolved.native_cc) ~= "string"
        or resolved.native_cc == "") then
        error("native_cc must be a command", 2)
    end
    if resolved.native_runtime and resolved.native_lib == nil then
        error("native_runtime needs native_lib: the interpreter lives in the module", 2)
    end
    if resolved.native_runtime and resolved.hide_runtime == false then
        error("native_runtime needs the hidden runtime: there is no blob to move", 2)
    end
    if resolved.native_runtime and resolved.native_embed and not resolved.native_cc then
        error("native_runtime with native_embed needs native_cc: the module has to be " ..
            "rebuilt from the generated header before it can be shipped inside the .lua", 2)
    end
    if resolved.native_payload and resolved.native_embed and not resolved.native_cc then
        error("native_payload with native_embed needs native_cc: the module has to be " ..
            "rebuilt from the generated header before it can be shipped inside the .lua", 2)
    end
    if resolved.native_payload_inc ~= nil and (type(resolved.native_payload_inc) ~= "string"
        or resolved.native_payload_inc == "") then
        error("native_payload_inc must be a path", 2)
    end
    if resolved.native_payload_inc ~= nil and not resolved.native_payload then
        error("native_payload_inc only applies with native_payload: the header is generated there", 2)
    end
    if resolved.native_inc ~= nil and not resolved.native_runtime then
        error("native_inc only applies with native_runtime: the header is generated there", 2)
    end
    if resolved.native_num ~= nil and type(resolved.native_num) ~= "boolean"
        and resolved.native_num ~= "hide" then
        error("native_num must be a boolean, or \"hide\" to take the proven regions out of the payload", 2)
    end
    if resolved.native_num and resolved.native_lib == nil then
        error("native_num needs native_lib: the regions are compiled into the module", 2)
    end
    if resolved.native_num_inc ~= nil and (type(resolved.native_num_inc) ~= "string"
        or resolved.native_num_inc == "") then
        error("native_num_inc must be a path", 2)
    end
    if resolved.native_num_inc ~= nil and not resolved.native_num then
        error("native_num_inc only applies with native_num: the header is generated there", 2)
    end
    -- Hiding takes the fallback away: a region that cannot run is an error, not
    -- a slower answer. That only holds when nothing has to interrupt it -- no
    -- instruction budget, no periodic check that a run in C would starve.
    if resolved.native_num == "hide" then
        if resolved.max_steps and resolved.max_steps > 0 then
            error("native_num = \"hide\" cannot honour max_steps: a hidden region runs to its " ..
                "end or stops the program, so the instructions it replaced are not there to " ..
                "finish the loop", 2)
        end
        if resolved.native_guard or resolved.anti_reader then
            error("native_num = \"hide\" cannot keep the guard cadence: the checks run on the " ..
                "instruction counter and a hidden region leaves none. Use native_num = true " ..
                "with --native-guard/--anti-reader, or drop them to hide", 2)
        end
        if resolved.self_hash and resolved.self_hash > 0 then
            error("native_num = \"hide\" cannot keep the self-hash cadence: the check runs on the " ..
                "instruction counter and a hidden region leaves none. Use self_hash = 0 (or " ..
                "native_num = true) to hide", 2)
        end
    end
    if resolved.native_cc ~= nil and not (resolved.native_runtime or resolved.native_payload
        or resolved.native_num or resolved.native_embed
        or resolved.activate_url or resolved.native_lib) then
        error("native_cc only applies with native_lib, native_runtime, native_payload, " ..
            "native_embed or activate_url: there is nothing to rebuild before the build", 2)
    end
    if resolved.activate_url ~= nil then
        if type(resolved.activate_url) ~= "string" or resolved.activate_url == "" then
            error("activate_url must be a non-empty string", 2)
        end
        -- The curl transport builds one shell command line, and the URL is the
        -- only part of it that does not come from the artifact itself. Refuse
        -- what a shell would act on instead of quoting it and hoping. The host
        -- and ffi transports pass the URL as a value, never through a shell,
        -- so the rule is theirs to ignore: it applies only to curl.
        if resolved.activate_transport == "curl" then
            local url_bad = resolved.activate_url:match("[%s\"'`\\$]")
            if url_bad then
                error("activate_url must not contain whitespace, quotes, a backslash, " ..
                    "a backtick or '$' (found " .. string.format("%q", url_bad) .. ")", 2)
            end
        end
        -- Plain HTTP carries the hwid and the lease in the clear, and the
        -- lease is a bearer token. Loopback is the one place where there is
        -- nobody to intercept it; everywhere else the exchange needs TLS, and a
        -- build that asks for http is a configuration a user cannot repair at
        -- run time. Refusing at build time is the only moment it is cheap.
        -- A bracketed IPv6 literal is one host, colons and all; Lua
        -- patterns have no alternation, so the bracketed match comes
        -- first (two statements: the `a or b` of two calls would keep
        -- only the first captured value and lose the host).
        local scheme, host = resolved.activate_url:match("^(%a[%w+.-]*)://(%[[^%]]-%])")
        if scheme == nil then
            scheme, host = resolved.activate_url:match("^(%a[%w+.-]*)://([^/:?#]+)")
        end
        if scheme ~= "https" then
            local loopback = host ~= nil and (host == "127.0.0.1" or host == "localhost"
                or host == "::1" or host == "[::1]")
            if scheme == "http" and loopback then
                -- Plain HTTP on loopback: nobody to intercept, no opt-in needed.
                resolved.insecure_http = false
            elseif scheme == "http" and resolved.allow_insecure_http == true then
                -- Opt-in, explicitly asked for, and only for plain http off
                -- loopback: let the URL through and mark it so protect_impl
                -- can say out loud that the lease travels in the clear. Any
                -- other scheme -- or a URL the pattern cannot shape at all --
                -- is the same refusal as without the flag.
                resolved.insecure_http = true
            else
                error("activate_url must be https:// (plain http only for "
                    .. "127.0.0.1/localhost), or --allow-insecure-http if you "
                    .. "need plain HTTP on your own network: the lease travels "
                    .. "as a bearer token, and the request carries the machine id", 2)
            end
        end
        if resolved.native_lib == nil then
            -- Dialect hosts without the module verify the lease in pure
            -- Lua (--online-payload + --activate-sign-key); a plain
            -- activation (no payload fetch) still needs the module,
            -- since the gate there is the poisoned key, not Lua code.
            local dialect = resolved.dialect
            local pure_ok = resolved.online_payload and (dialect == "luau"
                or dialect == "lua52" or dialect == "lua53" or dialect == "cfxlua")
            if not pure_ok then
                error("activate_url needs native_lib: the lease is verified inside the module", 2)
            end
        end
        if resolved.hide_runtime == false then
            error("activate_url needs the hidden runtime (drop --no-hide-runtime)", 2)
        end
        if resolved.activate_transport ~= nil
            and resolved.activate_transport ~= "host" and resolved.activate_transport ~= "curl"
            and resolved.activate_transport ~= "ffi" then
            error("activate_transport must be \"host\", \"ffi\" or \"curl\"", 2)
        end
        if resolved.activate_cache ~= nil
            and (type(resolved.activate_cache) ~= "string" or resolved.activate_cache == "") then
            error("activate_cache must be a path", 2)
        end
    end
    -- The signer's public half is compiled into the module, so a build that
    -- names a key accepts only leases signed by it. The key is read now, not at
    -- compile time, so a missing or malformed file fails here instead of
    -- producing a build that silently trusts every HMAC-only lease.
    if resolved.activate_sign_key ~= nil then
        if resolved.activate_url == nil then
            error("activate_sign_key only applies with activate_url", 2)
        end
        if resolved.native_lib == nil then
            -- The pure-Lua online path (dialect host, no module) verifies
            -- against the same public key in the artifact; everywhere else
            -- the key only makes sense compiled into the module.
            local dialect = resolved.dialect
            local pure_ok = resolved.online_payload and (dialect == "luau"
                or dialect == "lua52" or dialect == "lua53" or dialect == "cfxlua")
            if not pure_ok then
                error("activate_sign_key needs native_lib: the signature is verified in the module", 2)
            end
        end
        local native_mod = require("tools.native")
        local seed, why = native_mod.read_signer(resolved.activate_sign_key)
        if not seed then error("activate_sign_key: " .. tostring(why), 2) end
        resolved.activate_sign_public = native_mod.signer_public(seed)
    end
    -- The same rule as activate_grace/activate_bind: a flag that only exists for
    -- the exchange must not be silently ignored when the exchange is not there --
    -- "--activate-cache was accepted" reads like a working offline cache.
    if resolved.activate_cache ~= nil and resolved.activate_url == nil then
        error("activate_cache only applies with activate_url", 2)
    end
    if resolved.activate_transport ~= nil and resolved.activate_url == nil then
        error("activate_transport only applies with activate_url", 2)
    end
    if resolved.activate_grace ~= nil then
        if resolved.activate_url == nil then
            error("activate_grace only applies with activate_url", 2)
        end
        local grace = tonumber(resolved.activate_grace)
        if not grace or grace < 0 or grace ~= math.floor(grace) then
            error("activate_grace must be a non-negative integer (seconds)", 2)
        end
    end
    if resolved.activate_offline ~= nil then
        if resolved.activate_url == nil then
            error("activate_offline only applies with activate_url", 2)
        end
        local runs = tonumber(resolved.activate_offline)
        if not runs or runs < 0 or runs ~= math.floor(runs) or runs > 1000000 then
            error("activate_offline must be an integer between 0 and 1000000 " ..
                "(0 = no cap)", 2)
        end
        resolved.activate_offline = runs
    end
    if resolved.activate_bind ~= nil then
        if resolved.activate_url == nil then
            error("activate_bind only applies with activate_url", 2)
        end
        if resolved.activate_bind ~= "build" and resolved.activate_bind ~= "tag" then
            error("activate_bind must be \"build\" or \"tag\"", 2)
        end
    end
    if resolved.native_guard and resolved.native_lib == nil then
        error("native_guard needs native_lib: the checks live in the module", 2)
    end
    require_boolean("anti_reader", resolved.anti_reader)
    if resolved.anti_reader and resolved.native_lib == nil then
        -- The detection itself could live in Lua, but the answer cannot: what
        -- stops a reader is the payload key, and that one is in the module.
        error("anti_reader needs native_lib: detection is Lua, the refusal is in " ..
            "the module (ox_taint)", 2)
    end
    if resolved.string_cipher ~= nil then
        local allowed = { auto = true, chacha = true, xtea = true }
        if not allowed[resolved.string_cipher] then
            error("string_cipher must be 'auto', 'chacha' or 'xtea'", 2)
        end
    end
    if resolved.ai_decoys ~= nil then
        local count = tonumber(resolved.ai_decoys)
        if not count or count < 0 or count > 128 or count % 1 ~= 0 then
            error("ai_decoys must be an integer between 0 and 128", 2)
        end
    end
    if resolved.ai_flood ~= nil then
        local flood = tonumber(resolved.ai_flood)
        if not flood or flood < 0 or flood > 20000 or flood % 1 ~= 0 then
            error("ai_flood must be an integer between 0 and 20000", 2)
        end
    end
    if resolved.cover ~= nil then
        if resolved.cover == true then resolved.cover = "light" end
        if resolved.cover == false then resolved.cover = "off" end
        if resolved.cover ~= "off" and resolved.cover ~= "light" and resolved.cover ~= "full" then
            error("cover must be 'off', 'light' or 'full'", 2)
        end
    end
    if resolved.stego ~= nil then
        if resolved.stego == true then resolved.stego = "shape" end
        if resolved.stego == false then resolved.stego = "off" end
        if resolved.stego ~= "shape" and resolved.stego ~= "off" then
            error("stego must be 'shape' or 'off'", 2)
        end
        if resolved.stego == "off" then resolved.stego = nil end
    end
    if resolved.mark_key ~= nil and type(resolved.mark_key) ~= "string" then
        error("mark_key must be a path to the signing key", 2)
    end
    if resolved.ai_mark ~= nil then
        if type(resolved.ai_mark) ~= "string" or not resolved.ai_mark:match("^%x%x%x%x%x%x%x%x%x%x%x%x$") then
            error("ai_mark must be twelve hex digits", 2)
        end
    end
    if resolved.provenance ~= nil then
        if type(resolved.provenance) ~= "string" or resolved.provenance == ""
            or #resolved.provenance > 160 or resolved.provenance:find("[%z\1-\31\127]") then
            error("provenance must be a single printable line of at most 160 bytes", 2)
        end
    end
    if resolved.ai_game ~= nil and type(resolved.ai_game) ~= "boolean" then
        error("ai_game must be a boolean", 2)
    end
    if resolved.ai_vm ~= nil and type(resolved.ai_vm) ~= "boolean" then
        error("ai_vm must be a boolean", 2)
    end
    if resolved.honeypot ~= nil and type(resolved.honeypot) ~= "boolean" then
        error("honeypot must be a boolean", 2)
    end
    if resolved.string_literal ~= nil then
        local allowed = { auto = true, esc = true, raw = true, split = true, mixed = true }
        if not allowed[resolved.string_literal] then
            error("string_literal must be 'auto', 'esc', 'raw', 'split' or 'mixed'", 2)
        end
    end
    -- --bind-strings defaults on in the max preset only (explicitly set wins,
    -- either way): the flag rebinds every string the VM hands out to a per-run
    -- word, and production builds are what that is for. fast and balanced
    -- stay off unless --bind-strings is passed. Defaulted here rather than in
    -- the preset table, like live_decoys, so the preset contents stay honest.
    if resolved.bind_strings == nil and resolved.preset == "max" then
        resolved.bind_strings = true
    end
    require_boolean("native_strings", resolved.native_strings)
    require_boolean("bind_strings", resolved.bind_strings)
    if resolved.native_strings and resolved.native_lib == nil then
        error("native_strings needs native_lib: ox_vstr() lives in the module", 2)
    end
    if resolved.bind_strings and resolved.native_strings == true then
        io.stderr:write("luaprotect: note: --bind-strings does not cover the native (C) string reader; the Lua-side decode is bound\n")
    end
    -- --stateful-decode defaults on in the max preset, scoped exactly like
    -- live_decoys below: max, and a build that actually reaches the VM. A max
    -- build with the VM off is a different build, and a preset default must not
    -- add work -- or a refusal -- to a path the flag cannot serve, so it stays
    -- off there, silently. An explicit --stateful-decode/--no-stateful-decode
    -- wins either way.
    if resolved.stateful_decode == nil and resolved.preset == "max"
        and resolved.vm ~= "off" then
        resolved.stateful_decode = true
    end
    -- --stateful-decode (on by default in max; off in fast and balanced):
    -- chain the string-decode pad through a per-run rolling state instead of a
    -- pure function of the byte position, so a replay that reimplements the pad
    -- cannot open the strings out of order. Composes with --bind-strings as a
    -- CHAIN (both pads, bind first). Lua-side decoder only; the
    -- --native-strings reader is not covered. Dynamically mounted
    -- (dynamic-compiler) constants are outside the chain; they keep whatever
    -- bind pad applies. See docs/api.md.
    require_boolean("stateful_decode", resolved.stateful_decode)
    if resolved.stateful_decode and resolved.native_strings == true then
        io.stderr:write("luaprotect: note: --stateful-decode does not cover the native (C) string reader; the Lua-side decode is chained\n")
    end
    -- --bind-digest (on by default in max, where it applies): fingerprint every
    -- runtime slice's compiled function at build time and refuse to run when
    -- the host's dump does not match. lua51 only (GLua/Luau/PUC dumps differ
    -- or do not exist); the hidden runtime and the Lua frame provider are
    -- required, so every path
    -- that would ride different bytes or no frames at all is refused here,
    -- loudly, rather than half-checked. The default is set only where that
    -- refusal would not fire, through the same predicate, so an inapplicable
    -- max build stays off silently instead of failing to resolve.
    if resolved.bind_digest == nil and resolved.preset == "max"
        and bind_digest_blocker(resolved) == nil then
        resolved.bind_digest = true
    end
    require_boolean("bind_digest", resolved.bind_digest)
    if resolved.bind_digest then
        local blocker = bind_digest_blocker(resolved)
        if blocker then error(blocker, 2) end
    end
    if resolved.encrypt_strings == nil then resolved.encrypt_strings = true end
    if resolved.rename_locals == nil then resolved.rename_locals = true end
    resolved.vm = resolved.vm or "auto"
    -- Last on purpose: the name used to reach the VM compiler unchecked, so a
    -- table/number there answered from inside luavm.lua (or, with vm = "off",
    -- was silently ignored). Checking it here, after every other rule, keeps
    -- the complaint order every other invalid option already had.
    require_string("name", resolved.name)
    require_string("source_name", resolved.source_name)
    resolved.name = resolved.name or resolved.source_name or "=(protected)"
    return resolved
end

--- Compile-check the generated chunk. Never execute it: protected scripts may
--- have side effects, and the point is only to guarantee a loadable artifact.
---@param source string
---@return boolean ok
---@return string|nil err
function M.validate(source)
    local fn, err = loadstring(source, "@protected")
    if fn then return true end
    return false, tostring(err)
end

-- The embedded dynamic compiler exists only to virtualize runtime `load` /
-- `loadstring` / `loadfile` calls. Embedding it costs size and exposes ~20 KB
-- of readable tooling source, so it is included only when the input actually
-- mentions those globals. Explicit `dynamic_compiler = true|false` overrides it.
local DYNAMIC_LOADERS = { load = true, loadstring = true, loadfile = true }

local function mentions_dynamic_loading(source)
    for _, token in ipairs(lexer.lex(source)) do
        if token.kind == "word" and DYNAMIC_LOADERS[token.raw] then return true end
    end
    return false
end

    -- Host binding without naming host functions: gate the payload on the
    -- presence (and type) of the globals the script itself dereferences --
    -- true wherever the script could run, false in a bare interpreter.
local KEYWORDS = {}
for word in ([[and break do else elseif end false for function goto if in local nil
    not or repeat return then true until while]]):gmatch("%S+") do
    KEYWORDS[word] = true
end

-- Names that exist in any Lua interpreter, so they are no evidence of a host.
local STDLIB = {}
for name in ([[_G _VERSION assert collectgarbage dofile error getfenv getmetatable
    ipairs load loadfile loadstring module newproxy next pairs pcall print rawequal
    rawget rawset require select setfenv setmetatable tonumber tostring type unpack
    xpcall coroutine debug io math os package string table jit bit ffi]]):gmatch("%S+") do
    STDLIB[name] = true
end

local MAX_BIND_ROOTS = 24

-- Locals shadow globals, so a dereferenced name may be a local table and not a
-- host global at all. Collect every name introduced by `local`, a parameter
-- list or a `for` header; everything else that is dereferenced is a global.
local function collect_locals(tokens)
    local locals = { self = true }
    local n = #tokens
    local function take_names(j)
        while j <= n do
            local token = tokens[j]
            if token.kind == "word" then
                if KEYWORDS[token.raw] then return end
                locals[token.raw] = true
                j = j + 1
            elseif token.raw == "," then
                j = j + 1
            elseif token.raw == "<" then -- <const> / <close> attribute
                while j <= n and tokens[j].raw ~= ">" do j = j + 1 end
                j = j + 1
            else
                return
            end
            if j <= n and tokens[j].raw == "=" then return end
        end
    end
    for i = 1, n do
        local token = tokens[i]
        if token.kind == "word" then
            if token.raw == "local" then
                local j = i + 1
                if j <= n and tokens[j].raw == "function" then j = j + 1 end
                take_names(j)
            elseif token.raw == "function" then
                local j = i + 1
                if j <= n and tokens[j].kind == "word" then j = j + 1 end
                if j <= n and tokens[j].raw == ":" then j = j + 2 end
                if j <= n and tokens[j].raw == "(" then
                    j = j + 1
                    while j <= n and tokens[j].raw ~= ")" do
                        if tokens[j].kind == "word" then locals[tokens[j].raw] = true end
                        j = j + 1
                    end
                end
            elseif token.raw == "for" then
                local j = i + 1
                while j <= n and tokens[j].raw ~= "in" and tokens[j].raw ~= "="
                    and tokens[j].raw ~= "do" do
                    if tokens[j].kind == "word" then locals[tokens[j].raw] = true end
                    j = j + 1
                end
            end
        end
    end
    return locals
end

--- Global roots the script dereferences (`root.field`, `root:method`), most
--- used first. These are exactly the names a host has to provide.
---@param source string
---@return string[]
function M.host_roots(source)
    local tokens = lexer.lex(source)
    local locals = collect_locals(tokens)
    local counts, order = {}, {}
    for i, token in ipairs(tokens) do
        if token.kind == "word" then
            local raw = token.raw
            local next_raw = tokens[i + 1] and tokens[i + 1].raw
            local prev_raw = tokens[i - 1] and tokens[i - 1].raw
            if not KEYWORDS[raw] and not STDLIB[raw] and not locals[raw]
                and (next_raw == "." or next_raw == ":")
                and prev_raw ~= "." and prev_raw ~= ":" then
                if not counts[raw] then order[#order + 1] = raw end
                counts[raw] = (counts[raw] or 0) + 1
            end
        end
    end
    table.sort(order, function(a, b)
        if counts[a] ~= counts[b] then return counts[a] > counts[b] end
        return a < b
    end)
    if #order > MAX_BIND_ROOTS then
        for i = #order, MAX_BIND_ROOTS + 1, -1 do order[i] = nil end
    end
    return order
end

--- Build the probe expression that counts how many of the roots exist as a
--- dereferenceable value, plus the count the host must reach. The build never
--- has to know what the host actually returns; it only knows how many globals
--- a working deployment necessarily has.
---@param roots string[]
---@param tolerate integer|nil  roots allowed to be absent (default 0)
---@return string probe
---@return string expect
function M.bind_expression(roots, tolerate)
    assert(#roots > 0, "bind_expression needs at least one root")
    tolerate = tolerate or 0
    local parts = {}
    for i, name in ipairs(roots) do
        parts[i] = string.format(
            "((type(%s)=='table' or type(%s)=='userdata' or type(%s)=='function') and 1 or 0)",
            name, name, name)
    end
    return "(" .. table.concat(parts, "+") .. ")", tostring(#roots - tolerate)
end

local function obfuscate_options(resolved, flow, dynamic_compiler, string_mode)
    local options = {
        encrypt_strings = resolved.encrypt_strings,
        string_mode = string_mode or resolved.string_mode,
        rename_locals = resolved.rename_locals,
        junk_count = resolved.junk_count,
        mangle_numbers = resolved.mangle_numbers,
        split_strings = resolved.split_strings,
        opaque_predicates = resolved.opaque_predicates,
        cff = resolved.cff,
        proxify = resolved.proxify,
        flow = flow,
        seed = resolved.seed,
        max_steps = resolved.max_steps,
        debug_symbols = resolved.debug_symbols,
        dynamic_compiler = dynamic_compiler,
        shuffle_blocks = resolved.shuffle_blocks,
        hide_runtime = resolved.hide_runtime,
        anti_debug = resolved.anti_debug,
        line_numbers = resolved.line_numbers,
        payload_frames = resolved.payload_frames,
        payload_frame_bytes = resolved.payload_frame_bytes,
        code_cache = resolved.code_cache,
        string_cache = resolved.string_cache,
        strings = resolved.vm_strings,
        string_cipher = resolved.string_cipher,
        string_literal = resolved.string_literal,
        junk_protos = resolved.junk_protos,
        live_decoys = resolved.live_decoys,
        layers = resolved.layers,
        payload_stages = resolved.payload_stages,
        dialect = resolved.dialect,
        obfuscate_loader = resolved.obfuscate_loader,
        superops = resolved.superops,
        dispatch = resolved.dispatch,
        dirt = resolved.dirt,
        self_hash = resolved.self_hash,
        proto_chain = resolved.proto_chain,
        bind_probe = resolved.bind_probe,
        bind_expect = resolved.bind_expect,
        precheck = resolved.precheck,
        tamper_probes = resolved.tamper_probes,
        deser_vm = resolved.deser_vm,
        source_name = resolved.source_name,
        anti_emulator = resolved.anti_emulator,
        native = resolved.native,
        pure_online = resolved.pure_online,
        secure_online = resolved.secure_online or nil,
        native_key = resolved.native_key,
        name = resolved.name,
        entropy_keys = resolved.entropy_keys,
        -- PR-A: bind string decryption to a per-run word drawn at startup
        -- (--bind-strings). On by default in the max preset; fast and
        -- balanced stay off unless --bind-strings is passed.
        bind_strings = resolved.bind_strings,
        -- PR-C: --stateful-decode, chain pad over load-time strings
        -- (pool + load-time constants). Opt-in; off by default.
        stateful_decode = resolved.stateful_decode,
        -- --bind-digest: fingerprint every runtime slice's compiled function
        -- at build time and refuse to run when the host's dump does not
        -- match. Off by default.
        bind_digest = resolved.bind_digest,
        -- --pdb-footer (docs/pdb.md §6): the only PDB option that changes the
        -- artifact, and only when asked. `pdb_footer_fp` is the build's own
        -- mark, resolved in protect_impl before the build so the footer names
        -- exactly the build the map is keyed by. Neither key is user-settable
        -- except through --pdb-footer (pdb_footer_fp is not in OPTION_KEYS).
        pdb_footer = resolved.pdb_footer,
        pdb_footer_fp = resolved.pdb_footer_fp,
        -- Resolved-flag plumbing for the VM's secure-tier gate (VM 1c):
        -- preset max (or secure_online/pure_online) enables meta-instructions.
        preset = resolved.preset,
        -- Phase 2a: transient, set by protect_impl when the source carries
        -- --@vm attributes (innermost interval per line). Never accepted as a
        -- user option: OPTION_KEYS does not list it.
        tiers = resolved.tiers,
        -- Phase 4a: small-function inlining at compile time. Opt-in, off by
        -- default; the emitters and presets do not set it.
        inline = resolved.inline,
        -- Phase 4b: numeric-for unrolling at compile time. Opt-in, off by
        -- default; the emitters and presets do not set it. Inline runs
        -- first, then unroll (fixed order, both paths).
        unroll = resolved.unroll,
        -- Phase 4d: MBA rewriting at compile time. Opt-in, off by
        -- default; the emitters and presets do not set it. Inline, then
        -- unroll, then mba (fixed order, both paths).
        mba = resolved.mba,
    }
    return options
end

local function build(source, resolved, flow, dynamic_compiler, string_mode)
    -- --pdb (docs/pdb.md): the map is a side channel, armed before the build
    -- and taken after it, so it never becomes an option the artifact can see. A
    -- source build arms nothing: there are no VM prototypes to describe.
    local vm = require("tools.luavm")
    if resolved.pdb and flow then vm.pdb_begin() end
    local ok, output, info = pcall(obfuscator.obfuscate, source,
        obfuscate_options(resolved, flow, dynamic_compiler, string_mode))
    local pdb_map = vm.pdb_take()
    if not ok then return nil, tostring(output) end
    if resolved.validate ~= false then
        local valid, err = M.validate(output)
        if not valid then return nil, "generated chunk does not compile: " .. tostring(err) end
    end
    if pdb_map and type(info) == "table" then info.pdb_map = pdb_map end
    return output, info
end

-- --provenance TEXT: a factual ownership line at the very top of the artifact,
-- written by the vendor, not an instruction to whoever reads it. A commercial
-- release should say whose it is before anything else in the file; the build
-- record under it is the same marks the stamp and the decoys carry, so the
-- line is checkable against the build rather than a claim pasted on top.
-- Defined before protect_selective: that path has no marks table, so it calls
-- this with nil and ships the ownership line only.
local function provenance_prefix(resolved, marks)
    if not resolved.provenance then return "" end
    local lines = { "-- " .. resolved.provenance }
    if marks then
        local fields = { "build " .. marks.build }
        if marks.batch then fields[#fields + 1] = "batch " .. marks.batch end
        if marks.source then fields[#fields + 1] = "source " .. marks.source end
        if marks.tag then fields[#fields + 1] = "signed " .. marks.tag end
        if marks.customer then fields[#fields + 1] = "customer " .. marks.customer end
        lines[#lines + 1] = "-- Build record: " .. table.concat(fields, "  ")
    end
    return table.concat(lines, "\n") .. "\n"
end

-- Selective virtualization, both directions: `--vm selective` lifts only the
-- functions marked `-- luaprotect: vm`, `--vm except` keeps only the ones marked
-- `-- luaprotect: plain` at host speed. Each half is obfuscated on its own and
-- the two are glued into one chunk, so the artifact still is a single file with
-- the same top-level behaviour.
local function protect_selective(source, resolved, dynamic_compiler, warnings)
    -- `except` hands the host half to the VM through the environment: the table
    -- has to be a global there. Its name is drawn per build (and stays fixed
    -- with --seed) so it does not collide with anything the program uses.
    local table_name
    if resolved.vm == "except" then
        local salt = resolved.seed or math.random(0, 65535)
        table_name = string.format("__luaprotect_host_%04x", salt % 65536)
    end

    local parts, err = require("tools.vmselect").split(source, {
        mode = resolved.vm == "except" and "except" or "selective",
        names = resolved.vm_fns,
        table = table_name,
        name = resolved.name or resolved.source_name,
    })
    if not parts then error(tostring(err), 3) end

    local plain_output, plain_info = build(parts.plain, resolved, false, nil)
    if not plain_output then
        error("the plain half does not build: " .. tostring(plain_info), 3)
    end
    local vm_output, vm_info = build(parts.vm, resolved, true, dynamic_compiler, "lazy")
    if not vm_output then
        if resolved.allow_fallback ~= true then
            error("VM mode failed on the virtualized half (" ..
                (resolved.vm == "except" and "everything but the marked functions" or
                    "the functions marked `-- luaprotect: vm`") .. "): " .. tostring(vm_info) ..
                "\nPass --allow-fallback to build the whole program at source level instead, " ..
                "or keep the function that uses this construct out of the VM " ..
                "(mark it `-- luaprotect: plain`).", 3)
        end
        warnings[#warnings + 1] = "the VM half did not compile, so the whole program was built " ..
            "at source level: " .. tostring(vm_info)
        local output, fallback_info = build(source, resolved, false, dynamic_compiler)
        if not output then error("obfuscation failed: " .. tostring(fallback_info), 3) end
        output = provenance_prefix(resolved, nil) .. output
        return output, {
            mode = "source", fallback = tostring(vm_info), string_mode = plain_info.string_mode,
            seed = plain_info.seed, bytes = #output, source_bytes = #source,
            selective = { mode = resolved.vm, functions = parts.names },
            -- The fallback artifact is a source-level build, so its pass
            -- stats are the build's own numbers: report them exactly as a
            -- direct --vm off build would.
            inline_stats = fallback_info.inline_stats,
            unroll_stats = fallback_info.unroll_stats,
            mba_stats = fallback_info.mba_stats,
            dialect = resolved.dialect, dialect_reason = resolved.dialect_reason,
            warnings = warnings,
        }
    end

    -- One chunk. `selective`: the plain half is a function body that runs after
    -- the VM chunk (which hands back the lifted functions), so its statements
    -- keep the author's lines to within the wrapper. `except`: the VM half is
    -- the tail of the chunk, so its top-level `return` and `...` keep their
    -- meaning, and the host half is a prologue in front of it.
    local output
    if parts.mode == "except" then
        output = plain_output .. "\n" .. vm_output
    else
        output = parts.prologue .. plain_output .. parts.middle .. vm_output .. parts.epilogue
    end
    local valid, why = M.validate(output)
    if not valid then
        error("the combined artifact does not compile: " .. tostring(why), 3)
    end
    output = provenance_prefix(resolved, nil) .. output
    return output, {
        mode = resolved.vm,
        string_mode = vm_info.string_mode,
        cipher = vm_info.cipher,
        literal_codes = vm_info.literal_codes,
        seed = vm_info.seed,
        strings = vm_info.strings,
        bytes = #output,
        source_bytes = #source,
        dynamic_compiler = dynamic_compiler,
        selective = {
            mode = resolved.vm,
            count = parts.count,
            functions = parts.names,
            table = parts.table,
            plain_bytes = #plain_output,
            vm_bytes = #vm_output,
        },
        dialect = resolved.dialect, dialect_reason = resolved.dialect_reason,
        warnings = warnings,
    }
end

-- Phase 2a: `--@vm(none)` on top-level definitions. The marked functions are
-- kept at host speed with the `--vm except` machinery (same halves, same
-- bridge table), the rest of the chunk is virtualized with the tier map, and
-- both ship as one artifact. Nested secure/fast subtrees keep their tier.
-- Nothing here runs for attribute-free builds.
local function protect_tiers(source, resolved, dynamic_compiler, warnings, resolution)
    -- The host table name stays fixed with --seed (per build) so it does not
    -- collide with anything the program uses.
    local salt = resolved.seed or math.random(0, 65535)
    local table_name = string.format("__luaprotect_none_%04x", salt % 65536)
    local names = {}
    for _, def in ipairs(resolution.none_top) do
        names[#names + 1] = def.name
        if def.simple then names[#names + 1] = def.simple end
    end

    local parts, err = require("tools.vmselect").split(source, {
        mode = "except", plain_names = names, table = table_name,
        name = resolved.name or resolved.source_name,
    })
    if not parts then error(tostring(err), 3) end

    -- The plain half is one source build: no tier map there. The VM half
    -- keeps the author's line numbers, so the intervals resolve onto it.
    local keep_tiers = resolved.tiers
    resolved.tiers = nil
    -- Phase 2b: the none tier is the host-speed escape hatch, so it gets the
    -- full source-level treatment as its compensating protection. The four
    -- SOURCE_ONLY passes are opt-in flags everywhere else (off by default,
    -- and refused outright for --vm on), but here an unset option means
    -- "give me the plain half protected like any source build", not "plain
    -- text with renamed locals": an unset (nil) option is forced on for the
    -- plain half only, an explicit user false (--no-cff and friends) is
    -- respected. The forcing stays scoped to this build() call; resolved is
    -- restored right after, mirroring resolved.tiers above. The VM half is
    -- built with flow=true, where these flags are never read.
    local keep_source = {}
    for _, key in ipairs(SOURCE_ONLY) do
        keep_source[key] = resolved[key]
        if resolved[key] == nil then resolved[key] = true end
    end
    local plain_output, plain_info = build(parts.plain, resolved, false, nil)
    for _, key in ipairs(SOURCE_ONLY) do resolved[key] = keep_source[key] end
    if not plain_output then
        resolved.tiers = keep_tiers
        error("the plain half does not build: " .. tostring(plain_info), 3)
    end
    resolved.tiers = keep_tiers
    local vm_output, vm_info = build(parts.vm, resolved, true, dynamic_compiler, "lazy")
    if not vm_output then
        if resolved.allow_fallback ~= true then
            error("VM mode failed on the virtualized half (--@vm(none) keeps " ..
                "the marked functions at host speed): " .. tostring(vm_info) ..
                "\nPass --allow-fallback to build the whole program at source level instead, " ..
                "or keep the construct the VM compiler refused out of the VM.", 3)
        end
        warnings[#warnings + 1] = "the VM half did not compile, so the whole program was built " ..
            "at source level and the --@vm tiers are inert: " .. tostring(vm_info)
        resolved.tiers = nil
        local output, fallback_info = build(source, resolved, false, dynamic_compiler)
        if not output then error("obfuscation failed: " .. tostring(fallback_info), 3) end
        output = provenance_prefix(resolved, nil) .. output
        return output, {
            mode = "source", fallback = tostring(vm_info), string_mode = plain_info.string_mode,
            seed = plain_info.seed, bytes = #output, source_bytes = #source,
            -- The fallback artifact is a source-level build, so its pass
            -- stats are the build's own numbers: report them exactly as a
            -- direct --vm off build would.
            inline_stats = fallback_info.inline_stats,
            unroll_stats = fallback_info.unroll_stats,
            mba_stats = fallback_info.mba_stats,
            dialect = resolved.dialect, dialect_reason = resolved.dialect_reason,
            warnings = warnings,
        }
    end

    local output = plain_output .. "\n" .. vm_output
    local valid, why = M.validate(output)
    if not valid then
        error("the combined artifact does not compile: " .. tostring(why), 3)
    end
    output = provenance_prefix(resolved, nil) .. output

    local attributes = {}
    for _, attribute in ipairs(resolution.attributes) do
        attributes[#attributes + 1] = { line = attribute.line, tier = attribute.tier, name = attribute.name }
    end
    return output, {
        mode = "vm",
        pdb_map = vm_info.pdb_map,
        string_mode = vm_info.string_mode,
        seed = vm_info.seed,
        strings = vm_info.strings,
        bytes = #output,
        source_bytes = #source,
        dynamic_compiler = dynamic_compiler,
        selective = {
            mode = "none",
            count = parts.count,
            functions = parts.names,
            table = parts.table,
            plain_bytes = #plain_output,
            vm_bytes = #vm_output,
        },
        tiers = attributes,
        -- Phase 4a/4b: per-half pass stats. The plain half (source build)
        -- and the VM half are separate compile units; each reports its own.
        inline_stats = vm_info.inline_stats,
        unroll_stats = vm_info.unroll_stats,
        mba_stats = vm_info.mba_stats,
        plain_inline_stats = plain_info.inline_stats,
        plain_unroll_stats = plain_info.unroll_stats,
        plain_mba_stats = plain_info.mba_stats,
        dialect = resolved.dialect, dialect_reason = resolved.dialect_reason,
        warnings = warnings,
    }
end

--- Protect a Lua source string.
---@param source string
-- One export of the module, asked by the name this build gave it. The export
-- table can be per build (--native-names), and a probe that spells ox_has_payload
-- into a module whose exports are lp<hex> would answer "the module has none" --
-- the opposite of the truth. Returns nil and the reason when nothing could be
-- read: "ffi" (plain Lua builder), "load" (another OS) or "abi" (loaded, but
-- does not answer).
local function module_symbol(path, names, ctype, name)
    local ok, ffi = pcall(require, "ffi")
    if not ok or type(ffi) ~= "table" then return nil, "ffi" end
    local symbol = (names and names[name]) or name
    pcall(ffi.cdef, ctype .. " " .. symbol .. "(void);")
    -- Load a copy under a unique temp name, never the file itself: a
    -- loaded image stays locked against overwrite on Windows, and the
    -- linker must be able to replace the module right after this probe
    -- (the seal links back-to-back with the rebuilds that probe -- ld
    -- then dies with "cannot open output file ... Permission denied"
    -- for as long as this process lives). A unique name also defeats
    -- ffi.load's by-path cache, which would otherwise answer for the
    -- bytes loaded before the last rebuild.
    local src = io.open(path, "rb")
    if not src then return nil, "load" end
    local bytes = src:read("*a")
    src:close()
    if not bytes then return nil, "load" end
    local tmp = os.tmpname()
    local dst = io.open(tmp, "wb")
    if not dst then return nil, "load" end
    dst:write(bytes)
    dst:close()
    local loaded, lib = pcall(ffi.load, tmp)
    os.remove(tmp)
    if not loaded then return nil, "load" end
    local got, value = pcall(function() return tonumber(lib[symbol]()) end)
    if not got or not value then return nil, "abi" end
    return value
end

-- Four bytes of SHA-256(secret .. "LPKT"), the same way ox_key_tag() packs them.
local function key_tag(secret)
    local hash = require("tools.sha256").sha256(secret .. "LPKT")
    local a, b, c, d = hash:byte(1, 4)
    return ((a * 256 + b) * 256 + c) * 256 + d
end

    -- Ask the module in a child process: ffi.load here would answer for the
    -- bytes loaded before a rebuild on disk, not the current file. nil = cannot tell.
local function probe_interpreter()
    local forced = os.getenv("LP_INTERP")
    if forced and forced ~= "" then return forced end
    -- `luajit -e 'code'` leaves the code in arg[-1] and `luajit script.lua` leaves
    -- the interpreter there: only a bare path (no spaces, quotes or parentheses)
    -- is the second case.
    local guess = arg and arg[-1]
    if type(guess) == "string" and guess:match("^[%w%._/\\:%-]+$") and not guess:find("%.lua$") then
        return guess
    end
    return "luajit"
end

local function module_probe(path, names)
    local interp = probe_interpreter()
    local function q(v) return string.format("%q", tostring(v)) end
    local map, keys = {}, {}
    if names then
        for key in pairs(names) do keys[#keys + 1] = key end
        table.sort(keys)
        for _, key in ipairs(keys) do
            map[#map + 1] = string.format("[%s]=%s", q(key), q(names[key]))
        end
    end
    local script = table.concat({
        'local ffi = require("ffi")',
        'local names = {', table.concat(map, ","), '}',
        'local function sym(n) return names[n] or n end',
        'pcall(ffi.cdef, string.format("uint32_t %s(void);", sym("ox_key_tag")))',
        'pcall(ffi.cdef, string.format(' ..
            '"int %s(uint32_t*, uint32_t*);", sym("ox_frames")))',
        'pcall(ffi.cdef, string.format(' ..
            '"int %s(uint32_t*, uint32_t*);", sym("ox_num_info")))',
        'local ok, lib = pcall(ffi.load, ', q(path), ')',
        'if not ok then io.write("0 0 0 0 0 -1") return end',
        'local tag = 0',
        'pcall(function() tag = tonumber(lib[sym("ox_key_tag")]()) or 0 end)',
        'local cnt, dig = ffi.new("uint32_t[1]"), ffi.new("uint32_t[1]")',
        'local rc = 0',
        'pcall(function() rc = tonumber(lib[sym("ox_frames")](cnt, dig)) or 0 end)',
        'local ncnt, ndig = ffi.new("uint32_t[1]"), ffi.new("uint32_t[1]")',
        'local nrc = -1',
        'pcall(function() nrc = tonumber(lib[sym("ox_num_info")](ncnt, ndig)) or -1 end)',
        'io.write(string.format("%d %d %d %d %d %d", tag, rc, tonumber(cnt[0]) or 0,' ..
            ' tonumber(dig[0]) or 0, nrc, tonumber(ndig[0]) or 0))',
    }, "\n")
    local file = os.tmpname()
    local handle = io.open(file, "wb")
    if not handle then return nil end
    handle:write(script)
    handle:close()
    local pipe = io.popen("'" .. interp .. "' '" .. file .. "' 2>&1")
    local out = pipe and pipe:read("*a") or ""
    if pipe then pipe:close() end
    os.remove(file)
    -- rc can be negative (-3 "no payload"), so a bare %d+ would never match.
    local tag, rc, len, digest, num_rc, num_digest =
        tostring(out):match("^([%d-]+) ([%d-]+) ([%d-]+) ([%d-]+) ([%d-]+) ([%d-]+)")
    if not tag then return nil end
    return {
        tag = tonumber(tag), rc = tonumber(rc),
        len = tonumber(len), digest = tonumber(digest),
        num_rc = tonumber(num_rc), num_digest = tonumber(num_digest),
    }
end

-- Does `path` export `symbol`? Asked in a child for the reason module_probe
-- documents: a module rebuilt a moment ago must be answered by the new file, not
-- by the handle this process already holds. Returns true/false, or nil when the
-- question cannot be asked here (no ffi, another OS).
local function module_probe_has(path, names, symbol)
    local interp = probe_interpreter()
    if not interp then return nil end
    local alias = (names and names[symbol]) or symbol
    local script = table.concat({
        'local ffi = require("ffi")',
        'local ok, lib = pcall(ffi.load, ' .. string.format("%q", tostring(path)) .. ')',
        'if not ok then io.write("?") return end',
        'local got = pcall(function() return lib[',
        string.format("%q", alias), ']() end)',
        'io.write(got and "1" or "0")',
    }, "\n")
    local file = os.tmpname()
    local handle = io.open(file, "wb")
    if not handle then return nil end
    handle:write(script)
    handle:close()
    local pipe = io.popen("'" .. interp .. "' '" .. file .. "' 2>&1")
    local out = pipe and pipe:read("*a") or ""
    if pipe then pipe:close() end
    os.remove(file)
    local answer = tostring(out):match("([01?])")
    if answer == "1" then return true end
    if answer == "0" then return false end
    return nil
end

-- The tag the module answers for the key it holds (ox_key_tag). nil means
-- "cannot tell": no ffi in the builder, or a module for another OS.
local function module_key_tag(path, names)
    local probe = module_probe(path, names)
    if not probe or probe.tag == 0 then return nil end
    return probe.tag
end

-- Where --native-secret auto leaves the key: next to the header it wrote, so a
-- tree that keeps its header elsewhere does not rewrite native/secret.key (and
-- does not hand the next build a key its module was never built with).
local function key_file_for(options)
    if options and options.native_secret_file then return options.native_secret_file end
    local header = (options and options.native_secret_header) or "native/ox_secret.h"
    local dir = header:match("^(.*)/[^/]*$")
    return (dir and dir ~= "" and (dir .. "/secret.key")) or "secret.key"
end

-- Ask the module which key it holds, once every rebuild has run. Done here and
-- not before the build: --native-names/--native-junk/--native-sealed/--native-embed
-- rebuild the module at the end, so anything asked earlier is about the file as
-- it was -- and a stale file is exactly what this check is for
-- (docs/audit-2026-12-02.md, 3.4). A module that cannot answer (no ffi, another
-- OS, a renamed export table) is not a reason to fail a build.
local function verify_native_key(options, names)
    if type(options) ~= "table" or not options.native_lib then return end
    local path = options.native_secret
    if path == "auto" then path = key_file_for(options) end
    if not path then return end
    local ok, secret = pcall(require("tools.native").read_secret, path)
    if not ok or type(secret) ~= "string" or #secret ~= 32 then return end
    local got = module_key_tag(options.native_lib, names)
    if not got or got == 0 then return end
    local want = key_tag(secret)
    if got ~= want then
        error(string.format(
            "native module: %s was built with key 0x%08x, this build uses 0x%08x. " ..
            "Either it was not rebuilt (`make` looked at timestamps), or another " ..
            "header wrote the key. Rebuild it (`make native-force`) or pass a " ..
            "matching --native-secret.", tostring(options.native_lib), got, want), 2)
    end
end

-- The payload digest the module carries (--native-payload), or nil when it
-- cannot tell. The builder writes the same number into ox_payload.inc, so after
-- the rebuild it asked for there is an answer to "did the compiler actually pick
-- that header up?": a `.so` that make considered up to date ships an artifact
-- that dies at start with "damaged payload", on the user's machine, with no clue
-- (docs/audit-2026-12-02.md, 3.4).
local function module_payload_digest(path, names)
    local probe = module_probe(path, names)
    -- 0 = ox_frames() answered: there is a payload to ask about. It also gives
    -- the frame count, which no caller needs yet; the digest is what pairs a
    -- module with the artifact built around it.
    if not probe or probe.rc ~= 0 then return nil end
    return probe.digest, probe.len
end

-- Offline lease compiled into the module (ox_build_expires()). Returns the
-- value and, when nothing could be read, why: "ffi" (the builder runs plain Lua,
-- so there is no module to ask -- best effort by definition), "load" (the
-- module is resolved at run time relative to the chunk, so this is not fatal
-- here) or "abi" (the module loaded but does not answer, which means it is not
-- the module this tool expects: that one is an error, not a silent skip).
local function module_expires(path, names)
    return module_symbol(path, names, "uint32_t", "ox_build_expires")
end

-- The ABI the artifact is compiled against is a constant in tools/luavm.lua, so
-- a stale module is only discovered at run time -- as "native module mismatch",
-- on the target machine, after the artifact has shipped. Ask the module here,
-- while it is still a build error. Returned nil means "cannot tell" (a module
-- for another OS, a builder without ffi): the artifact checks ox_abi() itself.
local function module_abi(path)
    local ok, ffi = pcall(require, "ffi")
    if not ok or type(ffi) ~= "table" then return nil, "no ffi in this builder" end
    pcall(ffi.cdef, "uint32_t ox_abi(void);")
    local loaded, lib = pcall(ffi.load, path)
    if not loaded then return nil, tostring(lib) end
    local got, value = pcall(function() return tonumber(lib.ox_abi()) end)
    if not got then return nil, tostring(value) end
    return value
end

-- The region table a module carries (--native-num), or nil when it cannot say.
-- Asked the same way as the payload digest: before the guard, because it hands
-- out no code and the question is about the file, not the environment.
local function module_num_digest(path, names)
    -- Asked in a child, for the reason module_probe documents: after a rebuild
    -- an in-process ffi.load() still answers for the module this process mapped
    -- first, which is exactly the module the rebuild replaced.
    local probe = module_probe(path, names)
    if not probe or probe.num_rc ~= 0 then return nil end
    return probe.num_digest
end

-- Whether the module carries a payload (--native-payload compiled into
-- ox_payload.inc). nil means "cannot tell": a module for another OS, or a
-- builder without ffi -- in that case the artifact's own check decides.
-- Does the module export ox_payload_mount? Asked in a child, like
-- module_probe_has: the verify runs right after a rebuild, and an in-process
-- load answers for the module this process mapped before the rebuild. The
-- child reads the symbol's address only -- calling it would need a blob.
-- --secure-online: is this the module this build just made? The one export
-- that answers it is ox_secure_payload_mount: a module compiled without
-- OX_SECURE_ONLINE has no such symbol, and every start would die at the mount
-- on a customer's machine. nil means "cannot tell" (foreign OS, no ffi).
local function module_has_secure_mount(path, names)
    local interp = probe_interpreter()
    if not interp then return nil end
    local alias = (names and names.ox_secure_payload_mount) or "ox_secure_payload_mount"
    local script = table.concat({
        'local ffi = require("ffi")',
        'local ok, lib = pcall(ffi.load, ' .. string.format("%q", tostring(path)) .. ')',
        'if not ok then io.write("?") return end',
        'pcall(ffi.cdef, "int ' .. alias ..
            '(const uint8_t*,size_t,const uint8_t*,const uint8_t*,const uint8_t*,size_t);")',
        'local got = pcall(function() return lib[' .. string.format("%q", alias) .. '] end)',
        'io.write(got and "1" or "0")',
    }, "\n")
    local file = os.tmpname()
    local handle = io.open(file, "wb")
    if not handle then return nil end
    handle:write(script)
    handle:close()
    local pipe = io.popen("'" .. interp .. "' '" .. file .. "' 2>&1")
    local out = pipe and pipe:read("*a") or ""
    if pipe then pipe:close() end
    os.remove(file)
    local answer = tostring(out):match("([01?])")
    if answer == "1" then return true end
    if answer == "0" then return false end
    return nil
end

local function module_has_mount(path, names)
    local interp = probe_interpreter()
    if not interp then return nil end
    local alias = (names and names.ox_payload_mount) or "ox_payload_mount"
    local script = table.concat({
        'local ffi = require("ffi")',
        'local ok, lib = pcall(ffi.load, ' .. string.format("%q", tostring(path)) .. ')',
        'if not ok then io.write("?") return end',
        'pcall(ffi.cdef, "int ' .. alias .. '(const uint8_t*,size_t);")',
        'local got = pcall(function() return lib[' .. string.format("%q", alias) .. '] end)',
        'io.write(got and "1" or "0")',
    }, "\n")
    local file = os.tmpname()
    local handle = io.open(file, "wb")
    if not handle then return nil end
    handle:write(script)
    handle:close()
    local pipe = io.popen("'" .. interp .. "' '" .. file .. "' 2>&1")
    local out = pipe and pipe:read("*a") or ""
    if pipe then pipe:close() end
    os.remove(file)
    local answer = tostring(out):match("([01?])")
    if answer == "1" then return true end
    if answer == "0" then return false end
    return nil
end

local function module_has_payload(path, names)
    return (module_symbol(path, names, "int", "ox_has_payload"))
end

-- Whether the module insists on a lease (OX_REQUIRE_ACTIVATION compiled into
-- ox_build.inc). Nothing else tells the two kinds apart: they have the same ABI
-- and the same exports, and a mismatch shows up as "bad payload" with no clue.
local function module_activation(path, names)
    return module_symbol(path, names, "int", "ox_require_activation")
end

-- The numbers the module was compiled with (grace, offline cap). They live in
-- the module, not in the artifact, so a module that was not rebuilt after
-- --activate-grace/--activate-offline says nothing and does nothing: it would
-- accept the cache forever while the build summary claims a cap. Returns nil for
-- "cannot tell" -- a module for another OS, or a builder without ffi.
local function module_activation_numbers(path, names)
    local grace = module_symbol(path, names, "uint32_t", "ox_activation_grace")
    local limit = module_symbol(path, names, "uint32_t", "ox_offline_limit")
    if not grace or not limit then return nil end
    return grace, limit
end

-- Build mark: twelve hex digits that identify this build, derived from the
-- source, the seed and the mode. Reproducible from the same inputs, distinct
-- between releases. It travels in the decoy manifest (see tools/ai.lua) and in
-- the zero width mark, so a leaked paste says which build it came from.
local function build_marks(seed, source, mode)
    local a, b = 2166136261, 2654435761
    local function mix(byte)
        a = (a * 16777619) % 4294967296
        a = (a + byte) % 4294967296
        b = (b * 16777619 + byte * 7) % 4294967296
    end
    mix(#source % 251)
    for i = 1, #source do mix(source:byte(i)) end
    mix((seed or 0) % 251)
    for i = 1, #mode do mix(mode:byte(i)) end
    -- The source fingerprint leaves the seed out on purpose: two releases built
    -- from the same file share it, so a leaked line can be tied to the source
    -- even after a few rebuilds.
    local h = 2166136261
    for i = 1, #source do h = (h * 16777619 + source:byte(i)) % 4294967296 end
    h = (h + #source) % 4294967296
    return {
        build = string.format("%08x%04x", a, math.floor(b / 65536)),
        batch = string.format("%06x", (b * 48271) % 16777216),
        source = string.format("%08x", h),
    }
end

local function build_mark(seed, source, mode)
    return build_marks(seed, source, mode).build
end
M.build_mark = build_mark
M.build_marks = build_marks

local function decoy_count(resolved, mode)
    -- VM builds get two manifests unless told otherwise: a release is what an
    -- automated reader is pointed at, and the block is cheap there. Source
    -- builds stay clean by default because they are the debugging form.
    local asked = resolved.ai_decoys
    if asked == nil then return mode == "vm" and 2 or 0 end
    return tonumber(asked) or 0
end

-- --mark-key: the vendor's signing key for the build mark (P7 in
-- docs/audit-2026-12-02.md). Any file of 16+ bytes; read as raw bytes, so a
-- hex-text key and a binary key both work.
local function mark_signing_key(resolved)
    if not resolved.mark_key then return nil end
    local file, err = io.open(resolved.mark_key, "rb")
    if not file then
        error("mark_key: cannot read " .. resolved.mark_key .. ": " .. tostring(err), 2)
    end
    local key = file:read("*a")
    file:close()
    if #key < 16 then
        error("mark_key: " .. resolved.mark_key .. " is shorter than 16 bytes", 2)
    end
    return key
end

-- Every mark one build carries: the ids from build_marks, the forced build id,
-- and -- with --mark-key -- the tag that makes the mark a claim instead of a
-- string. One table for the whole build, so the comment run and the stamp the
-- artifact prints always agree.
local function marks_for(resolved, source, mode)
    local marks = build_marks(resolved.seed, source, mode)
    if resolved.ai_mark then marks.build = resolved.ai_mark end
    if resolved.customer_code then marks.customer = resolved.customer_code end
    local key = mark_signing_key(resolved)
    if key then require("tools.ai").sign_marks(marks, key) end
    return marks
end

-- Decoy manifest for automated readers: comments only, so nothing in the
-- artifact's behaviour changes. `--ai-decoys N` prints N plausible build
-- manifests next to each other; the contradictions between them are the point
-- (see tools/ai.lua for what this does and does not do).
-- What the decoy layer reports: how many documents went in and which marks the
-- build carries (nil when the layer is off).
local function decoys_info(resolved, source, mode, marks)
    local count = decoy_count(resolved, mode)
    if count <= 0 then return 0, nil end
    return count, marks or marks_for(resolved, source, mode)
end

    -- LP_BUILD_MARK=1: the artifact prints its marks and exits (attribution that
    -- survives comment stripping). Escape style is per-build, so two builds
    -- share no long literal here.
local function stamp_prefix(resolved, marks)
    if not marks then return end
    local payload = string.format("LP7 %s %s %s %s %s\n", marks.build,
        marks.batch or "-", marks.source or "-", marks.tag or "-",
        marks.customer or "-")
    local name = "LP_BUILD_MARK"
    local state = 2166136261
    for i = 1, #payload do state = (state * 16777619 + payload:byte(i)) % 4294967296 end
    for i = 1, #name do state = (state * 16777619 + name:byte(i)) % 4294967296 end
    local function escaped(text)
        local out = {}
        for i = 1, #text do
            state = (state * 1103515245 + 12345) % 2147483648
            local byte = text:byte(i)
            -- A high bit, not the low one: the low bit of an LCG alternates
            -- the same way for every seed, which would make this block the one
            -- thing two builds spell identically.
            if math.floor(state / 4194304) % 2 == 0 then
                out[i] = string.format("\\%03d", byte)
            else
                out[i] = string.format("\\%d", byte)
            end
        end
        return table.concat(out)
    end
    local encoded_name, encoded_payload = escaped(name), escaped(payload)
    -- No comment above the block: a fixed line of prose would be the longest
    -- run two builds share, and the signature tests draw that line at 100 bytes.
    -- The behaviour is documented in docs/attribution.md instead.
    -- Short-circuited truthy references only (no `type` calls, no wrapped
    -- bodies): a host whose `os` table carries no `getenv` (Roblox Luau's
    -- does not), whose `io` has no `stderr`, or whose `stderr` has no
    -- `write` never indexes a missing member -- the mark just never prints.
    -- Kept as short as the safety allows: this prologue is verbatim in every
    -- release, so every additional fixed byte is shared by two builds.
    return table.concat({
        "if os and os.getenv and os.getenv(\"" .. encoded_name .. "\")==\"1\" then",
        "if os.exit and io and io.stderr and io.stderr.write then io.stderr:write(\"" .. encoded_payload .. "\") os.exit(0) end end",
        "", "",
    }, "\n")
end

-- Fixed file-scope names inside the hidden loader/decoder (__b64, __desc,
-- __dig, __unblob, __lz when the LZSS pair is emitted) would otherwise be the
-- one fingerprint every release shares: `local function __b64` in plain
-- text. Spelled per build: five names drawn from a build-seeded Park-Miller
-- stream and renamed on the whole artifact on exact-token boundaries -- the
-- frontier classes refuse a word char or underscore on either side, so a
-- neighbour like `__digests` is not a match, an escape byte `\\066` is not
-- a match, and an absent token is a no-op. Applied last, after the decoys
-- and the stamp, so the renamed text is exactly what reaches disk.
local LOADER_INTERN = { "__b64", "__desc", "__dig", "__unblob", "__lz" }
local function rename_loader_internals(output, seed, source, mode)
    local marks = build_marks(seed or 0, source, mode)
    local state = (tonumber(marks.batch, 16) or 1) % 2147483646 + 1
    local function draw()
        state = (state * 48271) % 2147483647
        return state
    end
    local alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    local used = {}
    local function fresh()
        for _ = 1, 200 do
            local len = 5 + draw() % 4
            local chars = {}
            for i = 1, len do local at = draw() % 36 + 1; chars[i] = alphabet:sub(at, at) end
            -- Front letter so the name can never be a Lua keyword, and one
            -- upper-case position so the file scope stays unremarkable.
            local first = draw() % 26 + 1
            chars[1] = ("abcdefghijklmnopqrstuvwxyz"):sub(first, first)
            local case_at = 2 + draw() % (len - 1)
            chars[case_at] = chars[case_at]:upper()
            local name = table.concat(chars)
            if not used[name] then used[name] = true; return name end
        end
        error("loader internals: could not draw a fresh name")
    end
    for _, old in ipairs(LOADER_INTERN) do
        local new = fresh()
        local pattern = "%f[%w_]" .. old .. "%f[^%w_]"
        output = (output:gsub(pattern, new))
    end
    return output
end

-- Names the artifact itself already shows -- its runtime locals -- for the
-- dynamic symbol map in the decoy paperwork (docs/anti-ai.md). Read from
-- the built output, never from the source: a VM build hides every source
-- identifier (tests/luaprotect.lua pins that), and names copied out of the
-- loader the reader is already looking at leak nothing new. Common globals
-- are skipped so the map lists this build's locals, not the standard library.
local RUNTIME_NAME_SKIP = {
    string = true, table = true, tonumber = true, tostring = true,
    select = true, ipairs = true, pcall = true, xpcall = true,
    rawget = true, rawset = true, coroutine = true,
}

local function runtime_names(output)
    local seen, names = {}, {}
    for name in output:sub(1, 6000):gmatch("local%s+([%a_][%w_]*)") do
        if #name >= 5 and not RUNTIME_NAME_SKIP[name] and not seen[name] then
            seen[name] = true
            names[#names + 1] = name
            if #names >= 10 then break end
        end
    end
    return names
end

local function decoy_prefix(output, resolved, source, mode, marks)
    local count = decoy_count(resolved, mode)
    local flood = (tonumber(resolved.ai_flood) or 0) > 0
    if count <= 0 and not resolved.ai_game and not resolved.ai_vm
        and not resolved.honeypot and not flood then return output end
    local ai = require("tools.ai")
    local _, given = decoys_info(resolved, source, mode, marks)
    -- decoys_info reports no marks when the paperwork is off; the caller has
    -- already computed them, and the game, VM, flood and honeypot tag need
    -- the salt either way.
    marks = given or marks
    -- Everything below is salted with the build id, so two programs built with
    -- the same seed do not share a decoy: the text a reader sees is per build,
    -- not per seed.
    local salt = tonumber(marks.build:sub(1, 8), 16) % 1048576
    -- The honeypot tag is recomputed by M.protect for info/CLI reporting from
    -- the same inputs (seed, salt); keep the two derivations in step.
    local honeytag = resolved.honeypot
        and ai.honeypot_tag((resolved.seed or 0) + 55555 + salt) or nil
    local parts = {}
    if count > 0 then
        parts[#parts + 1] = ai.documents({
            id = marks.build,
            marks = marks,
            seed = (resolved.seed or 0) + salt,
            count = count,
            unicode = resolved.ai_plain ~= true,
            game = resolved.ai_game == true,
            -- Dynamic decoys (docs/anti-ai.md): names from the artifact
            -- itself, roles and lines invented.
            symbols = runtime_names(output),
            honeypot = resolved.honeypot == true,
            honeytag = honeytag,
        })
        parts[#parts + 1] = ai.dead_code({ seed = (resolved.seed or 0) + 104729 + salt, count = count })
    elseif resolved.honeypot then
        -- No paperwork to carry the tag: a minimal escrow block does.
        parts[#parts + 1] = "--[==[ field escrow\n  break-glass tag " .. honeytag
            .. "  rotation on reissue\n]==]"
    end
    if resolved.ai_game then
        parts[#parts + 1] = ai.game({ seed = (resolved.seed or 0) + 31337 + salt })
    end
    if resolved.ai_vm then
        parts[#parts + 1] = ai.vm_decoy({ seed = (resolved.seed or 0) + 424243 + salt })
    end
    if flood then
        parts[#parts + 1] = ai.flood({ seed = (resolved.seed or 0) + 271828 + salt, count = tonumber(resolved.ai_flood) })
    end
    return table.concat(parts, "\n") .. "\n" .. output
end

-- --cover: ordinary module code above the artifact (tools/cover.lua). Comments
-- and locals only, drawn per build, so the artifact underneath is the same one
-- and two releases share no cover text. On in VM builds by default: the release
-- form is the one that gets skimmed, and source form is the debugging one.
local function cover_size(resolved, mode)
    if resolved.cover ~= nil then return resolved.cover end
    return mode == "vm" and "light" or "off"
end

local function cover_prefix(output, resolved, source, mode)
    local size = cover_size(resolved, mode)
    if size == "off" then return output, nil end
    local cover = require("tools.cover")
    local marks = build_marks(resolved.seed, source, mode)
    -- Salted with the build id, so the same seed on two programs still draws two
    -- different blocks: the cover is per build, not per seed.
    local salt = tonumber(marks.build:sub(1, 8), 16) % 1048576
    local text = cover.block({
        seed = (resolved.seed or 0) + salt + 7919,
        size = size,
    })
    -- The seam is the only new failure mode: a name the cover draws could clash
    -- with one the loader declares, or a body could come out one `end` short.
    -- Compiling the two together costs a millisecond at build time and catches
    -- it here instead of on the target.
    if not loadstring(text .. output) then
        error("cover: the block does not compile on top of the artifact; " ..
            "rebuild with --cover off and report this", 2)
    end
    return text .. output, {
        size = size,
        bytes = #text,
        lines = select(2, text:gsub("\n", "")),
    }
end

-- --stego shape: print the artifact the way ordinary Lua is printed
-- (tools/shape.lua). Layout only -- the artifact underneath is the same one, so
-- a build either runs both ways or it is a bug, and that is checked here rather
-- than discovered by a customer. Runs before decoy_prefix, so the manifests
-- stay comments at the top of the file.
local function apply_stego(output, resolved)
    if resolved.stego ~= "shape" then return output, nil end
    local shape = require("tools.shape")
    local skinned = shape.skin(output)
    if not loadstring(skinned) then
        error("stego: the reshaped artifact does not load; rebuild without --stego " ..
            "and report it (the pass only moves whitespace)", 2)
    end
    local metrics = shape.metrics(skinned)
    metrics.original_lines = shape.metrics(output).lines
    metrics.growth = #skinned / #output - 1
    return skinned, metrics
end

-- Read and validate a Windows dual-bitness pair (--native-lib32): one x64
-- DLL, one x86 DLL, assigned by PE machine type so the two flags cannot be
-- swapped by mistake. Both sides of the build (the embed path and the
-- secure_online sidecar path) run the same checks; the pair either is an
-- x64+x86 PE pair or the build refuses it.
local function read_module_bytes(path, what)
    local module_file, module_err = io.open(path, "rb")
    if not module_file then
        error(what .. " (" .. path .. "): " .. tostring(module_err), 2)
    end
    local data = module_file:read("*a")
    module_file:close()
    if not data or #data < 64 then
        error("native module looks empty: " .. path, 2)
    end
    return data
end

local function pe_pair_bytes(resolved, native_mod, what)
    what = what or "native_lib32"
    local bytes = read_module_bytes(resolved.native_lib, what)
    local bytes32 = read_module_bytes(resolved.native_lib32, what)
    local x64, x86 = 0x8664, 0x014c
    local mach = native_mod.pe_machine(bytes)
    local mach32 = native_mod.pe_machine(bytes32)
    if not mach then
        error("native_lib32 needs a Windows PE native_lib (no MZ/PE header): " ..
            resolved.native_lib, 2)
    end
    if not mach32 then
        error("native_lib32 must be a Windows PE module (no MZ/PE header): " ..
            resolved.native_lib32, 2)
    end
    if mach == mach32 then
        error(string.format("native_lib and native_lib32 are both PE machine 0x%04x; " ..
            "ship one x64 and one x86 DLL", mach), 2)
    end
    local by_mach = { [mach] = bytes, [mach32] = bytes32 }
    if not by_mach[x64] or not by_mach[x86] then
        error(string.format("unsupported PE machine pair 0x%04x/0x%04x " ..
            "(expected x64 0x8664 + x86 0x014c)", mach, mach32), 2)
    end
    return by_mach[x64], by_mach[x86]
end

-- Bytes of the module for --native-embed. Separate because with --native-runtime
-- the module only exists after the build that generates its header, so the same
-- helper runs between the two passes.
local function embed_native_module(native, resolved, native_mod)
    local function read_module(path)
        local module_file, module_err = io.open(path, "rb")
        if not module_file then
            error("native_embed needs the module at build time (" .. path .. "): " ..
                tostring(module_err), 2)
        end
        local data = module_file:read("*a")
        module_file:close()
        if not data or #data < 64 then
            error("native module looks empty: " .. path, 2)
        end
        return data
    end
    local bytes = read_module(resolved.native_lib)
    local bytes32
    if resolved.native_lib32 then
        -- The loader picks by ffi.arch: most Windows LuaJITs are 32-bit and
        -- refuse an x64 DLL outright, which used to surface as a bare
        -- "native module cannot be loaded".
        bytes, bytes32 = pe_pair_bytes(resolved, native_mod, "native_embed")
    end
    native.embedded = bytes
    if bytes32 then native.embedded32 = bytes32 end
    if native.embed_sign_seed then
        -- Only the public key is decided here. The signature itself is
        -- computed by the emitter (tools/luavm.lua), because it covers the
        -- packed text plus the runtime alphabet and the exact packed length
        -- that decide what that text decodes to -- and only the emitter knows
        -- those. Signing the packed form is what lets the loader verify before
        -- the LZSS reader touches the blob; see embed_sign_message there.
        -- A dual embed signs both DLLs (one signature per blob, same key).
        native.embed_pub = require("tools.ed25519").public_key(native.embed_sign_seed)
    end
    native.lib = resolved.native_lib:match("[^/\\]+$")
    native.temp_name = "ox_" .. native_mod.hex(native.salt) ..
        (resolved.native_lib:match("%.[%a]+$") or ".so")
    if bytes32 then
        native.temp_name32 = "ox_" .. native_mod.hex(native.salt) .. "32" ..
            (resolved.native_lib32:match("%.[%a]+$") or ".dll")
    end
end

-- --activate-url: the gate is compiled into the module, not written in Lua. The
-- builder writes native/ox_build.inc (activation on/off, grace, product tag and
-- the fingerprint of this very build) and rebuilds the module whenever the text
-- changes, so the binary and the artifact can never disagree about who has to
-- activate.

local ACTIVATION_INC = "native/ox_build.inc"

local function activation_inc(native)
    local function bytes(text)
        local out = {}
        for i = 1, #text do out[i] = string.format("0x%02x", text:byte(i)) end
        return "{" .. table.concat(out, ", ") .. "}"
    end
    if not native then
        return "/* generated by tools/luaprotect.lua: activation off */\n"
            .. "#define OX_REQUIRE_ACTIVATION 0\n"
    end
    return table.concat({
        "/* generated by tools/luaprotect.lua: rewritten on every build, do not edit */\n",
        "#define OX_REQUIRE_ACTIVATION 1\n",
        native.online and "#define OX_ONLINE_PAYLOAD 1\n" or "",
        -- --secure-online: the module opens the package and unpacks the frames,
        -- so it needs both the mode and the digest of the package (written by
        -- the first pass; the build rewrites this header and rebuilds once the
        -- package bytes exist).
        native.secure and "#define OX_SECURE_ONLINE 1\n" or "",
        native.secure and ("#define OX_BUILD_DIGEST "
            .. bytes(native.build_digest or ("\0"):rep(32)) .. "\n") or "",
        "#define OX_ACTIVATION_GRACE ", tostring(native.grace), "u\n",
        -- The cap is compiled into the module, like the grace: the Lua half of
        -- the artifact is the half an attacker rewrites.
        "#define OX_OFFLINE_LIMIT ", tostring(native.offline or 0), "u\n",
        "#define OX_BUILD_TAG ", bytes(native.tag), "\n",
        "#define OX_BUILD_FP ", bytes(native.fingerprint), "\n",
        -- 32 zero bytes is the module's default too: a build without a key asks
        -- for the HMAC only. A build with one refuses every unsigned lease.
        "#define OX_BUILD_ED_PUB ", bytes(native.sign_public or ("\0"):rep(32)), "\n",
    })
end

-- Returns the header path. Rewrites the file and rebuilds only when its text
-- changes, so a steady tree pays nothing and a mode switch pays one compile.
local function apply_native_activation(resolved, native)
    local path = resolved.activate_inc or ACTIVATION_INC
    local text = activation_inc(native)
    local current
    do
        local file = io.open(path, "rb")
        if file then current = file:read("*a"); file:close() end
    end
    if current == text then return path end
    if not native and current == nil then return path end
    local file, err = io.open(path, "wb")
    if not file then
        error("activate: cannot write " .. path .. ": " .. tostring(err) ..
            "\n(the header goes next to native/ox.c, so that directory must exist)", 2)
    end
    file:write(text)
    file:close()
    if not resolved.native_cc then
        error("activate: " .. path .. " changed, so the module has to be rebuilt; " ..
            "pass --native-cc (see docs/activation.md)", 2)
    end
    local ok = os.execute(resolved.native_cc)
    if not (ok == 0 or ok == true) then
        error("activate: `" .. resolved.native_cc .. "` failed, so the module was not " ..
            "rebuilt from " .. path, 2)
    end
    -- The rebuild has to consume the header just written: a command that builds
    -- some other module (or nothing) leaves the artifact gated in Lua only,
    -- which is exactly the fail-open this whole path exists to prevent. A module
    -- this builder cannot load at all (a Windows .dll cross-built on Linux, say)
    -- cannot answer either way: that is "cannot tell", the same verdict every
    -- other probe gives a foreign module, so it warns instead of refusing --
    -- the cc command is the build's own, and the artifact still checks the gate
    -- at run time on its target.
    local gate, gate_why = module_activation(resolved.native_lib, resolved.native_names_map)
    if native then
        -- A lease/activate build needs the gate compiled into the module. A
        -- module that loads and answers other than 1 still refuses.
        if gate ~= 1 then
            if gate == nil and (gate_why == "load" or gate_why == "ffi") then
                return path, "activate: cannot verify that " .. tostring(resolved.native_lib) ..
                    " compiled in the activation gate: this builder cannot load a module " ..
                    "for another OS" .. (gate_why == "ffi" and " (no ffi in the builder)" or "") ..
                    ". Make sure the --native-cc command rebuilds native/ox.c with " .. path ..
                    " next to it, and run the artifact once on the target OS before shipping"
            end
            error("activate: `" .. resolved.native_cc .. "` did not produce a module that " ..
                "requires activation: rebuild " .. tostring(resolved.native_lib) ..
                " from " .. path .. " (the header must sit next to native/ox.c)", 2)
        end
        return path
    end
    -- An offline build rewrote the header to activation-off: what must not ship
    -- is a module that still demands a lease (every start would die with "bad
    -- payload"), and the rebuild is the only thing that decides it. A module
    -- this builder cannot load cannot answer either way -- warn, the same
    -- verdict as above, and let the artifact check the gate at run time.
    if gate == 1 then
        error("activate: `" .. resolved.native_cc .. "` rewrote " .. path ..
            " to activation off, but " .. tostring(resolved.native_lib) ..
            " still requires activation: the rebuild did not take effect. " ..
            "Rebuild it (make native-force, or delete " .. tostring(resolved.native_lib) ..
            " and run make native)", 2)
    end
    if gate == nil and (gate_why == "load" or gate_why == "ffi") then
        return path, "activate: cannot verify that " .. tostring(resolved.native_lib) ..
            " no longer requires activation: this builder cannot load a module " ..
            "for another OS" .. (gate_why == "ffi" and " (no ffi in the builder)" or "") ..
            ". Make sure the --native-cc command rebuilds native/ox.c with " .. path ..
            " next to it, and run the artifact once on the target OS before shipping"
    end
    return path
end

-- The three headers below are written and then compiled into the module by
-- `--native-cc`. `make` decides by timestamps, and two headers written inside
-- the same second as a rebuild leave the second one looking older than the
-- module: the module comes back from the *first* header, every check below
-- catches it as stale, and the build fails for a combination that is perfectly
-- ordinary (--native-runtime with --native-payload, say). So the rebuild is one
-- helper, and it gets one retry with a header the module cannot consider old.
local function write_native_header(path, content, what)
    local file, err = io.open(path, "wb")
    if not file then
        error(what .. ": cannot write " .. path .. ": " .. tostring(err) ..
            "\n(the header goes next to native/ox.c, so that directory must exist)", 2)
    end
    file:write(content)
    file:close()
end

    -- `verify` runs after every rebuild attempt: nil = this module is mine,
    -- otherwise the error. The build command gains -DOX_HAS_NAMES when this build
    -- drew an export map; anything else is an error, not an uncallable module.
local function native_cc_for(resolved)
    local cc = resolved.native_cc
    -- A shipped module must not carry the -DOX_TEST entry points: they hand a
    -- caller the module's key material and force sensor verdicts, and they are
    -- exactly what `nm` would then show. The builder adds -DOX_HAS_NAMES to the
    -- command itself, so a command that already carries -DOX_TEST is refused
    -- rather than trusted.
    if cc and cc:find("OX_TEST", 1, true) then
        error("native_cc must not compile with -DOX_TEST: that ships the test entry " ..
            "points (ox_test_key reads this module's key, ox_test_tamper forces the " ..
            "sensor verdicts) in a release module. Drop it from the command; " ..
            "tests/native.lua builds its own module with it", 3)
    end
    -- --native-vm: the module has to be compiled with the macro, so that a
    -- missing header is the #error in ox.c instead of a silent plain module.
    -- `make native` needs no macro: the Makefile redraws the header and the
    -- module picks it up by presence (the rule above ox_vm.inc in the Makefile).
    if cc and resolved.native_vm and not cc:find("OX_VM", 1, true)
        and not cc:find("make", 1, true) then
        local before_vm = cc
        cc = cc:gsub("^(%s*cc%s+)", "%1-DOX_VM ", 1)
        if cc == before_vm then
            error("native_vm: the rebuild command `" .. tostring(before_vm) .. "` has to " ..
                "compile with -DOX_VM (or be `make native`, which redraws the header), " ..
                "otherwise a missing header would ship the plain module without a word", 3)
        end
    end
    if not cc or not resolved.native_names then return cc end
    if cc:find("OX_HAS_NAMES", 1, true) then return cc end
    if cc:find("make", 1, true) then
        local before = cc
        cc = cc:gsub("native%-force%s*$", "native-named")
        if cc == before then cc = cc:gsub("native()%s*$", "native-named") end
        if cc ~= before then return cc end
        error("native_names: the rebuild command `" .. tostring(cc) .. "` has to compile " ..
            "with -DOX_HAS_NAMES (or be `make native` / `make native-force`, which this " ..
            "builder turns into `make native-named`), otherwise the module keeps its plain " ..
            "ox_* exports and the artifact fails at start", 3)
    end
    if cc:find("%-o%s") then
        local before = cc
        cc = cc:gsub("^(%s*cc%s+)", "%1-DOX_HAS_NAMES ", 1)
        if cc ~= before then return cc end
    end
    error("native_names: the rebuild command `" .. tostring(cc) .. "` has to compile with " ..
        "-DOX_HAS_NAMES, otherwise the module keeps its plain ox_* exports and the artifact " ..
        "fails at start", 3)
end

-- Run the module compiler command, retrying with a one-second pause
-- for up to thirty seconds: a freshly written DLL is locked by
-- real-time AV scanning on Windows (cloud reputation lookup included),
-- and ld then fails to open its output ("cannot open output file ...
-- Permission denied") even though nothing is wrong with the build --
-- for seconds at a time, longer than a couple of quick retries. The
-- seal links back-to-back, and since the seal moved before the embed
-- capture, its first link now runs right after the runtime rebuild
-- instead of seconds later, straight into that window.
local function run_cc(cc)
    local deadline = os.time() + 30
    while true do
        local ok = os.execute(cc)
        if ok == 0 or ok == true then return true end
        if os.time() >= deadline then return false end
        local now = os.time()
        while os.time() == now do end
    end
end

local function rebuild_native(resolved, path, content, what, verify)
    write_native_header(path, content, what)
    if not resolved.native_cc then return end
    local function compile()
        local ok = run_cc(native_cc_for(resolved))
        if not (ok == 0 or ok == true) then
            error(what .. ": `" .. resolved.native_cc ..
                "` failed, so the module was not rebuilt from " .. path, 2)
        end
    end
    compile()
    local failure = verify()
    if not failure then return end
    -- Wait for the clock to move, then write the same header again: it is now
    -- strictly newer than the module the first attempt produced, whatever the
    -- filesystem's timestamp granularity happens to be.
    local now = os.time()
    while os.time() == now do end
    write_native_header(path, content, what)
    compile()
    failure = verify()
    if failure then error(failure, 2) end
end

-- --native-runtime: write the C header the module is rebuilt from. Returned
-- together with its text, so the second pass (needed when the module ships
-- inside the .lua) can prove the rebuild used exactly this header.
local function apply_native_runtime(resolved, native, info)
    if not (native and native.runtime) then return nil end
    local inc = info and info.native_inc
    if not inc then
        error("native_runtime: the emitter produced no header", 2)
    end
    local path = resolved.native_inc or "native/ox_rt.inc"
    rebuild_native(resolved, path, inc, "native_runtime", function()
        -- The module the artifact will talk to is the one just built: a lease
        -- that ran out in the tree would only show up as "damaged payload" on
        -- the target, so it is refused here instead.
        local expires = module_expires(resolved.native_lib, resolved.native_names_map)
        if expires and expires ~= 0 and expires <= os.time() then
            return "native_runtime: the module rebuilt by `" .. resolved.native_cc ..
                "` is already expired (check the build lease in your command)"
        end
        local abi = module_abi(resolved.native_lib)
        local wanted_abi = require("tools.luavm").NATIVE_ABI
        if abi and abi ~= wanted_abi then
            return string.format(
                "native_runtime: the module rebuilt by `%s` is ABI 0x%08x, expected " ..
                "0x%08x (is %s built from this tree?)", resolved.native_cc, abi, wanted_abi,
                tostring(resolved.native_lib))
        end
    end)
    return path, inc
end

-- --native-payload: write the C header the module is rebuilt from. Same shape as
-- the interpreter header above; the difference is what moves (the packed
-- payload instead of the interpreter) and that the module has to be rebuilt
-- before the artifact can run at all.
local function apply_native_payload(resolved, native, info)
    if not (native and native.payload) then return nil end
    local inc = info and info.payload_inc
    if not inc then
        error("native_payload: the emitter produced no header", 2)
    end
    local path = resolved.native_payload_inc or "native/ox_payload.inc"
    rebuild_native(resolved, path, inc, "native_payload", function()
        local abi = module_abi(resolved.native_lib)
        local wanted_abi = require("tools.luavm").NATIVE_ABI
        if abi and abi ~= wanted_abi then
            return string.format(
                "native_payload: the module rebuilt by `%s` is ABI 0x%08x, expected " ..
                "0x%08x (is %s built from this tree?)", resolved.native_cc, abi, wanted_abi,
                tostring(resolved.native_lib))
        end
        -- The rebuild has to consume the header: a command that builds some
        -- other module leaves every start of this artifact at "native module has
        -- no payload", which is exactly what the flag promises to avoid.
        if module_has_payload(resolved.native_lib, resolved.native_names_map) == false then
            return "native_payload: `" .. resolved.native_cc ..
                "` produced a module without the payload; rebuild " ..
                tostring(resolved.native_lib) .. " from " .. path
        end
        if (tonumber(resolved.payload_stages) or 1) > 1
                and module_has_mount(resolved.native_lib, resolved.native_names_map) == false then
            -- Staged payloads mount stage 2 over the compiled-in stage 1: a
            -- module rebuilt without OX_ONLINE_PAYLOAD has no mount entry
            -- point and every start dies in __lp_stage. When the answer
            -- cannot be had (nil) the check passes and the artifact still
            -- fails closed at that first mount.
            return "native_payload: " .. tostring(resolved.native_lib) ..
                " has no ox_payload_mount, but --payload-stages mounts" ..
                " stage 2 over the compiled-in stage 1; rebuild it" ..
                " (the header with OX_ONLINE_PAYLOAD is at " .. path .. ")"
        end
        -- Presence is not enough: the module can carry the payload of an older
        -- build and still export ox_payload. Ask which one it holds.
        local want = info and info.payload_digest
        if want then
            local got = module_payload_digest(resolved.native_lib, resolved.native_names_map)
            if got and got ~= want then
                return string.format(
                    "native_payload: %s still carries payload %d, this build is %d. `%s` " ..
                    "did not rebuild it from %s (make decides on timestamps: force it " ..
                    "with `make native-force`, or delete the module)", tostring(resolved.native_lib),
                    got, want, resolved.native_cc, path)
            end
        end
    end)
    return path, inc
end

-- The build key. `auto` is the per-build mode: a fresh 32-byte key goes into
-- the generated header and the module is rebuilt with it, so a leaked module
-- opens one artifact instead of every artifact that shares the key. The trade
-- is explicit: the module is per build, and the key file on disk is rewritten.
local function resolve_secret(resolved, warnings)
    local native_mod = require("tools.native")
    if resolved.native_secret == "auto" then
        local secret = native_mod.random_secret()
        local path = resolved.native_secret_header or "native/ox_secret.h"
        local file, err = io.open(path, "wb")
        if not file then
            error("native_secret auto: cannot write " .. path .. ": " .. tostring(err) ..
                "\n(the header goes next to native/ox.c, so that directory must exist)", 2)
        end
        file:write(native_mod.header(secret, { consts = resolved.native_constants }))
        file:close()
        -- The same key goes into the key file: a later build without
        -- --native-secret reads that file, and a header that says one thing
        -- while the file says another ends as "bad payload" at start.
        local key_path = key_file_for(resolved)
        local key_file = io.open(key_path, "wb")
        if key_file then
            key_file:write(secret)
            key_file:close()
        elseif warnings then
            warnings[#warnings + 1] = "native_secret auto: cannot write " .. key_path ..
                "; a later build without --native-secret will assume the old key"
        end
        local ok = os.execute(resolved.native_cc)
        if not (ok == 0 or ok == true) then
            error("native_secret auto: `" .. resolved.native_cc ..
                "` failed, so the module was not rebuilt from " .. path, 2)
        end
        if warnings then
            warnings[#warnings + 1] = "native_secret auto: " .. path .. " was rewritten with a " ..
                "fresh key and the module was rebuilt, so every other artifact that ships " ..
                tostring(resolved.native_lib) .. " stops opening (\"bad payload\"); keep one " ..
                "module per build"
        end
        return secret
    end
    local path = resolved.native_secret or "native/secret.key"
    local secret, err = native_mod.read_secret(path)
    if not secret then
        error("native module: " .. tostring(err) ..
            "\ncreate it with `luajit tools/native.lua gen " .. path ..
            "` and rebuild the module (see native/README.md)", 2)
    end
    local header = resolved.native_secret_header or "native/ox_secret.h"
    local header_probe = io.open(header, "rb")
    if header_probe then header_probe:close() end
    if resolved.native_constants or not header_probe then
        -- The masked tables are keyed by this secret, so with --native-constants
        -- the header that carries them is rewritten from it on the spot --
        -- before any rebuild, and only its salt changes from build to build.
        -- The secret itself does not move: an artifact built earlier still opens
        -- with the module this produces. A MISSING header is generated the same
        -- way (the generation is deterministic, so writing it cannot move a
        -- seal): the usual cc commands generate it themselves (the Makefile
        -- rule, build-windows.bat), but a bare --native-cc compile line -- a
        -- MinGW cross-compiler on Linux, say -- has nobody else to write it,
        -- and ox.c does not compile without it.
        local file, header_err = io.open(header, "wb")
        if not file then
            error("native secret header: cannot write " .. header .. ": " ..
                tostring(header_err) .. "\n(the header goes next to native/ox.c, so that " ..
                "directory must exist)", 2)
        end
        file:write(native_mod.header(secret, { consts = resolved.native_constants }))
        file:close()
    end
    return secret
end

-- --native-num: write the region table the module is rebuilt from. The table
-- carries the arithmetic of this build's numeric loops, masked with a key the
-- builder derived from the module secret, and the header is a prerequisite of
-- the module: a build that ignores it would run another build's regions against
-- these locals, which is a wrong answer rather than an error, so the digest is
-- asked back from the module after the rebuild.
local function apply_native_num(resolved, native, info, warnings)
    if not (native and native.num) then return nil end
    local inc = info and info.num_inc
    if not inc then
        -- A program with no numeric run worth handing over (no loop, only table
        -- work, every candidate too short) is an ordinary program: the flag says
        -- "use regions when there are some", not "there have to be some".
        if warnings then
            warnings[#warnings + 1] = "native_num: this program has no numeric region to " ..
                "compile into the module, so --native-num changes nothing here"
        end
        return nil
    end
    local path = resolved.native_num_inc or "native/ox_num.inc"
    rebuild_native(resolved, path, inc, "native_num", function()
        local abi = module_abi(resolved.native_lib)
        local wanted_abi = require("tools.luavm").NATIVE_ABI
        if abi and abi ~= wanted_abi then
            return string.format(
                "native_num: the module rebuilt by `%s` is ABI 0x%08x, expected " ..
                "0x%08x (is %s built from this tree?)", resolved.native_cc, abi, wanted_abi,
                tostring(resolved.native_lib))
        end
        local want = info and info.num_digest
        if want then
            local got = module_num_digest(resolved.native_lib, resolved.native_names_map)
            if got and got ~= want then
                return string.format(
                    "native_num: %s still carries region table %s, this build is %d. `%s` " ..
                    "did not compile %s into the module, so the artifact would run another " ..
                    "build's arithmetic", tostring(resolved.native_lib), tostring(got), want,
                    resolved.native_cc, path)
            end
        end
    end)
    return path, inc
end

-- --native-sealed needs the secret and the module path after every header has
-- been written, which is the end of M.protect (see the seal block there).
local pending_seal = nil
local seal_done = false

-- Seal the module file in place (two links through native_cc) and
-- clear the pending request. Runs before --native-embed captures
-- the module bytes (both embed paths below) and at the old place
-- for builds that do not embed: capturing first would ship a module
-- compiled against a stale ox_text.h from an earlier build, which
-- the runtime seal then refuses ("damaged payload") even though
-- the file left on disk here is sealed correctly.
local function run_pending_seal(info)
    if pending_seal then
        local seal = pending_seal
        pending_seal = nil
        local native_mod = require("tools.native")
        local function slurp()
            local file = io.open(seal.lib, "rb")
            local bytes = file and file:read("*a")
            if file then file:close() end
            return bytes
        end
        local function link(what)
            local ok = run_cc(seal.cc)
            if not (ok == 0 or ok == true) then
                error("native_sealed: `" .. tostring(seal.cc) .. "` failed (" .. what ..
                    ") -- if the output DLL is locked, close anything running it; " ..
                    "antivirus scanning a fresh build can hold it too", 2)
            end
        end
        local function put(bytes)
            local file, err = io.open(seal.path, "wb")
            if not file then
                error("native_sealed: cannot write " .. seal.path .. ": " .. tostring(err) ..
                    "\n(the header goes next to native/ox.c, so that directory must exist)", 2)
            end
            file:write(bytes)
            file:close()
        end
        -- Pass 1: the seals are there but empty, so the code is already the code
        -- the digests will describe -- only 64 bytes of .rodata change between
        -- the passes, and both digests have to come out identical, checked below.
        put(native_mod.text_header(slurp(), seal.secret, string.rep("\0", 32), string.rep("\0", 32)) or "")
        link("first pass, with an empty seal")
        local before = slurp()
        if not before then
            error("native_sealed: " .. tostring(seal.lib) .. " was not produced", 2)
        end
        local digest = native_mod.text_digest(before, seal.secret)
        if not digest then
            error("native_sealed: " .. tostring(seal.lib) .. " has no executable segment " ..
                "this builder can read (ELF64/Mach-O 64/PE only): nothing to seal", 2)
        end
        local slots = native_mod.data_slot_offsets(before, seal.secret)
        if not slots then
            error("native_sealed: cannot locate the seal slots in the first link -- "
                .. "the header changed shape between passes?", 2)
        end
        -- PE debug-directory stamps (link time, CodeView GUID) are the one
        -- per-link variance a PE carries even at fixed flags: blanked on
        -- both links and by the runtime check, like the Mach-O UUID.
        local zero_ranges = native_mod.pe_data_zero_ranges(before)
        local data_digest = native_mod.data_digest(before, seal.secret, slots, zero_ranges)
        if not data_digest then
            error("native_sealed: no non-executable segment to seal in the first link", 2)
        end
        put(native_mod.text_header(before, seal.secret, digest, data_digest))
        link("second pass, with the digests in the header")
        local after = slurp()
        if not after or native_mod.text_digest(after, seal.secret) ~= digest
                or native_mod.data_digest(after, seal.secret, slots, zero_ranges) ~= data_digest then
            -- Name the first hashed byte that moved: "non-deterministic
            -- build?" alone sends the user to their compiler flags blind.
            local function first_diff()
                local seg_b, seg_a = native_mod.exec_segment(before),
                    after and native_mod.exec_segment(after)
                if seg_b and seg_a and seg_b.bytes ~= seg_a.bytes then
                    for i = 1, math.min(#seg_b.bytes, #seg_a.bytes) do
                        if seg_b.bytes:byte(i) ~= seg_a.bytes:byte(i) then
                            return string.format("executable segment byte %d", i - 1)
                        end
                    end
                    return "executable segment length"
                end
                local segs_b, segs_a = native_mod.data_segments(before),
                    after and native_mod.data_segments(after)
                if segs_b and segs_a then
                    for idx, seg in ipairs(segs_b) do
                        local other = segs_a[idx]
                        if other and other.offset == seg.offset and other.size == seg.size then
                            local function zeroed(buf)
                                local chunk = buf:sub(seg.offset + 1, seg.offset + seg.size)
                                local function zero_range(off0, len)
                                    local rel = off0 - seg.offset
                                    if rel >= 0 and rel < seg.size then
                                        local upto = math.min(rel + len, seg.size)
                                        chunk = chunk:sub(1, rel) ..
                                            string.rep("\0", upto - rel) .. chunk:sub(upto + 1)
                                    end
                                end
                                for _, slot_off in ipairs(slots) do zero_range(slot_off, 32) end
                                for _, r in ipairs(zero_ranges) do zero_range(r.offset, r.size) end
                                return chunk
                            end
                            local cb, ca = zeroed(before), zeroed(after)
                            if cb ~= ca then
                                for i = 1, math.min(#cb, #ca) do
                                    if cb:byte(i) ~= ca:byte(i) then
                                        return string.format("data segment #%d at file offset 0x%x",
                                            idx, seg.offset + i - 1)
                                    end
                                end
                                return string.format("data segment #%d length", idx)
                            end
                        end
                    end
                end
                return "outside the hashed segments"
            end
            error("native_sealed: the second link changed the bytes the digests describe (" ..
                first_diff() .. "), so the seal would reject its own module " ..
                "(non-deterministic build?) -- " ..
                "rebuild without --native-sealed or fix the compiler flags", 2)
        end
        seal_done = true
    end
    if info and seal_done then
        info.native = info.native or {}
        info.native.sealed = true
        seal_done = false
    end
end



local function protect_impl(source, options)
    local cover_info
    assert(type(source) == "string", "source must be a string")
    local resolved = resolve_options(options, source)
    -- Things the build can tell the human but not refuse (see below).
    local warnings = {}
    if resolved.insecure_http then
        warnings[#warnings + 1] = "activate_url is plain HTTP off loopback "
            .. "(--allow-insecure-http): the lease travels as a bearer token in "
            .. "the clear -- fine on your own network, not for the internet"
    end
    if resolved.dialect_reason then
        warnings[#warnings + 1] = "dialect auto-detected as " .. resolved.dialect ..
            " (" .. resolved.dialect_reason .. "); pass --dialect " .. resolved.dialect ..
            " to pin it or --dialect lua51 to override"
    end

    -- Phase 2a, per-function VM tiers: `--@vm(secure|fast|none)`. Resolved on the
    -- author's source (line numbers are the author's lines; anti-tamper and dirt
    -- add no lines). Attribute-free builds find nothing here and take the
    -- untouched path.
    local tier_resolution
    do
        local vmannotate = require("tools.vmannotate")
        if vmannotate.scan(source) then
            local label = tostring(resolved.name or resolved.source_name or "input")
            if resolved.vm == "selective" or resolved.vm == "except" then
                error("--@vm cannot be combined with --vm " .. resolved.vm ..
                    ": two split mechanisms for one chunk. Use one or the other.", 2)
            end
            local vm_possible = resolved.vm ~= "off"
                and resolved.dialect ~= "luau" and resolved.dialect ~= "lua52"
                and resolved.dialect ~= "lua53" and resolved.dialect ~= "cfxlua"
            if not vm_possible then
                error("--@vm attribute on a build that never reaches the VM (vm = " ..
                    tostring(resolved.vm) .. ", dialect = " .. tostring(resolved.dialect) ..
                    "): the tiers are defined for the VM only, and this build has none. "
                    .. "Use --preset balanced (or --vm on), or drop the attribute.", 2)
            end
            local r, rerr = vmannotate.resolve(source, label)
            if not r and rerr then error(rerr, 2) end
            tier_resolution = r
            if r then resolved.tiers = r.intervals end
        end
    end

    -- --pdb (docs/pdb.md): the map describes VM prototypes, so it needs a build
    -- that has some, and it is keyed by ids the runtime assigns. Each refusal
    -- names the flag and the build that would have produced nothing usable
    -- rather than writing a map that is quietly wrong.
    if resolved.pdb then
        if resolved.vm == "off" then
            error("--pdb needs a VM build to describe (vm = off, preset "
                .. tostring(resolved.preset) .. "): a source build has no VM prototypes "
                .. "to map. Use --preset balanced (or --vm on), or drop --pdb.", 2)
        end
        if resolved.dialect ~= "lua51" then
            error("--pdb needs a Lua 5.1 VM build: dialect " .. tostring(resolved.dialect)
                .. " is compiled to source, so there are no VM prototypes to map.", 2)
        end
        if resolved.vm == "selective" or resolved.vm == "except" then
            error("--pdb cannot be combined with --vm " .. tostring(resolved.vm)
                .. ": the two halves are built and glued separately, and one map for the "
                .. "pair would attribute the host half's pcs to the virtualized one. "
                .. "Use --vm on.", 2)
        end
        local stages = math.floor(tonumber(resolved.payload_stages) or 1)
        if stages > 1 then
            error("--pdb cannot map a --payload-stages build (stages = " .. tostring(stages)
                .. "): a prototype's id is assigned when its stage mounts, so the ids in the "
                .. "map would not be the ones the runtime reports. Use one payload stage.", 2)
        end
    end

    -- --pdb-footer (docs/pdb.md §6): the runtime footer. It needs the same
    -- build --pdb needs -- a lua51 VM whose frames are the ones the map
    -- describes -- with one deliberate difference: a staged build may carry
    -- the footer (the footer prints what the runtime knows, and a stage-1 map
    -- is still what explain needs), so the stage rule above is not repeated
    -- here. Each refusal names this flag, not --pdb.
    require_boolean("pdb_footer", resolved.pdb_footer)
    if resolved.pdb_footer then
        if resolved.vm == "off" then
            error("--pdb-footer needs a VM build: a source build runs the host's interpreter "
                .. "and has no VM frame to report (vm = off, preset " .. tostring(resolved.preset)
                .. "). Use --preset balanced (or --vm on), or drop --pdb-footer.", 2)
        end
        if resolved.dialect ~= "lua51" then
            error("--pdb-footer needs a Lua 5.1 VM build: dialect " .. tostring(resolved.dialect)
                .. " is compiled to source, so there is no VM pc to print.", 2)
        end
        if resolved.vm == "selective" or resolved.vm == "except" then
            error("--pdb-footer cannot be combined with --vm " .. tostring(resolved.vm)
                .. ": the host half raises its own errors, and a footer on the pair would "
                .. "report a VM position for a line the VM did not run. Use --vm on.", 2)
        end
    end

    -- max + a module that is rebuilt on this machine: the module is the boundary,
    -- so it is exactly the thing that must not be shared between builds. A leaked
    -- .so then opens one artifact instead of every artifact the customer has
    -- (docs/audit-2026-12-02.md, P3). Explicit options win; --native-secret PATH
    -- keeps the old shared-key behaviour on purpose.
    if resolved.preset == "max" and resolved.native_cc and resolved.native_lib then
        if resolved.native_secret == nil then
            resolved.native_secret = "auto"
            warnings[#warnings + 1] = "max: a fresh secret per build (--native-secret auto); " ..
                "pass --native-secret PATH to share one module between builds"
        end
        if resolved.native_payload == nil and resolved.native_loader then
            resolved.native_payload = true
            warnings[#warnings + 1] = "max: the packed payload stays in the module " ..
                "(--native-payload); the .lua keeps the call and the digest"
        end
        if resolved.native_names == nil and resolved.native_junk == nil then
            warnings[#warnings + 1] = "max: --native-names and --native-junk are the " ..
                "expensive half of this (module per build, nothing to match on); " ..
                "they are not on by default because a module built with them answers " ..
                "only artifacts built with them; --native-bundle takes the whole set"
        end
    end

    -- Syntax errors have to point at the file the author wrote. The pipeline
    -- rewrites the source (junk blocks, number mangling, dirt) before the VM
    -- compiler sees it, so a compile error used to quote a column in a
    -- synthetic copy ("luavm:1:550: expected expression") instead of the
    -- author's line. The host parser is the same one the artifact has to
    -- satisfy, so it gets the first word.
    -- A dialect source is validated by the VM compiler below instead: the
    -- host parser cannot even lex its annotations, interpolation or hashes.
    if resolved.validate ~= false and resolved.dialect ~= "luau"
        and resolved.dialect ~= "lua52" and resolved.dialect ~= "lua53" and resolved.dialect ~= "cfxlua" then
        local checked = source
        if checked:sub(1, 3) == "\239\187\191" then checked = checked:sub(4) end
        if checked:sub(1, 1) == "#" then checked = checked:gsub("^[^\n]*\n", "") end
        local label = tostring(resolved.name or "input"):gsub("^=", "")
        local chunk, err = loadstring(checked, "@" .. label)
        if not chunk then
            error("input does not compile: " .. tostring(err), 2)
        end
    end

    if resolved.anti_tamper then
        local at = require("tools.luaobfuscator.antitamper").generate(resolved.seed or 1)
        if source:sub(1, 2) == "#!" then
            local nl = source:find("\n", 1, true)
            if nl then
                source = source:sub(1, nl) .. at .. " " .. source:sub(nl + 1)
            else
                source = source .. "\n" .. at
            end
        else
            source = at .. " " .. source
        end
    end

    -- The flags that only make sense with a payload are refused before the
    -- module is touched at all: otherwise a tree without native/secret.key
    -- answers "no such file" to a question that is really about the mode.
    -- (A "vm auto" build that later falls back to source mode is caught again
    -- by the same checks below, after the fallback.)
    if resolved.native_lib and resolved.vm == "off" then
        if resolved.native_loader then
            error("native_loader needs VM mode: there is no interpreter blob to unpack", 2)
        end
        if resolved.native_runtime then
            error("native_runtime needs VM mode: there is no interpreter to move", 2)
        end
        if resolved.native_payload then
            error("native_payload needs VM mode: there is no payload to move", 2)
        end
        if resolved.native_names then
            error("native_names needs VM mode: the renamed calls live in the VM loader", 2)
        end
        if resolved.native_marks then
            error("native_marks needs VM mode: the header is written and the module " ..
                "rebuilt in the VM path only", 2)
        end
        if resolved.native_junk then
            error("native_junk needs VM mode: the header is written and the module " ..
                "rebuilt in the VM path only", 2)
        end
        if resolved.native_cff then
            error("native_cff needs VM mode: the header is written and the module " ..
                "rebuilt in the VM path only", 2)
        end
        if resolved.native_embed then
            error("native_embed needs VM mode: the loader that unpacks the module " ..
                "is part of a VM build", 2)
        end
        if resolved.native_guard then
            error("native_guard needs VM mode: the guard is re-checked from the VM loop", 2)
        end
        if resolved.activate_url then
            -- The lease is checked by the loader of a virtualized build, and the
            -- gate itself lives behind ox_open(): a source-level artifact has
            -- neither, so it would ship with the activation requirement silently
            -- dropped (the module only guards the string key there).
            error("activate_url needs VM mode: a source-level build has no " ..
                "virtualized payload for the lease gate to hold", 2)
        end
    end

    local native
    if resolved.native_lib then
        local native_mod = require("tools.native")
        if resolved.native_lib32 and not resolved.native_embed then
            -- A sidecar dual pair (secure_online): the module travels beside
            -- the artifact, so the same x64+x86 PE checks run here instead of
            -- in embed_native_module. The loader picks the DLL by ffi.arch.
            pe_pair_bytes(resolved, native_mod, "native_lib32")
        end
        -- The export map is drawn and written before the secret is resolved:
        -- --native-secret auto recompiles the module on the spot, and with
        -- -DOX_HAS_NAMES in the command a missing ox_names.h is a compile
        -- error by design. The feature block below reuses this map; drawing
        -- it there (after the secret compile) only worked while a stale
        -- header from an earlier build happened to be lying around.
        local pre_names_map
        if resolved.native_names and resolved.native_names_from then
            -- --native-names-from: the map already exists, because the module it
            -- describes already exists (a script-built DLL, a module built on
            -- another machine). Read it, do not draw one, and do not touch the
            -- file: a builder that rewrote somebody else's header would pair the
            -- artifact with a map the module was never compiled with.
            local names_path = resolved.native_names_from
            local names_file, names_err = io.open(names_path, "rb")
            if not names_file then
                error("native_names_from: cannot read " .. names_path .. ": " ..
                    tostring(names_err) ..
                    "\n(it is written by `luajit tools/native.lua names`, or by a " ..
                    "--native-names build)", 2)
            end
            local text = names_file:read("*a")
            names_file:close()
            local map, why = native_mod.parse_names_header(text)
            if not map then
                error("native_names_from: " .. names_path .. " is not a generated name " ..
                    "map (" .. tostring(why) .. ")", 2)
            end
            pre_names_map = map
            resolved.native_names_map = pre_names_map
        elseif resolved.native_names then
            pre_names_map = native_mod.export_names()
            local names_path = resolved.native_names_header or "native/ox_names.h"
            local names_file, names_err = io.open(names_path, "wb")
            if not names_file then
                error("native_names: cannot write " .. names_path .. ": " ..
                    tostring(names_err) ..
                    "\n(the header goes next to native/ox.c, so that directory must exist)", 2)
            end
            names_file:write(native_mod.names_header(pre_names_map))
            names_file:close()
            resolved.native_names_map = pre_names_map
        end
        local secret = resolve_secret(resolved, warnings)
        -- --native-vm: the programs three of the module's decisions run in.
        -- Written here, before anything compiles -- the seal's two links and the
        -- names rebuild included -- because a module compiled with -DOX_VM and
        -- no header is a compile error by design, and a module compiled against
        -- a header from another secret runs a program it cannot decode: every
        -- seal would "differ" and every frame would decode to garbage (a
        -- damaged-payload refusal, correct but baffling). The header is keyed by
        -- the secret and always rewritten for the secret this build resolved.
        if resolved.native_vm then
            local path = resolved.native_vm_inc or "native/ox_vm.inc"
            local vm_file, vm_err = io.open(path, "wb")
            if not vm_file then
                error("native_vm: cannot write " .. path .. ": " .. tostring(vm_err) ..
                    "\n(the header goes next to native/ox.c, so that directory must exist)", 2)
            end
            vm_file:write(native_mod.vm_header(secret))
            vm_file:close()
        elseif resolved.native_cc then
            -- The other half of the same rule: a build that was not asked for
            -- the machine must not leave a header next to ox.c that the next
            -- compile would pick up through __has_include. Only when this build
            -- really compiles ox.c, so a plain artifact build cannot delete a
            -- file it never looked at.
            os.remove(resolved.native_vm_inc or "native/ox_vm.inc")
        end
        local salt = native_mod.new_salt()
        native = {
            -- Only the file name goes into the artifact: the loader looks next
            -- to the artifact first, so a release stays relocatable and the
            -- builder's directory layout never ends up in the .lua.
            lib = resolved.native_lib:match("[^/\\]+$"),
            -- The 32-bit twin of a Windows pair (sidecar builds ship both and
            -- the loader picks by ffi.arch; embedded builds carry the bytes).
            lib32 = resolved.native_lib32 and resolved.native_lib32:match("[^/\\]+$") or nil,
            lib_path32 = resolved.native_lib32,
            -- Kept only as the last candidate at run time (see the loader):
            -- trees that keep the module outside the artifact's directory.
            lib_path = resolved.native_lib,
            salt = salt,
            key_base = native_mod.kdf(secret, salt),
            -- Per-prototype key schedule. The base never leaves the module at
            -- run time, so the loader cannot decode a prototype without
            -- ox_step(); deleting that call leaves ciphertext behind.
            step_base = native_mod.step_base(secret, salt),
            -- --native-constants: the module this build ships hides the tables
            -- that name its algorithm. Checked against the file at the end of the
            -- build, because the flag is only worth anything if the rebuild
            -- actually happened.
            constants = resolved.native_constants,
            -- --native-embed-sign: the Ed25519 seed that signs the embedded
            -- module bytes, derived from the same build secret the module is
            -- compiled with. Whoever holds the secret can forge -- they own
            -- the build anyway; everybody else gets a blob they cannot swap.
            embed_sign_seed = resolved.native_embed_sign
                and require("tools.sha256").sha256(secret .. ":OXEMB") or nil,
        }
        if resolved.native_sealed then
            -- The seal links the module itself, so it has to link the same
            -- module the names rebuild produces: with --native-names the raw
            -- command carries no -DOX_HAS_NAMES and the seal passes would
            -- overwrite the renamed exports, leaving an artifact that calls
            -- lp<hex> names its module does not have.
            pending_seal = {
                lib = resolved.native_lib,
                cc = native_cc_for(resolved),
                path = resolved.native_sealed_header or "native/ox_text.h",
                secret = secret,
            }
        end
        if resolved.native_cff then
            -- The state numbers of the flattened key functions: per build, so the
            -- dispatcher's compare constants and the code around them differ every
            -- time, while the steps and their order stay exactly the same.
            native.cff = true
            local path = resolved.native_cff_header or "native/ox_hard.h"
            local file, err = io.open(path, "wb")
            if not file then
                error("native_cff: cannot write " .. path .. ": " .. tostring(err) ..
                    "\n(the header goes next to native/ox.c, so that directory must exist)", 2)
            end
            file:write(native_mod.hard_header())
            file:close()
        end
        if resolved.native_junk then
            -- Bytes that decide nothing and exist so that no two builds are the
            -- same file: a hash or a byte-pattern rule for "the module" does not
            -- survive a rebuild, while the format stays exactly the same.
            native.junk = true
            local path = resolved.native_junk_header or "native/ox_junk.h"
            local file, err = io.open(path, "wb")
            if not file then
                error("native_junk: cannot write " .. path .. ": " .. tostring(err) ..
                    "\n(the header goes next to native/ox.c, so that directory must exist)", 2)
            end
            file:write(native_mod.junk_header({ secret = secret }))
            file:close()
        end
        if resolved.native_marks then
            -- Only the mask: the marks themselves stay in ox.c, one character
            -- XORed with this byte each, and the module decodes them into a
            -- private buffer on first use. Nothing about the format changes, so
            -- a stale header is a weaker build, not a broken one.
            native.marks = true
            local path = resolved.native_marks_header or "native/ox_marks.h"
            local file, err = io.open(path, "wb")
            if not file then
                error("native_marks: cannot write " .. path .. ": " .. tostring(err) ..
                    "\n(the header goes next to native/ox.c, so that directory must exist)", 2)
            end
            file:write(native_mod.marks_header())
            file:close()
        end
        if resolved.native_literals then
            -- Every runtime string in ox.c is an OX_LIT site: with this header
            -- the module decodes its own literals from a table masked with this
            -- build's secret, so .rodata stops naming the registry path, the
            -- package magic, the HKDF separators and the machine-id files.
            -- The site list is read back out of ox.c, so the table cannot
            -- describe a literal the module no longer uses.
            native.literals = true
            local path = resolved.native_literals_inc or "native/ox_literals.inc"
            local src_path = "native/ox.c"
            local handle, src_err = io.open(src_path, "rb")
            if not handle then
                error("native_literals: cannot read " .. src_path .. ": " ..
                    tostring(src_err) ..
                    "\n(run the builder from the repository root: the table is " ..
                    "generated from the C file itself)", 2)
            end
            local source = handle:read("*a")
            handle:close()
            local ok_sites, sites, maxlen = pcall(native_mod.parse_literal_sites, source)
            if not ok_sites then
                error("native_literals: " .. tostring(sites), 2)
            end
            local file, err = io.open(path, "wb")
            if not file then
                error("native_literals: cannot write " .. path .. ": " .. tostring(err) ..
                    "\n(the header goes next to native/ox.c, so that directory must " ..
                    "exist)", 2)
            end
            file:write(native_mod.literals_header(secret, sites, maxlen))
            file:close()
        elseif resolved.native_cc then
            -- Nothing in this build wants the table, and a table left next to
            -- ox.c is not inert: __has_include picks it up, and one drawn for a
            -- different secret decodes garbage -- the module loads, ox_abi and
            -- ox_guard are fine, and ox_hwid quietly reports the wrong bytes.
            -- Same rule as ox_text.h and ox_payload.inc: a build that is not
            -- using the header does not leave one lying next to ox.c. Only when
            -- this build really compiles ox.c, so a plain artifact build cannot
            -- delete a file it never looked at.
            os.remove(resolved.native_literals_inc or "native/ox_literals.inc")
        end
        if resolved.native_mut then
            native.mut = true
            local path = resolved.native_mut_header or "native/ox_mut.h"
            local file, err = io.open(path, "wb")
            if not file then
                error("native_mut: cannot write " .. path .. ": " .. tostring(err) ..
                    "\n(the header goes next to native/ox.c, so that directory must exist)", 2)
            end
            file:write(native_mod.mut_header())
            file:close()
        end
        if resolved.native_names then
            -- The map was drawn and written above, before the secret compile;
            -- reusing it (instead of drawing a second one here) is what keeps
            -- the module recompiled at that point and the artifact in agreement.
            native.names = pre_names_map or native_mod.export_names()
            -- Same table, named for what it is: the post-build step asks the
            -- module by these names and must not confuse the map with the flag.
            native.names_map = native.names
            if not pre_names_map then
                local path = resolved.native_names_header or "native/ox_names.h"
                local file, err = io.open(path, "wb")
                if not file then
                    error("native_names: cannot write " .. path .. ": " .. tostring(err) ..
                        "\n(the header goes next to native/ox.c, so that directory must exist)", 2)
                end
                file:write(native_mod.names_header(native.names))
                file:close()
            end
            -- Probes and the activation gate read the map off `resolved`: they
            -- run in helper functions that only get that table.
            resolved.native_names_map = native.names
        end
        if resolved.activate_url then
            local tag = native_mod.tag_for(resolved.license_tag or "default")
            local bind = resolved.activate_bind or "build"
            local fingerprint
            if bind == "tag" then
                -- One lease for the whole product line: rebuilds do not void it.
                fingerprint = tag:sub(1, 8)
            else
                -- One lease per artifact: a lease does not travel to another build.
                fingerprint = native_mod.build_fingerprint(salt)
            end
            native.activate = {
                url = resolved.activate_url,
                grace = math.floor(tonumber(resolved.activate_grace) or 0),
                cache = resolved.activate_cache,
                offline = resolved.activate_offline or 0,
                transport = resolved.activate_transport or "ffi",
                bind = bind,
                tag = tag,
                fingerprint = fingerprint,
                sign_public = resolved.activate_sign_public,
                online = resolved.online_payload or nil,
                -- --secure-online: the emitter builds the LPACT2 client, and
                -- the package comes from the sibling /payload endpoint of the
                -- activation URL (checked below: the URL has to allow that).
                secure = resolved.secure_online or nil,
                payload_url = resolved.secure_online and secure_payload_url(resolved.activate_url) or nil,
                build_digest = nil,
            }
            if resolved.tamper_report then
                -- The build is named by its salt: it is per build, it is
                -- already in the artifact as the module salt, and the vendor
                -- logs it at build time next to the customer code.
                native.telemetry = {
                    url = resolved.activate_url,
                    transport = resolved.activate_transport or "ffi",
                    build = native_mod.hex(salt),
                    customer = resolved.customer_code or "-",
                }
            end
        end
        -- Before anything compiles: the header has to match the artifact that
        -- is about to be built, otherwise the module and the .lua disagree about
        -- who has to activate (and the mistake only shows at run time, as
        -- "damaged payload").
        local _, act_warning = apply_native_activation(resolved, native.activate)
        if act_warning then warnings[#warnings + 1] = act_warning end
        if resolved.native_cc and not resolved.native_runtime then
            -- Nothing is generated before the embedding, so the module can be
            -- rebuilt right here: a lease or a secret that went stale in the
            -- tree is fixed by the same command that makes the bytes.
            local ok = os.execute(resolved.native_cc)
            if not (ok == 0 or ok == true) then
                error("native_cc: `" .. resolved.native_cc ..
                    "` failed, so the module was not rebuilt before the build", 2)
            end
        end
        local expires, why = module_expires(resolved.native_lib, resolved.native_names_map)
        -- With --native-names the module on disk still has last build's export
        -- table (the rebuild happens at the end, once every header exists), so
        -- asking it by this build's name says nothing yet. The question is asked
        -- again by the wrapper, after the rebuild.
        local renamed = resolved.native_names and resolved.native_cc
        if why == "abi" and not renamed then
            if resolved.native_names_map then
                -- The module answered ox_abi (it loads) but not the name this map
                -- gives it: the header is not the one the module was built with.
                -- Saying "rebuild it" here would send the operator to the wrong
                -- file: the module is fine, the pairing is not.
                error(string.format(
                    "native module %s does not answer the names in %s: that header was " ..
                    "not the one this module was compiled with. Draw them together -- " ..
                    "`luajit tools/native.lua names %s` then compile the module with " ..
                    "-DOX_HAS_NAMES -- or pass the header from the build that made the module",
                    tostring(resolved.native_lib),
                    tostring(resolved.native_names_from or resolved.native_names_header
                        or "native/ox_names.h"),
                    tostring(resolved.native_names_header or "native/ox_names.h")), 2)
            end
            error(string.format(
                "native module %s does not report a build lease (ox_build_expires): " ..
                "rebuild it from this tree (make native)", tostring(resolved.native_lib)), 2)
        end
        if expires and expires ~= 0 then
            -- With --native-runtime the module is rebuilt after the header is
            -- written (apply_native_runtime), and that check happens there.
            if expires <= os.time() and not (resolved.native_cc and resolved.native_runtime) then
                error(string.format(
                    "native module expired on %s: rebuild it with a later lease " ..
                    "(make native EXPIRES=<unix time>)",
                    os.date("%Y-%m-%d %H:%M", expires)), 2)
            end
            native.expires = expires
        end
        -- A module from an older tree packages fine and then dies on the target
        -- with "native module mismatch" -- the one machine nobody can fix.
        -- `build-win.bat` used to keep an existing native\ox.dll, so this is the
        -- common way to get there; the artifact's own check stays as the last
        -- line for builds whose module cannot be loaded here (another OS).
        local abi, abi_why = module_abi(resolved.native_lib)
        local wanted_abi = require("tools.luavm").NATIVE_ABI
        -- With --native-names the module is rebuilt at the end of this build
        -- anyway, so whatever sits at that path now says nothing about what the
        -- artifact will get: the check runs again right after the rebuild.
        local rebuilt_here = resolved.native_cc and
            (resolved.native_runtime or resolved.native_names)
        if abi then
            if abi ~= wanted_abi and not rebuilt_here then
                error(string.format(
                    "native module %s is ABI 0x%08x, this builder needs 0x%08x: rebuild " ..
                    "it from this tree (make native; on Windows native\\build-windows.bat) " ..
                    "-- otherwise the artifact dies at start with \"native module mismatch\"",
                    tostring(resolved.native_lib), abi, wanted_abi), 2)
            end
        elseif abi_why ~= "no ffi in this builder" and not rebuilt_here then
            warnings[#warnings + 1] = "cannot check the ABI of " .. tostring(resolved.native_lib) ..
                " (" .. tostring(abi_why) .. "): a stale module would only fail on the " ..
                "target, as \"native module mismatch\""
        end
        if resolved.activate_url then
            -- Grace and the offline cap are compiled into the module: the header
            -- says what the run time expects, the module says what it will do. A
            -- module that was not rebuilt after --activate-grace/--activate-offline
            -- silently has neither, while the summary would claim both.
            local grace, limit = module_activation_numbers(resolved.native_lib,
                resolved.native_names_map)
            local want_grace = math.floor(tonumber(resolved.activate_grace) or 0)
            local want_limit = math.floor(tonumber(resolved.activate_offline) or 0)
            if grace and limit and (grace ~= want_grace or limit ~= want_limit) then
                error(string.format(
                    "native module %s was built with grace=%d offline=%d, this build asks " ..
                    "for grace=%d offline=%d: rebuild it (--native-cc \"make native-force\", " ..
                    "or delete %s and run make native) -- without the rebuild the cap and " ..
                    "the grace simply do not exist at run time",
                    tostring(resolved.native_lib), grace, limit, want_grace, want_limit,
                    tostring(resolved.native_lib)), 2)
            end
        end
        if module_activation(resolved.native_lib, resolved.native_names_map) == 1
            and not resolved.activate_url then
            -- The gate is inside the module, so this artifact dies at start with
            -- "bad payload" -- the exact symptom of a native/libox.so left over
            -- from an activation build (`make native` does not know the header
            -- was deleted, so it keeps the gated library).
            warnings[#warnings + 1] = "native module " .. tostring(resolved.native_lib) ..
                " requires activation (OX_REQUIRE_ACTIVATION=1) and this build does not " ..
                "ask for a lease: every start will end with \"bad payload\" unless that " ..
                "is intended. Rebuild it: make native-force (or delete " ..
                tostring(resolved.native_lib) .. " and run make native)"
        end
        if resolved.native_loader then
            -- The base32/xor/LZSS/digest layer is decoded by the module, so the
            -- artifact ships no decoder to read.
            native.loader = true
        end
        if resolved.native_runtime then
            -- --native-runtime: the interpreter itself moves into the module.
            -- Its blob is keyed by KDF(secret, salt) with a salt that only lives
            -- in the generated header, so the artifact cannot decode it and does
            -- not carry it: the module hands back the source text.
            native.runtime = true
            native.rt_salt = native_mod.new_salt()
            native.rt_key = native_mod.kdf(secret, native.rt_salt)
            if native.rt_key == native.key_base then
                -- Two different salts cannot collide except on a hash clash;
                -- refuse rather than ship a build whose interpreter key equals
                -- the payload key.
                error("native_runtime: derived key collides with the payload key; rerun", 2)
            end
        end
        if resolved.native_payload then
            -- --native-payload: the packed payload moves into the module. The
            -- artifact keeps the numbers it pairs with (length, digest) and the
            -- call, nothing else.
            native.payload = true
        end
        if resolved.online_payload then
            -- --online-payload: the payload stays on the server. The module
            -- is built with OX_ONLINE_PAYLOAD (ox_payload_mount) and no
            -- embedded blob; the loader fetches the blob with the lease and
            -- mounts it. info.payload_data carries the bytes to write out.
            native.online = true
        end
        if resolved.secure_online then
            -- --secure-online: the same online shape, but the blob is the
            -- encrypted package, the lease is LPACT2, and the module opens the
            -- frames. See secure_activation_stanza() in tools/luavm.lua.
            native.secure = true
        end
        if resolved.native_num then
            -- --native-num: the numeric regions of this build are compiled into
            -- the module, masked with a key derived from its secret, and the
            -- artifact runs them through ox_num() instead of interpreting them.
            -- The instructions stay in the payload as the fallback, so this buys
            -- speed, not secrecy -- docs/native-num.md says so in as many words.
            native.num = true
            -- --native-num-hide (native_num = "hide"): the regions whose entry
            -- reads the builder can prove numeric leave the payload. That is the
            -- secrecy half of P2 for the arithmetic, at the cost of the
            -- fallback -- a wrong module is then an error instead of a slow
            -- answer, and nothing may interrupt a region once it started.
            native.num_hide = (resolved.native_num == "hide") or nil
            native.num_salt = native_mod.new_salt()
            native.num_key = native_mod.kdf(secret, native.num_salt)
        end
        if resolved.native_guard then
            native.guard = true
            native.beat = true
        end
        if resolved.anti_reader then
            native.reader = true
            -- The wrappers are re-checked on every prototype decode; a beat
            -- makes the same check happen during long runs that decode nothing.
            native.beat = true
        end
        -- Literals are rebuilt by the module instead of string.char(): a hook
        -- on the string library then sees the interpreter work, not the text.
        -- On by default, since it costs one C call per literal.
        native.strings = resolved.native_strings ~= false
        if resolved.license then
            local sha256 = require("tools.sha256")
            local text = tostring(resolved.license)
            if text:sub(1, 1) == "@" then
                local file, file_err = io.open(text:sub(2), "rb")
                if not file then error("license: " .. tostring(file_err), 2) end
                text = file:read("*a")
                file:close()
            end
            -- A raw token is 64 arbitrary bytes, so it must be taken verbatim:
            -- stripping "whitespace" out of it would silently mangle bytes like
            -- \t or \n. Only the hex form may carry line breaks and spaces.
            local token
            if #text == native_mod.TOKEN_LEN then
                token = text
            else
                local hex = (text:gsub("%s", ""))
                if #hex == native_mod.TOKEN_LEN * 2 and hex:match("^%x+$") then
                    token = sha256.unhex(hex)
                else
                    error("license: expected 64 raw bytes or 128 hex characters, got " ..
                        #text .. " bytes", 2)
                end
            end
            local tag_label = resolved.license_tag or "default"
            -- Only the parts a builder can know: the machine binding belongs to
            -- the machine that runs the artifact, and tokens are usually issued
            -- for someone else's box.
            local ok, reason, layout = native_mod.verify_token(secret, token, tag_label, os.time())
            if not ok then
                error("license: " .. tostring(reason) ..
                    "\nissue a new one with `luajit tools/native.lua issue --tag " ..
                    tag_label .. " --days 30`", 2)
            end
            native.license = { token = token, tag = native_mod.tag_for(tag_label), pinned = layout.pinned }
            native.license_tag = tag_label
            -- Bind the payload key to the ticket that only a successful
            -- ox_check() can produce: deleting that call from the loader leaves
            -- the key without it and the payload dies as damaged.
            native.key_base = (native.key_base + native_mod.ticket(secret, token)) % native_mod.MOD
            native.beat = true
        end
        if resolved.native_embed then
            if native.runtime or native.payload then
                -- The module is rebuilt from the header this build generates, so
                -- the bytes to embed do not exist yet: the build runs twice (see
                -- apply_native_runtime + the second pass in protect()).
                native.deferred_embed = true
            else
                run_pending_seal()
                embed_native_module(native, resolved, native_mod)
            end
        end
        resolved.native = native
    end

    if resolved.online_payload and resolved.native_lib == nil then
        -- The pure-Lua twin of native.activate above: same tag/fingerprint
        -- minting (a lease issued for one path is honest on the other, the
        -- server cannot tell how the artifact checks it), but the public
        -- half of the issuer key rides along instead of a module secret.
        local native_mod = require("tools.native")
        local tag = native_mod.tag_for(resolved.license_tag or "default")
        local bind = resolved.activate_bind or "build"
        local fingerprint
        if bind == "tag" then
            fingerprint = tag:sub(1, 8)
        else
            fingerprint = native_mod.build_fingerprint(native_mod.new_salt())
        end
        resolved.pure_online = {
            url = resolved.activate_url,
            transport = resolved.activate_transport or "ffi",
            grace = math.floor(tonumber(resolved.activate_grace) or 0),
            cache = resolved.activate_cache,
            tag = tag,
            fingerprint = fingerprint,
            sign_public = resolved.activate_sign_public,
        }
    end

    local bind_roots
    if resolved.bind_auto or resolved.bind_roots ~= nil then
        bind_roots = resolved.bind_roots or M.host_roots(source)
        if #bind_roots == 0 then
            error("host binding: the source never dereferences a non-standard global " ..
                "(it only uses the Lua standard library); pass bind_roots or bind_probe", 2)
        end
        local tolerate = resolved.bind_tolerate or 0
        if tolerate >= #bind_roots then
            error("bind_tolerate must be smaller than the number of bound globals (" ..
                #bind_roots .. "): tolerating all of them removes the gate", 2)
        end
        resolved.bind_probe, resolved.bind_expect = M.bind_expression(bind_roots, tolerate)
    end

    -- A cache path that cannot work here is usually a typo, yet the same build
    -- may be made on a host where an installer creates that directory on the
    -- target machine: warn, do not refuse.
    if resolved.activate_cache then
        local dir = resolved.activate_cache:match("^(.*)[/\\][^/\\]*$") or "."
        local probe = (dir == "" and "/" or dir) .. "/.lua-protect-probe"
        local file = io.open(probe, "wb")
        if file then
            file:close()
            os.remove(probe)
        else
            warnings[#warnings + 1] = "activate_cache: cannot write into " ..
                (dir == "" and "/" or dir) .. ", so this build will never cache a " ..
                "lease there (a relative path is read on the user's machine, " ..
                "not on this one)"
        end
    end

    local dynamic_compiler = resolved.dynamic_compiler
    if dynamic_compiler == nil and resolved.vm ~= "off" then
        if resolved.dialect == "luau" or resolved.dialect == "lua52"
            or resolved.dialect == "lua53" or resolved.dialect == "cfxlua" then
            -- Dialect builds never embed the dynamic compiler: an explicit
            -- true is rejected above, and an unspecified one must stay off
            -- too -- leaving it nil would let the emitter's default embed
            -- it, and whether it then runs depends on the host build's
            -- loadstring compat macro. The mention scan itself is a Lua
            -- 5.1 lex, so it cannot decide this for dialect sources.
            dynamic_compiler = false
        else
            dynamic_compiler = mentions_dynamic_loading(source)
        end
    end

    -- max runs its decoy prototypes instead of only carrying them: executed
    -- bogus prototypes go through the real decode path, so neither a human
    -- nor a model reading the artifact can prune them by reachability alone.
    -- Defaulted here rather than in the preset table, because the preset
    -- also has to work with vm = "off" (see tests/luaprotect.lua); an
    -- explicit live_decoys = false still wins.
    if resolved.live_decoys == nil and resolved.preset == "max" and resolved.vm ~= "off" then
        resolved.live_decoys = true
    end

    if tier_resolution and #tier_resolution.none_top > 0 then
        -- top-level --@vm(none): splice the marked functions out of the VM.
        -- A --pdb-footer build prints the build's mark, so it is resolved here
        -- from the full source (the same call pdb_document makes) before the
        -- split leaves only the VM half of it in the emitter.
        if resolved.pdb_footer then resolved.pdb_footer_fp = marks_for(resolved, source, "vm").build end
        return protect_tiers(source, resolved, dynamic_compiler, warnings, tier_resolution)
    end

    if resolved.vm == "selective" or resolved.vm == "except" then
        return protect_selective(source, resolved, dynamic_compiler, warnings)
    end

    local fallback, shape_info
    if resolved.vm ~= "off" then
        -- One marks table per build, computed before the build so a
        -- --pdb-footer artifact can print the mark its map is keyed by. The
        -- value is a deterministic function of the seed, the source and the
        -- mode (plus --ai-mark / --mark-key), so hoisting it changes nothing
        -- for builds that do not ask for a footer.
        local marks = marks_for(resolved, source, "vm")
        if resolved.pdb_footer then resolved.pdb_footer_fp = marks.build end
        -- In VM builds the user's own strings live in the virtualized constant
        -- pool; the outer string pass only covers runtime literals (hex
        -- ciphertexts, error text, debug names). Decoding those per use is pure
        -- cost: __getconst memoizes the result anyway. Force lazy there.
        local output, info = build(source, resolved, true, dynamic_compiler, "lazy")
        if output then
            local inc_path, inc_text = apply_native_runtime(resolved, native, info)
            local pl_path, pl_text = apply_native_payload(resolved, native, info)
            if resolved.online_payload then
                local native_mod = require("tools.native")
                -- A stale ox_payload.inc from an earlier embedded build must
                -- not survive next to ox.c: __has_include would bake the old
                -- payload in and silently re-enable the shipped mode.
                os.remove(resolved.native_payload_inc or "native/ox_payload.inc")
                local blob = info.payload_data
                if not blob then
                    error("online_payload: the emitter produced no payload blob", 2)
                end
                local fp = (native and native.activate and native.activate.fingerprint)
                    or (resolved.pure_online and resolved.pure_online.fingerprint)
                local blob_path = resolved.online_payload_file
                    or ("payload-" .. native_mod.hex(fp) .. ".bin")
                local bf, berr = io.open(blob_path, "wb")
                if not bf then
                    error("online_payload: cannot write " .. blob_path
                        .. ": " .. tostring(berr), 2)
                end
                bf:write(blob)
                bf:close()
                warnings[#warnings + 1] = (resolved.secure_online
                    and "secure_online: package written to " or
                    "online_payload: payload blob written to ")
                    .. blob_path .. " -- copy it into the server's "
                    .. "ACTIVATION_PAYLOADS directory (the server names payloads "
                    .. "by build fingerprint: "
                    .. native_mod.hex(fp) .. ".bin)"
                if resolved.secure_online then
                    -- The module has to carry this package's digest, and the
                    -- digest only exists now that the package does: rewrite the
                    -- header and rebuild once, then check the module that came
                    -- back. Everything up to here was built against a header
                    -- with a zero digest, which refuses every mount -- so a
                    -- failure here is loud instead of showing up as a start-time
                    -- "damaged payload" on a customer's machine.
                    local digest = require("tools.sha256").sha256(blob)
                    native.activate.build_digest = digest
                    local _, secure_warning = apply_native_activation(resolved, native.activate)
                    if secure_warning then warnings[#warnings + 1] = secure_warning end
                    local has = module_has_secure_mount(resolved.native_lib,
                        resolved.native_names_map)
                    if has == false then
                        error("secure_online: " .. tostring(resolved.native_lib) ..
                            " has no ox_secure_payload_mount, so it was not rebuilt " ..
                            "with #define OX_SECURE_ONLINE 1 from native/ox_build.inc " ..
                            "(check that --native-cc builds native/ox.c in place)", 2)
                    elseif has == nil then
                        warnings[#warnings + 1] = "secure_online: cannot verify that " ..
                            tostring(resolved.native_lib) .. " was built with " ..
                            "OX_SECURE_ONLINE (this builder cannot load a module for " ..
                            "another OS); the build is complete, but run the artifact " ..
                            "once on the target before shipping"
                    end
                end
            end
            local num_path = apply_native_num(resolved, native, info, warnings)
            if (inc_path or pl_path or num_path) and native.deferred_embed then
                -- The module was rebuilt from the header above: embed that one
                -- and rebuild, so the shipped .lua carries a matching binary.
                -- The second pass reuses the seed the first one drew, so the
                -- interpreter header comes out identical; without --seed the key
                -- material is drawn fresh anyway, because a 31-bit seed is not a
                -- key and only the *structure* has to match here.
                if resolved.seed == nil then
                    resolved.seed = info.seed
                    resolved.entropy_keys = true
                end
                -- Seal first: the capture below must ship the sealed bytes.
                run_pending_seal(info)
                embed_native_module(native, resolved, require("tools.native"))
                native.deferred_embed = nil
                output, info = build(source, resolved, true, dynamic_compiler, "lazy")
                if not output then error("VM mode failed: " .. tostring(info), 2) end
                if inc_path and info.native_inc ~= inc_text then
                    error("native_runtime: the second pass produced a different header, so " ..
                        "the embedded module would not match " .. inc_path, 2)
                end
                if pl_path and info.payload_inc ~= pl_text then
                    error("native_payload: the second pass produced a different header, so " ..
                        "the embedded module would not carry this payload: " .. pl_path, 2)
                end
            end
            output, shape_info = apply_stego(output, resolved)
            output, cover_info = cover_prefix(output, resolved, source, "vm")
            -- `vm = "auto"` picks the mode here, after the source-rewriting
            -- flags were already accepted. Say which of them are not in the
            -- file; a warning is the only place left because the choice was
            -- never the user's (see resolve_options for the explicit case).
            for _, key in ipairs(SOURCE_ONLY) do
                if resolved[key] then
                    warnings[#warnings + 1] = "--" .. key:gsub("_", "-") ..
                        " only rewrites the source, and this build went to VM mode: " ..
                        "the flag changed nothing. Use --vm off to get it"
                end
            end
            -- One marks table per build: the zero width run in the comments, the
            -- stamp the artifact prints and a --pdb-footer artifact's footer all
            -- say the same thing (the table was built before the build above).
            output = decoy_prefix(output, resolved, source, "vm", marks)
            output = provenance_prefix(resolved, marks) .. stamp_prefix(resolved, marks) .. output
            output = rename_loader_internals(output, resolved.seed, source, "vm")
            local decoys = decoys_info(resolved, source, "vm", marks)
            local tier_note
            if tier_resolution then
                tier_note = {}
                for _, attribute in ipairs(tier_resolution.attributes) do
                    tier_note[#tier_note + 1] = { line = attribute.line, tier = attribute.tier,
                        name = attribute.name }
                end
            end
            return output, {
                mode = "vm",
                -- --pdb: the map the emitter collected, carried to the public
                -- info where M.protect turns it into the §2 document.
                pdb_map = info.pdb_map,
                string_mode = info.string_mode,
                vm_strings = resolved.vm_strings or "vm",
                cipher = info.cipher,
                literal_codes = info.literal_codes,
                seed = info.seed,
                strings = info.strings,
                bytes = #output,
                source_bytes = #source,
                dynamic_compiler = dynamic_compiler,
                bind_roots = bind_roots,
                bind_tolerate = resolved.bind_tolerate or 0,
                anti_emulator = resolved.anti_emulator,
                native = native,
                native_inc = inc_path,
                native_num_inc = num_path,
                num_regions = info.num_regions and #info.num_regions or 0,
                num_hidden = info.num_hidden or 0,
                fallback = nil,
                ai_decoys = decoys,
                ai_mark = marks and marks.build or nil,
                mark_tag = marks and marks.tag or nil,
                ai_marks = marks,
                stego = resolved.stego,
                shape = shape_info,
                cover = cover_info,
                tiers = tier_note,
                inline_stats = info.inline_stats,
                unroll_stats = info.unroll_stats,
                mba_stats = info.mba_stats,
                dialect = resolved.dialect, dialect_reason = resolved.dialect_reason,
                warnings = warnings,
            }
        end
        fallback = info
        if resolved.vm == "on" then
            error("VM mode failed: " .. tostring(fallback), 2)
        end
        if resolved.allow_fallback ~= true then
            -- Falling back used to be silent apart from one summary line (hidden
            -- by --quiet): a program with `goto` -- an ordinary `continue` --
            -- left as source obfuscation, 8 KB instead of 60 KB, and the build
            -- still said "done". The two are different products, so the build
            -- has to say which one it made.
            error("VM mode failed: " .. tostring(fallback) ..
                "\nThe build would fall back to source-level obfuscation, which is a " ..
                "different product (no virtualization, no payload). Pass " ..
                "--allow-fallback (option allow_fallback = true) to accept it, or fix " ..
                "the input (the error above says which construct the VM compiler " ..
                "refused).", 2)
        end
        if resolved.activate_url or resolved.license then
            -- A fallback is only a stronger obfuscation of the same program
            -- until a gate is involved: the activation exchange and the token
            -- check are emitted into the VM loader, so source mode would drop
            -- them and ship the artifact ungated. Refuse instead of degrading.
            error("VM mode failed, and the lease/token gate is only emitted into " ..
                "the VM loader: a source-level fallback would ship it unprotected: " ..
                tostring(fallback), 2)
        end
    end

    if resolved.bind_probe ~= nil then
        error("host binding (bind_probe) needs VM mode: the payload is virtualized, " ..
            "source-level obfuscation has nothing to gate", 2)
    end

    if resolved.precheck then
        error("precheck needs VM mode: the payload is virtualized, " ..
            "source-level obfuscation has nothing to gate", 2)
    end

    if resolved.tamper_probes then
        error("tamper-probes need VM mode: the payload is virtualized, " ..
            "source-level obfuscation has nothing to gate", 2)
    end

    if resolved.deser_vm then
        error("deser-vm needs VM mode: the payload is virtualized, " ..
            "source-level obfuscation has nothing to unpack", 2)
    end

    if resolved.anti_emulator then
        error("anti-emulator checks need VM mode: the payload is virtualized, " ..
            "source-level obfuscation has nothing to gate", 2)
    end

    -- Source mode has no payload, so there is nothing for ox_open to hold. It
    -- can still use the module for the one key it does need: the string
    -- decoder's. Then the artifact carries no key at all (see native/README.md).
    if resolved.native_lib then
        if resolved.native_loader then
            error("native_loader needs VM mode: there is no interpreter blob to unpack", 2)
        end
        if resolved.native_runtime then
            error("native_runtime needs VM mode: there is no interpreter to move", 2)
        end
        if resolved.native_payload then
            error("native_payload needs VM mode: there is no payload to move", 2)
        end
        if resolved.native_names then
            error("native_names needs VM mode: the renamed calls live in the VM loader", 2)
        end
        if resolved.native_embed then
            error("native_embed needs VM mode: the loader that unpacks the module " ..
                "is part of a VM build", 2)
        end
        if resolved.native_guard then
            error("native_guard needs VM mode: the guard is re-checked from the VM loop", 2)
        end
        if resolved.anti_reader then
            error("anti_reader needs VM mode: a source build has no payload to " ..
                "protect and no step schedule to poison", 2)
        end
        local native_mod = require("tools.native")
        local secret = resolve_secret(resolved, nil)
        local salt = native_mod.new_salt()
        resolved.native_key = {
            lib = resolved.native_lib,
            salt = salt,
            words = native_mod.strkey(secret, salt),
        }
    end

    local output, info = build(source, resolved, false, dynamic_compiler)
    if not output then
        error("obfuscation failed: " .. tostring(info), 2)
    end
    output, shape_info = apply_stego(output, resolved)
    output, cover_info = cover_prefix(output, resolved, source, "source")
    local marks = marks_for(resolved, source, "source")
    output = decoy_prefix(output, resolved, source, "source", marks)
    output = provenance_prefix(resolved, marks) .. stamp_prefix(resolved, marks) .. output
    output = rename_loader_internals(output, resolved.seed, source, "source")
    local decoys = decoys_info(resolved, source, "source", marks)
    return output, {
        mode = "source",
        string_mode = info.string_mode,
        seed = info.seed,
        strings = info.strings,
        bytes = #output,
        source_bytes = #source,
        bind_roots = bind_roots,
        bind_tolerate = resolved.bind_tolerate or 0,
        cipher = info.cipher,
        literal_codes = info.literal_codes,
        fallback = fallback,
        native_key = resolved.native_key and resolved.native_key.lib or nil,
        ai_decoys = decoys,
        ai_mark = marks and marks.build or nil,
        mark_tag = marks and marks.tag or nil,
        ai_marks = marks,
        stego = resolved.stego,
        shape = shape_info,
        cover = cover_info,
        inline_stats = info.inline_stats,
        unroll_stats = info.unroll_stats,
        mba_stats = info.mba_stats,
        dialect = resolved.dialect, dialect_reason = resolved.dialect_reason,
        warnings = warnings,
    }
end

    -- --native-names rebuilds the module at the end, after the artifact and
    -- its headers exist, so one compile carries names + runtime + payload.
    -- The public entry point: the same build, plus the post-build step below.
---@param options table|nil
---@return string output
---@return table info  { mode, string_mode, seed, strings, bytes, fallback }
-- The §2 document (docs/pdb.md): the build's own mark, the seed-independent
-- source mark, and one entry per prototype — its definition line, a sparse
-- pc -> line:col map, and the local/upvalue names the artifact stores as
-- `(stripped)`. Built here rather than in the emitter because the emitter does
-- not know the entry path, and because nothing in it may reach the artifact.
-- `built_at` is stamped again by whoever writes the file (the CLI does), so two
-- writes of the same build differ only in that field.
local function pdb_document(raw, options, source, info)
    if type(raw) ~= "table" then return nil end
    local seed = (info and info.seed) or tonumber(options.seed) or 0
    local marks = build_marks(seed, source, "vm")
    local file = options.entry or options.name or "input"
    -- Rebuilt field by field rather than passed through: the collector hands
    -- over more than §2 spells (instruction counts, for the sanity checks), and
    -- a map that leaks whatever the emitter happened to keep is how an internal
    -- detail ends up in a file on the server.
    local protos = {}
    for id, proto in pairs(raw) do
        if type(proto) == "table" and type(proto.defined) == "table" then
            local pcs = {}
            for token, entry in pairs(proto.pc or {}) do
                if type(entry) == "table" and tonumber(token) then
                    pcs[token] = { file = file, line = entry.line, col = entry.col }
                end
            end
            local locals_map, upvalues = {}, {}
            for slot, name in pairs(proto.locals or {}) do locals_map[slot] = name end
            for index, name in pairs(proto.upvalues or {}) do upvalues[index] = name end
            protos[id] = {
                -- §2: `name` when the source named the definition, absent
                -- otherwise (the chunk and anonymous closures have no name to
                -- record, and none is invented).
                name = proto.name,
                defined = { file = file, line = proto.defined.line },
                stage = proto.stage or 1,
                pc = pcs,
                locals = locals_map,
                upvalues = upvalues,
            }
        end
    end
    return {
        version = 1,
        -- The mark the artifact itself carries: --ai-mark relabels the build
        -- record, so it relabels the map that points at it. Without one it is
        -- build_marks().build, which is what activation compares.
        fp = (info and info.ai_mark) or marks.build,
        source_mark = marks.source,
        built_at = os.time(),
        entry = file,
        options = {
            preset = options.preset or "balanced",
            dialect = (info and info.dialect) or options.dialect or "lua51",
            stages = math.floor(tonumber(options.payload_stages) or 1),
            seed = seed,
        },
        protos = protos,
    }
end

function M.protect(source, options)
    local output, info = protect_impl(source, options)
    -- --pdb: hand back the §2 document, or nothing at all when the build had no
    -- VM prototypes to describe (the CLI says so instead of writing an empty
    -- map). The raw collector state never leaves this function.
    if info and type(options) == "table" and options.pdb then
        info.pdb = pdb_document(info.pdb_map, options, source, info)
        info.pdb_map = nil
    end
    if info and type(options) == "table" then info.provenance = options.provenance end
    if info and type(options) == "table" then info.ai_game = options.ai_game end
    if info and type(options) == "table" then info.ai_flood = options.ai_flood end
    if info and type(options) == "table" then info.ai_vm = options.ai_vm end
    if info and type(options) == "table" then info.honeypot = options.honeypot end
    -- The planted honeypot tag, recomputed from the same inputs decoy_prefix
    -- used (resolved seed is info.seed; the salt comes from the build id).
    if info and options and options.honeypot and info.ai_mark
        and (info.mode == "vm" or info.mode == "source") then
        local salt = tonumber(info.ai_mark:sub(1, 8), 16) % 1048576
        info.honeypot_tag = require("tools.ai").honeypot_tag((info.seed or 0) + 55555 + salt)
    end
    local names = info and info.native and info.native.names
    -- The map the module was built with: `names` above only says the flag was
    -- on. Every probe after the rebuild has to ask by these names, and the old
    -- code passed the boolean instead, so each question read the plain symbol
    -- and the answer was "no such function" -- which is what the misleading
    -- "does not answer ox_build_expires" warning came from.
    local names_map = info and info.native and info.native.names_map
    local marks = info and info.native and info.native.marks
    local junk = info and info.native and info.native.junk
    local cff = info and info.native and info.native.cff
    local mut = info and info.native and info.native.mut
    local names_from = type(options) == "table" and options.native_names_from or nil
    -- A script-built (or otherwise pre-built) renamed module needs no compile
    -- here; it needs the pairing checks below and nothing else.
    if (names and not names_from) or marks or junk or cff or mut then
        local cc = type(options) == "table" and options.native_cc or nil
        local lib = type(options) == "table" and options.native_lib or nil
        -- One definition of "the command that builds a renamed module": the
        -- rebuilds that happen inside protect_impl use the same helper.
        if names then
            cc = native_cc_for({ native_cc = cc, native_names = true })
        end
        info.warnings = info.warnings or {}
        local function warn(text) info.warnings[#info.warnings + 1] = text end
        local ok = os.execute(cc)
        if not (ok == 0 or ok == true) then
            -- Name the flag that asked for the rebuild and say what the module is
            -- now missing: the three headers fail in ways that look alike here.
            local which, missing
            if names then
                which, missing = "native_names", "the names this artifact calls" ..
                    " (ox_abi still answers, so the artifact would fail on a missing" ..
                    " symbol rather than on a version)"
            elseif marks then
                which, missing = "native_marks", "the mask its marks are stored under"
            elseif junk then
                which, missing = "native_junk", "the junk table"
            elseif mut then
                which, missing = "native_mut", "the mutated sensor fold"
            else
                which, missing = "native_cff", "the state numbers of the flattened keys"
            end
            error(which .. ": `" .. tostring(cc) .. "` failed, so " .. tostring(lib) ..
                " does not export " .. missing, 2)
        end
        local abi, abi_why = module_abi(lib)
        local wanted = require("tools.luavm").NATIVE_ABI
        if abi then
            if abi ~= wanted then
                error(string.format(
                    "native_names: the module rebuilt by `%s` is ABI 0x%08x, this builder " ..
                    "needs 0x%08x: is %s built from this tree?", tostring(cc), abi, wanted,
                    tostring(lib)), 2)
            end
        elseif abi_why ~= "no ffi in this builder" then
            warn("native_names: the header was written and the module rebuilt, but its " ..
                "ABI cannot be checked here (" .. tostring(abi_why) .. "): a module from " ..
                "another tree would only fail on the target, as \"native module mismatch\"")
        end
        -- Did the rename actually land? A module built without -DOX_HAS_NAMES
        -- still exports `ox_open`, and the artifact then calls `lp<hex>` and dies
        -- on the target with a missing symbol. Ask the file itself, in a child,
        -- for the name the artifact is going to use: if it does not answer, the
        -- rebuild did not carry the map and this build must stop here.
        if names and names_map and lib then
            local alias = names_map.ox_build_expires
            if alias then
                -- Asked in a child: an in-process ffi.load() answers for the
                -- module this process mapped first, which is exactly the file
                -- the rebuild just replaced.
                local answered = module_probe_has(lib, names_map, alias)
                local leaked = module_probe_has(lib, nil, "ox_build_expires")
                if answered == false and leaked == true then
                    error("native_names: " .. tostring(lib) .. " was rebuilt without " ..
                        "native/ox_names.h (its exports are still the plain ox_* names), " ..
                        "so the artifact would call " .. tostring(alias) .. " and fail at " ..
                        "start. `" .. tostring(cc) .. "` has to compile with -DOX_HAS_NAMES " ..
                        "-- `make native-named` does", 2)
                end
            end
        end
    -- Ask ox_build_expires itself: module_expires reports a plain 0 both for
    -- "no lease" (the default) and "cannot tell"; only a missing symbol is an error.
        local _, why = module_expires(lib, names_map)
        if why == "abi" and not module_symbol(lib, names_map, "uint32_t", "ox_build_expires") then
            warn("native_names: " .. tostring(lib) .. " does not answer ox_build_expires " ..
                "after the rebuild (built without -DOX_BUILD_EXPIRES?), so an expired " ..
                "module would not refuse to open")
        end
    end
    run_pending_seal(info)
    if info and info.native and info.native.constants then
        -- The flag only buys what the file on disk shows: a module that was not
        -- rebuilt (or a `native_cc` that compiles another ox.c) keeps the stock
        -- tables and the artifact would be shipped with the old signature, while
        -- the summary claims otherwise. Ask the bytes, not the flag.
        local lib = type(options) == "table" and options.native_lib or nil
        local file = lib and io.open(lib, "rb")
        local bytes = file and file:read("*a")
        if file then file:close() end
        local found = require("tools.native").consts_found(bytes)
        if not bytes then
            info.warnings = info.warnings or {}
            info.warnings[#info.warnings + 1] = "native_constants: cannot read " ..
                tostring(lib) .. " to check that the constants are gone"
        elseif #found > 0 then
            error("native_constants: " .. tostring(lib) .. " still contains " ..
                table.concat(found, ", ") .. " -- `" .. tostring(options.native_cc) ..
                "` did not compile the masked header (a different ox.c? a module left " ..
                "behind?), so nothing was hidden", 2)
        end
    end
    verify_native_key(options, names)
    return output, info
end

-- A flat list of 142 flags is a wall. `--help` prints the group a first build
-- needs plus an index, `--help GROUP` prints one group, `--help all` prints
-- everything. The flags themselves never depend on the grouping.
local USAGE_HEADER = [[
Usage: luaprotect <input.lua> [-o output.lua] [options]
       luaprotect - -o output.lua          (input from stdin)
       luajit tools/luaprotect.lua ...     (from a checkout, same CLI)

  `-` as the input reads stdin. Without -o the artifact goes to stdout, so
  `luaprotect a.lua > dist/a.lua` works and the summary goes to stderr.
  Exit codes: 0 built, 1 build failed, 2 bad usage.
]]

local USAGE_GROUPS = {
    {
        key = "build",
        summary = "input, output, preset, budget: what a first build needs",
        lines = [[
  --preset fast|balanced|max   starting point (default: balanced)
  --vm auto|on|off|selective|except
                             VM virtualization policy (default: auto).
                             selective: only functions marked
                             `-- luaprotect: vm` are virtualized, the rest of the
                             chunk stays plain Lua at host speed.
                             except: the whole chunk is virtualized except the
                             functions marked `-- luaprotect: plain`.
  --vm-fns a,b,c              mark functions by name (selective: lift these,
                             except: keep these out) instead of the comments
  --allow-fallback             if the VM cannot take the input, build the
                             source-level artifact instead of failing. Without
                             this flag such a build is an error: a silent
                             fallback is a different product, not a slower one
  --seed N                    reproducible build (still not a secret)
  --junk N                    decoy blocks, 0..100
  --junk-protos N             unreachable decoy prototypes (default: 6% of protos, max 16)
  --live-decoys               run those decoys once, after the chunk returns: same
                             decode path, sandbox environment, instruction cap, so
                             a trace no longer separates them from real code.
                             VM mode, needs decoys (--junk-protos > 0).
                             On by default in --preset max
  --no-live-decoys            turn the decoy pass off (including in max)
  --layers N                  chained payload layers, 1..8 (default: 3)
  --payload-stages N          nested payload stages, 1..8 (default: 1 = off):
                             stage N carries N+1 as data frames behind a
                             bootstrap chunk, so the program exists only
                             while the previous stage runs; ~1.0x size per
                             level. Needs the payload in the module (or
                             --online-payload) to mount the next stage over
                             the current one; plain builds parse instead
  --dialect DIALECT           source dialect: auto (default), lua51, lua52,
                             lua53, luau or cfxlua. `auto` -- and omitting
                             the flag -- detects only obvious signs outside
                             strings/comments: Luau types, interpolation,
                             `continue`, compound assignment; CfxLua
                             `<const>`/`<close>` and backtick hashes; Lua
                             5.3 `//` and `0b...`; `\u{...}` escapes;
                             *.luau / fxmanifest.lua file names;
                             unmistakable host APIs (Instance.new,
                             Citizen.). Anything else stays lua51, exactly
                             as before, and an explicit --dialect always
                             wins over detection. Luau sources are parsed
                             with types erased (annotations, generics,
                             casts) and lowered to the VM. CfxLua adds Lua
                             5.4 semantics and backtick joaat hashes.
                             VM mode only for non-lua51 dialects.
  --name NAME                 source name embedded in runtime errors
  --line-numbers exact|proto|none  error line detail (default: proto)
  --payload-frames N          minimum payload frames (default: 1)
  --payload-frame-bytes N     plaintext budget per frame (default: 16384, 0 = no cap)
  --quiet                     no summary line on stderr
  --version                   print the builder version and exit
  -h, --help                  show this help
]],
    },
    {
        key = "vm",
        summary = "the virtualized interpreter: strings, opcodes, dispatch",
        lines = [[
  --string-mode lazy|inline|cache  lazy memoization (default), per-use or startup cache
  --max-steps N               VM instruction budget (VM mode only)
  --code-cache N              decoded prototypes kept in memory (0 = all, default
                             256; native step builds always keep all of them)
  --vm-strings vm|const       VM string layout: masked pool with the STR handler
                             (default) or plain constants -- debug only, literals
                             travel unpooled
  --string-cache N            decoded literals kept in memory, 0 = none (default 64)
  --bind-strings              bind VM string decryption to a per-run word drawn
                             at startup (a heap address and the wall clock).
                             The arithmetic is exact for any drawn magnitude.
                             A consistency link and speed bump, not a secret
                             -- see docs/api.md for the honest accounting.
                             Lua-side decoder only; the --native-strings C
                             reader is not covered. On by default in the max
                             preset; off in fast and balanced unless requested
  --no-bind-strings           opt out of the max preset's --bind-strings default
  --stateful-decode           chain the string-decode pad through a per-run
                             rolling state instead of a position-only pad.
                             A consistency link and replay barrier, not a
                             secret -- see docs/api.md. Lua-side decoder
                             only; --native-strings is not covered. Composes
                             with --bind-strings (chained, bind first). On by
                             default in the max preset; off in fast and
                             balanced unless requested. Dynamic-mount
                             constants are outside the chain
  --no-stateful-decode        opt out of the max preset's --stateful-decode default
  --bind-digest               fingerprint every runtime slice's compiled
                             function at build time; at startup the artifact
                             dumps the function the host loads and compares.
                             A missing/constant dump (a patched host) or a
                             slice that does not match poisons the payload
                             key: the run ends at the frame reader as the
                             ordinary damaged payload, never a clean run. A
                             foreign-cell host (dumps differ but work, e.g. a
                             different LuaJIT major build) is refused loudly,
                             naming the flag. On by default in the max preset,
                             and only where every condition below holds; off
                             in fast and balanced unless requested. lua51
                             only, hidden runtime required, Lua frame provider
                             required; refuses --vm off/selective/except,
                             native_loader/native_runtime/native_payload,
                             online builds and payload_stages > 1. GLua hosts
                             are excluded (their dump environment differs);
                             rebuild without the flag there
  --no-bind-digest            opt out of the max preset's --bind-digest default
  --string-cipher NAME       stream cipher for the artifact's string decoder:
                             auto (default, drawn per build), chacha or xtea
  --string-literal NAME      how ciphertext is written as a Lua literal:
                             auto (default, drawn per build), esc (\ddd), raw,
                             split (chunks joined with ..) or mixed
  --no-encrypt-strings        keep string literals in clear text
  --no-rename-locals          keep local/parameter names
  --no-mangle-numbers         keep integer literals as-is
  --no-shuffle-blocks         keep VM basic blocks in order
  --no-superops               keep one VM instruction per primitive (fused
                             opcodes are on by default)
  --dispatch auto|tree|table|chain
                             opcode dispatch: tree = balanced comparison
                             tree over scattered keys (what balanced pins);
                             auto = the seed picks the family per build
                             (what max pins); table = threaded handler
                             table (alias: ret): per-slot handler functions
                             that tail-call the fetch step, so there is no
                             central switch to pattern-match; chain = flat
                             1..N chain, for measurements
  --proto-chain                encrypt each prototype under a key derived from
                             the previous one's plaintext: ids decode in order
                             only (default on in max, off elsewhere)
  --no-proto-chain             disable the chain
  --self-hash N                re-hash a slice of the runtime's own bytecode
                             every N VM instructions (0 = off, max preset: 131072;
                             measured on a 3M-iteration loop: +5% at 131072,
                             cheaper at 262144 -- the check walks one slice)
  --dirt off|light|heavy       junk and constant entanglement injected into the
  --split-strings              split long string literals before encryption
  --opaque-predicates          inject deterministic opaque-predicate branches
  --cff                        wrap plain code in a state-machine dispatcher
  --proxify                    wrap local constant initializers in a proxy
                             program before virtualization, so it survives a
                             lift (default: light with balanced/max, off with fast)
                             These four rewrite the source, so they need
                             --vm off: a VM build compiles the program itself
                             and never ships that text (refused, not ignored)
  --inline                     small-function inlining: rewrite local-function
                             call sites to the callee's body (opt-in, off by
                             default; never implied by a preset). Any small
                             pure-looking single-function candidate qualifies;
                             the build inlines where semantics are preserved
                             exactly: capture reads are snapshotted at the call
                             site, assignments stay where they are, and a call
                             whose expansion cannot be expressed safely is
                             refused and counted in the build report
                             (inline_stats on the info table). VM builds inline
                             at compile time; --vm off builds inline the AST
                             and print it back (lua51 dialect only); NONE-tier
                             functions are inlined into their source half.
                             The build report shows candidates / inlined / slots
  --no-inline                  cancel --inline
  --unroll                     numeric-for unrolling: rewrite numeric for
                             loops whose trip count is a compile-time
                             constant (opt-in, off by default; never implied
                             by a preset). Trip counts <= 8 are eliminated;
                             larger ones keep a strided main loop and a
                             short epilogue. Bounds must be integer literals
                             (or -/+ of one); the loop variable is rebound to
                             a fresh local per copy, so assignments and
                             closures capture exactly as before; `return` is
                             always safe; `break` is re-homed by wrapping the
                             region in a block. Bodies with `goto`, a label
                             or `continue`, oversized bodies and trip counts
                             over 10^7 are refused and counted in the build
                             report (unroll_stats on the info table). VM
                             builds unroll at compile time; --vm off builds
                             unroll the AST and print it back (lua51 dialect
                             only); NONE-tier halves unroll into their source
                             half. Inline runs before unroll; the order is
                             fixed. The build report shows loops / unrolled
  --no-unroll                  cancel --unroll
  --mba                        mixed boolean-arithmetic rewriting: rewrite
                             provably-integer subexpressions whose operands
                             are int32-range (opt-in, off by default; never
                             implied by a preset) using exact MBA identities
                             so the emitted arithmetic no longer agrees with
                             its inputs. Refusals (non-int32 operands,
                             shifts, over-range constants, impure operands
                             after an impurity in the same statement, and
                             hosts that cannot spell bitwise operators --
                             the plain lua51 source half) are counted and
                             refused, never approximated. VM builds rewrite
                             at compile time and the emitted operators map
                             to the bitwise opcodes; --vm off builds rewrite
                             the AST and print it back (lua51 dialect only;
                             only the bnot identity is printable there, the
                             rest are counted skipped_dialect); NONE-tier
                             halves rewrite into their source half. Inline,
                             then unroll, then mba; the order is fixed.
                             The build report shows the rewrite counts
                             (mba_stats on the info table).
  --no-mba                    cancel --mba
  --no-dynamic-compiler       drop the embedded dynamic compiler (VM mode)
]],
    },
    {
        key = "look",
        summary = "what the file looks like and how a build is identified",
        lines = [[
  --cover off|light|full       ordinary-looking module code (a settings table and
                             a few helpers) above the artifact, with the packed
                             blobs introduced as assets. Locals only, drawn per
                             build, no runtime cost. Default: light in VM builds,
                             off in source builds. It does not hide anything that
                             was not hidden before -- it only stops the first
                             glance from saying "packed blob"
  --stego shape|off           print the artifact as ordinary-looking Lua: block
                             indentation, no 40 KB line, long literals split
                             into `..`-joined rows, body framed as a module with
                             one entry point. Layout only; costs about 5% size
                             (docs/shape.md)
  --ai-decoys N               prepend N decoy build manifests (comments) and a
                             per-build mark; default 2 in VM mode, 0 for
                             source builds (docs/anti-ai.md)
  --ai-mark HEX              force the twelve hex digit build id (default: from
                             the build inputs)
  --no-ai-decoys              same as --ai-decoys 0
  --ai-plain                  keep those manifests pure ASCII (no lookalikes)
  --ai-game                   also prepend a playable attract-mode tetris the
                             artifact never calls; the decoy paperwork notes
                             the field escrow it holds (docs/anti-ai.md)
  --no-ai-game                turn the decoy game off
  --ai-flood N                prepend N unused asset-index entries (plausible
                             data a reader or parser has to chew through;
                             0..20000, default 0; docs/anti-ai.md)
  --ai-vm                     also prepend a readable decoy bytecode VM (never
                             called): the outer layer a reader lifts first is
                             a fake (docs/anti-ai.md)
  --no-ai-vm                  turn the decoy VM off
  --honeypot                  plant a break-glass canary tag in the decoy
                             paperwork (printed at build time): register it as
                             ACTIVATION_HONEYPOT_TAGS and its presentation
                             alerts you (docs/anti-ai.md)
  --no-honeypot               plant no canary tag
  --provenance TEXT           prepend your ownership line (one printable line,
                             <=160 bytes) plus the build record to the artifact:
                             a commercial release says whose it is first
                             (docs/anti-ai.md)
  --mark-key PATH             sign the build mark with this key (16+ bytes); the
                             tag proves a leaked build is yours, --read-mark checks it
  --customer TAG              per-buyer fingerprint: a hash of the label is
                             mixed into the seed (every seed-driven choice in
                             the artifact is this buyer's) and carried in the
                             signed mark, so a leaked copy names its buyer;
                             --read-mark prints the code. The label itself is
                             never embedded
  --read-mark FILE            print the build mark of FILE and stop: reads the
                             comment run, else asks the artifact (LP_BUILD_MARK=1)
]],
    },
    {
        key = "bind",
        summary = "binding the artifact to its host",
        lines = [[
  --bind-auto                  unknown-host binding: gate the payload on the globals
                             the script itself dereferences (no API names needed)
  --bind-roots a,b,c           explicit list of host globals to gate on (implies
                             --bind-auto); true only where all of them exist
  --bind-tolerate N            allow N of the bound globals to be missing (default 0)
  --bind-probe EXPR            Lua expression evaluated in the host at startup;
                             its value is mixed into the payload key (VM only)
  --bind-expect VALUE          value EXPR must produce; anything else leaves the
                             payload undecodable (rebuild when the game updates)
  --precheck a,b,c             name functions the host must produce the same
                             answer for at startup; their return values are
                             mixed into the payload key (VM, secure tier only)
  --tamper-probes a,b,c        name host-behaviour probes the host must pass
                             at startup; their observed answers are mixed
                             into the payload key (VM, secure tier only)
  --deser-vm                   the loader rebuilds its tables by running a
                             small serialized loader program from the payload
                             itself (VM, secure tier only)
]],
    },
    {
        key = "native",
        summary = "the native key holder and the checks that live in C",
        lines = [[
  --native-lib PATH            native key holder (ox.so/ox.dll); the payload key
                             lives there, not in the artifact. With --vm off it
                             holds the string decoder's key instead
  --native-lib32 PATH          32-bit (x86) Windows module paired with the
                             64-bit --native-lib (ox.dll + ox32.dll from the
                             Windows build scripts): the loader picks by host
                             bitness, because most Windows LuaJITs are 32-bit
                             and refuse an x64 DLL. Embedded builds carry both
                             inside the artifact; sidecar builds ship both DLLs
                             next to it (--secure-online does the same)
  --native-bundle             the whole native set in one switch: loader,
                             payload and runtime in the module, guard, sealed,
                             per-build names/marks/junk/mutated fold/CFF,
                             anti-reader and anti-emulator on, a fresh secret
                             per build and a small code cache. Explicit flags
                             win; needs --native-lib and --native-cc, because
                             the module is rebuilt around generated headers
  --native-sealed             seal the module's own code: the build links it twice
                             and writes the HMAC of its executable segment into
                             native/ox_text.h, so ox_guard() catches a byte patched
                             on disk before the process started, not just one
                             patched after load (needs --native-cc; that command
                             must call the compiler, not `make native`, because
                             the builder links twice itself)
  --native-sealed-header PATH where --native-sealed writes the digest
                             (default: native/ox_text.h, next to ox.c)
  --native-cff                flatten the two key functions into state machines
                             whose state numbers are drawn per build
                             (native/ox_hard.h, needs --native-cc): the order lives
                             in a dispatcher, not in the layout of the function
  --native-cff-header PATH    where --native-cff writes them
                             (default: native/ox_hard.h, next to ox.c)
  --native-constants          hide the tables that identify the algorithm: ChaCha's
                             sigma, SHA-256's K and IV are stored masked with a
                             keystream derived from the secret (in ox_secret.h)
                             and rebuilt once at startup (needs --native-cc). A
                             stock module answers "ChaCha20 + SHA-256" to a byte
                             scan; this one has the constants nowhere in the file
  --native-junk               write random bytes into the module (native/ox_junk.h,
                             needs --native-cc): no two builds are the same file,
                             so a hash or a byte-pattern rule stops matching
  --native-junk-header PATH   where --native-junk writes them
                             (default: native/ox_junk.h, next to ox.c)
  --native-marks              store the module's protocol marks and anti-debug
                             needles under a mask drawn per build
                             (native/ox_marks.h, needs --native-cc): `strings`
                             then finds no LP1/lua-protect/frida in the .so
  --native-marks-header PATH  where --native-marks writes the mask header
                             (default: native/ox_marks.h, next to ox.c)
  --native-literals           move the module's own string literals out of
                             .rodata (native/ox_literals.inc, needs --native-cc):
                             the registry path, the package and HKDF separators
                             and the machine-id files become a table masked with
                             this build's secret, decoded into the caller's stack
                             at each use. `strings` stops being a table of
                             contents; a plain `make native` still builds the
                             literals straight from ox.c
  --native-literals-inc PATH  where --native-literals writes the table
                             (default: native/ox_literals.inc, next to ox.c)
  --native-mut                draw the sensor fold's arithmetic per build
                             (native/ox_mut.h, needs --native-cc): the
                             multipliers a verdict folds through and the key
                             finaliser constants differ on every build, so a
                             worked-out fold does not transfer to the next
                             customer's module. The clean case is untouched
  --native-mut-header PATH    where --native-mut writes the arithmetic
                             (default: native/ox_mut.h, next to ox.c)
  --native-vm                 run the seal compare, the frame decision and the
                             lease decision inside a small bytecode machine
                             instead of C branches (native/ox_vm.inc, needs
                             --native-cc): the programs and this build's opcode
                             alphabet are drawn from the secret and masked with
                             the numeric-table keystream, so the .so carries no
                             loop to read and two builds share no opcode bytes.
                             A VM build has no fallback: no header, no module
  --native-vm-inc PATH        where --native-vm writes the programs
                             (default: native/ox_vm.inc, next to ox.c)
  --native-names              draw the module's export names per build and
                             compile them in (needs --native-cc): the .so stops
                             saying ox_open/ox_step, and two builds have nothing
                             in common to match on. ox_abi keeps its name
  --native-names-header PATH  where --native-names writes that header
                             (default: native/ox_names.h, next to ox.c)
  --native-names-from PATH    pair this artifact with a module built earlier:
                             read the export map out of PATH instead of drawing
                             one, and rebuild nothing (no --native-cc needed).
                             This is how a script-built DLL pairs: the script
                             draws the map with `tools/native.lua names` and
                             compiles it in, the artifact is built from the same
                             file. A map that does not belong to the module, or
                             one that misses a call this build makes, stops the
                             build here instead of at the target
  --native-secret PATH|auto    build-time secret (default: native/secret.key);
                             `auto` draws a fresh key per build and rebuilds the
                             module with it (needs --native-cc): a leaked module
                             then opens one artifact instead of all of them
  --native-secret-header PATH the secret header: written by --native-secret auto,
                             and where --native-constants puts the masked tables
                             (default: native/ox_secret.h, next to ox.c)
  --native-secret-file PATH   the key file --native-secret auto writes as well
                             (default: secret.key next to the header). A later
                             build without --native-secret reads it; a header and
                             a key file that disagree end as "bad payload"
  --native-embed-sign         authenticate the embedded module before it is
                             loaded: the build signs the module bytes (key
                             derived from the build secret) and the loader
                             verifies the signature before writing anything to
                             disk or calling dlopen -- a swapped blob is
                             refused, not executed. Needs --native-embed
  --native-embed              ship the module inside the .lua and unpack at start
  --native-loader             decode the interpreter blob in C: the artifact keeps
                             no base32/xor/LZSS decoder (needs --native-lib)
  --native-runtime            keep the interpreter itself in the module: the
                             artifact carries only the program payload and calls
                             ox_runtime_chunk(). Writes the C header the module is
                             rebuilt from (see --native-inc / --native-cc)
  --native-inc PATH           where --native-runtime writes that header
                             (default: native/ox_rt.inc, next to ox.c)
  --native-payload           keep the packed payload itself in the module: the
                             artifact keeps the length, the digest and the call,
                             nothing to copy (needs --native-lib and
                             --native-loader; writes a header the module is
                             rebuilt from, see --native-payload-inc / --native-cc)
  --native-payload-inc PATH   where --native-payload writes that header
                             (default: native/ox_payload.inc, next to ox.c)
  --native-num               run numeric regions in the module (ox_num): the
                             arithmetic of a numeric loop stops being Lua, so a
                             hot loop runs at the C rate (needs --native-lib and
                             a rebuilt module; speed, not secrecy -- the same
                             instructions stay in the payload as the fallback)
  --native-num-inc PATH       where --native-num writes that header
                             (default: native/ox_num.inc, next to ox.c)
  --native-num-hide           as --native-num, and the regions whose entry reads
                             the builder can prove numeric leave the payload
                             entirely: the loop body is no longer there to read.
                             Costs the fallback -- a module that is not this
                             build's is an error, not a slow answer -- and cannot
                             be combined with --native-guard, --anti-reader,
                             --self-hash or --max-steps, which all count the
                             instructions a hidden region does not execute
  --native-cc COMMAND         rebuild the module before it is used, e.g.
                             --native-cc "make native": after writing the header
                             (--native-runtime) and before embedding the bytes
                             (--native-embed); required with both flags together
  --native-guard              anti-debug in C (tracer, PEB/flags, debug registers,
                             patched prologues), re-checked from the VM loop
  --anti-reader               catch the run being read: wrap string.dump, the
                             debug readers and jit.util, refuse to hand out our
                             own closures, and poison the payload key when any of
                             them is pointed at the runtime (or when a wrapper is
                             removed). Detection is Lua; the refusal is
                             ox_taint() in the module, so it needs --native-lib
                             and VM mode (docs/anti-reader.md)
  --[no-]native-strings        rebuild string literals inside the module (default:
                             on with --native-lib) so hooks on string.char,
                             string.byte and table.concat see no literal bytes
  --license HEX|@FILE          signed license token (see tools/native.lua issue);
                             a rejected token silently ruins the payload key
  --license-tag LABEL          product tag the token must carry (default: default)
  --anti-emulator              refuse sandboxes: checks that only a real LuaJIT
  --anti-tamper                inline Lua runtime integrity check (pcall/debug)
                             host passes (jit/bit/ffi/newproxy, dump magic, GC,
                             clocks, coroutine semantics, C primitives)
  --anti-emulator-only a,b,c   run only the listed checks (see tools/hostcheck.lua)
  --no-anti-emulator           disable the checks (default)
  --anti-debug                 refuse to run when a debug hook is installed
]],
    },
    {
        key = "activation",
        summary = "online activation and leases",
        lines = [[
  --tamper-report             when a sensor fires (native guard refusal or
                             the anti-reader poll), report it to the
                             --activate-url endpoint as one LPREP1 line over
                             the activation transport. Reports are unsigned
                             evidence; tools/telemetry.lua accumulates them
                             and revokes only on repetition. Needs
                             --activate-url
  --activate-url URL          opt-in online activation: the artifact asks this
                             endpoint for a lease and the module refuses to hand
                             out the payload key without one. Implies a rebuild
                             of the module (pass --native-cc), see
                             docs/activation.md for the wire contract
  --allow-insecure-http       let a plain http activate_url off loopback
                             through the https check. Opt-in, per build, and
                             only for your own network: the lease is a bearer
                             token and the request carries the machine id, so
                             anything off loopback without TLS is readable by
                             everyone on the path. A build that gets through
                             this way carries a warning
  --activate-grace SECONDS   how long a cached lease may be reused after it
                             expired (default 0: online every start)
  --activate-offline N        how many starts a cached lease pays for while the
                             server is unreachable (default 0 = no cap: the cache
                             works until the lease and its grace run out). The
                             count is sealed by the module, so editing it back
                             to zero makes the cache unreadable, not fresh
  --activate-cache PATH      where the artifact caches the last accepted lease
                             (default: ~/.lua-protect-<build>.lease)
  --activate-transport NAME  how the artifact reaches the endpoint: ffi (the
                             default: host callback _G.__lp_activate(url,
                             body) when the program provides one, otherwise an
                             in-process HTTP POST -- WinHTTP on Windows,
                             libcurl elsewhere; needs LuaJIT), host (only the
                             callback), or curl (legacy: shells out to curl,
                             body goes through a temp file)
  --activate-bind KIND       tie a lease to this exact build (build, default) or
                             to the product tag (tag: leases survive rebuilds)
  --activate-inc PATH        header the module is compiled with (default:
                             native/ox_build.inc, next to ox.c)
  --activate-sign-key PATH   Ed25519 seed (32 bytes, or 64 hex digits) whose
                             public half is compiled into the module: leases
                             then also need a signature from it, not just the
                             HMAC, so knowing one build's secret is not enough
                             to mint a lease (make keys with
                             `luajit tools/activate.lua keygen`)
  --online-payload             launcher mode: ship no payload at all. The
                             artifact asks the activation endpoint for a lease
                             and the server answers with the packed payload
                             blob, which the module mounts in memory after
                             the lease verifies -- nothing to analyse offline,
                             and a build cannot be used on a machine the
                             server has not approved. Needs --activate-url
                             (point it at /payload), --native-lib and a module
                             rebuild (--native-cc); the blob for the server
                             is written next to the build (payload-<fp>.bin,
                             or --online-payload-file). With a non-lua51
                             dialect (--dialect luau/lua52/lua53/cfxlua) and
                             no --native-lib the same mode runs in pure Lua:
                             the lease signature is verified against the
                             issuer public key, so it needs
                             --activate-sign-key (and a signed lease); the
                             blob is parsed and sliced in Lua, and the
                             transport is the host's __lp_activate or curl.
                             docs/server.md
  --online-payload-file PATH   where to write the server blob
  --secure-online             LPACT2 secure online payload (implies --online-payload;
                              needs --native-lib, --activate-sign-key, --activate-url
                              ending in /activate, --native-cc, and a payload_stages of
                              1). The build writes the LPACT2 package next to the
                              artifact, compiles the package digest into the module and
                              rebuilds the module once, so the module and the artifact
                              must not be shipped apart. Refuses at build time: pure-Lua
                              builds, missing --native-cc or --activate-sign-key,
                              --native-embed, --activate-transport host without
                              --trust-host-transport, and payload_stages > 1.
                              docs/activation.md
  --trust-host-transport      allow the host __lp_activate callback in a secure build
                              (with --activate-transport host). Warning: the host sees
                              the request and the reply; use only for hosts you control
]],
    },
    {
        key = "debug",
        summary = "for debugging the builder and the artifact",
        lines = [[
  --plain-loader               keep the builder glue readable (debugging only)
  --no-hide-runtime            keep the VM interpreter as readable source
                             (for hosts that do not expose loadstring)
  --debug-symbols             keep original local/upvalue names (VM mode)
  --pdb                       write a debug map (<out>.pdb.json) beside the
                              artifact: proto, pc, file:line:col and names.
                              VM builds with one payload stage, needs -o.
                              docs/pdb.md
  --pdb-footer                append `at [proto N, pc M, fp F]` to an uncaught
                              VM error, so the map resolves the exact pc to a
                              file:line:col. Off by default, and the only PDB
                              option that changes the artifact's bytes.
                              docs/pdb.md
  --no-validate               skip the final loadstring() compile check
]],
    },
}

local function usage_index()
    local out = { "  Groups:" }
    for _, group in ipairs(USAGE_GROUPS) do
        out[#out + 1] = string.format("    --help %-11s %s", group.key, group.summary)
    end
    return table.concat(out, "\n")
end

local function usage_topic(topic)
    for _, group in ipairs(USAGE_GROUPS) do
        if group.key == topic then return group end
    end
end

-- Explicitly asked for: stdout, exit 0. Errors print usage_hint() to stderr.
local function usage(topic)
    local parts = { USAGE_HEADER }
    if topic == "all" then
        for _, group in ipairs(USAGE_GROUPS) do
            parts[#parts + 1] = "  " .. group.key:upper() .. " -- " .. group.summary .. "\n"
        end
        for _, group in ipairs(USAGE_GROUPS) do
            parts[#parts + 1] = group.lines
        end
    elseif topic then
        local group = usage_topic(topic)
        if not group then
            io.stderr:write("luaprotect: unknown help topic: " .. topic .. "\n" ..
                usage_index() .. "\n")
            os.exit(2)
        end
        parts[#parts + 1] = group.lines
    else
        parts[#parts + 1] = USAGE_GROUPS[1].lines
        parts[#parts + 1] = "\n" .. usage_index() .. "\n" ..
            "  --help all prints every group. A flag is never missing from a group.\n"
    end
    parts[#parts + 1] = [[
"auto" means "virtualize unless the input uses syntax the VM subset does not
support" -- and since 2026-11 that is an error, not a silent downgrade to
source obfuscation (a different product: no virtualization, no payload).
--allow-fallback accepts the downgrade on purpose.

selective/except build one artifact out of two halves: the virtualized part and
the rest, which is obfuscated but runs as ordinary Lua. A lifted function may
read a chunk local only if that local is a value by then and is never replaced;
the VM gets it through a table the plain half fills where the definition used to
be. A `local` that changes later is refused by name instead of being frozen.
]]
    io.stdout:write(table.concat(parts))
end

local function usage_hint()
    io.stderr:write("Usage: luaprotect <input.lua> [-o output.lua] [options]\n" ..
        "  --help for the groups, --help all for every flag\n")
end

-- --read-mark: what build is this file, and is its tag ours.
--
-- The zero width mark lives in the comment block, so a stripper takes it away;
-- then the artifact itself is asked (LP_BUILD_MARK=1, stamp_prefix). The
-- artifact runs in a child process and exits before its own code, so a file of
-- unknown origin is still just a child process here.
local function stamp_from_artifact(path)
    local interp = probe_interpreter()
    local command = string.format("LP_BUILD_MARK=1 %q %q 2>&1", interp, path)
    local pipe = io.popen(command, "r")
    if not pipe then return nil end
    local text = pipe:read("*a") or ""
    pipe:close()
    local id, batch, source, tag, customer = text:match("LP7 (%x+) (%S+) (%S+) (%S+) (%S+)")
    if not id then id, batch, source, tag = text:match("LP7 (%x+) (%S+) (%S+) (%S+)") end
    if not id then return nil end
    local marks = { build = id }
    if batch ~= "-" then marks.batch = batch end
    if source ~= "-" then marks.source = source end
    if tag ~= "-" then marks.tag = tag end
    if customer and customer ~= "-" then marks.customer = customer end
    return marks
end

local function print_marks(path, key_path)
    local file, err = io.open(path, "rb")
    if not file then io.stderr:write(tostring(err) .. "\n"); os.exit(1) end
    local text = file:read("*a")
    file:close()
    local ai = require("tools.ai")
    local marks = ai.read_marks(text)
    local where = "comment run"
    if not marks then
        marks, where = stamp_from_artifact(path), "artifact stamp"
    end
    if not marks then
        io.stderr:write("luaprotect: no build mark in " .. path ..
            " (no zero width run, and LP_BUILD_MARK=1 printed nothing)\n")
        os.exit(2)
    end
    io.stdout:write(string.format("build %s\n", marks.build))
    if marks.batch then io.stdout:write(string.format("batch %s\n", marks.batch)) end
    if marks.source then io.stdout:write(string.format("source %s\n", marks.source)) end
    if marks.tag then io.stdout:write(string.format("tag %s\n", marks.tag)) end
    if marks.customer then io.stdout:write(string.format("customer %s\n", marks.customer)) end
    io.stdout:write("mark in " .. where .. "\n")
    if not key_path then
        io.stdout:write(marks.tag and "signature not checked (pass --mark-key)\n"
            or "unsigned\n")
        os.exit(0)
    end
    local key_file, key_err = io.open(key_path, "rb")
    if not key_file then
        io.stderr:write("luaprotect: " .. tostring(key_err) .. "\n")
        os.exit(1)
    end
    local key = key_file:read("*a")
    key_file:close()
    local verdict = ai.verify_marks(marks, key)
    if verdict == nil then
        io.stdout:write("unsigned, so nothing to check against " .. key_path .. "\n")
        os.exit(1)
    end
    if verdict then
        io.stdout:write("signature ok\n")
        os.exit(0)
    end
    io.stdout:write("signature does not match " .. key_path .. "\n")
    os.exit(1)
end

-- Deterministic JSON for the PDB (docs/pdb.md §2): keys sorted, integers
-- unquoted, no float noise. The file is compared between builds and read by the
-- manager, so a stable layout matters more than general JSON support.
local function pdb_json(value)
    local out = {}
    local encode
    local function text(key)
        return '"' .. tostring(key):gsub('[%c"\\]', function(c)
            if c == '"' then return '\\"' end
            if c == "\\" then return "\\\\" end
            if c == "\n" then return "\\n" end
            if c == "\r" then return "\\r" end
            if c == "\t" then return "\\t" end
            return string.format("\\u%04x", c:byte())
        end) .. '"'
    end
    local function order(a, b)
        local ta, tb = type(a), type(b)
        if ta == tb then
            if ta == "number" then return a < b end
            return tostring(a) < tostring(b)
        end
        return ta < tb
    end
    encode = function(v)
        local kind = type(v)
        if kind == "table" then
            -- Every table in a PDB is a map, not a list: `protos`, `pc`,
            -- `locals` and `upvalues` are keyed by id, pc or slot, and §2
            -- spells them as objects even when the keys happen to be 1..n.
            if next(v) == nil then out[#out + 1] = "{}" return end
            local keys = {}
            for key in pairs(v) do keys[#keys + 1] = key end
            table.sort(keys, order)
            out[#out + 1] = "{"
            for i, key in ipairs(keys) do
                if i > 1 then out[#out + 1] = "," end
                out[#out + 1] = text(key)
                out[#out + 1] = ":"
                encode(v[key])
            end
            out[#out + 1] = "}"
        elseif kind == "number" then
            if v ~= v or v == math.huge or v == -math.huge then
                error("luaprotect: cannot write " .. tostring(v) .. " as JSON", 0)
            end
            if v == math.floor(v) and math.abs(v) < 2 ^ 53 then
                out[#out + 1] = string.format("%d", v)
            else
                out[#out + 1] = string.format("%.17g", v)
            end
        elseif kind == "string" then
            out[#out + 1] = text(v)
        elseif kind == "boolean" then
            out[#out + 1] = v and "true" or "false"
        else
            error("luaprotect: cannot write a " .. kind .. " as JSON", 0)
        end
    end
    encode(value)
    return table.concat(out)
end

local function cli_main()
    local input, output
    local opts = { validate = true }
    local quiet = false
    local mark_key, read_mark

    local function need_value(i, flag)
        local value = arg[i + 1]
        if not value then
            io.stderr:write(flag .. " requires a value\n")
            os.exit(2)
        end
        return value
    end

    -- Three shapes repeat through the flag table: a number, an integer with a
    -- range, and a closed set of words. They exit 2 (a command line that cannot
    -- be parsed, as opposed to 1, a build that failed) and print the same
    -- messages the hand-written branches did.
    local function need_number(i, flag)
        local value = tonumber(need_value(i, flag))
        if not value then
            io.stderr:write(flag .. " requires a number\n")
            os.exit(2)
        end
        return value
    end

    local function need_integer(i, flag, low, high, hint)
        local value = need_number(i, flag)
        if value < low or value > high then
            io.stderr:write(hint or (flag .. " expects " .. low .. ".." .. high .. "\n"))
            os.exit(2)
        end
        return math.floor(value)
    end

    -- "expects off, light or heavy": commas between the choices, one "or"
    -- before the last. That is the wording the hand-written branches printed,
    -- and scripts that grep for it already match it.
    local function need_choice(i, flag, allowed)
        local value = need_value(i, flag)
        for index = 1, #allowed do
            if allowed[index] == value then return value end
        end
        local names = allowed[1]
        for index = 2, #allowed do
            names = names .. (index == #allowed and " or " or ", ") .. allowed[index]
        end
        io.stderr:write(flag .. " expects " .. names .. "\n")
        os.exit(2)
    end

    local i = 1
    while i <= #arg do
        local a = arg[i]
        if a == "--version" then
            -- The first question with a broken build is which build it is, and
            -- the answer has to be readable from a machine that has the rock
            -- installed and not the checkout.
            io.stdout:write("lua-protect " .. M._VERSION .. "\n")
            os.exit(0)
        elseif a == "-o" or a == "--output" then
            output = need_value(i, a); i = i + 1
        elseif a == "--preset" then
            opts.preset = need_value(i, a); i = i + 1
        elseif a == "--vm" then
            opts.vm = need_value(i, a); i = i + 1
        elseif a == "--vm-fns" then
            opts.vm_fns = need_value(i, a); i = i + 1
        elseif a == "--allow-fallback" then
            opts.allow_fallback = true
        elseif a == "--allow-insecure-http" then
            opts.allow_insecure_http = true
        elseif a == "--seed" then
            opts.seed = need_number(i, a); i = i + 1
        elseif a == "--junk" then
            opts.junk_count = need_number(i, a); i = i + 1
        elseif a == "--string-mode" or a == "--strings" then
            opts.string_mode = need_value(i, a); i = i + 1
        elseif a == "--max-steps" then
            opts.max_steps = need_number(i, a); i = i + 1
        elseif a == "--layers" then
            opts.layers = need_number(i, a); i = i + 1
        elseif a == "--payload-stages" then
            opts.payload_stages = need_number(i, a); i = i + 1
        elseif a == "--live-decoys" then opts.live_decoys = true
        elseif a == "--no-live-decoys" then opts.live_decoys = false
        elseif a == "--junk-protos" then
            opts.junk_protos = need_number(i, a); i = i + 1
        elseif a == "--code-cache" then
            opts.code_cache = need_number(i, a); i = i + 1
        elseif a == "--vm-strings" then
            opts.vm_strings = need_value(i, a); i = i + 1
        elseif a == "--string-cache" then
            opts.string_cache = need_number(i, a); i = i + 1
        elseif a == "--bind-strings" then opts.bind_strings = true
        elseif a == "--no-bind-strings" then opts.bind_strings = false
        elseif a == "--stateful-decode" then opts.stateful_decode = true
        elseif a == "--no-stateful-decode" then opts.stateful_decode = false
        elseif a == "--bind-digest" then opts.bind_digest = true
        elseif a == "--no-bind-digest" then opts.bind_digest = false
        elseif a == "--name" then
            opts.name = need_value(i, a); i = i + 1
        elseif a == "--pdb-footer" then opts.pdb_footer = true
        elseif a == "--pdb" then
            -- The map is a second output file, written next to the artifact
            -- (docs/pdb.md). It never travels inside it.
            opts.pdb = true
        elseif a == "--tamper-report" then opts.tamper_report = true
        elseif a == "--activate-url" then
            opts.activate_url = need_value(i, a); i = i + 1
        elseif a == "--activate-grace" then
            local value = tonumber(need_value(i, a)); i = i + 1
            if not value or value < 0 then
                io.stderr:write("--activate-grace requires seconds (0 or more)\n"); os.exit(2)
            end
            opts.activate_grace = value
        elseif a == "--activate-cache" then
            opts.activate_cache = need_value(i, a); i = i + 1
        elseif a == "--activate-offline" then
            opts.activate_offline = need_number(i, a); i = i + 1
        elseif a == "--activate-transport" then
            opts.activate_transport = need_value(i, a); i = i + 1
        elseif a == "--activate-bind" then
            opts.activate_bind = need_value(i, a); i = i + 1
        elseif a == "--activate-inc" then
            opts.activate_inc = need_value(i, a); i = i + 1
        elseif a == "--activate-sign-key" then
            opts.activate_sign_key = need_value(i, a); i = i + 1
        elseif a == "--string-cipher" then
            opts.string_cipher = need_value(i, a); i = i + 1
        elseif a == "--string-literal" then
            opts.string_literal = need_value(i, a); i = i + 1
        elseif a == "--ai-decoys" then
            opts.ai_decoys = tonumber(need_value(i, a)); i = i + 1
        elseif a == "--provenance" then
            opts.provenance = need_value(i, a); i = i + 1
        elseif a == "--ai-mark" then
            opts.ai_mark = need_value(i, a); i = i + 1
        elseif a == "--customer" then
            opts.customer = need_value(i, a); i = i + 1
        elseif a == "--mark-key" then
            mark_key = need_value(i, a); i = i + 1
        elseif a == "--read-mark" then
            read_mark = need_value(i, a); i = i + 1
        elseif a == "--no-ai-decoys" then opts.ai_decoys = 0
        elseif a == "--stego" then
            opts.stego = need_value(i, a); i = i + 1
        elseif a == "--no-stego" then opts.stego = "off"
        elseif a == "--cover" then
            opts.cover = need_value(i, a); i = i + 1
        elseif a == "--no-cover" then opts.cover = "off"
        elseif a == "--ai-plain" then opts.ai_plain = true
        elseif a == "--ai-game" then opts.ai_game = true
        elseif a == "--no-ai-game" then opts.ai_game = false
        elseif a == "--ai-flood" then
            opts.ai_flood = need_number(i, a); i = i + 1
        elseif a == "--ai-vm" then opts.ai_vm = true
        elseif a == "--no-ai-vm" then opts.ai_vm = false
        elseif a == "--honeypot" then opts.honeypot = true
        elseif a == "--no-honeypot" then opts.honeypot = false
        elseif a == "--no-encrypt-strings" then opts.encrypt_strings = false
        elseif a == "--no-rename-locals" then opts.rename_locals = false
        elseif a == "--no-mangle-numbers" then opts.mangle_numbers = false
        elseif a == "--no-shuffle-blocks" then opts.shuffle_blocks = false
        elseif a == "--proto-chain" then opts.proto_chain = true
        elseif a == "--no-proto-chain" then opts.proto_chain = false
        elseif a == "--self-hash" then
            local value = tonumber(need_value(i, a)); i = i + 1
            if not value or value < 0 then
                io.stderr:write("--self-hash requires a non-negative number of VM instructions\n"); os.exit(2)
            end
            opts.self_hash = math.floor(value)
        elseif a == "--dialect" then
            opts.dialect = need_choice(i, a, { "auto", "lua51", "lua52", "lua53", "luau", "cfxlua" }); i = i + 1
        elseif a == "--dirt" then
            opts.dirt = need_choice(i, a, { "off", "light", "heavy" }); i = i + 1
        elseif a == "--dispatch" then
            opts.dispatch = need_choice(i, a, { "auto", "tree", "table", "chain", "ret" }); i = i + 1
            if opts.dispatch == "ret" then opts.dispatch = "table" end -- documented alias
        elseif a == "--no-superops" then opts.superops = false
        elseif a == "--superops" then opts.superops = true
        elseif a == "--no-dynamic-compiler" then opts.dynamic_compiler = false
        elseif a == "--plain-loader" then opts.obfuscate_loader = false
        elseif a == "--no-hide-runtime" then opts.hide_runtime = false
        elseif a == "--hide-runtime" then opts.hide_runtime = true
        elseif a == "--line-numbers" then
            opts.line_numbers = need_choice(i, a, { "exact", "proto", "none" }); i = i + 1
        elseif a == "--payload-frames" then
            opts.payload_frames = need_integer(i, a, 1, 32); i = i + 1
        elseif a == "--payload-frame-bytes" then
            opts.payload_frame_bytes = need_integer(i, a, 0, 1048576,
                "--payload-frame-bytes expects 0..1048576 (0 = no cap)\n"); i = i + 1
        elseif a == "--native-names-from" then
            opts.native_names_from = need_value(i, a); i = i + 1
        elseif a == "--native-lib" then
            opts.native_lib = need_value(i, a); i = i + 1
        elseif a == "--native-lib32" then
            opts.native_lib32 = need_value(i, a); i = i + 1
        elseif a == "--native-secret" then
            opts.native_secret = need_value(i, a); i = i + 1
        elseif a == "--native-secret-header" then
            opts.native_secret_header = need_value(i, a); i = i + 1
        elseif a == "--native-secret-file" then
            opts.native_secret_file = need_value(i, a); i = i + 1
        elseif a == "--native-constants" then opts.native_constants = true
        elseif a == "--native-sealed" then opts.native_sealed = true
        elseif a == "--native-sealed-header" then
            opts.native_sealed_header = need_value(i, a); i = i + 1
        elseif a == "--native-cff" then opts.native_cff = true
        elseif a == "--native-cff-header" then
            opts.native_cff_header = need_value(i, a); i = i + 1
        elseif a == "--native-junk" then opts.native_junk = true
        elseif a == "--native-junk-header" then
            opts.native_junk_header = need_value(i, a); i = i + 1
        elseif a == "--native-marks" then opts.native_marks = true
        elseif a == "--native-literals" then opts.native_literals = true
        elseif a == "--native-literals-inc" then
            opts.native_literals_inc = need_value(i, a); i = i + 1
        elseif a == "--native-marks-header" then
            opts.native_marks_header = need_value(i, a); i = i + 1
        elseif a == "--native-names" then opts.native_names = true
        elseif a == "--native-names-header" then
            opts.native_names_header = need_value(i, a); i = i + 1
        elseif a == "--native-embed" then opts.native_embed = true
        elseif a == "--native-embed-sign" then opts.native_embed_sign = true
        elseif a == "--native-loader" then opts.native_loader = true
        elseif a == "--native-runtime" then opts.native_runtime = true
        elseif a == "--native-payload" then opts.native_payload = true
        elseif a == "--online-payload" then opts.online_payload = true
        elseif a == "--secure-online" then opts.secure_online = true
        elseif a == "--trust-host-transport" then opts.trust_host_transport = true
        elseif a == "--online-payload-file" then
            opts.online_payload_file = need_value(i, a); i = i + 1
        elseif a == "--native-payload-inc" then
            opts.native_payload_inc = need_value(i, a); i = i + 1
        elseif a == "--native-num" then
            opts.native_num = true
        elseif a == "--native-num-hide" then
            -- The proven regions leave the payload; the rest still run in C with
            -- the interpreter behind them (see --native-num in the help text).
            opts.native_num = "hide"
        elseif a == "--native-num-inc" then
            opts.native_num_inc = need_value(i, a); i = i + 1
        elseif a == "--native-inc" then
            opts.native_inc = need_value(i, a); i = i + 1
        elseif a == "--native-cc" then
            opts.native_cc = need_value(i, a); i = i + 1
        elseif a == "--native-bundle" then opts.native_bundle = true
        elseif a == "--native-mut" then opts.native_mut = true
        elseif a == "--native-mut-header" then
            opts.native_mut_header = need_value(i, a); i = i + 1
        elseif a == "--native-vm" then opts.native_vm = true
        elseif a == "--native-vm-inc" then
            opts.native_vm_inc = need_value(i, a); i = i + 1
        elseif a == "--native-guard" then opts.native_guard = true
        elseif a == "--anti-reader" then opts.anti_reader = true
        elseif a == "--no-native-strings" then opts.native_strings = false
        elseif a == "--native-strings" then opts.native_strings = true
        elseif a == "--license" then
            opts.license = need_value(i, a); i = i + 1
        elseif a == "--license-tag" then
            opts.license_tag = need_value(i, a); i = i + 1
        elseif a == "--anti-emulator" then opts.anti_emulator = true
        elseif a == "--anti-emulator-only" then
            opts.anti_emulator = need_value(i, a); i = i + 1
        elseif a == "--no-anti-emulator" then opts.anti_emulator = false
        elseif a == "--anti-tamper" then opts.anti_tamper = true
        elseif a == "--no-anti-tamper" then opts.anti_tamper = false
        elseif a == "--split-strings" then opts.split_strings = true
        elseif a == "--no-split-strings" then opts.split_strings = false
        elseif a == "--opaque-predicates" then opts.opaque_predicates = true
        elseif a == "--no-opaque-predicates" then opts.opaque_predicates = false
        elseif a == "--cff" then opts.cff = true
        elseif a == "--no-cff" then opts.cff = false
        elseif a == "--proxify" then opts.proxify = true
        elseif a == "--no-proxify" then opts.proxify = false
        elseif a == "--inline" then opts.inline = true
        elseif a == "--no-inline" then opts.inline = false
        elseif a == "--unroll" then opts.unroll = true
        elseif a == "--no-unroll" then opts.unroll = false
        elseif a == "--mba" then opts.mba = true
        elseif a == "--no-mba" then opts.mba = false
        elseif a == "--bind-auto" then opts.bind_auto = true
        elseif a == "--bind-roots" then
            opts.bind_roots = need_value(i, a); i = i + 1
        elseif a == "--bind-tolerate" then
            opts.bind_tolerate = need_number(i, a); i = i + 1
        elseif a == "--bind-probe" then
            opts.bind_probe = need_value(i, a); i = i + 1
        elseif a == "--bind-expect" then
            opts.bind_expect = need_value(i, a); i = i + 1
        elseif a == "--precheck" then
            opts.precheck = need_value(i, a); i = i + 1
        elseif a == "--tamper-probes" then
            opts.tamper_probes = need_value(i, a); i = i + 1
        elseif a == "--deser-vm" then opts.deser_vm = true
        elseif a == "--anti-debug" then opts.anti_debug = true
        elseif a == "--no-anti-debug" then opts.anti_debug = false
        elseif a == "--debug-symbols" then opts.debug_symbols = true
        elseif a == "--no-validate" then opts.validate = false
        elseif a == "--quiet" then quiet = true
        elseif a == "-h" or a == "--help" then
            -- A bare `--help` is the first build; `--help GROUP` the rest. The
            -- topic is only taken when it does not look like another flag, so
            -- `--help --preset max` still means "help, then a build".
            local topic = arg[i + 1]
            if topic and topic:sub(1, 1) ~= "-" then i = i + 1 end
            usage(topic)
            os.exit(0)
        elseif not input then input = a
        else
            io.stderr:write("luaprotect: unexpected argument: " .. a .. "\n")
            usage_hint()
            os.exit(2)
        end
        i = i + 1
    end

    if read_mark then print_marks(read_mark, mark_key) end
    if not input then
        io.stderr:write("luaprotect: no input file\n")
        usage_hint()
        os.exit(2)
    end
    -- Errors from the artifact should name the script the author wrote, not a
    -- placeholder: the protected file is a drop-in replacement for it. Only the
    -- base name is embedded, so the build machine's directory layout stays out
    -- of the release.
    if mark_key then opts.mark_key = mark_key end
    if opts.junk_count and (opts.junk_count < 0 or opts.junk_count > 100) then
        io.stderr:write("luaprotect: --junk must be between 0 and 100\n"); os.exit(2)
    end

    -- `-` reads stdin: a build script usually has the source in a pipe, and
    -- making it write a temp file first is how stale artifacts are born. The
    -- name embedded in runtime errors stays the author's file name, never the
    -- temp path it came through.
    local source, read_err
    if input == "-" then
        source, read_err = io.stdin:read("*a")
        if opts.name == nil then opts.name = "stdin" end
    else
        local file, err = io.open(input, "rb")
        if not file then
            io.stderr:write("luaprotect: " .. tostring(err) .. "\n")
            os.exit(1)
        end
        source, read_err = file:read("*a")
        file:close()
        if opts.name == nil then opts.name = input:match("[^/\\]+$") or input end
    end
    if not source then
        -- A directory opens fine and fails on read; passing that on as "source
        -- must be a string" pointed at the builder's own line number instead of
        -- at the argument the user typed.
        io.stderr:write("luaprotect: " .. input .. ": " ..
            tostring(read_err or "cannot read it") .. "\n")
        os.exit(1)
    end

    -- --pdb needs a name for its second file, and stdout has none: say so
    -- before the build rather than after writing an artifact nobody can
    -- explain.
    if opts.pdb and not output then
        io.stderr:write("luaprotect: --pdb writes the map beside the artifact: " ..
            "give -o PATH (there is nothing to name the map after on stdout)\n")
        os.exit(2)
    end

    -- The entry path is the one the operator typed, not the base name embedded
    -- in the chunk: a map that says `app.lua` for `src/app.lua` is useless to
    -- whoever is reading the traceback. Only --pdb records it.
    if opts.pdb and not opts.entry then
        opts.entry = input == "-" and "stdin" or input
    end

    local ok, result, info = pcall(M.protect, source, opts)
    if not ok then
        -- The builder raises at level 2 so a test sees where it was called
        -- from; in a CLI message that prefix is the builder's own path, and
        -- "tools/luaprotect.lua:1510: input does not compile" says nothing
        -- about the file the user passed.
        local message = tostring(result):gsub("^.-luaprotect%.lua:%d+: ", "")
        io.stderr:write("luaprotect: " .. message .. "\n")
        os.exit(1)
    end

    local target = io.stdout
    if output then
        local output_file, output_err = io.open(output, "wb")
        if not output_file then
            io.stderr:write("luaprotect: " .. tostring(output_err) .. "\n")
            os.exit(1)
        end
        target = output_file
    end
    target:write(result, "\n")
    if output then target:close() end

    -- --pdb (docs/pdb.md §2): the map is written beside the artifact, after it,
    -- so a failed build cannot leave a map that describes nothing. It names the
    -- program, which is why it is a separate file and never a field of the
    -- artifact.
    local pdb_path
    if opts.pdb then
        if not (info and info.pdb) then
            io.stderr:write("luaprotect: --pdb produced no map: " ..
                "this build has no VM prototypes to describe\n")
            os.exit(1)
        end
        info.pdb.built_at = os.time()
        pdb_path = output .. ".pdb.json"
        local map_file, map_err = io.open(pdb_path, "wb")
        if not map_file then
            io.stderr:write("luaprotect: " .. tostring(map_err) .. "\n")
            os.exit(1)
        end
        map_file:write(pdb_json(info.pdb), "\n")
        map_file:close()
    end

    if not quiet then
        local summary = string.format(
            "luaprotect: %s, %d strings, %d -> %d bytes, seed %s",
            info.mode, info.strings or 0, info.source_bytes, info.bytes, tostring(info.seed))
        if info.native then
            summary = summary .. string.format(
                "\nluaprotect: native key holder %s (%s)", info.native.lib,
                info.native.embedded and "embedded, no sidecar file" or "sidecar file")
            if info.native.strings then
                summary = summary .. "\nluaprotect: string literals rebuilt in the module (no string.char in the path)"
            end
            if info.native.guard then
                summary = summary .. "\nluaprotect: anti-debug guard in C, re-checked every 131072 VM steps"
            end
            if info.native.runtime then
                summary = summary .. string.format(
                    "\nluaprotect: interpreter slices inside the module (ox_runtime_chunk), header %s",
                    tostring(info.native_inc or "native/ox_rt.inc"))
                if not opts.native_cc then
                    summary = summary .. "\nluaprotect: rebuild the module from that header " ..
                        "(make native) or the artifact will refuse to start"
                end
            end
            if info.native.license then
                summary = summary .. string.format("\nluaprotect: license tag %q, checks in C%s; key bound to the token ticket",
                    info.native.license_tag or "default",
                    info.native.license.pinned and " (bound to the recipient's machine, checked there)" or "")
            end
            if info.native.expires then
                summary = summary .. string.format("\nluaprotect: build lease ends %s",
                    os.date("%Y-%m-%d %H:%M", info.native.expires))
            end
        end
        if info.ai_decoys and info.ai_decoys > 0 and info.ai_marks then
            summary = summary .. string.format(
                "\nluaprotect: %d decoy document(s), build %s batch %s source %s (see docs/anti-ai.md)",
                info.ai_decoys, info.ai_marks.build, info.ai_marks.batch, info.ai_marks.source)
        end
        if info.shape then
            summary = summary .. string.format(
                "\nluaprotect: --stego shape: %d lines of code (was %d), longest code line %d bytes, " ..
                "about +%d%% size; layout only, the artifact is the same artifact",
                info.shape.lines, info.shape.original_lines or 0, info.shape.longest_line,
                math.floor(0.5 + 100 * (info.shape.growth or 0)))
        end
        if info.literal_codes then
            summary = summary .. string.format(
                "\nluaprotect: ciphertext written as %s literals, drawn per build", info.literal_codes)
        end
        if info.vm_strings == "const" then
            summary = summary .. "\nluaprotect: --vm-strings const is a debug layout: " ..
                "literals travel in the payload as plain constants, so anyone who " ..
                "unpacks it reads them; ship the pool (default) instead"
        end
        if info.honeypot_tag then
            summary = summary .. string.format(
                "\nluaprotect: honeypot tag %s planted in the decoy paperwork; register it as ACTIVATION_HONEYPOT_TAGS on the server",
                info.honeypot_tag)
        end
        if info.ai_mark then
            summary = summary .. string.format(
                "\nluaprotect: build mark %s%s, printed by LP_BUILD_MARK=1", info.ai_mark,
                info.mark_tag and (" signed (tag " .. info.mark_tag .. ")")
                    or " unsigned (--mark-key signs it)")
            if info.ai_marks and info.ai_marks.customer then
                summary = summary .. string.format(
                    "\nluaprotect: customer fingerprint %s (see --read-mark)", info.ai_marks.customer)
            end
        end
        if info.native_key then
            summary = summary .. string.format(
                "\nluaprotect: string key derived by %s (ox_strkey), no key material in the file",
                info.native_key)
        end
        if info.anti_emulator then
            summary = summary .. "\nluaprotect: anti-emulator checks: " ..
                tostring(#require("tools.luavm.antiemu").select(info.anti_emulator))
        end
        if info.bind_roots then
            summary = summary .. string.format(
                "\nluaprotect: bound to %d host globals (tolerating %d): %s",
                #info.bind_roots, info.bind_tolerate or 0, table.concat(info.bind_roots, ", "))
        end
        if info.fallback then
            summary = summary .. "\nluaprotect: VM unavailable, used source obfuscation: " .. info.fallback
        end
        if pdb_path then
            local protos = 0
            for _ in pairs(info.pdb.protos or {}) do protos = protos + 1 end
            summary = summary .. string.format(
                "\nluaprotect: pdb %s (%d prototypes, fp %s)", pdb_path, protos, info.pdb.fp)
        end
        for _, warning in ipairs(info.warnings or {}) do
            summary = summary .. "\nluaprotect: warning: " .. warning
        end
        io.stderr:write(summary .. "\n")
    end
end

if ... ~= "tools.luaprotect" then
    cli_main()
end

-- Entry point for the `luaprotect` launcher an installed rock provides
-- (bin/luaprotect.lua). Same code path as the checkout: one CLI, not two.
function M.cli(argv)
    local previous = arg
    arg = argv or arg or {}
    local ok, err = pcall(cli_main)
    arg = previous
    if not ok then error(err, 0) end
end

return M
