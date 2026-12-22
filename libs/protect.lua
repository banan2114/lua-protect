local lua        = require("libs.lua")
local antidebug  = require("libs.antidebug")
local antihook   = require("libs.antihook")
local integrity  = require("libs.integrity")

-- Module bytecode snapshots are taken BEFORE host code loads: from this
-- point any function swap in their export tables is detected by verify().
integrity.watch("lua", lua)
integrity.watch("antihook", antihook)
integrity.watch("antidebug", antidebug)

local protection = {}

protection._VERSION = "0.1.0"

-- PRNG seed for shuffling watchdog check order. os.time() has 1-second
-- granularity, so mix in ASLR entropy from a table address (not cryptographic,
-- just avoids a fixed step order signature).
local addr_entropy = tonumber((tostring({}):match("0x(%x+)") or "0"), 16) or 0
math.randomseed(os.time() + (addr_entropy % 1000000))
math.random(); math.random(); math.random()

-- Protection configuration. Override via protection.configure{}.
local config = {
    crash_on_detect       = true,   -- call antidebug.crash() on detect
    hide_thread           = true,   -- NtSetInformationThread(ThreadHideFromDebugger)
    anti_attach           = true,   -- neutralize DbgBreakPoint in ntdll
    on_check_error        = "fail", -- behavior on check error: "fail" | "ignore"
    verbose               = false,  -- verbose [OK] logs; threats always log
    watchdog_confirm_hits = 2,      -- consecutive hits on the same step before reacting (loop only)
    shuffle               = true,   -- shuffle check order in loop
    logger                = nil,    -- function(msg: string); nil -> print
    integrity_check       = true,   -- verify own module bytecode (string.dump snapshots)
    rwx_check             = true,   -- VirtualQuery scan of private RWX regions (Windows)
    veh_check             = false,  -- VEH trap, experimental and unverified (Windows)
}

-- Whitelist of config keys (catches typos).
local CONFIG_KEYS = {
    crash_on_detect       = true,
    hide_thread           = true,
    anti_attach           = true,
    on_check_error        = true,
    verbose               = true,
    watchdog_confirm_hits = true,
    shuffle               = true,
    logger                = true,
    integrity_check       = true,
    rwx_check             = true,
    veh_check             = true,
}

--- Override protection configuration.
--- Unknown keys raise an error (catches silent typos).
--- Applied atomically: any invalid option leaves config unchanged.
--- Pass logger = false to clear the logger.
---@param opts table
---@return table protection
function protection.configure(opts)
    assert(type(opts) == "table", "configure() expects a table")

    -- Phase 1: validate merged config without mutating state.
    for key, _ in pairs(opts) do
        if not CONFIG_KEYS[key] then
            error(string.format("unknown config key: %s", tostring(key)), 2)
        end
    end

    local merged = {}
    for key, value in pairs(config) do
        merged[key] = value
    end
    for key, value in pairs(opts) do
        merged[key] = value
    end

    if merged.on_check_error ~= "fail" and merged.on_check_error ~= "ignore" then
        error(('on_check_error must be "fail" or "ignore", got: %s'):format(tostring(merged.on_check_error)), 2)
    end

    if type(merged.watchdog_confirm_hits) ~= "number"
        or merged.watchdog_confirm_hits < 1
        or merged.watchdog_confirm_hits % 1 ~= 0 then
        error("watchdog_confirm_hits must be an integer >= 1", 2)
    end

    -- logger: function | nil | false (false clears the logger)
    if merged.logger == false then
        merged.logger = nil
    end
    if merged.logger ~= nil and type(merged.logger) ~= "function" then
        error("logger must be a function(msg: string), false (to unset) or omitted", 2)
    end

    -- Phase 2: apply (all options validated).
    for key, value in pairs(opts) do
        if key == "logger" and value == false then
            config.logger = nil
        else
            config[key] = value
        end
    end

    antihook.set_verbose(config.verbose)
    antidebug.set_verbose(config.verbose)
    lua.set_verbose(config.verbose)

    return protection
end

--- Current configuration (shallow copy).
---@return table
function protection.get_config()
    local copy = {}
    for key, value in pairs(config) do
        copy[key] = value
    end
    return copy
end

-- Route all messages through the host logger() if set (games often lack a
-- console); otherwise print. Threats always log through the same route.
local function emit(fmt, ...)
    local msg = string.format(fmt, ...)

    if config.logger then
        local ok, err = pcall(config.logger, msg)
        if not ok then
            print(string.format("[PROTECTION] logger failed: %s", tostring(err)))
        end
    else
        print(msg)
    end
end

local function vlog(fmt, ...)
    if config.verbose then
        emit("[PROTECTION] " .. fmt, ...)
    end
end

-- Pipeline steps are private: cannot be read or removed externally.
-- The only way to register a check is pipeline.add().
local steps = {}

local pipeline   = {}; do
    local function run_step(tag, name, fn)
        local ok, detected, reason = pcall(fn)

        if not ok then
            local err = tostring(detected)

            -- Check error itself: fail-closed or silent skip.
            if config.on_check_error == "fail" then
                return true, string.format("%s errored: %s", name, err)
            end

            emit("[%s] [ERROR] %s: %s (ignored)", tag, name, err)
            return false, string.format("%s errored (ignored): %s", name, err)
        end

        return detected, reason
    end

    -- Consecutive hit counters per step (watchdog: prevents a transient glitch
    -- from crashing the host).
    local hit_counts = {}

    local function run_all(tag, confirm_hits)
        confirm_hits = confirm_hits or 1

        -- Shuffle order only in watchdog: startup order is deterministic (easier to
        -- debug), while loop order is shuffled so it is not a signature.
        local order = {}
        for i = 1, #steps do
            order[i] = steps[i]
        end

        if tag == "LOOP" and config.shuffle and #order > 1 then
            for i = #order, 2, -1 do
                local j = math.random(i)
                order[i], order[j] = order[j], order[i]
            end
        end

        for _, entry in ipairs(order) do
            local detected, reason = run_step(tag, entry.name, entry.fn)

            if detected then
                if confirm_hits <= 1 then
                    emit("[%s] [DETECTED] %s: %s", tag, entry.name, tostring(reason))
                    return true, reason
                end

                local n = (hit_counts[entry.name] or 0) + 1
                hit_counts[entry.name] = n

                if n < confirm_hits then
                    -- Single/unconfirmed hit is suspicious, not a reaction.
                    emit("[%s] [SUSPICIOUS] %s (%d/%d): %s", tag, entry.name, n, confirm_hits, tostring(reason))
                    -- Keep going so other steps run; a confirmed hit may follow.
                else
                    emit("[%s] [DETECTED] %s: %s", tag, entry.name, tostring(reason))
                    hit_counts = {}
                    return true, reason
                end
            else
                hit_counts[entry.name] = nil
                vlog("[OK] %s", entry.name)
            end
        end

        return false, nil
    end

    function pipeline.add(name, fn)
        assert(type(name) == "string" and #name > 0, "pipeline.add: name must be a non-empty string")
        assert(type(fn) == "function", "pipeline.add: fn must be a function")
        table.insert(steps, { name = name, fn = fn })
    end

    function pipeline.step_count()
        return #steps
    end

    pipeline.run_all = run_all
    pipeline.run_step = run_step
end

pipeline.add("integrity.check", function()
    if not config.integrity_check then
        return false, nil
    end
    return integrity.verify()
end)
pipeline.add("lua.check", function() return lua.check() end)
pipeline.add("antihook.check", function() return antihook.check() end)
pipeline.add("antidebug.check", function() return antidebug.check() end)
pipeline.add("antidebug.rwx", function()
    if not config.rwx_check then
        return false, nil
    end
    return antidebug.scan_rwx_memory()
end)
pipeline.add("antidebug.veh", function()
    if not config.veh_check then
        return false, nil
    end
    return antidebug.veh_trap()
end)

protection.pipeline = pipeline

local function handle_trigger(tag, reason)
    -- Reached only on detect. Message always logs even in quiet mode;
    -- the process itself may be terminated by crash().
    emit("[%s] THREAT DETECTED: %s", tag, tostring(reason))

    if config.crash_on_detect then
        -- crash() either terminates the process or raises a Lua error
        -- (last resort) -- intentionally loud failure.
        antidebug.crash()
    end
end

--- One-shot startup check (fail-fast, no consecutive confirmation).
--- @return boolean ok       true if all checks passed
--- @return string|nil reason  trigger reason when ok == false
function protection.run()
    if config.hide_thread then
        if antidebug.is_supported() then
            local ok, msg = antidebug.hide_current_thread()
            if ok then
                vlog("hide_thread: %s", tostring(msg))
            else
                emit("[PROTECTION] hide_thread FAILED: %s", tostring(msg))
            end
        else
            vlog("hide_thread skipped (unsupported platform)")
        end
    end

    if config.anti_attach then
        if antidebug.is_supported() then
            local ok, msg = antidebug.anti_attach()
            if ok then
                vlog("anti_attach: %s", tostring(msg))
            else
                emit("[PROTECTION] anti_attach FAILED: %s", tostring(msg))
            end
        else
            vlog("anti_attach skipped (unsupported platform)")
        end
    end

    local triggered, reason = pipeline.run_all("PROTECTION", 1)
    if triggered then
        handle_trigger("PROTECTION", reason)
        return false, reason
    end

    vlog("All checks passed.")
    return true
end

--- Single check pass for a watchdog loop.
--- Reacts only after config.watchdog_confirm_hits CONSECUTIVE hits on the same
--- step so transient glitches do not crash. Does NOT sleep between passes --
--- caller handles the interval (e.g. ffi Sleep as in dummy.lua).
--- @return boolean ok       true if no reaction was needed
--- @return string|nil reason  trigger reason when ok == false
function protection.loop()
    local triggered, reason = pipeline.run_all("LOOP", config.watchdog_confirm_hits)
    if triggered then
        handle_trigger("LOOP", reason)
        return false, reason
    end
    return true
end

-- Snapshot own functions: any in-memory swap of protection.* is now detected
-- by integrity.verify(). Taken before returning the module.
integrity.watch("protect", protection)

return protection
