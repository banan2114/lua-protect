local lua        = require("libs.lua")
local antidebug  = require("libs.antidebug")
local antihook   = require("libs.antihook")

local protection = {}

local config     = {
    crash_on_detect = true,
    hide_thread     = true,
    anti_attach     = true,
}

local pipeline   = { steps = {} }; do
    local function run_step(tag, name, fn)
        local ok, detected, reason = pcall(fn)

        if not ok then
            print(string.format("[%s] [ERROR] %s: %s", tag, name, tostring(detected)))
            return false, string.format("%s: %s", name, tostring(detected))
        end

        if detected then
            print(string.format("[%s] [DETECTED] %s: %s", tag, name, tostring(reason)))
        else
            print(string.format("[%s] [OK] %s", tag, name))
        end

        return detected, reason
    end

    local function run_all(tag)
        for _, entry in ipairs(pipeline.steps) do
            local detected, reason = run_step(tag, entry.name, entry.fn)
            if detected then
                return true, reason
            end
        end
        return false, nil
    end

    function pipeline.add(name, fn)
        table.insert(pipeline.steps, { name = name, fn = fn })
    end

    pipeline.run_all = run_all
    pipeline.run_step = run_step
end

pipeline.add("lua.check", function() return lua.check() end)
pipeline.add("antihook.check", function() return antihook.check() end)
pipeline.add("antidebug.is_debugger_present", function() return antidebug.is_debugger_present() end)
pipeline.add("antidebug.check_nt_info", function() return antidebug.check_nt_info() end)
pipeline.add("antidebug.check_hardware_breakpoints", function() return antidebug.check_hardware_breakpoints() end)
pipeline.add("antidebug.check_peb_global_flags", function() return antidebug.check_peb_global_flags() end)
pipeline.add("antidebug.scan_windows", function() return antidebug.scan_windows() end)
pipeline.add("antidebug.process_check", function() return antidebug.process_check() end)

protection.pipeline = pipeline

local function handle_trigger(tag, reason)
    print(string.format("[%s] THREAT DETECTED: %s", tag, tostring(reason)))
    if config.crash_on_detect then
        antidebug.crash()
    end
end

function protection.run()
    if config.hide_thread then
        local ok, msg = antidebug.hide_current_thread()
        print(string.format("[PROTECTION] hide_thread: %s %s", tostring(ok), tostring(msg)))
    end

    if config.anti_attach then
        local ok = antidebug.anti_attach()
        print(string.format("[PROTECTION] anti_attach: %s", tostring(ok)))
    end

    local triggered, reason = pipeline.run_all("PROTECTION")
    if triggered then
        handle_trigger("PROTECTION", reason)
        return false, reason
    end

    print("[PROTECTION] All checks passed.")
    return true
end

function protection.loop()
    local triggered, reason = pipeline.run_all("LOOP")
    if triggered then
        handle_trigger("LOOP", reason)
        return false, reason
    end
    return true
end

return protection
