local lua        = require("lua")
local antidebug  = require("antidebug")
local antihook   = require("antihook")

local protection = {}

local config     = {
    crash_on_detect = true,
    hide_thread     = true,
    anti_attach     = true,
}

local function run_step(name, fn)
    local ok, detected, reason = pcall(fn)
    if not ok then
        print(string.format("[PROTECTION] [ERROR] %s: %s", name, tostring(detected)))
        return false
    end
    if detected then
        print(string.format("[PROTECTION] [DETECTED] %s: %s", name, tostring(reason)))
    else
        print(string.format("[PROTECTION] [OK] %s", name))
    end
    return detected, reason
end

function protection.run()
    local triggered = false
    local trigger_reason = nil

    if config.hide_thread then
        local ok, msg = antidebug.hide_current_thread()
        print(string.format("[PROTECTION] hide_thread: %s %s", tostring(ok), tostring(msg)))
    end

    if config.anti_attach then
        antidebug.anti_attach()
        print("[PROTECTION] anti_attach: applied")
    end

    -- local hooked, hook_reason = lua.check()
    -- if hooked then
    --     triggered, trigger_reason = true, hook_reason
    -- end

    if config.anti_attach then
        local ok = antidebug.anti_attach()
        print(string.format("[PROTECTION] anti_attach: %s", tostring(ok)))
    end

    local hooked, hook_reason = run_step("antihook.check", function()
        return antihook.check()
    end)

    if hooked then
        triggered, trigger_reason = true, hook_reason
    end

    if not triggered then
        local detected, reason = run_step("antidebug.is_debugger_present", function()
            return antidebug.is_debugger_present()
        end)
        if detected then triggered, trigger_reason = true, reason end
    end

    if not triggered then
        local detected, reason = run_step("antidebug.check_nt_info", function()
            return antidebug.check_nt_info()
        end)
        if detected then triggered, trigger_reason = true, reason end
    end

    if not triggered then
        local detected, reason = run_step("antidebug.check_hardware_breakpoints", function()
            return antidebug.check_hardware_breakpoints()
        end)
        if detected then triggered, trigger_reason = true, reason end
    end

    if not triggered then
        local detected, reason = run_step("antidebug.check_peb_global_flags", function()
            return antidebug.check_peb_global_flags()
        end)
        if detected then triggered, trigger_reason = true, reason end
    end

    if not triggered then
        local detected, reason = run_step("antidebug.scan_windows", function()
            return antidebug.scan_windows()
        end)
        if detected then triggered, trigger_reason = true, reason end
    end

    if not triggered then
        local detected, reason = run_step("antidebug.process_check", function()
            return antidebug.process_check()
        end)
        if detected then triggered, trigger_reason = true, reason end
    end

    if triggered then
        print(string.format("[PROTECTION] THREAT DETECTED: %s", tostring(trigger_reason)))
        if config.crash_on_detect then
            antidebug.crash()
        end
        return false, trigger_reason
    end

    print("[PROTECTION] All checks passed.")
    return true
end

function protection.loop()
    local triggered = false
    local trigger_reason = nil

    local checks = {
        { "antidebug.is_debugger_present",        function() return antidebug.is_debugger_present() end },
        { "antidebug.check_nt_info",              function() return antidebug.check_nt_info() end },
        { "antidebug.check_hardware_breakpoints", function() return antidebug.check_hardware_breakpoints() end },
        { "antidebug.check_peb_global_flags",     function() return antidebug.check_peb_global_flags() end },
        { "antidebug.scan_windows",               function() return antidebug.scan_windows() end },
        { "antidebug.process_check",              function() return antidebug.process_check() end },
        { "antihook.check",                       function() return antihook.check() end },
    }

    for _, entry in ipairs(checks) do
        local name, fn = entry[1], entry[2]
        local ok, detected, reason = pcall(fn)

        if not ok then
            print(string.format("[LOOP] [ERROR] %s: %s", name, tostring(detected)))
        elseif detected then
            triggered = true
            trigger_reason = reason
            print(string.format("[LOOP] [DETECTED] %s: %s", name, tostring(reason)))
            break
        end
    end

    if triggered then
        print(string.format("[LOOP] THREAT DETECTED: %s", tostring(trigger_reason)))
        if config.crash_on_detect then
            antidebug.crash()
        end
        return false, trigger_reason
    end

    return true
end

return protection
