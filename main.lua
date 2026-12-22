-- Entry point.
-- Order: protection first, then payload.
local protect = require("libs.protect")

local ok, reason = protect.run()
if not ok then
    -- crash_on_detect=false: threat detected, process stays alive, just exit.
    -- The threat itself was already logged by handle_trigger().
    print(string.format("[MAIN] protection failed: %s", tostring(reason)))
    return
end

require("dummy").run()
