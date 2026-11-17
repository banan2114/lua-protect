-- Точка входа.
-- Порядок: сначала защита, затем полезная нагрузка.
local protect = require("libs.protect")

local ok, reason = protect.run()
if not ok then
    -- crash_on_detect=false: угроза обнаружена, процесс не умер, просто выходим.
    -- Сама угроза уже залогирована handle_trigger().
    print(string.format("[MAIN] protection failed: %s", tostring(reason)))
    return
end

require("dummy").run()
