-- Demo payload: periodic watchdog.
-- All detection logic runs through libs.protect.loop() (no separate config
-- copy here). The wait interval uses ffi Sleep on Windows and busy-wait elsewhere.
local ffi = require("ffi")
local protect = require("libs.protect")

local IS_WINDOWS = ffi.os == "Windows"

if IS_WINDOWS then
    ffi.cdef [[ void Sleep(unsigned int dwMilliseconds); ]]
end

local INTERVAL_MS = 5000  -- base watchdog interval
local JITTER_MS   = 1500  -- +/- jitter: a fixed cadence is a signature

local function sleep_ms(ms)
    if IS_WINDOWS then
        ffi.C.Sleep(ms)
        return
    end

    local seconds = ms / 1000
    local start = os.clock()
    while os.clock() - start < seconds do end
end

local function interval()
    return INTERVAL_MS + math.random(-JITTER_MS, JITTER_MS)
end

local M = {}

function M.run()
    local value = 0

    while true do
        local ok, reason = protect.loop()
        if not ok then
            -- crash_on_detect=false: just stop.
            print(string.format("[APP] watchdog triggered, exiting: %s", tostring(reason)))
            return
        end

        value = value + 1
        print(value)
        sleep_ms(interval())
    end
end

return M
