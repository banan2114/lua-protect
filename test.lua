local antidebug = require("antidebug")
local ffi = require 'ffi'

ffi.cdef [[
    typedef unsigned int DWORD;

    void Sleep(DWORD ms);
]]

local dummy = 0

while true do
    dummy = dummy + 1

    local result, msg = antidebug.check_nt_info()
    if result then
        print(msg)
        break
    end

    -- print(dummy)

    ffi.C.Sleep(1000)
end
