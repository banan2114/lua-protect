local antidebug = require("antidebug")
local ffi = require 'ffi'

ffi.cdef [[
    typedef unsigned int DWORD;

    void Sleep(DWORD ms);
]]

local dummy = 0

while true do
    dummy = dummy + 1

    -- print(antidebug.check_peb_global_flags())

    print(dummy)

    ffi.C.Sleep(1000)
end
