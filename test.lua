local antidebug = require("antidebug")
local ffi = require 'ffi'

ffi.cdef [[
    typedef unsigned int DWORD;

    void Sleep(DWORD ms);
]]

local ok, msg = antidebug.hide_current_thread()
print(ok)
print(msg)

local dummy = 0

while true do
    dummy = dummy + 1

    print(dummy)

    ffi.C.Sleep(1000)
end
