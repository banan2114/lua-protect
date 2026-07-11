local ffi = require 'ffi';
local antidebug = require 'libs.antidebug';

ffi.cdef [[
    void Sleep(unsigned int dwMilliseconds);
]]

local dummy_value = 0

local function dummy()
    dummy_value = dummy_value + 1;
    return dummy_value;
end

while true do
    local found, msg = antidebug.check_modules();
    if found then
        print(msg);
        antidebug.crash();
        break;
    end

    ffi.C.Sleep(5000);
    dummy();
    print(dummy_value);
end
