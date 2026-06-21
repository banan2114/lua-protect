local ffi = require 'ffi';
local lua = {}

ffi.cdef [[
    typedef struct lua_State lua_State;

    lua_State *luaL_newstate(void);
    void luaL_openlibs(lua_State *L);
    void lua_close(lua_State *L);


    int luaL_loadstring(lua_State *L, const char *s);
    int lua_pcall(lua_State *L, int nargs, int nresults, int errfunc);

    const char *lua_tolstring(lua_State *L, int idx, size_t *len);

    unsigned long long strtoull(const char *str, char **endptr, int base);
]]

local _protected = (function()
    local ffi = require("ffi")

    return {
        luaL_newstate   = ffi.C.luaL_newstate,
        luaL_openlibs   = ffi.C.luaL_openlibs,
        lua_close       = ffi.C.lua_close,
        lua_pcall       = ffi.C.lua_pcall,
        luaL_loadstring = ffi.C.luaL_loadstring,
        lua_tolstring   = ffi.C.lua_tolstring,
        strtoull        = ffi.C.strtoull,
    }
end)()

--[[
local funcs_to_check = {
    -- lua C API
    { name = "luaL_newstate",              fn = _protected.luaL_newstate },
    { name = "luaL_loadstring",            fn = _protected.luaL_loadstring },
    { name = "lua_pcall",                  fn = _protected.lua_pcall },
    { name = "lua_tolstring",              fn = _protected.lua_tolstring },
    { name = "lua_rawget",                 fn = _protected.lua_rawget },
    { name = "lua_rawset",                 fn = _protected.lua_rawset },
    { name = "lua_pushcclosure",           fn = _protected.lua_pushcclosure },

    -- kernel32 (приоритет: хукается в первую очередь)
    { name = "IsDebuggerPresent",          fn = _protected.IsDebuggerPresent },
    { name = "CheckRemoteDebuggerPresent", fn = _protected.CheckRemoteDebuggerPresent },
    { name = "GetThreadContext",           fn = _protected.GetThreadContext },
    { name = "VirtualProtect",             fn = _protected.VirtualProtect },
    { name = "GetProcAddress",             fn = _protected.GetProcAddress },
    { name = "LoadLibraryA",               fn = _protected.LoadLibraryA },
    { name = "DbgBreakPoint",              fn = _protected.DbgBreakPoint },
    { name = "CreateToolhelp32Snapshot",   fn = _protected.CreateToolhelp32Snapshot },
    { name = "Process32First",             fn = _protected.Process32First },
    { name = "Process32Next",              fn = _protected.Process32Next },
    { name = "FindWindowA",                fn = _protected.FindWindowA },
    { name = "CloseHandle",                fn = _protected.CloseHandle },

    -- ntdll (самые важные)
    { name = "NtQueryInformationProcess",  fn = _protected.NtQueryInformationProcess },
    { name = "NtSetInformationThread",     fn = _protected.NtSetInformationThread },
    { name = "RtlCaptureContext",          fn = _protected.RtlCaptureContext },
}
]]

lua.get_cfunc_ptr = function(fn)
    local ptr = ffi.cast("void*", ffi.cast("void(__cdecl*)()", fn))
    return ptr
end

lua.get_state = function()
    local thread = coroutine.running()
    if thread == nil then
        thread = coroutine.create(function() end)
    end

    local thread_str = tostring(thread)
    local hex_addr = thread_str:match("0x%x+")
    if not hex_addr then
        return nil, "Critical failure: failed to get thread address"
    end

    local addr_uint64 = _protected.strtoull(hex_addr, nil, 16)

    return ffi.cast("lua_State*", addr_uint64)
end

lua.clean_env = function()
    local L = lua.get_state()
    if L == nil then
        return false, "Critical: failed to get lua_State"
    end

    _protected.luaL_openlibs(L)

    return true
end

---@param code string
---@return boolean success, string result
lua.execute = function(code)
    local L = _protected.luaL_newstate()
    if L == nil then
        return false, "Critical: failed to init lua_State"
    end

    _protected.luaL_openlibs(L)

    local load_status = _protected.luaL_loadstring(L, code)
    if load_status ~= 0 then
        local err_msg = ffi.string(_protected.lua_tolstring(L, -1, nil))
        _protected.lua_close(L)
        return false, "Compilation error: " .. err_msg
    end

    local call_status = _protected.lua_pcall(L, 0, 1, 0)
    if call_status ~= 0 then
        local err_msg = ffi.string(_protected.lua_tolstring(L, -1, nil))
        _protected.lua_close(L)
        return false, "Code execution error: " .. err_msg
    end

    local raw_result = _protected.lua_tolstring(L, -1, nil)
    local result = raw_result ~= nil and ffi.string(raw_result) or "No return value"

    _protected.lua_close(L)

    return true, result
end

---@param ptr ffi.cdata* Unmanaged pointer to the native function
---@return boolean is_hooked, string reason
lua.is_hooked = function(ptr)
    local bytes = ffi.cast("uint8_t*", ptr)

    local b0 = bytes[0]
    local b1 = bytes[1]

    -- 1. Standard JMP Hooks
    if b0 == 0xE9 or b0 == 0xEB then
        return true, string.format("Inline hook (JMP) detected! First byte: 0x%02X", b0)
    end

    -- 2. Relative CALL Hooks
    if b0 == 0xE8 then
        return true, "Relative CALL hook detected! First byte: 0xE8"
    end

    -- 3. Software Breakpoint
    if b0 == 0xCC then
        return true, "Debugger breakpoint (INT 3) detected!"
    end

    -- 4. x86 PUSH/RET Hook
    if b0 == 0x68 then
        return true, "x86 PUSH/RET stealth hook detected!"
    end

    -- 5. Indirect JMP/CALL
    if b0 == 0xFF and (b1 == 0x25 or b1 == 0x15) then
        return true, "Indirect jump/call (x64 JMP/CALL) detected!"
    end

    -- 6. x64 Trampoline via RAX
    if b0 == 0x48 and b1 == 0xB8 then
        return true, "x64 trampoline via RAX (MOV RAX) detected!"
    end

    -- 7. x64 Trampoline via R11
    if b0 == 0x49 and b1 == 0xBB then
        return true, "x64 trampoline via R11 (MOV R11) detected!"
    end

    -- 8. Multi-byte NOP sled (0F 1F ...)
    if b0 == 0x0F and b1 == 0x1F then
        return true, "Multi-byte NOP sled detected (0F 1F) — possible soft hook padding"
    end

    -- 9. Single-byte NOP chain
    if b0 == 0x90 then
        local nop_count = 1
        for i = 1, 7 do
            if bytes[i] == 0x90 then
                nop_count = nop_count + 1
            else
                break
            end
        end
        if nop_count >= 3 then
            return true, string.format("NOP sled (%d bytes) at function prologue", nop_count)
        end
    end

    -- 10. INT 1 (single-step trap, silent breakpoint)
    if b0 == 0xF1 then
        return true, "INT 1 (single-step trap) detected"
    end

    -- 11. HLT instruction
    if b0 == 0xF4 then
        return true, "HLT instruction in user-mode function — anomaly"
    end

    return false, "Function is clean"
end

-- check C functions
lua.check = function()

end

return lua
