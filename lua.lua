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

    local addr_uint64 = ffi.C.strtoull(hex_addr, nil, 16)

    return ffi.cast("lua_State*", addr_uint64)
end

lua.clean_env = function()
    local L = lua.get_state()
    if L == nil then
        return false, "Critical: failed to get lua_State"
    end

    ffi.C.luaL_openlibs(L)

    return true
end

---@param code string
---@return boolean success, string result
lua.execute = function(code)
    local L = ffi.C.luaL_newstate()
    if L == nil then
        return false, "Critical: failed to init lua_State"
    end

    ffi.C.luaL_openlibs(L)

    local load_status = ffi.C.luaL_loadstring(L, code)
    if load_status ~= 0 then
        local err_msg = ffi.string(ffi.C.lua_tolstring(L, -1, nil))
        ffi.C.lua_close(L)
        return false, "Compilation error: " .. err_msg
    end

    local call_status = ffi.C.lua_pcall(L, 0, 1, 0)
    if call_status ~= 0 then
        local err_msg = ffi.string(ffi.C.lua_tolstring(L, -1, nil))
        ffi.C.lua_close(L)
        return false, "Code execution error: " .. err_msg
    end

    local raw_result = ffi.C.lua_tolstring(L, -1, nil)
    local result = raw_result ~= nil and ffi.string(raw_result) or "No return value"

    ffi.C.lua_close(L)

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

    return false, "Function is clean"
end

return lua
