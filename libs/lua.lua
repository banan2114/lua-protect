local ffi = require 'ffi';
local lua = {}

ffi.cdef [[
    // --- Basic types ---
    typedef struct lua_State lua_State;
    typedef void* HANDLE;
    typedef void* HMODULE;
    typedef void* HWND;

    // --- Lua C API ---
    lua_State *luaL_newstate(void);
    void luaL_openlibs(lua_State *L);
    void lua_close(lua_State *L);
    int luaL_loadstring(lua_State *L, const char *s);
    int lua_pcall(lua_State *L, int nargs, int nresults, int errfunc);
    const char *lua_tolstring(lua_State *L, int idx, size_t *len);

    void lua_rawget(lua_State *L, int idx);
    void lua_rawset(lua_State *L, int idx);
    void lua_pushcclosure(lua_State *L, void *fn, int n);

    // --- System utils ---
    unsigned long long strtoull(const char *str, char **endptr, int base);

    // --- Kernel32 API ---
    int IsDebuggerPresent(void);
    int CheckRemoteDebuggerPresent(HANDLE hProcess, int *pbDebuggerPresent);
    int GetThreadContext(HANDLE hThread, void *lpContext);
    int VirtualProtect(void *lpAddress, size_t dwSize, unsigned long flNewProtect, unsigned long *lpflOldProtect);
    void *GetProcAddress(HMODULE hModule, const char *lpProcName);
    HMODULE LoadLibraryA(const char *lpLibFileName);
    HANDLE CreateToolhelp32Snapshot(unsigned long dwFlags, unsigned long th32ProcessID);
    int Process32First(HANDLE hSnapshot, void *lppe);
    int Process32Next(HANDLE hSnapshot, void *lppe);
    HWND FindWindowA(const char *lpClassName, const char *lpWindowName);
    int CloseHandle(HANDLE hObject);

    // --- Ntdll API ---
    void DbgBreakPoint(void);
    long NtQueryInformationProcess(HANDLE ProcessHandle, int ProcessInformationClass, void *ProcessInformation, unsigned long ProcessInformationLength, unsigned long *ReturnLength);
    long NtSetInformationThread(HANDLE ThreadHandle, int ThreadInformationClass, void *ThreadInformation, unsigned long ThreadInformationLength);
    void RtlCaptureContext(void *ContextRecord);
]]

local _protected = (function()
    local ffi = require("ffi")

    local kernel32 = ffi.load("kernel32")
    local ntdll = ffi.load("ntdll")

    local function safe_get(lib, name)
        local status, res = pcall(function() return lib[name] end)
        if status then return res end
        status, res = pcall(function() return ffi.C[name] end)
        return status and res or nil
    end

    return {
        luaL_newstate              = safe_get(ffi.C, "luaL_newstate"),
        luaL_openlibs              = safe_get(ffi.C, "luaL_openlibs"),
        lua_close                  = safe_get(ffi.C, "lua_close"),
        lua_pcall                  = safe_get(ffi.C, "lua_pcall"),
        luaL_loadstring            = safe_get(ffi.C, "luaL_loadstring"),
        lua_tolstring              = safe_get(ffi.C, "lua_tolstring"),
        strtoull                   = safe_get(ffi.C, "strtoull"),

        lua_rawget                 = safe_get(ffi.C, "lua_rawget"),
        lua_rawset                 = safe_get(ffi.C, "lua_rawset"),
        lua_pushcclosure           = safe_get(ffi.C, "lua_pushcclosure"),

        IsDebuggerPresent          = safe_get(kernel32, "IsDebuggerPresent"),
        CheckRemoteDebuggerPresent = safe_get(kernel32, "CheckRemoteDebuggerPresent"),
        GetThreadContext           = safe_get(kernel32, "GetThreadContext"),
        VirtualProtect             = safe_get(kernel32, "VirtualProtect"),
        GetProcAddress             = safe_get(kernel32, "GetProcAddress"),
        LoadLibraryA               = safe_get(kernel32, "LoadLibraryA"),
        CreateToolhelp32Snapshot   = safe_get(kernel32, "CreateToolhelp32Snapshot"),
        Process32First             = safe_get(kernel32, "Process32First"),
        Process32Next              = safe_get(kernel32, "Process32Next"),
        FindWindowA                = safe_get(kernel32, "FindWindowA"),
        CloseHandle                = safe_get(kernel32, "CloseHandle"),

        DbgBreakPoint              = safe_get(ntdll, "DbgBreakPoint"),
        NtQueryInformationProcess  = safe_get(ntdll, "NtQueryInformationProcess"),
        NtSetInformationThread     = safe_get(ntdll, "NtSetInformationThread"),
        RtlCaptureContext          = safe_get(ntdll, "RtlCaptureContext"),
    }
end)()

local funcs_to_check = {
    -- lua C API
    { name = "luaL_openlibs",              fn = _protected.luaL_openlibs },
    { name = "luaL_newstate",              fn = _protected.luaL_newstate },
    { name = "luaL_loadstring",            fn = _protected.luaL_loadstring },
    { name = "lua_pcall",                  fn = _protected.lua_pcall },
    { name = "lua_tolstring",              fn = _protected.lua_tolstring },
    { name = "lua_rawget",                 fn = _protected.lua_rawget },
    { name = "lua_rawset",                 fn = _protected.lua_rawset },
    { name = "lua_pushcclosure",           fn = _protected.lua_pushcclosure },

    -- kernel32
    { name = "IsDebuggerPresent",          fn = _protected.IsDebuggerPresent },
    { name = "CheckRemoteDebuggerPresent", fn = _protected.CheckRemoteDebuggerPresent },
    { name = "GetThreadContext",           fn = _protected.GetThreadContext },
    { name = "VirtualProtect",             fn = _protected.VirtualProtect },
    { name = "GetProcAddress",             fn = _protected.GetProcAddress },
    { name = "LoadLibraryA",               fn = _protected.LoadLibraryA },
    { name = "CreateToolhelp32Snapshot",   fn = _protected.CreateToolhelp32Snapshot },
    { name = "Process32First",             fn = _protected.Process32First },
    { name = "Process32Next",              fn = _protected.Process32Next },
    { name = "FindWindowA",                fn = _protected.FindWindowA },
    -- { name = "CloseHandle",                fn = _protected.CloseHandle }, jit trampoline

    -- ntdll
    -- { name = "DbgBreakPoint",              fn = _protected.DbgBreakPoint }, int3; ret - detect
    { name = "NtQueryInformationProcess",  fn = _protected.NtQueryInformationProcess },
    { name = "NtSetInformationThread",     fn = _protected.NtSetInformationThread },
    { name = "RtlCaptureContext",          fn = _protected.RtlCaptureContext },
}

local hook_patterns = {
    exact = {
        { { 0xE9 },             "Inline JMP" },
        { { 0xEB },             "Short JMP" },
        { { 0xE8 },             "Relative CALL" },
        { { 0xCC },             "INT3 breakpoint" },
        { { 0xF1 },             "ICEBP" },
        { { 0xF4 },             "HLT" },
        { { 0x68 },             "PUSH/RET hook" },
        { { 0xC3 },             "Unexpected RET" },
        { { 0xC2 },             "Unexpected RET imm16" },

        { { 0x0F, 0x0B },       "UD2" },
        { { 0x0F, 0x1F },       "Multi-byte NOP sled" },

        { { 0xFF, 0x25 },       "RIP-relative JMP" },
        { { 0xFF, 0x15 },       "RIP-relative CALL" },

        { { 0xFF, 0xE0 },       "JMP RAX" },
        { { 0xFF, 0xE1 },       "JMP RCX" },
        { { 0xFF, 0xE2 },       "JMP RDX" },
        { { 0xFF, 0xE3 },       "JMP RBX" },
        { { 0xFF, 0xE6 },       "JMP RSI" },
        { { 0xFF, 0xE7 },       "JMP RDI" },

        { { 0xFF, 0xD0 },       "CALL RAX" },
        { { 0xFF, 0xD1 },       "CALL RCX" },
        { { 0xFF, 0xD2 },       "CALL RDX" },

        { { 0x48, 0x8D, 0x05 }, "LEA RIP stub" },
    },

    ranges = {
        {
            prefix = { 0x48 },
            index = 1,
            first = 0xB8,
            last = 0xBF,
            name = "MOV R64, imm64 trampoline"
        },

        {
            prefix = { 0x49 },
            index = 1,
            first = 0xB8,
            last = 0xBF,
            name = "MOV R8-R15, imm64 trampoline"
        },

        {
            prefix = { 0x41, 0xFF },
            index = 2,
            first = 0xE0,
            last = 0xE7,
            name = "JMP R8-R15"
        },

        {
            prefix = { 0x41, 0xFF },
            index = 2,
            first = 0xD0,
            last = 0xD7,
            name = "CALL R8-R15"
        }
    }
}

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

    if _protected.luaL_openlibs then
        _protected.luaL_openlibs(L)
    end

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
    if ptr == nil then
        return true, "NULL pointer"
    end

    local bytes = ffi.cast("uint8_t*", ptr)

    for _, pattern in ipairs(hook_patterns.exact) do
        local sig = pattern[1]
        local ok = true

        for i = 1, #sig do
            if bytes[i - 1] ~= sig[i] then
                ok = false
                break
            end
        end

        if ok then
            return true, pattern[2]
        end
    end

    for _, pattern in ipairs(hook_patterns.ranges) do
        local ok = true

        for i = 1, #pattern.prefix do
            if bytes[i - 1] ~= pattern.prefix[i] then
                ok = false
                break
            end
        end

        if ok then
            local b = bytes[pattern.index]

            if b >= pattern.first and b <= pattern.last then
                return true, pattern.name
            end
        end
    end

    if bytes[0] == 0x90 then
        local count = 1

        for i = 1, 15 do
            if bytes[i] ~= 0x90 then
                break
            end

            count = count + 1
        end

        if count >= 4 then
            return true, ("NOP sled (%d bytes)"):format(count)
        end
    end

    return false, "Function is clean"
end

---@return boolean is_hooked return true if hook founded
---@return table detections Table with hook details { [FunctionName] = "Reason" }
lua.check = function()
    local detections = {}
    local flag = false

    for _, item in ipairs(funcs_to_check) do
        if item.fn ~= nil then
            local ptr = lua.get_cfunc_ptr(item.fn)
            if ptr ~= nil then
                local is_hooked, reason = lua.is_hooked(ptr)
                if is_hooked then
                    detections[item.name] = reason
                    flag = true
                end
            else
                detections[item.name] = "Failed to resolve function pointer"
                flag = true
            end
        else
            detections[item.name] = "Function missing/not loaded in environment"
            flag = true
        end
    end

    local lines = {}
    for name, reason in pairs(detections) do
        table.insert(lines, string.format("\t%s: %s", name, reason))
    end

    return flag, ("\n" .. table.concat(lines, "\n"))
end

return lua
