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

-- Лениво загружаем системные библиотеки: модуль должен загружаться и вне
-- Windows (smoke-тесты, CI). Все реальные обращения к функциям всё равно
-- проходят через safe_get и возвращают nil, которого check() и требует.
local function try_load(name)
    local ok, lib = pcall(ffi.load, name)
    if ok then return lib end
    return nil
end

local _protected = (function()
    local kernel32 = try_load("kernel32")
    local ntdll = try_load("ntdll")

    local function safe_get(lib, name)
        if lib == nil then
            local status, res = pcall(function() return ffi.C[name] end)
            return status and res or nil
        end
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

    -- kernel32 (только Windows: на прочих ОС символов нет, и это НЕ детект)
    { name = "IsDebuggerPresent",          fn = _protected.IsDebuggerPresent,          windows = true },
    { name = "CheckRemoteDebuggerPresent", fn = _protected.CheckRemoteDebuggerPresent, windows = true },
    { name = "GetThreadContext",           fn = _protected.GetThreadContext,           windows = true },
    { name = "VirtualProtect",             fn = _protected.VirtualProtect,             windows = true },
    { name = "GetProcAddress",             fn = _protected.GetProcAddress,             windows = true },
    { name = "LoadLibraryA",               fn = _protected.LoadLibraryA,               windows = true },
    { name = "CreateToolhelp32Snapshot",   fn = _protected.CreateToolhelp32Snapshot,   windows = true },
    { name = "Process32First",             fn = _protected.Process32First,             windows = true },
    { name = "Process32Next",              fn = _protected.Process32Next,              windows = true },
    { name = "FindWindowA",                fn = _protected.FindWindowA,                windows = true },
    -- { name = "CloseHandle",                fn = _protected.CloseHandle,               windows = true }, jit trampoline

    -- ntdll (только Windows)
    -- { name = "DbgBreakPoint",              fn = _protected.DbgBreakPoint,             windows = true }, int3; ret - detect
    { name = "NtQueryInformationProcess",  fn = _protected.NtQueryInformationProcess,  windows = true },
    { name = "NtSetInformationThread",     fn = _protected.NtSetInformationThread,     windows = true },
    { name = "RtlCaptureContext",          fn = _protected.RtlCaptureContext,          windows = true },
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

-- Логи модуля скрыты по умолчанию. Включаются через lua.set_verbose(true).
local verbose = false
local function set_verbose(value)
    verbose = not not value
end

-- Строгость разрешения символов. При true (по умолчанию, fail-closed) любой
-- непрочитанный символ — детект. При false символы, которые хост не
-- экспортирует, пропускаются с verbose-логом (для хостов со static-сборкой Lua).
lua.strict = true

local function vlog(fmt, ...)
    if verbose then
        print(string.format("[LUA] " .. fmt, ...))
    end
end

---@param fn function Lua/C функция
---@return ffi.cdata* ptr  Указатель на машинный код функции
---NB: для cdata нативных функций это реальный адрес кода.
---Для обычных Lua-замыканий — свежий FFI-трамплин LuaJIT, байты которого
---не являются кодом функции, поэтому lua.is_hooked
---осмыслен только для cdata-указателей из _protected.*.
lua.get_cfunc_ptr = function(fn)
    local ptr = ffi.cast("void*", ffi.cast("void(__cdecl*)()", fn))
    return ptr
end

-- Канарские символы: если хост не экспортирует вообще ни одного из них,
-- окружение просто не публикует Lua C API (static build), и байт-скан
-- бессмысленен — пропускаем его вместо массового ложного детекта.
local LUA_API_CANARIES = { "luaL_newstate", "luaL_openlibs", "lua_pcall" }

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
---@return string|nil details  При is_hooked == true — список срабатываний через "\n", иначе причина skip'а
lua.check = function()
    -- Если хост не экспортирует ни одного символа Lua C API — окружение его
    -- просто не публикует (static build), и байт-скан бессмысленен.
    local canaries_resolved = 0
    for _, name in ipairs(LUA_API_CANARIES) do
        if _protected[name] ~= nil then
            canaries_resolved = canaries_resolved + 1
        end
    end
    if canaries_resolved == 0 then
        vlog("lua C API symbols not exported by host (static build); byte-scan skipped")
        return false, "Lua C API symbols not exported by host (static build); byte-scan skipped"
    end

    local detections = {}
    local flag = false

    -- Windows API есть только на Windows; на прочих ОС пропускаем эти
    -- символы целиком — их отсутствие не говорит о подмене.
    local on_windows = (ffi.os == "Windows")

    for _, item in ipairs(funcs_to_check) do
        if item.windows and not on_windows then
            vlog("skipping %s (non-Windows platform)", item.name)
        elseif item.fn ~= nil then
            local ptr = lua.get_cfunc_ptr(item.fn)
            if ptr ~= nil then
                local is_hooked, reason = lua.is_hooked(ptr)
                if is_hooked then
                    detections[item.name] = reason
                    flag = true
                end
            elseif lua.strict then
                detections[item.name] = "Failed to resolve function pointer"
                flag = true
            else
                vlog("failed to resolve %s (skipped, strict=false)", item.name)
            end
        elseif lua.strict then
            detections[item.name] = "Function missing/not loaded in environment"
            flag = true
        else
            vlog("%s missing/not loaded in environment (skipped, strict=false)", item.name)
        end
    end

    if not flag then
        return false, "No hooked functions detected"
    end

    local lines = {}
    for name, reason in pairs(detections) do
        table.insert(lines, string.format("\t%s: %s", name, reason))
    end

    return true, "\n" .. table.concat(lines, "\n")
end

lua.set_verbose = set_verbose

return lua
