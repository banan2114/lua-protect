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

-- Подписи, которые сами по себе (без разрешения цели) означают подмену:
-- int3/int1/ud2 в прологе ставят только отладчик или патчер, а загрузка
-- 64-битной константы в регистр — классический детур.
--
-- Чего здесь сознательно НЕТ: `E8` (call), `68` (push), `C3`/`C2` (ret),
-- `F4` (hlt), `0F 1F` (nop), `48 8D 05` (lea rax,[rip+..]) и любые `FF /2`,
-- `FF /4`. Это обычные инструкции, с которых начинается масса честных функций:
-- на glibc `48 8D 05` в начале имеет хотя бы `time()`, а `E9`/`FF 25` в
-- прологе — нормальный форвард-экспорт (kernel32 -> kernelbase) и PLT-заглушка.
-- Раньше список помечал их как хук, то есть защита на чистой машине убивала
-- процесс (crash_on_detect) по честному коду.
local hook_patterns = {
    exact = {
        { { 0xCC },             "INT3 breakpoint" },
        { { 0xF1 },             "ICEBP" },
        { { 0x0F, 0x0B },       "UD2" },
    },

    ranges = {
        { prefix = { 0x48 }, index = 1, first = 0xB8, last = 0xBF,
          name = "MOV R64, imm64 trampoline" },
        { prefix = { 0x49 }, index = 1, first = 0xB8, last = 0xBF,
          name = "MOV R8-R15, imm64 trampoline" },
    },

    -- Переходы и вызовы в прологе: хук только если цель *не* принадлежит
    -- никакому модулю (то есть ведёт в анонимную RWX-память, куда пишут
    -- детуры). Цель внутри того же образа — обычный thunk, цель в другом
    -- загруженном модуле — форвард-экспорт. Оба случая честные.
    jumps = {
        { bytes = { 0xE9 },             kind = "rel32", name = "Inline JMP" },
        { bytes = { 0xEB },             kind = "rel8",  name = "Short JMP" },
        { bytes = { 0xFF, 0x25 },       kind = "ind32", name = "RIP-relative JMP" },
        { bytes = { 0xFF, 0x15 },       kind = "ind32", name = "RIP-relative CALL" },
        { bytes = { 0xFF }, range = { 0xE0, 0xE7 }, kind = "reg", name = "JMP register" },
        { bytes = { 0xFF }, range = { 0xD0, 0xD7 }, kind = "reg", name = "CALL register" },
        { bytes = { 0x41, 0xFF }, range = { 0xE0, 0xE7 }, kind = "reg", name = "JMP R8-R15" },
        { bytes = { 0x41, 0xFF }, range = { 0xD0, 0xD7 }, kind = "reg", name = "CALL R8-R15" },
    },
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

-- LP_TEST_TRACE is the switch every suite already uses to make a crash name its
-- own stage; verbose is the user-facing one. A suite that dies on a platform we
-- cannot run locally can only be debugged through the first of them.
local TRACE = os.getenv("LP_TEST_TRACE") ~= nil

local function trace(fmt, ...)
    if verbose or TRACE then
        io.stdout:write(string.format("[LUA] " .. fmt .. "\n", ...))
        io.stdout:flush()
    end
end

--- Чистая часть проверки: что говорят первые байты функции сами по себе.
--- Отдельно от is_hooked(), чтобы это можно было тестировать на байтах,
--- не выделяя исполняемую память.
---@param bytes string первые байты пролога (>= 4)
---@return boolean|nil is_hooked nil = «переход, надо смотреть цель»
---@return string|nil reason
function lua.match_bytes(bytes)
    assert(type(bytes) == "string", "match_bytes expects a string")

    for _, pattern in ipairs(hook_patterns.exact) do
        local sig = pattern[1]
        if #bytes >= #sig and bytes:sub(1, #sig) == string.char(unpack(sig)) then
            return true, pattern[2]
        end
    end

    for _, pattern in ipairs(hook_patterns.ranges) do
        local prefix = pattern.prefix
        if bytes:sub(1, #prefix) == string.char(unpack(prefix)) then
            local b = bytes:byte(pattern.index + 1)
            if b and b >= pattern.first and b <= pattern.last then
                return true, pattern.name
            end
        end
    end

    -- NOP-площадка в начале функции: так выглядит «место под патч» у горячих
    -- хуков. Выравнивание компилятора кладёт nop *перед* точкой входа, поэтому
    -- четыре и более подряд в самой точке входа остаются сигналом.
    if bytes:byte(1) == 0x90 then
        local count = 0
        for i = 1, math.min(#bytes, 16) do
            if bytes:byte(i) ~= 0x90 then break end
            count = count + 1
        end
        if count >= 4 then
            return true, string.format("NOP sled (%d bytes)", count)
        end
    end

    for _, pattern in ipairs(hook_patterns.jumps) do
        local prefix = pattern.bytes
        if bytes:sub(1, #prefix) == string.char(unpack(prefix)) then
            if not pattern.range then
                return nil, pattern.name, pattern.kind
            end
            local b = bytes:byte(#prefix + 1)
            if b and b >= pattern.range[1] and b <= pattern.range[2] then
                return nil, pattern.name, pattern.kind
            end
        end
    end

    return false, "Function is clean"
end

-- Принадлежность указателя модулю: путь к образу, "anon" для приватной
-- памяти (сюда пишут детуры) или nil, если платформа не умеет отвечать.
local module_of

do
    if ffi.os == "Windows" then
        pcall(ffi.cdef, [[
            typedef struct {
                void *BaseAddress; void *AllocationBase;
                unsigned long AllocationProtect; unsigned long pad1;
                size_t RegionSize;
                unsigned long State; unsigned long Protect;
                unsigned long Type; unsigned long pad2;
            } OX_MBI;
            /* Буфер объявлен void*, а не OX_MBI*: у LuaJIT на одно имя
               функции одна сигнатура, и модуль, объявивший VirtualQuery со
               своей структурой, молча заменяет её — после этого вызов из
               другого модуля с другой структурой падает на конвертации
               аргумента, а не на вызове. */
            size_t VirtualQuery(const void *lpAddress, void *mbi, size_t dwLength);
            unsigned long GetModuleFileNameA(void *hModule, char *lpFilename, unsigned long nSize);
        ]])
        local kernel32 = try_load("kernel32")
        local VirtualQuery = kernel32 and pcall(function() return kernel32.VirtualQuery end)
            and kernel32.VirtualQuery or nil
        local GetModuleFileNameA = kernel32 and kernel32.GetModuleFileNameA or nil
        if VirtualQuery and GetModuleFileNameA then
            local MEM_IMAGE = 0x1000000
            module_of = function(ptr)
                if ptr == nil then return nil end
                local mbi = ffi.new("OX_MBI")
                if VirtualQuery(ptr, mbi, ffi.sizeof(mbi)) == 0 then return nil end
                if mbi.Type ~= MEM_IMAGE then return "anon" end
                local buf = ffi.new("char[?]", 520)
                local n = GetModuleFileNameA(mbi.AllocationBase, buf, 520)
                if n == 0 then return nil end
                return ffi.string(buf, n)
            end
        end
    else
        pcall(ffi.cdef, [[
            typedef struct {
                const char *dli_fname; void *dli_fbase;
                const char *dli_sname; void *dli_saddr;
            } OX_Dl_info;
            int dladdr(const void *addr, OX_Dl_info *info);
        ]])
        local dl = try_load("dl")
        local dladdr = (dl and dl.dladdr) or (function()
            local ok, fn = pcall(function() return ffi.C.dladdr end)
            return ok and fn or nil
        end)()
        if dladdr then
            module_of = function(ptr)
                if ptr == nil then return nil end
                local info = ffi.new("OX_Dl_info")
                if dladdr(ptr, info) == 0 then return "anon" end
                if info.dli_fname == nil then return "anon" end
                return ffi.string(info.dli_fname)
            end
        end
    end
end

lua.module_of = module_of

--- Лежит ли адрес внутри образа модуля (а не в приватной/неизвестной памяти).
--- "anon" означает приватную страницу: читать её вслепую нельзя — детур,
--- указывающий в анонимную память, это уже детект, а не повод упасть.
---@param address ffi.cdata*
---@return boolean
local function in_image(address)
    if module_of == nil then return false end
    local where = module_of(address)
    return where ~= nil and where ~= "anon"
end

--- Разрешить цель перехода по байтам пролога.
---
--- `readable` — предикат для косвенного перехода: дисплейсмент берётся из
--- проверяемых байтов, и переход по нему читает адрес, который никто не
--- проверял. Пролог, указывающий в незамапленную страницу, ронял процесс
--- (на macOS — сразу, на Linux — когда как), а `is_hooked` обещает не падать.
---@param readable fun(address: ffi.cdata*): boolean|nil
---@return ffi.cdata*|nil target
local function jump_target(ptr, kind, bytes, readable)
    if kind == "reg" then return nil end
    local base = ffi.cast("uint8_t*", ptr)
    local target
    if kind == "rel32" then
        local rel = ffi.cast("int32_t*", base + 1)[0]
        target = ffi.cast("uint8_t*", base + 5) + rel
    elseif kind == "rel8" then
        local rel = ffi.cast("int8_t*", base + 1)[0]
        target = ffi.cast("uint8_t*", base + 2) + rel
    elseif kind == "ind32" then
        local disp = ffi.cast("int32_t*", base + 2)[0]
        local slot = ffi.cast("void**", base + 6 + disp)
        -- Только внутри образа модуля: слот из случайных байтов почти всегда
        -- указывает в никуда, и чтение по нему — это SIGSEGV, а не детект.
        if readable ~= nil and not readable(slot) then return nil end
        target = slot[0]
    end
    return target
end

lua.jump_target = jump_target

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

--- Проверить пролог нативной функции на признаки хука.
---@param ptr ffi.cdata* Unmanaged pointer to the native function
---@return boolean is_hooked, string reason
lua.is_hooked = function(ptr)
    if ptr == nil then
        return true, "NULL pointer"
    end

    local bytes = ffi.string(ffi.cast("uint8_t*", ptr), 16)
    trace("is_hooked: %s %s", tostring(ptr), (bytes:gsub(".", function(c)
        return string.format("%02X", c:byte())
    end)))
    local verdict, reason, kind = lua.match_bytes(bytes)
    trace("is_hooked: match %s (%s, %s)", tostring(verdict), tostring(reason), tostring(kind))

    if verdict == false then
        return false, reason
    end

    if verdict == true then
        return true, reason
    end

    -- Переход в прологе. Регистровые переходы разрешить нельзя: `jmp rax`
    -- в самом начале честные экспорты не начинают, это детур.
    if kind == "reg" then
        return true, reason .. " (register target)"
    end

    local target = lua.jump_target(ptr, kind, bytes, in_image)
    trace("is_hooked: target %s", tostring(target))

    if target == nil then
        if kind == "ind32" then
            -- Не «подозрительно», а «не смогли посмотреть»: слот вне образа
            -- модуля (или карты модулей нет). Детект здесь убивал бы процесс
            -- на честном PLT-стабе, поэтому пропускаем.
            return false, reason .. " (indirect slot outside known images, not followed)"
        end
        return true, reason .. " (unresolvable target)"
    end

    if module_of == nil then
        -- Нечем разрешать цели — не выдумываем детект.
        vlog("%s -> %s (module lookup unavailable, skipped)", reason, tostring(target))
        return false, reason .. " (module lookup unavailable, skipped)"
    end

    local own = module_of(ptr)
    local destination = module_of(target)

    if own == nil or destination == nil then
        return false, reason .. " (target outside known modules, lookup inconclusive)"
    end

    if destination == "anon" then
        return true, string.format("%s -> anonymous memory (%s)", reason, tostring(target))
    end

    if destination == own then
        vlog("%s -> same image (thunk), skipped", reason)
        return false, reason .. " (same image)"
    end

    -- Форвард-экспорт: kernel32 -> kernelbase и PLT-заглушки выглядят ровно так.
    vlog("%s -> %s (forwarded), skipped", reason, destination)
    return false, reason .. " (forwarded to " .. destination .. ")"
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
