local ffi = require("ffi")

-- Модуль — только Windows x64. Загружаем библиотеки лениво и под pcall, чтобы
-- модуль можно было require в CI/Linux для smoke-тестов (все проверки при
-- этом честно отвечают "unsupported platform", а не падают на require).
local IS_WINDOWS = (ffi.os == "Windows") and (ffi.arch == "x64")

local function try_load(name)
    local ok, lib = pcall(ffi.load, name)
    if ok then return lib end
    return nil
end

local kernel32 = IS_WINDOWS and try_load("kernel32") or nil
local user32   = IS_WINDOWS and try_load("user32") or nil
local ntdll    = IS_WINDOWS and try_load("ntdll") or nil

local LIBS_OK = kernel32 ~= nil and user32 ~= nil and ntdll ~= nil

local TRACE = os.getenv("LP_TEST_TRACE") ~= nil

local function unsupported()
    return false, string.format("unsupported platform: %s/%s (requires Windows x64)", ffi.os, ffi.arch)
end

-- Ищет entry как "слово" внутри name — совпадение засчитывается,
-- только если символы вокруг матча не буквенно-цифровые. Так "winobj" не будет
-- детектиться на "winobject.exe", а "gdb.exe" — на "xgdb.exe".
-- Компромисс осознанный: лучше редкий false negative, чем краш на легитимном хосте.
local function boundary_match(name, entry)
    local init = 1

    while true do
        local s, e = name:find(entry, init, true)
        if not s then
            return false
        end

        local before_ok = (s == 1) or not name:sub(s - 1, s - 1):match("%w")
        local after = (e < #name) and name:sub(e + 1, e + 1) or ""
        local after_ok = (after == "") or not after:match("%w")

        if before_ok and after_ok then
            return true
        end

        init = s + 1
    end
end

ffi.cdef [[
    typedef void* HANDLE;
    typedef void* HWND;
    typedef unsigned long DWORD;
    typedef int BOOL;
    typedef long NTSTATUS;
    typedef unsigned int UINT;

    typedef struct __declspec(align(16)) _CONTEXT64_DEBUG {
        uint64_t P1Home;
        uint64_t P2Home;
        uint64_t P3Home;
        uint64_t P4Home;
        uint64_t P5Home;
        uint64_t P6Home;

        uint32_t ContextFlags;
        uint32_t MxCsr;

        uint16_t SegCs;
        uint16_t SegDs;
        uint16_t SegEs;
        uint16_t SegFs;
        uint16_t SegGs;
        uint16_t SegSs;

        uint32_t EFlags;

        uint64_t Dr0;
        uint64_t Dr1;
        uint64_t Dr2;
        uint64_t Dr3;
        uint64_t Dr6;
        uint64_t Dr7;

        uint8_t Reserved[1112];
    } CONTEXT64_DEBUG;

    typedef struct _PROCESSENTRY32 {
        DWORD   dwSize;
        DWORD   cntUsage;
        DWORD   th32ProcessID;
        uintptr_t th32DefaultHeapID;
        DWORD   th32ModuleID;
        DWORD   cntThreads;
        DWORD   th32ParentProcessID;
        long    pcPriClassBase;
        DWORD   dwFlags;
        char    szExeFile[260];
    } PROCESSENTRY32;

    typedef struct _MODULEENTRY32 {
        DWORD   dwSize;
        DWORD   th32ModuleID;
        DWORD   th32ProcessID;
        DWORD   GlblcntUsage;
        DWORD   ProccntUsage;
        uint8_t *modBaseAddr;
        DWORD   modBaseSize;
        void*   hModule;
        char    szModule[256];
        char    szExePath[260];
    } MODULEENTRY32;

    typedef struct _PROCESS_BASIC_INFORMATION {
        NTSTATUS ExitStatus;
        void* PebBaseAddress;
        uintptr_t AffinityMask;
        long BasePriority;
        uintptr_t UniqueProcessId;
        uintptr_t InheritedFromUniqueProcessId;
    } PROCESS_BASIC_INFORMATION;

    void RaiseFailFastException(
        void* exceptionRecord,
        void* contextRecord,
        unsigned int flags
    );

    void ExitProcess(UINT);
    void FatalExit(int);
    void abort(void);
    int TerminateProcess(HANDLE, unsigned int);

    void DbgBreakPoint(void);
    uint32_t GetLastError(void);

    BOOL VirtualProtect(
        void* lpAddress,
        size_t dwSize,
        uint32_t flNewProtect,
        uint32_t* lpflOldProtect
    );

    void* VirtualAlloc(
        void* lpAddress,
        size_t dwSize,
        unsigned long flAllocationType,
        unsigned long flProtect
    );

    DWORD GetCurrentProcessId();
    HANDLE GetCurrentProcess(void);
    HANDLE GetCurrentThread(void);

    BOOL IsDebuggerPresent(void);
    BOOL CheckRemoteDebuggerPresent(HANDLE hProcess, BOOL* pbDebuggerPresent);

    BOOL GetThreadContext(HANDLE hThread, CONTEXT64_DEBUG* lpContext);
    BOOL CloseHandle(HANDLE hObject);

    HANDLE CreateToolhelp32Snapshot(DWORD dwFlags, DWORD th32ProcessID);
    BOOL Process32First(HANDLE hSnapshot, PROCESSENTRY32* lppe);
    BOOL Process32Next(HANDLE hSnapshot, PROCESSENTRY32* lppe);
    BOOL Module32First(HANDLE hSnapshot, MODULEENTRY32* lpme);
    BOOL Module32Next(HANDLE hSnapshot, MODULEENTRY32* lpme);

    HWND FindWindowA(const char* lpClassName, const char* lpWindowName);
    DWORD GetWindowThreadProcessId(HWND hWnd, DWORD* lpdwProcessId);

    void RtlCaptureContext(void* ContextRecord);

    NTSTATUS NtSetInformationThread(
        HANDLE hThread,
        DWORD ThreadInformationClass,
        void* ThreadInformation,
        DWORD ThreadInformationLength
    );
    NTSTATUS NtQueryInformationProcess(
        HANDLE ProcessHandle,
        DWORD ProcessInformationClass,
        void* ProcessInformation,
        DWORD ProcessInformationLength,
        DWORD* ReturnLength
    );

    NTSTATUS NtQuerySystemInformation(
        DWORD SystemInformationClass,
        void* SystemInformation,
        DWORD SystemInformationLength,
        DWORD* ReturnLength
    );

    typedef struct _THREADENTRY32 {
        DWORD   dwSize;
        DWORD   cntUsage;
        DWORD   th32ThreadID;
        DWORD   th32OwnerProcessID;
        long    tpBasePri;
        long    tpDeltaPri;
        DWORD   dwFlags;
    } THREADENTRY32;

    /* x64 layout (Win10+ PartitionId lives inside __alignment1). */
    typedef struct _MEMORY_BASIC_INFORMATION {
        void*       BaseAddress;       // 0
        void*       AllocationBase;    // 8
        uint32_t    AllocationProtect; // 16
        uint32_t    __alignment1;      // 20
        uint64_t    RegionSize;        // 24
        uint32_t    State;             // 32
        uint32_t    Protect;           // 36
        uint32_t    Type;              // 40
        uint32_t    __alignment2;      // 44
    } MEMORY_BASIC_INFORMATION;

    /* Partial (prefix-only) exception structs: only ExceptionCode is read. */
    typedef struct _EXCEPTION_RECORD_MIN {
        uint32_t ExceptionCode;
        uint32_t ExceptionFlags;
        void*    ExceptionRecord;
        void*    ExceptionAddress;
        uint32_t NumberParameters;
    } EXCEPTION_RECORD_MIN;

    typedef struct _EXCEPTION_POINTERS_MIN {
        EXCEPTION_RECORD_MIN* ExceptionRecord;
        void*                 ContextRecord;
    } EXCEPTION_POINTERS_MIN;

    /* void*, а не MEMORY_BASIC_INFORMATION*: у LuaJIT на одно имя функции
       одна сигнатура на весь процесс. libs/lua.lua объявляет VirtualQuery со
       своей структурой; кто загрузился последним, тот и определяет сигнатуру,
       и вызов из другого модуля падает на конвертации аргумента. Так падал
       windows-CI: проверки libs.antidebug получали ошибку вместо ответа. */
    size_t VirtualQuery(void* lpAddress, void* lpBuffer, size_t dwLength);
    DWORD  GetCurrentThreadId(void);
    HANDLE OpenThread(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwThreadId);
    DWORD  SuspendThread(HANDLE hThread);
    DWORD  ResumeThread(HANDLE hThread);
    BOOL   Thread32First(HANDLE hSnapshot, THREADENTRY32* lpte);
    BOOL   Thread32Next(HANDLE hSnapshot, THREADENTRY32* lpte);

    void*    AddVectoredExceptionHandler(uint32_t First, void* Handler);
    uint32_t RemoveVectoredExceptionHandler(void* Handle);
    void     RaiseException(uint32_t dwExceptionCode, uint32_t dwExceptionFlags, uint32_t nNumberOfArguments, void* lpArguments);
]]

local MEM_COMMIT             = 0x1000
local MEM_RESERVE            = 0x2000
local MEM_PRIVATE            = 0x20000
local PAGE_EXECUTE_READWRITE = 0x40
local PAGE_EXECUTE_WRITECOPY = 0x80

local TH32CS_SNAPPROCESS     = 0x00000002
local TH32CS_SNAPMODULE      = 0x00000008
local TH32CS_SNAPMODULE32    = 0x00000010
local TH32CS_SNAPTHREAD      = 0x00000004
local THREAD_SUSPEND_RESUME  = 0x0002
local THREAD_GET_CONTEXT     = 0x0008
local INVALID_HANDLE_VALUE   = ffi.cast("HANDLE", ffi.cast("intptr_t", -1))

local config                 = {
    process_blacklist = {
        -- HTTP/Network Debuggers & Proxies
        ["httpdebugger"] = true,
        ["http debugger"] = true,
        ["httpdebug"] = true,
        ["wireshark"] = true,
        ["fiddler"] = true,
        ["charlesproxy"] = true,
        ["charles.exe"] = true,
        ["httptoolkit"] = true,
        ["burpsuite"] = true,
        ["mitmproxy"] = true,
        ["owasp"] = true,
        ["zap.exe"] = true,
        ["proxifier"] = true,
        ["wshark"] = true,
        ["npcap"] = true,
        ["tcpview"] = true,

        -- Memory Editors, Trainers & Tools
        ["cheatengine"] = true,
        ["cheat engine"] = true,
        ["cheat_engine"] = true,
        ["cheat-engine"] = true,
        ["artmoney"] = true,
        ["wemod"] = true,
        ["engineowning"] = true,
        ["crysearch"] = true,
        ["cheat table"] = true,
        ["memedit"] = true,

        -- Debuggers & Disassemblers
        ["x64dbg"] = true,
        ["x32dbg"] = true,
        ["ollydbg"] = true,
        ["windbg"] = true,
        ["immunitydebugger"] = true,
        ["ghidra"] = true,
        ["ida64"] = true,
        ["idat64"] = true,
        ["idaq"] = true,
        ["idat"] = true,
        ["gdb.exe"] = true,
        ["cutter.exe"] = true,
        ["radare2"] = true,

        -- Process & Memory Analysis Tools
        ["processhacker"] = true,
        ["systeminformer"] = true,
        ["procexp"] = true, -- Process Explorer
        ["procmon"] = true, -- Process Monitor
        ["scylla"] = true,
        ["reclass"] = true,
        ["peview"] = true,
        ["pestudio"] = true,
        ["detectiteasy"] = true,
        ["apimonitor"] = true, -- API Monitor
        ["winobj"] = true,

        -- .NET / Java Decompilers & Analysis
        ["dnspy"] = true,
        ["ilspy"] = true,
        ["dotpeek"] = true,
        ["de4dot"] = true,

        -- Injectors, Dumpers & Anti-Anti-Debug
        ["extremeinjector"] = true,
        ["extreme injector"] = true,
        ["ksdumper"] = true,
        ["megadumper"] = true,
        ["scyllahide"] = true,
        ["titanhide"] = true,
        ["hyperhide"] = true,
        ["strongodbg"] = true
    },

    module_blacklist = {
        -- Frida (dynamic instrumentation)
        ["frida-agent"] = true,
        ["frida-gadget"] = true,
        ["frida-winjector"] = true,
        ["frida-helper"] = true,

        -- DBI / hooking frameworks
        ["substrate"] = true,
        ["easyhook"] = true,
        ["detours"] = true,
        ["minhook"] = true,

        -- Injectors / anti-anti-debug modules
        ["scylla"] = true,
        ["scyllahide"] = true,
        ["extremeinjector"] = true,
        ["xenos"] = true,
        ["titanhide"] = true,
        ["hyperhide"] = true,

        -- .NET
        ["dnspy"] = true,
        ["clrdbg"] = true,
    },

    window_class_blacklist = {
        "OLLYDBG",   -- OllyDbg
        "PhTreeNew", -- custom control Process Hacker / System Informer
    },

    window_class_generic = {
        "TForm",          -- Delphi/Lazarus VCL — Cheat Engine
        "Qt5QWindowIcon", -- Qt5 tray-icon класс — IDA/x64dbg
    },

    window_name_blacklist = {
        "Cheat Engine",
        "x64dbg",
        "x32dbg",
        "Scylla",
        "Process Hacker",
        "System Informer"
    }
}

local antidebug              = {}

-- Логи модуля скрыты по умолчанию. Включаются через antidebug.set_verbose(true).
local verbose = false
local function vlog(fmt, ...)
    if verbose then
        print(string.format("[ANTIDEBUG] " .. fmt, ...))
    end
end

-- Ассерты структуры CONTEXT выполняются только на целевой платформе: на прочих
-- они бессмысленны, а на целевой — защита от сломанной FFI-раскладки.
if IS_WINDOWS then
    assert(ffi.sizeof("CONTEXT64_DEBUG") == 1232)
    assert(ffi.alignof("CONTEXT64_DEBUG") == 16)
    assert(ffi.offsetof("CONTEXT64_DEBUG", "ContextFlags") == 0x30)
    assert(ffi.offsetof("CONTEXT64_DEBUG", "Dr0") == 0x48)
    assert(ffi.offsetof("CONTEXT64_DEBUG", "Dr3") == 0x60)
    assert(ffi.sizeof("MEMORY_BASIC_INFORMATION") == 48)
    assert(ffi.offsetof("MEMORY_BASIC_INFORMATION", "RegionSize") == 24)
    assert(ffi.offsetof("MEMORY_BASIC_INFORMATION", "Protect") == 36)
    assert(ffi.sizeof("THREADENTRY32") == 28)
end

local CONTEXT_DEBUG_REGISTERS_AMD64 = 0x00100010

-- Конвертация uint64 в "%08X%08X". Корректна на little-endian (целевой
-- Windows x64): первая половина — старшие 32 бита.
local function hex64(value)
    local storage = ffi.new("uint64_t[1]", value)
    local parts = ffi.cast("uint32_t*", storage)

    return string.format(
        "%08X%08X",
        tonumber(parts[1]),
        tonumber(parts[0])
    )
end

--- Собрать RWX-страницу с машинным кодом.
--- @return ffi.cdata*|nil  nil, если VirtualAlloc не выделил память
--- (например, процесс под ACG/CIG) — вызывающий код обязан это обработать.
local function asm(bytes, ctype)
    ctype = ctype or "void(*)()"

    if kernel32 == nil then
        return nil
    end

    local mem = kernel32.VirtualAlloc(
        nil,
        #bytes,
        bit.bor(MEM_COMMIT, MEM_RESERVE),
        PAGE_EXECUTE_READWRITE
    )

    -- В LuaJIT NULL-указатель == nil.
    if mem == nil then
        return nil
    end

    ffi.copy(mem, bytes, #bytes)

    return ffi.cast(ctype, mem)
end

function antidebug.is_debugger_present()
    if not LIBS_OK then
        return unsupported()
    end

    if ffi.C.IsDebuggerPresent() ~= 0 then
        return true, "Hardware/Software debugger detected via IsDebuggerPresent"
    end

    local is_remote = ffi.new("int[1]")
    if ffi.C.CheckRemoteDebuggerPresent(ffi.C.GetCurrentProcess(), is_remote) ~= 0 then
        if is_remote[0] ~= 0 then
            return true, "Active debugger session detected via CheckRemoteDebuggerPresent"
        end
    end

    return false
end

function antidebug.check_nt_info()
    if not LIBS_OK then
        return unsupported()
    end

    local current_process = ffi.cast("HANDLE", -1)
    local status

    -- ProcessDebugPort (7)
    local debug_port = ffi.new("uintptr_t[1]")
    status = ntdll.NtQueryInformationProcess(current_process, 7, debug_port, ffi.sizeof("uintptr_t"), nil)
    if status == 0 and debug_port[0] ~= 0 then
        return true, "Debugger detected via ProcessDebugPort (Class 7)"
    end

    -- ProcessDebugObjectHandle (30)
    -- cdata-указатели не бывают falsy в смысле "не cdata", поэтому сравниваем по значению.
    local debug_object = ffi.new("HANDLE[1]")
    status = ntdll.NtQueryInformationProcess(current_process, 30, debug_object, ffi.sizeof("HANDLE"), nil)
    if status == 0 and ffi.cast("uintptr_t", debug_object[0]) ~= 0 then
        return true, "Debugger detected via ProcessDebugObjectHandle (Class 30)"
    end

    -- ProcessDebugFlags (31)
    local debug_flags = ffi.new("uint32_t[1]")
    status = ntdll.NtQueryInformationProcess(current_process, 31, debug_flags, 4, nil)
    if status == 0 and debug_flags[0] == 0 then
        return true, "Debugger detected via ProcessDebugFlags (Class 31)"
    end

    return false
end

function antidebug.scan_windows()
    if not LIBS_OK then
        return unsupported()
    end

    local api = user32
    local function trace(what)
        if TRACE then io.stdout:write("    scan_windows: " .. what .. "\n"); io.stdout:flush() end
    end

    -- Уникальные классы: сами по себе достаточны, кросс-проверка не нужна.
    -- В LuaJIT NULL cdata == nil, поэтому сравнение корректно.
    for _, class_name in ipairs(config.window_class_blacklist) do
        trace("class " .. class_name)
        if api.FindWindowA(class_name, nil) ~= nil then
            return true, "Blacklisted window class detected: " .. class_name
        end
    end

    for _, window_name in ipairs(config.window_name_blacklist) do
        trace("title " .. window_name)
        if api.FindWindowA(nil, window_name) ~= nil then
            return true, "Blacklisted window title detected: " .. window_name
        end
    end

    -- Generic-классы (Qt5, Delphi VCL и т.п.): совпадение по классу — не
    -- приговор. Триггерим, только если процесс-владелец окна ЕСТЬ в
    -- process_blacklist. Имя процесса берём через Toolhelp-снапшот
    -- (process_name_by_pid): это заметно надёжнее снапшота модулей ЧУЖОГО
    -- процесса, который часто падает (штраф по доступу/WOW64).
    for _, class_name in ipairs(config.window_class_generic) do
        trace("generic " .. class_name)
        local hwnd = api.FindWindowA(class_name, nil)

        if hwnd ~= nil then
            local pid = ffi.new("DWORD[1]")
            api.GetWindowThreadProcessId(hwnd, pid)

            if pid[0] ~= 0 then
                local owner = antidebug.process_name_by_pid(pid[0])

                if owner == nil then
                    vlog("scan_windows: cannot resolve owner process for window (class: %s, PID: %d)",
                        class_name, tonumber(pid[0]))
                else
                    local owner_l = owner:lower()

                    for blacklisted, _ in pairs(config.process_blacklist) do
                        if boundary_match(owner_l, blacklisted) then
                            return true, string.format(
                                "Suspicious window (class: %s, PID: %d) owned by blacklisted process: %s",
                                class_name, tonumber(pid[0]), owner
                            )
                        end
                    end
                end
            end
        end
    end

    return false
end

function antidebug.process_check()
    if not LIBS_OK then
        return unsupported()
    end

    if TRACE then io.stdout:write("    process_check\n"); io.stdout:flush() end

    local snapshot = ffi.C.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE then
        return false, "Failed to create process snapshot"
    end

    local entry = ffi.new("PROCESSENTRY32")
    entry.dwSize = ffi.sizeof("PROCESSENTRY32")

    if ffi.C.Process32First(snapshot, entry) ~= 0 then
        repeat
            local exe_name = ffi.string(entry.szExeFile):lower()
            local found = false

            for blacklisted, _ in pairs(config.process_blacklist) do
                if boundary_match(exe_name, blacklisted) then
                    found = true
                    break
                end
            end

            if found then
                ffi.C.CloseHandle(snapshot)
                return true, string.format("Blacklisted process detected: %s", exe_name)
            end
        until ffi.C.Process32Next(snapshot, entry) == 0
    end

    ffi.C.CloseHandle(snapshot)
    return false, "No blacklisted processes found"
end

---@param target_pid integer|nil
function antidebug.check_modules(target_pid)
    if not LIBS_OK then
        return unsupported()
    end

    target_pid = target_pid or ffi.C.GetCurrentProcessId()

    if TRACE then io.stdout:write("    check_modules pid " .. tostring(target_pid) .. "\n"); io.stdout:flush() end

    local flags = bit.bor(TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32)
    local snapshot = ffi.C.CreateToolhelp32Snapshot(flags, target_pid)

    if snapshot == INVALID_HANDLE_VALUE then
        return false, "Failed to create module snapshot"
    end

    local entry = ffi.new("MODULEENTRY32")
    entry.dwSize = ffi.sizeof("MODULEENTRY32")

    if ffi.C.Module32First(snapshot, entry) ~= 0 then
        repeat
            local module_name = ffi.string(entry.szModule):lower()
            local found = false

            for blacklisted, _ in pairs(config.module_blacklist) do
                if boundary_match(module_name, blacklisted) then
                    found = true
                    break
                end
            end

            if found then
                local module_path = ffi.string(entry.szExePath)
                ffi.C.CloseHandle(snapshot)
                return true, string.format("Blacklisted module detected: %s (%s)", module_name, module_path)
            end
        until ffi.C.Module32Next(snapshot, entry) == 0
    end

    ffi.C.CloseHandle(snapshot)
    return false, "No blacklisted modules found"
end

--- Имя exe-файла процесса по PID через Toolhelp-снапшот.
--- Работает для чужого процесса и не требует прав на чтение его памяти
--- (в отличие от снапшота модулей). Возвращает nil, если процесс не найден.
---@param target_pid integer
---@return string|nil exe_name
function antidebug.process_name_by_pid(target_pid)
    if not LIBS_OK then
        return nil
    end

    local snapshot = ffi.C.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE then
        return nil
    end

    local entry = ffi.new("PROCESSENTRY32")
    entry.dwSize = ffi.sizeof("PROCESSENTRY32")

    local found = nil

    if ffi.C.Process32First(snapshot, entry) ~= 0 then
        repeat
            if tonumber(entry.th32ProcessID) == tonumber(target_pid) then
                found = ffi.string(entry.szExeFile)
            end
        until found ~= nil or ffi.C.Process32Next(snapshot, entry) == 0
    end

    ffi.C.CloseHandle(snapshot)
    return found
end

function antidebug.hide_current_thread()
    if not LIBS_OK then
        return unsupported()
    end

    local hThread = ffi.C.GetCurrentThread()
    local ThreadHideFromDebugger = 0x11

    local status = ntdll.NtSetInformationThread(hThread, ThreadHideFromDebugger, nil, 0)

    if status == 0 then
        return true, "Thread successfully hidden from debuggers"
    end

    return false, string.format("Failed to hide thread, NTSTATUS: 0x%X", status)
end

-- Общая логика проверки аппаратных брейкпоинтов в CONTEXT (текущий поток или
-- чужой-собственный через SuspendThread). prefix — человекочитаемое имя
-- источника контекста для reason.
-- Возвращает (true, reason) при детекте, иначе (false, nil).
local function breakpoints_in_context(ctx, prefix)
    prefix = prefix or ""

    if ctx.Dr0 ~= 0 or
        ctx.Dr1 ~= 0 or
        ctx.Dr2 ~= 0 or
        ctx.Dr3 ~= 0 then
        return true, prefix .. string.format(
            "DR0=0x%s DR1=0x%s DR2=0x%s DR3=0x%s DR7=0x%s",
            hex64(ctx.Dr0),
            hex64(ctx.Dr1),
            hex64(ctx.Dr2),
            hex64(ctx.Dr3),
            hex64(ctx.Dr7)
        )
    end

    -- Младший байт DR7: биты L0..L3/G0..G3 (local/global enable) — активный
    -- аппаратный брейкпоинт, даже если сам DR-адрес уже "очищен".
    -- Младшие 32 бита берём кастом напрямую как uint32 — без плавающей точки.
    local break_bits = bit.band(tonumber(ffi.cast("uint32_t", ctx.Dr7)), 0x000000FF)
    if break_bits ~= 0 then
        return true, prefix .. string.format("DR7 has breakpoints enabled: 0x%X", ctx.Dr7)
    end

    return false, nil
end

function antidebug.check_hardware_breakpoints()
    if not LIBS_OK then
        return unsupported()
    end

    local context = ffi.new("CONTEXT64_DEBUG[1]")
    context[0].ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64

    local thread = kernel32.GetCurrentThread()
    local ok = kernel32.GetThreadContext(thread, context)

    if ok == 0 then
        local error_code = tonumber(kernel32.GetLastError())

        -- Неудача контекста — это inconclusive, а НЕ "чисто" и не детект.
        return false, string.format(
            "inconclusive: GetThreadContext failed, GetLastError=%d",
            error_code
        )
    end

    local detected, reason = breakpoints_in_context(context[0], "Hardware breakpoint registers: ")
    if detected then
        return true, reason
    end

    return false, "No hardware breakpoints"
end

function antidebug.check_peb_global_flags()
    if not LIBS_OK then
        return unsupported()
    end

    local pbi = ffi.new("PROCESS_BASIC_INFORMATION[1]")
    local current_process = ffi.cast("HANDLE", -1)

    local status = ntdll.NtQueryInformationProcess(current_process, 0, pbi, ffi.sizeof("PROCESS_BASIC_INFORMATION"), nil)

    if status == 0 and pbi[0].PebBaseAddress ~= nil then
        local peb = ffi.cast("uint8_t*", pbi[0].PebBaseAddress)
        local offset = (ffi.arch == "x64") and 0xBC or 0x68
        local nt_global_flag = ffi.cast("uint32_t*", peb + offset)[0]

        if bit.band(nt_global_flag, 0x70) ~= 0 then
            return true, string.format("Debugger detected via PEB->NtGlobalFlag (0x%X)", nt_global_flag)
        end
    end

    return false
end

function antidebug.check_peb_beingdebugged()
    if not LIBS_OK then
        return unsupported()
    end

    local pbi = ffi.new("PROCESS_BASIC_INFORMATION[1]")
    local current_process = ffi.cast("HANDLE", -1)
    local status = ntdll.NtQueryInformationProcess(
        current_process, 0, pbi, ffi.sizeof("PROCESS_BASIC_INFORMATION"), nil
    )
    if status == 0 and pbi[0].PebBaseAddress ~= nil then
        local peb = ffi.cast("uint8_t*", pbi[0].PebBaseAddress)
        local being_debugged = peb[0x02] -- BYTE
        if being_debugged ~= 0 then
            return true, "PEB.BeingDebugged is set"
        end
    end
    return false
end

--- Ядерный отладчик: NtQuerySystemInformation(SystemKernelDebuggerInformation=35).
--- В отличие от PEB/DR — виден даже при активном анти-анти-дебаге в user-mode.
function antidebug.check_kernel_debugger()
    if not LIBS_OK then
        return unsupported()
    end

    local SYSTEM_KERNEL_DEBUGGER_INFORMATION = 35

    -- SYSTEM_KERNEL_DEBUGGER_INFORMATION { BOOLEAN KernelDebuggerEnabled; BOOLEAN KernelDebuggerNotPresent; }
    local info = ffi.new("uint8_t[2]")
    local status = ntdll.NtQuerySystemInformation(SYSTEM_KERNEL_DEBUGGER_INFORMATION, info, 2, nil)

    if status ~= 0 then
        -- Inconclusive, не "чисто" и не детект.
        return false, string.format("inconclusive: NtQuerySystemInformation(35) failed, NTSTATUS=0x%X", status)
    end

    if info[0] ~= 0 then
        return true, "Kernel debugger detected via SystemKernelDebuggerInformation"
    end

    return false
end

--- KUSER_SHARED_DATA (маппинг 0x00007FFE0000 на x86, 0xFFFFF78000000000 на x64).
--- NtGlobalFlag: те же биты 0x70, что и в PEB, но читается из общей страницы —
--- у неё иная поверхность подделки, чем у PEB.
-- Адрес страницы KUSER_SHARED_DATA: 0xFFFFF78000000000 на x64, 0x7FFE0000 на x86.
--
-- Литерал ОБЯЗАН быть ULL. Без суффикса LuaJIT читает его как double
-- (1.8446744e19), а приведение double к указателю переполняет int64: адрес
-- выходит 0x8000000000000000, и первое же чтение — access violation. Именно так
-- падала проверка на windows-раннере, пока литерал был без суффикса: под Linux
-- эта ветка не выполняется, и падение видел только CI.
local KUSER_SHARED_DATA = (ffi.arch == "x64")
    and ffi.cast("const uint8_t*", 0xFFFFF78000000000ULL)
    or ffi.cast("const uint8_t*", 0x7FFE0000)

-- Отдаётся наружу без разыменования: тест проверяет адрес на любой платформе,
-- потому что ошибка — в преобразовании литерала, а не в чтении страницы.
function antidebug.kuser_shared_address()
    return KUSER_SHARED_DATA
end

function antidebug.check_kuser_shared_data()
    if not LIBS_OK then
        return unsupported()
    end

    if TRACE then
        io.stdout:write(string.format("    kuser at 0x%016X\n",
            tonumber(ffi.cast("uint64_t", KUSER_SHARED_DATA))))
        io.stdout:flush()
    end

    -- Чтение по фиксированному адресу — единственное место модуля, которое
    -- падает не ошибкой, а исключением доступа, если страницы нет. Спрашиваем
    -- у системы, отображена ли она, и только потом читаем.
    local info = ffi.new("MEMORY_BASIC_INFORMATION")
    local queried = kernel32.VirtualQuery(ffi.cast("void*", KUSER_SHARED_DATA), info, ffi.sizeof(info))

    if queried == 0 or info.State ~= MEM_COMMIT then
        return false, "inconclusive: KUSER_SHARED_DATA page is not mapped here"
    end

    local offset = (ffi.arch == "x64") and 0xBC or 0x68
    local nt_global_flag = ffi.cast("const uint32_t*", KUSER_SHARED_DATA + offset)[0]

    if bit.band(nt_global_flag, 0x70) ~= 0 then
        return true, string.format("Debugger detected via KUSER_SHARED_DATA->NtGlobalFlag (0x%X)", nt_global_flag)
    end

    return false
end

--- Все СОБСТВЕННЫЕ потоки процесса (кроме текущего): SuspendThread +
--- GetThreadContext(CONTEXT_DEBUG_REGISTERS) + ResumeThread. Ловит аппаратные
--- брейкпоинты, которые отладчик поставил на ЧУЖОЙ поток (текущая-поток-проверка
--- их не видит). Текущий поток не трогаем: SuspendThread себя + контекст = дедлок.
--- Ошибки OpenThread/SuspendThread/GetThreadContext одного потока не валят всю
--- проверку — поток помечается skipped; если не удалось проверить НИ ОДНОГО —
--- inconclusive (не детект).
function antidebug.check_thread_contexts()
    if not LIBS_OK then
        return unsupported()
    end

    local snapshot = ffi.C.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if snapshot == INVALID_HANDLE_VALUE then
        return false, "inconclusive: failed to create thread snapshot"
    end

    local entry = ffi.new("THREADENTRY32")
    entry.dwSize = ffi.sizeof("THREADENTRY32")

    local current_pid = ffi.C.GetCurrentProcessId()
    local current_tid = kernel32.GetCurrentThreadId()
    local checked, skipped, failure = 0, 0, nil

    local walked = 0

    if ffi.C.Thread32First(snapshot, entry) ~= 0 then
        repeat
            walked = walked + 1

            if walked > 4096 then
                skipped = skipped + 1
                break
            end

            if entry.th32OwnerProcessID == current_pid and entry.th32ThreadID ~= current_tid then
                local tid = tonumber(entry.th32ThreadID)
                local handle = kernel32.OpenThread(
                    bit.bor(THREAD_SUSPEND_RESUME, THREAD_GET_CONTEXT),
                    0,
                    entry.th32ThreadID
                )

                if handle == nil then
                    skipped = skipped + 1
                else
                    local suspended = kernel32.SuspendThread(handle)

                    if tonumber(suspended) == 0xFFFFFFFF then
                        skipped = skipped + 1
                    else
                        local context = ffi.new("CONTEXT64_DEBUG[1]")
                        context[0].ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64

                        if kernel32.GetThreadContext(handle, context) ~= 0 then
                            checked = checked + 1

                            local detected, why = breakpoints_in_context(
                                context[0],
                                string.format("hardware breakpoint in thread %d: ", tid)
                            )

                            if detected then
                                failure = why
                            end
                        else
                            skipped = skipped + 1
                        end

                        kernel32.ResumeThread(handle)
                    end

                    kernel32.CloseHandle(handle)
                end
            end
        until ffi.C.Thread32Next(snapshot, entry) == 0 or failure ~= nil
    end

    ffi.C.CloseHandle(snapshot)

    if failure then
        return true, failure
    end

    if checked == 0 then
        return false, "inconclusive: no other threads could be inspected"
    end

    return false, string.format("No hardware breakpoints in %d threads (%d skipped)", checked, skipped)
end

--- VirtualQuery-проход по адресному пространству: приватные (MEM_PRIVATE)
--- committed-регионы с PAGE_EXECUTE_READWRITE / PAGE_EXECUTE_WRITECOPY.
---
--- На штатной сборке LuaJIT x64 (LUAJIT_SECURITY_MCODE=1, по умолчанию)
--- mcode-страницы в "квiescence" — PAGE_EXECUTE_READ, на время генерации —
--- PAGE_READWRITE; RWX не бывает никогда, находка нетипична.
---
--- ЛОЖНЫЕ СРАБАТЫВАНИЯ возможны на сборках -DLUAJIT_SECURITY_MCODE=0 и на
--- хостах с другими JIT-движками (V8 и т.п.) — там проверку надо отключать:
--- protect.configure{ rwx_check = false }.
function antidebug.scan_rwx_memory()
    if not LIBS_OK then
        return unsupported()
    end

    local info = ffi.new("MEMORY_BASIC_INFORMATION[1]")
    local info_size = ffi.sizeof("MEMORY_BASIC_INFORMATION")
    local info_size_num = tonumber(info_size)
    local max_addr = 0x7FFFFFFFFFFF

    local addr = 0
    local walked = 0
    local total = 0
    local sample = {}

    while walked < 100000 do
        walked = walked + 1

        local ret = kernel32.VirtualQuery(ffi.cast("void*", addr), info, info_size)

        if tonumber(ret) ~= info_size_num then
            break
        end

        local region = tonumber(info[0].RegionSize)

        if region == nil or region == 0 then
            break
        end

        if info[0].State == MEM_COMMIT then
            local prot = bit.band(tonumber(info[0].Protect), 0xFF) -- без PAGE_GUARD/NOCACHE
            local is_rwx = (prot == PAGE_EXECUTE_READWRITE or prot == PAGE_EXECUTE_WRITECOPY)

            if is_rwx and info[0].Type == MEM_PRIVATE then
                total = total + 1

                if #sample < 4 then
                    sample[#sample + 1] = string.format("0x%012X (%d KB)", addr, math.floor(region / 1024))
                end
            end
        end

        addr = addr + region

        if addr > max_addr then
            break
        end
    end

    if total > 0 then
        local more = (total > #sample) and string.format(", … +%d more", total - #sample) or ""
        return true, string.format("Private RWX memory regions (%d): %s%s", total, table.concat(sample, ", "), more)
    end

    return false, string.format("No private RWX regions (%d regions walked)", walked)
end

-- Пользовательский код исключения для VEH-пробы. Не пересекается со стандартными.
local VEH_PROBE_CODE = 0xE0000001

--- VEH-ловушка: vectored handler с First=1 на пользовательский код исключения +
--- RaiseException с ним же. Если отладчик глотает исключения первого шанса и НЕ
--- передаёт их процессу, обработчик не вызывается → детект.
--- Отладчики, передающие неизвестные исключения приложению (по умолчанию),
--- триггер НЕ вызывают — это проверка на «тихие» анти-анти-дебаги, не на любой
--- отладчик подряд. Как продолжение: при RaiseException с flags=0 выполнение
--- после обработчика продолжается, поэтому CONTINUE_EXECUTION безопасен.
--- ЭКСПЕРИМЕНТАЛЬНО: ни на одном реальном Windows не проверялось.
function antidebug.veh_trap()
    if not LIBS_OK then
        return unsupported()
    end

    local fired = ffi.new("uint32_t[1]", 0)
    local probe_code = VEH_PROBE_CODE

    local handler = ffi.cast("long(*)(void*)", function(ep)
        if ep == nil then
            return 0 -- EXCEPTION_CONTINUE_SEARCH
        end

        local info = ffi.cast("EXCEPTION_POINTERS_MIN*", ep)

        if info.ExceptionRecord ~= nil and info.ExceptionRecord.ExceptionCode == probe_code then
            fired[0] = 1
            return -1 -- EXCEPTION_CONTINUE_EXECUTION
        end

        return 0 -- EXCEPTION_CONTINUE_SEARCH
    end)

    local handle = kernel32.AddVectoredExceptionHandler(1, handler)

    if handle == nil then
        return false, "inconclusive: AddVectoredExceptionHandler failed"
    end

    kernel32.RaiseException(probe_code, 0, 0, nil)
    kernel32.RemoveVectoredExceptionHandler(handle)

    if fired[0] == 1 then
        return false, "VEH probe passed (handler was called)"
    end

    return true, "VEH probe: exception swallowed before vectored handler (debugger intercepting first-chance exceptions)"
end

function antidebug.anti_attach()
    if not LIBS_OK then
        return unsupported()
    end

    local p_dbg_breakpoint = ffi.cast("uint8_t*", ntdll.DbgBreakPoint)
    if p_dbg_breakpoint == nil then
        return false, "DbgBreakPoint is not resolved"
    end

    local old_protect = ffi.new("uint32_t[1]")
    if kernel32.VirtualProtect(p_dbg_breakpoint, 1, 0x40, old_protect) == 0 then
        return false, "VirtualProtect failed to unprotect DbgBreakPoint page"
    end

    local byte = p_dbg_breakpoint[0]
    local outcome

    if byte == 0xCC then
        -- int 3 → ret
        p_dbg_breakpoint[0] = 0xC3
        outcome = "patched DbgBreakPoint (0xCC -> 0xC3)"
    elseif byte == 0xC3 then
        outcome = "DbgBreakPoint already neutralized (0xC3)"
    else
        -- Неожиданное содержимое (например, уже перехватано E9/FF25) — не
        -- трогаем чужой байт и честно сообщаем об этом.
        outcome = nil
    end

    local restored = kernel32.VirtualProtect(p_dbg_breakpoint, 1, old_protect[0], old_protect)

    if restored == 0 then
        return false, "VirtualProtect failed to restore original page protection of DbgBreakPoint"
    end

    if outcome == nil then
        return false, string.format("DbgBreakPoint starts with unexpected byte 0x%02X (not patched)", byte)
    end

    return true, outcome
end

-- Завершает процесс. Достижимо в обычном случае только через один из способов
-- ниже; каждый вызов под pcall, чтобы ни один не срывавал всю цепочку.
-- Если ничего не сработало — выбрасывает Lua-ошибку (громкий отказ, а не
-- тихий возврат в защищённый код).
function antidebug.crash()
    local function call_shellcode(bytes)
        local fn = asm(bytes)   -- может быть nil под ACG/CIG
        if fn ~= nil then
            pcall(fn)
        end
    end

    -- 1) fastfail: xor ecx, ecx ; int 0x29
    call_shellcode("\x31\xC9\xCD\x29")

    -- 2) ud2
    call_shellcode("\x0F\x0B")

    -- 3) xor eax, eax ; mov [rax], eax
    call_shellcode("\x31\xC0\x89\x00")

    -- 4) mov rax, 0 ; jmp rax
    call_shellcode("\x48\xC7\xC0\x00\x00\x00\x00\xFF\xE0")

    -- 5) C API
    pcall(function() ffi.C.RaiseFailFastException(nil, nil, 0) end)

    pcall(function()
        local null_ptr = ffi.cast("int*", 0)
        null_ptr[0] = 0xD01BAEB
    end)

    pcall(function() ffi.cast("void(*)()", 0)() end)
    pcall(function() ffi.C.abort() end)
    pcall(function() ffi.C.FatalExit(1) end)
    pcall(function() ffi.C.TerminateProcess(ffi.C.GetCurrentProcess(), 1) end)
    pcall(function() ffi.C.ExitProcess(1) end)

    -- 6) Lua
    if os and os.exit then
        pcall(os.exit, 1)
    end

    -- 7) Последний рубеж: ничего не сработало — громко падаем
    error("antidebug.crash(): all termination methods failed", 0)
end

function antidebug.check()
    if not LIBS_OK then
        return unsupported()
    end

    local fns = {
        { "is_debugger_present", antidebug.is_debugger_present },
        { "check_nt_info", antidebug.check_nt_info },
        { "check_kernel_debugger", antidebug.check_kernel_debugger },    -- ядерный отладчик (35)
        { "check_hardware_breakpoints", antidebug.check_hardware_breakpoints },  -- DR7 текущего потока
        { "check_thread_contexts", antidebug.check_thread_contexts },    -- DR во всех своих потоках
        { "check_peb_global_flags", antidebug.check_peb_global_flags },
        { "check_peb_beingdebugged", antidebug.check_peb_beingdebugged },
        { "check_kuser_shared_data", antidebug.check_kuser_shared_data },  -- тот же 0x70, но shared page
        { "scan_windows", antidebug.scan_windows },
        { "process_check", antidebug.process_check },
        { "check_modules", antidebug.check_modules },
    }

    for _, step in ipairs(fns) do
        -- Печатается до вызова: если проверка убивает процесс (не ошибка Lua,
        -- а именно смерть), последняя напечатанная строка — единственный след.
        if TRACE then io.stdout:write("  antidebug: " .. step[1] .. "\n"); io.stdout:flush() end

        local detected, reason = step[2]()

        if detected then
            return true, reason
        end
    end

    return false, "Environment check passed"
end

antidebug.set_verbose = function(value)
    verbose = not not value
end

-- Экспортировано для тестируемости (матчер подстрок по "словам").
antidebug.boundary_match = boundary_match

-- Обратная совместимость: check_dr7 влит в check_hardware_breakpoints.
antidebug.check_dr7 = antidebug.check_hardware_breakpoints

-- true, если модуль реально может работать (Windows x64 + загруженные библиотеки).
antidebug.is_supported = function()
    return LIBS_OK
end

return antidebug
