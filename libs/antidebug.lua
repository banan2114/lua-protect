local ffi = require("ffi")
local kernel32 = ffi.load("kernel32")
local user32 = ffi.load("user32")
local ntdll = ffi.load("ntdll")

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
]]

local MEM_COMMIT             = 0x1000
local MEM_RESERVE            = 0x2000
local PAGE_EXECUTE_READWRITE = 0x40

local TH32CS_SNAPPROCESS     = 0x00000002
local TH32CS_SNAPMODULE      = 0x00000008
local TH32CS_SNAPMODULE32    = 0x00000010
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

assert(ffi.sizeof("CONTEXT64_DEBUG") == 1232)
assert(ffi.alignof("CONTEXT64_DEBUG") == 16)
assert(ffi.offsetof("CONTEXT64_DEBUG", "ContextFlags") == 0x30)
assert(ffi.offsetof("CONTEXT64_DEBUG", "Dr0") == 0x48)
assert(ffi.offsetof("CONTEXT64_DEBUG", "Dr3") == 0x60)

local CONTEXT_DEBUG_REGISTERS_AMD64 = 0x00100010

local function hex64(value)
    local storage = ffi.new("uint64_t[1]", value)
    local parts = ffi.cast("uint32_t*", storage)

    return string.format(
        "%08X%08X",
        tonumber(parts[1]),
        tonumber(parts[0])
    )
end

local function asm(bytes, ctype)
    ctype = ctype or "void(*)()"

    local mem = ffi.C.VirtualAlloc(
        nil,
        #bytes,
        bit.bor(MEM_COMMIT, MEM_RESERVE),
        PAGE_EXECUTE_READWRITE
    )

    ffi.copy(mem, bytes, #bytes)

    return ffi.cast(ctype, mem)
end

function antidebug.is_debugger_present()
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
    local current_process = ffi.cast("HANDLE", -1)
    local status

    -- ProcessDebugPort (7)
    local debug_port = ffi.new("uintptr_t[1]")
    status = ntdll.NtQueryInformationProcess(current_process, 7, debug_port, ffi.sizeof("uintptr_t"), nil)
    if status == 0 and debug_port[0] ~= 0 then
        return true, "Debugger detected via ProcessDebugPort (Class 7)"
    end

    -- ProcessDebugObjectHandle (30)
    local debug_object = ffi.new("HANDLE[1]")
    status = ntdll.NtQueryInformationProcess(current_process, 30, debug_object, ffi.sizeof("HANDLE"), nil)
    if status == 0 and debug_object[0] ~= nil and ffi.cast("uintptr_t", debug_object[0]) ~= 0 then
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
    local api = user32 or ffi.C

    -- Уникальные классы: сами по себе достаточны, кросс-проверка не нужна
    for _, class_name in ipairs(config.window_class_blacklist) do
        if api.FindWindowA(class_name, nil) ~= nil then
            return true, "Blacklisted window class detected: " .. class_name
        end
    end

    for _, window_name in ipairs(config.window_name_blacklist) do
        if api.FindWindowA(nil, window_name) ~= nil then
            return true, "Blacklisted window title detected: " .. window_name
        end
    end

    -- Generic-классы (Qt5, Delphi VCL и т.п.): совпадение по классу — не приговор,
    -- триггерим только если модули владельца окна ТОЖЕ есть в blacklist.
    for _, class_name in ipairs(config.window_class_generic) do
        local hwnd = api.FindWindowA(class_name, nil)

        if hwnd ~= nil then
            local pid = ffi.new("DWORD[1]")
            api.GetWindowThreadProcessId(hwnd, pid)

            if pid[0] ~= 0 then
                local detected, reason = antidebug.check_modules(pid[0])
                if detected then
                    return true, string.format(
                        "Suspicious window (class: %s, PID: %d) confirmed via module scan: %s",
                        class_name, tonumber(pid[0]), reason
                    )
                end
            end
        end
    end

    return false
end

function antidebug.process_check()
    local snapshot = ffi.C.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE then
        return false
    end

    local entry = ffi.new("PROCESSENTRY32")
    entry.dwSize = ffi.sizeof("PROCESSENTRY32")

    if ffi.C.Process32First(snapshot, entry) ~= 0 then
        repeat
            local exe_name = ffi.string(entry.szExeFile):lower()
            local found = false

            for blacklisted, _ in pairs(config.process_blacklist) do
                if exe_name:find(blacklisted, 1, true) then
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
    return false
end

---@param target_pid integer|nil
function antidebug.check_modules(target_pid)
    target_pid = target_pid or ffi.C.GetCurrentProcessId()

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
                if module_name:find(blacklisted, 1, true) then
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

function antidebug.hide_current_thread()
    if not ntdll then
        return false, "Failed to load ntdll.dll"
    end

    local hThread = ffi.C.GetCurrentThread()
    local ThreadHideFromDebugger = 0x11

    local status = ntdll.NtSetInformationThread(hThread, ThreadHideFromDebugger, nil, 0)

    if status == 0 then
        return true, "Thread successfully hidden from debuggers"
    end

    return false, string.format("Failed to hide thread, NTSTATUS: 0x%X", status)
end

function antidebug.check_hardware_breakpoints()
    if ffi.os ~= "Windows" or ffi.arch ~= "x64" then
        return false, string.format(
            "Unsupported platform: %s/%s; this CONTEXT layout is x64 only",
            ffi.os,
            ffi.arch
        )
    end

    local context = ffi.new("CONTEXT64_DEBUG[1]")
    context[0].ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64

    local thread = kernel32.GetCurrentThread()
    local ok = kernel32.GetThreadContext(thread, context)

    if ok == 0 then
        local error_code = tonumber(kernel32.GetLastError())

        return false, string.format(
            "GetThreadContext failed, GetLastError=%d",
            error_code
        )
    end

    local ctx = context[0]

    if ctx.Dr0 ~= 0 or
        ctx.Dr1 ~= 0 or
        ctx.Dr2 ~= 0 or
        ctx.Dr3 ~= 0 then
        return true, string.format(
            "Hardware breakpoint registers: " ..
            "DR0=0x%s DR1=0x%s DR2=0x%s DR3=0x%s DR7=0x%s",
            hex64(ctx.Dr0),
            hex64(ctx.Dr1),
            hex64(ctx.Dr2),
            hex64(ctx.Dr3),
            hex64(ctx.Dr7)
        )
    end

    return false, "No hardware breakpoint addresses"
end

function antidebug.check_dr7()
    if ffi.os ~= "Windows" or ffi.arch ~= "x64" then
        return false, "Unsupported platform"
    end

    local context = ffi.new("CONTEXT64_DEBUG[1]")
    context[0].ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64
    local thread = kernel32.GetCurrentThread()
    if kernel32.GetThreadContext(thread, context) == 0 then
        return false, "GetThreadContext failed"
    end

    local dr7 = context[0].Dr7
    local break_bits = bit.band(dr7, 0x000000FF)
    if break_bits ~= 0 then
        return true, string.format("DR7 has breakpoints enabled: 0x%X", dr7)
    end
    return false, "No breakpoints enabled in DR7"
end

function antidebug.check_peb_global_flags()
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

function antidebug.anti_attach()
    local p_dbg_breakpoint = ffi.cast("uint8_t*", ntdll.DbgBreakPoint)

    if p_dbg_breakpoint ~= nil then
        local old_protect = ffi.new("uint32_t[1]")
        if kernel32.VirtualProtect(p_dbg_breakpoint, 1, 0x40, old_protect) ~= 0 then
            if p_dbg_breakpoint[0] == 0xCC then
                p_dbg_breakpoint[0] = 0xC3
            end

            kernel32.VirtualProtect(p_dbg_breakpoint, 1, old_protect[0], old_protect)
            return true
        end
    end
    return false
end

function antidebug.crash()
    -- fastfail
    -- xor ecx, ecx ; int 0x29
    asm "\x31\xC9\xCD\x29" ()

    -- ud2
    asm "\x0F\x0B" ()

    -- xor eax, eax ; mov [rax], eax
    asm "\x31\xC0\x89\x00" ()

    -- mov rax, 0 ; jmp rax
    asm "\x48\xC7\xC0\x00\x00\x00\x00\xFF\xE0" ()

    -- C-methods
    ffi.C.RaiseFailFastException(nil, nil, 0)

    local null_ptr = ffi.cast("int*", 0)
    null_ptr[0] = 0xD01BAEB

    ffi.cast("void(*)()", 0)()

    ffi.C.abort()
    ffi.C.FatalExit(1)
    ffi.C.TerminateProcess(ffi.C.GetCurrentProcess(), 1)
    ffi.C.ExitProcess(1)

    -- Lua functions
    os.execute("taskkill /F /PID " .. tonumber(ffi.C.GetCurrentProcessId()))
    os.exit(1)
    while true do end
end

function antidebug.check()
    local fns = {
        antidebug.is_debugger_present,
        antidebug.check_nt_info,
        antidebug.check_hardware_breakpoints,
        antidebug.check_dr7,
        antidebug.check_peb_global_flags,
        antidebug.check_peb_beingdebugged,
        antidebug.scan_windows,
        antidebug.process_check,
        antidebug.check_modules,
    }

    for _, fn in ipairs(fns) do
        local detected, reason = fn()

        if detected then
            return true, reason
        end
    end

    return false, "Environment check passed"
end

return antidebug
