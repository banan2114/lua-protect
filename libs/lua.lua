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

-- Lazily load system libraries: the module must load off-Windows (smoke tests,
-- CI). All actual lookups go through safe_get and return nil as check() expects.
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

    -- kernel32 (Windows only: absent on other OSes, NOT a detect)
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

    -- ntdll (Windows only)
    -- { name = "DbgBreakPoint",              fn = _protected.DbgBreakPoint,             windows = true }, int3; ret - detect
    { name = "NtQueryInformationProcess",  fn = _protected.NtQueryInformationProcess,  windows = true },
    { name = "NtSetInformationThread",     fn = _protected.NtSetInformationThread,     windows = true },
    { name = "RtlCaptureContext",          fn = _protected.RtlCaptureContext,          windows = true },
}

-- Signatures that indicate tampering on their own (without resolving the target):
-- int3/int1/ud2 in a prologue come from a debugger or patcher, and loading a 64-bit
-- immediate into a register is a classic detour.
--
-- Intentionally OMITTED: `E8` (call), `68` (push), `C3`/`C2` (ret), `F4` (hlt),
-- `0F 1F` (nop), `48 8D 05` (lea rax,[rip+..]), and `FF /2`, `FF /4`. Legitimate
-- functions commonly start with these (e.g. glibc `time()` starts with `48 8D 05`,
-- and `E9`/`FF 25` are normal forwarders/PLT stubs).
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

    -- Prologue jumps/calls: only a hook if the target belongs to NO loaded module
    -- (i.e. anonymous RWX memory used by detours). Same image is a thunk; another
    -- loaded module is a forwarder. Both are legitimate.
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

-- Module logs are hidden by default. Enable with lua.set_verbose(true).
local verbose = false
local function set_verbose(value)
    verbose = not not value
end

-- Symbol resolution strictness. true (default, fail-closed): any unreadable
-- symbol is a detect. false: skip symbols the host does not export (for static Lua builds).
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

--- Pure prologue check: what the leading bytes say on their own.
--- Separated from is_hooked() so it can be tested without executable memory.
---@param bytes string leading prologue bytes (>= 4)
---@return boolean|nil is_hooked nil = jump/call, inspect target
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

    -- NOP sled at function entry (hot-patch landing pad). Compiler alignment puts
    -- nops *before* the entry point, so 4+ consecutive nops at entry remain a signal.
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

-- Module ownership of a pointer: image path, "anon" for private memory
-- (detours live here), or nil if the platform cannot answer.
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
            /* Buffer is void*, not OX_MBI*: LuaJIT keeps one FFI signature per symbol
               name, so two modules declaring VirtualQuery with different structs
               would collide at argument conversion time. */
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

--- Whether an address lies inside a loaded module image (not private/unknown memory).
--- "anon" is private memory: do not dereference blindly -- a detour pointing into
--- anonymous memory is already a detect.
---@param address ffi.cdata*
---@return boolean
local function in_image(address)
    if module_of == nil then return false end
    local where = module_of(address)
    return where ~= nil and where ~= "anon"
end

--- Resolve a jump target from prologue bytes.
---
--- `readable` guards indirect jumps: the displacement comes from inspected bytes
--- and dereferencing an unmapped slot would crash the process (is_hooked promises
--- never to crash).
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
        -- Only inside a module image: a slot from random bytes usually points nowhere,
        -- and reading it would SIGSEGV instead of detecting.
        if readable ~= nil and not readable(slot) then return nil end
        target = slot[0]
    end
    return target
end

lua.jump_target = jump_target

---@param fn function Lua/C function
---@return ffi.cdata* ptr  Pointer to the function's machine code
---NB: for native cdata functions this is the real code address.
---For plain Lua closures it is a fresh LuaJIT FFI trampoline, so lua.is_hooked
---is only meaningful for cdata pointers from _protected.*.
lua.get_cfunc_ptr = function(fn)
    local ptr = ffi.cast("void*", ffi.cast("void(__cdecl*)()", fn))
    return ptr
end

-- Canary symbols: if the host exports none of these, it does not expose the
-- Lua C API (static build), so skip byte scanning instead of false positives.
local LUA_API_CANARIES = { "luaL_newstate", "luaL_openlibs", "lua_pcall" }

--- Inspect a native function prologue for hooks.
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

    -- Jump in prologue. Register jumps cannot be resolved: legitimate exports do
    -- not start with `jmp rax`, so treat as a detour.
    if kind == "reg" then
        return true, reason .. " (register target)"
    end

    local target = lua.jump_target(ptr, kind, bytes, in_image)
    trace("is_hooked: target %s", tostring(target))

    if target == nil then
        if kind == "ind32" then
            -- Not suspicious, just unreadable: slot outside module image (or no module map).
            -- Flagging here would kill legitimate PLT stubs, so skip.
            return false, reason .. " (indirect slot outside known images, not followed)"
        end
        return true, reason .. " (unresolvable target)"
    end

    if module_of == nil then
        -- Cannot resolve targets -- do not invent a detect.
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

    -- Forwarder export: kernel32 -> kernelbase and PLT stubs look exactly like this.
    vlog("%s -> %s (forwarded), skipped", reason, destination)
    return false, reason .. " (forwarded to " .. destination .. ")"
end

---@return boolean is_hooked return true if hook founded
---@return string|nil details  When is_hooked == true, newline-joined findings; otherwise skip reason
lua.check = function()
    -- If the host exports no Lua C API symbols (static build), skip byte scanning.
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

    -- Windows API exists only on Windows; skip these symbols on other OSes.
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
