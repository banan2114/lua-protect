local ffi = require 'ffi';
local debug = require 'debug'
local util = require 'jit.util'

local C_signature = 'function anonymous(...)';

-- Logs are hidden by default (protection should not expose itself via print).
-- Enable with antihook.set_verbose(true) or protection.configure{verbose=true}.
local verbose = false
local function set_verbose(value)
    verbose = not not value
end
local function log(fmt, ...)
    if verbose then
        print(string.format("[ANTIHOOK] " .. fmt, ...))
    end
end

---@return boolean|nil looks_native  true: C function (no return event);
---                  false: Lua frame seen -- function is a wrapper;
---                  nil: call failed (inconclusive).
---
--- In LuaJIT, C functions do not fire debug hook 'return' events; Lua functions do.
--- We avoid matching a fixed sequence of l/c events because their count varies
--- with caller source layout and JIT version.
local function check_by_hook(fn, args)
    local saw_return = false;

    -- pcall(fn, ...) without an anonymous Lua wrapper: an extra Lua frame would
    -- skew the capture. Errors in fn become inconclusive rather than false positives.
    -- Only the 'r' mask matters here.
    --
    -- Save and restore the host hook: debug.sethook() with no arguments clears
    -- foreign hooks used by profilers, coverage, or other protection layers.
    -- Silently disabling them would also leak that a check ran.
    local hook_fn, hook_mask, hook_count = debug.gethook();

    debug.sethook(function(event)
        if event == 'return' then
            saw_return = true
        end
    end, 'r');

    local ok, err = pcall(fn, unpack(args));

    if hook_fn ~= nil then
        debug.sethook(hook_fn, hook_mask, hook_count);
    else
        debug.sethook();
    end

    if not ok then
        return nil, err
    end

    return not saw_return;
end;

local function get_function_signature(fn)
    local info = debug.getinfo(fn);

    if not info then
        return nil, 'Failed to get function info';
    end;

    local name = info.name or 'anonymous';

    local params = {};
    -- info.nparams only exists in LuaJIT; nparams == nil means unknown.
    if info.nparams then
        for i = 1, info.nparams do
            table.insert(params, 'arg' .. i);
        end;
    end

    if info.isvararg then
        table.insert(params, '...');
    end;

    local signature = string.format('function %s(%s)', name, table.concat(params, ', '));

    return signature;
end;

local function builtin_check()
    local builtins = {
        "xpcall",
        "loadfile",
        "load",
        "loadstring",
        "dofile",
        "gcinfo",
        "collectgarbage",
        "newproxy",
        "print",
        "assert",
        "require",
        "module",
        "type",
        "next",
        "pairs",
        "ipairs",
        "getmetatable",
        "setmetatable",
        "getfenv",
        "setfenv",
        "rawget",
        "rawset",
        "rawequal",
        "unpack",
        "select",
        "tonumber",
        "tostring",
        "error",
        "pcall",
    }

    local lua_func = {
        ["require"] = true,
        ["module"]  = true,
    }

    local known_upvalues = {
        ["newproxy"] = "table",
        ["pairs"]    = "function",
        ["ipairs"]   = "function",
        ["print"]    = "string",
        ["type"]     = "string",
    }

    local env = getfenv(0)

    for _, name in ipairs(builtins) do
        local fn = env[name]

        if fn == nil then
            return true, string.format("%s: missing from env", name)
        end

        if type(fn) ~= "function" then
            return true, string.format("%s: not a function (got %s)", name, type(fn))
        end

        local info = debug.getinfo(fn, "S")
        if info.what ~= "C" then
            return true, string.format("%s: not a C function (what=%s)", name, info.what)
        end

        local upval_name, upval_val = debug.getupvalue(fn, 1)

        if upval_name ~= nil then
            local expected = known_upvalues[name]
            if expected == nil then
                return true, string.format("%s: unexpected upvalue '%s' (%s)", name, upval_name, type(upval_val))
            end
            if type(upval_val) ~= expected then
                return true, string.format("%s: upvalue type mismatch (got %s, expected %s)", name, type(upval_val), expected)
            end
        end

        if debug.getmetatable(fn) ~= nil then
            return true, string.format("%s: has metatable", name)
        end

        local ok = pcall(setfenv, fn, {})
        if ok then
            -- Environment was already swapped -- restore it so the check has no side effects.
            pcall(setfenv, fn, env)
        end
        if ok and not lua_func[name] then
            return true, string.format("%s: setfenv success (Lua wrapper detected)", name)
        end

        local str = tostring(fn)
        if not str:find("builtin", 1, true) and not lua_func[name] then
            return true, string.format("%s: not a builtin (tostring=%s)", name, str)
        end
    end

    return false
end

local function other_check()
    local function make()
        return function()
            return 5
        end
    end

    local a = make()
    local b = make()

    if string.dump(a) ~= string.dump(b) then
        return true, 'closure string.dump error'
    end

    local ai, bi = debug.getinfo(a), debug.getinfo(b)

    if ai.linedefined ~= bi.linedefined then
        return true, 'closure linedefined error'
    end

    if ai.nups ~= bi.nups then
        return true, 'closure nups error'
    end

    if get_function_signature(a) ~= get_function_signature(b) then
        return true, 'closure signature error'
    end

    return false
end

-- Improve function
---@param fn function
---@param args table|nil
---@param is_lua boolean
---@param signature? string
---@return boolean detected, string? reason
local function is_function_hooked(fn, args, is_lua, signature)
    args = args or {};

    if type(fn) ~= 'function' then
        return true, 'type';
    end

    -- Cheap, safe checks (no mutations and no execution of fn).
    if debug.getmetatable(fn) ~= nil then
        return true, 'metatable';
    end;

    local can_be_dumped = pcall(string.dump, fn);
    local info = debug.getinfo(fn);
    local is_c_function = info.what == 'C';
    local is_builtin_function = tostring(fn):find('builtin', 1, true) ~= nil;
    local defined_in_c = info.lastlinedefined == -1;
    local can_rawlen = pcall(function() return #fn end);
    local by_hook_check, by_hook_err = check_by_hook(fn, args);
    local can_get_index, index_msg = pcall(function() return fn.__index; end);
    -- jit.util may be absent or error on non-standard builds -- inconclusive, not a detect.
    local uinfo_ok, util_info = pcall(util.funcinfo, fn);

    if uinfo_ok and not is_lua then
        if not util_info or not util_info.ffid or util_info.ffid == 0 then
            return true, 'funcinfo ffid';
        end
    end

    if can_rawlen then
        return true, 'rawlen';
    end;

    if can_get_index then
        return true, 'variable';
    elseif index_msg and not (index_msg:find('attempt to index') and index_msg:find('function value')) then
        -- Distinguish the expected function-indexing error from any other error
        -- (local variable names are not matched).
        return true, 'invalid variable';
    end;

    if by_hook_check == nil then
        -- sethook check could not run -- inconclusive, skip.
        log('sethook check inconclusive for %s: %s', tostring(fn), tostring(by_hook_err));
    elseif not (is_lua or by_hook_check) then
        return true, 'debug.sethook';
    end;

    if defined_in_c == is_lua then
        return true, 'definition';
    end;

    if signature and signature ~= get_function_signature(fn) then
        return true, 'signature';
    end;

    if is_c_function and is_lua then
        return true, 'debug.getinfo';
    end;

    if can_be_dumped ~= is_lua then
        return true, 'string.dump';
    end;

    if is_lua == is_builtin_function then
        return true, 'tostring';
    end;

    return false;
end;

local function protect()
    local flag, msg = builtin_check();
    if flag then
        return true, 'builtin: ' .. tostring(msg);
    end;

    flag, msg = other_check();
    if flag then
        return true, 'other: ' .. tostring(msg);
    end

    local trigger = false;
    local failed = {};
    local lambda = function() end;

    local checks = {
        { lambda,             { nil },        true },

        { debug.getmetatable, { {} },         false, C_signature },
        { debug.getinfo,      { 0 },          false, C_signature },

        { ffi.cast,           { 'int', 1 },   false, C_signature },
        { ffi.cdef,           { '' },         false, C_signature },

        { setfenv,            { lambda, {} }, false, C_signature },
        { tostring,           { 1 },          false, C_signature },
        { loadstring,         { 'a=0' },      false, C_signature },
        { type,               { 1 },          false, C_signature },
    };

    for check_id, args in ipairs(checks) do
        -- On failure pcall returns (false, err_msg): capture the message into err.
        local s, result, err = pcall(is_function_hooked, unpack(args));
        if not s then
            err = result
            result = true
        end

        if result then
            table.insert(failed, string.format('#%d (reason: %s)', check_id, tostring(err)));
            trigger = true;
        else
            log('success %d', check_id);
        end;
    end;

    if trigger then
        return true, table.concat(failed, ', ');
    end
    return false;
end;

return {
    check = protect,
    is_hooked = is_function_hooked,
    C_signature = C_signature,
    set_verbose = set_verbose,
}
