local ffi = require 'ffi';
local debug = require("debug")

local dbg_map = {
    ['call'] = 'c',
    ['line'] = 'l',
    ['return'] = 'r',
};

local function get_func_address(fn)
    local void = ffi.cast('void(__thiscall*)()', fn);
    local id = ffi.cast('unsigned long*', void)[0];

    return id;
end;

local function check_by_hook(fn, args, signature)
    local exec = {};

    debug.sethook(function(event)
        table.insert(exec, dbg_map[event]);
    end, 'clr');

    fn(unpack(args));

    debug.sethook();

    return signature == table.concat(exec);
end;

local function get_function_signature(fn)
    local info = debug.getinfo(fn);

    if not info then
        return nil, 'Failed to get function info';
    end;

    local name = info.name or 'anonymous';

    local params = {};
    for i = 1, info.nparams do
        table.insert(params, 'arg' .. i);
    end;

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
        if ok and not lua_func[name] then
            return true, string.format("%s: setfenv success (Lua wrapper detected)", name)
        end

        pcall(setfenv, fn, env)

        local str = tostring(fn)
        if not str:find("builtin") and not lua_func[name] then
            return true, string.format("%s: not a builtin (tostring=%s)", name, str)
        end
    end

    return false
end

-- Improve function
---@param fn function
---@param args table
---@param is_lua boolean
---@param signature? string
---@return boolean, string?
local function is_function_hooked(fn, args, is_lua, signature)
    local can_be_dumped, dump_result = pcall(string.dump, fn);
    local is_c_function = debug.getinfo(fn, 'S').what == 'C';
    local is_builtin_function = tostring(fn):find('builtin') ~= nil;
    local is_actual_function = type(fn) == 'function';
    local defined_in_c = debug.getinfo(fn).lastlinedefined == -1;
    local can_get_address, address = pcall(get_func_address, fn);
    local has_meta = debug.getmetatable(fn);
    local can_set_fenv, setfenv_result = pcall(setfenv, fn, _G);
    local by_hook_check = check_by_hook(fn, args, 'lclclc');
    local can_get_index, index_msg = pcall(function() return fn.__index; end);
    local can_rawset = pcall(rawset, fn, 'PISKI', 'POPKI');
    local can_rawget = pcall(rawget, fn, 'PISKI', 'POPKI');
    local can_rawlen, msg = pcall(function() local a = #fn; end);

    if can_rawlen then
        return true, 'rawlen error';
    end;

    if tostring(getmetatable(fn)) ~= 'nil' then
        return true, 'tostring getmetatable error';
    end;

    if getmetatable(fn) ~= nil then
        return true, 'type getmetatable error';
    end;

    if can_rawget then
        return true, 'rawget error';
    end;

    if can_rawset then
        return true, 'rawset error';
    end;

    if can_get_index then
        return true, 'variable error';
    elseif index_msg:find(" attempt to index upvalue 'fn' %(a function value%)") == nil then
        return true, 'invalid variable error';
    end;

    if not (is_lua or by_hook_check) then
        return true, 'debug.sethook error';
    end;

    if not can_set_fenv then
        if setfenv_result:find('table') then
            return true, 'setfenv error';
        end;
        if is_lua then
            return true, 'setfenv error';
        end;
    end;

    if dump_result:find('table') then
        return true, 'string.dump error';
    end;

    if has_meta then
        return true, 'metatable error';
    end;

    if not can_get_address then
        return true, 'address error';
    end;

    if defined_in_c == is_lua then
        return true, 'definition error';
    end;

    if type({}) == 'function' then
        return true, 'table error';
    end;

    if signature and signature ~= get_function_signature(fn) then
        return true, 'signature error';
    end;

    if not is_actual_function then
        return true, 'type error';
    end;

    if is_c_function and is_lua then
        return true, 'debug.getinfo error';
    end;

    if can_be_dumped ~= is_lua then
        return true, 'string.dump error';
    end;

    if is_lua == is_builtin_function then
        return true, 'tostring error';
    end;

    return false;
end;

local function protect()
    local flag, msg = builtin_check();
    if flag then
        return true, msg;
    end;

    local trigger = false;
    local C_signature = 'function anonymous(...)';

    local lambda = function() end;

    local checks = {
        { is_function_hooked(debug.getmetatable, { {} }, false, C_signature) },
        { is_function_hooked(debug.getinfo, { 0 }, false, C_signature) },
        { is_function_hooked(loadstring, { 'a=0' }, false, C_signature) },
        { is_function_hooked(type, { 1 }, false, C_signature) },
        { is_function_hooked(ffi.cast, { 'int', 1 }, false, C_signature) },
        { is_function_hooked(setfenv, { lambda, {} }, false, C_signature) },
        { is_function_hooked(lambda, { nil }, true) },
        { is_function_hooked(tostring, { 1 }, false, C_signature) }
    };

    for check_id, check in ipairs(checks) do
        local result, error = check[1], check[2];
        if (result) then
            print(string.format('failed #%d (reason: %s)', check_id, error));
            trigger = true;
        else
            print(string.format('success %d', check_id));
        end;
    end;

    return trigger;
end;

return {
    check = protect,
    is_hooked = is_function_hooked,
    C_signature = 'function anonymous(...)'
}
