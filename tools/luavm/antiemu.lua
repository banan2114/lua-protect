-- Runtime self-checks that tell a real LuaJIT host apart from the environments
-- automated unpackers run in.
--
-- These are not secrets and they do not add key material: anyone sitting in a
-- real LuaJIT passes every one of them, so they do not stop a human reverser.
-- What they stop is the cheap, scriptable route:
--   * PUC Lua 5.3/5.4 sandboxes (no jit/bit/ffi/newproxy, different number and
--     coroutine semantics) used to "just run the file" and dump strings;
--   * Python/Fengari-style Lua ports that fake the standard library;
--   * harnesses that replaced the primitives the decoder needs with Lua
--     wrappers in order to record their arguments.
--
-- Every check is a single Lua expression that must evaluate to exactly `true`
-- on the target. The results are hashed into the payload key, so a failing
-- check does not print a helpful message: the payload simply never decodes.
--
-- Run `luajit tools/hostcheck.lua` inside the real host before shipping a build
-- with `--anti-emulator`: it prints each check with its verdict.
local M = {}

-- Keep the list stable: ids are part of the CLI (`--anti-emulator-lite` uses
-- the first block) and of the test suite.
M.checks = {
    {
        id = "lua51",
        expr = "type(loadstring)=='function' and type(getfenv)=='function' " ..
            "and type(setfenv)=='function' and type(newproxy)=='function' " ..
            "and type(unpack)=='function'",
    },
    {
        id = "luajit",
        expr = "type(jit)=='table' and type(jit.version)=='string' " ..
            "and type(jit.status)=='function' and jit.version:sub(1,6)=='LuaJIT'",
    },
    {
        id = "bitlib",
        expr = "type(bit)=='table' and bit.band(6,3)==2 and bit.lshift(1,4)==16 " ..
            "and bit.rshift(16,4)==1",
    },
    {
        id = "ffi",
        expr = "(function() local ok,m=pcall(require,'ffi') " ..
            "return ok and type(m)=='table' and type(m.abi)=='function' " ..
            "and (m.abi('64bit') or m.abi('32bit')) end)()",
    },
    {
        -- LuaJIT writes 1B 4C 4A <version> ...; PUC Lua writes 1B 4C 75 61.
        id = "dump",
        expr = "(function() if type(string.dump)~='function' then return false end " ..
            "local ok,d=pcall(string.dump,function(a) return a end) " ..
            "return ok and type(d)=='string' and #d>16 and d:byte(1)==27 " ..
            "and d:byte(2)==76 and d:byte(3)==74 and (d:byte(4)==1 or d:byte(4)==2) end)()",
    },
    {
        -- Instrumentation shows up as Lua wrappers on C primitives.
        id = "primitives",
        expr = "(function() local g=debug.getinfo if type(g)~='function' then return false end " ..
            "for _,f in ipairs({string.char,string.sub,table.concat,loadstring,pcall," ..
            "tostring,setmetatable}) do local i=g(f,'S') if not i or i.what~='C' then return false end end " ..
            "return true end)()",
    },
    {
        -- A fake collector with a frozen counter fails to grow by ~1 MB.
        id = "gc",
        expr = "(function() local before=collectgarbage('count') " ..
            "local s=string.rep('x',1048576) local after=collectgarbage('count') " ..
            "return type(s)=='string' and #s==1048576 and after-before>512 end)()",
    },
    {
        -- Frozen or virtualised CPU clocks do not move.
        id = "clock",
        expr = "(function() local t=os.clock() local n=0 " ..
            "for i=1,1000000 do n=n+i%7 end local d=os.clock()-t " ..
            "return n>0 and d>0 and d<5 end)()",
    },
    {
        -- Epoch 0 means a sandbox that stubs the clock to be predictable.
        id = "time",
        expr = "(function() local t=os.time() return type(t)=='number' " ..
            "and t>1600000000 and t<4102444800 end)()",
    },
    {
        -- Lua 5.3+ has an integer subtype: tostring(3.0) there is "3.0".
        id = "floats",
        expr = "tostring(3.0)=='3' and tostring(1/2)=='0.5' and tostring(1e15)=='1e+15'",
    },
    {
        -- 5.1 semantics: the main coroutine has no handle.
        id = "coro",
        expr = "select('#', coroutine.running())==1",
    },
}

--- Checks selected by an option value.
---@param selector boolean|string|string[]|nil
---@return table[] list of { id = string, expr = string }
function M.select(selector)
    if selector == nil or selector == false then return {} end
    if selector == true or selector == "all" then
        local copy = {}
        for i, check in ipairs(M.checks) do copy[i] = check end
        return copy
    end
    local wanted = {}
    if type(selector) == "string" then
        for id in selector:gmatch("[^,%s]+") do wanted[id] = true end
    elseif type(selector) == "table" then
        for _, id in ipairs(selector) do wanted[tostring(id)] = true end
    else
        error("anti_emulator must be true, false, 'all' or a list of check ids", 2)
    end
    local selected, known = {}, {}
    for _, check in ipairs(M.checks) do
        known[check.id] = true
        if wanted[check.id] then
            selected[#selected + 1] = check
            wanted[check.id] = nil
        end
    end
    for id in pairs(wanted) do
        error("unknown anti_emulator check: " .. tostring(id) ..
            " (known: " .. table.concat((function()
                local ids = {}
                for i, check in ipairs(M.checks) do ids[i] = check.id end
                return ids
            end)(), ", ") .. ")", 3)
    end
    return selected
end

--- Evaluate every check in the current host. Used by `tools/hostcheck.lua` and
--- by the tests; the release build only embeds the expressions.
---@return table[] { id, ok, value, err }
function M.evaluate(selector)
    local results = {}
    for _, check in ipairs(M.select(selector or true)) do
        local chunk, err = loadstring("return (" .. check.expr .. ")", "=check:" .. check.id)
        if not chunk then
            results[#results + 1] = { id = check.id, ok = false, err = tostring(err) }
        else
            local ok, value = pcall(chunk)
            results[#results + 1] = {
                id = check.id,
                ok = ok and value == true,
                value = ok and value or nil,
                err = not ok and tostring(value) or nil,
            }
        end
    end
    return results
end

return M
