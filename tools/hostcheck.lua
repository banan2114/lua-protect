-- Host self-test for --anti-emulator builds: run in the real host (same interpreter
-- and environment as the game); every check must print "ok". --list prints checks as Lua.
local antiemu = require("tools.luavm.antiemu")

if arg and arg[1] == "--list" then
    for _, check in ipairs(antiemu.checks) do
        io.write(string.format("%-12s %s\n", check.id, check.expr))
    end
    return
end

local results = antiemu.evaluate(true)
local failed = 0
for _, result in ipairs(results) do
    if result.ok then
        print(string.format("ok   - %s", result.id))
    else
        failed = failed + 1
        print(string.format("FAIL - %s%s", result.id,
            result.err and (": " .. result.err) or
            (" (returned " .. tostring(result.value) .. ")")))
    end
end
print(string.format("\n%d/%d checks passed", #results - failed, #results))
if failed > 0 then
    local passing, failing = {}, {}
    for _, result in ipairs(results) do
        if result.ok then passing[#passing + 1] = result.id
        else failing[#failing + 1] = result.id end
    end
    print("this host cannot run the full --anti-emulator battery (failed: " ..
        table.concat(failing, ", ") .. ")")
    print("rebuild with only the checks it passes:")
    print("  --anti-emulator " .. table.concat(passing, ","))
    os.exit(1)
end
