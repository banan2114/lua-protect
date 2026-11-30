-- Host self-test for `--anti-emulator` builds.
--
--   luajit tools/hostcheck.lua          -- run in the target host
--   luajit tools/hostcheck.lua --list   -- print the checks as Lua expressions
--
-- Every check must print "ok". If one fails, a release built with
-- `--anti-emulator` will not decode its payload in that host: disable that check
-- with `--anti-emulator <ids>` (comma separated) or rebuild without the flag.
--
-- Run it the same way the game runs your script (same interpreter, same
-- environment), not in a separate console if the host injects its own API.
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
