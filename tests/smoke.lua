-- Smoke-тесты для lua-protect.
-- Запуск из корня репозитория:  luajit tests/smoke.lua
-- Тесты НЕ вызывают боевую payload и НЕ требуют Windows — все обращения к
-- Windows API либо загейчены внутри модулей, либо не выполняются.
local ffi = require("ffi")

local failures = 0
local total = 0

-- The name is printed before the body runs: a suite that dies inside a C call
-- takes its buffered stdout with it, and the last line written is the only clue
-- left about where it died. LP_TEST_TRACE=1 turns it on.
local TRACE = os.getenv("LP_TEST_TRACE") ~= nil

local function test(name, fn)
    total = total + 1
    if TRACE then io.stdout:write("run  - " .. name .. "\n"); io.stdout:flush() end
    local ok, err = pcall(fn)
    if ok then
        print("ok   - " .. name)
    else
        failures = failures + 1
        print("FAIL - " .. name .. ": " .. tostring(err))
    end
end

local function assert_true(value, message)
    if value then return end
    error(message or "expected truthy value", 2)
end

-- 1. Модули загружаются на любой платформе (без падения на ffi.load).
test("libs.lua loads", function()
    local lua = require("libs.lua")
    assert_true(type(lua.check) == "function")
    assert_true(type(lua.is_hooked) == "function")
end)

test("libs.antihook loads", function()
    local antihook = require("libs.antihook")
    assert_true(type(antihook.check) == "function")
    assert_true(type(antihook.is_hooked) == "function")
    assert_true(type(antihook.set_verbose) == "function")
end)

test("libs.antidebug loads", function()
    local antidebug = require("libs.antidebug")
    assert_true(type(antidebug.check) == "function")
    assert_true(type(antidebug.set_verbose) == "function")
end)

test("libs.protect loads", function()
    local protect = require("libs.protect")
    assert_true(type(protect.run) == "function")
    assert_true(type(protect.loop) == "function")
    assert_true(type(protect.configure) == "function")
end)

-- 2. antidebug честно гейчен по платформе.
test("antidebug.check reports unsupported platform off-Windows", function()
    local antidebug = require("libs.antidebug")
    if ffi.os ~= "Windows" then
        local det, msg = antidebug.check()
        assert_true(det == false, "expected clean pass off-Windows, got detection: " .. tostring(msg))
        assert_true(type(msg) == "string" and msg:find("unsupported") ~= nil, "expected unsupported/fail reason, got: " .. tostring(msg))
    else
        local det = antidebug.check()
        assert_true(type(det) == "boolean")
    end
end)

test("the KUSER_SHARED_DATA address keeps every bit", function()
    -- 0xFFFFF78000000000 without the ULL suffix is a double, and casting a
    -- double to a pointer overflows: the address comes out 0x8000000000000000,
    -- which faults on the first read. Windows-only code, but the mistake is in
    -- the literal, so it can be caught off-Windows.
    local antidebug = require("libs.antidebug")
    local address = antidebug.kuser_shared_address()
    local wanted = (ffi.arch == "x64") and 0xFFFFF78000000000ULL or 0x7FFE0000ULL
    assert_true(tonumber(ffi.cast("uint64_t", address)) == tonumber(wanted),
        string.format("the shared page address lost its bits: 0x%016X", tonumber(ffi.cast("uint64_t", address))))
end)

test("antidebug.process_name_by_pid never crashes and returns proper type", function()
    local antidebug = require("libs.antidebug")
    local name = antidebug.process_name_by_pid(0) -- pid 0: nil или имя, но без падения
    assert_true(name == nil or type(name) == "string")
end)

-- 3. Реальные сигнатуры проверок.
test("antihook.check returns boolean and works on clean env", function()
    local antihook = require("libs.antihook")
    local det, reason = antihook.check()
    assert_true(type(det) == "boolean")
    if not det then
        assert_true(reason == nil or type(reason) == "string")
    else
        assert_true(type(reason) == "string" and #reason > 0, "detection must carry a reason")
    end
end)

test("lua.is_hooked(NULL) reports NULL pointer", function()
    local lua = require("libs.lua")
    local det, reason = lua.is_hooked(nil)
    assert_true(det == true)
    assert_true(reason == "NULL pointer")
end)

test("lua.is_hooked on clean libc function returns false", function()
    local lua = require("libs.lua")
    ffi.cdef [[ void *memchr(const void *s, int c, size_t n); ]]
    local clean_fn = ffi.C.memchr
    if clean_fn == nil then
        return -- libc без memchr — пропускаем
    end
    local det, reason = lua.is_hooked(ffi.cast("void*", clean_fn))
    assert_true(det == false, "memchr misdetected as hooked: " .. tostring(reason))
end)

test("lua.check: canaries gate works (strict lua C API scan)", function()
    local lua = require("libs.lua")
    local det, reason = lua.check()
    assert_true(type(det) == "boolean")
    assert_true(type(reason) == "string")
end)

test("lua.check with strict=false treats missing symbols as inconclusive", function()
    local lua = require("libs.lua")
    local old_strict = lua.strict
    lua.strict = false
    local det, reason = lua.check()
    lua.strict = old_strict
    assert_true(det == false, "strict=false must not flag missing symbols: " .. tostring(reason))
end)

-- 3a. Детектор хуков на синтетических байтах (чтение своей malloc'нутой памяти).
test("lua.is_hooked detects synthetic hooks and clean prologues", function()
    local lua = require("libs.lua")
    ffi.cdef [[ void *malloc(size_t n); ]]
    local malloc = ffi.C.malloc
    assert_true(malloc ~= nil, "libc malloc not available")

    local function scan(bytes)
        local buf = ffi.cast("uint8_t*", malloc(#bytes))
        ffi.copy(buf, bytes, #bytes)
        return lua.is_hooked(ffi.cast("void*", buf))
    end

    -- Причина теперь несёт класс цели: «Inline JMP -> anonymous memory (…)»,
    -- потому что переход в анонимную память — хук, а в другой модуль — нет.
    local det, reason = scan("\xE9\x90\x00\x00\x00")          -- Inline JMP
    assert_true(det == true and reason:find("Inline JMP", 1, true) == 1, tostring(reason))

    det, reason = scan("\xCC")                                  -- INT3
    assert_true(det == true and reason:find("INT3 breakpoint", 1, true) == 1, tostring(reason))

    det, reason = scan("\x90\x90\x90\x90\x90")                -- NOP sled
    assert_true(det == true and reason:find("NOP sled", 1, true) == 1, tostring(reason))

    det, reason = scan("\x48\x8B\xC4\x48\x89\x58\x08")       -- mov rax,rsp; save rbx — чистый prologue
    assert_true(det == false, "clean prologue misdetected: " .. tostring(reason))
end)

-- 3b. Сквозной детект подменённого builtin'а (подмена в _G, восстановление после).
test("antihook.check detects a Lua wrapper substituted for a builtin", function()
    local antihook = require("libs.antihook")
    local original_print = _G.print

    _G.print = function(...) return original_print(...) end
    local det, reason = antihook.check()
    _G.print = original_print

    assert_true(det == true, "tampered builtin must be detected")
    assert_true(type(reason) == "string" and reason:find("builtin", 1, true) ~= nil,
        "reason must mention the builtin check, got: " .. tostring(reason))
end)

-- 3c. unit-тесты boundary_match (границы слова, а не подстрока).
test("antidebug.boundary_match matches whole words only", function()
    local antidebug = require("libs.antidebug")
    local bm = antidebug.boundary_match
    assert_true(bm("winobj.exe", "winobj") == true)
    assert_true(bm("winobject.exe", "winobj") == false)
    assert_true(bm("xgdb.exe", "gdb.exe") == false)
    assert_true(bm("gdb.exe", "gdb.exe") == true)
    assert_true(bm("cheatengine.exe", "cheatengine") == true)
    assert_true(bm("cheat engine.exe", "cheat engine") == true)
    assert_true(bm("myproxifierx.exe", "proxifier") == false)
    assert_true(bm("proxifier.exe", "proxifier") == true)
end)

-- 4. Конфигурация protect.
test("protect.configure accepts known keys and returns module", function()
    local protect = require("libs.protect")
    local ret = protect.configure({ verbose = false, crash_on_detect = true, on_check_error = "fail" })
    assert_true(ret == protect, "configure must return the module for chaining")
end)

test("protect.configure rejects unknown keys", function()
    local protect = require("libs.protect")
    local ok = pcall(protect.configure, { crsh_on_detect = true }) -- опечатка
    assert_true(ok == false, "unknown config key must raise an error")
end)

test("protect.configure validates on_check_error", function()
    local protect = require("libs.protect")
    local ok = pcall(protect.configure, { on_check_error = "explode" })
    assert_true(ok == false, "invalid on_check_error must raise an error")
    protect.configure({ on_check_error = "fail" })
end)

test("protect.get_config returns a copy", function()
    local protect = require("libs.protect")
    local cfg = protect.get_config()
    cfg.crash_on_detect = "mutated"
    assert_true(protect.get_config().crash_on_detect ~= "mutated", "get_config must return a copy")
end)

-- 5. dev/hook.lua помечен как внутренний инструмент и не требуется модулями.
test("dev/hook.lua dev tool exists and is not required by pipeline modules", function()
    local marker = assert(io.open("dev/hook.lua")):read("*a")
    assert_true(marker:find("dev-инструмент", 1, true) ~= nil, "dev/hook.lua must carry the internal-tool marker")

    local files = { "libs/protect.lua", "libs/lua.lua", "libs/antihook.lua", "libs/antidebug.lua", "main.lua", "dummy.lua" }
    for _, name in ipairs(files) do
        local body = assert(io.open(name)):read("*a")
        assert_true(body:find("dev.hook") == nil and body:find("dev/hook") == nil,
            name .. " must not require dev/hook.lua")
    end
end)

-- 5b. Точка входа: main.lua — не музейный экспонат. Пока проверялся только
-- синтаксис, и опечатка в порядке "защита, потом нагрузка" прошла бы молча.
test("main.lua gates the payload on protect.run", function()
    local saved_protect, saved_dummy = package.loaded["libs.protect"], package.loaded["dummy"]
    local real_print = print

    local function run_main(protect_stub)
        local printed, ran = {}, false
        package.loaded["libs.protect"] = protect_stub
        package.loaded["dummy"] = { run = function() ran = true end }
        print = function(...)
            local parts = {}
            for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
            printed[#printed + 1] = table.concat(parts, " ")
        end
        local ok, err = pcall(assert(loadfile("main.lua")))
        print = real_print
        return ok, err, table.concat(printed, "\n"), ran
    end

    local ok, err, text, ran = run_main({ run = function() return false, "stubbed reason" end })
    assert_true(ok, "main.lua raised: " .. tostring(err))
    assert_true(not ran, "the payload ran although protection refused")
    assert_true(text:find("protection failed: stubbed reason", 1, true) ~= nil,
        "main.lua did not name the reason, said: " .. text)

    local happy_ok, happy_err, _, happy_ran = run_main({ run = function() return true end })
    assert_true(happy_ok, "main.lua raised on the happy path: " .. tostring(happy_err))
    assert_true(happy_ran, "the payload did not run after protection passed")

    package.loaded["libs.protect"], package.loaded["dummy"] = saved_protect, saved_dummy
end)

-- 6. Пайплайн: fail-closed по ошибке шага + on_check_error=ignore.
-- ВАЖНО: шаги регистрируются на весь процесс — эти тесты должны быть последними.
test("protection.run: check error is fail-closed by default", function()
    local protect = require("libs.protect")
    protect.configure({ crash_on_detect = false, hide_thread = false, anti_attach = false, on_check_error = "fail", verbose = false })
    protect.pipeline.add("boom", function() error("kaboom") end)

    local ok, reason = protect.run()
    assert_true(ok == false, "on_check_error=fail must treat step error as detection")
    assert_true(type(reason) == "string" and reason:find("boom", 1, true) ~= nil,
        "reason must name the failed step, got: " .. tostring(reason))
end)

test("protection.run: on_check_error=ignore skips broken steps", function()
    local protect = require("libs.protect")
    protect.configure({ crash_on_detect = false, hide_thread = false, anti_attach = false, on_check_error = "ignore", verbose = false })
    -- шаг "boom" всё ещё зарегистрирован из предыдущего теста
    local ok, reason = protect.run()
    assert_true(ok == true, "on_check_error=ignore must skip broken steps, got: " .. tostring(reason))
end)


-- 7. Быстрые победы: fuzz/property, запертый pipeline, logger, watchdog.

test("lua.is_hooked never crashes on random bytes", function()
    local lua = require("libs.lua")
    -- GC-managed, 16-byte aligned and freed by the collector: the earlier
    -- version malloc'd a fresh block per iteration and never freed it, which is
    -- how a test about "never crashes" ended up owning 200 live allocations.
    local buf = ffi.new("uint8_t[16]")

    math.randomseed(54321)
    for _ = 1, 200 do
        local bytes = {}
        for i = 1, 16 do
            bytes[i] = string.char(math.random(0, 255))
        end
        local payload = table.concat(bytes)
        -- Explicit length, always: `ffi.copy(dst, str)` without one is a known
        -- LuaJIT 2.1 trap -- with a collectgarbage() step in the loop it
        -- corrupts the heap and the process dies somewhere else entirely
        -- (that is how this suite crashed on macOS and, after a change of
        -- allocation, on Linux too). See docs/troubleshooting.md.
        ffi.copy(buf, payload, #payload)

        if TRACE then
            -- The payload is deterministic (fixed seed), so the last line before a
            -- crash names the exact bytes that crashed a platform we cannot run.
            for i = #payload + 1, 16 do payload = payload .. "?" end
            io.stdout:write("  bytes: " .. (payload:gsub(".", function(c)
                return string.format("%02X", c:byte())
            end)) .. "\n")
            io.stdout:flush()
        end

        local ok, det, reason = pcall(lua.is_hooked, ffi.cast("void*", buf))
        assert_true(ok, "is_hooked crashed on random bytes")
        assert_true(type(det) == "boolean")
        assert_true(type(reason) == "string")
    end
end)

test("an indirect jump is classified and a wild slot is not followed", function()
    local lua = require("libs.lua")

    -- FF 25 <disp32> is the shape a PLT stub has; match_bytes must name it as
    -- ind32 and leave the target to is_hooked (tests/libs.lua drives that half
    -- with mmap'd memory, where the slot it points at is real).
    local verdict, why, kind = lua.match_bytes("\255\37\0\0\0\0\0\0\0\0\0\0\0\0\0\0")
    assert_true(verdict == nil, "an indirect jump was decided from bytes alone")
    assert_true(kind == "ind32", "wrong kind: " .. tostring(kind) .. " (" .. tostring(why) .. ")")

    -- And the guard itself: a readable slot is followed, an unreadable one is not.
    local slot = ffi.new("uint8_t[16]")
    local bytes = "\255\37\0\0\0\0" .. string.rep("\0", 10)
    assert_true(lua.jump_target(slot, "ind32", bytes, function() return false end) == nil,
        "an unverified slot was followed")
end)

test("lua.is_hooked does not follow an indirect jump into nowhere", function()
    local lua = require("libs.lua")
    local buf = ffi.new("uint8_t[16]")
    local code = ffi.cast("uint8_t*", buf)

    -- FF 25 <disp32> -- the shape a PLT stub has. The displacement points the
    -- slot 8 bytes into this very allocation: anonymous heap, outside every
    -- module image on every platform, so the guard must refuse to read it.
    -- (The old form, disp32 = 0x7FFF0000, was address arithmetic against an
    -- ASLR-dependent base: on macOS the +2GB target sometimes lands inside a
    -- mapped image -- the dyld cache span -- the slot gets "followed", and
    -- the test fails on layout, not on behaviour.)
    -- Following a slot read from the bytes under test without that guard was
    -- a dereference of an address nobody verified: a SIGSEGV in the host
    -- process, which is the one thing this check promises never to do.
    code[0], code[1] = 0xFF, 0x25
    ffi.cast("int32_t*", code + 2)[0] = 2
    local det, why = lua.is_hooked(ffi.cast("void*", buf))
    assert_true(type(det) == "boolean", "no verdict for an indirect prologue")
    assert_true(tostring(why):find("not followed", 1, true) ~= nil,
        "an unchecked indirect target was followed: " .. tostring(why))
end)

test("boundary_match implies plain substring match (necessary condition)", function()
    local antidebug = require("libs.antidebug")
    local bm = antidebug.boundary_match
    local alphabet = { "a", "b", "c", ".", "-", " ", "0", "1", "_" }

    math.randomseed(12345)
    for _ = 1, 300 do
        local len = math.random(0, 12)
        local chars = {}
        for i = 1, len do
            chars[i] = alphabet[math.random(#alphabet)]
        end
        local name = table.concat(chars)

        if bm(name, "c") then
            assert_true(name:find("c", 1, true) ~= nil,
                "boundary_match true but plain find failed for: " .. name)
        end
    end
end)

test("protection.pipeline is sealed: steps are private", function()
    local protect = require("libs.protect")
    assert_true(protect.pipeline.steps == nil, "steps must not be exposed")
    assert_true(type(protect.pipeline.step_count()) == "number")
    assert_true(protect.pipeline.step_count() >= 3)
end)

test("protect.configure logger receives messages instead of stdout", function()
    local protect = require("libs.protect")
    local collected = {}

    protect.configure({
        crash_on_detect = false,
        hide_thread = false,
        anti_attach = false,
        on_check_error = "ignore",
        verbose = true,
        logger = function(msg) table.insert(collected, msg) end,
    })

    protect.run()
    protect.configure({ logger = false, verbose = false })

    local joined = table.concat(collected, "\n")
    assert_true(joined:find("[OK] lua.check", 1, true) ~= nil,
        "verbose OKs must route to the logger")
end)

test("protect.configure validates watchdog_confirm_hits", function()
    local protect = require("libs.protect")
    assert_true(pcall(protect.configure, { watchdog_confirm_hits = 0 }) == false)
    assert_true(pcall(protect.configure, { watchdog_confirm_hits = 2.5 }) == false)
    assert_true(pcall(protect.configure, { watchdog_confirm_hits = "3" }) == false)
    protect.configure({ watchdog_confirm_hits = 2 })
end)

test("protect.configure validates logger type", function()
    local protect = require("libs.protect")
    assert_true(pcall(protect.configure, { logger = "not a function" }) == false)
    -- невалидный вызов не должен ничего менять: логгер по-прежнему можно снять штатно
    protect.configure({ logger = false })
    assert_true(protect.get_config().logger == nil, "logger must be unsettable via false")
end)

test("protect.loop: hits confirmed only after watchdog_confirm_hits in a row", function()
    local protect = require("libs.protect")

    protect.configure({
        crash_on_detect = false,
        hide_thread = false,
        anti_attach = false,
        on_check_error = "ignore",
        verbose = false,
        shuffle = false,
        watchdog_confirm_hits = 3,
    })
    -- всегда детектит; boom (если ещё зарегистрирован) глотается on_check_error=ignore
    protect.pipeline.add("flaky_step", function() return true, "nope" end)

    local ok1, reason1 = protect.loop()
    local ok2, reason2 = protect.loop()
    local ok3, reason3 = protect.loop()

    assert_true(ok1 == true and reason1 == nil,
        "1st hit must be pending (SUSPICIOUS), got ok=" .. tostring(ok1) .. " reason=" .. tostring(reason1))
    assert_true(ok2 == true and reason2 == nil,
        "2nd hit must be pending, got ok=" .. tostring(ok2) .. " reason=" .. tostring(reason2))
    assert_true(ok3 == false and reason3 == "nope",
        "3rd consecutive hit must trigger, got ok=" .. tostring(ok3) .. " reason=" .. tostring(reason3))

    protect.configure({ watchdog_confirm_hits = 2, on_check_error = "fail" })
end)

-- 8. Углубление защиты: thread sweep / VirtualQuery RWX / VEH / self-integrity.

test("integrity: runtime closure churn (PROTO_CLCOUNT) does not trip verify", function()
    local integrity = require("libs.integrity")
    local fake = {}
    -- Внутреннее замыкание создаётся на каждый вызов: lj_func.c насыщает
    -- 3-битный счётчик замыканий прототипа, и сырой string.dump «плывёт».
    fake.churn = function()
        local inner = function() return 1 end
        return inner()
    end
    integrity.watch("smoke.churn", fake)
    for _ = 1, 12 do
        fake.churn()
    end

    local det, reason = integrity.verify()
    integrity.unwatch("smoke.churn")

    assert_true(det == false,
        "closure-count churn must not trip verify, got: " .. tostring(reason))
end)

test("integrity: substituted module function detected and unwatch restores", function()
    local integrity = require("libs.integrity")
    local fake = { ping = function() return "pong" end }
    integrity.watch("smoke.fake", fake)
    fake.ping = function() return "tampered" end

    local det, reason = integrity.verify()
    integrity.unwatch("smoke.fake")

    assert_true(det == true, "substituted function must be detected")
    assert_true(type(reason) == "string" and reason:find("smoke.fake.ping", 1, true) ~= nil,
        "reason must name the tampered function, got: " .. tostring(reason))

    local det2 = integrity.verify()
    assert_true(det2 == false, "verify must be clean after unwatch, got: " .. tostring(det2))
end)

test("integrity: pristine watch list verifies clean", function()
    local integrity = require("libs.integrity")
    local det = integrity.verify()
    assert_true(det == false, "verify must pass on unmodified modules")
end)

test("integrity: protect snapshotted its own functions at load", function()
    local integrity = require("libs.integrity")
    assert_true(integrity.count() > 0, "expected watched functions after protect load")
end)

test("antidebug.check_thread_contexts unsupported off-Windows", function()
    local antidebug = require("libs.antidebug")
    local det, reason = antidebug.check_thread_contexts()
    assert_true(type(det) == "boolean")
    if ffi.os ~= "Windows" then
        assert_true(det == false)
        assert_true(type(reason) == "string" and reason:find("unsupported", 1, true) ~= nil,
            "got: " .. tostring(reason))
    end
end)

test("antidebug.scan_rwx_memory unsupported off-Windows", function()
    local antidebug = require("libs.antidebug")
    local det, reason = antidebug.scan_rwx_memory()
    assert_true(type(det) == "boolean")
    if ffi.os ~= "Windows" then
        assert_true(det == false)
        assert_true(type(reason) == "string" and reason:find("unsupported", 1, true) ~= nil,
            "got: " .. tostring(reason))
    end
end)

test("antidebug.veh_trap unsupported off-Windows", function()
    local antidebug = require("libs.antidebug")
    local det, reason = antidebug.veh_trap()
    assert_true(type(det) == "boolean")
    if ffi.os ~= "Windows" then
        assert_true(det == false)
        assert_true(type(reason) == "string" and reason:find("unsupported", 1, true) ~= nil,
            "got: " .. tostring(reason))
    end
end)

test("get_config exposes new checks with safe defaults", function()
    local protect = require("libs.protect")
    local cfg = protect.get_config()
    assert_true(cfg.integrity_check == true, "integrity_check must default to true")
    assert_true(cfg.rwx_check == true, "rwx_check must default to true")
    assert_true(cfg.veh_check == false, "veh_check must default to false (experimental)")
end)

test("protect pipeline includes new gated steps", function()
    local protect = require("libs.protect")
    assert_true(protect.pipeline.step_count() >= 6,
        "integrity/rwx/veh steps must be registered, got: " .. tostring(protect.pipeline.step_count()))
end)

print(string.format("\n%d/%d tests passed", total - failures, total))
os.exit(failures == 0 and 0 or 1)
