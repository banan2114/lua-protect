local lua        = require("libs.lua")
local antidebug  = require("libs.antidebug")
local antihook   = require("libs.antihook")
local integrity  = require("libs.integrity")

-- Снимки байткода модулей снимаются ДО загрузки хостового кода: с этого
-- момента любая подмена функций в их таблицах детектируется verify().
integrity.watch("lua", lua)
integrity.watch("antihook", antihook)
integrity.watch("antidebug", antidebug)

local protection = {}

protection._VERSION = "0.1.0"

-- Семя ГПСЧ для перемешки порядка проверок в watchdog. os.time() даёт только
-- секундную гранулярность, поэтому добавляем ASLR-энтропию адреса таблицы.
-- (Не криптография, просто чтобы порядок шагов не был стабильной сигнатурой.)
local addr_entropy = tonumber((tostring({}):match("0x(%x+)") or "0"), 16) or 0
math.randomseed(os.time() + (addr_entropy % 1000000))
math.random(); math.random(); math.random()

-- Конфигурация защиты. Переопределяется через protection.configure{}.
local config = {
    crash_on_detect       = true,   -- вызывать antidebug.crash() при детекте
    hide_thread           = true,   -- NtSetInformationThread(ThreadHideFromDebugger)
    anti_attach           = true,   -- нейтрализация DbgBreakPoint в ntdll
    on_check_error        = "fail", -- реакция на ошибку самой проверки: "fail" | "ignore"
    verbose               = false,  -- подробные [OK]-логи; угрозы логируются и в тихом режиме
    watchdog_confirm_hits = 2,      -- сколько ПОДРЯД детектов одного шага нужно до реакции (только loop)
    shuffle               = true,   -- перемешивать порядок проверок в loop
    logger                = nil,    -- function(msg: string); nil -> print
    integrity_check       = true,   -- проверять байткод собственных модулей (string.dump-снапшоты)
    rwx_check             = true,   -- VirtualQuery-скан приватных RWX-регионов (Windows)
    veh_check             = false,  -- VEH-ловушка, экспериментально и не проверено (Windows)
}

-- Белый список ключей конфигурации (защищает от опечаток).
local CONFIG_KEYS = {
    crash_on_detect       = true,
    hide_thread           = true,
    anti_attach           = true,
    on_check_error        = true,
    verbose               = true,
    watchdog_confirm_hits = true,
    shuffle               = true,
    logger                = true,
    integrity_check       = true,
    rwx_check             = true,
    veh_check             = true,
}

--- Переопределить конфигурацию защиты.
--- Неизвестный ключ — ошибка (защита от молчаливых опечаток).
--- Настройки применяются атомарно: при любой невалидной опции конфигурация
--- не меняется вообще. Снять логгер — передать logger = false.
---@param opts table
---@return table protection
function protection.configure(opts)
    assert(type(opts) == "table", "configure() expects a table")

    -- Фаза 1: валидация на объединении (ничего не применяя).
    for key, _ in pairs(opts) do
        if not CONFIG_KEYS[key] then
            error(string.format("unknown config key: %s", tostring(key)), 2)
        end
    end

    local merged = {}
    for key, value in pairs(config) do
        merged[key] = value
    end
    for key, value in pairs(opts) do
        merged[key] = value
    end

    if merged.on_check_error ~= "fail" and merged.on_check_error ~= "ignore" then
        error(('on_check_error must be "fail" or "ignore", got: %s'):format(tostring(merged.on_check_error)), 2)
    end

    if type(merged.watchdog_confirm_hits) ~= "number"
        or merged.watchdog_confirm_hits < 1
        or merged.watchdog_confirm_hits % 1 ~= 0 then
        error("watchdog_confirm_hits must be an integer >= 1", 2)
    end

    -- logger: function | nil | false (false снимает логгер)
    if merged.logger == false then
        merged.logger = nil
    end
    if merged.logger ~= nil and type(merged.logger) ~= "function" then
        error("logger must be a function(msg: string), false (to unset) or omitted", 2)
    end

    -- Фаза 2: применение (всё провалидировано).
    for key, value in pairs(opts) do
        if key == "logger" and value == false then
            config.logger = nil
        else
            config[key] = value
        end
    end

    antihook.set_verbose(config.verbose)
    antidebug.set_verbose(config.verbose)
    lua.set_verbose(config.verbose)

    return protection
end

--- Текущая конфигурация (копия).
---@return table
function protection.get_config()
    local copy = {}
    for key, value in pairs(config) do
        copy[key] = value
    end
    return copy
end

-- Все сообщения идут через logger() хоста, если он задан (игры часто не имеют
-- консоли); иначе — через print. Угрозы печатаются всегда, но маршрут — тот же.
local function emit(fmt, ...)
    local msg = string.format(fmt, ...)

    if config.logger then
        local ok, err = pcall(config.logger, msg)
        if not ok then
            print(string.format("[PROTECTION] logger failed: %s", tostring(err)))
        end
    else
        print(msg)
    end
end

local function vlog(fmt, ...)
    if config.verbose then
        emit("[PROTECTION] " .. fmt, ...)
    end
end

-- Шаги пайплайна — приватны: снаружи их нельзя ни прочитать, ни удалить.
-- Единственный способ добавить проверку — pipeline.add().
local steps = {}

local pipeline   = {}; do
    local function run_step(tag, name, fn)
        local ok, detected, reason = pcall(fn)

        if not ok then
            local err = tostring(detected)

            -- Ошибка самой проверки: fail-closed или молчаливый пропуск.
            if config.on_check_error == "fail" then
                return true, string.format("%s errored: %s", name, err)
            end

            emit("[%s] [ERROR] %s: %s (ignored)", tag, name, err)
            return false, string.format("%s errored (ignored): %s", name, err)
        end

        return detected, reason
    end

    -- Счётчики подряд идущих детектов одного шага (для watchdog, чтобы
    -- транзиентный сбой не крэшил хост).
    local hit_counts = {}

    local function run_all(tag, confirm_hits)
        confirm_hits = confirm_hits or 1

        -- Перемешка порядка только для watchdog: на старте порядок детерминирован
        -- (проще отлаживать), в цикле — иначе порядок проверок является сигнатурой.
        local order = {}
        for i = 1, #steps do
            order[i] = steps[i]
        end

        if tag == "LOOP" and config.shuffle and #order > 1 then
            for i = #order, 2, -1 do
                local j = math.random(i)
                order[i], order[j] = order[j], order[i]
            end
        end

        for _, entry in ipairs(order) do
            local detected, reason = run_step(tag, entry.name, entry.fn)

            if detected then
                if confirm_hits <= 1 then
                    emit("[%s] [DETECTED] %s: %s", tag, entry.name, tostring(reason))
                    return true, reason
                end

                local n = (hit_counts[entry.name] or 0) + 1
                hit_counts[entry.name] = n

                if n < confirm_hits then
                    -- Одиночный/неподтверждённый детект — подозрение, не реакция.
                    emit("[%s] [SUSPICIOUS] %s (%d/%d): %s", tag, entry.name, n, confirm_hits, tostring(reason))
                    -- Не выходим: пусть другие шаги тоже отработают,
                    -- подтверждённый детект может быть ниже по списку.
                else
                    emit("[%s] [DETECTED] %s: %s", tag, entry.name, tostring(reason))
                    hit_counts = {}
                    return true, reason
                end
            else
                hit_counts[entry.name] = nil
                vlog("[OK] %s", entry.name)
            end
        end

        return false, nil
    end

    function pipeline.add(name, fn)
        assert(type(name) == "string" and #name > 0, "pipeline.add: name must be a non-empty string")
        assert(type(fn) == "function", "pipeline.add: fn must be a function")
        table.insert(steps, { name = name, fn = fn })
    end

    function pipeline.step_count()
        return #steps
    end

    pipeline.run_all = run_all
    pipeline.run_step = run_step
end

pipeline.add("integrity.check", function()
    if not config.integrity_check then
        return false, nil
    end
    return integrity.verify()
end)
pipeline.add("lua.check", function() return lua.check() end)
pipeline.add("antihook.check", function() return antihook.check() end)
pipeline.add("antidebug.check", function() return antidebug.check() end)
pipeline.add("antidebug.rwx", function()
    if not config.rwx_check then
        return false, nil
    end
    return antidebug.scan_rwx_memory()
end)
pipeline.add("antidebug.veh", function()
    if not config.veh_check then
        return false, nil
    end
    return antidebug.veh_trap()
end)

protection.pipeline = pipeline

local function handle_trigger(tag, reason)
    -- Сюда попадаем только в случае детекта. Сообщение отправляется всегда —
    -- даже в тихом режиме; сам процесс может быть уничтожен crash().
    emit("[%s] THREAT DETECTED: %s", tag, tostring(reason))

    if config.crash_on_detect then
        -- crash() либо уничтожает процесс, либо выбрасывает Lua-ошибку
        -- (последний рубеж) — это осознанно громкий отказ.
        antidebug.crash()
    end
end

--- Единоразовая проверка при старте (fail-fast, без подтверждения подряд).
--- @return boolean ok       true, если все проверки пройдены
--- @return string|nil reason  причина срабатывания (при ok == false)
function protection.run()
    if config.hide_thread then
        if antidebug.is_supported() then
            local ok, msg = antidebug.hide_current_thread()
            if ok then
                vlog("hide_thread: %s", tostring(msg))
            else
                emit("[PROTECTION] hide_thread FAILED: %s", tostring(msg))
            end
        else
            vlog("hide_thread skipped (unsupported platform)")
        end
    end

    if config.anti_attach then
        if antidebug.is_supported() then
            local ok, msg = antidebug.anti_attach()
            if ok then
                vlog("anti_attach: %s", tostring(msg))
            else
                emit("[PROTECTION] anti_attach FAILED: %s", tostring(msg))
            end
        else
            vlog("anti_attach skipped (unsupported platform)")
        end
    end

    local triggered, reason = pipeline.run_all("PROTECTION", 1)
    if triggered then
        handle_trigger("PROTECTION", reason)
        return false, reason
    end

    vlog("All checks passed.")
    return true
end

--- Единоразовый проход проверок для watchdog-цикла.
--- Реакция наступает только после config.watchdog_confirm_hits ПОДРЯД детектов
--- одного и того же шага — транзиентный сбой крэшем не заканчивается.
--- Сам по себе НЕ ждёт между проходами — вызывающий код обязан соблюдать
--- интервал (например, через ffi Sleep, как в dummy.lua).
--- @return boolean ok       true, если реакции не потребовалось
--- @return string|nil reason  причина срабатывания (при ok == false)
function protection.loop()
    local triggered, reason = pipeline.run_all("LOOP", config.watchdog_confirm_hits)
    if triggered then
        handle_trigger("LOOP", reason)
        return false, reason
    end
    return true
end

-- Снимок собственных функций: с этого момента любая подмена protection.*
-- в памяти детектируется integrity.verify(). Делается ДО return модуля.
integrity.watch("protect", protection)

return protection
