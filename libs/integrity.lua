-- Контроль целостности собственного кода: байткод Lua-модулей библиотеки.
--
-- string.dump() сериализует ТЕКУЩЕЕ состояние прототипов функций прямо из
-- памяти, но сериализация НЕ байт-в-байт стабильна между вызовами:
--
--   GCproto.flags содержит насыщающий 3-битный счётчик созданных замыканий
--   (PROTO_CLCOUNT = 0x20, lj_func.c: func_newL добавляет 0x20 за каждое
--   новое Lua-замыкание из этого прототипа, насыщение 0xE0). bcwrite
--   сериализует только биты CHILD|VARARG|FFI|BITOP (0x87), поэтому через
--   4 создания замыкания в дампе «проявляется» бит 0x80 — и остаётся там
--   навсегда. Любая проверяемая функция, внутри которой на каждый вызов
--   создаётся хотя бы одно замыкание, «плывёт» сама по себе.
--
-- Поэтому снапшот сравнивается в НОРМАЛИЗОВАННОЙ форме: байт флагов каждого
-- proto-записи зануляется по маске 0x07 (оставляем CHILD|VARARG|FFI — они
-- parse-time и в рантайме не меняются, и именно они несут сигнатуру кода),
-- бит 0x80 маскируется. Байткод сам по себе каноничен: bcwrite при отдаче
-- дампа «откатывает» ILOOP/JLOOP-патчи обратно в BC_FORL/BC_ITERL.
--
-- Расхождение после нормализации означает одно из двух:
--   1. прототип изменён в памяти (FFI-запись поверх скомпилированного кода
--      или констант — типичный инкогнито-патч), либо
--   2. значение функции в таблице модуля подменено (другим кодом, удалением).
--
-- Обход — подмена на функцию с байт-в-байт совпадающим нормализованным
-- дампом — теоретически возможен и здесь не детектируется: это трипвайр,
-- а не подпись. Нативные библиотеки (.text самого luajit.dll и т.п.) НЕ
-- проверяются: это потребует таблицы хэшей на каждую чужую сборку —
-- вне scope (см. README, «Ограничения»).
--
-- Модуль — чистый Lua (без FFI), поэтому работает и вне Windows.
local integrity = {}

-- Бит 0x80 в дамповом байте флагов прото: волатилен (PROTO_CLCOUNT).
-- Оставляем CHILD(0x01)|VARARG(0x02)|FFI(0x04).
local KEEP_MASK = 0x07

local BCDUMP_F_STRIP = 0x02

-- Реестр наблюдаемых функций (upvalue модуля).
local watched = {}

-- ULEB128, как в lj_strfmt_wuleb128. Сдвиг ограничен 35 — защита от мусора.
local function read_uleb(s, pos)
    local result, shift = 0, 0

    while true do
        local b = s:byte(pos)

        if b == nil then
            return nil
        end

        result = result + bit.lshift(bit.band(b, 0x7f), shift)
        pos = pos + 1

        if bit.band(b, 0x80) == 0 then
            return result, pos
        end

        shift = shift + 7

        if shift >= 35 then
            return nil
        end
    end
end

--- Нормализовать дамп: занулить волатильный бит 0x80 в байте флагов каждого
--- proto-блока. Возвращает nil, если дамп структурно не из string.dump().
--- Расположение полей по lj_bcdump.h:
---   dump  = header proto+ 0U
---   proto = lengthU pdata; phead = flagsB numparamsB framesizeB numuvB ...
local function normalize(dump)
    if type(dump) ~= "string" or #dump < 5 then
        return nil
    end

    -- ESC 'L' 'J'
    if dump:byte(1) ~= 0x1B or dump:byte(2) ~= 0x4C or dump:byte(3) ~= 0x4A then
        return nil
    end

    local parts = { dump:sub(1, 4) }
    local pos = 5

    -- flagsU (совместимость) + [namelenU nameB*]
    local hdr_flags, after_flags = read_uleb(dump, pos)

    if not after_flags then
        return nil
    end

    parts[#parts + 1] = dump:sub(pos, after_flags - 1)
    pos = after_flags

    if bit.band(hdr_flags, BCDUMP_F_STRIP) == 0 then
        local name_len, after_len = read_uleb(dump, pos)

        if not after_len then
            return nil
        end

        local name_end = after_len + name_len

        if name_end - 1 > #dump then
            return nil
        end

        parts[#parts + 1] = dump:sub(pos, name_end - 1)
        pos = name_end
    end

    -- proto-блоки, затем финальный 0U
    while pos <= #dump do
        local size, pdata = read_uleb(dump, pos)

        if not pdata then
            return nil
        end

        if size == 0 then
            parts[#parts + 1] = dump:sub(pos) -- финальный нулевой ULEB
            return table.concat(parts)
        end

        local rec_end = pdata + size

        if rec_end - 1 > #dump then
            return nil
        end

        local flags = dump:byte(pdata)

        if flags == nil then
            return nil
        end

        parts[#parts + 1] = dump:sub(pos, pdata - 1)             -- lengthU
        parts[#parts + 1] = string.char(bit.band(flags, KEEP_MASK))
        parts[#parts + 1] = dump:sub(pdata + 1, rec_end - 1)     -- остаток pdata
        pos = rec_end
    end

    return table.concat(parts)
end

local function normalized_dump(fn)
    local ok, dumped = pcall(string.dump, fn)

    if not ok or type(dumped) ~= "string" then
        return nil
    end

    return normalize(dumped)
end

--- Снять снимок всех функций в таблице модуля.
--- Вызывается один раз на модуль при старте; повторный вызов того же label
--- допускается (снимки добавятся).
---@param label string  короткое имя модуля для отчётов (например, "antidebug")
---@param tbl table      таблица экспорта модуля
---@return integer count  сколько функций поставлено под наблюдение
function integrity.watch(label, tbl)
    assert(type(label) == "string" and #label > 0, "watch: label must be a non-empty string")
    assert(type(tbl) == "table", "watch: tbl must be a table")

    local count = 0

    for key, value in pairs(tbl) do
        if type(value) == "function" then
            -- Наблюдаемая функция уходит в интерпретатор. Иначе JIT рано или
            -- поздно патчит её циклы (BC_FORL -> BC_ILOOP) и ставит PROTO_ILOOP
            -- в байт флагов прототипа: длина дампа та же, один байт другой, и
            -- verify честно, но ложно кричит "code tampered". Так было на
            -- windows-раннере, где эти проверки единственные и работают по
            -- настоящему: под Linux они выходят на "unsupported platform" и
            -- прототип остаётся нетронутым. bcwrite откатывает ILOOP в FORL в
            -- самом байткоде, но флаг не трогает.
            if jit and jit.off then
                pcall(jit.off, value)
            end

            local dumped = normalized_dump(value)

            if dumped then
                watched[#watched + 1] = {
                    label = label,
                    key = tostring(key),
                    tbl = tbl,
                    dump = dumped,
                }
                count = count + 1
            end
        end
    end

    return count
end

--- Снять наблюдение за всеми снимками с данным label (для тестов/перезагрузки).
---@param label string
function integrity.unwatch(label)
    for i = #watched, 1, -1 do
        if watched[i].label == label then
            table.remove(watched, i)
        end
    end
end

--- Сколько функций под наблюдением сейчас.
---@return integer
function integrity.count()
    return #watched
end

--- Где два нормализованных дампа расходятся: смещение первого различия.
--- Нужно только для отчёта — по нему видно, разошлись ли флаги прототипа или
--- сам байткод (и насколько выросли/сжались данные).
local function first_diff(a, b)
    local limit = math.min(#a, #b)

    for i = 1, limit do
        if a:byte(i) ~= b:byte(i) then
            return i
        end
    end

    if #a ~= #b then
        return limit + 1
    end

    return 0
end

--- Переснять все снимки и сравнить с эталоном.
---@return boolean detected  true, если найдено расхождение
---@return string reason
function integrity.verify()
    if #watched == 0 then
        return false, "no functions under watch"
    end

    local mismatches = {}

    for _, entry in ipairs(watched) do
        local current = entry.tbl[entry.key]
        local clean = false

        if type(current) == "function" then
            local dumped = normalized_dump(current)
            if dumped and dumped == entry.dump then
                clean = true
            end
        end

        if not clean then
            local detail = " (" .. type(current) .. ")"

            if type(current) == "function" then
                local now = normalized_dump(current)

                if now then
                    local at = first_diff(entry.dump, now)
                    detail = string.format(" (%d vs %d bytes, differs at %d: 0x%02X vs 0x%02X)",
                        #entry.dump, #now, at, entry.dump:byte(at) or 0, now:byte(at) or 0)
                else
                    detail = " (no longer dumpable)"
                end
            end

            mismatches[#mismatches + 1] = entry.label .. "." .. entry.key .. detail
        end
    end

    if #mismatches > 0 then
        table.sort(mismatches)
        return true, "code tampered: " .. table.concat(mismatches, ", ")
    end

    return false, string.format("integrity verified (%d functions)", #watched)
end

-- Нормализатор нужен тестам (fuzz на мусоре и усечённых дампах): он разбирает
-- формат байткода вручную, поэтому любая его ошибка — это либо падение в
-- рантайме, либо тихо принятый мусор. Публичным API это не считается.
integrity._normalize = normalize

return integrity
