# lua-protect

`v0.1.0`

Анти-отладочная / anti-tamper библиотека для встраиваемого Lua на Windows.
Проверяет, не запущен ли скрипт под отладкой, не модифицированы ли стандартные
функции Lua и сами байты нативных функций хоста (поиск инлайн-хуков).

> **Платформа:** Windows x64. **Интерпретатор:** LuaJIT 2.1+ (требуется FFI и `jit.util`).
> Без LuaJIT модули не загружаются. На прочих платформах модули загружаются
> (для тестов/CI), но каждая проверка честно отвечает `unsupported platform`.

## Состав

| Путь | Назначение |
|------|------------|
| `libs/protect.lua` | Оркестратор: конфигурация, пайплайн проверок, реакция на детект |
| `libs/antidebug.lua` | Анти-отладка: PEB, DR0–DR7 (текущий поток + все свои потоки через SuspendThread), NtQueryInformationProcess, ядерный отладчик (SystemKernelDebuggerInformation), KUSER_SHARED_DATA, VirtualQuery-скан приватных RWX, VEH-проба (эксп.), окна/процессы/модули |
| `libs/antihook.lua` | Анти-хук стандартных функций Lua (LuaJIT-специфично) |
| `libs/lua.lua` | Сканирование первых байтов нативных функций хоста на хуки (FF 25, 48 B8…, INT3, …) |
| `libs/integrity.lua` | Self-integrity: нормализованные string.dump-снапшоты байткода собственных модулей |
| `main.lua` | Точка входа: `protect.run()` → payload |
| `dummy.lua` | Демо-payload: периодический watchdog через `protect.loop()` |
| `dev/hook.lua` | **Внутренний** dev-инструмент для ручной проверки детекторов (НЕ для релиза) |
| `tests/smoke.lua` | Smoke-тесты защиты (Windows не требуется) |
| `tools/luavm.lua`, `tools/luavm/compiler.lua` | Отдельный экспериментальный source-to-bytecode Lua-виртуализатор (см. [`tools/luavm/README.md`](tools/luavm/README.md)) |
| `tools/luaobfuscator.lua` | Минификатор, scope-aware переименование local, ChaCha20-строки, динамический junk и опциональная VM-виртуализация (см. [`tools/luaobfuscator.md`](tools/luaobfuscator.md)) |
| `tests/luaobfuscator.lua` | Тесты лексического обфускатора |

## Использование

```lua
local protect = require("libs.protect")

protect.configure({
    crash_on_detect = true,   -- true: завершать процесс при детекте (по умолчанию)
    hide_thread     = true,   -- скрыть текущий поток от отладчика (ThreadHideFromDebugger)
    anti_attach     = true,   -- нейтрализовать DbgBreakPoint (0xCC -> 0xC3)
    on_check_error  = "fail", -- "fail": ошибка самой проверки = детект; "ignore": пропустить
    verbose         = false,  -- подробные логи; угрозы логируются и в тихом режиме
})

if protect.run() then
    -- полезная нагрузка
end
```

Watchdog в цикле — `protect.loop()` (однократный проход; интервал обязан
соблюдать вызывающий код, пример — `dummy.lua` со встроенным джиттером ±1500 мс
к базовым 5 с). В отличие от `run()`, реакция наступает только после
`watchdog_confirm_hits` **последовательных** детектов одного шага: транзиентный
сбой (например, не создавшийся Toolhelp-снапшот) крэшем не заканчивается,
а одиночный детект логируется как `[SUSPICIOUS]`.

Сообщения идут либо в `print`, либо в `logger` из конфигурации — хост со своим
логгером может маршрутизировать их туда. `THREAT DETECTED` печатается всегда
(независимо от `verbose`), но маршрутом — тоже через `logger`.

### Глубокие проверки (по умолчанию часть пайплайна)

- **Self-integrity** — при загрузке `protect` снимаются байткод-снапшоты всех
  экспортируемых функций `libs.lua`/`antihook`/`antidebug`/`protect`.
  `integrity.check()` переснимает их и сравнивает — расхождение означает патч
  прототипа в памяти или подмену функции в таблице модуля. Нормализация дампа
  очищает волатильный байт флагов прото (насыщающий счётчик создаваемых
  замыканий PROTO_CLCOUNT), поэтому здоровый процесс самопроверку проходит.
- **VirtualQuery-скан (`antidebug.scan_rwx_memory`)** — обход адресного
  пространства, поиск приватных committed-регионов `PAGE_EXECUTE_READWRITE` /
  `PAGE_EXECUTE_WRITECOPY`. На штатном LuaJIT x64 (`LUAJIT_SECURITY_MCODE=1`,
  дефолт) таких регионов в покое не бывает — mcode переключается RW↔RX.
- **Thread sweep (`antidebug.check_thread_contexts`)** — все СОБСТВЕННЫЕ потоки
  (кроме текущего): `SuspendThread` + `GetThreadContext(CONTEXT_DEBUG_REGISTERS)`
  + `ResumeThread`. Ловит аппаратные брейкпоинты, которые отладчик поставил на
  чужой поток (текущая-поток-проверка их не видит). Входит в `antidebug.check()`,
  то есть выполняется при каждом проходе пайплайна (на watchdog — со счётчиком
  подряд через `watchdog_confirm_hits`).
- **VEH-ловушка (`antidebug.veh_trap`, по умолчанию ВЫКЛ)** — vectored handler
  с `First=1` на пользовательский код исключения `0xE0000001` + `RaiseException`.
  Если отладчик глотает first-chance-исключения и не передаёт их процессу, наш
  обработчик не вызывается → детект. Включается `veh_check = true`.

### Конфигурация и режимы отказа

| Ключ | По умолчанию | Смысл |
|------|--------------|-------|
| `crash_on_detect` | `true` | При детекте вызвать `antidebug.crash()` (fastfail). `false` — только вернуть `false, reason`. |
| `hide_thread` | `true` | `NtSetInformationThread(ThreadHideFromDebugger)` текущего потока. |
| `anti_attach` | `true` | Патч `ntdll!DbgBreakPoint`. |
| `on_check_error` | `"fail"` | Ошибка внутри проверки — трактовать как детект (`"fail"`) или игнорировать с логом (`"ignore"`). |
| `verbose` | `false` | Печать `[OK]`/внутренних сообщений. По умолчанию — тишина. |
| `watchdog_confirm_hits` | `2` | Сколько **подряд** детектов одного шага нужно до реакции в `protect.loop()` (целое ≥ 1). `1` — реагировать сразу. Одиночный детект → `[SUSPICIOUS] name (n/N)`, не реакция. |
| `shuffle` | `true` | Перемешивать порядок проверок в `protect.loop()` (на старте порядок всегда детерминирован). |
| `logger` | `nil` | `function(msg: string)` — все сообщения (включая угрозы) маршрутизируются в него вместо `print`. Снять: `logger = false`. |
| `integrity_check` | `true` | Проверять самомодули (нормализованные string.dump-снапшоты). Снять: `false`. |
| `rwx_check` | `true` | VirtualQuery-скан приватных RWX/RWC-регионов. Отключать на сборках `-DLUAJIT_SECURITY_MCODE=0` и на хостах со сторонними JIT: `false`. |
| `veh_check` | `false` | VEH-ловушка против «тихих» first-chance отладчиков. Экспериментально, на реальном Windows не проверялась. |

`protect.configure({...})` — неизвестный ключ или невалидное значение вызывает `error`,
при этом конфигурация **не меняется вообще** (атомарное применение).
`protect.get_config()` — копия текущей конфигурации.

### Скан нативных функций и static-сборки Lua

`libs/lua.lua` читает первые байты нативных функций хоста и ищет признаки хуков.
Проверка осмысленна только если хост **экспортирует** Lua C API (`luaL_*`).

- Если хост не экспортирует ни одного канарейского символа (`luaL_newstate`,
  `luaL_openlibs`, `lua_pcall`) — скан пропускается (`static build`), детекта нет.
- Если экспортирует частично — отсутствие остальных трактуется как детект
  (fail-closed). Отключить: `require("libs.lua").strict = false`.

### Тесты и CI

```sh
make test          # smoke + VM + obfuscator suites
make lint          # luacheck . (нужен установленный luacheck)
```

Windows для smoke-тестов не требуется: Windows-only части загейчены по `ffi.os`.
CI (`.github/workflows/ci.yml`) гоняет smoke на `ubuntu-latest` и `windows-latest`
(на Windows — через Chocolatey-пакет `luajit`; если пакет переедет, замените шаг установки).

### API: `protection.pipeline`

Пайплайн «заперт»: список шагов приватен и недоступен снаружи — шаги нельзя
удалить или подменить из клиентского кода. Публично доступны только:

- `pipeline.add(name, fn)` — добавить свою проверку (`fn` возвращает `true, reason` при детекте);
- `pipeline.run_all(tag, confirm_hits)` / `pipeline.run_step(tag, name, fn)`;
- `pipeline.step_count()`.

## Ограничения и честные компромиссы

- **Self-integrity — только байткод наших модулей.** Проверяются таблицы
  экспорта `libs.*` (сравнение нормализованных string.dump; байт флагов прото
  очищается от насыщающего счётчика PROTO_CLCOUNT). Нативный `.text`
  (luajit.dll, ntdll…) НЕ проверяется — для этого нужна целевая таблица хэшей
  на конкретную сборку; динамический код тоже не покрыт. Подмена на замыкание
  с совпадающим дампом проходит — это трипвайр, не подпись.
- **`scan_rwx_memory`:** на штатном LuaJIT x64 (`LUAJIT_SECURITY_MCODE=1`)
  mcode — `PAGE_EXECUTE_READ`, на время генерации — `RW`; RWX не бывает,
  находка — сигнал. На сборках с `=0` и на хостах со своими JIT-движками —
  ложные срабатывания; там `rwx_check = false`.
- **`veh_check` (VEH-ловушка):** по умолчанию выключена; детектит только
  отладчики, перемалывающие first-chance-исключения, не передавая их процессу.
  «Обычный» отладчик, пробрасывающий неизвестные исключения (дефолт), ей не
  детектится. Ни на одном реальном Windows не проверялась.
- **Thread sweep:** потоки, которые не удалось открыть/приостановить (нет
  доступа, уже завершились), помечаются skipped; если не удалось проверить ни
  одного — `inconclusive` (не детект). Текущий поток не трогаем.
- **Блэклисты по подстрокам.** Совпадение ищется как "слово" (границы — не
  `%w`), поэтому `winobj` не срабатывает на `winobject.exe`. Это всё равно
  эвристика: переименование исполняемого файла её обходит.
- **`scan_windows`:** generic-классы (`TForm`, `Qt5QWindowIcon`) детектятся
  только если владелец окна есть в `process_blacklist` (имя берётся через
  Toolhelp-снапшот процесса). False negative возможен; false positive — нет.
- **`GetThreadContext` текущего потока** не гарантирован Microsoft; при неудаче
  проверка возвращает `inconclusive` (трактуется как "не детект").
- **Хидинг потока скрывает только текущий поток** и в целом является флагом
  для серьёзных EDR/anti-cheat.
- **`antidebug.crash()`** завершает процесс без раскрутки стека; попытки —
  fastfail → C API → `os.exit` → Lua-ошибка (громкий отказ).
- **LuaJIT-специфика:** `debug.getinfo` c `nparams`, `jit.util.funcinfo`,
  sethook-последовательность `'lclclc'` не являются стабильным ABI Lua и могут
  отличаться между сборками. Проверки спроектированы так, чтобы расхождение
  давало `inconclusive`, а не ложный детект, но гарантий нет.
- **Игровые/embedded-хосты:** если Lua собрана статически без экспорта
  `luaL_*`, см. секцию выше про `strict = false`.
- **Ложные срабатывания = краш.** Для production взвесьте
  `crash_on_detect = false` + сбор метрик причин детекта.

## Roadmap

См. [roadmap.md](roadmap.md).
