# Программный интерфейс

Сборщик — обычный Lua-модуль; CLI это тонкая обёртка над ним, а не второй код.
Так его и встраивают в чужой билд: `tools/luaprotect.lua` (в чекауте) или
`require("tools.luaprotect")` после `luarocks make`.

```lua
local protect = require("tools.luaprotect")

-- source -> артефакт; info -- что получилось
local artifact, info = protect.protect(source, {
    preset = "balanced",
    seed = 7,
    native_lib = "native/libox.so",
})

local file = assert(io.open("dist/app.lua", "wb"))
file:write(artifact)
file:close()

-- Артефакт обязан быть тем, что заказали: проверьте это в своём билде, как
-- это делают tests/*.lua, а не верьте строке summary.
assert(loadstring(artifact))
```

Полный пример — [`examples/protected-app/build.lua`](../examples/protected-app/build.lua):
он собирает четыре варианта одного исходника и печатает размер и время старта.

## `protect.protect(source, options)`

| | |
|---|---|
| `source` | строка с исходником (LuaJIT-синтаксис 5.1 + `goto`/битовые операторы) |
| `options` | таблица; ключи — длинные имена флагов CLI с `_` вместо `-` |
| возвращает | `artifact` (строка), `info` (таблица) |
| ошибки | `error(...)` со строкой; при вызове через CLI префикс с путём сборщика снимается |

Имя ключа в опциях — то же, что у флага: `--native-lib` → `native_lib`,
`--allow-fallback` → `allow_fallback`, `--no-rename-locals` →
`rename_locals = false`, `--junk` → `junk_count`. Неизвестный ключ — ошибка, а
не тихий no-op (`{ proto_chian = true }` раньше давал сборку, которая выглядела
настроенной и не была). Список допустимых ключей — `OPTION_KEYS` в
[`tools/luaprotect.lua`](../tools/luaprotect.lua).

`preset` задаёт стартовую точку, остальные ключи её перекрывают. `vm = "auto"`
(по умолчанию) — виртуализировать, а если VM не берёт исходник — **ошибка**;
`allow_fallback = true` разрешает откат к source-сборке, и тогда
`info.fallback` говорит, почему.

`vm = "selective"` и `vm = "except"` собирают артефакт из двух половин
(см. [`vm-select.md`](vm-select.md)); что унесено в VM, задаёт `vm_fns`
(список имён) или метки `-- luaprotect: vm` / `-- luaprotect: plain` в
исходнике. Границы, которые нельзя унести, — ошибка сборки, а не тихий пропуск.

## `info`

| Поле | Что значит |
|---|---|
| `mode` | `"vm"`, `"source"`, `"selective"` или `"except"` — что реально собрано |
| `selective` | у разрезанной сборки: `{ mode, count, functions, table, plain_bytes, vm_bytes }` — сколько функций унесено, какие, и размеры половин |
| `bytes`, `source_bytes` | размер артефакта и исходника |
| `seed` | фактическое зерно (при `seed = nil` — вытянутое) |
| `string_mode`, `cipher`, `literal_codes` | как закодированы строки и каким шифром |
| `strings` | сколько литералов зашифровано |
| `vm_strings` | `"vm"` или `"const"` (последнее — только отладка) |
| `fallback` | причина отката к source-сборке, если он был |
| `warnings` | таблица предупреждений сборки; печатаются CLI-суммарией |
| `bind_roots`, `bind_tolerate` | к каким глобалам привязан payload |
| `native` | `{ lib, embedded, guard, runtime, names, marks, junk, cff, license, expires, strings }` — что сделал нативный модуль |
| `native_key` | если ключ выводит модуль, а не сборка |
| `ai_mark`, `mark_tag`, `ai_marks`, `ai_decoys` | метка сборки и подпись (см. [`anti-ai.md`](anti-ai.md)) |
| `shape`, `cover` | что сделали `--stego` и `--cover` |
| `anti_emulator` | какие проверки эмулятора включены |

`info` — не контракт «навсегда»: поля добавляются, когда добавляется слой. В
своих проверках опирайтесь на `mode`, `bytes`, `warnings` и `fallback`.

## Остальное в модуле

| Функция | Для чего |
|---|---|
| `protect.cli(argv)` | тот же CLI, но из Lua: `protect.cli({ "in.lua", "-o", "out.lua" })` |
| `protect._VERSION` | версия сборщика; сверяется с rockspec в тестах |
| `protect.preset(name)` | развёрнутая таблица пресета `fast`/`balanced`/`max` |
| `protect.validate(source)` | проверка, что исходник компилируется хостовым LuaJIT |
| `protect.host_roots(source)` | глобалы, которые скрипт трогает (`--bind-auto`) |
| `protect.bind_expression(roots, tolerate)` | выражение привязки для `--bind-probe` |

## Ошибки и коды выхода

`protect.protect` бросает строку — ловите `pcall` и печатайте как есть. CLI
переводит это в код 1, а ошибки командной строки — в код 2 (см.
[`troubleshooting.md`](troubleshooting.md)). Ни один путь не завершает процесс
изнутри `protect.protect`: это делает только CLI.
