# lua-protect

[![CI](https://github.com/banan2114/lua-protect/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/banan2114/lua-protect/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/banan2114/lua-protect)](https://github.com/banan2114/lua-protect/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![LuaJIT 2.1+](https://img.shields.io/badge/LuaJIT-2.1%2B-black.svg)](https://luajit.org)

Защита Lua-кода: сборщик компилирует скрипт в собственный байткод (VM),
прячет интерпретатор внутрь payload, ключ может жить в нативном модуле.
Плюс `libs/*` — анти-отладка для Windows x64 хоста. На выходе обычный
Lua-файл; `loadfile`/`require`/`dofile` и аргументы не меняются.
История изменений — [`CHANGELOG.md`](CHANGELOG.md).

## Требования

- LuaJIT 2.1+ (нужны `ffi`, `jit.util`) — для инструментов. Артефакт —
  обычный Lua 5.1, проверен на LuaJIT 2.1 в CI (три ОС). Исходник на
  Luau собирается с `--dialect luau` (типы стираются, интерполяция и
  составные присваивания понижаются в VM); артефакт при этом — тот же
  чистый Lua без ffi/`loadstring` и запускается на Luau-хосте.
  Исходник для FXServer собирается с `--dialect cfxlua`: синтаксис
  Lua 5.4 (битовые операторы, `//`, `<const>`, хэш-строки `` `name` ``
  → joaat при сборке) понижается в VM, артефакт запускается на
  CfxLua-хосте.
- Windows x64 — только для `libs.*`; на других ОС проверки отвечают
  `unsupported platform`.
`cc` или MSVC — для нативного модуля `native/ox.c` (Linux, macOS, Windows).

## Установка

Из чекаута ничего не нужно, кроме LuaJIT:

```sh
git clone https://github.com/banan2114/lua-protect && cd lua-protect
make test
```

Или rock (команда `luaprotect` в PATH, импорт из других проектов):

```sh
luarocks make lua-protect-0.3.0-1.rockspec
```

Нативный модуль в rock не входит — его секрет принадлежит проекту:
`make native` на POSIX, `native\build-windows.bat` на Windows.

## Быстрый старт

```sh
luajit tools/luaprotect.lua examples/protected-app/app.lua -o /tmp/app.lua --preset balanced
luajit /tmp/app.lua ALPHA-2026

luajit tools/luaprotect.lua game/script.lua -o dist/script.lua --preset max
# с нативным ключом (ключа в артефакте нет вообще):
make native-secret && make native
luajit tools/luaprotect.lua game/script.lua -o dist/script.lua --preset max \
    --native-lib native/libox.so --native-guard
```

Справка по группам флагов: `--help`, `--help native`, `--help all`
(все 107 флагов). Коды выхода CLI: 0 — собрано, 1 — сборка не состоялась,
2 — неверная командная строка.

## Пресеты

| | VM | Строки | Junk | Для чего |
|---|---|---|---|---|
| `fast` | нет | cache | 0 | горячий код; переименование и шифрование строк |
| `balanced` | auto | lazy | 8 | по умолчанию |
| `max` | auto | inline | 24 | код грузится один раз или его правда надо прятать |

`--vm auto` виртуализует то, что VM поддерживает (включая `goto`).
Неподдерживаемый синтаксис — ошибка сборки, а не тихий откат;
откат разрешает `--allow-fallback`.

### Часть кода — в VM, часть — на хосте

```lua
-- luaprotect: vm
local function license_ok(key) return LICENSE[key] ~= nil end  -- уйдёт в VM
local function hot(n) local s = 0 for i = 1, n do s = s + i end return s end  -- останется Lua
```

```sh
luajit tools/luaprotect.lua game.lua -o dist/game.lua --vm selective   # только помеченные в VM
luajit tools/luaprotect.lua game.lua -o dist/game.lua --vm except      # наоборот
luajit tools/luaprotect.lua game.lua -o dist/game.lua --vm selective --vm-fns license_ok,checksum
```

Виртуализованная функция не видит локалов чанка (неменяющиеся передаются
мостиком, переприсваиваемые — отказ с именем переменной). Артефакт не
меньше полной VM-сборки; выигрыш — в скорости хост-половины (замер:
0.096 с против 15.1 с на 200k вызовов). Правила границы и неподдерживаемые
флаги — [`docs/vm-select.md`](docs/vm-select.md).

`max` добавляет к balanced: перемешивание инструкций и таблицы переходов,
два непрозрачных литерала (интерпретатор + payload, ключ второго — из
дайджеста первого), пул строк и окно инструкций по требованию,
анти-дебаг в Lua. Размеры на `libs/lua.lua` (21 КБ): fast ≈ 29 КБ,
balanced ≈ 105 КБ, max ≈ 112 КБ.

## Флаги, которые чаще всего нужны

- `--bind-auto` / `--bind-probe EXPR --bind-expect V` — payload не
  открывается вне ожидаемого хоста.
- `--anti-emulator` — проверки против чужих Lua и песочниц; проверка
  хоста перед выкаткой — `luajit tools/hostcheck.lua`.
- `--native-lib PATH` — ключ внутри `.so`/`.dll`; `--native-embed` пакует
  модуль в один файл, `--native-guard` добавляет трассер/DR-регистры/хуки/
  HMAC по коду модуля, `--native-sealed` вшивает дайджест кода модуля.
- `--license @token.hex`, `--activate-url URL` — токен или лиз с сервера;
  `--activate-sign-key` подписывает лиз ключом издателя (Ed25519).
- `--cover off|light|full` — перед загрузчиком обычный клиентский модуль
  вместо «блоба» (+1–1.6 КБ; в VM-сборках включён по умолчанию).
- `--stego shape` — артефакт напечатан как обычный Lua.
- `--ai-decoys N` — фейковые манифесты сборки и метки в артефакте
  ([`docs/anti-ai.md`](docs/anti-ai.md)).
- `--seed N` — воспроизводимая сборка (тот же вход+seed = те же байты).

Остальное — `--help <группа>` и [`docs/api.md`](docs/api.md).

## Хост: `libs.protect`

```lua
local protect = require("libs.protect")
protect.configure({ crash_on_detect = true, verbose = false })
if protect.run() then -- payload end
```

Проверки: PEB, трассеры, аппаратные брейкпоинты, RWX-регионы, прологи
нативных функций, целостность байткода. Периодическая проверка —
`protect.loop()` (пример — `dummy.lua`). Детали — `libs/protect.lua`.

## Тесты

```sh
make test     # все наборы (~2 мин)
make fuzz     # комбинации флагов: режим и поведение как заказано
make perf     # бюджет скорости VM и размера (гоняется в CI)
make examples # пересборка dist/ демо должна совпасть побайтно
make lint     # luacheck
```

CI гоняет наборы на Linux, macOS и Windows (LuaJIT 2.1). Тег `v*`
собирает релизный архив и заметки из CHANGELOG.

## Чего это не даёт

- VM в сотни раз медленнее LuaJIT на горячем коде: balanced/max — для
  инициализации и обработчиков, не для кадровых циклов. Рекурсия —
  максимум 1000 вызовов (хвостовая не ограничена).
- Ключ нативного модуля можно вызвать тому, кто загрузил модуль:
  защита от чтения файла, а не от запущенного процесса.
- Анти-эмулятор и привязка к хосту отсекают чужой рантайм, но не того,
  кто решил запустить файл как есть.
- Ложный детект в `libs.*` — краш процесса; в проде `crash_on_detect =
  false` и сбор причин.
- Секреты, которые нельзя показывать клиенту, держите на сервере.

Обоснование границ и замеры — [`docs/audit.md`](docs/audit.md).

## Документация

- [`docs/kak-zapustit.md`](docs/kak-zapustit.md) — пошагово с нуля: сервер, сборка, активация.
- [`docs/api.md`](docs/api.md) — интерфейс сборщика и поля `info`.
- [`docs/native-module.md`](docs/native-module.md), [`native/README.md`](native/README.md) — нативный модуль.
- [`docs/activation.md`](docs/activation.md) — протокол активации и лизы.
- [`docs/server.md`](docs/server.md) — сервер активации за пять минут: `server.lua init` → `doctor` → `run`.
- [`docs/host-binding.md`](docs/host-binding.md) — привязка к хосту.
- [`docs/vm-select.md`](docs/vm-select.md) — selective/except: граница, цена, замеры.
- [`docs/anti-reader.md`](docs/anti-reader.md), [`docs/anti-ai.md`](docs/anti-ai.md),
  [`docs/attribution.md`](docs/attribution.md) — детект читателя, слой против
  автоматического разбора, подписанная метка сборки.
- [`docs/shape.md`](docs/shape.md), [`docs/signatures.md`](docs/signatures.md),
  [`docs/cover.md`](docs/cover.md) — форма файла, статические сигнатуры, накрытие.
- [`docs/troubleshooting.md`](docs/troubleshooting.md) — разбор сообщений об ошибках.
- [`docs/sensors.md`](docs/sensors.md) — сенсоры, меняющие ключи.
- [`tools/luavm/README.md`](tools/luavm/README.md) — поддерживаемое подмножество Lua 5.1.
- [`examples/protected-app/`](examples/protected-app/README.md) — демо: четыре сборки и `check.lua`.
- [`docs/audit.md`](docs/audit.md) — замеры, дефекты, тупики (внутренняя история решений).
- [`roadmap.md`](roadmap.md) — что осталось сделать.
- [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`LICENSE`](LICENSE).

Ссылки между документами проверяет `make docs`.
