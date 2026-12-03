# lua-protect

[![CI](https://github.com/banan2114/lua-protect/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/banan2114/lua-protect/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/banan2114/lua-protect)](https://github.com/banan2114/lua-protect/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![LuaJIT 2.1+](https://img.shields.io/badge/LuaJIT-2.1%2B-black.svg)](https://luajit.org)

Lua/LuaJIT code protection: a builder that compiles a script into a custom
bytecode VM, a native key and licence module, and Windows x64 anti-debug checks.

Текущая версия — в бейдже релиза выше (и в `luaprotect --version`), лицензия MIT,
история изменений — [`CHANGELOG.md`](CHANGELOG.md).

Защита Lua-кода и рантайма от чтения и правки.

Две независимые части:

- **`libs/*`** — анти-отладка и анти-хук для хоста на Windows x64: трассеры,
  аппаратные точки останова, подмена функций в таблицах модулей, правка
  прологов нативных функций хоста.
- **`tools/luaprotect.lua`** — сборщик защищённого артефакта. Компилирует
  скрипт в собственный байткод, прячет интерпретатор внутрь payload, может
  вывести ключ из нативного модуля. Работает на любой ОС, на выходе обычный
  Lua-файл: `loadfile`, `require`, `dofile` и аргументы командной строки не
  меняются.

## Требования

- LuaJIT 2.1+ — нужны `ffi` и `jit.util`. С PUC Lua инструменты не работают.
- Windows x64 — только для `libs.*`. На других системах они загружаются, но
  каждая проверка отвечает `unsupported platform`.
- `cc` или MSVC — если собираете нативный модуль `native/ox.c`. Сам модуль —
  Linux и Windows: он держит ключ вне дампа через `prctl`, а на arm64 macOS
  `syscall()` недоступен, поэтому macOS-порт — отдельная работа, а не флаг.

## Установка

Чекаут — самодостаточный вариант: инструменты лежат в `tools/`, ничего ставить
не нужно, кроме LuaJIT.

```sh
git clone https://github.com/banan2114/lua-protect
cd lua-protect
make test
```

Как rock — если нужен `luaprotect` в PATH и импорт из других проектов:

```sh
luarocks make lua-protect-0.3.0-1.rockspec
luaprotect game/script.lua -o dist/script.lua --preset max
```

Нативный модуль в rock не входит: его секрет принадлежит вашему проекту, а не
дистрибутиву. Он собирается на месте — `make native` на POSIX,
`native\build-windows.bat` на Windows, исходник `native/ox.c` едет в rock как
справочный материал.

## Быстрый старт

Минимум — собрать артефакт из демо и запустить его (около секунды; файл демо
2.3 КБ, на выходе 56 КБ байткода VM — в исходнике этого кода уже нет):

```sh
luajit tools/luaprotect.lua examples/protected-app/app.lua -o /tmp/app.lua --preset balanced
luajit /tmp/app.lua ALPHA-2026
```

```sh
# защита самого кода (после luarocks — просто `luaprotect` без `luajit tools/`)
luajit tools/luaprotect.lua game/script.lua -o dist/script.lua --preset max
luajit dist/script.lua

# плюс нативный держатель ключа: ключа в артефакте нет вообще
make native-secret && make native
luajit tools/luaprotect.lua game/script.lua -o dist/script.lua --preset max \
    --native-lib native/libox.so

# анти-дебаг в C: трассер, DR-регистры, инлайн-хуки, HMAC по коду модуля
luajit tools/luaprotect.lua game/script.lua -o dist/script.lua --preset max \
    --native-lib native/libox.so --native-guard
```

Поток без временных файлов и справка по группам:

```sh
luajit tools/luaprotect.lua - --preset balanced < game/script.lua > dist/script.lua
luajit tools/luaprotect.lua --help          # группа, нужная первой сборке, и индекс
luajit tools/luaprotect.lua --help native   # одна группа
luajit tools/luaprotect.lua --help all      # все 87 флагов
```

Коды выхода: 0 — собрано, 1 — сборка не состоялась, 2 — неверная командная
строка. Ошибки печатаются с префиксом `luaprotect:` и называют ваш файл, а не
строку сборщика.

## Пресеты

| | VM | Строки | Junk | Для чего |
|---|---|---|---|---|
| `fast` | нет | cache | 0 | код в горячем цикле; переименование и шифрование строк |
| `balanced` | auto | lazy | 8 | по умолчанию |
| `max` | auto | inline | 24 | код грузится один раз, или его правда надо прятать |

`--vm auto` виртуализует то, что поддерживает VM. Метки `::name::` и `goto`
поддерживаются (с проверкой «не входим в область local»). Если во входе есть
неподдерживаемый синтаксис, сборка падает, а не уходит молча в source-режим;
принять откат можно флагом `--allow-fallback`.

Размеры на `libs/lua.lua` (21 КБ): `fast` — 29 КБ, `balanced` — 105 КБ,
`max` — 112 КБ. Пустая программа в `max` — 61 КБ, большая часть это
упакованный интерпретатор.

Что даёт `max`:

- инструкции VM перемешаны внутри прототипа, переходы идут по таблице
  `next`, номер опкода сдвинут на каждый прототип;
- интерпретатор и payload лежат в файле двумя непрозрачными литералами
  (base32, LZSS, шифр). Ключ payload выводится из дайджеста рантайма, поэтому
  правка одного блоба ломает второй;
- строковые литералы собраны в маскированный пул и декодируются по
  требованию, инструкции тоже: окно на 64 штуки на прототип;
- анти-дебаг в Lua (хук `debug.sethook`, обёртки над `loadstring`/`pcall`) и,
  если подключён модуль, в C.

## Флаги, которые чаще всего нужны

- `--bind-auto` — payload не открывается вне нужного хоста: в ключ идёт,
  сколько из используемых скриптом глобалов (`render`, `memory`, …) реально
  есть. Имена API указывать не нужно. Свой список — `--bind-roots`, допуск —
  `--bind-tolerate`.
- `--bind-probe "engine.get_version()" --bind-expect "1.2.3"` — строгая
  привязка к известному значению.
- `--anti-emulator` — сборка не идёт в Lua 5.3/5.4, Python-портах и песочницах.
  Хост перед выкаткой проверяется `luajit tools/hostcheck.lua`.
- `--native-lib PATH` — ключ выводится внутри `.so`/`.dll`, в артефакте
  остаются только соль и имя модуля. `--native-embed` пакует модуль в один
  файл, `--native-loader` переносит в модуль ещё и декодер блоба.
- `--native-guard` — трассер, DR-регистры, инлайн-хуки и HMAC по исполняемому
  сегменту модуля; провал портит ключ, а не бросает ошибку.
- `--native-sealed` — дайджест кода модуля вшивается на сборке: ловится и патч,
  лежавший в файле до запуска. Нужен `--native-cc` с командой компилятора, а не
  `make native`.
- `--license @token.hex`, `--activate-url URL` — подписанный токен со сроком и
  HWID, либо лиз с вашего сервера.
- `--cover off|light|full` — перед загрузчиком печатается обычный клиентский
  модуль (настройки и несколько функций), а литералы подаются как упакованные
  ассеты. Локальные имена, нарисовано на сборку, ничего не скрывает — только
  убирает первое впечатление «это блоб». +1 КБ (`light`) или +1.6 КБ (`full`),
  +8 µs на разбор; в VM-сборках включено по умолчанию.
- `--stego shape` — артефакт напечатан как обычный Lua, а не блобом одной
  строкой.
- `--seed N` — воспроизводимая сборка. Секретом не является.

Подробности по каждому слою — в [`docs/`](docs/), замеры и найденные дыры — в
[`docs/audit.md`](docs/audit.md).

## Хост: `libs.protect`

```lua
local protect = require("libs.protect")

protect.configure({
    crash_on_detect = true,
    verbose         = false,
})

if protect.run() then
    -- payload
end
```

Проверки на старте: PEB (`BeingDebugged`, `NtGlobalFlag`), `NtQueryInformationProcess`,
KUSER_SHARED_DATA, аппаратные точки останова в текущем потоке и в остальных
своих потоках (`SuspendThread` + `GetThreadContext`), приватные RWX-регионы,
окна и процессы из блэклиста, первые байты нативных функций хоста (INT3,
`mov r64, imm64`, переходы в анонимную память), байткод собственных модулей.
Подробнее — `libs/protect.lua` и
[`docs/checklist-review.md`](docs/checklist-review.md).

Для периодической проверки — `protect.loop()`; интервал соблюдает вызывающий
код, пример в `dummy.lua`. Реакция в цикле наступает после
`watchdog_confirm_hits` (по умолчанию 2) последовательных детектов одного шага,
одиночный детект только логируется.

Основные ключи конфигурации: `crash_on_detect`, `verbose`, `logger`,
`watchdog_confirm_hits`, `integrity_check`, `rwx_check`, `veh_check`,
`on_check_error`. Неизвестный ключ — `error`, конфигурация при этом не меняется.

## Тесты

```sh
make test    # 409 проверок в 13 наборах, около 120 секунд
make fuzz    # 36 сборок по матрице флагов, около 16 секунд
make bench   # plain LuaJIT против fast/balanced/max, по времени исполнения
make perf    # бюджет: скорость VM и размер артефакта (гоняется в CI)
make examples # пересобрать dist/ демо и проверить: сборка обязана быть побайтно той же
make lint    # luacheck
```

`make perf` — единственная проверка, которая сравнивает не с ожидаемым
поведением, а с числом: VM против интерпретатора на том же цикле в том же
процессе (отношение, поэтому медленный раннер двигает обе стороны) и размер
артефакта для 120 операторов. Без неё замедление диспетчера вдвое проходит все
409 проверок зелёными.

На Linux проходят все наборы: платформенные ветки загейчены по `ffi.os`.
GitHub Actions гоняет наборы на LuaJIT 2.1 под Linux (там же `make fuzz`,
`make perf`, `make lint`, сборка и запуск rock), под macOS (переносимые наборы и примеры) и
под Windows — тесты хоста, сборщик и сборку модуля через MSVC: то, что видно
только на Windows (проверки анти-отладки, DLL), проверяется там, а не по
README. Примеры — часть CI: `examples/protected-app/check.lua` пересобирает
`dist/` из фиксированных сидов, и если байты разошлись с закоммиченными, сборка
краснеет. Тег `v*` собирает архив и заметки к релизу из CHANGELOG.

`make fuzz` проверяет не слои, а комбинации флагов: сборка обязана дать тот
режим, который заказали, артефакт — напечатать то же, что исходник, а флаг без
своего обязательного соседа — отказать, а не тихо ничего не делать.

## Что это даёт и чего не даёт

- VM исполняет 10–20 млн инструкций/с; цифра зависит от набора инструкций, а не
  от «скорости VM». Замер: цикл `s = s + i % 7` на 200 000 итераций — 26
  инструкций на итерацию, 5.2 млн инструкций за 268 мс (считано бисекцией
  `--max-steps`). Это в сотни раз медленнее LuaJIT на горячем коде: `max` и
  `balanced` годятся для инициализации и обработчиков событий, но не для
  циклов, которые крутятся каждый кадр.
- Обычная рекурсия упирается в предел VM — **1000 вызовов** (хост-то держит
  20 000+): каждый VM-вызов занимает несколько кадров стека хоста. Артефакт
  говорит об этом сам: `VM call depth exhausted: 1000 nested calls`, а не
  хостовым `stack overflow`. Хвостовая рекурсия (`return f(...)`) предела не
  имеет: кадр переиспользуется.
- Обфускация покупает время. Демо-приложение на 2.3 КБ человек восстановил в
  работающий Lua за минуты: строки через `string.char`, структуру по байткоду
  VM. На большом скрипте это дольше, но код исполняется на машине читателя.
- Анти-эмулятор — не секрет. Любой настоящий LuaJIT проходит все 11 проверок;
  он убивает прогон файла в чужом Lua или песочнице.
- Привязка к хосту отсекает чтение файла вне игры и не мешает тому, кто решил
  запустить. Пустые таблицы подделывают форму окружения, короткое значение
  пробы перебирается.
- Нативный модуль убирает ключ из файла, но не с машины: кто может загрузить
  `.so`, тот может вызвать `ox_open` сам. Нужен бинарник и отладчик вместо
  `string.char` и получаса.
- Ложное срабатывание `libs.*` — это краш процесса. Для продакшена стоит
  `crash_on_detect = false` и сбор причин детекта.
- Секреты, которые нельзя показывать клиенту, держите на сервере.

Почему границы именно такие и что проверено замером — в
[`docs/audit.md`](docs/audit.md) и [`native/README.md`](native/README.md).

## Документация

- [`docs/audit.md`](docs/audit.md) — аудит: замеры, найденные дефекты, тупики.
- [`docs/native-module.md`](docs/native-module.md) — что даёт нативный модуль.
- [`docs/cover.md`](docs/cover.md) — накрытие артефакта обычным кодом.
- [`docs/activation.md`](docs/activation.md) — протокол активации.
- [`docs/api.md`](docs/api.md) — программный интерфейс сборщика и поля `info`.
- [`docs/troubleshooting.md`](docs/troubleshooting.md) — что делать с каждым
  сообщением об ошибке, включая `bad payload`.
- [`docs/host-binding.md`](docs/host-binding.md) — привязка к хосту.
- [`docs/attribution.md`](docs/attribution.md) — подписанная метка сборки: чей
  это файл, если он утёк.
- [`docs/advice-review-2026-12-02.md`](docs/advice-review-2026-12-02.md) — разбор
  внешних советов «по v4»: что применимо, что уже сделано, что делать не нужно.
- [`docs/sensors.md`](docs/sensors.md) — сенсоры, которые меняют ключи, а не
  отказывают (почему это не «ещё один флаг»).
- [`docs/anti-reader.md`](docs/anti-reader.md), [`docs/anti-ai.md`](docs/anti-ai.md),
  [`docs/shape.md`](docs/shape.md), [`docs/signatures.md`](docs/signatures.md) —
  детект читателя, слой против автоматического разбора, форма файла, статические
  сигнатуры.
- [`tools/luavm/README.md`](tools/luavm/README.md) — поддерживаемое VM подмножество
  Lua 5.1.
- [`examples/protected-app/`](examples/protected-app/README.md) — готовый набор:
  четыре сборки и `check.lua`.
- [`CHANGELOG.md`](CHANGELOG.md) — что менялось между версиями.
- [`roadmap.md`](roadmap.md) — что дальше.
- [`docs/audit-2026-12-02.md`](docs/audit-2026-12-02.md) — аудит 0.2.0: что
  держится, что нет, и план на 0.3.
- [`docs/audit-2026-12-03.md`](docs/audit-2026-12-03.md) — третий проход: три
  бага (окружение `load`, битовые операторы, литералы от 8192 Б), ускорение
  диспетчера и оставшиеся пределы.
- [`SECURITY.md`](SECURITY.md) — что считается уязвимостью и как сообщить о ней.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — как гонять тесты и что приветствуется.
- [`LICENSE`](LICENSE) — MIT.
