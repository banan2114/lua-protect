# lua-protect — сборка и проверки
# Все тесты кросс-платформенные (Windows не требуется).
# Боевая проверка Windows-специфичных путей — только в VM/на реальном хосте.

LUAJIT ?= luajit
LUACHECK ?= luacheck
CC ?= cc
# Срок жизни сборки модуля (unix time, 0 = бессрочно): make native EXPIRES=1893456000
EXPIRES ?= 0
# Optimization level for the module. -O3 is the default on purpose: it inflates
# .text by ~46% over -O2 and roughly doubles the branch count, which is the part
# a decompiler has to chew through (the code does the same work; measured, both
# levels pass the native suite). Override with make native OPT=...
OPT ?= -O3
NATIVE_DIR ?= native

# Что остаётся в модуле, кроме кода: GCC дописывает в .comment свою версию (это
# переживает -s: полоса остаётся секцией, а не отладочной информацией), ld --
# заметку .note.gnu.build-id, а таблицы раскрутки стека -- адреса и границы
# функций, из которых восстанавливается структура. Всё три убираются здесь,
# чтобы дизассемблер начинался с кода, а не с имени компилятора.
UNAME_S := $(shell uname -s 2>/dev/null)

# How to delete a file. On Windows without MSYS/MinGW there is no `rm`, and a
# recipe that starts with `rm -f ...` dies before the compiler is reached:
#
#   process_begin: CreateProcess(NULL, rm -f native/libox.so, ...) failed.
#   make (e=2): The system cannot find the file specified.
#
# `del` is a cmd builtin and exists everywhere. MSYS/MinGW do have `rm`, and
# `uname` is how they are told apart: there it answers MINGW*/MSYS*, which wins
# over the OS variable (MSYS2 sets OS=Windows_NT too).
#
# The name is not RM on purpose: GNU make predefines RM = rm -f, and `?=` here
# would silently keep that default. Tests override it with OX_RM.
ifneq (,$(or $(findstring MINGW,$(UNAME_S)),$(findstring MSYS,$(UNAME_S))))
OX_RM ?= rm -f
else ifeq ($(OS),Windows_NT)
OX_RM ?= del /q
else
OX_RM ?= rm -f
endif
ifeq ($(UNAME_S),Darwin)
NATIVE_HARDEN ?= -fno-ident
# clang on macOS links a proper dylib only with -dynamiclib; -shared there
# produces a file ffi.load refuses ("not a mach-o file"), and the extension is
# how half the docs above name the module anyway.
NATIVE_SHARED ?= -dynamiclib
NATIVE_LIB ?= $(NATIVE_DIR)/libox.dylib
else
NATIVE_HARDEN ?= -fno-ident -fno-asynchronous-unwind-tables -fno-unwind-tables -Wl,--build-id=none
NATIVE_SHARED ?= -shared
NATIVE_LIB ?= $(NATIVE_DIR)/libox.so
endif

.PHONY: test lint docs secrets check fuzz bench examples native native-force native-named native-secret native-test

test: ## Прогнать smoke-, VM-, обфускатор-, release-builder-, decoy-, сигнатурные, embed- и нативные тесты
	$(LUAJIT) tests/smoke.lua
	$(LUAJIT) tests/luavm.lua
	$(LUAJIT) tests/differential.lua
	$(LUAJIT) tests/luaobfuscator.lua
	$(LUAJIT) tests/vmselect.lua
	$(LUAJIT) tests/luaprotect.lua
	$(LUAJIT) tests/ai.lua
	$(LUAJIT) tests/signatures.lua
	$(LUAJIT) tests/libs.lua
	$(LUAJIT) tests/shape.lua
	$(LUAJIT) tests/embed.lua
	$(LUAJIT) tests/native.lua
	$(LUAJIT) tests/numeric.lua
	$(LUAJIT) tests/activation.lua
	$(LUAJIT) tests/reader.lua
	$(LUAJIT) tests/telemetry.lua
	$(LUAJIT) tests/server.lua
	$(LUAJIT) tests/online.lua
	$(LUAJIT) tests/stages.lua
	$(LUAJIT) tests/luau.lua
	$(LUAJIT) tests/cfxlua.lua

server-init: ## Создать server-data/: ключи и config.env сервера активации
	$(LUAJIT) tools/server.lua init

server-doctor: ## Проверить настройку сервера активации и назвать исправления
	$(LUAJIT) tools/server.lua doctor

server-run: ## Запустить сервер активации из server-data/config.env
	$(LUAJIT) tools/server.lua run

server-status: ## Спросить живой сервер: health и сводка админки
	$(LUAJIT) tools/server.lua status

native-test: ## Только тесты нативного модуля
	$(LUAJIT) tests/native.lua

fuzz: ## Перебрать комбинации флагов: каждая сборка обязана быть тем, что заказали
	$(LUAJIT) tools/fuzz.lua $(SEEDS)

bench: ## Сравнить plain LuaJIT и сборки по времени исполнения
	$(LUAJIT) tools/bench.lua $(BENCH_ARGS)

perf: ## Гейт: скорость VM и размер артефакта против бюджета (гоняется в CI)
	$(LUAJIT) tools/perf.lua

examples: ## Пересобрать dist/ демо и проверить его (то же, что делает CI)
	$(LUAJIT) examples/protected-app/build.lua
	$(LUAJIT) examples/protected-app/check.lua
	@git diff --quiet -- examples/protected-app/dist || { \
		echo "examples/protected-app/dist does not match a rebuild (same seeds, different bytes)"; \
		exit 1; }

docs: ## Проверить, что относительные ссылки между документами живые
	python3 tools/check_docs.py

lint: ## Статический анализ (требуется luacheck)
	$(LUACHECK) --codes --no-color libs tools tests bin

secrets: ## Проверить, что в дереве нет ключа, который не должен попасть в коммит
	python3 tools/check_secrets.py

check: test lint docs perf ## test + lint + ссылки в доках + бюджеты

native: $(NATIVE_LIB) ## Собрать нативный модуль (ключ внутри .so/.dll)

# После сборки с --activate-url модуль остаётся гейтованным (OX_REQUIRE_ACTIVATION
# в native/ox_build.inc). Если заголовок потом убрать руками, make этого не
# заметит -- файл исчез, а не изменился, -- и оставит гейтованный модуль, с
# которым каждая обычная сборка падает в "bad payload". Эта цель пересобирает
# модуль принудительно, не трогая секрет (make -B пересоздал бы и его).
native-force: ## Пересобрать модуль, даже если файлы выглядят свежими
	@# -W marks ox.c as changed for this run instead of deleting the module:
	@# deleting needs rm (absent in a cmd window) and, unlike make -B, this
	@# leaves native/secret.key alone -- regenerating it would invalidate
	@# every artifact built before (see the comment on native-force above).
	$(MAKE) -W $(NATIVE_DIR)/ox.c native

$(NATIVE_DIR)/secret.key:
	$(LUAJIT) tools/native.lua gen $@

$(NATIVE_DIR)/ox_secret.h: $(NATIVE_DIR)/secret.key
	$(LUAJIT) tools/native.lua header $< $@

# ox_rt.inc появляется только у сборок с --native-runtime (интерпретатор внутри
# модуля): если файл есть, модуль обязан пересобраться после его обновления.
# ox_build.inc turns the module into an activation gate (--activate-url); a stale
# one silently changes what the artifact requires, so it is a prerequisite too.
# ox_names.h (--native-names) is *not* removed here any more. The old recipe
# deleted it before compiling, so a build asked to rename its exports compiled
# without the header and shipped every real name anyway -- silently. The rule is
# now the other way round: a plain `make native` compiles without the macro, so a
# leftover header cannot rename anything, and the build that did write the header
# says so with -DOX_HAS_NAMES, which makes a missing header a compile error.
$(NATIVE_LIB): $(NATIVE_DIR)/ox.c $(NATIVE_DIR)/ox_secret.h $(wildcard $(NATIVE_DIR)/ox_rt.inc) $(wildcard $(NATIVE_DIR)/ox_build.inc) $(wildcard $(NATIVE_DIR)/ox_payload.inc) $(wildcard $(NATIVE_DIR)/ox_num.inc)
	@# a seal describes exactly one linked file: left behind, it would make the next
	@# plain build fail its own guard ("bad payload" with no visible reason)
	-$(OX_RM) $(NATIVE_DIR)/ox_text.h
	$(CC) $(OPT) -fPIC $(NATIVE_SHARED) -fvisibility=hidden -s $(NATIVE_HARDEN) -DOX_BUILD_EXPIRES=$(EXPIRES) -o $@ $(NATIVE_DIR)/ox.c
	@command -v objcopy >/dev/null 2>&1 && objcopy --remove-section=.comment $@ 2>/dev/null || true

# The build --native-names ends with: the header exists by then, the macro says
# so, and ox.c fails if the file is missing. Kept separate from `native` because
# a module built with the map exports lp<hex> and only the artifact built in the
# same run can call it -- `make native` has to keep producing the plain module
# every other artifact expects.
# ox_names.h is written by the builder before make runs, and make would treat a
# file it never builds as intermediate and delete it on the way out. It is not
# ours to remove: --native-names drew it for exactly this compile.
.SECONDARY: $(NATIVE_DIR)/ox_names.h
native-named: ## Пересобрать модуль с картой имён из native/ox_names.h (для --native-names)
	@test -f $(NATIVE_DIR)/ox_names.h || { \
		echo "native-named: $(NATIVE_DIR)/ox_names.h is missing -- it is drawn per build by --native-names"; \
		exit 1; }
	-$(OX_RM) $(NATIVE_DIR)/ox_text.h
	$(CC) $(OPT) -fPIC $(NATIVE_SHARED) -fvisibility=hidden -s $(NATIVE_HARDEN) -DOX_HAS_NAMES -DOX_BUILD_EXPIRES=$(EXPIRES) -o $(NATIVE_LIB) $(NATIVE_DIR)/ox.c
	@command -v objcopy >/dev/null 2>&1 && objcopy --remove-section=.comment $(NATIVE_LIB) 2>/dev/null || true

native-secret: $(NATIVE_DIR)/secret.key ## Только сгенерировать секрет
