# lua-protect — сборка и проверки
# Все тесты кросс-платформенные (Windows не требуется).
# Боевая проверка Windows-специфичных путей — только в VM/на реальном хосте.

LUAJIT ?= luajit
LUACHECK ?= luacheck
CC ?= cc
# Срок жизни сборки модуля (unix time, 0 = бессрочно): make native EXPIRES=1893456000
EXPIRES ?= 0
NATIVE_DIR ?= native

# Что остаётся в модуле, кроме кода: GCC дописывает в .comment свою версию (это
# переживает -s: полоса остаётся секцией, а не отладочной информацией), ld --
# заметку .note.gnu.build-id, а таблицы раскрутки стека -- адреса и границы
# функций, из которых восстанавливается структура. Всё три убираются здесь,
# чтобы дизассемблер начинался с кода, а не с имени компилятора.
UNAME_S := $(shell uname -s 2>/dev/null)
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

.PHONY: test lint docs check fuzz bench examples native native-force native-secret native-test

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

check: test lint docs perf ## test + lint + ссылки в доках + бюджеты

native: $(NATIVE_LIB) ## Собрать нативный модуль (ключ внутри .so/.dll)

# После сборки с --activate-url модуль остаётся гейтованным (OX_REQUIRE_ACTIVATION
# в native/ox_build.inc). Если заголовок потом убрать руками, make этого не
# заметит -- файл исчез, а не изменился, -- и оставит гейтованный модуль, с
# которым каждая обычная сборка падает в "bad payload". Эта цель пересобирает
# модуль принудительно, не трогая секрет (make -B пересоздал бы и его).
native-force: ## Пересобрать модуль, даже если файлы выглядят свежими
	rm -f $(NATIVE_LIB)
	$(MAKE) native

$(NATIVE_DIR)/secret.key:
	$(LUAJIT) tools/native.lua gen $@

$(NATIVE_DIR)/ox_secret.h: $(NATIVE_DIR)/secret.key
	$(LUAJIT) tools/native.lua header $< $@

# ox_rt.inc появляется только у сборок с --native-runtime (интерпретатор внутри
# модуля): если файл есть, модуль обязан пересобраться после его обновления.
# ox_build.inc turns the module into an activation gate (--activate-url); a stale
# one silently changes what the artifact requires, so it is a prerequisite too.
# ox_names.h (--native-names) is removed first and on purpose: a module built by
# `make native` is the plain one every artifact without --native-names expects.
# A leftover header here would rename every export of the module the next build
# gets, and every old artifact would die with "native module mismatch".
$(NATIVE_LIB): $(NATIVE_DIR)/ox.c $(NATIVE_DIR)/ox_secret.h $(wildcard $(NATIVE_DIR)/ox_rt.inc) $(wildcard $(NATIVE_DIR)/ox_build.inc) $(wildcard $(NATIVE_DIR)/ox_payload.inc) $(wildcard $(NATIVE_DIR)/ox_num.inc)
	rm -f $(NATIVE_DIR)/ox_names.h
	@# a seal describes exactly one linked file: left behind, it would make the next
	@# plain build fail its own guard ("bad payload" with no visible reason)
	rm -f $(NATIVE_DIR)/ox_text.h
	$(CC) -O2 -fPIC $(NATIVE_SHARED) -fvisibility=hidden -s $(NATIVE_HARDEN) -DOX_BUILD_EXPIRES=$(EXPIRES) -o $@ $(NATIVE_DIR)/ox.c
	@command -v objcopy >/dev/null 2>&1 && objcopy --remove-section=.comment $@ 2>/dev/null || true

native-secret: $(NATIVE_DIR)/secret.key ## Только сгенерировать секрет
