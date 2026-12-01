# lua-protect — сборка и проверки
# Все тесты кросс-платформенные (Windows не требуется).
# Боевая проверка Windows-специфичных путей — только в VM/на реальном хосте.

LUAJIT ?= luajit
LUACHECK ?= luacheck
CC ?= cc
# Срок жизни сборки модуля (unix time, 0 = бессрочно): make native EXPIRES=1893456000
EXPIRES ?= 0
NATIVE_DIR ?= native
NATIVE_LIB ?= $(NATIVE_DIR)/libox.so

.PHONY: test lint check fuzz native native-force native-secret native-test

test: ## Прогнать smoke-, VM-, обфускатор-, release-builder-, decoy-, сигнатурные, embed- и нативные тесты
	$(LUAJIT) tests/smoke.lua
	$(LUAJIT) tests/luavm.lua
	$(LUAJIT) tests/luaobfuscator.lua
	$(LUAJIT) tests/luaprotect.lua
	$(LUAJIT) tests/ai.lua
	$(LUAJIT) tests/signatures.lua
	$(LUAJIT) tests/libs.lua
	$(LUAJIT) tests/shape.lua
	$(LUAJIT) tests/embed.lua
	$(LUAJIT) tests/native.lua
	$(LUAJIT) tests/activation.lua
	$(LUAJIT) tests/reader.lua

native-test: ## Только тесты нативного модуля
	$(LUAJIT) tests/native.lua

fuzz: ## Перебрать комбинации флагов: каждая сборка обязана быть тем, что заказали
	$(LUAJIT) tools/fuzz.lua $(SEEDS)

lint: ## Статический анализ (требуется luacheck)
	$(LUACHECK) .

check: test lint ## test + lint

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
$(NATIVE_LIB): $(NATIVE_DIR)/ox.c $(NATIVE_DIR)/ox_secret.h $(wildcard $(NATIVE_DIR)/ox_rt.inc) $(wildcard $(NATIVE_DIR)/ox_build.inc) $(wildcard $(NATIVE_DIR)/ox_payload.inc)
	$(CC) -O2 -fPIC -shared -DOX_BUILD_EXPIRES=$(EXPIRES) -o $@ $(NATIVE_DIR)/ox.c

native-secret: $(NATIVE_DIR)/secret.key ## Только сгенерировать секрет
