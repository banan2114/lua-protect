# lua-protect — сборка и проверки
# Все тесты кросс-платформенные (Windows не требуется).
# Боевая проверка Windows-специфичных путей — только в VM/на реальном хосте.

LUAJIT ?= luajit
LUACHECK ?= luacheck

.PHONY: test lint check

test: ## Прогнать smoke-, VM-, обфускатор- и release-builder-тесты
	$(LUAJIT) tests/smoke.lua
	$(LUAJIT) tests/luavm.lua
	$(LUAJIT) tests/luaobfuscator.lua
	$(LUAJIT) tests/luaprotect.lua

lint: ## Статический анализ (требуется luacheck)
	$(LUACHECK) .

check: test lint ## test + lint
