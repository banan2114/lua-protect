# lua-protect — сборка и проверки
# Все тесты кросс-платформенные (Windows не требуется).
# Боевая проверка Windows-специфичных путей — только в VM/на реальном хосте.

LUAJIT ?= luajit
LUACHECK ?= luacheck

.PHONY: test lint check

test: ## Прогнать smoke-тесты
	$(LUAJIT) tests/smoke.lua

lint: ## Статический анализ (требуется luacheck)
	$(LUACHECK) .

check: test lint ## test + lint
