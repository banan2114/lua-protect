# lua-protect — build and checks
# All tests are cross-platform (Windows is not required).
# Live testing of Windows-specific paths requires a Windows VM/host.

LUAJIT ?= luajit
LUACHECK ?= luacheck
CC ?= cc
# Module build expiration (unix time, 0 = never): make native EXPIRES=1893456000
EXPIRES ?= 0
# Optimization level for the module. -O3 is the default on purpose: it inflates
# .text by ~46% over -O2 and roughly doubles the branch count, which is the part
# a decompiler has to chew through (the code does the same work; measured, both
# levels pass the native suite). Override with make native OPT=...
OPT ?= -O3
NATIVE_DIR ?= native
# Test-only entry points (ox_test_*, ox_selftest_*, ox_lease_lapsed_plain) are
# compiled out of every shipped module: ox.c guards them with -DOX_TEST, which
# this default leaves undefined, so `make native` and `make native-named` both
# produce a module with no way to read its key or force a sensor verdict.
# Tests that need them compile their own module with -DOX_TEST (tests/native.lua,
# tests/secure_online.lua); `make native OX_TEST=1` is for poking at a dev
# module by hand, and the builder refuses a --native-cc that carries the flag.
OX_TEST ?= 0
ifeq ($(OX_TEST),1)
OX_TEST_FLAGS ?= -DOX_TEST
else
OX_TEST_FLAGS ?=
endif
# make cannot see a define inside a variable, so flipping OX_TEST=1 and running
# `make native` again used to leave the previous module in place. The value is
# written to a stamp the module depends on; a changed value rebuilds, the same
# value does not.

# What stays in the module besides code: GCC writes its version into .comment
# (survives -s), ld emits .note.gnu.build-id, and unwind tables expose function
# addresses and boundaries. All three are stripped here so disassembly starts
# with code rather than the compiler name.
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
# Hardening, on top of the stripping above. The compiler side is portable
# (`-fstack-protector-strong` canary, `-D_FORTIFY_SOURCE=2` where the libc
# implements it: glibc, Apple's); the linker side is not -- `-z relro,-z now`
# is an ELF request, ld64 has no -z at all, and MinGW links PE. The module
# parses attacker-supplied payloads, so the canary and the __*_chk calls are
# the cheap second line behind its own bounds checks. `-z noexecstack` is not
# listed because the stack has been non-executable by default for years
# (GNU_STACK is RW).
ifeq ($(UNAME_S),Darwin)
NATIVE_HARDEN ?= -fno-ident -fstack-protector-strong -D_FORTIFY_SOURCE=2
# clang on macOS links a proper dylib only with -dynamiclib; -shared there
# produces a file ffi.load refuses ("not a mach-o file"), and the extension is
# how half the docs above name the module anyway.
NATIVE_SHARED ?= -dynamiclib
NATIVE_LIB ?= $(NATIVE_DIR)/libox.dylib
else ifneq (,$(or $(findstring MINGW,$(UNAME_S)),$(findstring MSYS,$(UNAME_S))))
# PE: the stack protector only -- msvcrt has no _FORTIFY_SOURCE machinery and
# ld has no -z options (there is no PT_GNU_RELRO to ask for).
NATIVE_HARDEN ?= -fno-ident -fno-asynchronous-unwind-tables -fno-unwind-tables -Wl,--build-id=none -fstack-protector-strong
NATIVE_SHARED ?= -shared
NATIVE_LIB ?= $(NATIVE_DIR)/libox.so
else
NATIVE_HARDEN ?= -fno-ident -fno-asynchronous-unwind-tables -fno-unwind-tables -Wl,--build-id=none -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro -Wl,-z,now
NATIVE_SHARED ?= -shared
NATIVE_LIB ?= $(NATIVE_DIR)/libox.so
endif

.PHONY: test lint docs secrets check fuzz bench bench-store examples native native-force native-named native-lua native-lua-named native-secret native-test protect clean FORCE

test: ## Run smoke, VM (bind-strings), inline, unroll, mba, obfuscator, release-builder, decoy, signature, embed, pdb, and native tests
	$(LUAJIT) tests/smoke.lua
	$(LUAJIT) tests/luavm.lua
	$(LUAJIT) tests/bind_strings.lua
	$(LUAJIT) tests/stateful_decode.lua
	$(LUAJIT) tests/bind_digest.lua
	$(LUAJIT) tests/inline.lua
	$(LUAJIT) tests/unroll.lua
	$(LUAJIT) tests/mba.lua
	$(LUAJIT) tests/differential.lua
	$(LUAJIT) tests/differential.lua --unroll
	$(LUAJIT) tests/differential.lua --mba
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
	$(LUAJIT) tests/pdb.lua
	$(LUAJIT) tests/online.lua
	$(LUAJIT) tests/stages.lua
	$(LUAJIT) tests/luau.lua
	$(LUAJIT) tests/cfxlua.lua
	$(LUAJIT) tests/lua52.lua
	$(LUAJIT) tests/lua53.lua
	$(LUAJIT) tests/online-pure.lua
	$(LUAJIT) tests/secure_online.lua
	$(LUAJIT) tests/secure_mock.lua
	$(LUAJIT) tests/mockenv.lua
	$(LUAJIT) tests/lifter.lua
	$(LUAJIT) tests/corpus.lua
	$(LUAJIT) tests/dialect.lua
	$(LUAJIT) tests/hoststubs.lua
	$(LUAJIT) tests/gmod.lua

server-init: ## Create server-data/: keys and config.env for the activation server
	$(LUAJIT) tools/server.lua init

server-doctor: ## Verify activation server configuration and suggest fixes
	$(LUAJIT) tools/server.lua doctor

server-run: ## Run the activation server from server-data/config.env
	$(LUAJIT) tools/server.lua run

server-status: ## Query a live server: health and admin summary
	$(LUAJIT) tools/server.lua status

server-uninstall: ## Roll back server/setup.sh (add ARGS=--purge-data and/or --purge-caddy to widen it)
	sudo sh server/uninstall.sh $(ARGS)

protect: ## Protect a Lua script with activation, interactively (tools/protect.sh; SCRIPT=app.lua)
	sh tools/protect.sh $(SCRIPT)

clean: ## Remove generated build garbage (tools/clean.sh; server-data/ and tracked files are never touched)
	sh tools/clean.sh $(ARGS)

native-test: ## Run native module tests only
	$(LUAJIT) tests/native.lua

fuzz: ## Fuzz flag combinations and verify each build matches its options
	$(LUAJIT) tools/fuzz.lua $(SEEDS)

bench: ## Compare execution time of plain LuaJIT vs protected builds
	$(LUAJIT) tools/bench.lua $(BENCH_ARGS)

bench-store: ## Cost of one activation against a big store (legacy vs batched writes)
	python3 server/bench_store.py $(STORE_BENCH_ARGS)

perf: ## Gate: VM speed and artifact size against budgets (run in CI)
	$(LUAJIT) tools/perf.lua

examples: ## Rebuild and verify demo dist/ artifacts (same as CI)
	$(LUAJIT) examples/protected-app/build.lua
	$(LUAJIT) examples/protected-app/check.lua
	@git diff --quiet -- examples/protected-app/dist || { \
		echo "examples/protected-app/dist does not match a rebuild (same seeds, different bytes)"; \
		exit 1; }

docs: ## Verify relative links between documentation files
	python3 tools/check_docs.py

lint: ## Static analysis (requires luacheck)
	$(LUACHECK) --codes --no-color libs tools tests bin

secrets: ## Verify no secret keys are tracked in the repo
	python3 tools/check_secrets.py

check: test lint docs perf ## test + lint + doc links + perf budgets

native: $(NATIVE_LIB) ## Build the native module (secret embedded in .so/.dll)

# After building with --activate-url the module stays gated (OX_REQUIRE_ACTIVATION
# in native/ox_build.inc). Removing that header manually won't trigger a rebuild
# under make, leaving a gated module that breaks normal builds with "bad payload".
# This target forces a rebuild without regenerating the secret.
native-force: ## Force-rebuild the native module even if files look up to date
	@# -W marks ox.c as changed for this run instead of deleting the module:
	@# deleting needs rm (absent in a cmd window) and, unlike make -B, this
	@# leaves native/secret.key alone -- regenerating it would invalidate
	@# every artifact built before (see the comment on native-force above).
	$(MAKE) -W $(NATIVE_DIR)/ox.c native

$(NATIVE_DIR)/secret.key:
	$(LUAJIT) tools/native.lua gen $@

# Redrawn every time for the same reason the table is: ox_secret.h and
# ox_literals.inc are one pair, and a table drawn from secret.key beside a header
# drawn from some other key is the same mismatch seen from the other side. Both
# generators are deterministic in the key, so a rebuild moves nothing else.
$(NATIVE_DIR)/ox_secret.h: FORCE $(NATIVE_DIR)/secret.key
	$(LUAJIT) tools/native.lua header $(NATIVE_DIR)/secret.key $@

# ox_rt.inc only exists for --native-runtime builds (interpreter inside the
# module): if present, the module must rebuild when it changes.
# ox_build.inc turns the module into an activation gate (--activate-url); a stale
# one silently changes what the artifact requires, so it is a prerequisite too.
# ox_names.h (--native-names) is *not* removed here any more. The old recipe
# deleted it before compiling, so a build asked to rename its exports compiled
# without the header and shipped every real name anyway -- silently. The rule is
# now the other way round: a plain `make native` compiles without the macro, so a
# leftover header cannot rename anything, and the build that did write the header
# says so with -DOX_HAS_NAMES, which makes a missing header a compile error.
# --native-literals: the masked literal table is keyed by the secret and is read
# out of ox.c, so a table on disk is redrawn on every build that compiles ox.c --
# never trusted because it looks newer than secret.key. A table drawn for another
# secret (a key replaced after the build, a project key borrowed from the
# activation server, a --native-secrets run) is exactly as new as a correct one,
# and a module compiled against it loads, answers ox_abi and ox_guard, and then
# quietly reports the wrong hwid. mtime cannot tell the two apart; the key can.
# The header stays opt-in: with no ox_literals.inc on disk the rule does not
# exist, nothing is generated, and the module keeps its literals in .rodata.
ifneq ($(wildcard $(NATIVE_DIR)/ox_literals.inc),)
$(NATIVE_DIR)/ox_literals.inc: FORCE $(NATIVE_DIR)/ox.c $(NATIVE_DIR)/secret.key
	$(LUAJIT) tools/native.lua literals --out $(NATIVE_DIR)/ox_literals.inc --src $(NATIVE_DIR)/ox.c --key $(NATIVE_DIR)/secret.key
endif

# --native-vm: the oxvm programs (Phase B). Redrawn on every build that compiles
# ox.c, for the same reason the literal table is: the header is keyed by the
# secret, and a header drawn for another key decodes to noise -- the module
# loads, ox_abi and ox_guard answer, and every payload is refused as damaged.
# mtime cannot tell a correct header from a wrong one; the key can. Opt-in by
# presence, exactly like ox_literals.inc: with no ox_vm.inc on disk nothing is
# generated and the module keeps the C cores.
ifneq ($(wildcard $(NATIVE_DIR)/ox_vm.inc),)
$(NATIVE_DIR)/ox_vm.inc: FORCE $(NATIVE_DIR)/ox.c $(NATIVE_DIR)/secret.key
	$(LUAJIT) tools/native.lua vm --out $(NATIVE_DIR)/ox_vm.inc --key $(NATIVE_DIR)/secret.key
endif

$(NATIVE_DIR)/.ox_test_stamp: FORCE
	@printf '%s\n' "$(OX_TEST)" | cmp -s - $@ || printf '%s\n' "$(OX_TEST)" > $@

FORCE:

$(NATIVE_LIB): $(NATIVE_DIR)/ox.c $(NATIVE_DIR)/.ox_test_stamp $(NATIVE_DIR)/ox_secret.h $(wildcard $(NATIVE_DIR)/ox_rt.inc) $(wildcard $(NATIVE_DIR)/ox_build.inc) $(wildcard $(NATIVE_DIR)/ox_payload.inc) $(wildcard $(NATIVE_DIR)/ox_num.inc) $(wildcard $(NATIVE_DIR)/ox_literals.inc) $(wildcard $(NATIVE_DIR)/ox_vm.inc)
	@# a seal describes exactly one linked file: left behind, it would make the next
	@# plain build fail its own guard ("bad payload" with no visible reason)
	-$(OX_RM) $(NATIVE_DIR)/ox_text.h
	$(CC) $(OPT) -fPIC $(NATIVE_SHARED) -fvisibility=hidden -s $(NATIVE_HARDEN) $(OX_TEST_FLAGS) -DOX_BUILD_EXPIRES=$(EXPIRES) -o $@ $(NATIVE_DIR)/ox.c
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
native-named: $(wildcard $(NATIVE_DIR)/ox_literals.inc) $(wildcard $(NATIVE_DIR)/ox_vm.inc) ## Rebuild the module with the export name map from native/ox_names.h
	@test -f $(NATIVE_DIR)/ox_names.h || { \
		echo "native-named: $(NATIVE_DIR)/ox_names.h is missing -- it is drawn per build by --native-names"; \
		exit 1; }
	-$(OX_RM) $(NATIVE_DIR)/ox_text.h
	$(CC) $(OPT) -fPIC $(NATIVE_SHARED) -fvisibility=hidden -s $(NATIVE_HARDEN) $(OX_TEST_FLAGS) -DOX_HAS_NAMES -DOX_BUILD_EXPIRES=$(EXPIRES) -o $(NATIVE_LIB) $(NATIVE_DIR)/ox.c
	@command -v objcopy >/dev/null 2>&1 && objcopy --remove-section=.comment $(NATIVE_LIB) 2>/dev/null || true

native-secret: $(NATIVE_DIR)/secret.key ## Generate the native secret only

native-lua: $(NATIVE_DIR)/secret.key $(NATIVE_DIR)/ox_secret.h $(wildcard $(NATIVE_DIR)/ox_literals.inc) $(wildcard $(NATIVE_DIR)/ox_vm.inc) ## Build native/ox.so with luaopen_ox for Lua 5.2/5.3/5.4 (set LUA_INC)
	cc -O2 -fPIC -shared -I$(NATIVE_DIR) -I$(or $(LUA_INC),/usr/include/lua5.4) \
		$(NATIVE_DIR)/ox.c $(NATIVE_DIR)/ox_lua.c -o $(NATIVE_DIR)/ox.so

# The adapter compiled against a name map: the Lua fields become the same
# lp<hex> aliases the module's C symbols get, so `pairs()` on the table shows
# nothing a signature can match on. ox_abi and luaopen_ox keep their names (the
# handshake and the loader convention); see docs/native-module.md.
# The header must exist: `luajit tools/native.lua names native/ox_names.h`.
native-lua-named: $(NATIVE_DIR)/secret.key $(NATIVE_DIR)/ox_secret.h $(wildcard $(NATIVE_DIR)/ox_literals.inc) $(wildcard $(NATIVE_DIR)/ox_vm.inc) ## Adapter build with the export aliases from native/ox_names.h
	@test -f $(NATIVE_DIR)/ox_names.h || { \
		echo "native-lua-named: $(NATIVE_DIR)/ox_names.h is missing -- draw it with"; \
		echo "  luajit tools/native.lua names $(NATIVE_DIR)/ox_names.h"; \
		exit 1; }
	cc -O2 -fPIC -shared -I$(NATIVE_DIR) -I$(or $(LUA_INC),/usr/include/lua5.4) -DOX_HAS_NAMES \
		$(NATIVE_DIR)/ox.c $(NATIVE_DIR)/ox_lua.c -o $(NATIVE_DIR)/ox.so
