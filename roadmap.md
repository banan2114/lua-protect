# Global
- ~~Add safe libraries load (LoadLibraryA)~~ — сделано: `libs/lua.lua` резолвит
  символы через `ffi.load` + `safe_get` с канарейской проверкой static-сборок
- ~~CI: smoke-тесты на Linux + Windows (VM)~~ — сделано: `.github/workflows/ci.yml`
  (matrix `ubuntu-latest` + `windows-latest`, smoke под LuaJIT). ⚠️ Windows-нога
  не проверена в песочнице разработки (Chocolatey-пакет `luajit` может переехать)
- Покрыть Windows-специфичные пути (PEB, GetThreadContext) unit-тестами в VM

# Antidebug
- ~~Add VEH check (Create VEH, int3, check if been called)~~ — сделано (2026-11):
  `antidebug.veh_trap()` — vectored handler `First=1` на код исключения `0xE0000001`
  + `RaiseException` (не int3: штатно пробрасываемый исключением first-chance не
  ломается, а «тихий» отладчик детектится). ЭКСПЕРИМЕНТ: `veh_check = false` по
  умолчанию, на реальном Windows не проверялось.
- ~~KUSER_SHARED_DATA~~ — сделано: `check_kuser_shared_data()` (NtGlobalFlag через shared page)
- ~~SystemKernelDebuggerInformation~~ — сделано: `check_kernel_debugger()` (NtQuerySystemInformation, class 35)
- ~~VirtualQuery~~ — сделано: `antidebug.scan_rwx_memory()` (обход адресного пространства,
  приватные committed RWX/RWC; на `LUAJIT_SECURITY_MCODE=0` отключать через `rwx_check = false`)
- ~~Self-integrity~~ — сделано для байткода собственных модулей: `libs/integrity.lua`
  (нормализованные string.dump; волатильный бит PROTO_CLCOUNT маскируется). Хэш
  `.text` нативных библиотек — по-прежнему открыто (нужна целевая таблица хэшей)
- ~~SuspendThread / GetThreadContext (все потоки)~~ — сделано:
  `antidebug.check_thread_contexts()` (Toolhelp-снапшот, suspend → DR → resume;
  текущий поток не трогаем)

# Lua
- Improve hook detection (follow addresses)

# VM virtualizer (experimental, separate from protection runtime)
- ~~Source-to-custom-bytecode VM~~ — сделано: `tools/luavm.lua` +
  `tools/luavm/compiler.lua`; standalone Lua 5.1-compatible runner.
- ~~Tables and indexed assignment~~ — конструкторы, чтение/запись `t[k]` и `t.x`.
- ~~Functions/closures~~ — named/anonymous functions, recursion, shared upvalues,
  method declarations/calls.
- ~~Control flow~~ — numeric/generic `for`, `repeat/until`, existing if/while/do/break.
- ~~Varargs and multiple returns~~ — including nil slots and tail-expression expansion.
- ~~Differential tests~~ — curated LuaJIT-vs-VM corpus in `tests/luavm.lua`.
- ~~VM hardening/encoding~~ — randomized numeric opcode mapping, packed byte stream,
  lazy string-constant decoding, source-line mapping, decode cache and optional
  instruction budget.
- ~~Runtime edge handling~~ — `load`/`loadstring`/`loadfile` dynamically compile
  back into the VM; VM-aware `getfenv`/`setfenv`, selected debug inspection APIs,
  coroutine frame stacks; ordinary FFI CData pass-through smoke coverage.
- Expand differential/fuzz corpus and debug-hook mapping for Lua 5.1 edge semantics;
  remaining limitations are listed in `tools/luavm/README.md`.

# Lua source obfuscator
- ~~Lexical transformation~~ — `tools/luaobfuscator.lua` strips comments,
  encrypts quoted/long strings with ChaCha20 plus runtime decode, renames resolved
  locals/parameters, injects bounded input-dependent junk, and can delegate to the
  shuffled custom VM with `--flow`.
- VM static bytecode now seed-shuffles basic-block layout and remaps branches; this
  is not general source-level control-flow flattening. Dynamic VM chunks still keep
  compiler block order. Broader source-level flattening remains open, and `--flow`
  is constrained to the documented VM subset. Globals and reflection-dependent
  identifiers remain unchanged.
