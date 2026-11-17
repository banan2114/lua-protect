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
