@echo off
rem Build the native key holder on Windows (x64 Native Tools Command Prompt).
rem Run from the repository root: native\build-windows.bat
setlocal
cd /d "%~dp0"

rem Optional offline lease: set EXPIRES to a unix time to make the DLL refuse
rem to derive the payload key after that moment, e.g.  set EXPIRES=1893456000
if not defined EXPIRES set EXPIRES=0

if not exist secret.key (
    luajit ..\tools\native.lua gen secret.key || goto :error
)
luajit ..\tools\native.lua header secret.key ox_secret.h || goto :error

where cl >nul 2>nul
if %errorlevel%==0 (
    cl /nologo /LD /O2 /W3 /DOX_BUILD_EXPIRES=%EXPIRES% ox.c /Fe:ox.dll || goto :error
    echo built native\ox.dll with MSVC
) else (
    gcc -shared -O2 -DOX_BUILD_EXPIRES=%EXPIRES% -o ox.dll ox.c || goto :error
    echo built native\ox.dll with MinGW
)
exit /b 0

:error
echo native build failed
exit /b 1
