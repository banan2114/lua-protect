@echo off
rem Build the native key holder on Windows (x64 Native Tools Command Prompt).
rem Run from the repository root: native\build-windows.bat
setlocal
cd /d "%~dp0"

if not exist secret.key (
    luajit ..\tools\native.lua gen secret.key || goto :error
)
luajit ..\tools\native.lua header secret.key ox_secret.h || goto :error

where cl >nul 2>nul
if %errorlevel%==0 (
    cl /nologo /LD /O2 /W3 ox.c /Fe:ox.dll || goto :error
    echo built native\ox.dll with MSVC
) else (
    gcc -shared -O2 -o ox.dll ox.c || goto :error
    echo built native\ox.dll with MinGW
)
exit /b 0

:error
echo native build failed
exit /b 1
