@echo off
rem ---------------------------------------------------------------------------
rem One command: build the native module for Windows and a single-file,
rem maximum-protection artifact.
rem
rem   build-win.bat                       -> out\app.win.lua (demo app)
rem   build-win.bat myscript.lua          -> out\app.win.lua from your script
rem   build-win.bat myscript.lua game.lua -> out\game.lua
rem
rem Activation (optional). Set the URL and the flags go in automatically:
rem   set ACTIVATION_URL=https://lic.example.com/activate
rem   set ACTIVATION_SIGN_KEY=signer.key        (optional, signed leases)
rem   set ACTIVATION_OFFLINE=2                  (optional, offline budget)
rem   build-win.bat myscript.lua
rem The secret stays native\secret.key: the same 32 bytes the server mounts.
rem
rem Needs: LuaJIT (luajit.exe in PATH) and a C compiler for native\build-windows.bat
rem (Visual Studio "x64 Native Tools Command Prompt", or MinGW-w64 gcc).
rem ---------------------------------------------------------------------------
setlocal
cd /d "%~dp0"

set "SRC=%~1"
if "%SRC%"=="" set "SRC=examples\protected-app\app.lua"
set "OUT=%~2"
if "%OUT%"=="" set "OUT=out\app.win.lua"

rem Export names on by default (OX_NAMES=0 turns them off): build-windows.bat
rem compiles native\ox.dll against native\ox_names.h, so the DLL exports
rem lp^<hex^> instead of ox_open/ox_step, and the artifact has to call it by the
rem same names. --native-names-from reads that file -- no compiler needed on this
rem side, no second map drawn -- which is what keeps the two halves paired even
rem though the artifact is built after the DLL (and embeds it).
if not defined OX_NAMES set "OX_NAMES=1"
set "NAMES_FLAGS="
if not "%OX_NAMES%"=="0" set "NAMES_FLAGS=--native-names-from native\ox_names.h"

rem Activation flags: empty unless ACTIVATION_URL is set, so a plain build is
rem exactly what it was before.
set "ACT_FLAGS="
if not "%ACTIVATION_URL%"=="" set "ACT_FLAGS=--activate-url %ACTIVATION_URL% --activate-transport curl --native-cc native\build-windows.bat"
if not "%ACTIVATION_URL%"=="" if "%ACTIVATION_OFFLINE%"=="" set "ACTIVATION_OFFLINE=0"
if not "%ACTIVATION_URL%"=="" set "ACT_FLAGS=%ACT_FLAGS% --activate-offline %ACTIVATION_OFFLINE% --activate-grace 0"
if not "%ACTIVATION_URL%"=="" if not "%ACTIVATION_SIGN_KEY%"=="" set "ACT_FLAGS=%ACT_FLAGS% --activate-sign-key %ACTIVATION_SIGN_KEY%"

where luajit >nul 2>nul
if errorlevel 1 goto :no_luajit
if not exist "%SRC%" goto :no_source
if not exist out mkdir out

rem Always rebuild: a native\ox.dll left from an earlier checkout has another
rem ABI, and the artifact built with it dies at start with "native module
rem mismatch". The build is a second, so there is nothing to save here.
echo [1/2] building native\ox.dll
rem The secret is the link between this build and the server. build-windows.bat
rem generates a random one when the file is missing, which would silently give
rem an artifact no server can match, so say it out loud first.
if not "%ACT_FLAGS%"=="" if not exist native\secret.key echo [note] native\secret.key is missing: a new secret is generated. Copy it to server\secret.key or the server cannot issue a lease for this build.
call native\build-windows.bat
if errorlevel 1 goto :dll_failed
rem The called script does its own cd; come back to the repository root.
cd /d "%~dp0"
goto :protect

:protect
echo [2/2] %SRC% -^> %OUT%
if "%ACT_FLAGS%"=="" goto :plain
echo     activation: %ACTIVATION_URL%
luajit tools\luaprotect.lua "%SRC%" -o "%OUT%" --preset max --native-lib native/ox.dll --native-secret native/secret.key --native-embed --native-loader --native-guard %NAMES_FLAGS% %ACT_FLAGS%
if errorlevel 1 goto :protect_failed
goto :built

:plain
luajit tools\luaprotect.lua "%SRC%" -o "%OUT%" --preset max --native-lib native/ox.dll --native-embed --native-loader --native-guard %NAMES_FLAGS%
if errorlevel 1 goto :protect_failed

:built

rem With activation a run now would only queue a request and print "damaged
rem payload", which reads like a broken build. Skip it and say so.
if not "%ACT_FLAGS%"=="" goto :built_activation

echo.
echo checking that the artifact runs...
echo (a script that calls the game API stops here - that is fine)
luajit "%OUT%"
if errorlevel 1 echo [note] it did not finish here. Fine for a game script, a problem for the demo app.

echo.
echo [ok] single file ready: %OUT%
echo      Send only this file. The friend needs LuaJIT for Windows and runs:
echo          luajit %OUT%
exit /b 0

:built_activation
echo.
echo [ok] single file ready: %OUT%
echo      The first run asks the server for access: the operator sees the hwid
echo      in the admin queue and approves it, the second run works.
echo      This build is tied to native\secret.key: copy that same file to
echo      server\secret.key, or the server will answer and the artifact will
echo      still refuse the lease.
exit /b 0

:no_luajit
echo [x] luajit.exe is not in PATH
echo     Download LuaJIT for Windows, unpack it, add that folder to PATH, then run this again.
exit /b 1

:no_source
echo [x] source not found: %SRC%
exit /b 1

:dll_failed
echo [x] native build failed - see the messages above
exit /b 1

:protect_failed
echo [x] protection failed - see the messages above
exit /b 1
