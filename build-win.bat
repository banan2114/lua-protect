@echo off
rem ---------------------------------------------------------------------------
rem One command: build the native module for Windows and a single-file,
rem maximum-protection artifact.
rem
rem   build-win.bat                       -> out\app.win.lua (demo app)
rem   build-win.bat myscript.lua          -> out\app.win.lua from your script
rem   build-win.bat myscript.lua game.lua -> out\game.lua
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

where luajit >nul 2>nul
if errorlevel 1 goto :no_luajit
if not exist "%SRC%" goto :no_source
if not exist out mkdir out

rem Always rebuild: a native\ox.dll left from an earlier checkout has another
rem ABI, and the artifact built with it dies at start with "native module
rem mismatch". The build is a second, so there is nothing to save here.
echo [1/2] building native\ox.dll
call native\build-windows.bat
if errorlevel 1 goto :dll_failed
rem The called script does its own cd; come back to the repository root.
cd /d "%~dp0"
goto :protect

:protect
echo [2/2] %SRC% -^> %OUT%
luajit tools\luaprotect.lua "%SRC%" -o "%OUT%" --preset max --native-lib native/ox.dll --native-embed --native-loader --native-guard
if errorlevel 1 goto :protect_failed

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
