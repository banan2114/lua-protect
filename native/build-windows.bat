@echo off
rem Build the native key holder on Windows (x64 Native Tools Command Prompt).
rem Run from anywhere: build-win.bat in the repository root calls this.
setlocal
cd /d "%~dp0"

rem Optional offline lease: set EXPIRES to a unix time to make the DLL refuse
rem to derive the payload key after that moment, e.g.  set EXPIRES=1893456000
if not defined EXPIRES set EXPIRES=0

if not exist secret.key (
    luajit ..\tools\native.lua gen secret.key || goto :error
)
luajit ..\tools\native.lua header secret.key ox_secret.h || goto :error

rem Visual Studio's cl is only on PATH inside the "x64 Native Tools" prompt.
where cl >nul 2>nul
if %errorlevel%==0 goto :msvc
where gcc >nul 2>nul
if %errorlevel%==0 goto :mingw
goto :find_gcc

:msvc
cl /nologo /LD /O2 /W3 /DOX_BUILD_EXPIRES=%EXPIRES% ox.c /Fe:ox.dll || goto :error
echo built native\ox.dll with MSVC
exit /b 0

:find_gcc
rem Compilers that are installed but were never put on PATH. winget is the big
rem one: it unpacks WinLibs into %LOCALAPPDATA%\Microsoft\WinGet\Packages and
rem leaves PATH alone, so `gcc` is still not a command after a good install.
set "GCCDIR="
for /d %%D in ("%LOCALAPPDATA%\Microsoft\WinGet\Packages\BrechtSanders.WinLibs*") do if not defined GCCDIR if exist "%%~fD\mingw64\bin\gcc.exe" set "GCCDIR=%%~fD\mingw64\bin"
if not defined GCCDIR if exist "C:\mingw64\bin\gcc.exe" set "GCCDIR=C:\mingw64\bin"
if not defined GCCDIR if exist "C:\msys64\ucrt64\bin\gcc.exe" set "GCCDIR=C:\msys64\ucrt64\bin"
if not defined GCCDIR if exist "C:\msys64\mingw64\bin\gcc.exe" set "GCCDIR=C:\msys64\mingw64\bin"
if not defined GCCDIR if exist "C:\ProgramData\chocolatey\bin\gcc.exe" set "GCCDIR=C:\ProgramData\chocolatey\bin"
if not defined GCCDIR goto :nocc
set "PATH=%GCCDIR%;%PATH%"
echo found a compiler in %GCCDIR%
goto :mingw

:mingw
rem -static-libgcc keeps libgcc out of the imports: the artifact writes this DLL
rem to %TEMP% and loads it there, and Windows looks for dependencies next to the
rem DLL, not next to gcc.
gcc -shared -O2 -fvisibility=hidden -static-libgcc -DOX_BUILD_EXPIRES=%EXPIRES% -o ox.dll ox.c || goto :error
echo built native\ox.dll with MinGW
exit /b 0

:nocc
echo.
echo [x] No C compiler found - ox.dll cannot be built without one.
echo.
echo     Install ONE of these, then run build-win.bat again:
echo.
echo     A) winget (Windows 10/11), one command:
echo        winget install -e --id BrechtSanders.WinLibs.POSIX.UCRT
echo        build-win.bat finds it by itself afterwards.
echo.
echo     B) portable MinGW-w64, nothing to install (about 100 MB)
echo        1. download from https://winlibs.com  (x86_64, UCRT, posix, .zip)
echo        2. unzip its "mingw64" folder into C:\ so that C:\mingw64\bin\gcc.exe exists
echo        3. build-win.bat finds that too.
echo.
echo     C) Visual Studio, if it is already installed - no download
echo        Start menu -^> "x64 Native Tools Command Prompt for VS", cd here,
echo        then run:  build-win.bat
echo.
exit /b 1

:error
echo native build failed
exit /b 1
