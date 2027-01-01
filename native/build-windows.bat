@echo off
rem Build the native key holder on Windows (x64 Native Tools Command Prompt).
rem Run from anywhere: build-win.bat in the repository root calls this.
setlocal
cd /d "%~dp0"

rem Optional offline lease: set EXPIRES to a unix time to make the DLL refuse
rem to derive the payload key after that moment, e.g.  set EXPIRES=1893456000
if not defined EXPIRES set EXPIRES=0

rem Test entry points (ox_test_*, ox_selftest_*) are compiled out unless
rem -DOX_TEST is passed, and this script builds the module that ships: refuse
rem the flag instead of quietly honouring it. tests\native.lua compiles its own.
if defined OX_TEST (
    echo error: OX_TEST is set, but this script builds the shipped module.
    echo        Unset it: the test entry points hand a caller the module's key.
    exit /b 1
)

rem Export names (--native-names): OX_NAMES=1 compiles against ox_names.h, so a
rem byte scan of the DLL finds lp^<hex^> instead of ox_open/ox_step. The header is
rem drawn once and then reused: redrawing it every run would describe a different
rem module than the artifact built beside it -- build-win.bat passes this same
rem file to --native-names-from. Delete it, or set OX_NAMES=new, to draw a fresh
rem map, then rebuild the artifact in the same run.
set "NAMES_DEFINE="
rem cl spells the define with a slash, so it needs its own variable; both are
rem initialised here, outside the block, or the MSVC line would expand a
rem literal %NAMES_DEFINE_MSVC% when OX_NAMES is unset.
set "NAMES_DEFINE_MSVC="
if defined OX_NAMES (
    if not exist ox_names.h luajit ..\tools\native.lua names --out ox_names.h || goto :error
    if "%OX_NAMES%"=="new" luajit ..\tools\native.lua names --out ox_names.h || goto :error
    set "NAMES_DEFINE=-DOX_HAS_NAMES"
    set "NAMES_DEFINE_MSVC=/DOX_HAS_NAMES"
    echo export names: ox_names.h
)

if not exist secret.key (
    luajit ..\tools\native.lua gen secret.key || goto :error
)
luajit ..\tools\native.lua header secret.key ox_secret.h || goto :error
rem A literal table left next to ox.c is picked up by __has_include whatever
rem secret drew it, and one drawn for another key decodes garbage: the module
rem loads, ox_abi and ox_guard are fine, ox_hwid quietly reports the wrong
rem bytes. Redraw it for this secret.key, or leave it absent -- the module then
rem keeps its literals in .rodata. Same rule the Makefile applies.
if exist ox_literals.inc (
    luajit ..\tools\native.lua literals --out ox_literals.inc --src ox.c --key secret.key || goto :error
)

rem --native-vm (Phase B): OX_VM=1 compiles the oxvm programs in -- the seal
rem compare, the frame decision and the lease decision run in the machine
rem instead of C branches. Redrawn from secret.key like the literal table: a
rem header from another secret decodes to noise and every payload is refused as
rem damaged. With OX_VM unset the header is removed, so a leftover one cannot
rem be picked up by __has_include and compile a machine nobody asked for.
rem Flat, no parenthesised block: a value set inside one of those cannot be
rem read back on a later line without delayed expansion, and nothing here is
rem worth that trap.
rem The flag may also arrive as an argument -- `--native-cc
rem "native\\build-windows.bat -DOX_VM"` -- so look for it in %* as well.
set "VM_ARGS=%*"
if not "%VM_ARGS:-DOX_VM=%"=="%VM_ARGS%" set "OX_VM=1"
set "VM_DEFINE="
set "VM_DEFINE_MSVC="
if not defined OX_VM goto :novm
luajit ..\tools\native.lua vm --out ox_vm.inc --key secret.key || goto :error
set "VM_DEFINE=-DOX_VM"
set "VM_DEFINE_MSVC=/DOX_VM"
echo native VM: on
goto :vm_done
:novm
if exist ox_vm.inc del /q ox_vm.inc
:vm_done

rem Visual Studio's cl is only on PATH inside the "x64 Native Tools" prompt.
where cl >nul 2>nul
if %errorlevel%==0 goto :msvc
where gcc >nul 2>nul
if %errorlevel%==0 goto :mingw
goto :find_gcc

:msvc
rem /Brepro: no timestamp in the image, so a rebuild of the same tree gives the
rem same bytes instead of a different file with a different date in it.
rem advapi32: the machine id reads MachineGuid with RegGetValueA.
cl /nologo /LD /O2 /W3 /Brepro %NAMES_DEFINE_MSVC% %VM_DEFINE_MSVC% /DOX_BUILD_EXPIRES=%EXPIRES% ox.c /Fe:ox.dll advapi32.lib || goto :error
echo built native\ox.dll with MSVC
rem Best-effort 32-bit twin: most Windows LuaJITs are 32-bit and refuse the
rem x64 DLL above, so build ox32.dll too when a vcvarsall is at hand. This
rem runs last because vcvarsall x86 rewrites PATH/INCLUDE/LIB for x86.
set "VCVARS="
if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" for /f "delims=" %%D in ('"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find VC\Auxiliary\Build\vcvarsall.bat 2^>nul') do if not defined VCVARS set "VCVARS=%%D"
if defined VCVARS (
    call "%VCVARS%" x86 >nul 2>nul
    cl /nologo /LD /O2 /W3 /Brepro %NAMES_DEFINE_MSVC% %VM_DEFINE_MSVC% /DOX_BUILD_EXPIRES=%EXPIRES% ox.c /Fe:ox32.dll advapi32.lib
    if not errorlevel 1 (echo built native\ox32.dll with MSVC ^(x86^)) else echo warning: 32-bit module build failed; artifacts will carry only the x64 module.
) else (
    echo warning: vcvarsall.bat not found - skipping the 32-bit module; most Windows LuaJITs will refuse the x64 DLL.
)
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
rem -fno-ident: no "GCC: (Rev...)" string in the image. The rest of the flags
rem drop the unwind tables, the build-id note and the section that names the
rem compiler, so a byte scan of the DLL says nothing about how it was built.
rem -ladvapi32 and -lbcrypt are kept for an older ox.c: this one resolves
rem RegGetValueA and BCryptGenRandom by hash at run time, so nothing in it
rem references an advapi32 or bcrypt symbol and neither name reaches the
rem import table. A linker that only adds what is referenced simply ignores
rem the two archives.
rem -Wl,--dynamicbase,--nxcompat,--high-entropy-va is the PE hardening an
rem MSVC build gets by default (ASLR with high entropy for 64-bit, DEP).
rem --high-entropy-va needs binutils 2.31 or newer AND the 64-bit PE target:
rem i386pe ld has no such option and fails the link, so the 32-bit line below
rem takes --dynamicbase,--nxcompat alone.
gcc -shared -O2 -fvisibility=hidden -static-libgcc -fno-ident -Wno-multichar ^
    -fno-asynchronous-unwind-tables -fno-unwind-tables -Wl,--build-id=none ^
    -Wl,--dynamicbase,--nxcompat,--high-entropy-va ^
    %NAMES_DEFINE% %VM_DEFINE% -DOX_BUILD_EXPIRES=%EXPIRES% -o ox.dll ox.c -ladvapi32 -lbcrypt || goto :error
strip --remove-section=.comment ox.dll 2>nul
echo built native\ox.dll with MinGW
rem Best-effort 32-bit twin (see the MSVC path above for why).
set "GCC32="
where i686-w64-mingw32-gcc >nul 2>nul && set "GCC32=i686-w64-mingw32-gcc"
if not defined GCC32 (
    echo int ox_x86_probe;> .ox32probe.c
    gcc -m32 -shared -o .ox32probe.dll .ox32probe.c >nul 2>nul && set "GCC32=gcc -m32"
    del .ox32probe.c .ox32probe.dll 2>nul
)
if defined GCC32 (
    rem ASLR + DEP only: i386pe ld rejects --high-entropy-va -- measured with
    rem i686-w64-mingw32-gcc 14 / binutils 2.47 -- and the 32-bit PE header has
    rem no high-entropy field to set. No brackets in this comment: inside the
    rem block a stray closing one would end it early.
    %GCC32% -shared -O2 -fvisibility=hidden -static-libgcc -fno-ident -Wno-multichar -fno-asynchronous-unwind-tables -fno-unwind-tables -Wl,--build-id=none -Wl,--dynamicbase,--nxcompat %NAMES_DEFINE% %VM_DEFINE% -DOX_BUILD_EXPIRES=%EXPIRES% -o ox32.dll ox.c -ladvapi32 -lbcrypt
    if not errorlevel 1 (
        strip --remove-section=.comment ox32.dll 2>nul
        echo built native\ox32.dll with MinGW (32-bit)
    ) else (
        echo warning: 32-bit module build failed; artifacts will carry only the x64 module.
    )
) else (
    echo warning: no 32-bit compiler ^(i686-w64-mingw32-gcc or gcc -m32^) - skipping ox32.dll; most Windows LuaJITs will refuse the x64 DLL.
)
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
