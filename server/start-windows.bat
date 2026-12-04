@echo off
rem Start the activation backend on Windows without Docker.
rem
rem   server\start-windows.bat
rem
rem Needs Python 3.10+ on PATH (python.org installer, "Add python.exe to PATH").
rem The service is standard library only, so there is nothing to pip install --
rem which is the reason it can run on a machine that has no build tools at all.

setlocal
cd /d "%~dp0"

rem The key the module was built with. By default it is the one next to the
rem sources; copy it here only if this folder is the deployment.
if not defined ACTIVATION_SECRET (
    if exist "secret.key" (
        set "ACTIVATION_SECRET=%CD%\secret.key"
    ) else (
        set "ACTIVATION_SECRET=%~dp0..\native\secret.key"
    )
)
if not defined ACTIVATION_HOST set ACTIVATION_HOST=0.0.0.0
if not defined ACTIVATION_PORT set ACTIVATION_PORT=8080
if not defined ACTIVATION_STORE set "ACTIVATION_STORE=%CD%\store.json"

if not exist "%ACTIVATION_SECRET%" (
    echo activate: no secret at %ACTIVATION_SECRET%
    echo           copy native\secret.key next to this script, or set ACTIVATION_SECRET
    exit /b 1
)

python --version >nul 2>&1
if errorlevel 1 (
    echo activate: python is not on PATH
    echo           install Python 3.10+ from python.org and tick "Add python.exe to PATH"
    exit /b 1
)

echo activate: secret %ACTIVATION_SECRET%
echo activate: listening on %ACTIVATION_HOST%:%ACTIVATION_PORT% (Ctrl+C to stop)
echo activate: for anything but localhost, put TLS in front
echo.
python "%~dp0activate_server.py"
