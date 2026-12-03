@echo off
setlocal

set "ROOT_DIR=%~dp0"
set "NESTED_DIR=%ROOT_DIR%NETWORK THREAT CLASSIFICATION RESONSE SYSTEM"

if exist "%NESTED_DIR%\start_all.bat" (
    "%NESTED_DIR%\start_all.bat" %*
    exit /b %errorlevel%
)
if exist "%ROOT_DIR%webapp\app.py" (
    "%ROOT_DIR%start_all.bat" %*
    exit /b %errorlevel%
)

echo [ERROR] Could not find NetGuard project files.
pause
exit /b 1
