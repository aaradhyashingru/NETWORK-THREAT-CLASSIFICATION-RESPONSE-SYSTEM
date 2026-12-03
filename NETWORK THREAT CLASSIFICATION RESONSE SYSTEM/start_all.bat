@echo off
setlocal

:: 1. Resolve project directory
set "SCRIPT_DIR=%~dp0"
if exist "%SCRIPT_DIR%webapp\app.py" (
    set "PROJECT_DIR=%SCRIPT_DIR%"
    goto :dir_found
)
if exist "%SCRIPT_DIR%NETWORK THREAT CLASSIFICATION RESONSE SYSTEM\webapp\app.py" (
    set "PROJECT_DIR=%SCRIPT_DIR%NETWORK THREAT CLASSIFICATION RESONSE SYSTEM\"
    goto :dir_found
)
echo [ERROR] Project files not found.
pause
exit /b 1

:dir_found
if "%PROJECT_DIR:~-1%"=="\" set "PROJECT_DIR=%PROJECT_DIR:~0,-1%"
cd /d "%PROJECT_DIR%"

:: 2. Check for Administrator privileges
if "%~1"=="no-admin" goto :start_services
if "%~1"=="elevated" goto :start_services

net session >nul 2>&1
if %errorLevel% equ 0 goto :start_services

echo =======================================================
echo  NetGuard AI - Network Threat Detection and Response
echo =======================================================
echo NetGuard requires Administrator privileges for:
echo   - Windows Defender Firewall IP Blocking
echo   - Npcap Live Packet Capture
echo.
echo Requesting Administrator privileges...
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList 'elevated' -Verb RunAs -WorkingDirectory '%PROJECT_DIR%'" 2>nul
if %errorLevel% equ 0 exit /b 0

echo.
echo [NOTICE] Administrative privileges not granted.
echo Continuing in Standard User mode...
echo =======================================================

:start_services
echo.
echo =======================================================
echo    Starting NetGuard AI Multi-Model Threat System
echo =======================================================

:: 3. Initialize database
if exist "venv\Scripts\python.exe" (
    venv\Scripts\python.exe -c "from core import db; db.init_db()" 2>nul
) else (
    python -c "from core import db; db.init_db()" 2>nul
)

:: 4. Start ShopNest backend (Flask on port 5000)
echo [1/6] Starting ShopNest Backend API (Port 5000)...
start "ShopNest Backend [5000]" cmd /k "venv\Scripts\activate && python -m webapp.app"

:: 5. Start ShopNest storefront (React Vite on port 5174)
echo [2/6] Starting ShopNest Storefront (Port 5174)...
start "ShopNest Storefront [5174]" cmd /k "cd shop && npm run dev"

:: 6. Start NetGuard backend API (Flask on port 5050)
echo [3/6] Starting NetGuard Backend API (Port 5050)...
start "NetGuard Backend API [5050]" cmd /k "venv\Scripts\activate && python -m api.app"

:: 7. Start NetGuard console (React Vite on port 5173)
echo [4/6] Starting NetGuard Console Dashboard (Port 5173)...
start "NetGuard Console [5173]" cmd /k "cd frontend && npm run dev"

:: Wait for database and APIs to initialize (using ping for universal compatibility)
echo Waiting for APIs to initialize...
ping 127.0.0.1 -n 4 >nul

:: 8. Start Log Sensor (Brute Force / HTTP DDoS)
echo [5/6] Starting NetGuard Log Sensor...
start "NetGuard Log Sensor" cmd /k "venv\Scripts\activate && python -m sensors.log_sensor"

:: 9. Start Packet Sensor (SYN / ICMP / Port Scan)
echo [6/6] Starting NetGuard Packet Sensor...
start "NetGuard Packet Sensor" cmd /k "venv\Scripts\activate && python -m sensors.packet_sensor"

:: 10. Start Wireshark if installed
if exist "C:\Program Files\Wireshark\Wireshark.exe" (
    echo Starting Wireshark for live packet monitoring...
    start "Wireshark" "C:\Program Files\Wireshark\Wireshark.exe" -i "Adapter for loopback traffic capture" -k
)

echo.
echo =======================================================
echo        ALL SERVICES LAUNCHED SUCCESSFULLY!
echo =======================================================
echo - ShopNest Storefront:      http://localhost:5174
echo - ShopNest Backend API:     http://127.0.0.1:5000
echo - NetGuard Console:         http://localhost:5173
echo - NetGuard Backend API:     http://127.0.0.1:5050
echo.
echo NOTE: Each service is running in its own titled window.
echo =======================================================

:: Wait a few seconds to let Vite servers initialize, then open browser
ping 127.0.0.1 -n 5 >nul
start http://localhost:5174
start http://localhost:5173

exit /b 0
