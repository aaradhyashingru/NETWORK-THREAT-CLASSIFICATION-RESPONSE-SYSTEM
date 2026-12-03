# NetGuard AI - One-Command System Runner (PowerShell)
param(
    [switch]$NoAdmin,
    [switch]$NoWireshark,
    [switch]$NoBrowser
)

$ErrorActionPreference = "Continue"

# 1. Resolve Project Directory
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
if (Test-Path "$ScriptDir\webapp\app.py") {
    $ProjectDir = $ScriptDir
} elseif (Test-Path "$ScriptDir\NETWORK THREAT CLASSIFICATION RESONSE SYSTEM\webapp\app.py") {
    $ProjectDir = "$ScriptDir\NETWORK THREAT CLASSIFICATION RESONSE SYSTEM"
} else {
    Write-Error "Could not locate project directory."
    exit 1
}

# 2. Check for Administrator privileges
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $IsAdmin -and -not $NoAdmin) {
    Write-Host "=======================================================" -ForegroundColor Cyan
    Write-Host " NetGuard AI - Network Threat Detection and Response" -ForegroundColor Cyan
    Write-Host "=======================================================" -ForegroundColor Cyan
    Write-Host "NetGuard requires Administrator privileges for:" -ForegroundColor Yellow
    Write-Host "  - Windows Defender Firewall IP Blocking" -ForegroundColor Yellow
    Write-Host "  - Npcap Live Packet Capture" -ForegroundColor Yellow
    Write-Host "`nRequesting Administrator privileges..." -ForegroundColor Cyan
    
    try {
        Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$($MyInvocation.MyCommand.Definition)`"" -Verb RunAs -WorkingDirectory $ProjectDir
        exit 0
    } catch {
        Write-Warning "Administrator elevation declined or unavailable. Continuing in standard user mode..."
    }
}

Write-Host "`n=======================================================" -ForegroundColor Green
Write-Host "   Starting NetGuard AI Multi-Model Threat System" -ForegroundColor Green
Write-Host "=======================================================" -ForegroundColor Green

$PythonExe = "$ProjectDir\venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    $PythonExe = "python"
}

# Initialize Database
& $PythonExe -c "from core import db; db.init_db()" 2>$null

# 1. ShopNest Backend (5000)
Write-Host "[1/6] Starting ShopNest Backend API (Port 5000)..." -ForegroundColor Cyan
Start-Process $PythonExe -ArgumentList "-m webapp.app" -WorkingDirectory $ProjectDir

# 2. ShopNest Storefront (5174)
Write-Host "[2/6] Starting ShopNest Storefront (Port 5174)..." -ForegroundColor Cyan
Start-Process cmd -ArgumentList "/c npm run dev" -WorkingDirectory "$ProjectDir\shop"

# 3. NetGuard Core API (5050)
Write-Host "[3/6] Starting NetGuard Backend API (Port 5050)..." -ForegroundColor Cyan
Start-Process $PythonExe -ArgumentList "-m api.app" -WorkingDirectory $ProjectDir

# 4. NetGuard Console Dashboard (5173)
Write-Host "[4/6] Starting NetGuard Console Dashboard (Port 5173)..." -ForegroundColor Cyan
Start-Process cmd -ArgumentList "/c npm run dev" -WorkingDirectory "$ProjectDir\frontend"

Start-Sleep -Seconds 3

# 5. Log Sensor
Write-Host "[5/6] Starting NetGuard Log Sensor..." -ForegroundColor Cyan
Start-Process $PythonExe -ArgumentList "-m sensors.log_sensor" -WorkingDirectory $ProjectDir

# 6. Packet Sensor
Write-Host "[6/6] Starting NetGuard Packet Sensor..." -ForegroundColor Cyan
Start-Process $PythonExe -ArgumentList "-m sensors.packet_sensor" -WorkingDirectory $ProjectDir

# Optional: Wireshark
$WiresharkPath = "C:\Program Files\Wireshark\Wireshark.exe"
if ((-not $NoWireshark) -and (Test-Path $WiresharkPath)) {
    Write-Host "`n[*] Starting Wireshark for live packet monitoring..." -ForegroundColor Magenta
    Start-Process $WiresharkPath -ArgumentList "-i `"Adapter for loopback traffic capture`" -k"
}

Write-Host "`n=======================================================" -ForegroundColor Green
Write-Host "       ALL SERVICES LAUNCHED SUCCESSFULLY!" -ForegroundColor Green
Write-Host "=======================================================" -ForegroundColor Green
Write-Host " - ShopNest Storefront:      http://localhost:5174" -ForegroundColor White
Write-Host " - ShopNest Backend API:     http://127.0.0.1:5000" -ForegroundColor White
Write-Host " - NetGuard Console:         http://localhost:5173" -ForegroundColor White
Write-Host " - NetGuard Backend API:     http://127.0.0.1:5050" -ForegroundColor White
Write-Host "`nEach service is running in its own titled window." -ForegroundColor Gray
Write-Host "=======================================================" -ForegroundColor Green

if (-not $NoBrowser) {
    Start-Sleep -Seconds 3
    Start-Process "http://localhost:5174"
    Start-Process "http://localhost:5173"
}
