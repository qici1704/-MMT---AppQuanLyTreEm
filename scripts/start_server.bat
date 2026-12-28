@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul
title OpenGuard Kids - Server ^& Parent Dashboard (Host)

set "REPO_ROOT=%~dp0.."
cd /d "%REPO_ROOT%"

echo ==============================================================
echo   OpenGuard Kids - Khoi dong Server ^& Dashboard Phu huynh
echo ==============================================================
echo.

REM --- 1. Tim Python on dinh (uu tien 3.13 / 3.12 / 3.11, tranh Microsoft Store stub) ---
set "PY_CMD="
for %%V in (3.13 3.12 3.11) do (
    if not defined PY_CMD (
        py -%%V -c "import sys" >nul 2>&1
        if !errorlevel! equ 0 set "PY_CMD=py -%%V"
    )
)
if not defined PY_CMD (
    python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
    if !errorlevel! equ 0 set "PY_CMD=python"
)
if not defined PY_CMD (
    echo [LOI] Khong tim thay Python 3.11 - 3.13 hop le tren may.
    echo Hay cai Python 3.13 ^(tich Add to PATH^) tai https://www.python.org/downloads/
    echo ^(Luu y: tat App execution aliases cua Microsoft Store neu bi loi python.exe^).
    pause
    exit /b 1
)

for /f "tokens=1,2" %%A in ('%PY_CMD% -c "import sys; print(sys.version_info.major, sys.version_info.minor)"') do (
    set "PY_MAJ=%%A"
    set "PY_MIN=%%B"
)
echo [OK] Dang dung Python !PY_MAJ!.!PY_MIN! (%PY_CMD%)
if !PY_MIN! geq 14 (
    echo [CANH BAO] Python 3.!PY_MIN! la ban thu nghiem. Khuyen nghi dung Python 3.11 - 3.13!
)

REM --- 2. Tao .venv & cai thu vien server neu chua co ---
set "VENV_PY=%REPO_ROOT%\.venv\Scripts\python.exe"
if not exist "%VENV_PY%" (
    echo [1/4] Dang tao moi truong ao .venv...
    %PY_CMD% -m venv "%REPO_ROOT%\.venv"
    if errorlevel 1 (
        echo [LOI] Khong tao duoc .venv.
        pause
        exit /b 1
    )
)
"%VENV_PY%" -c "import fastapi, uvicorn, alembic, cryptography" >nul 2>&1
if errorlevel 1 (
    echo [2/4] Dang cai thu vien Server ^(server\requirements.txt^)...
    "%VENV_PY%" -m pip install -r "%REPO_ROOT%\server\requirements.txt"
    if errorlevel 1 (
        echo [LOI] Cai thu vien that bai. Kiem tra ket noi mang.
        pause
        exit /b 1
    )
)

REM --- 3. Chay migration + seed demo ---
echo [3/4] Dang khoi tao Database ^& tai khoan demo...
"%REPO_ROOT%\.venv\Scripts\alembic.exe" -c "%REPO_ROOT%\server\alembic.ini" upgrade head
if errorlevel 1 (
    echo [LOI] Migration that bai.
    pause
    exit /b 1
)
"%VENV_PY%" "%REPO_ROOT%\server\seed.py"
echo.

REM --- 4. Tu dong do IPv4 LAN ---
set "DETECTED_IP="
for /f "usebackq delims=" %%I in (`powershell -NoProfile -Command "(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.PrefixOrigin -ne 'WellKnown' } | Sort-Object InterfaceMetric | Select-Object -First 1 -ExpandProperty IPAddress)"`) do (
    set "DETECTED_IP=%%I"
)
if not defined DETECTED_IP set "DETECTED_IP=127.0.0.1"

echo Dia chi IP LAN tu dong do duoc: !DETECTED_IP!
set "LAN_IP="
set /p "LAN_IP=Nhap IP LAN cua may chu (Enter de dung !DETECTED_IP!): "
if not defined LAN_IP set "LAN_IP=!DETECTED_IP!"

REM --- Kiem tra neu IP thay doi thi tao lai cert TLS dung SAN ---
set "LAST_IP_FILE=%REPO_ROOT%\server\certs\last_lan_ip.txt"
set "PREV_IP="
if exist "%LAST_IP_FILE%" set /p PREV_IP=<"%LAST_IP_FILE%"
if not "!PREV_IP!"=="!LAN_IP!" (
    if exist "%REPO_ROOT%\server\certs" (
        echo [*] IP thay doi ^(!PREV_IP! -^> !LAN_IP!^), dang tao lai chung chi TLS...
        rmdir /s /q "%REPO_ROOT%\server\certs"
    )
)
if not exist "%REPO_ROOT%\server\certs" mkdir "%REPO_ROOT%\server\certs"
>"%LAST_IP_FILE%" echo !LAN_IP!

REM --- Mo cong Firewall 8443 neu dang chay voi quyen Admin ---
net session >nul 2>&1
if !errorlevel! equ 0 (
    powershell -NoProfile -Command "if (-not (Get-NetFirewallRule -DisplayName 'OpenGuardKids 8443' -ErrorAction SilentlyContinue)) { New-NetFirewallRule -DisplayName 'OpenGuardKids 8443' -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow | Out-Null }"
    echo [OK] Da mo cong Firewall TCP 8443.
) else (
    echo [LUU Y] Neu may ao khong ket noi duoc toi cong 8443, chay 1 lan bang PowerShell Admin:
    echo   New-NetFirewallRule -DisplayName "OpenGuardKids 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow
)

echo.
echo ==============================================================
echo   Dashboard Phu huynh : https://!LAN_IP!:8443/dashboard
echo   Cong cho Tre em     : https://!LAN_IP!:8443/child/login
echo   Tai khoan demo      : parent1 / Parent1@123  ^|  child1 / Child1@123
echo   Giu cua so nay mo trong suot qua trinh chay / quay video!
echo ==============================================================
echo.
"%VENV_PY%" "%REPO_ROOT%\server\run_tls.py" --lan-ip !LAN_IP!
pause
