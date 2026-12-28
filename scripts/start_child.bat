@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul
title OpenGuard Kids - Child Agent + Tray (Win10/11)

REM --- 1. Tu dong yeu cau quyen Administrator (bat buoc cho cong DNS 53 & ProgramData) ---
net session >nul 2>&1
if errorlevel 1 (
    echo [*] Dang yeu cau quyen Administrator...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

set "REPO_ROOT=%~dp0.."
cd /d "%REPO_ROOT%"
set "DATA_DIR=C:\ProgramData\OpenGuardKids"
set "CFG_FILE=%DATA_DIR%\config.json"

echo ==============================================================
echo   OpenGuard Kids - Khoi dong May Hoc Sinh (Agent + Tray)
echo ==============================================================
echo.

REM --- 2. Kiem tra Python (uu tien 3.13/3.12/3.11; canh bao Python 3.14+/3.15 alpha) ---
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
    echo [LOI] Khong tim thay Python 3.11 - 3.13 hop le ^(hoac dang dinh Microsoft Store stub^).
    echo Hay cai Python 3.13 ^(64-bit, tich Add to PATH^) tai https://www.python.org/downloads/
    pause
    exit /b 1
)

for /f "tokens=1,2" %%A in ('%PY_CMD% -c "import sys; print(sys.version_info.major, sys.version_info.minor)"') do (
    set "PY_MAJ=%%A"
    set "PY_MIN=%%B"
)
echo [OK] Dang dung Python !PY_MAJ!.!PY_MIN! (%PY_CMD%)
if !PY_MIN! geq 14 (
    echo.
    echo [CANH BAO QUAN TRONG] Ban dang dung Python 3.!PY_MIN! ^(ban thu nghiem/alpha^)!
    echo Nhieu thu vien Windows ^(pywin32, cryptography, pystray^) co the loi tren 3.!PY_MIN!.
    echo Khuyen nghi go 3.!PY_MIN! va cai Python 3.13 de chay on dinh 100%%.
    echo.
)

REM --- 3. Tao .venv & cai thu vien agent neu chua du ---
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
"%VENV_PY%" -c "import win32crypt, psutil, httpx, websockets, pystray, PIL" >nul 2>&1
if errorlevel 1 (
    echo [2/4] Dang cai thu vien Agent ^(agent\requirements.txt^)...
    "%VENV_PY%" -m pip install -r "%REPO_ROOT%\agent\requirements.txt"
    if errorlevel 1 (
        echo [LOI] Cai agent\requirements.txt that bai. Neu dang dung Python 3.15 hay doi sang Python 3.13.
        pause
        exit /b 1
    )
)

REM --- 4. Doc cau hinh cu tu config.json neu da luu ---
set "CUR_URL="
set "CUR_SHA="
if exist "%CFG_FILE%" (
    for /f "usebackq delims=" %%U in (`"%VENV_PY%" -c "import json; d=json.load(open(r'%CFG_FILE%', encoding='utf-8')); print(d.get('server_url',''))" 2^>nul`) do set "CUR_URL=%%U"
    for /f "usebackq delims=" %%S in (`"%VENV_PY%" -c "import json; d=json.load(open(r'%CFG_FILE%', encoding='utf-8')); print(d.get('cert_sha256',''))" 2^>nul`) do set "CUR_SHA=%%S"
)

if defined CUR_URL (
    echo Cau hinh hien tai:
    echo   Server URL : !CUR_URL!
    echo   Cert SHA256: !CUR_SHA!
    echo.
)

set "INPUT_URL="
set /p "INPUT_URL=Nhap URL Server (vd https://192.168.1.129:8443/api/v1, Enter giu cu): "
if defined INPUT_URL set "CUR_URL=!INPUT_URL!"
if not defined CUR_URL set "CUR_URL=https://192.168.1.129:8443/api/v1"

REM Tu dong chuan hoa URL: them /api/v1 neu nguoi dung quen nhap duoi /api/v1
for /f "usebackq delims=" %%U in (`"%VENV_PY%" -c "u=r'!CUR_URL!'.strip().rstrip('/'); print(u if u.endswith('/api/v1') else u + '/api/v1')"`) do set "CUR_URL=%%U"
echo [OK] Server URL chuan hoa: !CUR_URL!

set "INPUT_SHA="
set /p "INPUT_SHA=Nhap OGK_CERT_SHA256 64 ky tu (Enter giu cu): "
if defined INPUT_SHA set "CUR_SHA=!INPUT_SHA!"

if not defined CUR_SHA (
    echo [LOI] Thieu OGK_CERT_SHA256! Copy chuoi 64 ky tu hex tu cua so start_server.bat tren may chu.
    pause
    exit /b 1
)

if not exist "%DATA_DIR%" mkdir "%DATA_DIR%"
"%VENV_PY%" -c "import json; open(r'%CFG_FILE%', 'w', encoding='utf-8').write(json.dumps({'server_url': r'!CUR_URL!', 'cert_sha256': r'!CUR_SHA!', 'dns_enabled': True, 'dns_host': '127.0.0.1', 'dns_port': 53}, indent=2))"

set "OGK_SERVER_URL=!CUR_URL!"
set "OGK_CERT_SHA256=!CUR_SHA!"

REM --- 5. Ghep doi (neu nhap ma 8 ky tu -> tu dong --reset truoc de khong dinh HTTP 403) ---
echo.
set "ENROLL_CODE="
set /p "ENROLL_CODE=Nhap MA GHEP 8 KY TU moi (de trong neu may nay da ghep san): "
if defined ENROLL_CODE (
    echo [3/4] Dang don sach agent.db cu va ghep doi ma !ENROLL_CODE!...
    "%VENV_PY%" -m agent.service.service --enroll "!ENROLL_CODE!" --reset
    if errorlevel 1 (
        echo [LOI] Ghep doi that bai! Kiem tra:
        echo   1^) Server dang chay va mo cong Firewall 8443
        echo   2^) OGK_CERT_SHA256 dung khop voi cert hien tai tren Server
        echo   3^) Ma 8 ky tu chua het han 10 phut va chua su dung
        pause
        exit /b 1
    )
    echo [OK] Ghep doi thanh cong!
)

REM --- 6. Tuy chon tro DNS ve 127.0.0.1 de chan web that ---
set "ACTIVE_NIC="
for /f "usebackq delims=" %%N in (`powershell -NoProfile -Command "(Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1 -ExpandProperty Name)"`) do set "ACTIVE_NIC=%%N"

set "USE_DNS="
set /p "USE_DNS=Co tro DNS card mang [!ACTIVE_NIC!] ve 127.0.0.1 de chan web that khong? (Y/n): "
if /i not "!USE_DNS!"=="n" (
    if defined ACTIVE_NIC (
        powershell -NoProfile -Command "Set-DnsClientServerAddress -InterfaceAlias '!ACTIVE_NIC!' -ServerAddresses '127.0.0.1'; Clear-DnsClientCache"
        echo [OK] Da tro DNS [!ACTIVE_NIC!] ve 127.0.0.1. ^(Se tu tra ve DHCP khi tat cua so nay^)
    )
)

REM --- 7. Bat Tray UI + Agent Service CUNG LUC (khong bao gio bi timeout 30s tray_alive!) ---
echo.
echo [4/4] Dang khoi dong OpenGuard Kids Tray UI + Agent Service...
echo       Bieu tuong khien xanh se hien o goc phai duoi man hinh.
echo       Nhan Ctrl+C tai cua so nay khi muon dung va khoi phuc DNS.
echo.

start "OpenGuard Kids Tray" /min "%VENV_PY%" -m agent.tray.tray_app --interval 5
timeout /t 2 /nobreak >nul
"%VENV_PY%" -m agent.service.service --console --dns-port 53

REM --- 8. Don dep khi dung: tat Tray & tra DNS ve DHCP ---
echo.
echo [*] Dang dung Tray va khoi phuc DNS ve tu dong (DHCP)...
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*agent.tray.tray_app*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
if defined ACTIVE_NIC (
    powershell -NoProfile -Command "Set-DnsClientServerAddress -InterfaceAlias '!ACTIVE_NIC!' -ResetServerAddresses -ErrorAction SilentlyContinue; Clear-DnsClientCache"
    echo [OK] Da khoi phuc DNS card mang [!ACTIVE_NIC!] ve DHCP.
)
pause
