@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul
title OpenGuard Kids - Reset Agent State (Fix HTTP 403)

REM --- Tu dong yeu cau quyen Administrator ---
net session >nul 2>&1
if errorlevel 1 (
    echo [*] Dang yeu cau quyen Administrator...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

set "DATA_DIR=C:\ProgramData\OpenGuardKids"

echo ==============================================================
echo   OpenGuard Kids - Don sach agent.db & Khoi phuc DNS
echo ==============================================================
echo.

echo [1/3] Dang dung cac tien trinh Agent & Tray (neu dang chay)...
sc.exe stop OpenGuardKidsAgent >nul 2>&1
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*agent.service.service*' -or $_.CommandLine -like '*agent.tray.tray_app*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
timeout /t 1 /nobreak >nul

echo [2/3] Dang khoi phuc DNS cac card mang dang hoat dong ve DHCP...
powershell -NoProfile -Command "Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { Set-DnsClientServerAddress -InterfaceAlias $_.Name -ResetServerAddresses -ErrorAction SilentlyContinue }; Clear-DnsClientCache"

echo [3/3] Dang xoa agent.db cu trong %DATA_DIR%...
for %%F in (agent.db agent.db-wal agent.db-shm) do (
    if exist "%DATA_DIR%\%%F" (
        del /f /q "%DATA_DIR%\%%F"
        echo   - Da xoa %DATA_DIR%\%%F
    )
)

set "DEL_CFG="
set /p "DEL_CFG=Ban co muon xoa luon config.json (Server URL + Cert SHA256) khong? (y/N): "
if /i "!DEL_CFG!"=="y" (
    if exist "%DATA_DIR%\config.json" (
        del /f /q "%DATA_DIR%\config.json"
        echo   - Da xoa %DATA_DIR%\config.json
    )
)

echo.
echo [OK] Da don sach trang thai cu va khoi phuc mang thanh cong!
echo      Bay gio ban chay scripts\start_child.bat va nhap ma ghep 8 ky tu moi la xong.
echo.
pause
