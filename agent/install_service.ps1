#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Cài đặt hoặc gỡ bỏ OpenGuard Kids Windows Service và Tray UI (NT1, F5).
.DESCRIPTION
    Tạo môi trường ảo .venv, cài phụ thuộc từ agent/requirements.txt, ghi config.json,
    khóa ACL thư mục dữ liệu chỉ cho SYSTEM và Administrators, đăng ký Windows Service
    OpenGuardKidsAgent (LocalSystem, tự khởi động lại sau 5 giây) và Scheduled Task
    OpenGuardKidsTray (chạy pythonw.exe khi bất kỳ tài khoản Users nào đăng nhập).
#>
[CmdletBinding()]
param(
    [string]$ServerUrl = "",
    [string]$CertSha256 = "",
    [string]$EnrollCode = "",
    [string]$DataDir = "C:\ProgramData\OpenGuardKids",
    [string]$PythonExe = "python",
    [switch]$Uninstall,
    [switch]$PurgeData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "OpenGuardKidsAgent"
$DisplayName = "OpenGuard Kids Agent"
$Description = "Dich vu bao ve va quan ly thoi gian su dung may tinh cua tre em."
$TrayTaskName = "OpenGuardKidsTray"
$AgentDir = $PSScriptRoot
$RepoRoot = (Split-Path -Parent $AgentDir).TrimEnd('\')
$DataDir = $DataDir.TrimEnd('\')
$VenvDir = Join-Path $RepoRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$VenvPythonW = Join-Path $VenvDir "Scripts\pythonw.exe"
$RequirementsPath = Join-Path $AgentDir "requirements.txt"
$ConfigPath = Join-Path $DataDir "config.json"

function Stop-AndRemove-Service {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        if ($svc.Status -ne "Stopped") {
            Write-Host "Dang dung service $ServiceName..."
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
        }
        Write-Host "Dang go service $ServiceName..."
        & sc.exe delete $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Khong the go service $ServiceName (exit=$LASTEXITCODE)."
        }
    }
}

function Unregister-TrayAutostart {
    $task = Get-ScheduledTask -TaskName $TrayTaskName -ErrorAction SilentlyContinue
    if ($null -ne $task) {
        Write-Host "Dang go tac vu tu chay Tray ($TrayTaskName)..."
        Stop-ScheduledTask -TaskName $TrayTaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TrayTaskName -Confirm:$false
    }
    Get-CimInstance Win32_Process -Filter "Name = 'pythonw.exe' OR Name = 'python.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*agent.tray.tray_app*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

if ($Uninstall) {
    Stop-AndRemove-Service
    Unregister-TrayAutostart
    if ($PurgeData -and (Test-Path $DataDir)) {
        Write-Host "Dang xoa thu muc du lieu $DataDir..."
        Remove-Item -Path $DataDir -Recurse -Force
    } elseif (Test-Path $DataDir) {
        Write-Host "Giu lai thu muc du lieu $DataDir (them -PurgeData de xoa hoan toan)."
    }
    Write-Host "Da go cai dat OpenGuard Kids thanh cong."
    exit 0
}

# 1. Tao .venv va cai dependencies (tu dong tao lai neu .venv cu bi copy tu may khac)
if (Test-Path $VenvPython) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $VenvPython -c "import sys" 2>$null | Out-Null
    $venvExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($venvExit -ne 0) {
        Write-Host "Phat hien .venv cu bi hong (sai duong dan Python), dang tao lai..."
        Remove-Item -Path $VenvDir -Recurse -Force
    }
}
if (-not (Test-Path $VenvPython)) {
    Write-Host "Dang tao moi truong ao tai $VenvDir..."
    & $PythonExe -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) {
        throw "Khong the tao .venv bang '$PythonExe'."
    }
}

Write-Host "Dang cai dat phu thuoc tu $RequirementsPath..."
& $VenvPython -m pip install -r $RequirementsPath
if ($LASTEXITCODE -ne 0) {
    throw "Cai dat dependencies that bai."
}

# Ghi file .pth dang ASCII de pythonservice.exe va pythonw.exe luon import duoc package agent
$PthPath = Join-Path $VenvDir "Lib\site-packages\openguard_kids.pth"
$env:OGK_SETUP_ROOT = $RepoRoot
$env:OGK_SETUP_PTH = $PthPath
try {
    & $VenvPython -c "import os; from pathlib import Path; Path(os.environ['OGK_SETUP_PTH']).write_text('import sys; p = ' + ascii(os.environ['OGK_SETUP_ROOT']) + '; sys.path.insert(0, p) if p not in sys.path else None\n', encoding='ascii')"
    if ($LASTEXITCODE -ne 0) {
        throw "Khong the ghi file .pth cho .venv."
    }
} finally {
    Remove-Item Env:OGK_SETUP_ROOT, Env:OGK_SETUP_PTH -ErrorAction SilentlyContinue
}

# 2. Tao thu muc du lieu, ghi config.json (UTF-8 khong BOM) va khoa ACL
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null

$cfgObj = [ordered]@{}
if (Test-Path $ConfigPath) {
    $existingJson = [System.IO.File]::ReadAllText($ConfigPath, [System.Text.UTF8Encoding]::new($false))
    $parsed = $existingJson | ConvertFrom-Json
    foreach ($prop in $parsed.PSObject.Properties) {
        $cfgObj[$prop.Name] = $prop.Value
    }
}

if (-not [string]::IsNullOrWhiteSpace($ServerUrl)) {
    $cfgObj["server_url"] = $ServerUrl.Trim().TrimEnd("/")
}
if (-not $cfgObj.Contains("server_url") -or [string]::IsNullOrWhiteSpace([string]$cfgObj["server_url"])) {
    throw "Can truyen -ServerUrl (vi du: https://192.168.1.10:8443/api/v1)."
}
if (-not [string]::IsNullOrWhiteSpace($CertSha256)) {
    $cfgObj["cert_sha256"] = $CertSha256.Trim().ToLowerInvariant().Replace(":", "")
} elseif (-not $cfgObj.Contains("cert_sha256")) {
    $cfgObj["cert_sha256"] = ""
}
if (-not $cfgObj.Contains("dns_enabled")) { $cfgObj["dns_enabled"] = $true }
if (-not $cfgObj.Contains("dns_host")) { $cfgObj["dns_host"] = "127.0.0.1" }
if (-not $cfgObj.Contains("dns_port")) { $cfgObj["dns_port"] = 53 }

$jsonText = $cfgObj | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($ConfigPath, $jsonText, [System.Text.UTF8Encoding]::new($false))
Write-Host "Da ghi cau hinh tai $ConfigPath."

# Khoa ACL dong bo voi storage.py: chi SYSTEM (S-1-5-18) va Administrators (S-1-5-32-544) toan quyen
& icacls.exe $DataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Khong the thiet lap ACL cho $DataDir."
}
Write-Host "Da dat ACL cho $DataDir (chi SYSTEM & Administrators)."

# Khoa ACL thu muc ma nguon & .venv (Users chi doc/thuc thi de chay Tray, chong LPE len SYSTEM)
& icacls $RepoRoot /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Warning "Khong the khoa ACL cho $RepoRoot (kiem tra quyen thu muc thu cong)."
} else {
    Write-Host "Da dat ACL cho $RepoRoot (Users chi doc/thuc thi, SYSTEM & Administrators toan quyen)."
}

# 3. Ghep doi truoc khi khoi dong service neu co -EnrollCode
if (-not [string]::IsNullOrWhiteSpace($EnrollCode)) {
    Write-Host "Dang ghep doi thiet bi voi ma $EnrollCode..."
    & $VenvPython -m agent.service.service --enroll $EnrollCode --data-dir $DataDir
    if ($LASTEXITCODE -ne 0) {
        throw "Ghep doi that bai. Kiem tra server_url, cert_sha256 va ma ghep doi."
    }
}

# 4. Dang ky Windows Service LocalSystem + Recovery Options (tu restart sau 5 giay)
Stop-AndRemove-Service

Write-Host "Dang dang ky Windows Service $ServiceName..."
$installPy = @"
import win32service, win32serviceutil
win32serviceutil.InstallService(
    pythonClassString='agent.service.service.OpenGuardKidsService',
    serviceName='$ServiceName',
    displayName='$DisplayName',
    startType=win32service.SERVICE_AUTO_START,
    description='$Description',
)
"@
& $VenvPython -c $installPy
if ($LASTEXITCODE -ne 0) {
    throw "Khong the dang ky Windows Service $ServiceName."
}

# PEP 405: pythonservice.exe phai nam trong .venv\Scripts de tu kich hoat .venv (tranh loi 1053 / No module named 'servicemanager')
$VenvScripts = Join-Path $VenvDir "Scripts"
$SvcExeTarget = Join-Path $VenvScripts "pythonservice.exe"
$SvcExeMoved = Join-Path $VenvDir "pythonservice.exe"
$SvcExeOrig = Join-Path $VenvDir "Lib\site-packages\win32\pythonservice.exe"
if (Test-Path $SvcExeMoved) {
    Move-Item -Path $SvcExeMoved -Destination $SvcExeTarget -Force
} elseif (Test-Path $SvcExeOrig) {
    Copy-Item -Path $SvcExeOrig -Destination $SvcExeTarget -Force
}
if (-not (Test-Path $SvcExeTarget)) {
    throw "Khong tim thay pythonservice.exe trong $VenvDir."
}

$pywinSysDir = Join-Path $VenvDir "Lib\site-packages\pywin32_system32"
if (Test-Path $pywinSysDir) {
    Copy-Item -Path (Join-Path $pywinSysDir "*.dll") -Destination $VenvScripts -Force
}
$basePrefix = (& $VenvPython -c "import sys; print(sys.base_prefix)").Trim()
if ($basePrefix -and (Test-Path $basePrefix)) {
    Copy-Item -Path (Join-Path $basePrefix "python3*.dll") -Destination $VenvScripts -Force
}

$env:OGK_SVC_EXE = $SvcExeTarget
try {
    & $VenvPython -c "import os, win32serviceutil; win32serviceutil.ChangeServiceConfig('agent.service.service.OpenGuardKidsService', '$ServiceName', exeName=os.environ['OGK_SVC_EXE'])"
    if ($LASTEXITCODE -ne 0) {
        throw "Khong the cap nhat binPath cho Windows Service $ServiceName."
    }
} finally {
    Remove-Item Env:OGK_SVC_EXE -ErrorAction SilentlyContinue
}

# Truyen OGK_DATA_DIR cho LocalSystem neu dung thu muc tuy chinh
$svcRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
New-ItemProperty -Path $svcRegPath -Name "Environment" -PropertyType MultiString -Value @("OGK_DATA_DIR=$DataDir") -Force | Out-Null

# Cau hinh Service Recovery Options (tu khoi dong lai sau 5000ms, bao gom ca exit code != 0)
& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Khong the cau hinh Service Recovery Options cho $ServiceName."
}
& sc.exe failureflag $ServiceName 1 | Out-Null

# 5. Dang ky tu chay Tray UI bang pythonw.exe (khong mo cua so console) cho moi tai khoan Users
Unregister-TrayAutostart
Write-Host "Dang dang ky tu chay Tray UI ($TrayTaskName) khi nguoi dung dang nhap..."
$action = New-ScheduledTaskAction -Execute $VenvPythonW -Argument "-m agent.tray.tray_app" -WorkingDirectory $RepoRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn
# S-1-5-32-545 = BUILTIN\Users (tai khoan tre non-Admin van tu bat Tray)
$principal = New-ScheduledTaskPrincipal -GroupId "S-1-5-32-545" -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $TrayTaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

# Thu kich hoat Tray cho phien hien tai roi khoi dong service
Start-ScheduledTask -TaskName $TrayTaskName -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
Write-Host "Dang khoi dong service $ServiceName..."
Start-Service -Name $ServiceName

Write-Host ""
Write-Host "Cai dat OpenGuard Kids Agent hoan tat!"
Write-Host "  Service : $ServiceName (LocalSystem, Auto, Recovery=5s)"
Write-Host "  Tray    : $TrayTaskName (pythonw.exe, AtLogOn cho nhom Users)"
Write-Host "  DataDir : $DataDir (ACL: SYSTEM & Administrators)"
Write-Host "Luu y: neu chua co phien nguoi dung nao dang nhap, service se tu dung sau 30s (NT1/F5) cho den khi Tray chay."
