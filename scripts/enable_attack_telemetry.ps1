<#
.SYNOPSIS
    Bat day du Windows telemetry de GlobalBan (Blue Team) thay duoc ky thuat tan cong.

.DESCRIPTION
    Chay tren MAY THUC THI TAN CONG (may Red Team chay run_campaign.py + red_forwarder.py)
    va tuy chon ca tren may Blue Team. Neu khong bat, Windows chi sinh cac event PowerShell
    vong doi (40961/40962/53504) nen Blue nhan "EVENT" nhung khong co LIVE_ALERT nao.

    Script bat:
      * Audit Process Creation (4688) + ghi dong lenh (CommandLine)
      * Audit Logon / Special Logon (4624/4625/4672)
      * Audit Scheduled Task / Service / Account / Audit Policy change (4698/4697/4720/4732/4719)
      * PowerShell Script Block Logging (4104) + Module Logging (4103)
      * Tang dung luong log Security / PowerShell de khong bi ghi de
      * Kiem tra Sysmon va tu kiem tra 4104/4688 co thuc su duoc ghi hay khong

    Dung GUID cua auditpol nen chay dung tren Windows ngon ngu bat ky (vi-VN, en-US...).

.EXAMPLE
    # PowerShell Administrator (khong can doi ExecutionPolicy):
    powershell -ExecutionPolicy Bypass -File .\scripts\enable_attack_telemetry.ps1

.EXAMPLE
    # Chi kiem tra trang thai, khong thay doi gi:
    powershell -ExecutionPolicy Bypass -File .\scripts\enable_attack_telemetry.ps1 -VerifyOnly
#>
param(
    [switch]$VerifyOnly,
    # Bat them 5156 (Filtering Platform Connection) - rat nhieu log, chi bat khi demo C2/mang.
    [switch]$IncludeNetwork
)

$ErrorActionPreference = "Continue"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Host "[!] Can quyen Administrator. Dang mo lai bang quyen Administrator..." -ForegroundColor Yellow
    $argList = "-NoExit -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    if ($VerifyOnly) { $argList += " -VerifyOnly" }
    if ($IncludeNetwork) { $argList += " -IncludeNetwork" }
    Start-Process powershell -Verb RunAs -ArgumentList $argList
    exit 0
}

function Write-Step($text) { Write-Host "`n$text" -ForegroundColor Cyan }
function Write-Ok($text) { Write-Host "    [OK] $text" -ForegroundColor Green }
function Write-Miss($text) { Write-Host "    [THIEU] $text" -ForegroundColor Red }

# GUID auditpol (doc lap ngon ngu he dieu hanh)
$auditSubcategories = [ordered]@{
    "Process Creation (4688)"                 = "{0CCE922B-69AE-11D9-BED3-505054503030}"
    "Logon (4624/4625)"                       = "{0CCE9215-69AE-11D9-BED3-505054503030}"
    "Special Logon (4672)"                    = "{0CCE921B-69AE-11D9-BED3-505054503030}"
    "File Share - SMB Recon (5140/5145)"      = "{0CCE9224-69AE-11D9-BED3-505054503030}"
    "Other Object Access - Sched Task (4698)" = "{0CCE9227-69AE-11D9-BED3-505054503030}"
    "Security System Extension (4697)"        = "{0CCE9211-69AE-11D9-BED3-505054503030}"
    "User Account Management (4720)"          = "{0CCE9235-69AE-11D9-BED3-505054503030}"
    "Security Group Management (4732)"        = "{0CCE9237-69AE-11D9-BED3-505054503030}"
    "Audit Policy Change (4719)"              = "{0CCE922F-69AE-11D9-BED3-505054503030}"
}
if ($IncludeNetwork) {
    $auditSubcategories["Filtering Platform Connection (5156)"] = "{0CCE9226-69AE-11D9-BED3-505054503030}"
}

$cmdLineKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
$sblKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
$modKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host " GLOBALBAN - BAT TELEMETRY TAN CONG TREN MAY: $env:COMPUTERNAME" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

if (-not $VerifyOnly) {
    Write-Step "[1] Bat Windows Security Audit Policy..."
    foreach ($name in $auditSubcategories.Keys) {
        $guid = $auditSubcategories[$name]
        & auditpol.exe /set /subcategory:$guid /success:enable /failure:enable | Out-Null
        if ($LASTEXITCODE -eq 0) { Write-Ok $name } else { Write-Miss "$name (auditpol exit $LASTEXITCODE)" }
    }

    Write-Step "[2] Ghi dong lenh vao Event 4688..."
    if (-not (Test-Path $cmdLineKey)) { New-Item -Path $cmdLineKey -Force | Out-Null }
    Set-ItemProperty -Path $cmdLineKey -Name "ProcessCreationIncludeCmdLine_Enabled" -Type DWord -Value 1
    Write-Ok "ProcessCreationIncludeCmdLine_Enabled = 1"

    Write-Step "[3] Bat PowerShell Script Block Logging (4104) + Module Logging (4103)..."
    if (-not (Test-Path $sblKey)) { New-Item -Path $sblKey -Force | Out-Null }
    Set-ItemProperty -Path $sblKey -Name "EnableScriptBlockLogging" -Type DWord -Value 1
    if (-not (Test-Path $modKey)) { New-Item -Path $modKey -Force | Out-Null }
    Set-ItemProperty -Path $modKey -Name "EnableModuleLogging" -Type DWord -Value 1
    if (-not (Test-Path "$modKey\ModuleNames")) { New-Item -Path "$modKey\ModuleNames" -Force | Out-Null }
    Set-ItemProperty -Path "$modKey\ModuleNames" -Name "*" -Type String -Value "*"
    Write-Ok "ScriptBlockLogging + ModuleLogging (*)"

    Write-Step "[4] Tang dung luong Event Log & Dong bo gio UTC (w32tm /resync)..."
    & wevtutil.exe sl Security /ms:268435456 | Out-Null
    & wevtutil.exe sl "Microsoft-Windows-PowerShell/Operational" /ms:134217728 | Out-Null
    Write-Ok "Security = 256 MB, PowerShell/Operational = 128 MB"
    Start-Service w32time -ErrorAction SilentlyContinue
    & w32tm.exe /resync /force 2>&1 | Out-Null
    Write-Ok "Gio UTC hien tai: $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
}

Write-Step "[5] Kiem tra cau hinh hien tai..."
foreach ($name in $auditSubcategories.Keys) {
    $guid = $auditSubcategories[$name]
    $line = (& auditpol.exe /get /subcategory:$guid /r | Select-Object -Skip 1 | Where-Object { $_ -match "," } | Select-Object -First 1)
    # Cot "Inclusion Setting" (cot 5) chua gia tri; "No Auditing" / "Khong" => chua bat
    $setting = if ($line) { ($line -split ",")[4] } else { "" }
    if ($setting -and $setting -notmatch "No Auditing") { Write-Ok "$name -> $setting" } else { Write-Miss "$name chua bat" }
}
$cmdOk = (Get-ItemProperty -Path $cmdLineKey -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled -eq 1
$sblOk = (Get-ItemProperty -Path $sblKey -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue).EnableScriptBlockLogging -eq 1
$modOk = (Get-ItemProperty -Path $modKey -Name EnableModuleLogging -ErrorAction SilentlyContinue).EnableModuleLogging -eq 1
if ($cmdOk) { Write-Ok "4688 CommandLine" } else { Write-Miss "4688 CommandLine" }
if ($sblOk) { Write-Ok "PowerShell 4104 ScriptBlock" } else { Write-Miss "PowerShell 4104 ScriptBlock" }
if ($modOk) { Write-Ok "PowerShell 4103 Module" } else { Write-Miss "PowerShell 4103 Module" }

$sysmon = Get-Service -Name "Sysmon*" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($sysmon) {
    Write-Ok "Sysmon: $($sysmon.Name) ($($sysmon.Status)) -> co EventID 1/3/11/13"
} else {
    Write-Host "    [TUY CHON] Chua cai Sysmon. Muon thay ghi file (EID 11), ket noi mang (EID 3), Registry (EID 13):" -ForegroundColor Yellow
    Write-Host "               tai https://learn.microsoft.com/sysinternals/downloads/sysmon roi chay: sysmon64.exe -accepteula -i" -ForegroundColor Yellow
}

Write-Step "[6] Tu kiem tra: chay 1 lenh danh dau va tim lai trong Event Log..."
$marker = "GlobalBanTelemetryCheck" + (Get-Random -Maximum 99999)
$since = (Get-Date).AddSeconds(-5)
& powershell.exe -NoProfile -Command "Write-Output '$marker'" | Out-Null
Start-Sleep -Seconds 3
$found4104 = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4104; StartTime = $since } -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match $marker } | Select-Object -First 1
$found4688 = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4688; StartTime = $since } -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match $marker } | Select-Object -First 1
if ($found4104) { Write-Ok "Event 4104 da ghi lenh thu nghiem" } else { Write-Miss "Khong thay 4104 (GPO domain co the dang ghi de - kiem tra gpresult /h)" }
if ($found4688) { Write-Ok "Event 4688 da ghi dong lenh thu nghiem" } else { Write-Miss "Khong thay 4688 co dong lenh" }

Write-Host "`n==================================================================" -ForegroundColor Cyan
Write-Host " LUU Y KHI CHAY RED TEAM:" -ForegroundColor Yellow
Write-Host "  * Chay red_forwarder.py bang PowerShell ADMINISTRATOR (khong co quyen Admin thi" -ForegroundColor White
Write-Host "    Get-WinEvent khong doc duoc log Security -> mat 4624/4625/4688/4698)." -ForegroundColor White
Write-Host "  * Kiem tra IP Blue hien tai (ipconfig tren may Blue) - IP DHCP cua VMware co the doi." -ForegroundColor White
Write-Host "==================================================================" -ForegroundColor Cyan
