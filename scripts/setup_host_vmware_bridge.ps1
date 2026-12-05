<#
.SYNOPSIS
    Cau hinh may that (Blue Team - nhanh main) de nhan log realtime tu may ao VMware (nhanh redteam-toolkit)
    va bat ghi nhan Windows Event Log (4625/4688) cho cac don tan cong mang truc tiep.

.DESCRIPTION
    Chay PowerShell voi quyen Administrator tren may that:
        .\scripts\setup_host_vmware_bridge.ps1
#>
param(
    [int]$IngestPort = 8765,
    [string]$RuleName = "GlobalBan-Allow-VMware-Ingest-8765"
)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Host "[LOI QUYEN] Script nay can chay bang quyen Administrator de mo Windows Firewall va bat Audit Policy." -ForegroundColor Red
    Write-Host "Hay chay lenh sau de tu dong mo cua so PowerShell Administrator:" -ForegroundColor Yellow
    Write-Host "  Start-Process powershell -Verb RunAs -ArgumentList '-NoExit -ExecutionPolicy Bypass -File `"$PSCommandPath`"'" -ForegroundColor Cyan
    exit 1
}

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host " GLOBALBAN - CAU HINH MAY THAT (MAIN) KET NOI VMWARE (RED TEAM)" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

# 1. Phat hien card mang VMware (VMnet8 NAT / VMnet1 Host-Only)
$vmAdapters = Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
    $_.InterfaceAlias -match "VMware|VMnet"
}

if (-not $vmAdapters) {
    Write-Warning "Khong tim thay card mang ao VMware (VMnet1/VMnet8). Kiem tra da cai VMware Workstation chua."
    $subnets = @("LocalSubnet")
    $primaryIp = "127.0.0.1"
} else {
    Write-Host "`n[1] Phat hien card mang VMware tren may that:" -ForegroundColor Green
    $subnets = @()
    foreach ($nic in $vmAdapters) {
        $octets = $nic.IPAddress.Split(".")
        $subnet = "$($octets[0]).$($octets[1]).$($octets[2]).0/$($nic.PrefixLength)"
        $subnets += $subnet
        Write-Host ("    * {0,-32} IP: {1,-16} Subnet: {2}" -f $nic.InterfaceAlias, $nic.IPAddress, $subnet)
    }
    $vmnet8 = $vmAdapters | Where-Object { $_.InterfaceAlias -match "VMnet8" } | Select-Object -First 1
    if ($vmnet8) {
        $primaryIp = $vmnet8.IPAddress
    } else {
        $primaryIp = $vmAdapters[0].IPAddress
    }
}

# 2. Mo cong TCP 8765 CHI CHO dai mang VMware tren Windows Defender Firewall
Write-Host "`n[2] Mo cong Firewall TCP $IngestPort chi cho dai mang VMware ($($subnets -join ', '))..." -ForegroundColor Green
$existing = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
if ($existing) {
    Remove-NetFirewallRule -DisplayName $RuleName | Out-Null
}
New-NetFirewallRule `
    -DisplayName $RuleName `
    -Direction Inbound `
    -Protocol TCP `
    -LocalPort $IngestPort `
    -RemoteAddress $subnets `
    -Action Allow `
    -Profile Any `
    -Description "Allow GlobalBan VMware Red Team log forwarder to push Windows Event XML to Host" | Out-Null
Write-Host "    [OK] Da tao rule '$RuleName' (TCP $IngestPort)." -ForegroundColor Green

# 3. Bat Windows Audit Policy de bat su kien 4625 (SMB Brute Force) va 4688 (Process Creation + CommandLine)
Write-Host "`n[3] Bat Windows Security Audit Policy (Logon + Process Creation)..." -ForegroundColor Green
& auditpol.exe /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
& auditpol.exe /set /subcategory:"Process Creation" /success:enable | Out-Null
$regPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
if (-not (Test-Path $regPath)) {
    New-Item -Path $regPath -Force | Out-Null
}
Set-ItemProperty -Path $regPath -Name "ProcessCreationIncludeCmdLine_Enabled" -Type DWord -Value 1
Write-Host "    [OK] Da bat Logon Audit (4624/4625) va Process Creation CommandLine (4688)." -ForegroundColor Green

Write-Host "`n==================================================================" -ForegroundColor Cyan
Write-Host " HOAN TAT! CAC BUOC CHAY DEMO 2 MAY KHAC IP:" -ForegroundColor Yellow
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host " 1. Tren MAY THAT (Blue Team - Administrator PowerShell):" -ForegroundColor White
Write-Host "      .\.venv\Scripts\python.exe live_monitor.py --live" -ForegroundColor Cyan
Write-Host "      (hoac mo giao dien: .\.venv\Scripts\python.exe -m globalban.app)" -ForegroundColor DarkGray
Write-Host ""
Write-Host " 2. Copy file 'scripts\red_forwarder.py' sang MAY AO VMWARE va chay:" -ForegroundColor White
Write-Host "      python red_forwarder.py --server http://${primaryIp}:${IngestPort} --token globalban-lab-2026" -ForegroundColor Cyan
Write-Host ""
Write-Host " 3. Tren MAY AO VMWARE, mo redteam_gui.py va tro Target IP = $primaryIp de tan cong!" -ForegroundColor White
Write-Host "==================================================================" -ForegroundColor Cyan
