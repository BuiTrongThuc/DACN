<#
.SYNOPSIS
    package_for_vm.ps1 - Tự động đóng gói thư mục redteam-harness thành file ZIP để triển khai lên máy ảo VMware.
#>
[CmdletBinding()]
param(
    [string]$SourceDir = '',
    [string]$RedTeamIP = '192.168.17.134',
    [int]$Port = 8000
)

$ErrorActionPreference = 'Stop'
if (-not $SourceDir) {
    $SourceDir = if ($PSScriptRoot) { $PSScriptRoot } else { 'C:\redteam-harness' }
}
$SourceDir = (Resolve-Path $SourceDir).Path
$zipFile   = Join-Path $SourceDir 'redteam-harness-vm.zip'

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " [1] ĐANG ĐÓNG GÓI BỘ CÔNG CỤ RED TEAM CHO MÁY ẢO VM..." -ForegroundColor Yellow
Write-Host "     Source: $SourceDir" -ForegroundColor Gray
Write-Host "==========================================================" -ForegroundColor Cyan

if (Test-Path -LiteralPath $zipFile) {
    Remove-Item -LiteralPath $zipFile -Force
}

$tempStage = Join-Path $env:TEMP 'redteam_stage'
if (Test-Path -LiteralPath $tempStage) {
    Remove-Item -LiteralPath $tempStage -Recurse -Force
}
New-Item -ItemType Directory -Force -Path `
    "$tempStage\artifacts\baseline", `
    "$tempStage\artifacts\atomic", `
    "$tempStage\artifacts\hashes", `
    "$tempStage\artifacts\metadata" | Out-Null

$filesToBundle = @(
    'run_campaign.py',
    'simulate_normal_days.py',
    'validate_handoff.py',
    'bridge_evaluate.py',
    'export_blue_handoff.py',
    'red_forwarder.py',
    'red_event_contract.py',
    'send_demo_events.py',
    'redteam_gui.py',
    'soc_demo.py',
    'soc_assistant.py'
)

foreach ($name in $filesToBundle) {
    $srcFile = Join-Path $SourceDir $name
    if (Test-Path -LiteralPath $srcFile) {
        Copy-Item -LiteralPath $srcFile -Destination "$tempStage\" -Force
    }
}

Compress-Archive -Path "$tempStage\*" -DestinationPath $zipFile -Force
Remove-Item -LiteralPath $tempStage -Recurse -Force

$zipSize = (Get-Item -LiteralPath $zipFile).Length / 1KB
Write-Host "[✓] Đã tạo gói nén thành công: $zipFile ($([math]::Round($zipSize, 1)) KB)" -ForegroundColor Green

Write-Host "`n==========================================================" -ForegroundColor Cyan
Write-Host " [2] HƯỚNG DẪN 1 DÒNG ĐỂ TRIỂN KHAI TRÊN MÁY ẢO VMWARE:" -ForegroundColor Yellow
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "1) Tại máy chứa gói zip, mở HTTP server tạm: python -m http.server $Port --directory `"$SourceDir`"" -ForegroundColor Gray
Write-Host "2) Mở PowerShell (Administrator) trên máy ảo VMware và dán dòng sau:`n" -ForegroundColor White
$cmd = "powershell -NoProfile -Command `"New-Item -ItemType Directory -Force -Path C:\redteam-harness | Out-Null; cd C:\redteam-harness; Invoke-WebRequest -Uri http://${RedTeamIP}:${Port}/redteam-harness-vm.zip -OutFile harness.zip; Expand-Archive -Path harness.zip -DestinationPath C:\redteam-harness -Force; Remove-Item harness.zip -Force; Write-Host '[OK] Da cai dat xong C:\redteam-harness san sang chay!' -ForegroundColor Green`""
Write-Host $cmd -ForegroundColor Green
Write-Host "`n==========================================================" -ForegroundColor Cyan
