[CmdletBinding()]
param(
    [ValidatePattern('^(192\.168\.\d{1,3}\.\d{1,3}|127\.0\.0\.1)$')]
    [string]$BlueTeamIP = '192.168.17.1',

    [ValidateRange(1, 65535)]
    [int]$Port = 8500,

    [ValidateRange(1, 1440)]
    [int]$InitialLookbackMinutes = 15,

    [switch]$Send,

    [string]$CaCert
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$sender = Join-Path $projectRoot 'redteam-harness\send_demo_events.py'
if (-not (Test-Path -LiteralPath $sender -PathType Leaf)) {
    throw "Event sender was not found: $sender"
}

$python = Get-Command python -ErrorAction Stop
$url = "https://${BlueTeamIP}:${Port}/api/log"
$pythonArgs = @(
    $sender,
    '--url', $url,
    '--lookback-minutes', "$InitialLookbackMinutes"
)

if ($CaCert) {
    if (-not (Test-Path -LiteralPath $CaCert -PathType Leaf)) {
        throw "CA certificate was not found: $CaCert"
    }
    $pythonArgs += @('--ca-cert', $CaCert)
}

if ($Send) {
    if ([string]::IsNullOrWhiteSpace($env:GLOBALBAN_INGEST_TOKEN)) {
        throw 'Set GLOBALBAN_INGEST_TOKEN in this PowerShell session before using -Send.'
    }
    if ($env:GLOBALBAN_INGEST_TOKEN.Length -lt 32) {
        throw 'GLOBALBAN_INGEST_TOKEN must contain at least 32 characters.'
    }
    $pythonArgs += '--send'
} else {
    $pythonArgs += '--dry-run'
    Write-Host 'Preview only: no network request will be made. Add -Send only after Blue confirms the HTTPS receiver and token.'
}

& $python.Source @pythonArgs
if ($LASTEXITCODE -ne 0) {
    throw "Event forwarding exited with code $LASTEXITCODE."
}
