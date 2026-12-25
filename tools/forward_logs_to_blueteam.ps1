[CmdletBinding()]
param(
    [string]$BlueTeamIP = "192.168.52.136",
    [ValidateRange(1, 65535)]
    [int]$Port = 8500,
    [ValidateRange(1, 1440)]
    [int]$LookbackMinutes = 15,
    [ValidateRange(1, 100)]
    [int]$MaxEvents = 100,
    [string]$CaCertFile,
    [switch]$Send
)

$ErrorActionPreference = "Stop"
$repositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$python = Join-Path $repositoryRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    $pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
    if (-not $pythonCommand) {
        throw "Python was not found. Create the repo virtual environment or install Python."
    }
    $python = $pythonCommand.Source
}

$endpoint = "https://{0}:{1}/api/log" -f $BlueTeamIP, $Port
$arguments = @(
    "-m", "globalban.redteam.forwarder",
    "--live",
    "--endpoint", $endpoint,
    "--lookback-minutes", "$LookbackMinutes",
    "--max-events", "$MaxEvents"
)

if ($Send) {
    if ($CaCertFile -and -not (Test-Path $CaCertFile)) {
        throw "CA certificate file was not found: $CaCertFile"
    }
    $arguments += "--send"
    if ($CaCertFile) {
        $arguments += @("--ca-cert", $CaCertFile)
    }
    Write-Host "Sending enabled: HTTPS and GLOBALBAN_RECEIVER_TOKEN are required."
} else {
    Write-Host "Preview only: no network request will be made. Add -Send to opt in."
}

& $python @arguments
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
