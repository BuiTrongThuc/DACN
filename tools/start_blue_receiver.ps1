[CmdletBinding()]
param(
    [string]$BlueTeamIP = "192.168.52.136",
    [string]$RedTeamIP = "192.168.52.134",
    [ValidateRange(1, 65535)]
    [int]$Port = 8500
)

$ErrorActionPreference = "Stop"
$repositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$certificate = Join-Path $repositoryRoot "certs\blue.crt"
$privateKey = Join-Path $repositoryRoot "certs\blue.key"
if (-not (Test-Path $certificate) -or -not (Test-Path $privateKey)) {
    throw "Blue TLS certificate/key not found under the ignored certs directory."
}

$token = $env:GLOBALBAN_RECEIVER_TOKEN
if (-not $token) {
    $token = [Environment]::GetEnvironmentVariable(
        "GLOBALBAN_RECEIVER_TOKEN",
        "User"
    )
}
if (-not $token -or $token.Trim().Length -lt 32) {
    throw "A Blue-issued GLOBALBAN_RECEIVER_TOKEN of at least 32 characters is required."
}
$env:GLOBALBAN_RECEIVER_TOKEN = $token

$python = Join-Path $repositoryRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    $pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
    if (-not $pythonCommand) {
        throw "Python was not found. Create the repo virtual environment or install Python."
    }
    $python = $pythonCommand.Source
}

$arguments = @(
    "-X", "utf8",
    "-m", "globalban.ingestion.receiver",
    "--host", $BlueTeamIP,
    "--port", "$Port",
    "--allow-client", $RedTeamIP,
    "--tls-certfile", $certificate,
    "--tls-keyfile", $privateKey
)

& $python @arguments
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
