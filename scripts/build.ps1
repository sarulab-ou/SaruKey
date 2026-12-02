param([ValidateSet('Debug','Release')][string]$Configuration = 'Release')
$ErrorActionPreference = 'Stop'
$env:CI = 'true'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $repositoryRoot
try {
    & dotnet build src/SaruKey.App/SaruKey.App.csproj -c $Configuration --nologo
    if ($LASTEXITCODE -ne 0) { throw 'SaruKey build failed.' }
} finally { Pop-Location }
