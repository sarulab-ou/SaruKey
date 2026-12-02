param([ValidateSet('Debug','Release')][string]$Configuration = 'Release', [switch]$IncludeInstallerIntegration)
$ErrorActionPreference = 'Stop'
$env:CI = 'true'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $repositoryRoot
try {
    $projects = @(Get-ChildItem -LiteralPath (Join-Path $repositoryRoot 'tests') -Recurse -Filter '*.csproj' | Sort-Object FullName)
    if ($projects.Count -eq 0) { throw 'No test projects found.' }
    foreach ($project in $projects) {
        if ($IncludeInstallerIntegration -and $project.Name -eq 'SaruKey.UpdateTests.csproj') {
            & dotnet run --project $project.FullName -c $Configuration --no-launch-profile -- --installer-integration
        } else {
            & dotnet run --project $project.FullName -c $Configuration --no-launch-profile
        }
        if ($LASTEXITCODE -ne 0) { throw "Tests failed: $($project.Name)" }
    }
} finally { Pop-Location }
