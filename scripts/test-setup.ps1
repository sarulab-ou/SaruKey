param([string]$NsisPath, [switch]$SkipCompilerCheck)
$ErrorActionPreference = 'Stop'
$env:CI = 'true'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$testRoot = Join-Path $repositoryRoot ('artifacts\setup-tests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot | Out-Null
& dotnet run --project (Join-Path $repositoryRoot 'tests\SaruKey.SetupTests\SaruKey.SetupTests.csproj') -c Release -- $testRoot
if ($LASTEXITCODE -ne 0) { throw 'Isolated setup transaction tests failed.' }
if (!$SkipCompilerCheck) {
    # Compile an inert fixture installer, but never execute an elevated setup,
    # create services/machine certificates, or modify firewall/registry on the host.
    $fixture = Join-Path $testRoot 'compiler-fixture'
    & dotnet publish (Join-Path $repositoryRoot 'src\SaruKey.Setup\SaruKey.Setup.csproj') -c Release --self-contained false -o $fixture --nologo
    if ($LASTEXITCODE -ne 0) { throw 'Setup helper fixture build failed.' }
    foreach ($name in @('SaruKey.exe', 'SaruKey.Receiver.exe', 'SaruKey.Broker.exe', 'SaruKey.InputAgent.exe')) { Copy-Item -LiteralPath (Join-Path $fixture 'SaruKey.Setup.exe') -Destination (Join-Path $fixture $name) }
    $output = Join-Path $testRoot 'compiler-output'
    $resolvedCompiler = $null
    & (Join-Path $PSScriptRoot 'build-installer.ps1') -PublishDirectory $fixture -SetupHelperDirectory $fixture -OutputDirectory $output -NsisPath $NsisPath -ResolvedCompilerPath ([ref]$resolvedCompiler)
    Write-Output 'PASS setup: machine-wide NSIS wrapper compiled; executable was not run.'
    & (Join-Path $PSScriptRoot 'test-update-mode.ps1') -NsisPath $resolvedCompiler -OutputDirectory (Join-Path $testRoot 'update-mode')
}
Write-Output 'Real elevated install/service start/secure desktop/uninstall validation is deferred to an isolated Windows VM.'
