param([string]$NsisPath)
$ErrorActionPreference = 'Stop'
$env:CI = 'true'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$testId = 'SaruKey.SetupTest.' + [guid]::NewGuid().ToString('N')
$testMutex = 'Local\' + $testId
$testRoot = Join-Path ([System.IO.Path]::GetTempPath()) $testId
$installRoot = Join-Path $env:LOCALAPPDATA ('Programs\' + $testId)
$dataRoot = Join-Path $env:LOCALAPPDATA $testId
$menuRoot = Join-Path ([Environment]::GetFolderPath('Programs')) $testId
$desktopLink = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) ($testId + '.lnk')
$registryPath = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\' + $testId
$registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryView]::Registry64)
$assertions = 0
$fixtureMutex = $null
function Assert-Setup([bool]$Condition, [string]$Description) {
    if (!$Condition) { throw "Setup test failed: $Description" }
    $script:assertions++
    Write-Output "PASS setup: $Description"
}
function Run-OwnedSetup([string]$Executable, [string]$Arguments = '/S') {
    $process = Start-Process -FilePath $Executable -ArgumentList $Arguments -PassThru -WindowStyle Hidden
    if (!$process.WaitForExit(30000)) { throw "Owned setup did not exit: $($process.Id)" }
    Write-Host "Owned setup exit code: '$($process.ExitCode)'"
    return $process.ExitCode
}
function Read-InstalledVersion {
    $key = $registry.OpenSubKey($registryPath)
    if (!$key) { return $null }
    try { return $key.GetValue('DisplayVersion') } finally { $key.Dispose() }
}
function Assert-SafeTestDirectory([string]$Path, [string]$Parent) {
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    $expectedParent = [System.IO.Path]::GetFullPath($Parent).TrimEnd('\')
    if ([System.IO.Path]::GetDirectoryName($full) -ne $expectedParent -or [System.IO.Path]::GetFileName($full) -ne $testId) { throw 'Unsafe setup test cleanup path.' }
    $check = $full
    while ($check) {
        if ((Test-Path -LiteralPath $check) -and ((Get-Item -Force -LiteralPath $check).Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { throw 'Linked setup test path.' }
        $check = [System.IO.Path]::GetDirectoryName($check)
    }
}
Assert-SafeTestDirectory $testRoot ([System.IO.Path]::GetTempPath())
Assert-SafeTestDirectory $installRoot (Join-Path $env:LOCALAPPDATA 'Programs')
Assert-SafeTestDirectory $dataRoot $env:LOCALAPPDATA
Assert-SafeTestDirectory $menuRoot ([Environment]::GetFolderPath('Programs'))
if ((Test-Path -LiteralPath $testRoot) -or (Test-Path -LiteralPath $installRoot) -or (Test-Path -LiteralPath $dataRoot) -or (Test-Path -LiteralPath $menuRoot) -or (Test-Path -LiteralPath $desktopLink) -or $registry.OpenSubKey($registryPath)) { throw 'Isolated setup test identity already exists.' }
New-Item -ItemType Directory -Path $testRoot, $dataRoot | Out-Null
[System.IO.File]::WriteAllText((Join-Path $dataRoot 'settings-preserved.txt'), 'preserve-settings-and-pins')
try {
    $fixtureRoot = Join-Path $testRoot 'fixture'
    New-Item -ItemType Directory -Path $fixtureRoot | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $fixtureRoot 'Fixture.csproj'), @'
<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><AssemblyName>SaruKey</AssemblyName><ImplicitUsings>enable</ImplicitUsings><RestoreSources>$(MSBuildProjectDirectory)</RestoreSources><NuGetAudit>false</NuGetAudit></PropertyGroup></Project>
'@)
    [System.IO.File]::WriteAllText((Join-Path $fixtureRoot 'Program.cs'), 'File.WriteAllText(Path.Combine(AppContext.BaseDirectory, "unexpected-launch.txt"), "launched");')
    $setupFiles = @{}
    $publishDirectories = @{}
    foreach ($version in @('0.1.0', '0.1.1')) {
        $publish = Join-Path $testRoot ('publish-' + $version)
        & dotnet publish (Join-Path $fixtureRoot 'Fixture.csproj') -c Release --self-contained false "-p:Version=$version" -o $publish --nologo
        if ($LASTEXITCODE -ne 0) { throw 'Could not build setup test fixture.' }
        New-Item -ItemType Directory -Path (Join-Path $publish 'docs') | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $publish 'README.md'), 'Test fixture ' + $version)
        [System.IO.File]::WriteAllText((Join-Path $publish 'docs\help.md'), 'Test help ' + $version)
        $output = Join-Path $testRoot ('setup-' + $version)
        $null = & (Join-Path $PSScriptRoot 'build-installer.ps1') -Version $version -PublishDirectory $publish -OutputDirectory $output -NsisPath $NsisPath -AppId $testId -AppMutex $testMutex -ShortcutName $testId -InstallFolderName $testId
        $setupFiles[$version] = Join-Path $output ('SaruKey_' + $version + '_x64-setup.exe')
        $publishDirectories[$version] = $publish
    }
    $unexpectedDirectory = Join-Path $testRoot 'unexpected-install'
    Assert-Setup ((Run-OwnedSetup $setupFiles['0.1.0'] ('/S /D=' + $unexpectedDirectory)) -eq 3) 'unexpected command-line installation path is rejected'
    Assert-Setup (!(Test-Path -LiteralPath $unexpectedDirectory)) 'rejected destination creates no files'
    $created = $false
    $fixtureMutex = [System.Threading.Mutex]::new($true, $testMutex, [ref]$created)
    Assert-Setup $created 'test mutex is isolated'
    Assert-Setup ((Run-OwnedSetup $setupFiles['0.1.0']) -eq 2) 'running application blocks silent setup with exit code 2'
    Assert-Setup (!(Test-Path -LiteralPath $installRoot)) 'busy setup creates no installation'
    $fixtureMutex.ReleaseMutex(); $fixtureMutex.Dispose(); $fixtureMutex = $null

    New-Item -ItemType Directory -Path $installRoot | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $installRoot 'docs'), 'blocked-directory-fixture')
    Assert-Setup ((Run-OwnedSetup $setupFiles['0.1.0']) -eq 6) 'unwritable payload directory fails without false success'
    Assert-Setup ((Read-InstalledVersion) -eq $null) 'failed extraction does not register an installed application'
    Assert-Setup ((Get-Content -Raw -LiteralPath (Join-Path $installRoot 'docs')) -eq 'blocked-directory-fixture') 'failed extraction preserves the blocking file'
    Remove-Item -LiteralPath (Join-Path $installRoot 'docs')
    Assert-Setup ((Run-OwnedSetup $setupFiles['0.1.0'] '/S /DESKTOP=1') -eq 0) 'fresh current-user install succeeds'
    Assert-Setup ((Read-InstalledVersion) -eq '0.1.0') 'Windows Apps registration uses 64-bit HKCU'
    Assert-Setup ((Test-Path -LiteralPath (Join-Path $menuRoot ($testId + '.lnk'))) -and (Test-Path -LiteralPath $desktopLink)) 'Start menu and selected desktop shortcuts exist'
    Assert-Setup (!(Test-Path -LiteralPath (Join-Path $installRoot 'unexpected-launch.txt'))) 'silent setup never launches the application'
    [System.IO.File]::WriteAllText((Join-Path $installRoot 'unrelated.txt'), 'preserve-user-file')
    [System.IO.File]::WriteAllText((Join-Path $installRoot 'docs\unrelated.md'), 'preserve-user-document')

    # Simulate a ZIP update before startup refreshes DisplayVersion.
    Copy-Item -LiteralPath (Join-Path $publishDirectories['0.1.1'] 'SaruKey.exe') -Destination (Join-Path $installRoot 'SaruKey.exe') -Force
    Assert-Setup ((Read-InstalledVersion) -eq '0.1.0') 'stale registry version scenario established'
    Assert-Setup ((Run-OwnedSetup $setupFiles['0.1.0']) -eq 5) 'actual executable version prevents downgrade despite stale registration'
    Assert-Setup ((Run-OwnedSetup $setupFiles['0.1.1']) -eq 0) 'upgrade succeeds'
    Assert-Setup ((Read-InstalledVersion) -eq '0.1.1') 'upgrade refreshes Windows Apps version'
    Assert-Setup ((Get-Content -Raw -LiteralPath (Join-Path $installRoot 'unrelated.txt')) -eq 'preserve-user-file') 'upgrade preserves unrelated files'
    Assert-Setup ((Get-Content -Raw -LiteralPath (Join-Path $dataRoot 'settings-preserved.txt')) -eq 'preserve-settings-and-pins') 'upgrade preserves separate user data'

    $runKey = $registry.CreateSubKey('Software\Microsoft\Windows\CurrentVersion\Run')
    try { $runKey.SetValue($testId, '"' + (Join-Path $installRoot 'SaruKey.exe') + '" --minimized') } finally { $runKey.Dispose() }
    Assert-Setup ((Run-OwnedSetup (Join-Path $installRoot 'Uninstall.exe') ('/S _?=' + $installRoot)) -eq 0) 'uninstall succeeds'
    Assert-Setup (!(Test-Path -LiteralPath (Join-Path $installRoot 'SaruKey.exe'))) 'uninstall removes the application payload'
    Assert-Setup ((Read-InstalledVersion) -eq $null) 'uninstall removes only its Windows Apps entry'
    Assert-Setup (!(Test-Path -LiteralPath $desktopLink) -and !(Test-Path -LiteralPath (Join-Path $menuRoot ($testId + '.lnk')))) 'uninstall removes owned shortcuts'
    Assert-Setup ((Get-Content -Raw -LiteralPath (Join-Path $installRoot 'unrelated.txt')) -eq 'preserve-user-file' -and (Get-Content -Raw -LiteralPath (Join-Path $installRoot 'docs\unrelated.md')) -eq 'preserve-user-document') 'uninstall preserves unrelated files and nonempty directories'
    Assert-Setup ((Get-Content -Raw -LiteralPath (Join-Path $dataRoot 'settings-preserved.txt')) -eq 'preserve-settings-and-pins') 'uninstall preserves user data'
    $runKey = $registry.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Run')
    try { Assert-Setup ($null -eq $runKey.GetValue($testId)) 'uninstall removes only the matching startup value' } finally { $runKey.Dispose() }

    [System.IO.File]::WriteAllText($desktopLink, 'unrelated-desktop-item')
    Assert-Setup ((Run-OwnedSetup $setupFiles['0.1.1']) -eq 0) 'reinstall without optional desktop shortcut succeeds'
    Assert-Setup ((Get-Content -Raw -LiteralPath $desktopLink) -eq 'unrelated-desktop-item') 'unselected desktop option preserves an existing unrelated item'
    $unrelatedStartup = '"' + (Join-Path $testRoot 'portable\SaruKey.exe') + '" --minimized'
    $runKey = $registry.CreateSubKey('Software\Microsoft\Windows\CurrentVersion\Run')
    try { $runKey.SetValue($testId, $unrelatedStartup) } finally { $runKey.Dispose() }
    Assert-Setup ((Run-OwnedSetup (Join-Path $installRoot 'Uninstall.exe') ('/S _?=' + $installRoot)) -eq 0) 'second fixture uninstall succeeds'
    Assert-Setup ((Get-Content -Raw -LiteralPath $desktopLink) -eq 'unrelated-desktop-item') 'uninstall preserves a desktop item it did not create'
    $runKey = $registry.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Run')
    try { Assert-Setup ($runKey.GetValue($testId) -eq $unrelatedStartup) 'uninstall preserves startup registration pointing to another executable' } finally { $runKey.Dispose() }
    Write-Output "All $assertions isolated setup assertions passed."
} finally {
    if ($fixtureMutex) { $fixtureMutex.ReleaseMutex(); $fixtureMutex.Dispose() }
    # Only GUID-named identities created above are touched; never enumerate/delete real SaruKey registry entries.
    $registry.DeleteSubKeyTree($registryPath, $false)
    $runKey = $registry.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Run', $true)
    if ($runKey) { try { $runKey.DeleteValue($testId, $false) } finally { $runKey.Dispose() } }
    $registry.Dispose()
    if ([System.IO.Path]::GetFileName($desktopLink) -ne ($testId + '.lnk')) { throw 'Unsafe desktop test cleanup path.' }
    if (Test-Path -LiteralPath $desktopLink) { Remove-Item -LiteralPath $desktopLink }
    foreach ($pair in @(@($testRoot, [System.IO.Path]::GetTempPath()), @($installRoot, (Join-Path $env:LOCALAPPDATA 'Programs')), @($dataRoot, $env:LOCALAPPDATA), @($menuRoot, [Environment]::GetFolderPath('Programs')))) {
        Assert-SafeTestDirectory $pair[0] $pair[1]
        if (Test-Path -LiteralPath $pair[0]) {
            foreach ($entry in Get-ChildItem -LiteralPath $pair[0] -Recurse -Force) { if ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw 'Refusing test cleanup through a link.' } }
            Remove-Item -LiteralPath $pair[0] -Recurse
        }
    }
}
