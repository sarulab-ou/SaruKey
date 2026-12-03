param(
    [string]$Version,
    [Parameter(Mandatory=$true)][string]$PublishDirectory,
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [string]$NsisPath,
    [string]$SetupHelperDirectory,
    [ref]$ResolvedCompilerPath
)
$ErrorActionPreference = 'Stop'
$env:CI = 'true'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Version)) {
    [xml]$properties = Get-Content -Raw -LiteralPath (Join-Path $repositoryRoot 'Directory.Build.props')
    $Version = [string]$properties.Project.PropertyGroup.Version
}
if ($Version -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or @($Version.Split('.') | Where-Object { [long]$_ -gt 65535 }).Count) { throw 'Invalid Windows installer version.' }
$publishRoot = [System.IO.Path]::GetFullPath($PublishDirectory).TrimEnd('\')
$outputRoot = [System.IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')
if (!(Test-Path -LiteralPath (Join-Path $publishRoot 'SaruKey.exe') -PathType Leaf)) { throw 'PublishDirectory must contain SaruKey.exe.' }
$outputFile = Join-Path $outputRoot ('SaruKey_' + $Version + '_x64-setup.exe')
if (Test-Path -LiteralPath $outputFile) { throw "Installer already exists: $outputFile" }
function Assert-NoReparsePoints([string]$Path) {
    $current = [System.IO.Path]::GetFullPath($Path)
    while ($current) {
        if ((Test-Path -LiteralPath $current) -and ((Get-Item -Force -LiteralPath $current).Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { throw "Linked build path is not allowed: $current" }
        $current = [System.IO.Path]::GetDirectoryName($current)
    }
}
Assert-NoReparsePoints $publishRoot
Assert-NoReparsePoints $outputRoot

$compiler = $null
$candidates = @()
if ($NsisPath) { $candidates += $NsisPath }
if ($env:NSIS_PATH) { $candidates += $env:NSIS_PATH }
$command = Get-Command makensis.exe -ErrorAction SilentlyContinue
if ($command) { $candidates += $command.Source }
$candidates += @((Join-Path $env:LOCALAPPDATA 'tauri\NSIS-3.13'), (Join-Path $env:LOCALAPPDATA 'tauri\NSIS'), 'C:\Program Files (x86)\NSIS', 'C:\Program Files\NSIS')
$toolsRoot = Join-Path $repositoryRoot 'artifacts\tools'
$cachedCompiler = Join-Path $toolsRoot 'nsis-3.13\makensis.exe'
$candidates += $cachedCompiler
foreach ($candidate in $candidates) {
    if (Test-Path -LiteralPath $candidate -PathType Container) { $candidate = Join-Path $candidate 'makensis.exe' }
    if (Test-Path -LiteralPath $candidate -PathType Leaf) { $compiler = [System.IO.Path]::GetFullPath($candidate); break }
}
if (!$compiler) {
    # Same pinned toolchain used by the Tauri NSIS bundler. No system-wide installation.
    $toolUrl = 'https://github.com/tauri-apps/binary-releases/releases/download/nsis-3.13/nsis-3.13.zip'
    $expectedHash = 'ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8'
    Assert-NoReparsePoints $toolsRoot
    New-Item -ItemType Directory -Force -Path $toolsRoot | Out-Null
    $archive = Join-Path $toolsRoot 'nsis-3.13.zip'
    if (!(Test-Path -LiteralPath $archive -PathType Leaf)) { Invoke-WebRequest -Uri $toolUrl -OutFile $archive -UseBasicParsing }
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expectedHash) { throw 'The pinned NSIS compiler archive checksum does not match.' }
    if (Test-Path -LiteralPath (Join-Path $toolsRoot 'nsis-3.13')) { throw 'Incomplete NSIS cache exists; inspect it before retrying.' }
    Expand-Archive -LiteralPath $archive -DestinationPath $toolsRoot
    if (!(Test-Path -LiteralPath $cachedCompiler -PathType Leaf)) { throw 'The NSIS toolchain did not contain makensis.exe.' }
    $compiler = $cachedCompiler
}
Assert-NoReparsePoints $compiler

function Escape-Nsis([string]$Value) {
    if ($Value -match '[\x00-\x1f]') { throw 'Control characters are not permitted in installer paths.' }
    return $Value.Replace('$', '$$').Replace('"', '$\"')
}
$buildDirectory = Join-Path $repositoryRoot ('artifacts\installer-build-' + $Version + '-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $buildDirectory, $outputRoot | Out-Null
$installLines = [System.Collections.Generic.List[string]]::new()
$helperLines = [System.Collections.Generic.List[string]]::new()
$manifest = [System.Collections.Generic.List[object]]::new()
$seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
[long]$totalBytes = 0
foreach ($required in @('SaruKey.exe', 'SaruKey.Setup.exe', 'SaruKey.Receiver.exe', 'SaruKey.Broker.exe', 'SaruKey.InputAgent.exe')) {
    if (!(Test-Path -LiteralPath (Join-Path $publishRoot $required) -PathType Leaf)) { throw "Missing protected component: $required" }
}
$files = @(Get-ChildItem -LiteralPath $publishRoot -Recurse -File | Sort-Object FullName)
function Add-ExtractCommand($lines, [string]$relative, [string]$source, [string]$targetRoot) {
    $directory = [IO.Path]::GetDirectoryName($relative)
    $destination = if ($directory) { $targetRoot + '\' + (Escape-Nsis $directory) } else { $targetRoot }
    $lines.Add('ClearErrors')
    $lines.Add('SetOutPath "' + $destination + '"')
    $lines.Add('IfErrors 0 +3')
    $lines.Add('SetErrorLevel 6')
    $lines.Add('Abort')
    $lines.Add('File "/oname=' + (Escape-Nsis ([IO.Path]::GetFileName($relative))) + '" "' + (Escape-Nsis $source) + '"')
    $lines.Add('IfErrors 0 +3')
    $lines.Add('SetErrorLevel 6')
    $lines.Add('Abort')
}
foreach ($file in $files) {
    Assert-NoReparsePoints $file.FullName
    $relative = $file.FullName.Substring($publishRoot.Length + 1)
    if ($relative.Length -gt 220 -or $relative -match '[<>:"|?*\x00-\x1f]' -or !$seen.Add($relative) -or $relative -in @('Uninstall.exe', '.sarukey-payload.json')) { throw "Unsafe or reserved installer file: $relative" }
    foreach ($part in $relative.Split('\')) { if ($part -in @('.', '..') -or $part.EndsWith('.') -or $part.EndsWith(' ') -or $part.Split('.')[0] -match '^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])$') { throw 'Invalid payload path.' } }
    Add-ExtractCommand $installLines $relative $file.FullName '$BootstrapDir\payload'
    $manifest.Add(@{ Path = $relative; Sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash; Length = $file.Length })
    $totalBytes += $file.Length
}
if ($totalBytes -gt 600MB) { throw 'Payload exceeds the protected staging limit.' }
$manifestPath = Join-Path $buildDirectory '.sarukey-payload.json'
[IO.File]::WriteAllText($manifestPath, (@{ Version = $Version; Files = $manifest.ToArray() } | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
Add-ExtractCommand $installLines '.sarukey-payload.json' $manifestPath '$BootstrapDir\payload'
$helperRoot = if ($SetupHelperDirectory) { [IO.Path]::GetFullPath($SetupHelperDirectory).TrimEnd('\') } else { $publishRoot }
Assert-NoReparsePoints $helperRoot
if (!(Test-Path -LiteralPath (Join-Path $helperRoot 'SaruKey.Setup.exe'))) { throw 'Setup helper runtime is missing.' }
foreach ($file in Get-ChildItem -LiteralPath $helperRoot -Recurse -File) {
    Assert-NoReparsePoints $file.FullName
    $relative = $file.FullName.Substring($helperRoot.Length + 1)
    if ($relative -match '[<>:"|?*\x00-\x1f]') { throw 'Unsafe helper path.' }
    Add-ExtractCommand $helperLines $relative $file.FullName '$BootstrapDir\helper'
}
$encoding = [Text.UTF8Encoding]::new($true)
[IO.File]::WriteAllLines((Join-Path $buildDirectory 'extract-payload.nsh'), $installLines, $encoding)
[IO.File]::WriteAllLines((Join-Path $buildDirectory 'extract-helper.nsh'), $helperLines, $encoding)
$bootstrapId = [guid]::NewGuid().ToString('N')
# NSIS runtime strings are limited to 1024 characters. Inline bootstrap code is
# length-checked; no user-writable script is ever executed with elevation.
$bootstrapCreate = @'
$ErrorActionPreference='Stop';$r=[Environment]::GetFolderPath('ProgramFiles');$p=$r+'\SaruKey.Setup.@@ID@@';for($q=$r;$q;$q=[IO.Path]::GetDirectoryName($q)){if([IO.File]::GetAttributes($q)-band 1024){exit 3}};if([IO.Directory]::Exists($p)-or[IO.File]::Exists($p)){exit 7};$a=[Security.AccessControl.DirectorySecurity]::new();$a.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)');[IO.DirectoryInfo]::new($p).Create($a)
'@
$bootstrapClean = @'
$ErrorActionPreference='Stop';$r=[Environment]::GetFolderPath('ProgramFiles');$p=$r+'\SaruKey.Setup.@@ID@@';for($q=$r;$q;$q=[IO.Path]::GetDirectoryName($q)){if([IO.File]::GetAttributes($q)-band 1024){exit 3}};if(-not[IO.Directory]::Exists($p)){exit 0};$d=[IO.DirectoryInfo]::new($p);if($d.GetAccessControl().GetOwner([Security.Principal.SecurityIdentifier]).Value-ne'S-1-5-32-544'){exit 3};$s=[Collections.Generic.Stack[IO.DirectoryInfo]]::new();$s.Push($d);while($s.Count){$q=$s.Pop();if($q.Attributes-band 1024){exit 3};foreach($e in $q.EnumerateFileSystemInfos()){if($e.Attributes-band 1024){exit 3};if($e-is[IO.DirectoryInfo]){$s.Push($e)}}};[IO.Directory]::Delete($p,$true)
'@
$bootstrapCreate = $bootstrapCreate.Replace('@@ID@@', $bootstrapId)
$bootstrapClean = $bootstrapClean.Replace('@@ID@@', $bootstrapId)
foreach ($command in @($bootstrapCreate, $bootstrapClean)) {
    if ($command.Length -gt 830) { throw 'Bootstrap command exceeds NSIS runtime string budget.' }
    $parseErrors = $null; $tokens = $null
    $null = [Management.Automation.Language.Parser]::ParseInput($command, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { throw "Invalid bootstrap command: $parseErrors" }
}
[IO.File]::WriteAllText((Join-Path $buildDirectory 'bootstrap-create.ps1'), $bootstrapCreate)
[IO.File]::WriteAllText((Join-Path $buildDirectory 'bootstrap-cleanup.ps1'), $bootstrapClean)
$iconPath = Join-Path $repositoryRoot 'assets\SaruKey.ico'
$arguments = @('/V2', '/NOCD', "/DAPP_VERSION=$Version", "/DOUTPUT_FILE=$outputFile", "/DGENERATED_DIR=$buildDirectory", "/DSARUKEY_ICON=$iconPath", "/DBOOTSTRAP_ID=$bootstrapId", ('/DBOOTSTRAP_CREATE=' + (Escape-Nsis $bootstrapCreate)), ('/DBOOTSTRAP_CLEAN=' + (Escape-Nsis $bootstrapClean)), ('/DINSTALL_SIZE_KB=' + [math]::Ceiling($totalBytes / 1024)), (Join-Path $repositoryRoot 'installer\SaruKey.nsi'))
& $compiler @arguments
if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $outputFile -PathType Leaf)) { throw 'NSIS installer compilation failed.' }
if ($null -ne $ResolvedCompilerPath) { $ResolvedCompilerPath.Value = $compiler }
Write-Output $outputFile
