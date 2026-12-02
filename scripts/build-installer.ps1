param(
    [string]$Version,
    [Parameter(Mandatory=$true)][string]$PublishDirectory,
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [string]$NsisPath,
    [string]$AppId = 'SaruKey',
    [string]$AppMutex = 'Local\SaruKey.Desktop',
    [string]$ShortcutName = 'SaruKey',
    [string]$InstallFolderName = 'SaruKey'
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
foreach ($name in @($AppId, $InstallFolderName)) { if ($name -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' -or $name.EndsWith('.')) { throw 'Invalid installer identity.' } }
if ($ShortcutName -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$' -or $ShortcutName.EndsWith('.') -or $ShortcutName.EndsWith(' ')) { throw 'Invalid shortcut name.' }
if ($AppMutex -notmatch '^Local\\[A-Za-z0-9][A-Za-z0-9._-]{0,99}$') { throw 'Invalid application mutex.' }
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
$uninstallLines = [System.Collections.Generic.List[string]]::new()
$manifest = [System.Collections.Generic.List[string]]::new()
$directories = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
[long]$totalBytes = 0
$files = @(Get-ChildItem -LiteralPath $publishRoot -Recurse -File | Sort-Object FullName)
foreach ($file in $files) {
    Assert-NoReparsePoints $file.FullName
    $relative = $file.FullName.Substring($publishRoot.Length + 1)
    if ($relative.Length -gt 220 -or $relative -match '[<>:"|?*\x00-\x1f]' -or !$seen.Add($relative) -or $relative -in @('Uninstall.exe', '.sarukey-installed-files.txt')) { throw "Unsafe or reserved installer file: $relative" }
    foreach ($part in $relative.Split('\')) { if ($part -in @('.', '..') -or $part.EndsWith('.') -or $part.EndsWith(' ')) { throw 'Invalid payload path.' } }
    $directory = [System.IO.Path]::GetDirectoryName($relative)
    $escaped = Escape-Nsis $relative
    $targetDirectory = if ($directory) { '$INSTDIR\' + (Escape-Nsis $directory) } else { '$INSTDIR' }
    $installLines.Add('Push "$INSTDIR\' + $escaped + '"')
    $installLines.Add('Call ValidatePayloadPath')
    $installLines.Add('ClearErrors')
    $installLines.Add('SetOutPath "' + $targetDirectory + '"')
    $installLines.Add('Call CheckInstallErrors')
    $installLines.Add('ClearErrors')
    $installLines.Add('File "/oname=' + (Escape-Nsis $file.Name) + '" "' + (Escape-Nsis $file.FullName) + '"')
    $installLines.Add('${If} ${Errors}')
    $installLines.Add('  IfSilent +2')
    $installLines.Add('  MessageBox MB_OK|MB_ICONSTOP "$(InstallFailed)"')
    $installLines.Add('  SetErrorLevel 6')
    $installLines.Add('  Abort')
    $installLines.Add('${EndIf}')
    $uninstallLines.Add('Push "$INSTDIR\' + $escaped + '"')
    $uninstallLines.Add('Call un.ValidatePayloadPath')
    $uninstallLines.Add('ClearErrors')
    $uninstallLines.Add('Delete "$INSTDIR\' + $escaped + '"')
    $uninstallLines.Add('${If} ${Errors}')
    $uninstallLines.Add('  IfSilent +2')
    $uninstallLines.Add('  MessageBox MB_OK|MB_ICONSTOP "$(RemoveFailed)"')
    $uninstallLines.Add('  SetErrorLevel 6')
    $uninstallLines.Add('  Abort')
    $uninstallLines.Add('${EndIf}')
    while ($directory) { $null = $directories.Add($directory); $directory = [System.IO.Path]::GetDirectoryName($directory) }
    $manifest.Add($relative)
    $totalBytes += $file.Length
}
foreach ($directory in ($directories | Sort-Object { $_.Length } -Descending)) {
    $uninstallLines.Add('RMDir "$INSTDIR\' + (Escape-Nsis $directory) + '"')
}
$encoding = [System.Text.UTF8Encoding]::new($true)
[System.IO.File]::WriteAllLines((Join-Path $buildDirectory 'install-files.nsh'), $installLines, $encoding)
[System.IO.File]::WriteAllLines((Join-Path $buildDirectory 'uninstall-files.nsh'), $uninstallLines, $encoding)
[System.IO.File]::WriteAllLines((Join-Path $buildDirectory 'installed-files.txt'), $manifest, [System.Text.UTF8Encoding]::new($false))
$arguments = @('/V2', '/NOCD', "/DAPP_VERSION=$Version", "/DOUTPUT_FILE=$outputFile", "/DGENERATED_DIR=$buildDirectory", "/DAPP_ID=$AppId", "/DAPP_MUTEX=$AppMutex", "/DSHORTCUT_NAME=$ShortcutName", "/DINSTALL_FOLDER=$InstallFolderName", ('/DINSTALL_SIZE_KB=' + [math]::Ceiling($totalBytes / 1024)), (Join-Path $repositoryRoot 'installer\SaruKey.nsi'))
& $compiler @arguments
if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $outputFile -PathType Leaf)) { throw 'NSIS installer compilation failed.' }
Write-Output $outputFile
