param(
    [Parameter(Mandatory=$true)][string]$NsisPath,
    [Parameter(Mandatory=$true)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
$env:CI = 'true'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$artifactRoot = [IO.Path]::GetFullPath((Join-Path $repositoryRoot 'artifacts')).TrimEnd('\')
$probeRoot = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')
if (!$probeRoot.StartsWith($artifactRoot + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'The update mode fixture must be inside repository artifacts.' }
for ($ancestor = $probeRoot; $ancestor; $ancestor = [IO.Path]::GetDirectoryName($ancestor)) {
    if ((Test-Path -LiteralPath $ancestor) -and ((Get-Item -LiteralPath $ancestor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Linked update mode fixture path.' }
}
if (Test-Path -LiteralPath $probeRoot) { throw 'Preserve the existing update mode fixture and use a new output directory.' }
if (!(Test-Path -LiteralPath $NsisPath -PathType Leaf)) { throw 'The resolved NSIS compiler is missing.' }
New-Item -ItemType Directory -Path $probeRoot | Out-Null

# Execute the production argument parser, not a second implementation of it.
# This fixture requests no elevation and exits in .onInit before any sections.
# Its only output is a text file beside its executable in this isolated folder.
$source = Get-Content -LiteralPath (Join-Path $repositoryRoot 'installer\SaruKey.nsi') -Raw
$parser = [regex]::Matches($source, '(?ms)^Function InitializeUpdateMode\r?\n.*?^FunctionEnd')
if ($parser.Count -ne 1) { throw 'Expected exactly one production update mode parser.' }
$executable = Join-Path $probeRoot 'ModeProbe.exe'
$fixture = @'
Unicode true
RequestExecutionLevel user
SilentInstall normal
!include "LogicLib.nsh"
Name "SaruKey update mode probe"
OutFile "@@OUTPUT@@"
Var UpdateMode
@@PARSER@@
Function .onInit
  Call InitializeUpdateMode
  ${If} ${Errors}
    SetErrorLevel 3
    Quit
  ${EndIf}
  FileOpen $6 "$EXEDIR\result.txt" w
  FileWrite $6 "$UpdateMode,"
  IfSilent is_silent is_normal
  is_silent:
    FileWrite $6 "1"
    Goto mode_written
  is_normal:
    FileWrite $6 "0"
  mode_written:
  FileClose $6
  SetErrorLevel 0
  Quit
FunctionEnd
Section
SectionEnd
'@
$fixture = $fixture.Replace('@@OUTPUT@@', $executable.Replace('$', '$$')).Replace('@@PARSER@@', $parser[0].Value)
$script = Join-Path $probeRoot 'ModeProbe.nsi'
[IO.File]::WriteAllText($script, $fixture, [Text.UTF8Encoding]::new($true))
& $NsisPath /V2 /NOCD $script
if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $executable -PathType Leaf)) { throw 'Update mode fixture compilation failed.' }

$cases = @(
    @('', '0,0'),
    @('/UPDATE', '1,1'),
    @('"/UPDATE"', '1,1'),
    @('/UPDATE-extra', '0,0'),
    @('/EXTRA=/UPDATE', '0,0'),
    @('/AUTOMATED', '0,0'),
    @('/update', '0,0'),
    @('/S /UPDATE', '1,1'),
    @('/UPDATE /S', '1,1'),
    @('--notes "/UPDATE inside"', '0,0'),
    @('/S', '0,1')
)
$resultPath = Join-Path $probeRoot 'result.txt'
foreach ($case in $cases) {
    if (Test-Path -LiteralPath $resultPath) { Remove-Item -LiteralPath $resultPath }
    $start = [Diagnostics.ProcessStartInfo]::new($executable)
    $start.Arguments = $case[0]
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
    $process = [Diagnostics.Process]::Start($start)
    try {
        if (!$process.WaitForExit(10000)) { $process.Kill(); throw 'Update mode fixture timed out.' }
        $actual = if (Test-Path -LiteralPath $resultPath) { [IO.File]::ReadAllText($resultPath) } else { '' }
        if ($process.ExitCode -ne 0 -or $actual -ne $case[1]) { throw "Wrong update mode for [$($case[0])]: exit $($process.ExitCode), result [$actual]." }
        Write-Output "PASS update mode: [$($case[0])] -> $actual"
    } finally { $process.Dispose() }
}
Write-Output "All $($cases.Count) NSIS update mode checks passed. The fixture performed no installer sections, elevation, services or machine settings changes."
