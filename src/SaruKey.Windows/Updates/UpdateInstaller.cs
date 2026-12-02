using System.Diagnostics;
using System.Text;
using System.Text.Json;
using SaruKey.Core.Updates;

namespace SaruKey.Windows.Updates;

public static class UpdateInstaller
{
    public static void Launch(string stagedDirectory, string installDirectory, string exePath)
    {
        stagedDirectory = Path.GetFullPath(stagedDirectory).TrimEnd(Path.DirectorySeparatorChar);
        installDirectory = Path.GetFullPath(installDirectory).TrimEnd(Path.DirectorySeparatorChar);
        exePath = Path.GetFullPath(exePath);
        var updateRoot = Path.GetFullPath(UpdatePackage.UpdatesRoot).TrimEnd(Path.DirectorySeparatorChar);
        if (!stagedDirectory.StartsWith(updateRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
            !Path.GetFileName(stagedDirectory).Equals("staged", StringComparison.Ordinal) ||
            !exePath.Equals(Path.Combine(installDirectory, "SaruKey.exe"), StringComparison.OrdinalIgnoreCase) ||
            !exePath.Equals(Environment.ProcessPath, StringComparison.OrdinalIgnoreCase) ||
            installDirectory.StartsWith(updateRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("更新対象は現在実行中の SaruKey.exe である必要があります。");
        UpdatePackage.EnsureNoReparsePoints(stagedDirectory);
        UpdatePackage.EnsureNoReparsePoints(installDirectory);
        var manifest = UpdatePackage.ValidateStagedDirectory(stagedDirectory);
        foreach (var file in manifest.Files) UpdatePackage.EnsureNoReparsePoints(UpdatePackage.ContainedPath(installDirectory, file.Path));
        var job = Directory.GetParent(stagedDirectory)!.FullName;
        var script = Path.Combine(job, "apply-update.ps1");
        var config = Path.Combine(job, "install-request.json");
        var request = new { StagedDirectory = stagedDirectory, InstallDirectory = installDirectory, ExePath = exePath,
            ProcessId = Environment.ProcessId, ProcessStartTicks = Process.GetCurrentProcess().StartTime.ToUniversalTime().Ticks };
        using (var writer = new StreamWriter(new FileStream(script, FileMode.CreateNew, FileAccess.Write, FileShare.None), new UTF8Encoding(true)))
            writer.Write(HelperScript);
        using (var writer = new StreamWriter(new FileStream(config, FileMode.CreateNew, FileAccess.Write, FileShare.None), new UTF8Encoding(false)))
            writer.Write(JsonSerializer.Serialize(request));
        var start = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe"),
            UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden,
            WorkingDirectory = job
        };
        foreach (var argument in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-Config", config }) start.ArgumentList.Add(argument);
        using var helper = Process.Start(start) ?? throw new InvalidOperationException("更新ヘルパーを開始できませんでした。");
    }

    private const string HelperScript = """
        param([Parameter(Mandatory=$true)][string]$Config, [switch]$NonInteractive,
            [string]$AppMutex = 'Local\SaruKey.Desktop')
        $ErrorActionPreference = 'Stop'
        Set-StrictMode -Version Latest
        # A PowerShell 7 parent can pass module paths incompatible with Windows PowerShell 5.1.
        # Load only the system modules of this helper's own PowerShell, without changing global settings.
        $env:PSModulePath = [System.IO.Path]::Combine($PSHOME, 'Modules')
        $changedFiles = [System.Collections.Generic.List[object]]::new()
        $preparedFiles = [System.Collections.Generic.List[object]]::new()
        $restartAllowed = $false
        $updateMutex = $null
        $failureMessage = $null
        $exitCode = 0
        $jobDirectory = [System.IO.Path]::GetFullPath($PSScriptRoot)
        $logPath = Join-Path $jobDirectory 'install-result.txt'
        function Get-Sha256([string]$path) {
            $stream = [System.IO.File]::OpenRead($path)
            $algorithm = [System.Security.Cryptography.SHA256]::Create()
            try { return [System.BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-', '') }
            finally { $algorithm.Dispose(); $stream.Dispose() }
        }
        function Assert-NoLinks([string]$path) {
            $current = [System.IO.Path]::GetFullPath($path)
            while ($current) {
                if (Test-Path -LiteralPath $current) {
                    if ((Get-Item -Force -LiteralPath $current).Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw 'Linked paths are not allowed.' }
                }
                $current = [System.IO.Path]::GetDirectoryName($current)
            }
        }
        function Resolve-Contained([string]$root, [string]$relative) {
            if ([string]::IsNullOrWhiteSpace($relative) -or $relative.Length -gt 220 -or [System.IO.Path]::IsPathRooted($relative)) { throw 'Invalid relative path.' }
            foreach ($part in $relative.Replace('\','/').Split('/')) {
                if (!$part -or $part -eq '.' -or $part -eq '..' -or $part -match '[<>:"|?*\x00-\x1f]' -or $part.EndsWith('.') -or $part.EndsWith(' ') -or $part -match '^(CON|PRN|AUX|NUL|CLOCK\$|COM[0-9]|LPT[0-9])(\.|$)') { throw 'Unsafe update filename.' }
            }
            $rootFull = [System.IO.Path]::GetFullPath($root).TrimEnd('\')
            $result = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($rootFull, $relative.Replace('/','\')))
            if (!$result.StartsWith($rootFull + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Path leaves the designated directory.' }
            Assert-NoLinks $result
            return $result
        }
        try {
            if ($AppMutex -notmatch '^Local\\SaruKey\.(Desktop|UpdaterTest\.[0-9a-f]{32})$') { throw 'Unexpected application mutex name.' }
            Assert-NoLinks $jobDirectory
            $expectedConfig = Join-Path $jobDirectory 'install-request.json'
            if (![System.IO.Path]::GetFullPath($Config).Equals($expectedConfig, [StringComparison]::OrdinalIgnoreCase)) { throw 'Unexpected installer configuration path.' }
            Assert-NoLinks $Config
            $request = Get-Content -Raw -LiteralPath $Config | ConvertFrom-Json
            $stage = [System.IO.Path]::GetFullPath($request.StagedDirectory).TrimEnd('\')
            $install = [System.IO.Path]::GetFullPath($request.InstallDirectory).TrimEnd('\')
            $exe = [System.IO.Path]::GetFullPath($request.ExePath)
            $updatesRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'SaruKey\updates'
            if (!$jobDirectory.StartsWith($updatesRoot + '\', [StringComparison]::OrdinalIgnoreCase) -or !$stage.Equals((Join-Path $jobDirectory 'staged'), [StringComparison]::OrdinalIgnoreCase)) { throw 'Unexpected staging directory.' }
            if (!$exe.Equals((Join-Path $install 'SaruKey.exe'), [StringComparison]::OrdinalIgnoreCase) -or $install.StartsWith($updatesRoot + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Unexpected executable path.' }
            Assert-NoLinks $stage
            Assert-NoLinks $install
            $manifestPath = Join-Path $stage '.sarukey-update-manifest.json'
            Assert-NoLinks $manifestPath
            if ((Get-Item -LiteralPath $manifestPath).Length -gt 2097152) { throw 'Update manifest is too large.' }
            $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
            if (@($manifest.Files).Count -lt 1 -or @($manifest.Files).Count -gt 5000) { throw 'Invalid update manifest.' }
            $backup = Join-Path $jobDirectory 'backup'
            if (Test-Path -LiteralPath $backup) { throw 'An installation has already been attempted for this update.' }
            $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            [long]$expandedBytes = 0
            foreach ($file in $manifest.Files) {
                if (!$seen.Add($file.Path) -or $file.Path -eq '.sarukey-update-manifest.json' -or $file.Sha256 -notmatch '^[0-9A-Fa-f]{64}$') { throw 'Invalid update file.' }
                $source = Resolve-Contained $stage $file.Path
                $destination = Resolve-Contained $install $file.Path
                if (!(Test-Path -LiteralPath $source -PathType Leaf) -or (Test-Path -LiteralPath $destination -PathType Container)) { throw 'Missing source or conflicting destination.' }
                $expandedBytes += (Get-Item -LiteralPath $source).Length
                if ($expandedBytes -gt 524288000) { throw 'Update is too large.' }
                if ((Get-Sha256 $source) -ne $file.Sha256) { throw 'Staged update checksum mismatch.' }
                $preparedFiles.Add([pscustomobject]@{ Source=$source; Destination=$destination; Relative=$file.Path; Existed=(Test-Path -LiteralPath $destination -PathType Leaf); Sha256=$file.Sha256 })
            }
            if (!$seen.Contains('SaruKey.exe')) { throw 'The update has no SaruKey.exe.' }
            $originalExeHash = Get-Sha256 $exe
            $oldProcess = Get-Process -Id ([int]$request.ProcessId) -ErrorAction SilentlyContinue
            if ($oldProcess) {
                if ($oldProcess.StartTime.ToUniversalTime().Ticks -ne [long]$request.ProcessStartTicks) { throw 'The application process identity changed.' }
                if (!$oldProcess.WaitForExit(120000)) { throw 'SaruKey did not exit. No files were replaced.' }
            }
            # The application and NSIS use the existence of this named mutex as their lock.
            # Acquire only after the original process exits, and fail closed if setup or another
            # application has already entered. Hold the handle through all writes and rollback.
            $created = $false
            $updateMutex = [System.Threading.Mutex]::new($false, $AppMutex, [ref]$created)
            if (!$created) {
                $updateMutex.Dispose(); $updateMutex = $null
                throw 'SaruKey or setup is running. No files were replaced.'
            }
            Assert-NoLinks $exe
            if ((Get-Sha256 $exe) -ne $originalExeHash) { throw 'The installed application changed while waiting. No files were replaced.' }
            foreach ($file in $preparedFiles) {
                Assert-NoLinks $file.Destination
                if (Test-Path -LiteralPath $file.Destination -PathType Container) { throw 'An update destination became a directory.' }
                $file.Existed = Test-Path -LiteralPath $file.Destination -PathType Leaf
            }
            $restartAllowed = $true
            New-Item -ItemType Directory -Path $backup | Out-Null
            foreach ($file in $preparedFiles) {
                if ($file.Existed) {
                    $saved = Resolve-Contained $backup $file.Relative
                    New-Item -ItemType Directory -Force -Path ([System.IO.Path]::GetDirectoryName($saved)) | Out-Null
                    Assert-NoLinks $file.Destination
                    Copy-Item -LiteralPath $file.Destination -Destination $saved
                }
            }
            foreach ($file in $preparedFiles) {
                Assert-NoLinks $file.Source
                Assert-NoLinks $file.Destination
                if ((Get-Sha256 $file.Source) -ne $file.Sha256) { throw 'Staged update changed during installation.' }
                New-Item -ItemType Directory -Force -Path ([System.IO.Path]::GetDirectoryName($file.Destination)) | Out-Null
                Assert-NoLinks $file.Destination
                $changedFiles.Add($file)
                Copy-Item -LiteralPath $file.Source -Destination $file.Destination -Force
                if ((Get-Sha256 $file.Destination) -ne $file.Sha256) { throw 'Installed update checksum mismatch.' }
            }
            [System.IO.File]::WriteAllText($logPath, 'Updated to ' + $manifest.Version)
        } catch {
            $failure = $_.Exception.Message
            $rollbackFailures = [System.Collections.Generic.List[string]]::new()
            for ($i = $changedFiles.Count - 1; $i -ge 0; $i--) {
                $file = $changedFiles[$i]
                try {
                    Assert-NoLinks $file.Destination
                    if ($file.Existed) {
                        $saved = Resolve-Contained $backup $file.Relative
                        # A failed replacement may leave the original file untouched (for example, a sharing violation).
                        # Avoid reporting a second failure when an unchanged, locked original already matches its backup.
                        if (!(Test-Path -LiteralPath $file.Destination -PathType Leaf) -or (Get-Sha256 $saved) -ne (Get-Sha256 $file.Destination)) {
                            Copy-Item -LiteralPath $saved -Destination $file.Destination -Force
                        }
                    } elseif (Test-Path -LiteralPath $file.Destination -PathType Leaf) {
                        Remove-Item -Force -LiteralPath $file.Destination
                    }
                } catch { $rollbackFailures.Add($_.Exception.Message) }
            }
            $message = 'Update failed: ' + $failure
            if ($rollbackFailures.Count) { $message += "`r`nRollback errors: " + ($rollbackFailures -join '; ') }
            elseif ($changedFiles.Count) { $message += "`r`nRollback completed." }
            [System.IO.File]::WriteAllText($logPath, $message)
            $failureMessage = $message
            $restartAllowed = $restartAllowed -and $rollbackFailures.Count -eq 0 -and (Test-Path -LiteralPath $exe -PathType Leaf)
            $exitCode = 1
        } finally {
            if ($updateMutex) { $updateMutex.Dispose(); $updateMutex = $null }
        }
        # Relaunch only after releasing the shared lock. A relaunch failure must never start a
        # rollback outside that lock, when setup could already be operating on the installation.
        if ($restartAllowed) {
            try {
                Start-Process -FilePath $exe -WorkingDirectory $install -WindowStyle Hidden | Out-Null
            } catch {
                $failureMessage = 'The application files are ready, but SaruKey could not restart: ' + $_.Exception.Message
                [System.IO.File]::WriteAllText($logPath, $failureMessage)
                $exitCode = 1
            }
        }
        if ($failureMessage -and !$NonInteractive) {
            Add-Type -AssemblyName System.Windows.Forms
            [System.Windows.Forms.MessageBox]::Show($failureMessage + "`r`n" + $logPath, 'SaruKey update', 'OK', 'Error') | Out-Null
        }
        if ($exitCode -ne 0) { exit $exitCode }
        """;
}
