using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Text;
using System.Text.Json;
using SaruKey.Core.Updates;
using SaruKey.Windows.Updates;

internal static class InstallerIntegrationTests
{
    public static async Task<int> RunAsync(Action<string> report)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Installer integration tests require Windows.");
        var id = Guid.NewGuid().ToString("N");
        var root = Path.Combine(Path.GetTempPath(), "SaruKey-installer-tests-" + id);
        var jobs = new List<string>();
        Directory.CreateDirectory(root);
        var assertions = 0;
        void Assert(bool value, string label)
        {
            if (!value) throw new InvalidOperationException("Installer integration failed: " + label);
            assertions++;
            report("PASS installer integration: " + label);
        }
        try
        {
            var fixture = await BuildFixtureAsync(root);
            foreach (var scenario in new[] { "success", "tampered", "locked-rollback", "busy-mutex" })
            {
                var install = Path.Combine(root, scenario);
                Directory.CreateDirectory(install);
                foreach (var file in Directory.GetFiles(fixture)) File.Copy(file, Path.Combine(install, Path.GetFileName(file)));
                File.WriteAllText(Path.Combine(install, "payload.txt"), "old-payload");
                File.WriteAllText(Path.Combine(install, "locked.txt"), "old-locked");
                File.WriteAllText(Path.Combine(install, "unrelated.txt"), "preserve-me");
                var mutexName = @"Local\SaruKey.UpdaterTest." + Guid.NewGuid().ToString("N");
                File.WriteAllText(Path.Combine(install, "fixture-mutex-name.txt"), mutexName);

                var job = Path.Combine(UpdatePackage.UpdatesRoot, "installer-test-" + id + "-" + scenario);
                UpdatePackage.EnsureNoReparsePoints(job);
                if (Directory.Exists(job) || File.Exists(job)) throw new IOException("Test staging path unexpectedly exists.");
                Directory.CreateDirectory(job);
                jobs.Add(job);
                var stage = Path.Combine(job, "staged");
                var archivePath = Path.Combine(root, scenario + ".zip");
                using (var archive = ZipFile.Open(archivePath, ZipArchiveMode.Create))
                {
                    // Keep the failure target after both a replacement and a newly-created file.
                    foreach (var (name, contents) in new[] { ("payload.txt", "new-payload"), ("new-only.txt", "created-by-update"), ("locked.txt", "new-locked") })
                    {
                        using var writer = new StreamWriter(archive.CreateEntry(name).Open());
                        writer.Write(contents);
                    }
                    foreach (var file in Directory.GetFiles(fixture)) archive.CreateEntryFromFile(file, Path.GetFileName(file));
                }
                await UpdatePackage.ExtractAsync(archivePath, stage, "0.2.0");
                if (scenario == "tampered") File.AppendAllText(Path.Combine(stage, "payload.txt"), "unexpected-edit");

                var exe = Path.Combine(install, "SaruKey.exe");
                using var original = StartHidden(exe, install, ["--wait"]);
                Process? helper = null;
                FileStream? locked = null;
                Mutex? busyMutex = null;
                try
                {
                    await WaitUntilAsync(() => File.Exists(Path.Combine(install, "fixture-ready.txt")), "fixture startup");
                    var script = (string)typeof(UpdateInstaller).GetField("HelperScript", BindingFlags.NonPublic | BindingFlags.Static)!.GetRawConstantValue()!;
                    var scriptPath = Path.Combine(job, "apply-update.ps1");
                    var configPath = Path.Combine(job, "install-request.json");
                    File.WriteAllText(scriptPath, script, new UTF8Encoding(true));
                    File.WriteAllText(configPath, JsonSerializer.Serialize(new
                    {
                        StagedDirectory = stage, InstallDirectory = install, ExePath = exe,
                        ProcessId = original.Id, ProcessStartTicks = original.StartTime.ToUniversalTime().Ticks
                    }));
                    if (scenario == "locked-rollback")
                        locked = new FileStream(Path.Combine(install, "locked.txt"), FileMode.Open, FileAccess.Read, FileShare.Read);
                    if (scenario == "busy-mutex")
                        busyMutex = new Mutex(false, mutexName); // Simulates setup keeping the same named lock alive after app exit.
                    helper = StartHidden(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe"), job,
                        ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath, "-Config", configPath, "-NonInteractive", "-AppMutex", mutexName], redirect: true);
                    var output = helper.StandardOutput.ReadToEndAsync();
                    var error = helper.StandardError.ReadToEndAsync();
                    if (scenario != "tampered")
                    {
                        await Task.Delay(700);
                        Assert(!helper.HasExited && File.ReadAllText(Path.Combine(install, "payload.txt")) == "old-payload", scenario + " waits for the original process");
                        File.WriteAllText(Path.Combine(install, "fixture-exit.txt"), "exit");
                        await original.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
                    }
                    await helper.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
                    var helperOutput = await output + await error;
                    var result = File.Exists(Path.Combine(job, "install-result.txt")) ? File.ReadAllText(Path.Combine(job, "install-result.txt")) : helperOutput;
                    Assert(File.ReadAllText(Path.Combine(install, "unrelated.txt")) == "preserve-me", scenario + " preserves unrelated files");
                    if (scenario == "success")
                    {
                        Assert(helper.ExitCode == 0 && result.StartsWith("Updated to 0.2.0", StringComparison.Ordinal), "successful replacement: " + result);
                        Assert(File.ReadAllText(Path.Combine(install, "payload.txt")) == "new-payload", "updated content installed");
                        Assert(File.ReadAllText(Path.Combine(job, "backup", "payload.txt")) == "old-payload", "original content backed up");
                        Assert(File.Exists(Path.Combine(install, "new-only.txt")), "new package file installed");
                        await AssertRestartAsync(install, "new-payload", Assert);
                    }
                    else if (scenario == "tampered")
                    {
                        Assert(helper.ExitCode == 1 && result.Contains("checksum mismatch", StringComparison.OrdinalIgnoreCase), "tampered staging rejected: " + result);
                        Assert(!original.HasExited, "tampered update leaves original process running");
                        Assert(!Directory.Exists(Path.Combine(job, "backup")) && !File.Exists(Path.Combine(install, "new-only.txt")) && File.ReadAllText(Path.Combine(install, "payload.txt")) == "old-payload", "tampered update changes no installed files");
                    }
                    else if (scenario == "locked-rollback")
                    {
                        Assert(helper.ExitCode == 1 && result.Contains("Rollback completed.", StringComparison.Ordinal) && !result.Contains("Rollback errors:", StringComparison.Ordinal), "locked-file failure rolls back: " + result);
                        Assert(File.ReadAllText(Path.Combine(install, "payload.txt")) == "old-payload", "earlier replacement restored");
                        Assert(File.ReadAllText(Path.Combine(install, "locked.txt")) == "old-locked", "locked original preserved");
                        Assert(!File.Exists(Path.Combine(install, "new-only.txt")), "new file removed during rollback");
                        await AssertRestartAsync(install, "old-payload", Assert);
                    }
                    else
                    {
                        Assert(helper.ExitCode == 1 && result.Contains("SaruKey or setup is running", StringComparison.Ordinal), "busy setup mutex rejects update: " + result);
                        Assert(!Directory.Exists(Path.Combine(job, "backup")) && !File.Exists(Path.Combine(install, "new-only.txt")) && File.ReadAllText(Path.Combine(install, "payload.txt")) == "old-payload", "busy mutex changes no installed files or backup");
                        Assert(!File.Exists(Path.Combine(install, "fixture-restarted.txt")) && !File.Exists(Path.Combine(install, "fixture-mutex-busy.txt")), "busy mutex does not launch a competing application");
                    }
                }
                finally
                {
                    locked?.Dispose();
                    busyMutex?.Dispose();
                    if (helper is not null) { await StopOwnedProcessAsync(helper); helper.Dispose(); }
                    await StopOwnedProcessAsync(original);
                }
            }
        }
        finally
        {
            foreach (var job in jobs) DeleteOwnedDirectory(job, UpdatePackage.UpdatesRoot, "installer-test-" + id + "-");
            DeleteOwnedDirectory(root, Path.GetTempPath(), "SaruKey-installer-tests-" + id);
        }
        return assertions;
    }

    private static async Task<string> BuildFixtureAsync(string root)
    {
        var build = Path.Combine(root, "fixture-build");
        Directory.CreateDirectory(build);
        File.WriteAllText(Path.Combine(build, "Fixture.csproj"), """
            <Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>
              <OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><AssemblyName>SaruKey</AssemblyName>
              <ImplicitUsings>enable</ImplicitUsings><RestoreSources>$(MSBuildProjectDirectory)</RestoreSources><NuGetAudit>false</NuGetAudit>
            </PropertyGroup></Project>
            """);
        File.WriteAllText(Path.Combine(build, "Program.cs"), """
            using System.Diagnostics;
            var directory = AppContext.BaseDirectory;
            var mutexName = File.ReadAllText(Path.Combine(directory, "fixture-mutex-name.txt"));
            using var applicationMutex = new Mutex(false, mutexName, out var first);
            if (!first)
            {
                File.WriteAllText(Path.Combine(directory, "fixture-mutex-busy.txt"), "restart attempted before mutex release");
                return;
            }
            if (args.Contains("--wait"))
            {
                File.WriteAllText(Path.Combine(directory, "fixture-ready.txt"), "ready");
                var limit = Stopwatch.StartNew();
                while (!File.Exists(Path.Combine(directory, "fixture-exit.txt")) && limit.Elapsed < TimeSpan.FromSeconds(60)) Thread.Sleep(20);
                return;
            }
            var marker = File.ReadAllText(Path.Combine(directory, "payload.txt")) + "\n" + Environment.ProcessId;
            File.WriteAllText(Path.Combine(directory, "fixture-restarted.txt"), marker);
            """);
        using var process = StartHidden("dotnet", build, ["build", "Fixture.csproj", "-c", "Release", "--nologo"], redirect: true);
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(45)); }
        finally { await StopOwnedProcessAsync(process); }
        if (process.ExitCode != 0) throw new InvalidOperationException("Could not build the local test-only executable: " + await output + await error);
        return Path.Combine(build, "bin", "Release", "net10.0");
    }

    private static Process StartHidden(string file, string workingDirectory, string[] arguments, bool redirect = false)
    {
        var start = new ProcessStartInfo(file)
        {
            WorkingDirectory = workingDirectory, UseShellExecute = false, CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden, RedirectStandardOutput = redirect, RedirectStandardError = redirect
        };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        start.Environment["CI"] = "true";
        start.Environment["PYTHONUTF8"] = "1";
        start.Environment["PYTHONIOENCODING"] = "utf-8";
        start.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1";
        return Process.Start(start) ?? throw new IOException("Could not start the owned test process.");
    }

    private static async Task AssertRestartAsync(string install, string expected, Action<bool, string> assert)
    {
        var marker = Path.Combine(install, "fixture-restarted.txt");
        await WaitUntilAsync(() => File.Exists(marker) && File.ReadAllText(marker).Split('\n').Length == 2, "fixture restart");
        var lines = File.ReadAllLines(marker);
        assert(lines[0] == expected, "restarted fixture observes " + expected);
        assert(!File.Exists(Path.Combine(install, "fixture-mutex-busy.txt")), "update mutex released before application restart");
        if (int.TryParse(lines[1], out var pid))
        {
            try
            {
                using var process = Process.GetProcessById(pid);
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
            }
            catch (ArgumentException) { /* The test fixture has already exited. */ }
        }
    }

    private static async Task WaitUntilAsync(Func<bool> predicate, string phase)
    {
        var limit = Stopwatch.StartNew();
        while (!predicate())
        {
            if (limit.Elapsed > TimeSpan.FromSeconds(10)) throw new TimeoutException(phase);
            await Task.Delay(30);
        }
    }

    private static async Task StopOwnedProcessAsync(Process process)
    {
        if (process.HasExited) return;
        process.Kill(entireProcessTree: true);
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
    }

    private static void DeleteOwnedDirectory(string path, string permittedParent, string expectedNamePrefix)
    {
        var full = Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar);
        var parent = Path.GetFullPath(permittedParent).TrimEnd(Path.DirectorySeparatorChar);
        if (!string.Equals(Path.GetDirectoryName(full), parent, StringComparison.OrdinalIgnoreCase) ||
            !Path.GetFileName(full).StartsWith(expectedNamePrefix, StringComparison.Ordinal)) throw new IOException("Unsafe test cleanup path.");
        if (!Directory.Exists(full)) return;
        UpdatePackage.EnsureNoReparsePoints(full);
        foreach (var entry in Directory.EnumerateFileSystemEntries(full, "*", SearchOption.AllDirectories)) UpdatePackage.EnsureNoReparsePoints(entry);
        Directory.Delete(full, recursive: true);
    }
}
