using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Microsoft.Win32;

namespace SaruKey.Setup;

internal static class Program
{
    private static readonly string InstallRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SaruKey");
    private static readonly string DataRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SaruKey");
    private static string? logPath;
    private static int Main(string[] args)
    {
        try
        {
            if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess) throw new PlatformNotSupportedException("64-bit Windows is required.");
            using var identity = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) throw new UnauthorizedAccessException("Run the SaruKey setup as administrator.");
            if (args.Length == 0 || args[0] is not ("install" or "uninstall")) throw new ArgumentException("Use install --payload <directory> or uninstall.");
            using var mutex = new Mutex(false, @"Global\SaruKey.Setup.v2");
            if (!mutex.WaitOne(0)) throw new InvalidOperationException("Another SaruKey setup is running.");
            try
            {
                SafePaths.NoLinks(InstallRoot); SafePaths.NoLinks(DataRoot);
                // This root is not used by the receiver. Its child remains protected
                // even after the receiver receives traverse access to ProgramData.
                MachineResources.CheckProtectedOwner(DataRoot);
                MachineResources.ProtectDirectory(DataRoot, MachineResources.ReceiverSid);
                var setupRoot = Path.Combine(DataRoot, "Setup"); MachineResources.ProtectDirectory(setupRoot, null);
                logPath = Path.Combine(setupRoot, "setup.log");
                if (args[0] == "install")
                {
                    var index = Array.IndexOf(args, "--payload");
                    if (index < 0 || index + 1 >= args.Length) throw new ArgumentException("Missing payload directory.");
                    Install(Path.GetFullPath(args[index + 1]), args.Contains("--desktop"), args.Contains("--enable-sas"), args.Contains("--update"));
                }
                else Uninstall();
            }
            finally { mutex.ReleaseMutex(); }
            return 0;
        }
        catch (Exception e) { Log(e.ToString()); Console.Error.WriteLine(e.Message); return 1; }
    }
    private static void Install(string payloadRoot, bool desktop, bool enableSas, bool update)
    {
        using var services = new ServiceManager(InstallRoot);
        var registrations = new[] { services.Snapshot(ServiceManager.Broker), services.Snapshot(ServiceManager.Receiver) };
        var registry = MachineResources.ReadRegistration();
        if (update && registry is null) throw new InvalidOperationException("更新対象のSaruKeyが見つかりません。初回はインストーラを通常起動してください。");
        MachineResources.VerifyRuntimeTree(InstallRoot);
        if (registry is null && Directory.Exists(InstallRoot) && Directory.EnumerateFileSystemEntries(InstallRoot).Any()) throw new InvalidOperationException("An unregistered nonempty installation directory already exists.");
        if (registry is not null)
        {
            using var machine = MachineResources.Machine; using var key = machine.OpenSubKey(MachineResources.AppKey);
            if (key?.GetValue("InstallLocation") is not string location || !location.Equals(InstallRoot, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Unexpected installation registration.");
        }
        var firewall = Integration.ReadFirewall(InstallRoot);
        var workRoot = Path.Combine(DataRoot, "Setup", "transaction-" + Guid.NewGuid().ToString("N"));
        var transaction = new FileTransaction(InstallRoot, workRoot, protectFiles: true);
        var payload = transaction.Stage(payloadRoot);
        foreach (var required in new[] { "SaruKey.exe", "SaruKey.Setup.exe", "SaruKey.Broker.exe", "SaruKey.Receiver.exe", "SaruKey.InputAgent.exe", "Uninstall.exe" })
            if (!payload.Files.Any(x => x.Path.Equals(required, StringComparison.OrdinalIgnoreCase))) throw new InvalidDataException("Required program missing: " + required);
        var installedExe = Path.Combine(InstallRoot, "SaruKey.exe");
        if (File.Exists(installedExe) && Version.TryParse(FileVersionInfo.GetVersionInfo(installedExe).FileVersion, out var installedVersion) && installedVersion > new Version(payload.Version + ".0")) throw new InvalidOperationException("A newer executable is installed.");
        transaction.Backup(payload);
        File.WriteAllText(Path.Combine(workRoot, "service-registrations.json"), JsonSerializer.Serialize(registrations, Payload.JsonOptions));
        File.WriteAllText(Path.Combine(workRoot, "firewall.json"), JsonSerializer.Serialize(firewall, Payload.JsonOptions));
        File.WriteAllText(Path.Combine(workRoot, "registration.json"), JsonSerializer.Serialize(registry, Payload.JsonOptions));
        var sasBefore = MachineResources.CaptureSas(DataRoot);
        var sasWritten = false;
        var links = new[] { Integration.MenuPath, Integration.DesktopPath };
        var linkBytes = links.ToDictionary(x => x, x => File.Exists(x) ? File.ReadAllBytes(x) : null);
        using var machineKey = MachineResources.Machine;
        using var oldRun = machineKey.OpenSubKey(MachineResources.RunKey);
        var previousRun = oldRun?.GetValue("SaruKeyReceiverUi") as string;
        WaitForAppExit(); // Setup is already elevated; old receiver remains available until now.
        try
        {
            Log("Stopping owned services after staging and administrator consent.");
            services.Stop(ServiceManager.Receiver); services.Stop(ServiceManager.Broker);
            transaction.Apply(payload);
            services.Configure();
            MachineResources.GrantRuntimeRead(InstallRoot, payload);
            MachineResources.VerifyRuntimeTree(InstallRoot);
            MachineResources.ProvisionCertificate(DataRoot);
            Integration.SetFirewall(InstallRoot);
            if (enableSas) sasWritten = MachineResources.EnableSas(DataRoot, sasBefore);
            services.Start(ServiceManager.Broker); services.Start(ServiceManager.Receiver);
            WaitReceiverHealth(services).GetAwaiter().GetResult();
            Integration.Shortcut(Integration.MenuPath, InstallRoot, true);
            if (desktop) Integration.Shortcut(Integration.DesktopPath, InstallRoot, true);
            MachineResources.Register(InstallRoot, payload.Version);
            File.WriteAllText(Path.Combine(workRoot, "committed"), payload.Version);
            Log("Installation committed: " + payload.Version);
        }
        catch (Exception error)
        {
            Log("Installation failed; restoring protected backup: " + error);
            var failures = new List<Exception> { error };
            void Recover(Action action) { try { action(); } catch (Exception e) { failures.Add(e); Log("Rollback step failed: " + e); } }
            Recover(() => services.Stop(ServiceManager.Receiver)); Recover(() => services.Stop(ServiceManager.Broker));
            Recover(transaction.Rollback);
            Recover(() => { if (File.Exists(Path.Combine(InstallRoot, Payload.ManifestName))) MachineResources.GrantRuntimeRead(InstallRoot, Payload.Read(InstallRoot)); });
            foreach (var registration in registrations) Recover(() => services.Set(registration));
            Recover(() => Integration.RestoreFirewall(InstallRoot, firewall));
            Recover(() => MachineResources.RestoreRegistration(registry));
            Recover(() => { using var key = machineKey.CreateSubKey(MachineResources.RunKey, true); if (previousRun is null) key.DeleteValue("SaruKeyReceiverUi", false); else key.SetValue("SaruKeyReceiverUi", previousRun); });
            foreach (var pair in linkBytes) Recover(() => { SafePaths.NoLinks(pair.Key); if (pair.Value is null) Integration.Shortcut(pair.Key, InstallRoot, false); else File.WriteAllBytes(pair.Key, pair.Value); });
            if (sasWritten) Recover(() => MachineResources.RestoreSasAttempt(DataRoot, sasBefore));
            foreach (var registration in registrations.Where(x => x.Exists && x.WasRunning)) Recover(() => services.Start(registration.Name));
            // Restart the restored application only when every rollback step succeeded.
            // The installer still reports the original failure and retains its log.
            if (update && failures.Count == 1) RestartApplicationAfterUpdate(committed: false);
            throw new AggregateException("Setup failed. See the protected setup log and retained transaction backup.", failures);
        }
        // App restart is outside the install transaction: a missing Explorer shell
        // must not roll back an already committed and healthy service update.
        if (update) RestartApplicationAfterUpdate(committed: true);
    }
    private static void RestartApplicationAfterUpdate(bool committed)
    {
        try
        {
            InteractiveAppRestart.Restart(InstallRoot);
            Log(committed ? "Updated application restarted as the desktop user." : "Restored application restarted as the desktop user.");
        }
        catch (Exception error)
        {
            Log("Application restart skipped; manual launch is required: " + error);
            if (committed)
                MessageBoxW(0, "更新は完了しましたが、SaruKeyを自動で開けませんでした。スタートメニューから起動してください。\n詳細: C:\\ProgramData\\SaruKey\\Setup\\setup.log",
                    "SaruKey — 更新完了", 0x30);
        }
    }
    private static void Uninstall()
    {
        using var services = new ServiceManager(InstallRoot);
        _ = services.Snapshot(ServiceManager.Broker); _ = services.Snapshot(ServiceManager.Receiver);
        _ = Payload.Read(InstallRoot); // Validate complete ownership before stopping anything.
        using (var machine = MachineResources.Machine) using (var key = machine.OpenSubKey(MachineResources.AppKey))
            if (key?.GetValue("InstallLocation") is not string location || !location.Equals(InstallRoot, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Unexpected uninstall path.");
        WaitForAppExit();
        services.Stop(ServiceManager.Receiver); services.Stop(ServiceManager.Broker);
        Integration.RestoreFirewall(InstallRoot, []);
        MachineResources.RestoreOwnedSas(DataRoot);
        FileTransaction.RemoveOwned(InstallRoot);
        services.Set(new(ServiceManager.Receiver, false, "", "", 0, 0, 0, "", "", 0, false));
        services.Set(new(ServiceManager.Broker, false, "", "", 0, 0, 0, "", "", 0, false));
        Integration.Shortcut(Integration.MenuPath, InstallRoot, false); Integration.Shortcut(Integration.DesktopPath, InstallRoot, false);
        MachineResources.Unregister(InstallRoot);
        Log("Uninstalled owned binaries/services; machine trust and user settings retained.");
    }
    private static void WaitForAppExit()
    {
        var deadline = DateTime.UtcNow.AddSeconds(20);
        do
        {
            var active = false;
            foreach (var process in Process.GetProcessesByName("SaruKey"))
            {
                using (process)
                {
                    try { active |= string.Equals(process.MainModule?.FileName, Path.Combine(InstallRoot, "SaruKey.exe"), StringComparison.OrdinalIgnoreCase); }
                    catch (InvalidOperationException) { }
                    catch (System.ComponentModel.Win32Exception) { throw new InvalidOperationException("Cannot inspect a running SaruKey process. Exit SaruKey in every session and retry setup."); }
                }
            }
            if (!active) return;
            Thread.Sleep(250);
        } while (DateTime.UtcNow < deadline);
        throw new InvalidOperationException("Exit SaruKey from the tray menu in every signed-in session, then retry setup.");
    }
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(nint window, string text, string caption, uint type);
    private static async Task WaitReceiverHealth(ServiceManager services)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var pipe = new NamedPipeClientStream(".", "SaruKey.Receiver.v2", PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation);
        await pipe.ConnectAsync(deadline.Token);
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var server) || server == 0 || server != services.ProcessId(ServiceManager.Receiver)) throw new UnauthorizedAccessException("The receiver readiness pipe is not owned by its service.");
        // ReceiverOperation.Query is zero. Keep setup independent of the UI/runtime
        // assemblies so uninstall can execute from a small extracted runtime.
        var request = Encoding.UTF8.GetBytes("{\"Operation\":0}");
        var header = new byte[4]; BinaryPrimitives.WriteInt32LittleEndian(header, request.Length);
        await pipe.WriteAsync(header, deadline.Token); await pipe.WriteAsync(request, deadline.Token); await pipe.FlushAsync(deadline.Token);
        await pipe.ReadExactlyAsync(header, deadline.Token);
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is < 1 or > 1048576) throw new InvalidDataException("Invalid receiver readiness response.");
        var response = new byte[length]; await pipe.ReadExactlyAsync(response, deadline.Token);
        await pipe.WriteAsync(new byte[] { 0x06 }, deadline.Token); await pipe.FlushAsync(deadline.Token);
        using var document = JsonDocument.Parse(response);
        var root = document.RootElement;
        if (!root.TryGetProperty("Success", out var success) || !success.GetBoolean() || !root.TryGetProperty("Status", out var status) || status.ValueKind != JsonValueKind.Object) throw new InvalidOperationException("The receiver did not report healthy status.");
        if (status.GetProperty("Configured").GetBoolean() && !status.GetProperty("Running").GetBoolean() && !status.GetProperty("Paused").GetBoolean()) throw new InvalidOperationException("The configured receiver failed to start.");
    }
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeServerProcessId(SafePipeHandle handle, out uint processId);
    private static void Log(string message)
    {
        if (logPath is null) return;
        try { File.AppendAllText(logPath, DateTimeOffset.UtcNow.ToString("O") + " " + message + Environment.NewLine); } catch { }
    }
}
