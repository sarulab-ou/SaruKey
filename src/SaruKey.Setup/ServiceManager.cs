using System.ComponentModel;
using System.Runtime.InteropServices;

namespace SaruKey.Setup;

public sealed record ServiceRegistration(string Name, bool Exists, string BinaryPath, string Account, uint Type, uint Start, uint Error, string DisplayName, string Dependencies, uint SidType, bool WasRunning);

internal sealed class ServiceManager : IDisposable
{
    public const string Receiver = "SaruKeyReceiver", Broker = "SaruKeyBroker";
    private readonly nint manager;
    private readonly string installRoot;
    public ServiceManager(string installRoot)
    {
        this.installRoot = installRoot;
        manager = OpenSCManager(null, null, 0xF003F);
        Check(manager != 0);
    }
    private nint Open(string name, uint access = 0xF01FF)
    {
        var service = OpenService(manager, name, access);
        if (service == 0 && Marshal.GetLastWin32Error() != 1060) throw new Win32Exception(Marshal.GetLastWin32Error());
        return service;
    }
    private string ExpectedPath(string name) => '"' + Path.Combine(installRoot, name == Broker ? "SaruKey.Broker.exe" : "SaruKey.Receiver.exe") + '"';
    public ServiceRegistration Snapshot(string name)
    {
        var service = Open(name);
        if (service == 0) return new(name, false, "", "", 0, 0, 0, "", "", 0, false);
        try
        {
            QueryServiceConfig(service, 0, 0, out var size);
            var buffer = Marshal.AllocHGlobal((int)size);
            try
            {
                Check(QueryServiceConfig(service, buffer, size, out _));
                var config = Marshal.PtrToStructure<Config>(buffer);
                var path = Marshal.PtrToStringUni(config.BinaryPath) ?? "";
                var account = Marshal.PtrToStringUni(config.Account) ?? "";
                if (!path.Equals(ExpectedPath(name), StringComparison.OrdinalIgnoreCase) || !(name == Broker ? account.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase) : account.Equals(@"NT AUTHORITY\LocalService", StringComparison.OrdinalIgnoreCase))) throw new InvalidOperationException($"Service {name} is not owned by this installation.");
                uint sid = 0;
                Check(QueryServiceConfig2(service, 5, ref sid, 4, out _));
                Check(QueryServiceStatus(service, out var status));
                return new(name, true, path, account, config.Type, config.Start, config.Error, Marshal.PtrToStringUni(config.DisplayName) ?? name, ReadMultiString(config.Dependencies), sid, status.State is 2 or 4 or 5);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        finally { CloseServiceHandle(service); }
    }
    public void Configure()
    {
        Set(new(Broker, true, ExpectedPath(Broker), "LocalSystem", 0x10, 2, 1, "SaruKey secure desktop broker", "", 1, true));
        Set(new(Receiver, true, ExpectedPath(Receiver), @"NT AUTHORITY\LocalService", 0x10, 2, 1, "SaruKey receiver", Broker + '\0', 3, true));
    }
    public void Set(ServiceRegistration config)
    {
        var service = Open(config.Name);
        if (!config.Exists)
        {
            if (service != 0) { try { Check(DeleteService(service)); } finally { CloseServiceHandle(service); } }
            return;
        }
        try
        {
            if (service == 0)
            {
                service = CreateService(manager, config.Name, config.DisplayName, 0xF01FF, config.Type, config.Start, config.Error, config.BinaryPath, null, 0, config.Dependencies + '\0', config.Account, null);
                Check(service != 0);
            }
            else Check(ChangeServiceConfig(service, config.Type, config.Start, config.Error, config.BinaryPath, null, 0, config.Dependencies + '\0', config.Account, null, config.DisplayName));
            var sid = config.SidType;
            Check(ChangeServiceConfig2(service, 5, ref sid));
        }
        finally { if (service != 0) CloseServiceHandle(service); }
    }
    public void Stop(string name)
    {
        var service = Open(name);
        if (service == 0) return;
        try
        {
            Check(QueryServiceStatus(service, out var status));
            if (status.State == 1) return;
            if (status.State != 3 && !ControlService(service, 1, out _) && Marshal.GetLastWin32Error() != 1062) throw new Win32Exception(Marshal.GetLastWin32Error());
            Wait(service, 1, name);
        }
        finally { CloseServiceHandle(service); }
    }
    public void Start(string name)
    {
        var service = Open(name);
        if (service == 0) throw new InvalidOperationException("Service was not registered.");
        try
        {
            if (!StartService(service, 0, 0) && Marshal.GetLastWin32Error() != 1056) throw new Win32Exception(Marshal.GetLastWin32Error());
            Wait(service, 4, name);
        }
        finally { CloseServiceHandle(service); }
    }
    public uint ProcessId(string name)
    {
        var service = Open(name, 4);
        if (service == 0) throw new InvalidOperationException("Missing service.");
        try { Check(QueryServiceStatusEx(service, 0, out var status, (uint)Marshal.SizeOf<ProcessStatus>(), out _)); return status.ProcessId; }
        finally { CloseServiceHandle(service); }
    }
    private static void Wait(nint service, uint expected, string name)
    {
        var deadline = DateTime.UtcNow.AddSeconds(30);
        do
        {
            Check(QueryServiceStatus(service, out var status));
            if (status.State == expected) return;
            if (expected == 4 && status.State == 1) throw new InvalidOperationException($"{name} stopped with Win32 exit {status.ExitCode} / service exit {status.ServiceExit}.");
            Thread.Sleep(200);
        } while (DateTime.UtcNow < deadline);
        throw new TimeoutException($"Timed out waiting for {name}.");
    }
    private static string ReadMultiString(nint pointer)
    {
        if (pointer == 0) return "";
        var values = new List<string>();
        for (var p = pointer; ;)
        {
            var value = Marshal.PtrToStringUni(p);
            if (string.IsNullOrEmpty(value)) break;
            values.Add(value); p += (value.Length + 1) * 2;
        }
        return string.Join('\0', values) + (values.Count > 0 ? "\0" : "");
    }
    private static void Check(bool result) { if (!result) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    public void Dispose() => CloseServiceHandle(manager);
    [StructLayout(LayoutKind.Sequential)] private struct Config { public uint Type, Start, Error; public nint BinaryPath, LoadGroup; public uint Tag; public nint Dependencies, Account, DisplayName; }
    [StructLayout(LayoutKind.Sequential)] private struct Status { public uint Type, State, Controls, ExitCode, ServiceExit, Checkpoint, WaitHint; }
    [StructLayout(LayoutKind.Sequential)] private struct ProcessStatus { public Status Status; public uint ProcessId, Flags; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern nint OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern nint OpenService(nint manager, string name, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern nint CreateService(nint manager, string name, string display, uint access, uint type, uint start, uint error, string path, string? group, nint tag, string dependencies, string account, string? password);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool ChangeServiceConfig(nint service, uint type, uint start, uint error, string path, string? group, nint tag, string dependencies, string account, string? password, string display);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool QueryServiceConfig(nint service, nint buffer, uint size, out uint needed);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool QueryServiceConfig2(nint service, uint level, ref uint buffer, uint size, out uint needed);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool ChangeServiceConfig2(nint service, uint level, ref uint buffer);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool QueryServiceStatus(nint service, out Status status);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool QueryServiceStatusEx(nint service, uint info, out ProcessStatus status, uint size, out uint needed);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool ControlService(nint service, uint control, out Status status);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool StartService(nint service, uint count, nint args);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool DeleteService(nint service);
    [DllImport("advapi32.dll")] private static extern bool CloseServiceHandle(nint handle);
}
