using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SaruKey.Windows.Services;

internal sealed record ServiceServerSnapshot(uint ProcessId, uint State, uint StatusType, uint ConfiguredType,
    string BinaryPath, string Account, uint SidType);

/// <summary>
/// SCM is the authority for fixed service processes. Standard users and LocalService cannot
/// necessarily open another service's process/token even when its pipe explicitly permits them.
/// </summary>
internal static class ServiceServerIdentity
{
    internal static void Validate(string pipeName, uint pipeServerProcessId)
    {
        var expected = Expected(pipeName);
        using var manager = OpenSCManager(null, null, 0x0001); // SC_MANAGER_CONNECT
        if (manager.IsInvalid) throw Failure();
        using var service = OpenService(manager, expected.Service, 0x0001 | 0x0004); // QUERY_CONFIG | QUERY_STATUS
        if (service.IsInvalid) throw Failure();
        if (!QueryServiceStatusEx(service, 0, out var status, (uint)Marshal.SizeOf<NativeStatus>(), out _)) throw Failure();
        QueryServiceConfig(service, 0, 0, out var size);
        if (size is < 1 or > 65536) throw new UnauthorizedAccessException("Invalid service configuration size.");
        var memory = Marshal.AllocHGlobal((int)size);
        try
        {
            if (!QueryServiceConfig(service, memory, size, out _)) throw Failure();
            var config = Marshal.PtrToStructure<NativeConfig>(memory);
            uint sidType = 0;
            if (!QueryServiceConfig2(service, 5, ref sidType, sizeof(uint), out _)) throw Failure();
            var snapshot = new ServiceServerSnapshot(status.ProcessId, status.State, status.Type, config.Type,
                Marshal.PtrToStringUni(config.BinaryPath) ?? "", Marshal.PtrToStringUni(config.Account) ?? "", sidType);
            if (!Matches(pipeName, pipeServerProcessId, snapshot)) throw new UnauthorizedAccessException("IPC server does not match the installed service registration.");
            // A service restart during configuration lookup must not authenticate a stale PID.
            if (!QueryServiceStatusEx(service, 0, out var current, (uint)Marshal.SizeOf<NativeStatus>(), out _) ||
                current.State != 4 || current.Type != 0x10 || current.ProcessId != pipeServerProcessId)
                throw new UnauthorizedAccessException("IPC service changed during authentication.");
        }
        finally { Marshal.FreeHGlobal(memory); }
    }

    internal static bool Matches(string pipeName, uint pipeServerProcessId, ServiceServerSnapshot value)
    {
        var expected = Expected(pipeName);
        return pipeServerProcessId != 0 && value.ProcessId == pipeServerProcessId && value.State == 4 &&
            value.StatusType == 0x10 && value.ConfiguredType == 0x10 && value.SidType == expected.SidType &&
            string.Equals(value.BinaryPath, '"' + Path.Combine(ServicePaths.InstallDirectory, expected.Binary) + '"', StringComparison.OrdinalIgnoreCase) &&
            string.Equals(value.Account, expected.Account, StringComparison.OrdinalIgnoreCase);
    }

    private static (string Service, string Binary, string Account, uint SidType) Expected(string pipeName) => pipeName switch
    {
        ServicePaths.ReceiverPipe or ServicePaths.ClipboardPipe => (ServicePaths.ReceiverServiceName, "SaruKey.Receiver.exe", @"NT AUTHORITY\LocalService", 3),
        ServicePaths.BrokerPipe => (ServicePaths.BrokerServiceName, "SaruKey.Broker.exe", "LocalSystem", 1),
        _ => throw new ArgumentException("The pipe does not belong to a fixed service.", nameof(pipeName))
    };
    private static UnauthorizedAccessException Failure() =>
        new("Cannot read IPC service registration.", new Win32Exception(Marshal.GetLastWin32Error()));

    private sealed class ServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private ServiceHandle() : base(true) { }
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }
    [StructLayout(LayoutKind.Sequential)] private struct NativeStatus
    { public uint Type, State, Controls, ExitCode, ServiceExit, Checkpoint, WaitHint, ProcessId, Flags; }
    [StructLayout(LayoutKind.Sequential)] private struct NativeConfig
    { public uint Type, Start, Error; public nint BinaryPath, LoadGroup; public uint Tag; public nint Dependencies, Account, DisplayName; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern ServiceHandle OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern ServiceHandle OpenService(ServiceHandle manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool QueryServiceStatusEx(ServiceHandle service, uint level, out NativeStatus status, uint size, out uint needed);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool QueryServiceConfig(ServiceHandle service, nint buffer, uint size, out uint needed);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool QueryServiceConfig2(ServiceHandle service, uint level, ref uint buffer, uint size, out uint needed);
    [DllImport("advapi32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseServiceHandle(nint service);
}
