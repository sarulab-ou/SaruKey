using System.Buffers.Binary;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace SaruKey.Windows.Services;

[Flags]
public enum PipeAccessPolicy { ReceiverService = 1, ElevatedAdministrator = 2, ActiveConsoleUser = 4, System = 8, CurrentUserForTests = 16 }

public sealed record PipeCaller(string UserSid, int SessionId, uint ProcessId, bool IsElevatedAdministrator,
    bool IsActiveConsoleUser, bool IsReceiverService, bool IsSystem)
{
    public bool IsAllowed(PipeAccessPolicy policy) =>
        (policy.HasFlag(PipeAccessPolicy.ReceiverService) && IsReceiverService) ||
        (policy.HasFlag(PipeAccessPolicy.ElevatedAdministrator) && IsElevatedAdministrator) ||
        (policy.HasFlag(PipeAccessPolicy.ActiveConsoleUser) && IsActiveConsoleUser) ||
        (policy.HasFlag(PipeAccessPolicy.System) && IsSystem);
}

/// <summary>Local-only, ACL protected, length-bounded RPC. Identity is checked before reading request bytes.</summary>
public static class LocalPipeServer
{
    public static async Task RunAsync<TRequest,TResponse>(string pipeName, PipeAccessPolicy access,
        Func<PipeCaller,TRequest,CancellationToken,Task<TResponse>> handler, CancellationToken cancellationToken,
        int maxMessageBytes = 160_000_000)
    {
        PipeSecurity.ValidateName(pipeName);
        bool test = access.HasFlag(PipeAccessPolicy.CurrentUserForTests);
        if (test && !pipeName.StartsWith("SaruKey.Test.", StringComparison.Ordinal)) throw new ArgumentException("Test access requires an isolated test pipe.");
        using var pipe = PipeSecurity.CreateServer(pipeName, access);
        while (!cancellationToken.IsCancellationRequested)
        {
            bool accepted = false;
            try
            {
                await pipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
                accepted = true;
                var caller = PipeSecurity.GetCaller(pipe);
                if (!caller.IsAllowed(access) && !(test && caller.UserSid == WindowsIdentity.GetCurrent().User?.Value))
                    throw new UnauthorizedAccessException("The pipe caller is not authorized.");
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                deadline.CancelAfter(TimeSpan.FromSeconds(30));
                var request = await PipeFrame.ReadAsync<TRequest>(pipe, maxMessageBytes, deadline.Token).ConfigureAwait(false);
                var response = await handler(caller, request, deadline.Token).ConfigureAwait(false);
                await PipeFrame.WriteAsync(pipe, response, maxMessageBytes, deadline.Token).ConfigureAwait(false);
                // DisconnectNamedPipe discards unread output. Wait for a bounded acknowledgement instead
                // of WaitForPipeDrain (which cannot be cancelled if an authorized caller stops reading).
                var acknowledgement = new byte[1];
                await pipe.ReadExactlyAsync(acknowledgement, deadline.Token).ConfigureAwait(false);
                if (acknowledgement[0] != 0x06) throw new InvalidDataException("Invalid IPC acknowledgement.");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { break; }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or JsonException or OperationCanceledException or ArgumentException)
            { /* A malformed/unauthorized/disconnected caller cannot terminate the service. */ }
            finally
            {
                // EOF marks IsConnected false but the server instance still needs Disconnect before reuse.
                if (accepted) try { pipe.Disconnect(); } catch (IOException) { }
            }
        }
    }
}

public static class LocalPipeClient
{
    public static async Task<TResponse> RequestAsync<TRequest,TResponse>(string pipeName, TRequest request,
        CancellationToken cancellationToken = default, int maxMessageBytes = 160_000_000, uint expectedServerProcessId = 0)
    {
        PipeSecurity.ValidateName(pipeName);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous,
            TokenImpersonationLevel.Impersonation);
        await pipe.ConnectAsync(deadline.Token).ConfigureAwait(false);
        PipeSecurity.ValidateServer(pipe, pipeName, expectedServerProcessId);
        await PipeFrame.WriteAsync(pipe, request, maxMessageBytes, deadline.Token).ConfigureAwait(false);
        var response = await PipeFrame.ReadAsync<TResponse>(pipe, maxMessageBytes, deadline.Token).ConfigureAwait(false);
        await pipe.WriteAsync(new byte[] { 0x06 }, deadline.Token).ConfigureAwait(false);
        await pipe.FlushAsync(deadline.Token).ConfigureAwait(false);
        return response;
    }
}

public static class PipeFrame
{
    public static async Task<T> ReadAsync<T>(Stream stream, int maxBytes, CancellationToken ct = default)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, ct).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > maxBytes) throw new InvalidDataException("IPC message is outside its size limit.");
        var data = new byte[length];
        await stream.ReadExactlyAsync(data, ct).ConfigureAwait(false);
        return JsonSerializer.Deserialize<T>(data) ?? throw new InvalidDataException("IPC message was empty.");
    }
    public static async Task WriteAsync<T>(Stream stream, T value, int maxBytes, CancellationToken ct = default)
    {
        var data = JsonSerializer.SerializeToUtf8Bytes(value);
        if (data.Length == 0 || data.Length > maxBytes) throw new InvalidDataException("IPC message is outside its size limit.");
        var header = new byte[4]; BinaryPrimitives.WriteInt32LittleEndian(header, data.Length);
        await stream.WriteAsync(header, ct).ConfigureAwait(false);
        await stream.WriteAsync(data, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }
}

internal static class PipeSecurity
{
    internal static void ValidateName(string name)
    {
        if (name.Length is < 1 or > 100 || !name.StartsWith("SaruKey.", StringComparison.Ordinal) || name.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '.'))
            throw new ArgumentException("Invalid SaruKey pipe name.");
    }
    internal static NamedPipeServerStream CreateServer(string name, PipeAccessPolicy access)
    {
        var allowed = new List<string> { "SY" };
        if (access.HasFlag(PipeAccessPolicy.ReceiverService)) allowed.Add(ServicePaths.ReceiverSid.Value);
        if (access.HasFlag(PipeAccessPolicy.ElevatedAdministrator)) allowed.Add("BA");
        if (access.HasFlag(PipeAccessPolicy.ActiveConsoleUser)) allowed.Add("IU");
        if (access.HasFlag(PipeAccessPolicy.CurrentUserForTests)) allowed.Add(WindowsIdentity.GetCurrent().User!.Value);
        // Include the receiver SID as server owner access so restricted LocalService can create its own pipe.
        if (name is ServicePaths.ReceiverPipe or ServicePaths.ClipboardPipe) allowed.Add(ServicePaths.ReceiverSid.Value);
        var sddl = "D:P" + string.Concat(allowed.Distinct().Select(sid => $"(A;;GA;;;{sid})"));
        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out var descriptor, out _)) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var security = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), Descriptor = descriptor };
            // FIRST_PIPE_INSTANCE prevents pipe squatting; REJECT_REMOTE_CLIENTS is enforced by the kernel.
            var handle = CreateNamedPipe(@"\\.\pipe\" + name, 3 | 0x40000000 | 0x00080000, 0x00000008, 1, 65536, 65536, 0, ref security);
            if (handle.IsInvalid) { handle.Dispose(); throw new Win32Exception(Marshal.GetLastWin32Error()); }
            return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle);
        }
        finally { LocalFree(descriptor); }
    }
    internal static PipeCaller GetCaller(NamedPipeServerStream pipe)
    {
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid)) throw new Win32Exception(Marshal.GetLastWin32Error());
        PipeCaller? caller = null;
        pipe.RunAsClient(() =>
        {
            using var identity = WindowsIdentity.GetCurrent(true) ?? throw new UnauthorizedAccessException();
            caller = Describe(identity, pid);
        });
        return caller ?? throw new UnauthorizedAccessException();
    }
    private static PipeCaller Describe(WindowsIdentity identity, uint pid)
    {
        var principal = new WindowsPrincipal(identity);
        int session = -1;
        if (!GetTokenInformation(identity.AccessToken, 12, out session, sizeof(int), out _)) throw new Win32Exception(Marshal.GetLastWin32Error());
        var sid = identity.User?.Value ?? "";
        bool system = sid == "S-1-5-18";
        bool console = session > 0 && (uint)session == WTSGetActiveConsoleSessionId() &&
            sid == ConsoleUserSid((uint)session);
        return new(sid, session, pid, principal.IsInRole(WindowsBuiltInRole.Administrator), console,
            principal.IsInRole(ServicePaths.ReceiverSid), system);
    }
    internal static void ValidateServer(NamedPipeClientStream pipe, string name, uint expectedPid)
    {
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if (expectedPid != 0 && pid != expectedPid) throw new UnauthorizedAccessException("Unexpected IPC server process.");
        if (name is ServicePaths.ReceiverPipe or ServicePaths.ClipboardPipe or ServicePaths.BrokerPipe)
        {
            ServiceServerIdentity.Validate(name, pid);
            ValidateInstalledDirectory();
            return;
        }
        using var process = OpenProcess(0x1000, false, pid);
        if (process.IsInvalid || !OpenProcessToken(process, 8, out var token)) throw new UnauthorizedAccessException("Cannot authenticate IPC server.");
        using (token)
        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
        {
            var principal = new WindowsPrincipal(identity);
            bool allowed = name is ServicePaths.ReceiverPipe or ServicePaths.ClipboardPipe
                ? principal.IsInRole(ServicePaths.ReceiverSid)
                : identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true;
            if (name.StartsWith("SaruKey.Test.", StringComparison.Ordinal)) allowed = identity.User == WindowsIdentity.GetCurrent().User;
            if (!allowed) throw new UnauthorizedAccessException("Unexpected IPC server identity.");
        }
        if (!name.StartsWith("SaruKey.Test.", StringComparison.Ordinal))
        {
            var expectedName = name is ServicePaths.ReceiverPipe or ServicePaths.ClipboardPipe ? "SaruKey.Receiver.exe" :
                name.StartsWith(ServicePaths.AgentPipePrefix, StringComparison.Ordinal) ? "SaruKey.InputAgent.exe" : "SaruKey.Broker.exe";
            var path = new System.Text.StringBuilder(32768); uint capacity = (uint)path.Capacity;
            if (!QueryFullProcessImageName(process, 0, path, ref capacity) ||
                !string.Equals(path.ToString(), Path.Combine(ServicePaths.InstallDirectory, expectedName), StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException("IPC server is not the installed service component.");
            ValidateInstalledDirectory();
        }
    }
    private static void ValidateInstalledDirectory()
    {
        for (var dir = new DirectoryInfo(ServicePaths.InstallDirectory); dir != null; dir = dir.Parent)
            if (dir.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new UnauthorizedAccessException("IPC server path contains a reparse point.");
    }
    internal static string? ConsoleUserSid(uint session)
    {
        string? Query(int kind)
        {
            if (!WTSQuerySessionInformation(0, session, kind, out var buffer, out _)) return null;
            try { return Marshal.PtrToStringUni(buffer); } finally { WTSFreeMemory(buffer); }
        }
        var user = Query(5); var domain = Query(7);
        if (string.IsNullOrEmpty(user)) return null;
        try { return ((SecurityIdentifier)new NTAccount(domain ?? "", user).Translate(typeof(SecurityIdentifier))).Value; }
        catch (IdentityNotMappedException) { return null; }
    }
    [StructLayout(LayoutKind.Sequential)] private struct SecurityAttributes { public int Length; public nint Descriptor; public int Inherit; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string sddl, uint revision, out nint descriptor, out uint size);
    [DllImport("kernel32.dll")] private static extern nint LocalFree(nint memory);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern SafePipeHandle CreateNamedPipe(string name, uint openMode, uint pipeMode, uint instances, uint outputBuffer, uint inputBuffer, uint timeout, ref SecurityAttributes security);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, System.Text.StringBuilder path, ref uint capacity);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int kind, out int value, int size, out int needed);
    [DllImport("kernel32.dll")] internal static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool WTSQuerySessionInformation(nint server, uint session, int kind, out nint buffer, out uint bytes);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(nint buffer);
}
