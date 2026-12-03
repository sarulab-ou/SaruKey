using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace SaruKey.Setup;

/// <summary>Restarts only the installed UI as the existing desktop user, never as setup's administrator.</summary>
internal static class InteractiveAppRestart
{
    internal sealed record Identity(string UserSid, uint SessionId, bool Elevated, uint Integrity, bool Interactive);

    internal static void Restart(string installRoot)
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
            throw new PlatformNotSupportedException("Interactive restart requires 64-bit Windows.");
        var directory = ValidateInstallRoot(installRoot);
        var application = Path.Combine(directory, "SaruKey.exe");
        SafePaths.NoLinks(application);
        MachineResources.VerifyRuntimeTree(directory);
        if (!File.Exists(application)) throw new FileNotFoundException("The installed SaruKey application is missing.");

        if (!ProcessIdToSessionId((uint)Environment.ProcessId, out var setupSession) || setupSession == 0)
            throw new InvalidOperationException("Setup is not running in an interactive session.");
        // This fixed desktop is also where GetShellWindow locates the shell. Never
        // create the settings UI on Winlogon, another session, or another station.
        if (!UserObjectName(GetProcessWindowStation()).Equals("WinSta0", StringComparison.OrdinalIgnoreCase) ||
            !UserObjectName(GetThreadDesktop(GetCurrentThreadId())).Equals("Default", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The normal interactive desktop is unavailable.");
        var shellWindow = GetShellWindow();
        if (shellWindow == 0 || GetWindowThreadProcessId(shellWindow, out var shellPid) == 0 || shellPid == 0)
            throw new InvalidOperationException("The desktop shell is unavailable. Start SaruKey from the Start menu.");
        const uint processCreateProcess = 0x0080, processQueryLimitedInformation = 0x1000;
        using var shell = OpenProcess(processCreateProcess | processQueryLimitedInformation, false, shellPid);
        if (shell.IsInvalid) throw LastError("Cannot inspect the desktop shell.");
        if (!ProcessIdToSessionId(shellPid, out var shellSession) || shellSession != setupSession)
            throw new InvalidOperationException("The desktop shell belongs to another session.");
        using var shellToken = OpenToken(shell, duplicate: true);
        var originalUser = ReadIdentity(shellToken);
        var expectedShell = Path.Combine(WindowsDirectory(), "explorer.exe");
        SafePaths.NoLinks(expectedShell);
        ValidateShell(setupSession, ProcessImage(shell), expectedShell, originalUser);

        nint attributes = 0, parentValue = 0, environment = 0;
        bool attributesInitialized = false;
        try
        {
            // Parent-process selection inherits the shell token, but not its
            // environment. Explicitly build the original user's environment so
            // alternate-admin UAC credentials cannot redirect user settings.
            if (!CreateEnvironmentBlock(out environment, shellToken, false))
                throw LastError("Cannot prepare the desktop user's environment.");
            nuint attributeBytes = 0;
            _ = InitializeProcThreadAttributeList(0, 1, 0, ref attributeBytes);
            if (Marshal.GetLastWin32Error() != 122 || attributeBytes == 0 || attributeBytes > 65536)
                throw new InvalidOperationException("Invalid process attribute storage requirement.");
            attributes = Marshal.AllocHGlobal(checked((int)attributeBytes));
            if (!InitializeProcThreadAttributeList(attributes, 1, 0, ref attributeBytes))
                throw LastError("Cannot initialize restart process attributes.");
            attributesInitialized = true;
            parentValue = Marshal.AllocHGlobal(nint.Size);
            Marshal.WriteIntPtr(parentValue, shell.DangerousGetHandle());
            if (!UpdateProcThreadAttribute(attributes, 0, 0x00020000, parentValue, (nuint)nint.Size, 0, 0))
                throw LastError("Cannot select the desktop shell as the restart parent.");
            var startup = new StartupInfoEx
            {
                Startup = new StartupInfo { Size = (uint)Marshal.SizeOf<StartupInfoEx>(), Desktop = @"winsta0\default" },
                Attributes = attributes
            };
            // Microsoft documents shell-parent creation for unelevated launches:
            // https://devblogs.microsoft.com/oldnewthing/20190425-00/?p=102443
            const uint createSuspended = 0x4, unicodeEnvironment = 0x400, extendedStartupInfo = 0x80000;
            if (!CreateProcess(application, new StringBuilder('"' + application + '"'), 0, 0, false,
                    createSuspended | unicodeEnvironment | extendedStartupInfo, environment, directory,
                    ref startup, out var created))
                throw LastError("Cannot create the SaruKey restart process.");
            using var process = new SafeProcessHandle(created.Process, true);
            using var thread = new SafeWaitHandle(created.Thread, true);
            bool resumed = false;
            try
            {
                using var childToken = OpenToken(process, duplicate: false);
                ValidateChild(originalUser, ReadIdentity(childToken));
                if (!ProcessIdToSessionId(created.ProcessId, out var childSession) || childSession != setupSession ||
                    !ProcessImage(process).Equals(application, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("The restart process has unexpected session or executable metadata.");
                var previousSuspendCount = ResumeThread(thread);
                if (previousSuspendCount == uint.MaxValue) throw LastError("Cannot resume the verified SaruKey process.");
                if (previousSuspendCount != 1) throw new InvalidOperationException("The restart thread has an unexpected suspend state.");
                resumed = true;
            }
            finally
            {
                // This handle belongs only to the suspended child created above.
                // Never terminate Explorer, an existing UI, or a caller-supplied PID.
                if (!resumed)
                {
                    if (!TerminateProcess(process, 1)) throw LastError("Cannot stop the unverified restart process.");
                    _ = WaitForSingleObject(process, 5000);
                }
            }
        }
        finally
        {
            if (attributesInitialized) DeleteProcThreadAttributeList(attributes);
            if (attributes != 0) Marshal.FreeHGlobal(attributes);
            if (parentValue != 0) Marshal.FreeHGlobal(parentValue);
            if (environment != 0) _ = DestroyEnvironmentBlock(environment);
            GC.KeepAlive(shell);
        }
    }

    internal static string ValidateInstallRoot(string requested)
    {
        var expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SaruKey");
        if (string.IsNullOrWhiteSpace(requested) || !Path.IsPathFullyQualified(requested) ||
            !Path.GetFullPath(requested).TrimEnd(Path.DirectorySeparatorChar).Equals(expected, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Only the fixed SaruKey installation can be restarted.");
        return expected;
    }

    internal static void ValidateShell(uint setupSession, string actualImage, string expectedImage, Identity shell)
    {
        if (setupSession == 0 || shell.SessionId != setupSession ||
            !actualImage.Equals(expectedImage, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The desktop shell identity or location is unexpected.");
        ValidateInteractiveIdentity(shell);
    }

    internal static void ValidateChild(Identity shell, Identity child)
    {
        ValidateInteractiveIdentity(shell);
        ValidateInteractiveIdentity(child);
        if (child.UserSid != shell.UserSid || child.SessionId != shell.SessionId || child.Integrity != shell.Integrity)
            throw new InvalidOperationException("The restart process does not belong to the original desktop user.");
    }

    private static void ValidateInteractiveIdentity(Identity identity)
    {
        // Standard Explorer runs at Medium integrity. Low, UIAccess/Medium+, high,
        // system, service accounts and session zero are never restart authorities.
        if (string.IsNullOrEmpty(identity.UserSid) || identity.UserSid is "S-1-5-18" or "S-1-5-19" or "S-1-5-20" ||
            identity.UserSid.StartsWith("S-1-5-80-", StringComparison.Ordinal) ||
            identity.SessionId == 0 || identity.Elevated || identity.Integrity != 0x2000 || !identity.Interactive)
            throw new InvalidOperationException("The desktop user must have a normal, non-elevated interactive token.");
    }

    internal static Identity ReadIdentity(SafeAccessTokenHandle token)
    {
        uint ReadValue(int kind)
        {
            if (!GetTokenValue(token, kind, out var value, sizeof(uint), out var size) || size != sizeof(uint))
                throw LastError("Cannot inspect the restart token.");
            return value;
        }
        using var identity = new WindowsIdentity(token.DangerousGetHandle());
        var user = identity.User?.Value ?? throw new InvalidOperationException("The restart token has no user identity.");
        var interactive = identity.Groups?.Any(sid => sid.Value == "S-1-5-4") == true;
        var result = new Identity(user, ReadValue(12), ReadValue(20) != 0, IntegrityLevel(token), interactive);
        GC.KeepAlive(token);
        return result;
    }

    internal static SafeAccessTokenHandle OpenToken(SafeProcessHandle process, bool duplicate)
    {
        if (!OpenProcessToken(process, 0x0008u | (duplicate ? 0x0002u : 0), out var token))
        {
            var error = LastError("Cannot read the restart process token.");
            token.Dispose();
            throw error;
        }
        return token;
    }

    private static uint IntegrityLevel(SafeAccessTokenHandle token)
    {
        _ = GetTokenBuffer(token, 25, 0, 0, out var required);
        if (Marshal.GetLastWin32Error() != 122 || required < nint.Size + sizeof(uint) || required > 65536)
            throw new InvalidOperationException("Invalid token integrity metadata size.");
        var memory = Marshal.AllocHGlobal(required);
        try
        {
            if (!GetTokenBuffer(token, 25, memory, required, out var written) || written < nint.Size + sizeof(uint) || written > required)
                throw LastError("Cannot read token integrity metadata.");
            var sid = Marshal.ReadIntPtr(memory);
            long offset = sid.ToInt64() - memory.ToInt64();
            // A mandatory label SID is S-1-16-RID: an eight-byte header plus one
            // uint32 subauthority. Bound every native read before interpreting it.
            if (offset < nint.Size + sizeof(uint) || offset > written - 12 ||
                Marshal.ReadByte(sid) != 1 || Marshal.ReadByte(sid, 1) != 1 || !IsValidSid(sid))
                throw new InvalidOperationException("Invalid token integrity SID.");
            var label = new SecurityIdentifier(sid).Value;
            if (!label.StartsWith("S-1-16-", StringComparison.Ordinal) ||
                !uint.TryParse(label.AsSpan(7), System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out var level))
                throw new InvalidOperationException("Unexpected token integrity authority.");
            return level;
        }
        finally { Marshal.FreeHGlobal(memory); }
    }

    private static string ProcessImage(SafeProcessHandle process)
    {
        var image = new StringBuilder(32768); uint size = (uint)image.Capacity;
        if (!QueryFullProcessImageName(process, 0, image, ref size)) throw LastError("Cannot read the restart process path.");
        return image.ToString();
    }

    private static string WindowsDirectory()
    {
        var path = new StringBuilder(32768);
        uint size = GetWindowsDirectory(path, (uint)path.Capacity);
        if (size == 0 || size >= path.Capacity) throw LastError("Cannot resolve the Windows directory.");
        return path.ToString();
    }

    private static string UserObjectName(nint handle)
    {
        var name = new StringBuilder(256);
        if (handle == 0 || !GetUserObjectInformation(handle, 2, name, name.Capacity * sizeof(char), out _))
            throw LastError("Cannot inspect the current desktop.");
        return name.ToString();
    }

    private static Win32Exception LastError(string message) => new(Marshal.GetLastWin32Error(), message);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public uint Size;
        public string? Reserved, Desktop, Title;
        public uint X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
        public ushort ShowWindow, ReservedBytes;
        public nint ReservedData, StandardInput, StandardOutput, StandardError;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx { public StartupInfo Startup; public nint Attributes; }
    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation { public nint Process, Thread; public uint ProcessId, ThreadId; }

    [DllImport("user32.dll")] private static extern nint GetShellWindow();
    [DllImport("user32.dll", SetLastError = true)] private static extern uint GetWindowThreadProcessId(nint window, out uint processId);
    [DllImport("user32.dll", SetLastError = true)] private static extern nint GetProcessWindowStation();
    [DllImport("user32.dll", SetLastError = true)] private static extern nint GetThreadDesktop(uint threadId);
    [DllImport("kernel32.dll")] private static extern uint GetCurrentThreadId();
    [DllImport("user32.dll", EntryPoint = "GetUserObjectInformationW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetUserObjectInformation(nint handle, int index, StringBuilder data, int length, out int required);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint processId);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool ProcessIdToSessionId(uint processId, out uint sessionId);
    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, StringBuilder path, ref uint size);
    [DllImport("kernel32.dll", EntryPoint = "GetWindowsDirectoryW", CharSet = CharSet.Unicode, SetLastError = true)] private static extern uint GetWindowsDirectory(StringBuilder path, uint size);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetTokenValue(SafeAccessTokenHandle token, int kind, out uint value, int size, out int required);
    [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetTokenBuffer(SafeAccessTokenHandle token, int kind, nint data, int size, out int required);
    [DllImport("advapi32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool IsValidSid(nint sid);
    [DllImport("userenv.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CreateEnvironmentBlock(out nint environment, SafeAccessTokenHandle token, [MarshalAs(UnmanagedType.Bool)] bool inherit);
    [DllImport("userenv.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool DestroyEnvironmentBlock(nint environment);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool InitializeProcThreadAttributeList(nint attributes, uint count, uint flags, ref nuint size);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool UpdateProcThreadAttribute(nint attributes, uint flags, nuint attribute, nint value, nuint size, nint previous, nint returned);
    [DllImport("kernel32.dll")] private static extern void DeleteProcThreadAttributeList(nint attributes);
    [DllImport("kernel32.dll", EntryPoint = "CreateProcessW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CreateProcess(string application, StringBuilder commandLine, nint processAttributes, nint threadAttributes, [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint flags, nint environment, string directory, ref StartupInfoEx startup, out ProcessInformation process);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint ResumeThread(SafeWaitHandle thread);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool TerminateProcess(SafeProcessHandle process, uint code);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(SafeProcessHandle process, uint milliseconds);
}
