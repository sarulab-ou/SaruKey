using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace SaruKey.Windows.Services;

public static class ProtectedInstallation
{
    public static string RequireBinary(string name)
    {
        if (name is not ("SaruKey.Broker.exe" or "SaruKey.InputAgent.exe")) throw new ArgumentException("Unknown protected component.");
        var root = Path.GetFullPath(ServicePaths.InstallDirectory);
        var file = Path.Combine(root, name);
        if (!File.Exists(file)) throw new FileNotFoundException("The protected service component is not installed.");
        for (var dir = new DirectoryInfo(root); dir != null; dir = dir.Parent)
            if (dir.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new UnauthorizedAccessException("Reparse points are not permitted in the service path.");
        var dangerous = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        void Check(FileSystemInfo item)
        {
            if (item.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new UnauthorizedAccessException("Reparse points are not permitted in service payloads.");
            FileSystemSecurity acl = item is DirectoryInfo directory ? directory.GetAccessControl() : ((FileInfo)item).GetAccessControl();
            bool Trusted(SecurityIdentifier sid) => sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || sid == ServicePaths.ServiceSid("TrustedInstaller");
            if (acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !Trusted(owner))
                throw new UnauthorizedAccessException("The service payload has an unprivileged owner.");
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow || rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) || (rule.FileSystemRights & dangerous) == 0) continue;
                var sid = (SecurityIdentifier)rule.IdentityReference;
                if (!Trusted(sid)) throw new UnauthorizedAccessException("The service payload is writable by an unprivileged account.");
            }
        }
        Check(new DirectoryInfo(root));
        // Dependencies and runtime configuration are executable trust inputs too.
        void CheckDirectory(DirectoryInfo directory)
        {
            foreach (var item in directory.EnumerateFileSystemInfos())
            {
                Check(item);
                if (item is DirectoryInfo child) CheckDirectory(child);
            }
        }
        CheckDirectory(new DirectoryInfo(root));
        return file;
    }
}

public static class SystemAgentLauncher
{
    public static Process Launch(uint session, string desktop, string pipe)
    {
        if (session == 0 || session == uint.MaxValue || session != DesktopNative.ActiveConsoleSessionId || !DesktopNative.IsExpectedDesktop(desktop))
            throw new InvalidOperationException("No eligible physical console session.");
        if (!pipe.StartsWith(ServicePaths.AgentPipePrefix, StringComparison.Ordinal) || !Guid.TryParseExact(pipe[ServicePaths.AgentPipePrefix.Length..], "N", out _))
            throw new ArgumentException("Invalid agent pipe.");
        var exe = ProtectedInstallation.RequireBinary("SaruKey.InputAgent.exe");
        using var token = DuplicateSystemToken(session);
        var startup = new StartupInfo { Size = Marshal.SizeOf<StartupInfo>(), Desktop = @"winsta0\" + desktop };
        var command = new System.Text.StringBuilder($"\"{exe}\" --session {session} --desktop {desktop} --pipe {pipe} --parent {Environment.ProcessId}");
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var environment = $"PATH={Path.Combine(windows, "System32")}\0ProgramData={Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)}\0ProgramFiles={Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)}\0SystemRoot={windows}\0WINDIR={windows}\0\0";
        var block = Marshal.StringToHGlobalUni(environment);
        try
        {
            if (!CreateProcessAsUser(token, exe, command, 0, 0, false, 0x400 | 0x08000000, block, ServicePaths.InstallDirectory, ref startup, out var info))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot start the desktop input worker.");
            try { return Process.GetProcessById((int)info.ProcessId); }
            finally { CloseHandle(info.Process); CloseHandle(info.Thread); }
        }
        finally { Marshal.FreeHGlobal(block); }
    }
    public static SafeAccessTokenHandle DuplicateSystemToken(uint session)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true) throw new UnauthorizedAccessException("Only LocalSystem can start desktop workers.");
        EnablePrivilege("SeTcbPrivilege"); EnablePrivilege("SeAssignPrimaryTokenPrivilege"); EnablePrivilege("SeIncreaseQuotaPrivilege");
        if (!DuplicateTokenEx(identity.AccessToken, 0xF01FF, 0, 2, 1, out var token)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if (!SetTokenInformation(token, 12, ref session, 4)) { token.Dispose(); throw new Win32Exception(Marshal.GetLastWin32Error()); }
        return token;
    }
    private static void EnablePrivilege(string name)
    {
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out var token)) throw new Win32Exception(Marshal.GetLastWin32Error());
        using (token)
        {
            if (!LookupPrivilegeValue(null, name, out var luid)) throw new Win32Exception(Marshal.GetLastWin32Error());
            var privileges = new TokenPrivileges { Count = 1, Luid = luid, Attributes = 2 };
            if (!AdjustTokenPrivileges(token, false, ref privileges, 0, 0, 0) || Marshal.GetLastWin32Error() != 0) throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }
    public static bool ServicesMaySendSas()
    {
        try
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var policy = machine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
            return policy?.GetValue("SoftwareSASGeneration") is int value && SasPolicyAllowsServices(value);
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException) { return false; }
    }
    public static bool SasPolicyAllowsServices(int value) => value is 1 or 3;
    public static void RequestSecureAttention(uint session)
    {
        if (!ServicesMaySendSas()) throw new InvalidOperationException("WindowsのポリシーでサービスからのCtrl+Alt+Del送信が許可されていません。");
        if (session != DesktopNative.ActiveConsoleSessionId) throw new InvalidOperationException("The console session changed.");
        using var token = DuplicateSystemToken(session);
        WindowsIdentity.RunImpersonated(token, () => SendSAS(false));
        // SendSAS has no return value: caller reports a request, never confirmed logon/UI success.
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct StartupInfo
    { public int Size; public string? Reserved, Desktop, Title; public uint X,Y,XSize,YSize,XCount,YCount,Fill,Flags; public ushort Show, ReservedSize; public nint ReservedBytes, Input, Output, Error; }
    [StructLayout(LayoutKind.Sequential)] private struct ProcessInformation { public nint Process, Thread; public uint ProcessId, ThreadId; }
    [StructLayout(LayoutKind.Sequential)] private struct Luid { public uint Low; public int High; }
    [StructLayout(LayoutKind.Sequential)] private struct TokenPrivileges { public uint Count; public Luid Luid; public uint Attributes; }
    [DllImport("kernel32.dll")] private static extern nint GetCurrentProcess();
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseHandle(nint handle);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool OpenProcessToken(nint process, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool LookupPrivilegeValue(string? system, string name, out Luid luid);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, bool disable, ref TokenPrivileges privileges, uint size, nint previous, nint needed);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool DuplicateTokenEx(SafeAccessTokenHandle existing, uint access, nint attributes, int impersonation, int kind, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetTokenInformation(SafeAccessTokenHandle token, int kind, ref uint value, int size);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CreateProcessAsUser(SafeAccessTokenHandle token, string app, System.Text.StringBuilder command, nint processAttributes, nint threadAttributes, bool inherit, uint flags, nint environment, string directory, ref StartupInfo startup, out ProcessInformation information);
    [DllImport("sas.dll")] private static extern void SendSAS([MarshalAs(UnmanagedType.Bool)] bool asUser);
}
