using System.Diagnostics;
using System.Security.Principal;
using SaruKey.Setup;

internal static class InteractiveAppRestartTests
{
    internal static int Run()
    {
        int count = 0;
        void Check(bool condition, string message)
        {
            if (!condition) throw new Exception(message);
            Console.WriteLine("PASS setup: " + message); count++;
        }
        void Reject(Action action, string message)
        {
            try { action(); }
            catch (InvalidOperationException) { Check(true, message); return; }
            throw new Exception("Expected restart rejection: " + message);
        }
        const string explorer = @"C:\Windows\explorer.exe";
        var user = new InteractiveAppRestart.Identity("S-1-5-21-111-222-333-1001", 2, false, 0x2000, true);
        InteractiveAppRestart.ValidateShell(2, explorer, explorer, user);
        InteractiveAppRestart.ValidateChild(user, user);
        Check(true, "restart accepts the same non-elevated interactive desktop user");
        Reject(() => InteractiveAppRestart.ValidateShell(0, explorer, explorer, user), "restart rejects session zero");
        Reject(() => InteractiveAppRestart.ValidateShell(3, explorer, explorer, user), "restart rejects a shell from another session");
        Reject(() => InteractiveAppRestart.ValidateShell(2, @"C:\Temp\explorer.exe", explorer, user), "restart rejects a shell outside the fixed Windows path");
        foreach (var rejected in new[]
        {
            user with { Elevated = true }, user with { Integrity = 0x3000 }, user with { Integrity = 0x1000 },
            user with { Integrity = 0x2100 }, user with { Interactive = false }, user with { SessionId = 0 },
            user with { UserSid = "S-1-5-18" }, user with { UserSid = "S-1-5-19" },
            user with { UserSid = "S-1-5-20" }, user with { UserSid = "S-1-5-80-123" }, user with { UserSid = "" }
        })
            Reject(() => InteractiveAppRestart.ValidateShell(2, explorer, explorer, rejected),
                "restart refuses elevated, non-medium, service or non-interactive authority");
        Reject(() => InteractiveAppRestart.ValidateChild(user, user with { UserSid = "S-1-5-21-111-222-333-500" }),
            "restart rejects alternate-administrator identity in the child");
        Reject(() => InteractiveAppRestart.ValidateChild(user, user with { SessionId = 3 }),
            "restart rejects a child in another session");
        Reject(() => InteractiveAppRestart.ValidateChild(user, user with { Elevated = true }),
            "restart rejects a child that retained elevation");
        Reject(() => InteractiveAppRestart.ValidateChild(user, user with { Integrity = 0x3000 }),
            "restart rejects high-integrity children before resume");
        var install = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SaruKey");
        Check(InteractiveAppRestart.ValidateInstallRoot(install + Path.DirectorySeparatorChar) == install,
            "restart resolves only the fixed machine installation path");
        Reject(() => InteractiveAppRestart.ValidateInstallRoot(Path.Combine(Path.GetTempPath(), "SaruKey")),
            "restart cannot select a user-writable executable directory");
        Reject(() => InteractiveAppRestart.ValidateInstallRoot(install + "Other"), "restart rejects sibling prefix paths");
        Reject(() => InteractiveAppRestart.ValidateInstallRoot("SaruKey"), "restart rejects relative installation paths");

        // Read only our existing test process. Never create/terminate a process,
        // inspect a product UI, or launch an elevated/installed executable.
        using var current = Process.GetCurrentProcess();
        using var token = InteractiveAppRestart.OpenToken(current.SafeHandle, duplicate: false);
        var actual = InteractiveAppRestart.ReadIdentity(token);
        using var expected = WindowsIdentity.GetCurrent();
        Check(actual.UserSid == expected.User?.Value && actual.SessionId == current.SessionId,
            "native token inspection reports the current process user and session");
        Check(actual.Integrity is >= 0x1000 and <= 0x5000,
            "native integrity metadata is read without assuming the test runner's elevation");
        return count;
    }
}
