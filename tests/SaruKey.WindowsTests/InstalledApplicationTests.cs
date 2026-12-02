using Microsoft.Win32;
using SaruKey.Windows.Installation;

internal static class InstalledApplicationTests
{
    internal static int Run()
    {
        var count = 0;
        void Check(bool condition, string name)
        {
            if (!condition) throw new Exception("FAIL: " + name);
            count++;
        }

        string id = Guid.NewGuid().ToString("N");
        string testKey = @"Software\SaruKey.Tests\InstalledApplication\" + id;
        string directory = Path.Combine(Path.GetTempPath(), "SaruKey-installed-version-tests-" + id);
        Directory.CreateDirectory(directory);
        string executable = Path.Combine(directory, "SaruKey.exe");
        File.WriteAllText(executable, "isolated registry-sync test fixture; not executable");
        using var currentUser = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        bool Refresh(string path = "", string version = "0.1.1") => InstalledApplication.RefreshVersionCore(
            currentUser, testKey, path.Length == 0 ? executable : path, version);
        string? DisplayVersion()
        {
            using var read = currentUser.OpenSubKey(testKey);
            return read?.GetValue("DisplayVersion") as string;
        }

        try
        {
            Check(!Refresh(), "portable build does not register itself");
            using (var missing = currentUser.OpenSubKey(testKey)) Check(missing is null, "missing registration remains absent");
            using (var registration = currentUser.CreateSubKey(testKey))
            {
                registration.SetValue("InstallLocation", directory);
                registration.SetValue("DisplayVersion", "0.1.0");
                registration.SetValue("UninstallString", "unchanged-test-uninstaller");
            }
            Check(Refresh(), "matching installed executable refreshes version");
            Check(DisplayVersion() == "0.1.1", "Apps and Features shows the running version");
            using (var read = currentUser.OpenSubKey(testKey))
                Check((string?)read?.GetValue("UninstallString") == "unchanged-test-uninstaller", "uninstall command is preserved");
            Check(Refresh(version: "0.1.1.5") && DisplayVersion() == "0.1.1.5", "four-part application version supported");
            Check(Refresh(version: "0.1.1") && DisplayVersion() == "0.1.1", "explicit installed rollback records actual version");
            foreach (var invalid in new[] { "", "0.1", "1.2.3-beta", "1.2.3+tag", "-1.2.3", "1.2.3.4.5", "1.2. 3", "999999999999999.2.3" })
                Check(!Refresh(version: invalid) && DisplayVersion() == "0.1.1", "malformed version cannot alter registration");

            var portableDirectory = Path.Combine(directory, "portable");
            Directory.CreateDirectory(portableDirectory);
            var portableExecutable = Path.Combine(portableDirectory, "SaruKey.exe");
            File.WriteAllText(portableExecutable, "portable fixture");
            Check(!Refresh(portableExecutable, "9.9.9") && DisplayVersion() == "0.1.1", "nested portable copy cannot alter installed version");
            var unrelatedExecutable = Path.Combine(directory, "other.exe");
            File.WriteAllText(unrelatedExecutable, "other fixture");
            Check(!Refresh(unrelatedExecutable, "9.9.9"), "different executable name rejected");
            Check(!Refresh(@"relative\SaruKey.exe", "9.9.9"), "relative executable path rejected");
            using (var registration = currentUser.OpenSubKey(testKey, true))
                registration!.SetValue("InstallLocation", directory + Path.DirectorySeparatorChar);
            Check(Refresh(executable.ToUpperInvariant()), "case and trailing directory separator are normalized");
            using (var registration = currentUser.OpenSubKey(testKey, true)) registration!.SetValue("InstallLocation", "relative-install");
            Check(!Refresh(version: "9.9.9") && DisplayVersion() == "0.1.1", "relative installation location rejected");
            using (var registration = currentUser.OpenSubKey(testKey, true)) registration!.DeleteValue("InstallLocation");
            Check(!Refresh(version: "9.9.9"), "registration without installation location is not modified");
            using (var registration = currentUser.OpenSubKey(testKey, true)) registration!.SetValue("InstallLocation", directory);
            File.Delete(executable);
            Check(!Refresh(version: "9.9.9") && DisplayVersion() == "0.1.1", "missing executable cannot refresh registry");
        }
        finally
        {
            currentUser.DeleteSubKeyTree(testKey, throwOnMissingSubKey: false);
            // The generated absolute directory is a dedicated test root, never a user/product directory.
            if (!Path.GetFileName(directory).Equals("SaruKey-installed-version-tests-" + id, StringComparison.Ordinal))
                throw new InvalidOperationException("Unexpected test directory.");
            Directory.Delete(directory, recursive: true);
        }
        return count;
    }
}
