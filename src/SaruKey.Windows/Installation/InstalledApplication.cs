using System.Security;
using Microsoft.Win32;

namespace SaruKey.Windows.Installation;

/// <summary>Keeps the installer's Apps &amp; Features version accurate after an in-app ZIP update.</summary>
public static class InstalledApplication
{
    private const string UninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\SaruKey";

    /// <summary>
    /// Updates only an existing per-user installer registration whose executable is this exact file.
    /// Portable/development builds never create a registration. Returns false for those builds or
    /// when registry access is unavailable; startup must remain usable in either case.
    /// </summary>
    public static bool RefreshVersion(string executablePath, string version)
    {
        try
        {
            using var currentUser = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
            return RefreshVersionCore(currentUser, UninstallKey, executablePath, version);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException or ArgumentException)
        {
            return false;
        }
    }

    // Tests supply a unique test-only subkey, so they cannot mutate the product registration.
    internal static bool RefreshVersionCore(RegistryKey hive, string subkey, string executablePath, string version)
    {
        try
        {
            if (!TryNormalizeVersion(version, out var normalizedVersion) ||
                string.IsNullOrWhiteSpace(executablePath) || !Path.IsPathFullyQualified(executablePath)) return false;

            var actualExecutable = Path.GetFullPath(executablePath);
            if (!string.Equals(Path.GetFileName(actualExecutable), "SaruKey.exe", StringComparison.OrdinalIgnoreCase) ||
                !File.Exists(actualExecutable)) return false;

            using var registration = hive.OpenSubKey(subkey, writable: true);
            if (registration is null) return false;
            if (registration.GetValue("InstallLocation", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string installLocation ||
                string.IsNullOrWhiteSpace(installLocation) || !Path.IsPathFullyQualified(installLocation)) return false;

            var installedDirectory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(installLocation));
            var expectedExecutable = Path.GetFullPath(Path.Combine(installedDirectory, "SaruKey.exe"));
            if (!Directory.Exists(installedDirectory) ||
                !string.Equals(actualExecutable, expectedExecutable, StringComparison.OrdinalIgnoreCase)) return false;

            // Reflect the version of the executable actually running at the registered location,
            // including an explicit rollback. Installer downgrade policy is handled by NSIS.
            if (!string.Equals(registration.GetValue("DisplayVersion") as string, normalizedVersion, StringComparison.Ordinal))
                registration.SetValue("DisplayVersion", normalizedVersion, RegistryValueKind.String);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException or ArgumentException)
        {
            return false;
        }
    }

    private static bool TryNormalizeVersion(string value, out string normalized)
    {
        normalized = "";
        if (string.IsNullOrWhiteSpace(value) || value.Length > 64) return false;
        var parts = value.Split('.');
        if (parts.Length is < 3 or > 4 || parts.Any(part => part.Length == 0 || part.Any(c => c is < '0' or > '9')) ||
            !Version.TryParse(value, out var parsed)) return false;
        normalized = parsed.ToString(parts.Length);
        return true;
    }
}
