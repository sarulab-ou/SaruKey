using System.Diagnostics;
using SaruKey.Core.Updates;

namespace SaruKey.Windows.Updates;

/// <summary>Requests elevation while the receiver remains available to operate the UAC prompt.</summary>
public static class UpdateInstaller
{
    public static ProcessStartInfo CreateStartInfo(InstallerDownload download)
    {
        if (!SemanticVersion.TryParse(download.Version, out var version) || version!.PreRelease != null ||
            Path.GetFileName(download.Path) != $"SaruKey_{version}_x64-setup.exe")
            throw new InvalidDataException("更新用インストーラ名が不正です。");
        var full = Path.GetFullPath(download.Path);
        if (!Path.IsPathFullyQualified(download.Path)) throw new InvalidDataException("更新パスが不正です。");
        return new ProcessStartInfo(full)
        {
            UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(full)!,
            Arguments = "/UPDATE"
        };
    }

    public static void Launch(InstallerDownload download)
    {
        var start = CreateStartInfo(download);
        var root = Path.GetFullPath(UpdatePackage.UpdatesRoot).TrimEnd(Path.DirectorySeparatorChar);
        if (!start.FileName.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("更新キャッシュ外のファイルは実行できません。");
        UpdatePackage.EnsureNoReparsePoints(start.FileName);
        // Deny writes/deletes throughout checksum validation and the elevation dialog.
        using var locked = new FileStream(start.FileName, FileMode.Open, FileAccess.Read, FileShare.Read);
        InstallerValidation.Verify(locked, download.Sha256);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("インストーラを起動できませんでした。");
        // Only the elevated installer may stop services. The caller exits after this returns.
    }
}