using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;

namespace SaruKey.Core.Updates;

public sealed record UpdatePackageFile(string Path, string Sha256);
public sealed record UpdatePackageManifest(string Version, UpdatePackageFile[] Files);

public static class UpdatePackage
{
    public const string ManifestFileName = ".sarukey-update-manifest.json";
    public const long MaximumExpandedBytes = 500L * 1024 * 1024;
    public const int MaximumEntries = 5000;
    public static string UpdatesRoot => System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SaruKey", "updates");

    public static string ContainedPath(string root, string relative)
    {
        if (string.IsNullOrWhiteSpace(relative) || relative.Length > 220 || System.IO.Path.IsPathRooted(relative))
            throw new InvalidDataException("更新ファイルのパスが不正です。");
        var segments = relative.Replace('\\', '/').Split('/');
        foreach (var segment in segments)
        {
            if (segment.Length == 0 || segment is "." or ".." || segment.EndsWith('.') || segment.EndsWith(' ') ||
                segment.Any(c => c < 32 || "<>:\"|?*".Contains(c))) throw new InvalidDataException("更新ファイルのパスが不正です。");
            var stem = segment.Split('.')[0].ToUpperInvariant();
            if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CLOCK$" ||
                stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal)) && stem[3] is >= '0' and <= '9')
                throw new InvalidDataException("予約されたファイル名が含まれています。");
        }
        var normalizedRoot = System.IO.Path.GetFullPath(root).TrimEnd(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar);
        var path = System.IO.Path.GetFullPath(System.IO.Path.Combine(normalizedRoot, System.IO.Path.Combine(segments)));
        if (!path.StartsWith(normalizedRoot + System.IO.Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("更新フォルダー外への書き込みは禁止されています。");
        return path;
    }

    public static void EnsureNoReparsePoints(string path)
    {
        var current = System.IO.Path.GetFullPath(path);
        while (current is not null)
        {
            if ((File.Exists(current) || Directory.Exists(current)) && (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("リンクを含む更新パスは使用できません。");
            current = System.IO.Path.GetDirectoryName(current);
        }
    }

    public static async Task ExtractAsync(string archivePath, string stageDirectory, string version, CancellationToken ct = default)
    {
        if (!SemanticVersion.TryParse(version, out var parsed) || parsed!.PreRelease is not null) throw new InvalidDataException("更新バージョンが不正です。");
        if (Directory.Exists(stageDirectory) || File.Exists(stageDirectory)) throw new InvalidDataException("展開先は空の新規フォルダーである必要があります。");
        EnsureNoReparsePoints(stageDirectory);
        using var archive = ZipFile.OpenRead(archivePath);
        if (archive.Entries.Count is 0 or > MaximumEntries) throw new InvalidDataException("更新ファイルの項目数が不正です。");
        long total = 0;
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var files = new List<UpdatePackageFile>();
        Directory.CreateDirectory(stageDirectory);
        foreach (var entry in archive.Entries)
        {
            ct.ThrowIfCancellationRequested();
            var unixType = (entry.ExternalAttributes >> 16) & 0xf000;
            if (unixType != 0 && unixType is not 0x8000 and not 0x4000 || (entry.ExternalAttributes & (int)FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("リンクまたは特殊ファイルを含むZIPは使用できません。");
            var directory = entry.FullName.EndsWith('/') || entry.FullName.EndsWith('\\');
            var relative = entry.FullName.TrimEnd('/', '\\').Replace('\\', '/');
            var target = ContainedPath(stageDirectory, relative);
            if (!paths.Add(relative) || relative.Equals(ManifestFileName, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("重複または予約された更新ファイル名です。");
            if (entry.Length < 0 || entry.Length > GitHubUpdateService.MaximumPackageBytes ||
                (total += entry.Length) > MaximumExpandedBytes || entry.Length > 1024 * 1024 && (entry.CompressedLength == 0 || entry.Length / Math.Max(1, entry.CompressedLength) > 500))
                throw new InvalidDataException("ZIPの展開サイズが上限を超えています。");
            if (directory)
            {
                if (entry.Length != 0) throw new InvalidDataException("ディレクトリ項目が不正です。");
                Directory.CreateDirectory(target);
                continue;
            }
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(target)!);
            EnsureNoReparsePoints(target);
            await using var input = entry.Open();
            await using var output = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, true);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[81920];
            long written = 0;
            int read;
            while ((read = await input.ReadAsync(buffer, ct).ConfigureAwait(false)) != 0)
            {
                written += read;
                if (written > entry.Length) throw new InvalidDataException("ZIPの展開サイズが一致しません。");
                await output.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                hash.AppendData(buffer, 0, read);
            }
            if (written != entry.Length) throw new InvalidDataException("ZIPが途中で終了しています。");
            files.Add(new(relative, Convert.ToHexString(hash.GetHashAndReset())));
        }
        if (!files.Any(file => file.Path == "SaruKey.exe")) throw new InvalidDataException("SaruKey.exe が更新ファイルにありません。");
        await File.WriteAllTextAsync(System.IO.Path.Combine(stageDirectory, ManifestFileName),
            JsonSerializer.Serialize(new UpdatePackageManifest(version, files.ToArray())), ct).ConfigureAwait(false);
    }

    public static UpdatePackageManifest ValidateStagedDirectory(string stageDirectory)
    {
        EnsureNoReparsePoints(stageDirectory);
        var path = System.IO.Path.Combine(stageDirectory, ManifestFileName);
        EnsureNoReparsePoints(path);
        if (!File.Exists(path) || new FileInfo(path).Length > 2 * 1024 * 1024) throw new InvalidDataException("更新マニフェストがありません。");
        var manifest = JsonSerializer.Deserialize<UpdatePackageManifest>(File.ReadAllText(path)) ?? throw new InvalidDataException("更新マニフェストが不正です。");
        if (!SemanticVersion.TryParse(manifest.Version, out var version) || version!.PreRelease is not null || manifest.Files is null || manifest.Files.Length is 0 or > MaximumEntries)
            throw new InvalidDataException("更新マニフェストが不正です。");
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long total = 0;
        foreach (var file in manifest.Files)
        {
            if (file is null || !seen.Add(file.Path) || file.Path.Equals(ManifestFileName, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("更新マニフェストに重複があります。");
            var target = ContainedPath(stageDirectory, file.Path);
            EnsureNoReparsePoints(target);
            if (!File.Exists(target) || (total += new FileInfo(target).Length) > MaximumExpandedBytes || file.Sha256 is null || file.Sha256.Length != 64)
                throw new InvalidDataException("更新ファイルが不正です。");
            using var input = File.OpenRead(target);
            if (!Convert.ToHexString(SHA256.HashData(input)).Equals(file.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("準備済み更新ファイルの内容が変更されています。");
        }
        if (!seen.Contains("SaruKey.exe")) throw new InvalidDataException("更新対象の実行ファイルがありません。");
        return manifest;
    }
}
