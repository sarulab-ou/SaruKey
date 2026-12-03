using System.Security.Cryptography;
using System.Text.Json;
using System.Security.AccessControl;
using System.Security.Principal;

namespace SaruKey.Setup;

public sealed record PayloadFile(string Path, string Sha256, long Length);
public sealed record Payload(string Version, List<PayloadFile> Files)
{
    public const string ManifestName = ".sarukey-payload.json";
    public static Payload Read(string directory)
    {
        var manifest = SafePaths.Child(directory, ManifestName);
        if (new FileInfo(manifest).Length > 2 * 1024 * 1024) throw new InvalidDataException("Payload manifest too large.");
        var result = JsonSerializer.Deserialize<Payload>(File.ReadAllText(manifest), JsonOptions) ?? throw new InvalidDataException("Missing manifest.");
        result.Validate();
        return result;
    }
    public void Validate()
    {
        if (!System.Version.TryParse(Version, out var version) || version.Revision != -1 || version.Build < 0) throw new InvalidDataException("Invalid version.");
        if (Files is null || Files.Count is < 1 or > 4096) throw new InvalidDataException("Invalid file count.");
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long total = 0;
        foreach (var entry in Files)
        {
            SafePaths.Relative(entry.Path);
            if (!seen.Add(entry.Path) || entry.Path.Equals(ManifestName, StringComparison.OrdinalIgnoreCase) || entry.Sha256.Length != 64 || !entry.Sha256.All(Uri.IsHexDigit) || entry.Length < 0) throw new InvalidDataException("Invalid manifest entry.");
            total = checked(total + entry.Length);
        }
        if (total > 600L * 1024 * 1024) throw new InvalidDataException("Payload too large.");
    }
    public static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true, WriteIndented = true };
}

public static class SafePaths
{
    public static void Relative(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length > 220 || Path.IsPathRooted(path) || path.IndexOfAny([':', '*', '?', '<', '>', '"', '|', '\0']) >= 0 || path.Any(char.IsControl)) throw new InvalidDataException("Unsafe relative path.");
        foreach (var component in path.Replace('/', '\\').Split('\\'))
        {
            if (component.Length == 0 || component is "." or ".." || component.EndsWith('.') || component.EndsWith(' ')) throw new InvalidDataException("Unsafe path component.");
            var stem = component.Split('.')[0];
            if (System.Text.RegularExpressions.Regex.IsMatch(stem, "^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])$", System.Text.RegularExpressions.RegexOptions.IgnoreCase)) throw new InvalidDataException("Reserved path.");
        }
    }
    public static string Child(string root, string relative)
    {
        Relative(relative);
        var parent = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var result = Path.GetFullPath(Path.Combine(parent, relative.Replace('/', Path.DirectorySeparatorChar)));
        if (!result.StartsWith(parent, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Path outside owned root.");
        NoLinks(result);
        return result;
    }
    public static void NoLinks(string path)
    {
        for (string? item = Path.GetFullPath(path); item is not null; item = Path.GetDirectoryName(item))
            if ((File.Exists(item) || Directory.Exists(item)) && (File.GetAttributes(item) & FileAttributes.ReparsePoint) != 0) throw new IOException("Linked paths are not permitted.");
    }
    public static PayloadFile Describe(string root, string relative)
    {
        var file = Child(root, relative);
        using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
        return new(relative, Convert.ToHexString(SHA256.HashData(stream)), stream.Length);
    }
    public static void CopyVerified(string sourceRoot, string destinationRoot, PayloadFile item, bool protectFile = false)
    {
        var source = Child(sourceRoot, item.Path);
        var destination = Child(destinationRoot, item.Path);
        if (protectFile)
        {
            MachineResources.ProtectDirectory(destinationRoot, null);
            var relativeParent = Path.GetDirectoryName(item.Path.Replace('/', Path.DirectorySeparatorChar));
            var current = destinationRoot;
            if (!string.IsNullOrEmpty(relativeParent)) foreach (var part in relativeParent.Split(Path.DirectorySeparatorChar))
            { current = Path.Combine(current, part); MachineResources.ProtectDirectory(current, null); }
        }
        else Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        using var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length != item.Length) throw new InvalidDataException("Payload size mismatch.");
        using (var output = protectFile ? new FileInfo(destination).Create(FileMode.Create, FileSystemRights.FullControl, FileShare.None, 81920, FileOptions.None, ProtectedFileSecurity()) : new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None)) input.CopyTo(output);
        var actual = Describe(destinationRoot, item.Path);
        if (!actual.Sha256.Equals(item.Sha256, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Payload checksum mismatch.");
    }
    internal static void WriteText(string path, string text, bool protectFile)
    {
        NoLinks(path);
        using var output = protectFile ? new FileInfo(path).Create(FileMode.Create, FileSystemRights.FullControl, FileShare.None, 4096, FileOptions.None, ProtectedFileSecurity()) : new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        using var writer = new StreamWriter(output, new System.Text.UTF8Encoding(false)); writer.Write(text);
    }
    private static FileSecurity ProtectedFileSecurity()
    {
        var security = new FileSecurity(); security.SetAccessRuleProtection(true, false);
        security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        foreach (var type in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid }) security.AddAccessRule(new(new SecurityIdentifier(type, null), FileSystemRights.FullControl, AccessControlType.Allow));
        return security;
    }
}
