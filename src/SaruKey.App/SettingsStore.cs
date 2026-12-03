using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using SaruKey.Core;
using SaruKey.Core.Networking;

namespace SaruKey.App;

internal sealed class SettingsStore
{
    private readonly object gate = new();
    public string DirectoryPath { get; }
    private string FilePath => Path.Combine(DirectoryPath, "settings.json");
    public SettingsStore(string? directory = null)
    {
        DirectoryPath = directory ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SaruKey");
        Directory.CreateDirectory(DirectoryPath);
        var user = WindowsIdentity.GetCurrent().User ?? throw new InvalidOperationException("Windows利用者を確認できません。");
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(DirectoryPath).SetAccessControl(security);
    }
    public AppSettings Load()
    {
        lock (gate)
        {
            if (!File.Exists(FilePath)) return new() { SharedKey = SharedConnectionKey.Generate(), UseSignedTcp = true };
            try
            {
                var settings = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath)) ?? throw new JsonException();
                if (string.IsNullOrWhiteSpace(settings.DeviceId) || string.IsNullOrWhiteSpace(settings.DeviceName) ||
                    settings.ClientSlot is < 2 or > 4 || settings.ControlPort is < 1024 or > 65535 ||
                    settings.BulkPort is < 1024 or > 65535 || settings.DiscoveryPort is < 1024 or > 65535 ||
                    settings.ControlPort == settings.BulkPort || !Enum.IsDefined(settings.Role) || !Enum.IsDefined(settings.Layout))
                    throw new JsonException("設定値が範囲外です。");
                settings.TrustedDevices ??= []; settings.SlotAssignments ??= [];
                if (settings.TrustedDevices.Any(d => d is null || !Guid.TryParseExact(d.Id, "N", out _) ||
                        d.Fingerprint?.Length != 64 || !d.Fingerprint.All(char.IsAsciiHexDigit)) ||
                    settings.TrustedDevices.Select(d => d.Id).Distinct().Count() != settings.TrustedDevices.Count ||
                    settings.SlotAssignments.Any(p => p.Value is < 2 or > 4 || !settings.TrustedDevices.Any(d => d.Id == p.Key)) ||
                    settings.SlotAssignments.Values.Distinct().Count() != settings.SlotAssignments.Count)
                    throw new JsonException("登録端末またはPC番号の設定が不正です。");
                try { settings.SharedKey = SharedConnectionKey.Normalize(settings.SharedKey); }
                catch (ArgumentException e) { throw new JsonException("共通キーの設定が不正です。", e); }
                return settings;
            }
            catch (JsonException e) { throw new InvalidDataException($"設定ファイルを読み込めません。修正または退避してください: {FilePath}", e); }
        }
    }
    public void SaveScreenEdgeSwitching(AppSettings current, bool enabled)
    {
        lock (gate)
        {
            // The live transport can mutate its trust and slot collections during a settings save.
            AppSettings snapshot = File.Exists(FilePath) ? Load() : current;
            bool previous = current.SwitchAtScreenEdge;
            snapshot.SwitchAtScreenEdge = enabled;
            try { Save(snapshot); }
            catch
            {
                current.SwitchAtScreenEdge = previous;
                throw;
            }
            current.SwitchAtScreenEdge = enabled;
        }
    }
    public void Save(AppSettings settings)
    {
        lock (gate)
        {
            var temp = FilePath + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(settings, new JsonSerializerOptions { WriteIndented = true }));
            File.Move(temp, FilePath, true);
        }
    }
}
