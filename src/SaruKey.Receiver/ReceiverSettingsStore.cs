using System.Text.Json;
using SaruKey.Core;
using SaruKey.Core.Networking;

namespace SaruKey.Receiver;

/// <summary>The installer owns directory ACLs. No migration from user-controlled legacy settings.</summary>
public sealed class ReceiverSettingsStore
{
    private readonly string _path;
    private readonly object _gate = new();
    public ReceiverSettingsStore(string directory)
    {
        Directory.CreateDirectory(directory);
        _path = Path.Combine(directory, "receiver.json");
    }
    public bool Configured => File.Exists(_path) && !File.Exists(_path + ".disabled");
    public void SetEnabled(bool enabled)
    {
        lock (_gate)
        {
            if (enabled) File.Delete(_path + ".disabled");
            else File.WriteAllText(_path + ".disabled", "disabled");
        }
    }
    public AppSettings Load()
    {
        lock (_gate)
        {
            if (!File.Exists(_path)) return new() { Role = DeviceRole.Client };
            return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(_path))
                ?? throw new InvalidDataException("受信サービス設定を読み込めません。");
        }
    }
    public void Save(AppSettings settings)
    {
        lock (_gate)
        {
            string temporary = _path + ".tmp";
            File.WriteAllText(temporary, JsonSerializer.Serialize(settings));
            File.Move(temporary, _path, true);
        }
    }
    public static AppSettings Clone(AppSettings settings) => JsonSerializer.Deserialize<AppSettings>(JsonSerializer.Serialize(settings))!;

    public static AppSettings ApplyConfiguration(AppSettings existing, AppSettings requested)
    {
        var sharedKey = SharedConnectionKey.Normalize(requested.SharedKey);
        var controllerHost = requested.ControllerHost?.Trim() ?? "";
        if (string.IsNullOrWhiteSpace(requested.DeviceName) || requested.DeviceName.Length > 128 || requested.DeviceName.Any(char.IsControl) ||
            controllerHost.Length > 253 || controllerHost.Any(char.IsControl) || (controllerHost.Length == 0 && sharedKey.Length == 0) ||
            requested.ClientSlot is < 2 or > 4 || requested.ControlPort is < 1024 or > 65535 || requested.BulkPort is < 1024 or > 65535 ||
            requested.DiscoveryPort is < 1024 or > 65535 || requested.ControlPort == requested.BulkPort)
            throw new ArgumentException("PC名、共通キーまたは操作元、PC番号、ポートを確認してください。");
        var result = Clone(existing);
        result.Role = DeviceRole.Client;
        result.DeviceName = requested.DeviceName;
        result.ControllerHost = controllerHost;
        result.SharedKey = sharedKey;
        result.UseSignedTcp = requested.UseSignedTcp;
        result.ClientSlot = requested.ClientSlot;
        result.ControlPort = requested.ControlPort;
        result.BulkPort = requested.BulkPort;
        result.DiscoveryPort = requested.DiscoveryPort;
        result.ClipboardEnabled = requested.ClipboardEnabled;
        return result;
    }
}
