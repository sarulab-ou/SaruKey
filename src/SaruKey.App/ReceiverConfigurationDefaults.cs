using System.Text.Json;

namespace SaruKey.App;

// Only non-secret, declarative preferences cross elevation. No paths, keys or trust are imported.
internal sealed record ReceiverConfigurationDefaults(string DeviceName, string ControllerHost, int ClientSlot,
    bool ClipboardEnabled, int ControlPort, int BulkPort, int DiscoveryPort)
{
    public string Encode() => Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(this));

    public static ReceiverConfigurationDefaults? Parse(string[] args)
    {
        var index = Array.IndexOf(args, "--receiver-defaults");
        if (index < 0 || index + 1 >= args.Length || args[index + 1].Length > 4096) return null;
        try
        {
            var value = JsonSerializer.Deserialize<ReceiverConfigurationDefaults>(Convert.FromBase64String(args[index + 1]));
            return value is { DeviceName.Length: <= 80, ControllerHost.Length: <= 255, ClientSlot: >= 2 and <= 4,
                ControlPort: >= 1024 and <= 65535, BulkPort: >= 1024 and <= 65535, DiscoveryPort: >= 1024 and <= 65535 } ? value : null;
        }
        catch (Exception ex) when (ex is FormatException or JsonException) { return null; }
    }
}
