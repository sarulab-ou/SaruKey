using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SaruKey.Core;
using SaruKey.Core.Networking;

namespace SaruKey.Linux;

[SupportedOSPlatform("linux")]
internal sealed record ReceiverConfiguration(int Width, int Height, string MasterFingerprint, AppSettings Settings)
{
    public const string DirectoryPath = "/var/lib/sarukey-linux";
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    [JsonIgnore] public ScreenRect Screen => new(0, 0, Width, Height);

    public bool MatchesMaster(string fingerprint) => fingerprint.Length == 64 && fingerprint.All(char.IsAsciiHexDigit) &&
        CryptographicOperations.FixedTimeEquals(Convert.FromHexString(MasterFingerprint), Convert.FromHexString(fingerprint));

    public static FileStream Lock(string directory) => new(Path.Combine(directory, "receiver.lock"), new FileStreamOptions
    {
        Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None, UnixCreateMode = PrivateFile
    });

    public static ReceiverConfiguration? Load(string directory)
    {
        string path = Path.Combine(directory, "receiver.json");
        if (!File.Exists(path)) return null;
        var config = JsonSerializer.Deserialize<ReceiverConfiguration>(File.ReadAllText(path));
        if (config is null || config.Width is < 2 or > 16384 || config.Height is < 2 or > 16384 || config.Settings is null ||
            config.MasterFingerprint?.Length != 64 || !config.MasterFingerprint.All(char.IsAsciiHexDigit) ||
            !Guid.TryParseExact(config.Settings.DeviceId, "N", out _) || config.Settings.TrustedDevices is null ||
            config.Settings.TrustedDevices.Any(peer => peer is null || !Guid.TryParseExact(peer.Id, "N", out _) ||
                peer.Fingerprint is null || !config.MatchesMaster(peer.Fingerprint)) ||
            SharedConnectionKey.Normalize(config.Settings.SharedKey).Length == 0)
            throw new InvalidDataException("Linux slave の設定が不正です。");
        config.Settings.Role = DeviceRole.Client;
        config.Settings.ControllerHost = "";
        config.Settings.ClipboardEnabled = false;
        config.Settings.UseSignedTcp = true;
        return config;
    }

    public void Save(string directory)
    {
        string path = Path.Combine(directory, "receiver.json");
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var output = new FileStream(temporary, new FileStreamOptions
                   { Mode = FileMode.CreateNew, Access = FileAccess.Write, UnixCreateMode = PrivateFile }))
            {
                JsonSerializer.Serialize(output, this);
                output.Flush(flushToDisk: true);
            }
            File.Move(temporary, path, overwrite: true);
        }
        finally { File.Delete(temporary); }
    }

    public static void Configure(string[] args)
    {
        var dimensions = args.ElementAtOrDefault(1)?.Split('x');
        if (args.Length > 3 || dimensions?.Length != 2 || !int.TryParse(dimensions[0], out int width) ||
            !int.TryParse(dimensions[1], out int height) || width is < 2 or > 16384 || height is < 2 or > 16384)
            throw new ArgumentException("configure には画面の解像度（例: 1920x1080）を指定してください。");
        var previous = Load(DirectoryPath);
        var settings = previous?.Settings ?? new AppSettings { Role = DeviceRole.Client, ClipboardEnabled = false };
        string name = args.ElementAtOrDefault(2) ?? settings.DeviceName;
        if (name.StartsWith("--", StringComparison.Ordinal))
            throw new ArgumentException("引数が不正です。configure 幅x高さ [PC名] を指定してください。");
        if (string.IsNullOrWhiteSpace(name) || name.Length > 80 || name.Any(char.IsControl))
            throw new ArgumentException("PC名は1〜80文字で入力してください。");
        settings.DeviceName = name;
        if (Console.IsInputRedirected) throw new InvalidOperationException("端末で共通キーを入力してください。");
        Console.Write(previous is null ? "Windows masterに表示されている確認用指紋: " : "新しいmasterの指紋（Enterのみで引き継ぐ）: ");
        string? fingerprint = Console.ReadLine()?.Trim().Replace(":", "", StringComparison.Ordinal);
        if (fingerprint?.Length == 0) fingerprint = previous?.MasterFingerprint;
        if (fingerprint?.Length != 64 || !fingerprint.All(char.IsAsciiHexDigit))
            throw new ArgumentException("masterの指紋は64桁の16進数で入力してください。");
        settings.TrustedDevices.RemoveAll(peer => !string.Equals(peer.Fingerprint, fingerprint, StringComparison.OrdinalIgnoreCase));
        Console.Write(previous is null ? "共通キー（masterと同じ半角英数字）: " : "新しい共通キー（Enterのみで引き継ぐ）: ");
        var buffer = new char[64];
        try
        {
            int length = 0;
            while (true)
            {
                var key = Console.ReadKey(intercept: true);
                if (key.Key == ConsoleKey.Enter) break;
                if (key.Key == ConsoleKey.Backspace) length = Math.Max(0, length - 1);
                else if (!char.IsControl(key.KeyChar) && length < buffer.Length) buffer[length++] = key.KeyChar;
            }
            Console.WriteLine();
            if (length != 0) settings.SharedKey = SharedConnectionKey.Normalize(new string(buffer, 0, length));
            if (settings.SharedKey.Length == 0) throw new ArgumentException("共通キーを設定してください。");
        }
        finally { Array.Clear(buffer); }
        settings.UseSignedTcp = true;
        new ReceiverConfiguration(width, height, fingerprint.ToUpperInvariant(), settings).Save(DirectoryPath);
        Console.WriteLine("受信設定を保存しました。masterで「平文TCP」をオンにしてください。");
    }
}
