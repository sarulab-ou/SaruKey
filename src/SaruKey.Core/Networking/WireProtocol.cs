using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SaruKey.Core.Services;

namespace SaruKey.Core.Networking;

internal sealed record WireMessage
{
    public string Type { get; init; } = "";
    public int Protocol { get; init; } = 2;
    public string? Id { get; init; }
    public string? Name { get; init; }
    public string? Session { get; init; }
    public string? Channel { get; init; }
    public string? Error { get; init; }
    public int Slot { get; init; }
    public bool Accepted { get; init; }
    public bool ClipboardEnabled { get; init; } = true;
    public DesktopInfo? Desktop { get; init; }
    public InputEvent? Input { get; init; }
    public ClipboardOffer? Offer { get; init; }
    public ReceiverState? State { get; init; }
    public long Epoch { get; init; }
    public RemoteCommandResult? Result { get; init; }
    public string? KeyNonce { get; init; }
    public string? KeyProof { get; init; }
}

internal sealed record ClipboardOffer(string TransferId, long Version, string OriginId,
    ClipboardKind Kind, long Length, string? FileName, string? TargetId, long OriginEpoch = 1,
    Dictionary<string, long>? RecipientEpochs = null);

internal static class WireProtocol
{
    internal const int MaximumFrameBytes = 64 * 1024;
    internal static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = false };

    internal static async Task WriteAsync(Stream stream, WireMessage message, CancellationToken ct)
    {
        byte[] data = JsonSerializer.SerializeToUtf8Bytes(message, Json);
        if (data.Length > MaximumFrameBytes) throw new InvalidDataException("Control message is too large.");
        byte[] prefix = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(prefix, data.Length);
        await stream.WriteAsync(prefix, ct).ConfigureAwait(false);
        await stream.WriteAsync(data, ct).ConfigureAwait(false);
    }

    internal static async Task<WireMessage> ReadAsync(Stream stream, CancellationToken ct)
    {
        byte[] prefix = new byte[4];
        await stream.ReadExactlyAsync(prefix, ct).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32BigEndian(prefix);
        if (length is < 2 or > MaximumFrameBytes) throw new InvalidDataException("Invalid control frame length.");
        byte[] data = new byte[length];
        await stream.ReadExactlyAsync(data, ct).ConfigureAwait(false);
        return JsonSerializer.Deserialize<WireMessage>(data, Json)
            ?? throw new InvalidDataException("Empty control message.");
    }

    internal static string Fingerprint(X509Certificate2 certificate) =>
        Convert.ToHexString(SHA256.HashData(certificate.RawData));

    internal static bool SameFingerprint(string a, string b)
    {
        try
        {
            byte[] left = Convert.FromHexString(a.Replace(":", "", StringComparison.Ordinal));
            byte[] right = Convert.FromHexString(b.Replace(":", "", StringComparison.Ordinal));
            return left.Length == 32 && right.Length == 32 && CryptographicOperations.FixedTimeEquals(left, right);
        }
        catch (FormatException) { return false; }
    }

    internal static void ValidateIdentity(WireMessage hello)
    {
        if (hello.Type != "hello" || hello.Protocol != 2 ||
            !Guid.TryParseExact(hello.Id, "N", out _) ||
            string.IsNullOrWhiteSpace(hello.Name) || hello.Name.Length > 128 ||
            hello.Name.Any(char.IsControl) || hello.Desktop?.Screens is null ||
            hello.Desktop.Screens.Length is < 1 or > 32 ||
            hello.Desktop.Screens.Any(s => s.Width is < 1 or > 65536 || s.Height is < 1 or > 65536 ||
                Math.Abs((long)s.X) > 1_000_000 || Math.Abs((long)s.Y) > 1_000_000 ||
                !double.IsFinite(s.Scale) || s.Scale is <= 0 or > 16))
            throw new InvalidDataException("Invalid peer identity or unsupported protocol.");
        if (hello.State is not null) ValidateState(hello.State);
    }

    internal static void ValidateState(ReceiverState state)
    {
        if (state.Epoch < 0 || state.Ready && state.Epoch == 0 || state.Message is null || state.Message.Length > 1024 || state.Desktop?.Screens is null ||
            state.SecureDesktop && state.ClipboardAvailable ||
            !state.Ready && (state.ClipboardAvailable || state.SasAvailable) ||
            state.Desktop.Screens.Length > 32 || state.Ready && state.Desktop.Screens.Length == 0 ||
            state.Desktop.Screens.Any(s => s.Width is < 1 or > 65536 || s.Height is < 1 or > 65536 ||
                Math.Abs((long)s.X) > 1_000_000 || Math.Abs((long)s.Y) > 1_000_000 ||
                !double.IsFinite(s.Scale) || s.Scale is <= 0 or > 16))
            throw new InvalidDataException("Invalid receiver state.");
    }
}
