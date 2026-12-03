using SaruKey.Core.Services;

namespace SaruKey.Core;

public enum DeviceRole { Controller, Client }
public enum LayoutKind { Row, Grid }
public enum InputKind { MouseMove, MouseDown, MouseUp, Wheel, KeyDown, KeyUp, Reset }
public enum ClipboardKind { Text, Png, File }

public sealed record ScreenRect(int X, int Y, int Width, int Height, double Scale = 1)
{
    public int Right => X + Width;
    public int Bottom => Y + Height;
    public bool Contains(double x, double y) => x >= X && x < Right && y >= Y && y < Bottom;
}
public sealed record DesktopInfo(ScreenRect[] Screens)
{
    public ScreenRect Bounds => Screens.Length == 0 ? new(0, 0, 1920, 1080) : new(
        Screens.Min(s => s.X), Screens.Min(s => s.Y),
        Screens.Max(s => s.Right) - Screens.Min(s => s.X), Screens.Max(s => s.Bottom) - Screens.Min(s => s.Y));
}
public sealed record BackendCapabilities(bool Capture, bool Inject, bool Clipboard, bool HotkeyActivation);
public sealed record InputEvent(InputKind Kind, int Code = 0, double X = 0, double Y = 0,
    double DeltaX = 0, double DeltaY = 0, int Wheel = 0, bool Horizontal = false, long ReceiverEpoch = 0);
public sealed record DeviceInfo(string Id, string Name, int Slot, DesktopInfo Desktop);
public sealed record ClipboardContent(ClipboardKind Kind, string? Text = null, byte[]? Png = null,
    string? FilePath = null, string? FileName = null);
public sealed record TrustedDevice(string Id, string Name, string Fingerprint);

public sealed class AppSettings
{
    public string DeviceId { get; set; } = Guid.NewGuid().ToString("N");
    public string DeviceName { get; set; } = Environment.MachineName;
    public DeviceRole Role { get; set; } = DeviceRole.Controller;
    public string ControllerHost { get; set; } = "";
    public string SharedKey { get; set; } = "";
    public bool UseSignedTcp { get; set; }
    public int ClientSlot { get; set; } = 2;
    public int ControlPort { get; set; } = 47121;
    public int BulkPort { get; set; } = 47122;
    public int DiscoveryPort { get; set; } = 47123;
    public LayoutKind Layout { get; set; }
    public bool SwitchAtScreenEdge { get; set; } = true;
    public bool ClipboardEnabled { get; set; } = true;
    public bool AutoStart { get; set; }
    public List<TrustedDevice> TrustedDevices { get; set; } = [];
    public Dictionary<string, int> SlotAssignments { get; set; } = [];
}

public interface IInputBackend : IDisposable
{
    DesktopInfo Desktop { get; }
    BackendCapabilities Capabilities { get; }
    event Action<InputEvent>? InputCaptured;
    event Action<int>? SwitchRequested;
    event Action<bool>? SessionAvailableChanged;
    void Start(bool capture);
    void SetRemoteCapture(bool enabled);
    void Inject(InputEvent input);
    void ReleaseAll();
}

public interface IClipboardBackend : IDisposable
{
    event Action<ClipboardContent>? Changed;
    void Start();
    Task SetAsync(ClipboardContent content, CancellationToken cancellationToken = default);
}

public sealed record PairingRequest(string DeviceId, string Name, string Fingerprint, CancellationToken CancellationToken = default, bool SharedKeyVerified = false);
public sealed record TransferProgress(string Name, long Completed, long Total);

public interface IPeerTransport : IAsyncDisposable
{
    event Action<DeviceInfo>? PeerConnected;
    event Action<string>? PeerDisconnected;
    event Action<string, InputEvent>? InputReceived;
    event Action<string, ClipboardContent>? ClipboardReceived;
    event Action<TransferProgress>? TransferProgressChanged;
    event Action<string>? StatusChanged;
    // Bounded set of diagnostic categories, with locally formatted messages.
    event Action<string, string>? ReceiverDiagnostic;
    event Action<string, ReceiverState>? PeerStateChanged;
    Func<PairingRequest, Task<bool>>? ConfirmPairingAsync { get; set; }
    string LocalFingerprint { get; }
    IReadOnlyList<DeviceInfo> Peers { get; }
    IReadOnlyDictionary<string, ReceiverState> PeerStates { get; }
    Func<long, CancellationToken, Task<RemoteCommandResult>>? SecureAttentionHandler { get; set; }
    Task SetReceiverStateAsync(ReceiverState state, CancellationToken cancellationToken = default);
    Task<RemoteCommandResult> RequestSecureAttentionAsync(string peerId, CancellationToken cancellationToken = default);
    Task StartAsync(AppSettings settings, DesktopInfo desktop, CancellationToken cancellationToken = default);
    Task SendInputAsync(string peerId, InputEvent input, CancellationToken cancellationToken = default);
    Task SendClipboardAsync(ClipboardContent content, string? targetPeerId = null, CancellationToken cancellationToken = default);
    Task StopAsync();
}
