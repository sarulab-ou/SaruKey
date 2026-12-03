namespace SaruKey.Core.Services;

/// <summary>Authenticated receiver state; epochs fence input across desktop/session transitions.</summary>
public sealed record ReceiverState(long Epoch, bool Ready, bool SecureDesktop, bool ClipboardAvailable,
    bool SasAvailable, DesktopInfo Desktop, string Message)
{
    public static ReceiverState Unavailable(string message = "slaveの準備ができていません。") =>
        new(0, false, false, false, false, new DesktopInfo([]), message);
}

public sealed record RemoteCommandResult(bool Success, string Message);

public enum ReceiverOperation { Query, Configure, Pause, Resume, PairingDecision, ForgetPeer, Disable, AllowSharedKeyPairing }
public sealed record PendingPairing(string Id, string DeviceId, string Name, string Fingerprint);
public sealed record ReceiverRequest(ReceiverOperation Operation, AppSettings? Settings = null,
    string? PairingId = null, bool Approved = false, string? PeerId = null);
public sealed record ReceiverLogEntry(long Sequence, DateTimeOffset Time, string Message);
public sealed record ReceiverLogSnapshot(Guid ServiceInstance, ReceiverLogEntry[] Entries);
public sealed record ReceiverStatus(bool Configured, bool Running, bool Paused, string Fingerprint,
    ReceiverState State, AppSettings? Settings, PendingPairing[] PendingPairings, string Message,
    bool SharedKeyConfigured = false, int PairingSecondsRemaining = 0, ReceiverLogSnapshot? Diagnostics = null);
public sealed record ReceiverResponse(bool Success, string Message, ReceiverStatus? Status = null);

// Files cross the user/service boundary as bounded bytes, never as a privileged filesystem path.
public enum ClipboardOperation { Poll, Publish }
public sealed record ClipboardPacket(ClipboardKind Kind, string? Text = null, byte[]? Data = null,
    string? FileName = null, long Version = 0);
public sealed record ReceiverClipboardRequest(ClipboardOperation Operation, long Epoch,
    ClipboardPacket? Payload = null, long AfterVersion = 0);
public sealed record ReceiverClipboardResponse(bool Success, string Message, ReceiverState? State = null,
    ClipboardPacket? Payload = null);

public enum BrokerOperation { Status, Input, Release, SecureAttention, Heartbeat }
public sealed record BrokerRequest(BrokerOperation Operation, long Epoch = 0, InputEvent? Input = null);
public sealed record BrokerResponse(bool Success, string Message, ReceiverState State);
