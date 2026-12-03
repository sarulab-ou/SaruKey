using System.Collections.Concurrent;
using System.Text.Json;
using SaruKey.Core;
using SaruKey.Core.Networking;
using SaruKey.Core.Services;
using SaruKey.Receiver;
using SaruKey.Windows.Services;

var directory = Path.Combine(Path.GetTempPath(), "SaruKeyReceiverTests-" + Guid.NewGuid().ToString("N"));
var desktop = new DesktopInfo([new(0, 0, 1920, 1080)]);
var brokerState = new ReceiverState(10, true, false, true, true, desktop, "normal fixture");
var calls = new ConcurrentQueue<BrokerRequest>();
var transports = new List<FakeTransport>();
var admin = new PipeCaller("fixture-admin", 1, 1, true, false, false, false);
var user = new PipeCaller("fixture-user", 1, 2, false, true, false, false);
var stranger = new PipeCaller("other-user", 2, 3, false, false, false, false);
int checks = 0;
long milliseconds = 1000;
await using var host = new ReceiverHost(directory, "fixture-fingerprint", save =>
{
    var transport = new FakeTransport(); transports.Add(transport); return transport;
}, (request, ct) =>
{
    calls.Enqueue(request);
    bool accepted = request.Operation is BrokerOperation.Status or BrokerOperation.Release || request.Epoch == brokerState.Epoch;
    return Task.FromResult(new BrokerResponse(accepted, "fixture result", brokerState));
}, () => Interlocked.Read(ref milliseconds));
try
{
    await host.InitializeAsync();
    Check(!host.GetStatus().Configured && transports.Count == 0, "unconfigured boot opens no network transport");
    await Task.Delay(350);
    Check(!calls.Any(c => c.Operation == BrokerOperation.Heartbeat), "broker status polling does not arm a disconnected input lease");
    var initialId = host.GetStatus().Settings!.DeviceId;
    var settings = new AppSettings { DeviceName = "Receiver fixture", ControllerHost = "127.0.0.1", ClientSlot = 4,
        SharedKey = "Fixture123", DeviceId = "attacker-supplied", Role = DeviceRole.Controller,
        TrustedDevices = [new("attacker", "Injected pin", "00")], SlotAssignments = new() { ["attacker"] = 4 } };
    Check(!(await host.HandleRequestAsync(user, new(ReceiverOperation.Configure, settings), default)).Success, "normal active user cannot configure receiver");
    Check((await host.HandleRequestAsync(admin, new(ReceiverOperation.Configure, settings), default)).Success, "administrator can configure receiver");
    var status = host.GetStatus();
    Check(status.Settings!.DeviceId == initialId && status.Settings.Role == DeviceRole.Client && status.Settings.TrustedDevices.Count == 0 &&
        status.Settings.SlotAssignments.Count == 0 && status.Settings.ClientSlot == 2 && status.Settings.ControllerHost == "",
        "receiver configuration cannot set the master address, slave number, identity or pins");
    var network = transports.Last();
    network.Connect();
    await Until(() => calls.Any(c => c.Operation == BrokerOperation.Heartbeat));
    Check(!host.GetStatus().State.ClipboardAvailable, "clipboard unavailable before normal user bridge poll");
    long oldEpoch = host.GetStatus().State.Epoch;
    var poll = await host.HandleClipboardAsync(user, new(ClipboardOperation.Poll, oldEpoch), default);
    Check(poll.State!.ClipboardAvailable && poll.State.Epoch > oldEpoch && poll.Payload is null, "first poll registers bridge and returns fresh epoch without stale payload");
    Check(!(await host.HandleClipboardAsync(user, new(ClipboardOperation.Publish, oldEpoch, new(ClipboardKind.Text, "stale")), default)).Success,
        "clipboard publish from old epoch is rejected");
    long normalEpoch = poll.State.Epoch;
    network.Clipboard(new(ClipboardKind.Text, "received fixture"));
    await Until(() => host.HandleClipboardAsync(user, new(ClipboardOperation.Poll, normalEpoch), default).GetAwaiter().GetResult().Payload is not null);
    poll = await host.HandleClipboardAsync(user, new(ClipboardOperation.Poll, normalEpoch), default);
    Check(poll.Payload?.Text == "received fixture", "received clipboard is exposed only to current authorized normal bridge");
    Check(!(await host.HandleClipboardAsync(stranger, new(ClipboardOperation.Poll, normalEpoch), default)).Success, "inactive-session user cannot access clipboard");
    Check(!(await host.HandleClipboardAsync(user, new(ClipboardOperation.Publish, normalEpoch, new(ClipboardKind.File, Data: [1, 2], FileName: "../escape")), default)).Success,
        "file packet traversal rejected before any privileged path access");
    Check((await host.HandleClipboardAsync(user, new(ClipboardOperation.Publish, normalEpoch, new(ClipboardKind.File, Data: [1, 2], FileName: "fixture.bin")), default)).Success &&
        network.LastClipboard?.FilePath?.StartsWith(directory, StringComparison.OrdinalIgnoreCase) == true,
        "file bytes are staged under service-owned generated path");
    Check(!File.Exists(network.LastClipboard!.FilePath), "outgoing service staging file is removed after transfer");
    brokerState = new(11, true, true, false, true, desktop, "secure fixture");
    await host.RefreshBrokerAsync();
    long secureEpoch = host.GetStatus().State.Epoch;
    Check(secureEpoch > normalEpoch && !host.GetStatus().State.ClipboardAvailable, "secure transition advances network epoch and disables clipboard");
    Check(!(await host.HandleClipboardAsync(user, new(ClipboardOperation.Poll, secureEpoch), default)).Success, "secure desktop cannot poll clipboard");
    int inputCount = calls.Count(c => c.Operation == BrokerOperation.Input && c.Input?.Kind == InputKind.KeyDown);
    network.Input(new(InputKind.KeyDown, Code: 4, ReceiverEpoch: normalEpoch));
    network.Input(new(InputKind.KeyDown, Code: 5, ReceiverEpoch: secureEpoch));
    await Until(() => calls.Count(c => c.Operation == BrokerOperation.Input && c.Input?.Kind == InputKind.KeyDown) > inputCount);
    Check(calls.Where(c => c.Operation == BrokerOperation.Input && c.Input?.Kind == InputKind.KeyDown).Last() is { Epoch: 11, Input.Code: 5, Input.ReceiverEpoch: 11 } &&
        calls.Count(c => c.Operation == BrokerOperation.Input && c.Input?.Kind == InputKind.KeyDown) == inputCount + 1,
        "only current network input reaches broker, mapped to broker epoch");
    Check(!(await network.SecureAttentionHandler!(normalEpoch, default)).Success && (await network.SecureAttentionHandler!(secureEpoch, default)).Success,
        "secure attention is fenced separately from ordinary input");
    Check((await host.HandleRequestAsync(user, new(ReceiverOperation.Pause), default)).Success && !host.GetStatus().State.Ready && calls.Last().Operation == BrokerOperation.Release,
        "normal user pause stops readiness and explicitly releases broker lease");
    await host.HandleRequestAsync(user, new(ReceiverOperation.Resume), default);
    brokerState = new(12, true, false, true, true, desktop, "normal fixture");
    await host.RefreshBrokerAsync();
    poll = await host.HandleClipboardAsync(user, new(ClipboardOperation.Poll, host.GetStatus().State.Epoch), default);
    poll = await host.HandleClipboardAsync(user, new(ClipboardOperation.Poll, poll.State!.Epoch), default);
    Check(poll.Payload is null, "old clipboard is discarded across secure and pause transitions");
    await Task.Delay(3350);
    Check(!host.GetStatus().State.ClipboardAvailable && host.GetStatus().State.Ready && host.GetStatus().Running, "UI exit expires clipboard bridge while receiver input service continues");
    var stateGate = (SemaphoreSlim)typeof(ReceiverHost).GetField("_stateGate", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!.GetValue(host)!;
    long beforeTransition = host.GetStatus().State.Epoch;
    await stateGate.WaitAsync();
    Task transition;
    try
    {
        brokerState = new(13, true, true, false, true, desktop, "secure transition fixture");
        transition = host.RefreshBrokerAsync();
        await Until(() => ((ReceiverState)typeof(ReceiverHost).GetField("_brokerState", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!.GetValue(host)!).Epoch == 13);
        network.Input(new(InputKind.KeyDown, Code: 9, ReceiverEpoch: beforeTransition));
        await Until(() => calls.Any(c => c.Input?.Code == 9));
        Check(calls.Last(c => c.Input?.Code == 9).Epoch == 12, "stalled state publication never remaps stale normal input to a new secure broker epoch");
        Check(!(await network.SecureAttentionHandler!(beforeTransition, default)).Success && calls.Last(c => c.Operation == BrokerOperation.SecureAttention).Epoch == 12,
            "stalled state publication cannot redirect stale SAS to a new desktop");
    }
    finally { stateGate.Release(); }
    await transition;
    // Previously saved manual settings remain readable. Create a fixture directly,
    // since new slave configuration accepts only a shared key.
    string legacyDirectory = Path.Combine(directory, "legacy");
    new ReceiverSettingsStore(legacyDirectory).Save(new() { Role = DeviceRole.Client, ControllerHost = "127.0.0.1" });
    var legacyNetwork = new FakeTransport();
    await using (var legacyHost = new ReceiverHost(legacyDirectory, "legacy-fingerprint", _ => legacyNetwork,
        (_, _) => Task.FromResult(new BrokerResponse(true, "legacy fixture", brokerState))))
    {
        await legacyHost.InitializeAsync();
        Check(!await legacyNetwork.ConfirmPairingAsync!(new(Guid.NewGuid().ToString("N"), "unattended", "AB")),
            "new manual registrations are rejected while a legacy receiver is on a secure desktop");
        brokerState = new(14, true, false, true, true, desktop, "normal fixture");
        using var pairingCancellation = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task<bool> pairing = legacyNetwork.ConfirmPairingAsync!(new(Guid.NewGuid().ToString("N"), "controller fixture", "AB", pairingCancellation.Token));
        await Until(() => legacyHost.GetStatus().PendingPairings.Length == 1);
        string pairingId = legacyHost.GetStatus().PendingPairings.Single().Id;
        Check(!(await legacyHost.HandleRequestAsync(user, new(ReceiverOperation.PairingDecision, PairingId: pairingId, Approved: true), default)).Success && !pairing.IsCompleted,
            "unattended and normal-user pairing cannot approve trust");
        await legacyHost.HandleRequestAsync(admin, new(ReceiverOperation.PairingDecision, PairingId: pairingId, Approved: true), default);
        Check(await pairing, "explicit elevated approval resolves a legacy pending pairing");
    }
    await host.RefreshBrokerAsync();
    await host.HandleRequestAsync(admin, new(ReceiverOperation.Disable), default);
    Check(!host.GetStatus().Configured && !host.GetStatus().Running && new ReceiverSettingsStore(directory).Load().DeviceId == initialId,
        "disable persists and stops networking while retaining machine settings");
    var store = new ReceiverSettingsStore(directory);
    var original = store.Load(); original.TrustedDevices.Add(new("preserved", "fixture", "AA"));
    original.ControllerHost = "previous-master";
    original.ClientSlot = 3;
    Check(ReceiverSettingsStore.ApplyConfiguration(original, settings).TrustedDevices.Single().Id == "preserved", "reconfiguration preserves existing trust entries");

    var keySettings = new AppSettings { DeviceName = "Hostless receiver", SharedKey = "00112233-44556677-8899AABB-CCDDEEFF" };
    var configured = ReceiverSettingsStore.ApplyConfiguration(original, keySettings);
    Check(configured.ControllerHost == "" && configured.ClientSlot == 3 && configured.SharedKey == "00112233445566778899AABBCCDDEEFF" && configured.TrustedDevices.Single().Id == "preserved",
        "hostless configuration normalizes the common key without replacing identity or trust");
    keySettings.SharedKey = "Study123";
    keySettings.UseSignedTcp = true;
    configured = ReceiverSettingsStore.ApplyConfiguration(original, keySettings);
    Check(configured.SharedKey == "Study123" && configured.DeviceId == original.DeviceId && configured.TrustedDevices.Single().Id == "preserved",
        "self-chosen short key preserves case, receiver identity and trust");
    foreach (var invalid in new[] { "", "1234567890123", "not-a-generated-key" })
    {
        try { ReceiverSettingsStore.ApplyConfiguration(original, new() { SharedKey = invalid }); throw new Exception("invalid key accepted"); }
        catch (ArgumentException) { Check(true, "hostless configuration rejects an empty or invalid common key"); }
    }
    Check(!(await host.HandleRequestAsync(user, new(ReceiverOperation.AllowSharedKeyPairing), default)).Success,
        "normal user cannot open a common-key enrollment window");
    Check((await host.HandleRequestAsync(admin, new(ReceiverOperation.Configure, keySettings), default)).Success,
        "administrator can configure a receiver without any host address");
    Check(host.GetStatus().Settings!.UseSignedTcp && new ReceiverSettingsStore(directory).Load().UseSignedTcp,
        "administrator applies and persists the explicit signed TCP setting");
    network = transports.Last();
    PairingRequest KeyRequest() => new(Guid.NewGuid().ToString("N"), "same-key controller", "AB", default, SharedKeyVerified: true);
    Check(host.GetStatus().SharedKeyConfigured && host.GetStatus().Settings!.SharedKey == "" && host.GetStatus().PairingSecondsRemaining == 300,
        "public status reports key presence and enrollment countdown without revealing the key");
    var userStatus = await host.HandleRequestAsync(user, new(ReceiverOperation.Query), default);
    var adminStatus = await host.HandleRequestAsync(admin, new(ReceiverOperation.Query), default);
    var systemStatus = await host.HandleRequestAsync(new("system", 0, 4, true, false, false, true), new(ReceiverOperation.Query), default);
    Check(userStatus.Status!.Settings!.SharedKey == "" && systemStatus.Status!.Settings!.SharedKey == "" &&
        adminStatus.Status!.Settings!.SharedKey == configured.SharedKey, "only elevated administrator Query reveals the common key");
    network.Diagnostic("query", "UDP search received");
    network.Diagnostic("reply", "UDP reply sent");
    network.Diagnostic("query", "duplicate query");
    var historyResponse = await host.HandleRequestAsync(user, new(ReceiverOperation.Query), default);
    var serialized = JsonSerializer.Serialize(historyResponse);
    var history = JsonSerializer.Deserialize<ReceiverResponse>(serialized)!.Status!.Diagnostics!;
    Check(history.Entries.Select(entry => entry.Message).TakeLast(2).SequenceEqual(["UDP search received", "UDP reply sent"]) &&
        !serialized.Contains(configured.SharedKey, StringComparison.Ordinal),
        "active console Query delivers ordered diagnostics through JSON without the key or duplicate network events");
    Check((await host.HandleRequestAsync(stranger, new(ReceiverOperation.Query), default)).Status is null,
        "inactive sessions cannot read receiver diagnostics");
    Check(await network.ConfirmPairingAsync!(KeyRequest()) && host.GetStatus().PendingPairings.Length == 0,
        "verified common key enrolls during the administrator-opened normal-desktop window");
    Check(!await network.ConfirmPairingAsync!(new(Guid.NewGuid().ToString("N"), "unproven controller", "AB")),
        "key-configured receiver does not fall back to unproven manual pairing");
    Interlocked.Add(ref milliseconds, 300_001);
    Check(!await network.ConfirmPairingAsync!(KeyRequest()) && host.GetStatus().PairingSecondsRemaining == 0,
        "new common-key enrollment expires after five minutes without wall-clock sleeps");
    Check(host.GetStatus().Diagnostics!.Entries.Any(entry => entry.Message.Contains("登録待ちを開始（5分）", StringComparison.Ordinal)),
        "receiver history explains when a verified new peer must reopen enrollment");
    Check((await host.HandleRequestAsync(admin, new(ReceiverOperation.AllowSharedKeyPairing), default)).Success && await network.ConfirmPairingAsync!(KeyRequest()),
        "administrator can explicitly reopen a timed-out enrollment window");
    await host.HandleRequestAsync(user, new(ReceiverOperation.Pause), default);
    await host.HandleRequestAsync(user, new(ReceiverOperation.Resume), default);
    Check(!await network.ConfirmPairingAsync!(KeyRequest()), "pause closes enrollment and resume cannot silently reopen it");
    await host.HandleRequestAsync(admin, new(ReceiverOperation.AllowSharedKeyPairing), default);
    brokerState = new(20, true, true, false, true, desktop, "locked or UAC fixture");
    await host.RefreshBrokerAsync();
    Check(!await network.ConfirmPairingAsync!(KeyRequest()) &&
        !(await host.HandleRequestAsync(admin, new(ReceiverOperation.AllowSharedKeyPairing), default)).Success,
        "lock and UAC reject new same-key peers and cannot open an enrollment window");
    brokerState = new(21, true, false, true, true, desktop, "unlocked fixture");
    await host.RefreshBrokerAsync();
    Check(!await network.ConfirmPairingAsync!(KeyRequest()), "unlock does not revive the enrollment window closed at lock");
    await host.HandleRequestAsync(admin, new(ReceiverOperation.AllowSharedKeyPairing), default);
    brokerState = ReceiverState.Unavailable("broker unavailable fixture");
    await host.RefreshBrokerAsync();
    Check(host.GetStatus().PairingSecondsRemaining == 0 && !await network.ConfirmPairingAsync!(KeyRequest()) &&
        !(await host.HandleRequestAsync(admin, new(ReceiverOperation.AllowSharedKeyPairing), default)).Success,
        "broker unavailability closes enrollment and prevents reopening while its desktop state is unknown");
    brokerState = new(22, true, false, true, true, desktop, "broker recovered fixture");
    await host.RefreshBrokerAsync();
    Check(host.GetStatus().PairingSecondsRemaining == 0 && !await network.ConfirmPairingAsync!(KeyRequest()),
        "broker recovery requires a new administrator enrollment request instead of reviving the old window");
    await host.HandleRequestAsync(admin, new(ReceiverOperation.AllowSharedKeyPairing), default);
    FakeTransport? restartedNetwork = null;
    await using (var restarted = new ReceiverHost(directory, "fixture-fingerprint", _ => restartedNetwork = new(),
        (request, ct) => Task.FromResult(new BrokerResponse(true, "fixture", brokerState)), () => Interlocked.Read(ref milliseconds)))
    {
        await restarted.InitializeAsync();
        Check(restarted.GetStatus().SharedKeyConfigured && restarted.GetStatus().PairingSecondsRemaining == 0 &&
            !await restartedNetwork!.ConfirmPairingAsync!(KeyRequest()), "service restart retains the key but never restores a new-peer enrollment window");
        Check(restarted.GetStatus().Diagnostics!.ServiceInstance != history.ServiceInstance,
            "service restart identifies its new diagnostic history even when entry sequences restart");
    }
    var failedTransport = new FakeTransport { StartFailure = new IOException("fixture discovery port unavailable") };
    bool failStart = true;
    await using (var repairable = new ReceiverHost(directory, "fixture-fingerprint", _ => failStart ? failedTransport : new FakeTransport(),
        (request, ct) => Task.FromResult(new BrokerResponse(true, "fixture", brokerState))))
    {
        await repairable.InitializeAsync();
        var failedStatus = await repairable.HandleRequestAsync(admin, new(ReceiverOperation.Query), default);
        Check(failedStatus.Success && failedStatus.Status is { Configured: true, Running: false, PairingSecondsRemaining: 0 } &&
            failedTransport.Disposed && failedStatus.Message.Contains("port unavailable", StringComparison.Ordinal),
            "network startup failure disposes transport while administration remains available with retained settings");
        var configureFailed = await repairable.HandleRequestAsync(admin, new(ReceiverOperation.Configure, keySettings), default);
        Check(!configureFailed.Success && configureFailed.Status is { Running: false, PairingSecondsRemaining: 0 },
            "configuration startup failure cannot report a running receiver or leave enrollment open");
        failStart = false;
        var repaired = await repairable.HandleRequestAsync(admin, new(ReceiverOperation.Configure, keySettings), default);
        Check(repaired.Success && repaired.Status is { Running: true, PairingSecondsRemaining: > 0 },
            "administrator can retry receiver configuration after network startup failure");
    }
    await host.HandleRequestAsync(admin, new(ReceiverOperation.Disable), default);
    Check(host.GetStatus().PairingSecondsRemaining == 0 && new ReceiverSettingsStore(directory).Load().SharedKey == configured.SharedKey,
        "disable closes enrollment while preserving the machine common key");
    var lastSequence = host.GetStatus().Diagnostics!.Entries.Last().Sequence;
    for (int i = 0; i < 21; i++)
    {
        await host.HandleRequestAsync(user, new(ReceiverOperation.Pause), default);
        await host.HandleRequestAsync(user, new(ReceiverOperation.Resume), default);
    }
    var retained = host.GetStatus().Diagnostics!.Entries;
    Check(retained.Length == 40 && retained[0].Sequence == lastSequence + 3 && retained[^1].Sequence == lastSequence + 42,
        "receiver history keeps only the 40 most recent entries with stable sequence numbers");
    Console.WriteLine($"All {checks} receiver fixture checks passed. No services installed or desktops changed.");
}
finally
{
    await host.DisposeAsync();
    Directory.Delete(directory, true);
}
void Check(bool value, string label) { if (!value) throw new Exception("FAIL: " + label); checks++; Console.WriteLine("PASS: " + label); }
static async Task Until(Func<bool> condition)
{
    using var timeout = new CancellationTokenSource(5000);
    while (!condition()) await Task.Delay(20, timeout.Token);
}

#pragma warning disable CS0067
sealed class FakeTransport : IPeerTransport
{
    public event Action<DeviceInfo>? PeerConnected;
    public event Action<string>? PeerDisconnected;
    public event Action<string, InputEvent>? InputReceived;
    public event Action<string, ClipboardContent>? ClipboardReceived;
    public event Action<TransferProgress>? TransferProgressChanged;
    public event Action<string>? StatusChanged;
    public event Action<string, string>? ReceiverDiagnostic;
    public event Action<string, ReceiverState>? PeerStateChanged;
    public Func<PairingRequest, Task<bool>>? ConfirmPairingAsync { get; set; }
    public Func<long, CancellationToken, Task<RemoteCommandResult>>? SecureAttentionHandler { get; set; }
    public string LocalFingerprint => "fixture";
    public IReadOnlyList<DeviceInfo> Peers => [];
    public IReadOnlyDictionary<string, ReceiverState> PeerStates => new Dictionary<string, ReceiverState>();
    public ReceiverState? State;
    public ClipboardContent? LastClipboard;
    public Exception? StartFailure;
    public bool Disposed;
    public void Connect() => PeerConnected?.Invoke(new("controller", "fixture", 1, new([new(0, 0, 1920, 1080)])));
    public void Input(InputEvent input) => InputReceived?.Invoke("controller", input);
    public void Clipboard(ClipboardContent content) => ClipboardReceived?.Invoke("controller", content);
    public void Diagnostic(string category, string message) => ReceiverDiagnostic?.Invoke(category, message);
    public Task SetReceiverStateAsync(ReceiverState state, CancellationToken cancellationToken = default) { State = state; return Task.CompletedTask; }
    public Task<RemoteCommandResult> RequestSecureAttentionAsync(string peerId, CancellationToken cancellationToken = default) => Task.FromResult(new RemoteCommandResult(false, "fixture"));
    public Task StartAsync(AppSettings settings, DesktopInfo desktop, CancellationToken cancellationToken = default) =>
        StartFailure is null ? Task.CompletedTask : Task.FromException(StartFailure);
    public Task SendInputAsync(string peerId, InputEvent input, CancellationToken cancellationToken = default) => Task.CompletedTask;
    public Task SendClipboardAsync(ClipboardContent content, string? targetPeerId = null, CancellationToken cancellationToken = default) { LastClipboard = content; return Task.CompletedTask; }
    public Task StopAsync() { PeerDisconnected?.Invoke("controller"); return Task.CompletedTask; }
    public ValueTask DisposeAsync() { Disposed = true; return new(StopAsync()); }
}
