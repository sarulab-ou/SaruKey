using System.Collections.Concurrent;
using SaruKey.Core;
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
await using var host = new ReceiverHost(directory, "fixture-fingerprint", save =>
{
    var transport = new FakeTransport(); transports.Add(transport); return transport;
}, (request, ct) =>
{
    calls.Enqueue(request);
    bool accepted = request.Operation is BrokerOperation.Status or BrokerOperation.Release || request.Epoch == brokerState.Epoch;
    return Task.FromResult(new BrokerResponse(accepted, "fixture result", brokerState));
});
try
{
    await host.InitializeAsync();
    Check(!host.GetStatus().Configured && transports.Count == 0, "unconfigured boot opens no network transport");
    await Task.Delay(350);
    Check(!calls.Any(c => c.Operation == BrokerOperation.Heartbeat), "broker status polling does not arm a disconnected input lease");
    var initialId = host.GetStatus().Settings!.DeviceId;
    var settings = new AppSettings { DeviceName = "Receiver fixture", ControllerHost = "127.0.0.1", DeviceId = "attacker-supplied", Role = DeviceRole.Controller,
        TrustedDevices = [new("attacker", "Injected pin", "00")], SlotAssignments = new() { ["attacker"] = 4 } };
    Check(!(await host.HandleRequestAsync(user, new(ReceiverOperation.Configure, settings), default)).Success, "normal active user cannot configure receiver");
    Check((await host.HandleRequestAsync(admin, new(ReceiverOperation.Configure, settings), default)).Success, "administrator can configure receiver");
    var status = host.GetStatus();
    Check(status.Settings!.DeviceId == initialId && status.Settings.Role == DeviceRole.Client && status.Settings.TrustedDevices.Count == 0 && status.Settings.SlotAssignments.Count == 0,
        "configuration cannot replace machine identity, role, pins or slot assignments");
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
    using var pairingCancellation = new CancellationTokenSource();
    Task<bool> pairing = network.ConfirmPairingAsync!(new(Guid.NewGuid().ToString("N"), "controller fixture", "AB", pairingCancellation.Token));
    await Until(() => host.GetStatus().PendingPairings.Length == 1);
    string pairingId = host.GetStatus().PendingPairings.Single().Id;
    Check(!(await host.HandleRequestAsync(user, new(ReceiverOperation.PairingDecision, PairingId: pairingId, Approved: true), default)).Success && !pairing.IsCompleted,
        "unattended and normal-user pairing cannot approve trust");
    await host.HandleRequestAsync(admin, new(ReceiverOperation.PairingDecision, PairingId: pairingId, Approved: true), default);
    Check(await pairing, "explicit elevated approval resolves the matching pending pairing");
    await host.HandleRequestAsync(admin, new(ReceiverOperation.Disable), default);
    Check(!host.GetStatus().Configured && !host.GetStatus().Running && new ReceiverSettingsStore(directory).Load().DeviceId == initialId,
        "disable persists and stops networking while retaining machine settings");
    var store = new ReceiverSettingsStore(directory);
    var original = store.Load(); original.TrustedDevices.Add(new("preserved", "fixture", "AA"));
    Check(ReceiverSettingsStore.ApplyConfiguration(original, settings).TrustedDevices.Single().Id == "preserved", "reconfiguration preserves existing trust entries");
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
    public event Action<string, ReceiverState>? PeerStateChanged;
    public Func<PairingRequest, Task<bool>>? ConfirmPairingAsync { get; set; }
    public Func<long, CancellationToken, Task<RemoteCommandResult>>? SecureAttentionHandler { get; set; }
    public string LocalFingerprint => "fixture";
    public IReadOnlyList<DeviceInfo> Peers => [];
    public IReadOnlyDictionary<string, ReceiverState> PeerStates => new Dictionary<string, ReceiverState>();
    public ReceiverState? State;
    public ClipboardContent? LastClipboard;
    public void Connect() => PeerConnected?.Invoke(new("controller", "fixture", 1, new([new(0, 0, 1920, 1080)])));
    public void Input(InputEvent input) => InputReceived?.Invoke("controller", input);
    public void Clipboard(ClipboardContent content) => ClipboardReceived?.Invoke("controller", content);
    public Task SetReceiverStateAsync(ReceiverState state, CancellationToken cancellationToken = default) { State = state; return Task.CompletedTask; }
    public Task<RemoteCommandResult> RequestSecureAttentionAsync(string peerId, CancellationToken cancellationToken = default) => Task.FromResult(new RemoteCommandResult(false, "fixture"));
    public Task StartAsync(AppSettings settings, DesktopInfo desktop, CancellationToken cancellationToken = default) => Task.CompletedTask;
    public Task SendInputAsync(string peerId, InputEvent input, CancellationToken cancellationToken = default) => Task.CompletedTask;
    public Task SendClipboardAsync(ClipboardContent content, string? targetPeerId = null, CancellationToken cancellationToken = default) { LastClipboard = content; return Task.CompletedTask; }
    public Task StopAsync() { PeerDisconnected?.Invoke("controller"); return Task.CompletedTask; }
    public ValueTask DisposeAsync() => new(StopAsync());
}
