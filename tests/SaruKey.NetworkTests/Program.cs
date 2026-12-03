using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography;
using System.Text.Json;
using System.Buffers.Binary;
using SaruKey.Core;
using SaruKey.Core.Networking;
using SaruKey.Core.Services;

string root = Path.Combine(Path.GetTempPath(), "SaruKeyNetworkTests-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
var desktop = new DesktopInfo([new(-1920, 0, 1920, 1080), new(0, 0, 2560, 1440, 1.5)]);
var serverSettings = new AppSettings { Role = DeviceRole.Controller, DeviceName = "Controller", ControlPort = FreePort(), BulkPort = FreePort(), DiscoveryPort = FreePort() };
var aSettings = Settings(DeviceRole.Client, "Client A", 4);
var bSettings = Settings(DeviceRole.Client, "Client B", 3);
var cSettings = Settings(DeviceRole.Client, "Client C", 4);
await using var server = new PeerTransport(Path.Combine(root, "server"));
await using var a = new PeerTransport(Path.Combine(root, "a"));
await using var b = new PeerTransport(Path.Combine(root, "b"));
await using var c = new PeerTransport(Path.Combine(root, "c"));
PeerTransport[] transports = [server, a, b, c];
var statuses = new ConcurrentQueue<string>();
var clips = new ConcurrentDictionary<string, ConcurrentQueue<ClipboardContent>>();
int approvals = 0;
foreach (var (transport, label) in transports.Zip(new[] { "server", "a", "b", "c" }))
{
    clips[label] = new();
    transport.ConfirmPairingAsync = request => { Interlocked.Increment(ref approvals); return Task.FromResult(true); };
    transport.StatusChanged += status => statuses.Enqueue(label + ": " + status);
    transport.ClipboardReceived += (_, content) => clips[label].Enqueue(content);
}

try
{
    await server.StartAsync(serverSettings, desktop);
    await a.StartAsync(aSettings, desktop);
    await Until(() => server.Peers.Count == 1 && a.Peers.Count == 1);
    await b.StartAsync(bSettings, desktop);
    await Until(() => server.Peers.Count == 2 && b.Peers.Count == 1);
    await c.SetReceiverStateAsync(new(1, false, false, false, false, new DesktopInfo([]), "broker starting"));
    await c.StartAsync(cSettings, desktop);
    await Until(() => server.Peers.Count == 3 && c.Peers.Count == 1);
    Check(!server.PeerStates[cSettings.DeviceId].Ready, "receiver connects before desktop broker is ready using fenced unavailable state");
    await c.SetReceiverStateAsync(new(2, true, false, true, false, desktop, "normal"));
    await Until(() => server.PeerStates[cSettings.DeviceId].Ready);
    Check(approvals == 6, "initial pairing requires bilateral approval for all three clients");
    Check(serverSettings.SlotAssignments.Count == 3 && serverSettings.TrustedDevices.Count == 3 &&
        serverSettings.SlotAssignments[aSettings.DeviceId] == 2, "master allocates and persists slots independently of a legacy client proposal");

    await AttemptExtraBulk(a, "stale", "stale bulk channel cannot disconnect the active input session");
    await AttemptExtraBulk(a, "duplicate", "duplicate bulk channel cannot disconnect the active input session");

    var input = new ConcurrentQueue<InputEvent>();
    a.InputReceived += (_, value) => input.Enqueue(value);
    for (int i = 0; i < 200; i++) await server.SendInputAsync(aSettings.DeviceId, new(InputKind.MouseMove, X: i, Y: 42));
    await server.SendInputAsync(aSettings.DeviceId, new(InputKind.KeyDown, Code: 4));
    await server.SendInputAsync(aSettings.DeviceId, new(InputKind.KeyUp, Code: 4));
    await Until(() => input.Count == 202);
    Check(input.Take(200).Select((value, index) => value.X == index).All(value => value), "input order survives real TLS transport");
    await Throws<InvalidOperationException>(() => a.SendInputAsync(serverSettings.DeviceId, new(InputKind.KeyDown, Code: 4)), "clients cannot send input");

    await a.SendClipboardAsync(new(ClipboardKind.Text, Text: "日本語・emoji 🐒\nSecond line"));
    await Until(() => clips["server"].Count == 1 && clips["b"].Count == 1 && clips["c"].Count == 1);
    Check(clips["b"].Last().Text == "日本語・emoji 🐒\nSecond line", "Unicode clipboard is relayed client → controller → other clients");
    await b.SendClipboardAsync(clips["b"].Last());
    await Until(() => clips["a"].Any(p => p.Text == "日本語・emoji 🐒\nSecond line"));
    Check(clips["a"].Last().Text == "日本語・emoji 🐒\nSecond line", "explicitly copied identical content can be sent again");

    byte[] png = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aVfQAAAAASUVORK5CYII=");
    await server.SendClipboardAsync(new(ClipboardKind.Png, Png: png));
    await Until(() => clips["a"].Any(p => p.Kind == ClipboardKind.Png) && clips["b"].Any(p => p.Kind == ClipboardKind.Png));
    Check(clips["a"].Last().Png!.SequenceEqual(png), "PNG clipboard bytes are preserved");

    int sasCalls = 0;
    a.SecureAttentionHandler = (epoch, ct) => { Interlocked.Increment(ref sasCalls); return Task.FromResult(new RemoteCommandResult(epoch == 2, "fixture SAS result")); };
    await a.SetReceiverStateAsync(new(2, true, true, false, true, desktop, "fixture secure desktop"));
    await Until(() => server.PeerStates[aSettings.DeviceId].Epoch == 2);
    int beforeEpochInput = input.Count;
    await server.SendInputAsync(aSettings.DeviceId, new(InputKind.KeyDown, Code: 5, ReceiverEpoch: 1));
    await server.SendInputAsync(aSettings.DeviceId, new(InputKind.KeyDown, Code: 6, ReceiverEpoch: 2));
    await Until(() => input.Count > beforeEpochInput);
    Check(input.Count == beforeEpochInput + 1 && input.Last().Code == 6, "stale receiver epoch input is dropped while current secure input is delivered");
    var sas = await server.RequestSecureAttentionAsync(aSettings.DeviceId);
    Check(sas.Success && sasCalls == 1, "SAS is a distinct authenticated request with an epoch and result");
    await server.SendClipboardAsync(new(ClipboardKind.Text, Text: "must not reach secure desktop"));
    await a.SendClipboardAsync(new(ClipboardKind.Text, Text: "secure clipboard must not escape"));
    await Task.Delay(200);
    Check(!clips["a"].Any(p => p.Text == "must not reach secure desktop") && !clips["server"].Any(p => p.Text == "secure clipboard must not escape"), "secure receiver rejects clipboard in both directions");
    Check(a.Peers.Count == 1 && server.Peers.Count == 3, "secure transition closes bulk without disconnecting input");
    await a.SetReceiverStateAsync(new(3, true, false, true, false, desktop, "normal desktop"));
    await Until(() => server.PeerStates[aSettings.DeviceId].Epoch == 3);
    await server.SendClipboardAsync(new(ClipboardKind.Text, Text: "bulk resumes after unlock"), aSettings.DeviceId);
    await Until(() => clips["a"].Any(p => p.Text == "bulk resumes after unlock"));
    Check(!(await server.RequestSecureAttentionAsync(aSettings.DeviceId)).Success && sasCalls == 1, "unavailable SAS is not forwarded as keyboard input");
    Check(a.Peers.Count == 1, "bulk reconnects after returning to a normal desktop");

    string interrupted = Path.Combine(root, "secure-interrupted.bin");
    using (var sparse = File.Create(interrupted)) sparse.SetLength(8 * 1024 * 1024);
    bool securedDuringTransfer = false;
    void SecureMidTransfer(TransferProgress progress)
    {
        if (progress.Name != "secure-interrupted.bin" || securedDuringTransfer) return;
        securedDuringTransfer = true;
        a.SetReceiverStateAsync(new(4, true, true, false, true, desktop, "secure during transfer")).GetAwaiter().GetResult();
    }
    a.TransferProgressChanged += SecureMidTransfer;
    try { await a.SendClipboardAsync(new(ClipboardKind.File, FilePath: interrupted), bSettings.DeviceId); }
    catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException) { }
    finally { a.TransferProgressChanged -= SecureMidTransfer; }
    await Until(() => server.PeerStates[aSettings.DeviceId].Epoch == 4);
    await Task.Delay(300);
    Check(securedDuringTransfer && !clips["b"].Any(p => p.FileName == "secure-interrupted.bin") && a.Peers.Count == 1,
        "secure transition interrupts in-flight file and prevents hub relay without dropping input");
    await a.SetReceiverStateAsync(new(5, true, false, true, false, desktop, "normal after interrupted file"));
    await Until(() => server.PeerStates[aSettings.DeviceId].Epoch == 5);

    string file = Path.Combine(root, "日本語 sample.bin");
    byte[] fileData = new byte[2 * 1024 * 1024];
    new Random(24).NextBytes(fileData);
    await File.WriteAllBytesAsync(file, fileData);
    int oldServerCount = clips["server"].Count;
    int oldCCount = clips["c"].Count;
    await a.SendClipboardAsync(new(ClipboardKind.File, FilePath: file), bSettings.DeviceId);
    await Until(() => clips["b"].Any(p => p.Kind == ClipboardKind.File));
    string received = clips["b"].Last().FilePath!;
    Check((await File.ReadAllBytesAsync(received)).SequenceEqual(fileData), "targeted streamed file preserves all bytes");
    Check(clips["server"].Count == oldServerCount && clips["c"].Count == oldCCount, "targeted transfer does not overwrite other clipboards");
    Check(Path.GetFileName(received) == Path.GetFileName(file) && received.StartsWith(Path.Combine(root, "b", "received"), StringComparison.Ordinal), "received file uses a local isolated cache path");
    await a.SendClipboardAsync(new(ClipboardKind.File, FilePath: file));
    await Until(() => clips["server"].Any(p => p.Kind == ClipboardKind.File));
    int fileCount = clips["server"].Count;
    fileData[0] ^= 255;
    await File.WriteAllBytesAsync(file, fileData);
    await a.SendClipboardAsync(new(ClipboardKind.File, FilePath: file));
    await Until(() => clips["server"].Count > fileCount);
    Check((await File.ReadAllBytesAsync(clips["server"].Last().FilePath!))[0] == fileData[0], "editing and recopying the same file path sends the updated file");
    await Throws<InvalidDataException>(() => a.SendClipboardAsync(new(ClipboardKind.File, FilePath: file, FileName: "../escape.bin")), "path traversal is rejected");
    await Throws<InvalidDataException>(() => a.SendClipboardAsync(new(ClipboardKind.File, FilePath: file, FileName: "CON.txt")), "reserved file names are rejected");
    string oversized = Path.Combine(root, "too-large.bin");
    using (var sparse = File.Create(oversized)) sparse.SetLength(PeerTransport.MaximumFileBytes + 1);
    await Throws<InvalidDataException>(() => a.SendClipboardAsync(new(ClipboardKind.File, FilePath: oversized)), "oversize file is rejected before transfer");

    if (args.Contains("--large-transfer", StringComparer.Ordinal))
    {
        string largeFile = Path.Combine(root, "100MB-boundary.bin");
        using (var large = File.Create(largeFile)) large.SetLength(PeerTransport.MaximumFileBytes);
        var concurrentInput = new ConcurrentQueue<InputEvent>();
        b.InputReceived += (_, value) => concurrentInput.Enqueue(value);
        int priorFiles = clips["b"].Count(p => p.Kind == ClipboardKind.File);
        Task transfer = a.SendClipboardAsync(new(ClipboardKind.File, FilePath: largeFile), bSettings.DeviceId);
        Task keyboard = Task.Run(async () =>
        {
            for (int i = 0; i < 300; i++)
            {
                await server.SendInputAsync(bSettings.DeviceId, new(InputKind.KeyDown, Code: 4));
                await server.SendInputAsync(bSettings.DeviceId, new(InputKind.KeyUp, Code: 4));
                await server.SendInputAsync(bSettings.DeviceId, new(InputKind.MouseMove, X: i, Y: 17));
                await Task.Delay(1);
            }
        });
        await Task.WhenAll(transfer, keyboard);
        await Until(() => clips["b"].Count(p => p.Kind == ClipboardKind.File) > priorFiles && concurrentInput.Count == 900);
        string largeReceived = clips["b"].Last(p => p.Kind == ClipboardKind.File).FilePath!;
        byte[] expectedHash;
        byte[] actualHash;
        await using (var source = File.OpenRead(largeFile)) expectedHash = await SHA256.HashDataAsync(source);
        await using (var destination = File.OpenRead(largeReceived)) actualHash = await SHA256.HashDataAsync(destination);
        Check(new FileInfo(largeReceived).Length == 100_000_000 && actualHash.SequenceEqual(expectedHash), "actual decimal 100MB boundary file streams through hub with exact SHA256");
        var events = concurrentInput.ToArray();
        Check(Enumerable.Range(0, 300).All(i => events[i * 3].Kind == InputKind.KeyDown && events[i * 3 + 1].Kind == InputKind.KeyUp &&
            events[i * 3 + 2].Kind == InputKind.MouseMove && events[i * 3 + 2].X == i), "900 concurrent key/mouse events remain ordered during 100MB bulk transfer");
        Check(server.Peers.Count == 3 && b.Peers.Count == 1, "input connection remains live through maximum-size transfer");

        async Task ControllerTransitionDuringTransfer(bool outbound, bool secure, long pausedEpoch)
        {
            string transition = secure ? "lock" : "pause";
            string direction = outbound ? "outbound" : "inbound";
            string name = $"controller-{transition}-{direction}-100MB.bin";
            var source = outbound ? server : a;
            int interrupted = 0, connectionDrops = 0;
            long bytesAtTransition = 0;
            void Transition(TransferProgress progress)
            {
                if (progress.Name != name || Interlocked.Exchange(ref interrupted, 1) != 0) return;
                bytesAtTransition = progress.Completed;
                server.SetReceiverStateAsync(new(pausedEpoch, false, secure, false, false, desktop, "controller " + transition)).GetAwaiter().GetResult();
            }
            void Disconnected(string peerId) => Interlocked.Increment(ref connectionDrops);
            source.TransferProgressChanged += Transition;
            server.PeerDisconnected += Disconnected;
            try
            {
                // Interrupt after a real TLS payload chunk, never merely after an offer.
                try
                {
                    await source.SendClipboardAsync(new(ClipboardKind.File, FilePath: largeFile, FileName: name),
                        outbound ? aSettings.DeviceId : null).WaitAsync(TimeSpan.FromSeconds(10));
                }
                catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException) { }
                await Until(() => new[] { a, b, c }.All(peer => peer.PeerStates[serverSettings.DeviceId].Epoch == pausedEpoch));
                Check(interrupted == 1 && bytesAtTransition is > 0 and < 100_000_000 && !clips.Values.Any(queue => queue.Any(value => value.FileName == name)),
                    $"controller {transition} cancels real in-flight 100MB {direction} transfer before publication");
                Check(connectionDrops == 0 && server.Peers.Count == 3 && new[] { a, b, c }.All(peer => peer.Peers.Count == 1),
                    $"controller {transition} retains all three authenticated input sessions during {direction} cancellation");
                await server.SetReceiverStateAsync(new(pausedEpoch + 1, true, false, true, false, desktop, "controller resumed"));
                await Until(() => new[] { a, b, c }.All(peer => peer.PeerStates[serverSettings.DeviceId].Epoch == pausedEpoch + 1));
                string fresh = "fresh after " + name;
                await source.SendClipboardAsync(new(ClipboardKind.Text, Text: fresh));
                string[] recipients = outbound ? ["a", "b", "c"] : ["server", "b", "c"];
                await Until(() => recipients.All(label => clips[label].Any(value => value.Text == fresh)));
                var receivedInput = new ConcurrentDictionary<string, int>();
                Action<string, InputEvent> inputA = (_, value) => { if (value.Kind == InputKind.MouseMove && value.X == pausedEpoch) receivedInput["a"] = 1; };
                Action<string, InputEvent> inputB = (_, value) => { if (value.Kind == InputKind.MouseMove && value.X == pausedEpoch) receivedInput["b"] = 1; };
                Action<string, InputEvent> inputC = (_, value) => { if (value.Kind == InputKind.MouseMove && value.X == pausedEpoch) receivedInput["c"] = 1; };
                a.InputReceived += inputA; b.InputReceived += inputB; c.InputReceived += inputC;
                try
                {
                    foreach (var settings in new[] { aSettings, bSettings, cSettings })
                        await server.SendInputAsync(settings.DeviceId, new(InputKind.MouseMove, X: pausedEpoch, Y: 80));
                    await Until(() => receivedInput.Count == 3);
                }
                finally { a.InputReceived -= inputA; b.InputReceived -= inputB; c.InputReceived -= inputC; }
                Check(connectionDrops == 0 && !clips.Values.Any(queue => queue.Any(value => value.FileName == name)),
                    $"fresh controller epoch resumes clipboard and all input without stale {direction} payload after {transition}");
            }
            finally { source.TransferProgressChanged -= Transition; server.PeerDisconnected -= Disconnected; }
        }
        await ControllerTransitionDuringTransfer(outbound: true, secure: false, pausedEpoch: 2);
        await ControllerTransitionDuringTransfer(outbound: false, secure: false, pausedEpoch: 4);
        await ControllerTransitionDuringTransfer(outbound: true, secure: true, pausedEpoch: 6);
        await ControllerTransitionDuringTransfer(outbound: false, secure: true, pausedEpoch: 8);
    }

    bSettings.ClipboardEnabled = false;
    int disabledCount = clips["b"].Count;
    await server.SendClipboardAsync(new(ClipboardKind.Text, Text: "disabled receiver"));
    await Until(() => clips["a"].Last().Text == "disabled receiver");
    Check(clips["b"].Count == disabledCount, "disabled sharing does not publish incoming content");
    bSettings.ClipboardEnabled = true;

    serverSettings.ClipboardEnabled = false;
    await Throws<IOException>(() => a.SendClipboardAsync(new(ClipboardKind.Text, Text: "retry this content")), "disabled controller explicitly rejects the offer");
    serverSettings.ClipboardEnabled = true;
    await a.SendClipboardAsync(new(ClipboardKind.Text, Text: "retry this content"));
    await Until(() => clips["server"].Last().Text == "retry this content");
    Check(clips["server"].Last().Text == "retry this content", "identical clipboard content can retry after transfer rejection");

    int disconnected = 0;
    server.PeerDisconnected += id => { if (id == aSettings.DeviceId) Interlocked.Increment(ref disconnected); };
    await a.StopAsync();
    await Until(() => disconnected == 1 && server.Peers.Count == 2);
    await a.StartAsync(aSettings, desktop);
    await Until(() => server.Peers.Count == 3 && a.Peers.Count == 1);
    Check(approvals == 6, "reconnection reuses pin and stable identity without another pairing prompt");
    await server.SendClipboardAsync(new(ClipboardKind.Text, Text: "after reconnect"));
    await Until(() => clips["a"].Last().Text == "after reconnect");
    Check(server.Peers.Single(p => p.Id == aSettings.DeviceId).Slot == 2, "reconnection keeps assigned slot");

    var discovered = await DiscoveryService.DiscoverAsync(serverSettings.DiscoveryPort);
    Check(discovered.Any(p => p.DeviceId == serverSettings.DeviceId && p.Port == serverSettings.ControlPort), "UDP discovery finds controller with advertised control port");
    await a.StopAsync();
    await Until(() => server.Peers.Count == 2);
    int oldApprovals = approvals;
    aSettings.TrustedDevices[0] = aSettings.TrustedDevices[0] with { Fingerprint = new string('0', 64) };
    await a.StartAsync(aSettings, desktop);
    await Until(() => statuses.Any(s => s.Contains("証明書が変更", StringComparison.Ordinal)));
    Check(a.Peers.Count == 0 && approvals == oldApprovals, "changed certificate pin is rejected without an approval bypass");

    await a.StopAsync();
    aSettings.TrustedDevices[0] = aSettings.TrustedDevices[0] with { Fingerprint = server.LocalFingerprint };
    await using (var proxy = new BlackholeProxy(serverSettings.ControlPort))
    {
        aSettings.ControlPort = proxy.Port;
        await a.StartAsync(aSettings, desktop);
        await Until(() => server.Peers.Count == 3 && a.Peers.Count == 1);
        int beforeDisconnect = disconnected;
        proxy.Discard = true;
        var started = System.Diagnostics.Stopwatch.StartNew();
        await Until(() => disconnected > beforeDisconnect && a.Peers.Count == 0);
        Check(started.Elapsed < TimeSpan.FromSeconds(4), "each endpoint independently expires a blackholed input connection");
        await a.StopAsync();
    }

    await using (var reloaded = new PeerTransport(Path.Combine(root, "server")))
        Check(reloaded.LocalFingerprint == server.LocalFingerprint, "device certificate persists across application instances");

    await using (var refused = new PeerTransport(Path.Combine(root, "refused")))
    {
        int refusedPrompts = 0;
        bool pendingPromptCanceled = false;
        server.ConfirmPairingAsync = async request =>
        {
            try { await Task.Delay(Timeout.InfiniteTimeSpan, request.CancellationToken); }
            catch (OperationCanceledException) { pendingPromptCanceled = true; }
            return false;
        };
        refused.ConfirmPairingAsync = _ => { Interlocked.Increment(ref refusedPrompts); return Task.FromResult(false); };
        await refused.StartAsync(Settings(DeviceRole.Client, "Refused client", 2), desktop);
        await Until(() => pendingPromptCanceled && refusedPrompts == 1);
        await Task.Delay(2200);
        Check(refusedPrompts == 1 && refused.Peers.Count == 0, "explicit pairing rejection stops reconnect and repeated prompts");
        Check(pendingPromptCanceled, "peer rejection cancels the other endpoint's pending approval dialog");
        await refused.StopAsync();
    }

    Console.WriteLine("All network integration checks passed.");
    await SharedDiscoveryTests.RunAsync();
}
catch (Exception error)
{
    foreach (string status in statuses.TakeLast(35)) Console.Error.WriteLine(status);
    Console.Error.WriteLine(error);
    Environment.ExitCode = 1;
}
finally
{
    foreach (var transport in transports) await transport.StopAsync();
    try { Directory.Delete(root, true); } catch (IOException) { }
}

AppSettings Settings(DeviceRole role, string name, int slot) => new()
{
    Role = role, DeviceName = name, ClientSlot = slot, ControllerHost = "127.0.0.1",
    ControlPort = role == DeviceRole.Controller ? FreePort() : serverSettings.ControlPort,
    BulkPort = role == DeviceRole.Controller ? FreePort() : serverSettings.BulkPort,
    DiscoveryPort = role == DeviceRole.Controller ? FreePort() : serverSettings.DiscoveryPort
};
async Task AttemptExtraBulk(PeerTransport client, string kind, string description)
{
    const System.Reflection.BindingFlags flags = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic;
    var connections = typeof(PeerTransport).GetField("_connections", flags)!.GetValue(client)!;
    var values = (System.Collections.IEnumerable)connections.GetType().GetProperty("Values")!.GetValue(connections)!;
    object connection = values.Cast<object>().Single();
    string currentSession = (string)connection.GetType().GetProperty("Session", flags)!.GetValue(connection)!;
    string session = kind == "duplicate" ? currentSession : new string('0', 64);
    using var certificate = X509CertificateLoader.LoadPkcs12FromFile(Path.Combine(root, "a", "identity.pfx"), "", X509KeyStorageFlags.UserKeySet);
    using var tcp = new TcpClient();
    await tcp.ConnectAsync(IPAddress.Loopback, serverSettings.BulkPort);
    using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
    await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
    {
        TargetHost = "SaruKey", ClientCertificates = new X509CertificateCollection { certificate },
        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        CertificateRevocationCheckMode = X509RevocationMode.NoCheck
    }, timeout.Token);
    await WriteFrame(ssl, new { Type = "hello", Protocol = 2, Id = aSettings.DeviceId, Name = aSettings.DeviceName,
        Channel = "bulk", Slot = 2, Session = session, Desktop = desktop, State = new ReceiverState(1, true, false, true, false, desktop, "normal") }, timeout.Token);
    using var hello = await ReadFrame(ssl, timeout.Token);
    await WriteFrame(ssl, new { Type = "auth", Accepted = true }, timeout.Token);
    using var auth = await ReadFrame(ssl, timeout.Token);
    try { using var rejected = await ReadFrame(ssl, timeout.Token); throw new Exception("Extra bulk was unexpectedly accepted."); }
    catch (EndOfStreamException) { }
    await Task.Delay(100);
    Check(client.Peers.Count == 1 && server.Peers.Count == 3, description);
}
static async Task WriteFrame(Stream stream, object message, CancellationToken ct)
{
    byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(message);
    byte[] length = new byte[4];
    BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
    await stream.WriteAsync(length, ct); await stream.WriteAsync(bytes, ct);
}
static async Task<JsonDocument> ReadFrame(Stream stream, CancellationToken ct)
{
    byte[] prefix = new byte[4]; await stream.ReadExactlyAsync(prefix, ct);
    byte[] data = new byte[BinaryPrimitives.ReadInt32BigEndian(prefix)]; await stream.ReadExactlyAsync(data, ct);
    return JsonDocument.Parse(data);
}
static int FreePort()
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
    listener.Stop();
    return port;
}
static void Check(bool condition, string description)
{
    if (!condition) throw new Exception("FAIL: " + description);
    Console.WriteLine("PASS: " + description);
}
static async Task Until(Func<bool> condition)
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    while (!condition()) await Task.Delay(20, timeout.Token);
}
static async Task Throws<T>(Func<Task> action, string description) where T : Exception
{
    try { await action(); } catch (T) { Check(true, description); return; }
    throw new Exception("FAIL: " + description);
}

sealed class BlackholeProxy : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentBag<Task> _connections = [];
    private readonly Task _accept;
    private readonly int _destination;
    public volatile bool Discard;
    public int Port { get; }
    public BlackholeProxy(int destination)
    {
        _destination = destination;
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _accept = Accept();
    }
    private async Task Accept()
    {
        try { while (!_stop.IsCancellationRequested) _connections.Add(Forward(await _listener.AcceptTcpClientAsync(_stop.Token))); }
        catch (OperationCanceledException) { }
    }
    private async Task Forward(TcpClient client)
    {
        using (client)
        using (var server = new TcpClient())
        {
            try
            {
                await server.ConnectAsync(IPAddress.Loopback, _destination, _stop.Token);
                await Task.WhenAll(Pump(client.GetStream(), server.GetStream()), Pump(server.GetStream(), client.GetStream()));
            }
            catch (Exception e) when (e is OperationCanceledException or IOException or SocketException) { }
        }
    }
    private async Task Pump(Stream source, Stream target)
    {
        byte[] data = new byte[8192];
        int count;
        while ((count = await source.ReadAsync(data, _stop.Token)) != 0)
            if (!Discard) await target.WriteAsync(data.AsMemory(0, count), _stop.Token);
    }
    public async ValueTask DisposeAsync()
    {
        _stop.Cancel(); _listener.Stop();
        await _accept;
        await Task.WhenAll(_connections);
        _stop.Dispose();
    }
}
