using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using SaruKey.Core;
using SaruKey.Core.Networking;
using SaruKey.Linux;

var bytes = new byte[InputFrame.Size];
var point = InputFrame.FromInput(new(InputKind.MouseMove, X: -15, Y: 1079), new(0, 0, 1920, 1080));
point.Write(bytes);
Check(InputFrame.Read(bytes) == point && point.X == 0 && point.Y == InputFrame.AxisMaximum, "absolute pointer coordinates are scaled and clamped");
new InputFrame(999).Write(bytes);
try { InputFrame.Read(bytes); throw new Exception("Unknown IPC operation was accepted."); }
catch (InvalidDataException) { Console.WriteLine("PASS unknown IPC operation was rejected"); }
Check(LinuxKeyMap.Keyboard(0x04) == 30 && LinuxKeyMap.Keyboard(0xe4) == 97 && LinuxKeyMap.Keyboard(0x8a) == 92 &&
    LinuxKeyMap.Mouse(2) == 0x111, "physical keyboard and mouse buttons map to Linux event codes");

if (OperatingSystem.IsLinux())
{
    CheckPointerAxes();
    await LinuxFixtureAsync();
}

static void Check(bool condition, string text)
{
    if (!condition) throw new Exception(text);
    Console.WriteLine("PASS " + text);
}

static void CheckPointerAxes()
{
    const uint evRel = 2, evAbs = 3;
    nint description = Native.libevdev_new();
    if (description == 0) throw new InvalidOperationException("Could not create a libevdev test device description.");
    try
    {
        UInputDevice.ConfigurePointerAxes(description);
        Check(Native.libevdev_has_event_code(description, evAbs, 0) != 0 &&
              Native.libevdev_has_event_code(description, evAbs, 1) != 0,
            "the virtual pointer declares ABS_X and ABS_Y");
        Check(Native.libevdev_has_event_code(description, evRel, 0) == 0 &&
              Native.libevdev_has_event_code(description, evRel, 1) == 0,
            "the virtual pointer omits REL_X and REL_Y");
        Check(Native.libevdev_has_event_code(description, evRel, 6) != 0 &&
              Native.libevdev_has_event_code(description, evRel, 8) != 0,
            "the virtual pointer retains horizontal and vertical wheel axes");
    }
    finally { Native.libevdev_free(description); }
}

[SupportedOSPlatform("linux")]
static async Task LinuxFixtureAsync()
{
    string root = Directory.CreateTempSubdirectory("sarukey-linux-test-").FullName;
    using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(40));
    var ct = stop.Token;
    string socketPath = Path.Combine(root, "input.sock");
    try
    {
        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(socketPath));
        listener.Listen(1);
        var frames = Channel.CreateUnbounded<InputFrame>();
        var agent = ReadFramesAsync(listener, frames.Writer, ct);
        var desktop = new DesktopInfo([new(0, 0, 1920, 1080)]);
        var settings = new AppSettings { SharedKey = "Fixture42", UseSignedTcp = true,
            ControlPort = FreeTcpPort(), BulkPort = FreeTcpPort(), DiscoveryPort = FreeUdpPort() };
        await using var master = new PeerTransport(Path.Combine(root, "master"));
        await master.StartAsync(settings, desktop, ct);
        var receiverSettings = new AppSettings { Role = DeviceRole.Client, SharedKey = settings.SharedKey,
            ClipboardEnabled = false, DiscoveryPort = FreeUdpPort() };
        var config = new ReceiverConfiguration(1920, 1080, master.LocalFingerprint, receiverSettings);
        string state = Path.Combine(root, "receiver");
        Directory.CreateDirectory(state);
        using var stateLock = ReceiverConfiguration.Lock(state);
        try { using var secondLock = ReceiverConfiguration.Lock(state); throw new Exception("Concurrent configuration opened."); }
        catch (IOException) { Console.WriteLine("PASS concurrent configuration is locked out"); }
        config.Save(state);
        config = ReceiverConfiguration.Load(state) ?? throw new Exception("Linux config could not be loaded.");
        receiverSettings = config.Settings;
        Check(receiverSettings.UseSignedTcp, "Linux configuration uses signed TCP");
        string legacyDirectory = Path.Combine(root, "legacy");
        Directory.CreateDirectory(legacyDirectory);
        var legacy = JsonNode.Parse(File.ReadAllText(Path.Combine(state, "receiver.json")))!.AsObject();
        legacy["UseTls"] = true;
        legacy["Settings"]!["UseSignedTcp"] = false;
        legacy["Settings"]!["TrustedDevices"] = JsonSerializer.SerializeToNode(new[]
            { new TrustedDevice(settings.DeviceId, settings.DeviceName, master.LocalFingerprint) });
        File.WriteAllText(Path.Combine(legacyDirectory, "receiver.json"), legacy.ToJsonString());
        var migrated = ReceiverConfiguration.Load(legacyDirectory);
        Check(migrated is not null && migrated.Settings.UseSignedTcp && migrated.Settings.DeviceId == receiverSettings.DeviceId &&
            migrated.Settings.SharedKey == receiverSettings.SharedKey && migrated.Settings.TrustedDevices.Single().Fingerprint == master.LocalFingerprint,
            "saved TLS settings migrate to signed TCP with their registration and key intact");
        var receiver = LinuxReceiver.RunAsync(config, state, socketPath, ct);
        try
        {
            DiscoveredReceiver? selected = null;
            for (int attempt = 0; attempt < 4 && selected is null; attempt++)
                selected = await DiscoveryService.DiscoverReceiverAtAsync("127.0.0.1", receiverSettings.DiscoveryPort, ct);
            if (selected is null) throw new Exception("Linux receiver did not answer discovery.");
            Check(await DeniedAsync(master, selected, ct) && receiverSettings.TrustedDevices.Count == 0,
                "boot receive does not accept new registration");

            Check(Native.kill(Environment.ProcessId, 10) == 0, "the isolated fixture opens registration with SIGUSR1");
            await using (var other = new PeerTransport(Path.Combine(root, "other")))
            {
                await other.StartAsync(new AppSettings { SharedKey = settings.SharedKey, UseSignedTcp = true,
                    ControlPort = FreeTcpPort(), BulkPort = FreeTcpPort(), DiscoveryPort = FreeUdpPort() }, desktop, ct);
                Check(await DeniedAsync(other, selected, ct) && receiverSettings.TrustedDevices.Count == 0,
                    "a matching key is insufficient for a different master fingerprint");
            }
            var result = await master.ConnectReceiverAtAsync(selected, 3, ct);
            Check(result.Success, $"the pinned master connects using signed TCP ({result.Message})");

            var peer = master.Peers.Single();
            Check(peer.Slot == 3 && master.PeerStates[peer.Id] is { Ready: true, ClipboardAvailable: false, SasAvailable: false },
                "the master assigns the PC number and receives input-only capabilities");
            await master.SendInputAsync(peer.Id, new(InputKind.KeyDown, 0x04), ct);
            Check(await ReadUntilAsync(frames.Reader, InputKind.KeyDown, ct) == new InputFrame((int)InputKind.KeyDown, 0x04),
                "authenticated keyboard input reaches the isolated agent socket");
            var stored = ReceiverConfiguration.Load(state);
            Check(stored?.Settings.TrustedDevices.Single().Fingerprint == master.LocalFingerprint &&
                File.GetUnixFileMode(Path.Combine(state, "receiver.json")) == (UnixFileMode.UserRead | UnixFileMode.UserWrite),
                "the registered master is persisted in an owner-only file");
            await master.StopAsync();
            Check(await ReadUntilAsync(frames.Reader, InputKind.Reset, ct) == new InputFrame((int)InputKind.Reset),
                "controller disconnect sends a release to the input agent");
            await master.StartAsync(settings, desktop, ct);
            var reconnected = await master.ConnectReceiverAtAsync(selected, 3, ct);
            Check(reconnected.Success && receiverSettings.TrustedDevices.Count == 1,
                "signed TCP reconnects with the stored registration after a disconnect");
        }
        finally
        {
            stop.Cancel();
            try { await receiver; } catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
            try { await agent; } catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        }
    }
    finally { Directory.Delete(root, true); }
}

static async Task<bool> DeniedAsync(PeerTransport master, DiscoveredReceiver selected, CancellationToken ct)
{
    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
    deadline.CancelAfter(TimeSpan.FromSeconds(4));
    try { return !(await master.ConnectReceiverAtAsync(selected, 3, deadline.Token)).Success; }
    catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return true; }
}

static async Task ReadFramesAsync(Socket listener, ChannelWriter<InputFrame> frames, CancellationToken ct)
{
    using var socket = await listener.AcceptAsync(ct);
    using var stream = new NetworkStream(socket);
    await stream.WriteAsync(new byte[] { LinuxInputAgent.ProtocolVersion }, ct);
    var bytes = new byte[InputFrame.Size];
    try
    {
        while (!ct.IsCancellationRequested)
        {
            await stream.ReadExactlyAsync(bytes, ct);
            await frames.WriteAsync(InputFrame.Read(bytes), ct);
        }
    }
    catch (EndOfStreamException) { }
    finally { frames.TryComplete(); }
}

static async Task<InputFrame> ReadUntilAsync(ChannelReader<InputFrame> frames, InputKind kind, CancellationToken ct)
{
    while (true)
    {
        var frame = await frames.ReadAsync(ct);
        if (frame.Kind == (int)kind) return frame;
    }
}

static int FreeTcpPort()
{
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    return ((IPEndPoint)listener.LocalEndpoint).Port;
}

static int FreeUdpPort()
{
    using var socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
    return ((IPEndPoint)socket.Client.LocalEndPoint!).Port;
}

internal static class Native
{
    [DllImport("libc")] internal static extern int kill(int pid, int signal);
    [DllImport("libevdev.so.2")] internal static extern nint libevdev_new();
    [DllImport("libevdev.so.2")] internal static extern void libevdev_free(nint device);
    [DllImport("libevdev.so.2")] internal static extern int libevdev_has_event_code(nint device, uint type, uint code);
}
