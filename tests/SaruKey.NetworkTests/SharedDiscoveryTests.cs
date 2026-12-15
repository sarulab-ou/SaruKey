using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using SaruKey.Core;
using SaruKey.Core.Networking;

internal static class SharedDiscoveryTests
{
    public static async Task RunAsync()
    {
        var root = Path.Combine(Path.GetTempPath(), "SaruKeyDiscoveryTests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        int checks = 0;
        void Check(bool condition, string message) { if (!condition) throw new Exception("FAIL discovery: " + message); checks++; Console.WriteLine("PASS discovery: " + message); }
        var desktop = new DesktopInfo([new(0, 0, 1920, 1080)]);
        var generated = SharedConnectionKey.Generate();
        Check(generated.Length == 12 && generated.All(char.IsAsciiLetterOrDigit), "generated key is twelve ASCII letters and digits");
        const string key = "Study123";
        const string legacyKey = "00112233445566778899AABBCCDDEEFF";
        Check(SharedConnectionKey.Normalize("  " + key + "  ") == key && SharedConnectionKey.Normalize(key.ToLowerInvariant()) != key,
            "self-chosen key preserves case and trims only surrounding whitespace");
        Check(SharedConnectionKey.Normalize("7") == "7" && SharedConnectionKey.Normalize("Ab12Cd34Ef56") == "Ab12Cd34Ef56",
            "self-chosen keys accept the one and twelve character boundaries");
        Check(SharedConnectionKey.Normalize(" 00112233-44556677-8899aabb-ccddeeff ") == legacyKey, "formatted legacy key keeps its previous normalization");
        Check(SharedConnectionKey.Normalize("") == "", "blank key retains legacy explicit-host mode");
        foreach (var invalid in new[] { "Ab12Cd34Ef567", "Study 123", "Study\t123", "Study-123", "Study_123", "全角１２３", "Study\0", new string('G', 32), new string('A', 400) })
        {
            try { _ = SharedConnectionKey.Normalize(invalid); throw new Exception("Invalid key accepted"); }
            catch (ArgumentException ex) { Check(!ex.Message.Contains(invalid, StringComparison.Ordinal), "invalid key rejected without echoing secret"); }
        }
        var discoveryPort = UdpPort();
        var controllerSettings = new AppSettings { Role = DeviceRole.Controller, DeviceName = "Discovery controller", SharedKey = key,
            ControlPort = TcpPort(), BulkPort = TcpPort(), DiscoveryPort = discoveryPort };
        var clientSettings = new AppSettings { Role = DeviceRole.Client, DeviceName = "Hostless receiver", SharedKey = key,
            DiscoveryPort = discoveryPort, ControllerHost = "" };
        var statuses = new List<string>();
        using var run = new CancellationTokenSource(TimeSpan.FromSeconds(150));
        var ct = run.Token;
        try
        {
            await SignedTcpTests.RunAsync(root, desktop, Check, ct);
            await DirectReceiverTests.RunAsync(root, desktop, Check, ct);
            await DiscoveryBindRecoveryAsync(root, key, desktop, Check, ct);
            await ReceiverDiscoveryRestartsAsync(Check, ct);
            await using var receiver = new PeerTransport(Path.Combine(root, "receiver"));
            int enrollmentChecks = 0;
            receiver.ConfirmPairingAsync = request => { Interlocked.Increment(ref enrollmentChecks); return Task.FromResult(request.SharedKeyVerified); };
            receiver.StatusChanged += message => { lock (statuses) statuses.Add(message); };
            await receiver.StartAsync(clientSettings, desktop, ct);
            Check(receiver.Peers.Count == 0 && clientSettings.ControllerHost == "", "hostless receiver waits without requiring or persisting an address");
            var found = await DiscoveryService.DiscoverReceiversAsync(discoveryPort, ct);
            var selected = found.Single(x => x.DeviceId == clientSettings.DeviceId);
            Check(selected.Name == clientSettings.DeviceName && selected.Fingerprint == receiver.LocalFingerprint && !selected.AlreadyConnected,
                "controller discovers receiver name and certificate hint over real UDP");

            // Same-host fixtures deliberately let the receiver own the discovery port;
            // controller advertisement failure does not stop outgoing receiver search.
            await using var controller = new PeerTransport(Path.Combine(root, "controller"));
            controller.ConfirmPairingAsync = _ => throw new Exception("Key invitation must not fall back to manual controller approval");
            controller.StatusChanged += message => { lock (statuses) statuses.Add(message); };
            await controller.StartAsync(controllerSettings, desktop, ct);
            var connected = await controller.ConnectDiscoveredReceiverAsync(selected, 2, ct);
            if (connected.Success) await Until(() => receiver.Peers.Count == 1, ct);
            Check(connected.Success && controller.Peers.Count == 1 && receiver.Peers.Count == 1, "controller-selected invitation establishes hostless mutual TLS");
            Check(enrollmentChecks >= 2, "receiver enrollment rechecked before pin persistence");
            Check(controllerSettings.TrustedDevices.Count == 1 && clientSettings.TrustedDevices.Count == 1 &&
                clientSettings.ControllerHost == "", "both certificate pins persist without a discovered host setting");
            int inputs = 0; receiver.InputReceived += (_, _) => Interlocked.Increment(ref inputs);
            await controller.SendInputAsync(clientSettings.DeviceId, new(InputKind.KeyDown, Code: 4), ct);
            await Until(() => inputs == 1, ct);
            Check(inputs == 1, "hostless authenticated connection carries ordered input");
            var copied = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            receiver.ClipboardReceived += (_, content) => copied.TrySetResult(content.Text ?? "");
            await controller.SendClipboardAsync(new(ClipboardKind.Text, Text: "hostless bulk"), clientSettings.DeviceId, ct);
            Check(await copied.Task.WaitAsync(TimeSpan.FromSeconds(10), ct) == "hostless bulk", "bulk uses authenticated connection endpoint without host settings");

            var occupied = new AppSettings { Role = DeviceRole.Client, DeviceName = "Second hostless receiver", SharedKey = key, DiscoveryPort = UdpPort() };
            await using var second = new PeerTransport(Path.Combine(root, "second"));
            second.ConfirmPairingAsync = request => Task.FromResult(request.SharedKeyVerified);
            await second.StartAsync(occupied, desktop, ct);
            var secondTarget = (await DiscoveryService.DiscoverReceiversAsync(occupied.DiscoveryPort, ct)).Single(x => x.DeviceId == occupied.DeviceId);
            var refusedSlot = await controller.ConnectDiscoveredReceiverAsync(secondTarget, 2, ct);
            Check(!refusedSlot.Success && occupied.TrustedDevices.Count == 0, "occupied slot rejected without silently reassigning existing device");
            var secondConnection = await controller.ConnectDiscoveredReceiverAsync(secondTarget, 3, ct);
            if (secondConnection.Success) await Until(() => occupied.ClientSlot == 3 && second.Peers.Count == 1, ct);
            Check(secondConnection.Success && occupied.ClientSlot == 3,
                "controller assigns selected free slot despite receiver default slot2");

            await using var wrongController = new PeerTransport(Path.Combine(root, "wrong"));
            var wrongSettings = new AppSettings { Role = DeviceRole.Controller, SharedKey = SharedConnectionKey.Generate(),
                ControlPort = TcpPort(), BulkPort = TcpPort(), DiscoveryPort = UdpPort() };
            await wrongController.StartAsync(wrongSettings, desktop, ct);
            await receiver.StopAsync();
            await receiver.StartAsync(clientSettings, desktop, ct);
            var wrongResult = await wrongController.ConnectDiscoveredReceiverAsync(selected, 2, ct);
            Check(!wrongResult.Success && wrongSettings.TrustedDevices.Count == 0, "wrong invitation key cannot register or connect a controller");
            await Until(() => controller.Peers.Any(x => x.Id == clientSettings.DeviceId) && receiver.Peers.Count == 1, ct, 20);
            Check(enrollmentChecks == 2, "pinned receiver automatically rediscovered after restart without enrollment");

            var mismatched = selected with { Fingerprint = new string('A', 64) };
            Check(!(await controller.ConnectDiscoveredReceiverAsync(mismatched, 2, ct)).Success &&
                controllerSettings.TrustedDevices.Single(x => x.Id == clientSettings.DeviceId).Fingerprint == selected.Fingerprint,
                "shared key never overrides an existing changed certificate pin");

            await LegacyKeyConnectionAsync(root, legacyKey, desktop, Check, ct);
            await ReplayInvitationAsync(root, legacyKey, desktop, Check, ct);
            await WrongTlsKeyAsync(root, desktop, Check, ct);
            await CanceledSelectionAsync(root, key, desktop, Check, ct);
            lock (statuses) Check(!statuses.Any(x => x.Contains(key, StringComparison.Ordinal)), "common key is never printed in status messages");
        }
        finally
        {
            run.Cancel();
            var expected = Path.GetFullPath(Path.Combine(Path.GetTempPath(), Path.GetFileName(root)));
            if (Path.GetFullPath(root) == expected && Path.GetFileName(root).StartsWith("SaruKeyDiscoveryTests-", StringComparison.Ordinal))
                try { Directory.Delete(root, true); } catch (IOException) { }
        }
        Console.WriteLine($"All {checks} shared-key discovery checks passed.");
    }

    private static async Task LegacyKeyConnectionAsync(string root, string key, DesktopInfo desktop, Action<bool, string> check, CancellationToken ct)
    {
        int port = UdpPort();
        var clientSettings = new AppSettings { Role = DeviceRole.Client, SharedKey = "00112233-44556677-8899aabb-ccddeeff", DiscoveryPort = port };
        var serverSettings = new AppSettings { Role = DeviceRole.Controller, SharedKey = key, DiscoveryPort = port, ControlPort = TcpPort(), BulkPort = TcpPort() };
        await using var client = new PeerTransport(Path.Combine(root, "legacy-client"));
        await using var server = new PeerTransport(Path.Combine(root, "legacy-server"));
        int enrollments = 0;
        client.ConfirmPairingAsync = request => { Interlocked.Increment(ref enrollments); return Task.FromResult(request.SharedKeyVerified); };
        server.ConfirmPairingAsync = _ => throw new Exception("Legacy key invitation must not fall back to manual approval");
        await client.StartAsync(clientSettings, desktop, ct);
        await server.StartAsync(serverSettings, desktop, ct);
        var selected = (await DiscoveryService.DiscoverReceiversAsync(port, ct)).Single(x => x.DeviceId == clientSettings.DeviceId);
        var connected = await server.ConnectDiscoveredReceiverAsync(selected, 2, ct);
        if (connected.Success) await Until(() => client.Peers.Count == 1, ct);
        check(connected.Success && client.Peers.Count == 1,
            "existing formatted hexadecimal key still establishes discovered mutual TLS");
        await client.StopAsync();
        await Until(() => server.Peers.Count == 0, ct);
        await client.StartAsync(clientSettings, desktop, ct);
        await Until(() => server.Peers.Count == 1 && client.Peers.Count == 1, ct, 20);
        check(enrollments == 2 && serverSettings.TrustedDevices.Count == 1 && clientSettings.TrustedDevices.Count == 1,
            "existing hexadecimal key reconnects with the same certificate trust");
    }

    private static async Task ReplayInvitationAsync(string root, string key, DesktopInfo desktop, Action<bool, string> check, CancellationToken ct)
    {
        var settings = new AppSettings { Role = DeviceRole.Client, SharedKey = key, DiscoveryPort = UdpPort() };
        await using var receiver = new PeerTransport(Path.Combine(root, "replay"));
        receiver.ConfirmPairingAsync = _ => Task.FromResult(false);
        await receiver.StartAsync(settings, desktop, ct);
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        udp.Connect(IPAddress.Loopback, settings.DiscoveryPort);
        string nonce = Guid.NewGuid().ToString("N");
        await udp.SendAsync(JsonSerializer.SerializeToUtf8Bytes(new { Type = "sarukey-receiver-query-2", Nonce = nonce }), ct);
        using var response = JsonDocument.Parse((await udp.ReceiveAsync(ct)).Buffer);
        var challenge = response.RootElement.GetProperty("Challenge").GetString()!;
        check(!response.RootElement.GetRawText().Contains(key, StringComparison.Ordinal), "UDP discovery never contains the shared key");
        var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port, bulk = TcpPort();
            string id = Guid.NewGuid().ToString("N"), fingerprint = new string('B', 64);
            string[] transcript = ["SaruKey receiver invitation v2", nonce, challenge, settings.DeviceId, receiver.LocalFingerprint,
                id, fingerprint, port.ToString(System.Globalization.CultureInfo.InvariantCulture), bulk.ToString(System.Globalization.CultureInfo.InvariantCulture), "2"];
            string proof = Convert.ToHexString(HMACSHA256.HashData(Convert.FromHexString(key), JsonSerializer.SerializeToUtf8Bytes(transcript)));
            var bytes = JsonSerializer.SerializeToUtf8Bytes(new { Type = "sarukey-invite-2", Nonce = nonce, Id = settings.DeviceId,
                Fingerprint = receiver.LocalFingerprint, Challenge = challenge, ControllerId = id, ControllerFingerprint = fingerprint,
                ControlPort = port, BulkPort = bulk, Slot = 2, Proof = proof });
            await udp.SendAsync(bytes, ct);
            using var ack = JsonDocument.Parse((await udp.ReceiveAsync(ct)).Buffer);
            check(ack.RootElement.GetProperty("Type").GetString() == "sarukey-invited-2", "fresh valid invitation gets an authenticated acknowledgement");
            string acknowledgement = Convert.ToHexString(HMACSHA256.HashData(Convert.FromHexString(key),
                JsonSerializer.SerializeToUtf8Bytes(new[] { "SaruKey receiver invitation acknowledgement v2", proof })));
            check(ack.RootElement.GetProperty("Proof").GetString() == acknowledgement,
                "legacy invitation and acknowledgement MACs retain their original hexadecimal key bytes");
            using (var tcp = await listener.AcceptTcpClientAsync(ct)) { }
            await udp.SendAsync(bytes, ct);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct); timeout.CancelAfter(400);
            bool rejected = false;
            try { await udp.ReceiveAsync(timeout.Token); } catch (OperationCanceledException) when (!ct.IsCancellationRequested) { rejected = true; }
            check(rejected && !listener.Pending(), "replayed invitation cannot trigger a second callback connection");
            check(settings.TrustedDevices.Count == 0, "UDP invitation alone never grants certificate trust");

            string expiredNonce = Guid.NewGuid().ToString("N");
            await udp.SendAsync(JsonSerializer.SerializeToUtf8Bytes(new { Type = "sarukey-receiver-query-2", Nonce = expiredNonce }), ct);
            using var expiring = JsonDocument.Parse((await udp.ReceiveAsync(ct)).Buffer);
            string expiredChallenge = expiring.RootElement.GetProperty("Challenge").GetString()!;
            transcript[1] = expiredNonce; transcript[2] = expiredChallenge;
            string expiredProof = Convert.ToHexString(HMACSHA256.HashData(Convert.FromHexString(key), JsonSerializer.SerializeToUtf8Bytes(transcript)));
            await Task.Delay(30_100, ct);
            await udp.SendAsync(JsonSerializer.SerializeToUtf8Bytes(new { Type = "sarukey-invite-2", Nonce = expiredNonce, Id = settings.DeviceId,
                Fingerprint = receiver.LocalFingerprint, Challenge = expiredChallenge, ControllerId = id, ControllerFingerprint = fingerprint,
                ControlPort = port, BulkPort = bulk, Slot = 2, Proof = expiredProof }), ct);
            using var expiredTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct); expiredTimeout.CancelAfter(400);
            bool expiredRejected = false;
            try { await udp.ReceiveAsync(expiredTimeout.Token); } catch (OperationCanceledException) when (!ct.IsCancellationRequested) { expiredRejected = true; }
            check(expiredRejected && !listener.Pending(), "expired valid-key invitation cannot trigger a callback connection");
        }
        finally { listener.Stop(); }
    }

    private static async Task ReceiverDiscoveryRestartsAsync(Action<bool, string> check, CancellationToken ct)
    {
        using var run = CancellationTokenSource.CreateLinkedTokenSource(ct);
        run.CancelAfter(TimeSpan.FromSeconds(10));
        var token = run.Token;
        using var initial = new UdpClient(new IPEndPoint(IPAddress.Any, 0));
        int port = ((IPEndPoint)initial.Client.LocalEndPoint!).Port;
        using var client = new UdpClient(AddressFamily.InterNetwork);
        client.Connect(IPAddress.Loopback, port);
        var rebound = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        UdpClient? occupied = null;
        int failures = 0;
        var loop = PeerTransport.MaintainReceiverDiscoveryAsync(initial, port, async (socket, cancellation) =>
        {
            bool first = ReferenceEquals(socket, initial);
            if (!first) rebound.TrySetResult();
            var packet = await socket.ReceiveAsync(cancellation);
            await socket.SendAsync(packet.Buffer, packet.RemoteEndPoint, cancellation);
            if (first) throw new SocketException((int)SocketError.NetworkDown);
            await Task.Delay(Timeout.Infinite, cancellation);
        }, _ =>
        {
            if (++failures == 1)
                occupied = new UdpClient(new IPEndPoint(IPAddress.Any, port));
            else
                occupied?.Dispose();
        }, token);
        try
        {
            await client.SendAsync(new byte[] { 1 }, token);
            check((await client.ReceiveAsync(token)).Buffer is [1], "receiver discovery responds before the simulated network fault");
            await rebound.Task.WaitAsync(token);
            await client.SendAsync(new byte[] { 2 }, token);
            check((await client.ReceiveAsync(token)).Buffer is [2] && failures == 2,
                "receiver discovery reopens its UDP port after a socket fault and a temporary bind failure");
        }
        finally
        {
            run.Cancel();
            try { await loop; }
            finally { occupied?.Dispose(); }
        }
        using var afterStop = new UdpClient(new IPEndPoint(IPAddress.Any, port));
        check(loop.IsCompletedSuccessfully, "stopping receiver discovery releases the recovered socket");
    }

    private static async Task DiscoveryBindRecoveryAsync(string root, string key, DesktopInfo desktop, Action<bool, string> check, CancellationToken ct)
    {
        using var occupied = new UdpClient(new IPEndPoint(IPAddress.Any, 0));
        int port = ((IPEndPoint)occupied.Client.LocalEndPoint!).Port;
        await using var receiver = new PeerTransport(Path.Combine(root, "bind-recovery"));
        var settings = new AppSettings { Role = DeviceRole.Client, SharedKey = key, DiscoveryPort = port };
        bool rejected = false;
        try { await receiver.StartAsync(settings, desktop, ct); } catch (IOException) { rejected = true; }
        check(rejected, "occupied discovery port fails startup with an actionable error");
        occupied.Dispose();
        await receiver.StartAsync(settings, desktop, ct);
        check((await DiscoveryService.DiscoverReceiversAsync(port, ct)).Any(x => x.DeviceId == settings.DeviceId),
            "failed discovery startup releases lifetime state and can be retried");
    }

    private static async Task WrongTlsKeyAsync(string root, DesktopInfo desktop, Action<bool, string> check, CancellationToken ct)
    {
        var serverSettings = new AppSettings { Role = DeviceRole.Controller, SharedKey = "Desk42", ControlPort = TcpPort(), BulkPort = TcpPort(), DiscoveryPort = UdpPort() };
        var clientSettings = new AppSettings { Role = DeviceRole.Client, SharedKey = "desk42", ControllerHost = "127.0.0.1", ControlPort = serverSettings.ControlPort, BulkPort = serverSettings.BulkPort };
        await using var server = new PeerTransport(Path.Combine(root, "tls-server"));
        await using var client = new PeerTransport(Path.Combine(root, "tls-client"));
        var rejected = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        int decisions = 0;
        server.ConfirmPairingAsync = client.ConfirmPairingAsync = _ => { Interlocked.Increment(ref decisions); return Task.FromResult(true); };
        client.StatusChanged += message => { if (message.Contains("認証を中止", StringComparison.Ordinal)) rejected.TrySetResult(true); };
        await server.StartAsync(serverSettings, desktop, ct); await client.StartAsync(clientSettings, desktop, ct);
        await rejected.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        check(client.Peers.Count == 0 && server.Peers.Count == 0 && decisions == 0 && serverSettings.TrustedDevices.Count == 0 && clientSettings.TrustedDevices.Count == 0,
            "case-mismatched short TLS key rejects before pairing callback or pin persistence");

        await client.StopAsync(); clientSettings.SharedKey = serverSettings.SharedKey;
        var unsolicited = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.StatusChanged += message => { if (message.Contains("認証を中止", StringComparison.Ordinal)) unsolicited.TrySetResult(true); };
        await client.StartAsync(clientSettings, desktop, ct);
        await unsolicited.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        check(client.Peers.Count == 0 && server.Peers.Count == 0 && serverSettings.TrustedDevices.Count == 0 && clientSettings.TrustedDevices.Count == 0,
            "matching key without controller selection cannot enroll an unsolicited receiver");
    }

    private static async Task CanceledSelectionAsync(string root, string key, DesktopInfo desktop, Action<bool, string> check, CancellationToken ct)
    {
        int port = UdpPort();
        var clientSettings = new AppSettings { Role = DeviceRole.Client, SharedKey = key, DiscoveryPort = port };
        var serverSettings = new AppSettings { Role = DeviceRole.Controller, SharedKey = key, DiscoveryPort = port, ControlPort = TcpPort(), BulkPort = TcpPort() };
        await using var client = new PeerTransport(Path.Combine(root, "canceled-client"));
        await using var server = new PeerTransport(Path.Combine(root, "canceled-server"));
        var deciding = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var decision = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var rejected = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.ConfirmPairingAsync = request => { deciding.TrySetResult(true); return decision.Task.WaitAsync(request.CancellationToken); };
        server.StatusChanged += message => { if (message.Contains("取り消された", StringComparison.Ordinal)) rejected.TrySetResult(true); };
        await client.StartAsync(clientSettings, desktop, ct); await server.StartAsync(serverSettings, desktop, ct);
        using var selected = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var pending = server.ConnectDiscoveredReceiverAsync(new(clientSettings.DeviceName, "127.0.0.1", port, clientSettings.DeviceId, client.LocalFingerprint), 2, selected.Token);
        await deciding.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        selected.Cancel();
        try { await pending; throw new Exception("Expected canceled selection"); } catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
        decision.TrySetResult(true);
        await rejected.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        check(serverSettings.TrustedDevices.Count == 0 && server.Peers.Count == 0, "canceling selected invitation prevents late controller trust persistence");
    }
    private static int UdpPort() { using var socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)); return ((IPEndPoint)socket.Client.LocalEndPoint!).Port; }
    private static int TcpPort() { var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start(); var port = ((IPEndPoint)listener.LocalEndpoint).Port; listener.Stop(); return port; }
    private static async Task Until(Func<bool> predicate, CancellationToken ct, int seconds = 10)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct); timeout.CancelAfter(TimeSpan.FromSeconds(seconds));
        while (!predicate()) await Task.Delay(30, timeout.Token);
    }
}
