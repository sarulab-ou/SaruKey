using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using SaruKey.Core;
using SaruKey.Core.Networking;

internal static class DirectReceiverTests
{
    internal static async Task RunAsync(string root, DesktopInfo desktop, Action<bool, string> check, CancellationToken ct)
    {
        foreach (var invalid in new[] { "", "receiver", "localhost", "::1", "127.1", "2130706433", "0x7f.0.0.1", "127.0.0.01",
            "256.0.0.1", "0.0.0.0", "0.1.2.3", "224.0.0.1", "239.1.1.1", "255.255.255.255", new string('1', 65) })
        {
            try { _ = await DiscoveryService.DiscoverReceiverAtAsync(invalid, cancellationToken: ct); }
            catch (ArgumentException) { check(true, "direct lookup rejects an invalid or non-unicast IPv4 destination"); continue; }
            throw new Exception("Invalid direct lookup destination was accepted");
        }
        bool invalidPortRejected = false;
        try { _ = await DiscoveryService.DiscoverReceiverAtAsync("127.0.0.1", 1023, ct); }
        catch (ArgumentOutOfRangeException) { invalidPortRejected = true; }
        check(invalidPortRejected, "direct lookup validates the destination port before sending");

        using (var silent = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
        {
            int port = ((IPEndPoint)silent.Client.LocalEndPoint!).Port;
            check(await DiscoveryService.DiscoverReceiverAtAsync("127.0.0.1", port, ct) is null,
                "unresponsive direct destination returns no receiver within the bounded lookup");
            using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cancel.CancelAfter(100);
            bool canceled = false;
            try { _ = await DiscoveryService.DiscoverReceiverAtAsync("127.0.0.1", port, cancel.Token); }
            catch (OperationCanceledException) when (cancel.IsCancellationRequested)
            { canceled = true; }
            check(canceled, "caller cancellation is preserved instead of reported as an unavailable receiver");
        }

        await RejectUnrelatedResponsesAsync(check, ct);
        await ConnectDirectReceiverAsync(root, desktop, check, ct);
    }

    private static async Task RejectUnrelatedResponsesAsync(Action<bool, string> check, CancellationToken ct)
    {
        using var endpoint = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var unrelated = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)endpoint.Client.LocalEndPoint!).Port;
        var lookup = DiscoveryService.DiscoverReceiverAtAsync(" 127.0.0.1 ", port, ct);
        var query = await endpoint.ReceiveAsync(ct);
        using var parsed = JsonDocument.Parse(query.Buffer);
        string nonce = parsed.RootElement.GetProperty("Nonce").GetString()!;
        string id = Guid.NewGuid().ToString("N");
        byte[] Reply(string name, string returnedNonce) => JsonSerializer.SerializeToUtf8Bytes(new
        {
            Type = "sarukey-receiver-2", Nonce = returnedNonce, Id = id, Name = name,
            Fingerprint = new string('A', 64), Challenge = new string('B', 64), Connected = false
        });
        await unrelated.SendAsync(Reply("wrong endpoint", nonce), query.RemoteEndPoint, ct);
        await endpoint.SendAsync(Reply("wrong nonce", Guid.NewGuid().ToString("N")), query.RemoteEndPoint, ct);
        await endpoint.SendAsync(new byte[3000], query.RemoteEndPoint, ct);
        await Task.Delay(50, ct);
        await endpoint.SendAsync(Reply("selected receiver", nonce), query.RemoteEndPoint, ct);
        var found = await lookup;
        check(found is { Name: "selected receiver", Host: "127.0.0.1" } && found.Port == port && found.DeviceId == id,
            "direct lookup ignores another source port, wrong nonce and oversized reply before accepting the selected endpoint");
    }

    private static async Task ConnectDirectReceiverAsync(string root, DesktopInfo desktop, Action<bool, string> check, CancellationToken ct)
    {
        int port = UdpPort();
        var receiverSettings = new AppSettings { Role = DeviceRole.Client, DeviceName = "Direct receiver", SharedKey = "Desk42", DiscoveryPort = port };
        await using var receiver = new PeerTransport(Path.Combine(root, "direct-receiver"));
        var trace = new System.Collections.Concurrent.ConcurrentQueue<(string Category, string Message)>();
        receiver.ReceiverDiagnostic += (category, message) => trace.Enqueue((category, message));
        int registrations = 0;
        receiver.ConfirmPairingAsync = request => { Interlocked.Increment(ref registrations); return Task.FromResult(request.SharedKeyVerified); };
        await receiver.StartAsync(receiverSettings, desktop, ct);
        var selected = await DiscoveryService.DiscoverReceiverAtAsync("127.0.0.1", port, ct)
            ?? throw new Exception("Direct receiver did not answer unicast lookup");
        check(selected.DeviceId == receiverSettings.DeviceId && selected.Fingerprint == receiver.LocalFingerprint,
            "one-IP lookup returns the real receiver identity without any LAN broadcast");

        var wrongSettings = new AppSettings { Role = DeviceRole.Controller, SharedKey = "Wrong42", ControlPort = TcpPort(), BulkPort = TcpPort(), DiscoveryPort = UdpPort() };
        await using (var wrong = new PeerTransport(Path.Combine(root, "direct-wrong-key")))
        {
            await wrong.StartAsync(wrongSettings, desktop, ct);
            check(!(await wrong.ConnectReceiverAtAsync(selected with { Host = "0.0.0.0" }, 2, ct)).Success &&
                wrongSettings.TrustedDevices.Count == 0, "direct connection also rejects an invalid address before creating a reconnect hint");
            check(!(await wrong.ConnectReceiverAtAsync(selected, 2, ct)).Success && registrations == 0 &&
                wrongSettings.TrustedDevices.Count == 0 && receiverSettings.TrustedDevices.Count == 0,
                "direct IP selection cannot bypass shared-key verification or persist an untrusted certificate");
        }

        var controllerSettings = new AppSettings { Role = DeviceRole.Controller, SharedKey = "Desk42", ControlPort = TcpPort(), BulkPort = TcpPort(), DiscoveryPort = UdpPort() };
        await using var controller = new PeerTransport(Path.Combine(root, "direct-controller"));
        controller.ConfirmPairingAsync = _ => throw new Exception("Direct selection must use the same authenticated invitation flow");
        await controller.StartAsync(controllerSettings, desktop, ct);
        var connection = await controller.ConnectReceiverAtAsync(selected, 3, ct);
        // The controller completes after sending ready. The receiver publishes its
        // peer separately, after reading ready and saving the assigned PC number.
        if (connection.Success) await Until(() => trace.Any(entry => entry.Category == "connected"), ct);
        check(connection.Success && controller.Peers.Count == 1 &&
            receiver.Peers.Count == 1 && receiverSettings.ClientSlot == 3,
            "direct IP selection establishes mutual TLS with the selected PC slot: " + connection.Message);
        check(registrations == 2 && receiverSettings.ControllerHost == "" && controllerSettings.ControllerHost == "" &&
            controllerSettings.TrustedDevices.Single().Fingerprint == receiver.LocalFingerprint,
            "direct connection retains enrollment recheck and certificate pinning without saving the address as a host setting");
        var entries = trace.ToArray();
        check(entries.Any(entry => entry.Category == "bind" && entry.Message.Contains($"UDP {port}", StringComparison.Ordinal)) &&
            entries.Any(entry => entry.Category == "query" && entry.Message.Contains("127.0.0.1:", StringComparison.Ordinal)) &&
            entries.Any(entry => entry.Category == "reply") && entries.Any(entry => entry.Category == "invite-key") &&
            entries.Any(entry => entry.Category == "invite-ok") && entries.Any(entry => entry.Category == "tcp-start") &&
            entries.Any(entry => entry.Category == "auth-start") &&
            entries.All(entry => !entry.Message.Contains("Desk42", StringComparison.Ordinal) && !entry.Message.Contains("Wrong42", StringComparison.Ordinal)),
            "receiver logs the actual UDP, key rejection and authenticated TCP stages without recording keys");

        // Broadcast lookup uses a deliberately different port, so only the remembered
        // one-IP hint can find this receiver during automatic reconnection.
        await receiver.StopAsync();
        await Until(() => controller.Peers.Count == 0, ct);
        var impostorSettings = new AppSettings { Role = DeviceRole.Client, DeviceId = receiverSettings.DeviceId,
            SharedKey = "Desk42", DiscoveryPort = port };
        await using (var impostor = new PeerTransport(Path.Combine(root, "direct-impostor")))
        {
            int impostorRegistrations = 0;
            impostor.ConfirmPairingAsync = _ => { Interlocked.Increment(ref impostorRegistrations); return Task.FromResult(true); };
            await impostor.StartAsync(impostorSettings, desktop, ct);
            await Task.Delay(8000, ct);
            check(controller.Peers.Count == 0 && impostorRegistrations == 0 && impostorSettings.TrustedDevices.Count == 0 &&
                controllerSettings.TrustedDevices.Single().Fingerprint == receiver.LocalFingerprint,
                "another certificate at the remembered IP is not enrolled or connected even with the same device ID and shared key");
        }
        await receiver.StartAsync(receiverSettings, desktop, ct);
        await Until(() => controller.Peers.Count == 1 && receiver.Peers.Count == 1, ct);
        check(registrations == 2 && controller.Peers.Single().Slot == 3,
            "remembered IP reconnects the pinned receiver without broadcast discovery or a new registration");

        // The registered receiver moves to a new endpoint while the master stays running.
        // The old endpoint still answers discovery but cannot complete a connection.
        await receiver.StopAsync();
        await Until(() => controller.Peers.Count == 0, ct);
        using var stale = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
        using var observe = CancellationTokenSource.CreateLinkedTokenSource(ct);
        int invitationsToStale = 0;
        var staleResponder = RespondFromOldEndpointAsync(stale, selected, () => Interlocked.Increment(ref invitationsToStale), observe.Token);
        try
        {
            int newPort = UdpPort();
            receiverSettings.DiscoveryPort = newPort;
            controllerSettings.DiscoveryPort = newPort;
            await receiver.StartAsync(receiverSettings, desktop, ct);
            var fresh = (await DiscoveryService.DiscoverReceiversAsync(newPort, ct)).Single(p => p.DeviceId == selected.DeviceId);
            check(fresh.SearchInterface?.Equals(IPAddress.Loopback) == true,
                "LAN discovery carries the local interface that received the response");
            await controller.ReconnectRegisteredReceiverAsync(3, ct);
            await Until(() => controller.Peers.Count == 1 && receiver.Peers.Count == 1, ct);
            check(controller.Peers.Single().Slot == 3 && registrations == 2 && Volatile.Read(ref invitationsToStale) == 0,
                "registered receiver reconnects at the newly discovered endpoint without inviting the stale endpoint");
        }
        finally
        {
            observe.Cancel();
            await staleResponder;
        }
    }

    private static async Task RespondFromOldEndpointAsync(UdpClient socket, DiscoveredReceiver previous, Action onInvitation, CancellationToken ct)
    {
        try
        {
            while (true)
            {
                var request = await socket.ReceiveAsync(ct);
                var packet = DiscoveryService.ParseReceiverPacket(request.Buffer);
                if (packet is { Type: "sarukey-receiver-query-2" })
                {
                    var response = new ReceiverDiscoveryPacket("sarukey-receiver-2", packet.Nonce, previous.DeviceId,
                        previous.Name, previous.Fingerprint, new string('A', 64));
                    await socket.SendAsync(JsonSerializer.SerializeToUtf8Bytes(response), request.RemoteEndPoint, ct);
                }
                else if (packet is { Type: "sarukey-invite-2" }) onInvitation();
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }

    private static int UdpPort() { using var socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)); return ((IPEndPoint)socket.Client.LocalEndPoint!).Port; }
    private static int TcpPort() { var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start(); int port = ((IPEndPoint)listener.LocalEndpoint).Port; listener.Stop(); return port; }
    private static async Task Until(Func<bool> ready, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct); timeout.CancelAfter(TimeSpan.FromSeconds(20));
        while (!ready()) await Task.Delay(40, timeout.Token);
    }
}
