using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SaruKey.Core;
using SaruKey.Core.Networking;

internal static class SignedTcpTests
{
    internal static async Task RunAsync(string root, DesktopInfo desktop, Action<bool, string> check, CancellationToken ct)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        byte[] message = "This payload uses authentication without encryption."u8.ToArray();
        using var wire = new MemoryStream();
        using var writer = new SignedTcpStream(wire, new byte[32], key.ToArray());
        await writer.WriteAsync(message, ct);
        var original = wire.ToArray();
        check(original.AsSpan(12, message.Length).SequenceEqual(message), "signed TCP transmits a readable payload");

        var changed = original.ToArray();
        changed[12] ^= 1;
        using (var reader = new SignedTcpStream(new MemoryStream(changed), key.ToArray(), new byte[32]))
        {
            bool rejected = false;
            try { await reader.ReadExactlyAsync(new byte[message.Length], ct); }
            catch (InvalidDataException) { rejected = true; }
            check(rejected, "signed TCP rejects a modified record before releasing any payload");
        }

        using (var reader = new SignedTcpStream(new MemoryStream([..original, ..original]), key.ToArray(), new byte[32]))
        {
            var received = new byte[message.Length];
            await reader.ReadExactlyAsync(received, ct);
            bool rejected = false;
            try { await reader.ReadExactlyAsync(received, ct); }
            catch (InvalidDataException) { rejected = true; }
            check(rejected && received.SequenceEqual(message), "signed TCP rejects the replay of an accepted record");
        }

        int port;
        using (var occupiedUdp = new UdpClient(0)) port = ((IPEndPoint)occupiedUdp.Client.LocalEndPoint!).Port;
        var controllerSettings = new AppSettings
        {
            Role = DeviceRole.Controller, UseSignedTcp = true, SharedKey = "Clear42",
            ControlPort = TcpPort(), BulkPort = TcpPort(), DiscoveryPort = UdpPort()
        };
        var receiverSettings = new AppSettings
        {
            Role = DeviceRole.Client, UseSignedTcp = true, SharedKey = "Clear42", DiscoveryPort = port
        };
        // Use the same provider type as Windows receiver setup, with a unique
        // disposable user key instead of touching the machine certificate store.
        using RSA receiverKey = OperatingSystem.IsWindows()
            ? new RSACryptoServiceProvider(3072, new CspParameters(24)
            {
                KeyContainerName = "SaruKey.NetworkTests.SignedTcp." + Guid.NewGuid().ToString("N"),
                Flags = CspProviderFlags.NoPrompt | CspProviderFlags.UseNonExportableKey
            }) { PersistKeyInCsp = false }
            : RSA.Create(3072);
        var request = new CertificateRequest("CN=SaruKey signed TCP fixture", receiverKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        await using var receiver = new PeerTransport(Path.Combine(root, "signed-receiver"), certificate: certificate);
        await using var controller = new PeerTransport(Path.Combine(root, "signed-controller"));
        receiver.ConfirmPairingAsync = request => Task.FromResult(request.SharedKeyVerified);
        var receiverConnected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        receiver.PeerConnected += _ => receiverConnected.TrySetResult();
        var input = new TaskCompletionSource<InputEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
        var clipboard = new TaskCompletionSource<ClipboardContent>(TaskCreationOptions.RunContinuationsAsynchronously);
        receiver.InputReceived += (_, value) => input.TrySetResult(value);
        receiver.ClipboardReceived += (_, value) => clipboard.TrySetResult(value);

        await receiver.StartAsync(receiverSettings, desktop, ct);
        await controller.StartAsync(controllerSettings, desktop, ct);
        var selected = await DiscoveryService.DiscoverReceiverAtAsync("127.0.0.1", port, ct)
            ?? throw new Exception("Signed TCP receiver did not answer the search");
        // Even a regular selection should remember the verified endpoint for
        // a later slot shortcut, without relying on the LAN broadcast port.
        var result = await controller.ConnectDiscoveredReceiverAsync(selected, 2, ct);
        if (result.Success) await receiverConnected.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        check(result.Success && controllerSettings.TrustedDevices.Single().Fingerprint == receiver.LocalFingerprint &&
            receiverSettings.TrustedDevices.Single().Fingerprint == controller.LocalFingerprint,
            "normal IP selection pairs both certificate identities over signed TCP with a non-exportable Windows receiver key");

        var receiverId = receiverSettings.DeviceId;
        var state = controller.PeerStates[receiverId];
        await controller.SendInputAsync(receiverId, new(InputKind.KeyDown, Code: 45, ReceiverEpoch: state.Epoch), ct);
        check((await input.Task.WaitAsync(TimeSpan.FromSeconds(5), ct)).Code == 45, "signed TCP delivers authenticated input");

        // Large enough to cross multiple integrity records on the bulk connection.
        byte[] data = RandomNumberGenerator.GetBytes(180_000);
        var file = Path.Combine(root, "signed-transfer.bin");
        await File.WriteAllBytesAsync(file, data, ct);
        await controller.SendClipboardAsync(new(ClipboardKind.File, FileName: "signed-transfer.bin", FilePath: file), receiverId, ct);
        var content = await clipboard.Task.WaitAsync(TimeSpan.FromSeconds(8), ct);
        check(content.FilePath is { } path && (await File.ReadAllBytesAsync(path, ct)).SequenceEqual(data),
            "signed TCP also authenticates a multi-record file on the bulk connection");

        var disconnected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        controller.PeerDisconnected += id => { if (id == receiverId) disconnected.TrySetResult(); };
        await receiver.StopAsync();
        await disconnected.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        int enrollmentAttempts = 0;
        receiver.ConfirmPairingAsync = _ => { Interlocked.Increment(ref enrollmentAttempts); return Task.FromResult(false); };
        var preparing = state with { Epoch = state.Epoch + 1, Ready = false, SecureDesktop = true, ClipboardAvailable = false };
        await receiver.SetReceiverStateAsync(preparing, ct);
        await receiver.StartAsync(receiverSettings, desktop, ct);

        var connectedAgain = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        controller.PeerConnected += peer => { if (peer.Id == receiverId) connectedAgain.TrySetResult(); };
        await controller.ReconnectRegisteredReceiverAsync(2, ct);
        await connectedAgain.Task.WaitAsync(TimeSpan.FromSeconds(4), ct);
        check(controller.GetRegisteredReceiver(2)?.Id == receiverId && !controller.PeerStates[receiverId].Ready,
            "registered slot reconnects on demand while the protected desktop is still preparing");

        var secure = preparing with { Epoch = preparing.Epoch + 1, Ready = true };
        var secureReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        controller.PeerStateChanged += (id, value) =>
        {
            if (id == receiverId && value is { Ready: true, SecureDesktop: true }) secureReady.TrySetResult();
        };
        var secureInput = new TaskCompletionSource<InputEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
        receiver.InputReceived += (_, value) => { if (value.Code == 46) secureInput.TrySetResult(value); };
        await receiver.SetReceiverStateAsync(secure, ct);
        await secureReady.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await controller.SendInputAsync(receiverId, new(InputKind.KeyDown, Code: 46, ReceiverEpoch: secure.Epoch), ct);
        check((await secureInput.Task.WaitAsync(TimeSpan.FromSeconds(5), ct)).ReceiverEpoch == secure.Epoch &&
            enrollmentAttempts == 0 && controller.Peers.Single().Slot == 2,
            "reconnected receiver accepts input at the new protected-desktop epoch without re-enrollment");
    }

    private static int TcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static int UdpPort()
    {
        using var socket = new UdpClient(0);
        return ((IPEndPoint)socket.Client.LocalEndPoint!).Port;
    }
}
