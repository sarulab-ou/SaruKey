using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using SaruKey.Core.Services;

namespace SaruKey.Core.Networking;

public sealed record DiscoveredReceiver(string Name, string Host, int Port, string DeviceId, string Fingerprint, bool AlreadyConnected = false);

internal sealed record ReceiverDiscoveryPacket(string Type, string Nonce, string? Id = null, string? Name = null,
    string? Fingerprint = null, string? Challenge = null, string? ControllerId = null,
    string? ControllerFingerprint = null, int ControlPort = 0, int BulkPort = 0, int Slot = 0,
    string? Proof = null, bool Connected = false);

public static partial class DiscoveryService
{
    /// <summary>Queries one IPv4 receiver without broadcasting. The result remains an untrusted pairing hint.</summary>
    public static async Task<DiscoveredReceiver?> DiscoverReceiverAtAsync(string address, int port = 47123,
        CancellationToken cancellationToken = default)
    {
        var target = ParseReceiverAddress(address);
        if (port is < 1024 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        cancellationToken.ThrowIfCancellationRequested();
        using var socket = new UdpClient(AddressFamily.InterNetwork);
        // A connected UDP socket accepts replies only from this IP and port.
        socket.Connect(new IPEndPoint(target, port));
        string nonce = Guid.NewGuid().ToString("N");
        byte[] query = JsonSerializer.SerializeToUtf8Bytes(new ReceiverDiscoveryPacket("sarukey-receiver-query-2", nonce));
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(3));
        try
        {
            await socket.SendAsync(query, timeout.Token).ConfigureAwait(false);
            while (true)
            {
                var datagram = await ReceiveReceiverPacketAsync(socket, timeout.Token).ConfigureAwait(false);
                if (!datagram.RemoteEndPoint.Address.Equals(target) || datagram.RemoteEndPoint.Port != port) continue;
                var response = ParseReceiverPacket(datagram.Buffer);
                if (!ValidAdvertisement(response, nonce)) continue;
                return new(response!.Name!, target.ToString(), port, response.Id!, response.Fingerprint!, response.Connected);
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { return null; }
        catch (SocketException e) when (e.SocketErrorCode is SocketError.NetworkUnreachable or SocketError.HostUnreachable or
            SocketError.ConnectionRefused or SocketError.NetworkDown) { return null; }
    }

    internal static IPAddress ParseReceiverAddress(string address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.Length > 64) throw InvalidReceiverAddress();
        var parts = address.Trim().Split('.');
        var bytes = new byte[4];
        if (parts.Length != 4) throw InvalidReceiverAddress();
        for (var i = 0; i < parts.Length; i++)
        {
            if (parts[i].Length is < 1 or > 3 || !parts[i].All(char.IsAsciiDigit) ||
                !byte.TryParse(parts[i], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out bytes[i]) ||
                parts[i] != bytes[i].ToString(System.Globalization.CultureInfo.InvariantCulture)) throw InvalidReceiverAddress();
        }
        // Unspecified, multicast and reserved/broadcast addresses cannot identify one receiver.
        if (bytes[0] == 0 || bytes[0] >= 224) throw InvalidReceiverAddress();
        return new IPAddress(bytes);
    }

    private static ArgumentException InvalidReceiverAddress() =>
        new("slaveのIPv4アドレスを入力してください（例: 192.168.0.10）。ホスト名・IPv6・ブロードキャストは指定できません。");

    public static async Task<IReadOnlyList<DiscoveredReceiver>> DiscoverReceiversAsync(int port = 47123, CancellationToken cancellationToken = default)
    {
        if (port is < 1024 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        using var socket = new UdpClient(AddressFamily.InterNetwork) { EnableBroadcast = true };
        socket.Client.Bind(new IPEndPoint(IPAddress.Any, 0));
        string nonce = Guid.NewGuid().ToString("N");
        byte[] query = JsonSerializer.SerializeToUtf8Bytes(new ReceiverDiscoveryPacket("sarukey-receiver-query-2", nonce));
        foreach (var address in BroadcastAddresses())
            try { await socket.SendAsync(query, new IPEndPoint(address, port), cancellationToken).ConfigureAwait(false); }
            catch (SocketException) { /* A disconnected adapter must not prevent other adapters from working. */ }
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(2));
        var result = new Dictionary<string, DiscoveredReceiver>();
        try
        {
            while (true)
            {
                var packet = await ReceiveReceiverPacketAsync(socket, timeout.Token).ConfigureAwait(false);
                var response = ParseReceiverPacket(packet.Buffer);
                if (!ValidAdvertisement(response, nonce)) continue;
                result[response!.Id!] = new(response.Name!, packet.RemoteEndPoint.Address.ToString(),
                    packet.RemoteEndPoint.Port, response.Id!, response.Fingerprint!, response.Connected);
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
        return result.Values.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    internal static ReceiverDiscoveryPacket? ParseReceiverPacket(byte[] bytes)
    {
        if (bytes.Length > 2048) return null;
        try { return JsonSerializer.Deserialize<ReceiverDiscoveryPacket>(bytes); }
        catch (JsonException) { return null; }
    }
    internal static async Task<UdpReceiveResult> ReceiveReceiverPacketAsync(UdpClient socket, CancellationToken ct)
    {
        while (true)
        {
            try { return await socket.ReceiveAsync(ct).ConfigureAwait(false); }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionRefused or
                SocketError.NetworkDown or SocketError.NetworkReset or SocketError.NetworkUnreachable or SocketError.HostUnreachable)
            {
                // Windows reports ICMP errors from a previous UDP response on the next
                // receive. A departed requester or adapter change must not kill discovery.
                await Task.Delay(100, ct).ConfigureAwait(false);
            }
        }
    }
    internal static bool ValidAdvertisement(ReceiverDiscoveryPacket? packet, string nonce) =>
        packet is { Type: "sarukey-receiver-2" } && packet.Nonce == nonce && Guid.TryParseExact(packet.Id, "N", out _) &&
        !string.IsNullOrWhiteSpace(packet.Name) && packet.Name.Length <= 128 && !packet.Name.Any(char.IsControl) &&
        Hex(packet.Fingerprint, 64) && Hex(packet.Challenge, 64);
    internal static bool Hex(string? value, int length) => value?.Length == length && value.All(char.IsAsciiHexDigit);
    internal static string InvitationProof(string key, ReceiverDiscoveryPacket packet) => SharedConnectionKey.Mac(key,
        "SaruKey receiver invitation v2", packet.Nonce, packet.Challenge!, packet.Id!, packet.Fingerprint!,
        packet.ControllerId!, packet.ControllerFingerprint!, packet.ControlPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
        packet.BulkPort.ToString(System.Globalization.CultureInfo.InvariantCulture), packet.Slot.ToString(System.Globalization.CultureInfo.InvariantCulture));
    internal static string AcknowledgementProof(string key, ReceiverDiscoveryPacket packet) => SharedConnectionKey.Mac(key,
        "SaruKey receiver invitation acknowledgement v2", InvitationProof(key, packet));

    private static IEnumerable<IPAddress> BroadcastAddresses()
    {
        var result = new HashSet<IPAddress> { IPAddress.Broadcast, IPAddress.Loopback };
        try
        {
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up))
            foreach (var address in adapter.GetIPProperties().UnicastAddresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork))
            {
                var ip = address.Address.GetAddressBytes(); var mask = address.IPv4Mask.GetAddressBytes();
                if (ip.Length == 4 && mask.Length == 4)
                    result.Add(new IPAddress(ip.Zip(mask, (a, m) => (byte)(a | ~m)).ToArray()));
            }
        }
        catch (NetworkInformationException) { }
        return result;
    }
}

public sealed partial class PeerTransport
{
    private string _sharedKey = "";
    private readonly System.Threading.Channels.Channel<InvitedController> _invitations = System.Threading.Channels.Channel.CreateBounded<InvitedController>(1);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, ExpectedReceiver> _expectedReceivers = new();
    // Optional hints for this transport session only. Reconnection still requires the existing pin.
    private readonly Dictionary<string, DiscoveredReceiver> _receiverHints = new();
    private sealed record InvitedController(string Host, int ControlPort, int BulkPort, string Id, string Fingerprint, int Slot);
    private sealed record ExpectedReceiver(string Fingerprint, int Slot, long Expires, bool AllowEnrollment,
        TaskCompletionSource<bool> Connected);
    private sealed record DiscoveryChallenge(string Nonce, IPAddress Source, long Issued);

    private void StartReceiverDiscovery(CancellationToken ct)
    {
        _discovery = new UdpClient(new IPEndPoint(IPAddress.Any, _settings.DiscoveryPort));
        ReportReceiverDiagnostic("bind", $"検索・IP指定を待受中。IPv4 UDP {_settings.DiscoveryPort}（全インターフェース）。");
        Track(RespondAsReceiverAsync(_discovery, ct));
        Status("masterからの検索・接続を待っています。");
    }
    private async Task RespondAsReceiverAsync(UdpClient socket, CancellationToken ct)
    {
        var challenges = new Dictionary<string, DiscoveryChallenge>();
        long window = Environment.TickCount64; int queries = 0;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var datagram = await DiscoveryService.ReceiveReceiverPacketAsync(socket, ct).ConfigureAwait(false);
                var packet = DiscoveryService.ParseReceiverPacket(datagram.Buffer);
                if (packet is null || !Guid.TryParseExact(packet.Nonce, "N", out _)) continue;
                long now = Environment.TickCount64;
                if (now - window > 1000) { window = now; queries = 0; }
                if (++queries > 64) continue;
                foreach (var expired in challenges.Where(x => now - x.Value.Issued > 30_000).Select(x => x.Key).ToArray()) challenges.Remove(expired);
                if (packet.Type == "sarukey-receiver-query-2")
                {
                    ReportReceiverDiagnostic("query", $"検索を受信しました。送信元 {datagram.RemoteEndPoint}。");
                    if (challenges.Count >= 128)
                    {
                        ReportReceiverDiagnostic("query-busy", "検索の処理上限に達したため、応答を見送りました。");
                        continue;
                    }
                    string challenge = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                    challenges[challenge] = new(packet.Nonce, datagram.RemoteEndPoint.Address, now);
                    var response = new ReceiverDiscoveryPacket("sarukey-receiver-2", packet.Nonce, _settings.DeviceId,
                        _settings.DeviceName, LocalFingerprint, challenge, Connected: !_connections.IsEmpty);
                    try
                    {
                        await socket.SendAsync(JsonSerializer.SerializeToUtf8Bytes(response), datagram.RemoteEndPoint, ct).ConfigureAwait(false);
                        ReportReceiverDiagnostic("reply", $"検索応答を送信しました。宛先 {datagram.RemoteEndPoint}。");
                    }
                    catch (SocketException e)
                    {
                        ReportReceiverDiagnostic("reply-error", $"検索応答を送信できません。宛先 {datagram.RemoteEndPoint} ({e.SocketErrorCode})。");
                    }
                }
                else if (packet.Type == "sarukey-invite-2")
                {
                    if (packet.Id != _settings.DeviceId || packet.Fingerprint != LocalFingerprint ||
                        !Guid.TryParseExact(packet.ControllerId, "N", out _) || !DiscoveryService.Hex(packet.ControllerFingerprint, 64) ||
                        packet.ControlPort is < 1024 or > 65535 || packet.BulkPort is < 1024 or > 65535 ||
                        packet.ControlPort == packet.BulkPort || packet.Slot is < 2 or > 4 ||
                        packet.Challenge is null || !challenges.TryGetValue(packet.Challenge, out var challenge) ||
                        challenge.Nonce != packet.Nonce || !challenge.Source.Equals(datagram.RemoteEndPoint.Address))
                    {
                        ReportReceiverDiagnostic("invite-invalid", $"接続依頼を拒否しました。検索結果が無効、または期限切れです。送信元 {datagram.RemoteEndPoint}。");
                        continue;
                    }
                    if (!SharedConnectionKey.Matches(DiscoveryService.InvitationProof(_sharedKey, packet), packet.Proof))
                    {
                        ReportReceiverDiagnostic("invite-key", $"接続依頼を拒否しました。共通キーの照合に失敗しました。送信元 {datagram.RemoteEndPoint}。");
                        continue;
                    }
                    // One-use, source-bound challenge. Never accept a callback host from the packet.
                    challenges.Remove(packet.Challenge);
                    if (!_connections.IsEmpty)
                    {
                        ReportReceiverDiagnostic("invite-connected", "接続依頼を見送りました。別の接続が有効です。");
                        continue;
                    }
                    TrustedDevice? known;
                    lock (_settingsLock) known = _settings.TrustedDevices.FirstOrDefault(x => x.Id == packet.ControllerId);
                    if (known is not null && !WireProtocol.SameFingerprint(known.Fingerprint, packet.ControllerFingerprint!))
                    {
                        ReportReceiverDiagnostic("invite-cert", "接続依頼を拒否しました。masterの証明書が登録時と異なります。");
                        continue;
                    }
                    if (!_invitations.Writer.TryWrite(new(datagram.RemoteEndPoint.Address.ToString(), packet.ControlPort,
                        packet.BulkPort, packet.ControllerId!, packet.ControllerFingerprint!, packet.Slot)))
                    {
                        ReportReceiverDiagnostic("invite-busy", "接続依頼を見送りました。前の依頼を処理中です。");
                        continue;
                    }
                    ReportReceiverDiagnostic("invite-ok", $"共通キーを照合し、PC {packet.Slot} への接続依頼を受け付けました。送信元 {datagram.RemoteEndPoint}。");
                    var ack = packet with { Type = "sarukey-invited-2", Proof = DiscoveryService.AcknowledgementProof(_sharedKey, packet) };
                    try { await socket.SendAsync(JsonSerializer.SerializeToUtf8Bytes(ack), datagram.RemoteEndPoint, ct).ConfigureAwait(false); }
                    catch (SocketException e) { ReportReceiverDiagnostic("ack-error", $"接続依頼への応答を送信できません ({e.SocketErrorCode})。"); }
                }
            }
        }
        catch (Exception e) when (ct.IsCancellationRequested && e is OperationCanceledException or SocketException or ObjectDisposedException) { }
        catch (SocketException e)
        {
            ReportReceiverDiagnostic("discovery-error", $"検索の待受が終了しました。UDP {_settings.DiscoveryPort} ({e.SocketErrorCode})。");
            throw;
        }
    }

    public async Task<RemoteCommandResult> ConnectReceiverAtAsync(DiscoveredReceiver receiver, int requestedSlot, CancellationToken cancellationToken = default)
    {
        try { receiver = receiver with { Host = DiscoveryService.ParseReceiverAddress(receiver.Host).ToString() }; }
        catch (ArgumentException e) { return new(false, e.Message); }
        return await ConnectDiscoveredReceiverAsync(receiver, requestedSlot, cancellationToken).ConfigureAwait(false);
    }

    public TrustedDevice? GetRegisteredReceiver(int slot)
    {
        if (slot is < 2 or > 4) return null;
        lock (_settingsLock)
            return _settings.TrustedDevices.FirstOrDefault(peer => _settings.SlotAssignments.GetValueOrDefault(peer.Id) == slot);
    }

    public async Task ReconnectRegisteredReceiverAsync(int slot, CancellationToken cancellationToken = default)
    {
        var target = GetRegisteredReceiver(slot);
        if (target is null || _sharedKey.Length == 0 || !NeedsConnection()) return;
        DiscoveredReceiver? hint;
        lock (_settingsLock) _receiverHints.TryGetValue(target.Id, out hint);
        if (hint is not null && MatchesTarget(hint))
        {
            var result = await ConnectReceiverAsync(hint, slot, allowEnrollment: false, cancellationToken).ConfigureAwait(false);
            if (result.Success || !NeedsConnection()) return;
        }
        var candidates = await DiscoveryService.DiscoverReceiversAsync(_settings.DiscoveryPort, cancellationToken).ConfigureAwait(false);
        if (NeedsConnection() && candidates.FirstOrDefault(MatchesTarget) is { } candidate)
            await ConnectReceiverAsync(candidate, slot, allowEnrollment: false, cancellationToken).ConfigureAwait(false);

        bool NeedsConnection() => _settings.Role == DeviceRole.Controller && _stop is { IsCancellationRequested: false } &&
            !_connections.ContainsKey(target.Id) && !_expectedReceivers.ContainsKey(target.Id);
        bool MatchesTarget(DiscoveredReceiver receiver) => receiver.DeviceId == target.Id &&
            WireProtocol.SameFingerprint(receiver.Fingerprint, target.Fingerprint);
    }

    private void RememberReceiverEndpoint(DiscoveredReceiver receiver, CancellationTokenSource lifetime)
    {
        lock (_settingsLock)
        {
            if (ReferenceEquals(_stop, lifetime) && !lifetime.IsCancellationRequested &&
                _settings.TrustedDevices.Any(p => p.Id == receiver.DeviceId && WireProtocol.SameFingerprint(p.Fingerprint, receiver.Fingerprint)) &&
                _settings.SlotAssignments.TryGetValue(receiver.DeviceId, out var slot) && slot is >= 2 and <= 4 &&
                (_receiverHints.ContainsKey(receiver.DeviceId) || _receiverHints.Count < 3))
                _receiverHints[receiver.DeviceId] = receiver with { AlreadyConnected = false };
        }
    }

    public Task<RemoteCommandResult> ConnectDiscoveredReceiverAsync(DiscoveredReceiver receiver, int requestedSlot, CancellationToken cancellationToken = default) =>
        ConnectReceiverAsync(receiver, requestedSlot, allowEnrollment: true, cancellationToken);

    private async Task<RemoteCommandResult> ConnectReceiverAsync(DiscoveredReceiver receiver, int requestedSlot,
        bool allowEnrollment, CancellationToken cancellationToken)
    {
        var stop = _stop;
        if (_settings.Role != DeviceRole.Controller || stop is null || stop.IsCancellationRequested) return new(false, "masterの接続を開始してください。");
        if (_sharedKey.Length == 0) return new(false, "両PCに同じ共通キーを設定してください。");
        if (requestedSlot is < 2 or > 4 || !IPAddress.TryParse(receiver.Host, out var address) ||
            address.AddressFamily != AddressFamily.InterNetwork || receiver.Port is < 1024 or > 65535 ||
            !Guid.TryParseExact(receiver.DeviceId, "N", out _) || !DiscoveryService.Hex(receiver.Fingerprint, 64))
            return new(false, "検索結果が無効です。検索し直してください。");
        lock (_settingsLock)
        {
            var known = _settings.TrustedDevices.FirstOrDefault(x => x.Id == receiver.DeviceId);
            if (!allowEnrollment && (known is null || _settings.SlotAssignments.GetValueOrDefault(receiver.DeviceId) != requestedSlot))
                return new(false, "slaveの登録またはPC番号が変更されました。");
            if (known is not null && !WireProtocol.SameFingerprint(known.Fingerprint, receiver.Fingerprint))
                return new(false, "slaveの証明書が変更されています。以前の登録を確認してください。");
            if (_settings.SlotAssignments.TryGetValue(receiver.DeviceId, out var saved)) requestedSlot = saved;
            if (_settings.SlotAssignments.Any(x => x.Key != receiver.DeviceId && x.Value == requestedSlot))
                return new(false, $"PC {requestedSlot} は割り当て済みです。別の番号を選択してください。");
        }
        if (_connections.ContainsKey(receiver.DeviceId)) return new(true, "既に接続しています。");
        CancellationToken stopToken;
        try { stopToken = stop.Token; }
        catch (ObjectDisposedException) { return new(false, "masterの接続を開始してください。"); }
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, stopToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        var permit = new ExpectedReceiver(receiver.Fingerprint, requestedSlot, Environment.TickCount64 + 30_000,
            allowEnrollment, new(TaskCreationOptions.RunContinuationsAsynchronously));
        if (!_expectedReceivers.TryAdd(receiver.DeviceId, permit)) return new(false, "このPCへの接続を処理中です。");
        try
        {
            using var socket = new UdpClient(AddressFamily.InterNetwork);
            socket.Connect(new IPEndPoint(address, receiver.Port));
            var nonce = Guid.NewGuid().ToString("N");
            await socket.SendAsync(JsonSerializer.SerializeToUtf8Bytes(new ReceiverDiscoveryPacket("sarukey-receiver-query-2", nonce)), timeout.Token).ConfigureAwait(false);
            using var discoveryTimeout = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            discoveryTimeout.CancelAfter(TimeSpan.FromSeconds(3));
            ReceiverDiscoveryPacket? advertisement;
            do { advertisement = DiscoveryService.ParseReceiverPacket((await DiscoveryService.ReceiveReceiverPacketAsync(socket, discoveryTimeout.Token).ConfigureAwait(false)).Buffer); }
            while (!DiscoveryService.ValidAdvertisement(advertisement, nonce));
            if (advertisement!.Id != receiver.DeviceId || !WireProtocol.SameFingerprint(advertisement.Fingerprint!, receiver.Fingerprint))
                return new(false, "検索後にslaveの識別情報が変わりました。検索し直してください。");
            var invitation = advertisement with { Type = "sarukey-invite-2", ControllerId = _settings.DeviceId,
                ControllerFingerprint = LocalFingerprint, ControlPort = _settings.ControlPort, BulkPort = _settings.BulkPort, Slot = requestedSlot };
            invitation = invitation with { Proof = DiscoveryService.InvitationProof(_sharedKey, invitation) };
            await socket.SendAsync(JsonSerializer.SerializeToUtf8Bytes(invitation), timeout.Token).ConfigureAwait(false);
            ReceiverDiscoveryPacket? ack;
            do { ack = DiscoveryService.ParseReceiverPacket((await DiscoveryService.ReceiveReceiverPacketAsync(socket, discoveryTimeout.Token).ConfigureAwait(false)).Buffer); }
            while (ack is null || ack.Type != "sarukey-invited-2" || ack.Nonce != nonce || ack.Challenge != invitation.Challenge ||
                !SharedConnectionKey.Matches(DiscoveryService.AcknowledgementProof(_sharedKey, invitation), ack.Proof));
            await permit.Connected.Task.WaitAsync(timeout.Token).ConfigureAwait(false);
            RememberReceiverEndpoint(receiver, stop);
            return new(true, $"{receiver.Name} にPC {requestedSlot}として接続しました。");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { return new(false, "接続できません。共通キーと、slaveの登録受付・ネットワークを確認してください。"); }
        catch (Exception e) when (e is SocketException or IOException) { return new(false, "slaveに到達できません。再検索してください。"); }
        finally { ((ICollection<KeyValuePair<string, ExpectedReceiver>>)_expectedReceivers).Remove(new(receiver.DeviceId, permit)); }
    }

    private async Task DiscoverKnownReceiversAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                TrustedDevice[] known; Dictionary<string, int> slots; DiscoveredReceiver[] direct;
                lock (_settingsLock)
                {
                    known = _settings.TrustedDevices.ToArray(); slots = new(_settings.SlotAssignments);
                    foreach (var id in _receiverHints.Where(h => !slots.ContainsKey(h.Key) ||
                        !known.Any(p => p.Id == h.Key && WireProtocol.SameFingerprint(p.Fingerprint, h.Value.Fingerprint))).Select(h => h.Key).ToArray())
                        _receiverHints.Remove(id);
                    direct = _receiverHints.Values.Where(p => !_connections.ContainsKey(p.DeviceId)).ToArray();
                }
                if (known.Any(x => !_connections.ContainsKey(x.Id)))
                {
                    try
                    {
                        await Task.WhenAll(direct.Select(async hint =>
                        {
                            var candidate = await DiscoveryService.DiscoverReceiverAtAsync(hint.Host, hint.Port, ct).ConfigureAwait(false);
                            if (candidate is null || candidate.AlreadyConnected) return;
                            if (candidate.DeviceId != hint.DeviceId || !WireProtocol.SameFingerprint(candidate.Fingerprint, hint.Fingerprint))
                            { Status("slaveの識別情報が変わったため、自動再接続を見送りました。"); return; }
                            await ConnectReceiverAsync(candidate, slots[candidate.DeviceId], allowEnrollment: false, ct).ConfigureAwait(false);
                        })).ConfigureAwait(false);
                        var found = await DiscoveryService.DiscoverReceiversAsync(_settings.DiscoveryPort, ct).ConfigureAwait(false);
                        await Task.WhenAll(found.Where(x => !x.AlreadyConnected && !_connections.ContainsKey(x.DeviceId) &&
                            known.Any(k => k.Id == x.DeviceId && WireProtocol.SameFingerprint(k.Fingerprint, x.Fingerprint)) && slots.ContainsKey(x.DeviceId))
                            .Select(x => ConnectReceiverAsync(x, slots[x.DeviceId], allowEnrollment: false, ct))).ConfigureAwait(false);
                    }
                    catch (SocketException) { Status("ネットワークの準備を待ち、登録済みPCを再検索します。"); }
                }
                await Task.Delay(5000, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }
}
