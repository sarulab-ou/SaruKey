using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using SaruKey.Core.Services;

namespace SaruKey.Core.Networking;

public sealed record DiscoveredReceiver(string Name, string Host, int Port, string DeviceId, string Fingerprint, bool AlreadyConnected = false)
{
    internal IPAddress? SearchInterface { get; init; }
}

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
        var candidates = await DiscoverReceiverCandidatesAsync(port, cancellationToken).ConfigureAwait(false);
        return candidates.DistinctBy(p => p.DeviceId).OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    internal static async Task<DiscoveredReceiver[]> DiscoverReceiverCandidatesAsync(int port, CancellationToken ct)
    {
        if (port is < 1024 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        ct.ThrowIfCancellationRequested();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(2));
        var results = await Task.WhenAll(BroadcastRoutes().Select(route => QueryReceiverRouteAsync(route.Local, route.Destination,
            port, timeout.Token))).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        return results.SelectMany(result => result).ToArray();
    }

    private static async Task<DiscoveredReceiver[]> QueryReceiverRouteAsync(IPAddress local, IPAddress destination, int port, CancellationToken ct)
    {
        var result = new Dictionary<(string Id, IPAddress Address, int Port), DiscoveredReceiver>();
        try
        {
            using var socket = new UdpClient(new IPEndPoint(local, 0)) { EnableBroadcast = true };
            string nonce = Guid.NewGuid().ToString("N");
            byte[] query = JsonSerializer.SerializeToUtf8Bytes(new ReceiverDiscoveryPacket("sarukey-receiver-query-2", nonce));
            await socket.SendAsync(query, new IPEndPoint(destination, port), ct).ConfigureAwait(false);
            while (result.Count < 128)
            {
                var packet = await ReceiveReceiverPacketAsync(socket, ct).ConfigureAwait(false);
                var response = ParseReceiverPacket(packet.Buffer);
                if (!ValidAdvertisement(response, nonce)) continue;
                var endpoint = packet.RemoteEndPoint;
                result[(response!.Id!, endpoint.Address, endpoint.Port)] = new(response.Name!, endpoint.Address.ToString(),
                    endpoint.Port, response.Id!, response.Fingerprint!, response.Connected)
                    { SearchInterface = local.Equals(IPAddress.Any) ? null : local };
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (SocketException) { /* One adapter can disappear while the other searches are still usable. */ }
        return result.Values.ToArray();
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

    private static IEnumerable<(IPAddress Local, IPAddress Destination)> BroadcastRoutes()
    {
        var routes = new List<(IPAddress Local, IPAddress Destination)> { (IPAddress.Loopback, IPAddress.Loopback) };
        try
        {
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up))
            foreach (var address in adapter.GetIPProperties().UnicastAddresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork))
            {
                var ip = address.Address.GetAddressBytes(); var mask = address.IPv4Mask.GetAddressBytes();
                if (!IPAddress.IsLoopback(address.Address) && mask.Length == 4)
                {
                    var broadcast = new IPAddress(ip.Zip(mask, (a, m) => (byte)(a | ~m)).ToArray());
                    if (!broadcast.Equals(address.Address)) routes.Add((address.Address, broadcast));
                }
            }
        }
        catch (NetworkInformationException) { }
        routes.Add((IPAddress.Any, IPAddress.Broadcast));
        return routes.Distinct();
    }
}

public sealed partial class PeerTransport
{
    private string _sharedKey = "";
    private readonly System.Threading.Channels.Channel<InvitedController> _invitations = System.Threading.Channels.Channel.CreateBounded<InvitedController>(1);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, ExpectedReceiver> _expectedReceivers = new();
    // Optional hints for this transport session only. Reconnection still requires the existing pin.
    private readonly Dictionary<string, DiscoveredReceiver> _receiverHints = new();
    private sealed record InvitedController(string Host, int ControlPort, int BulkPort, string Id, string Fingerprint, int Slot,
        long Expires = long.MaxValue);
    private sealed record ExpectedReceiver(string Fingerprint, int Slot, long Expires, bool AllowEnrollment,
        TaskCompletionSource<bool> Connected);
    private sealed record DiscoveryChallenge(string Nonce, IPAddress Source, long Issued);

    private void StartReceiverDiscovery(CancellationToken ct)
    {
        int port = _settings.DiscoveryPort;
        var socket = new UdpClient(new IPEndPoint(IPAddress.Any, port));
        Track(MaintainReceiverDiscoveryAsync(socket, port, RespondAsReceiverAsync, error =>
            ReportReceiverDiagnostic("discovery-error", $"検索の待受を再開します。UDP {port} ({error.SocketErrorCode})。"), ct));
        Status("masterからの検索・接続を待っています。");
    }

    // The initial bind is synchronous so an occupied port is still reported during startup.
    // After startup this loop owns each socket until it fails or the receiver stops.
    internal static async Task MaintainReceiverDiscoveryAsync(UdpClient initial, int port,
        Func<UdpClient, CancellationToken, Task> respond, Action<SocketException> reportFailure, CancellationToken ct)
    {
        UdpClient? pending = initial;
        try
        {
            while (true)
            {
                try
                {
                    using var socket = pending ?? new UdpClient(new IPEndPoint(IPAddress.Any, port));
                    pending = null;
                    ct.ThrowIfCancellationRequested();
                    await respond(socket, ct).ConfigureAwait(false);
                    return;
                }
                catch (SocketException error) when (!ct.IsCancellationRequested)
                {
                    reportFailure(error);
                }
                await Task.Delay(TimeSpan.FromSeconds(1), ct).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (ct.IsCancellationRequested && e is OperationCanceledException or SocketException or ObjectDisposedException) { }
    }

    private async Task RespondAsReceiverAsync(UdpClient socket, CancellationToken ct)
    {
        ReportReceiverDiagnostic("bind", $"検索・IP指定を待受中。IPv4 UDP {((IPEndPoint)socket.Client.LocalEndPoint!).Port}（全インターフェース）。");
        var challenges = new Dictionary<string, DiscoveryChallenge>();
        long window = Environment.TickCount64; int queries = 0;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                UdpReceiveResult datagram;
                try { datagram = await socket.ReceiveAsync(ct).ConfigureAwait(false); }
                catch (SocketException e) when (!ct.IsCancellationRequested && e.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionRefused)
                {
                    // ICMP from a departed requester can surface on the next Windows receive.
                    await Task.Delay(100, ct).ConfigureAwait(false);
                    continue;
                }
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
                        packet.BulkPort, packet.ControllerId!, packet.ControllerFingerprint!, packet.Slot, now + 15_000)))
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

    public Task ReconnectRegisteredReceiverAsync(int slot, CancellationToken cancellationToken = default)
    {
        var target = GetRegisteredReceiver(slot);
        return target is null ? Task.CompletedTask : ReconnectKnownReceiversAsync([(slot, target)], cancellationToken);
    }

    private bool NeedsReceiverConnection(string id) => _settings.Role == DeviceRole.Controller && _sharedKey.Length != 0 &&
        _stop is { IsCancellationRequested: false } && !_connections.ContainsKey(id) && !_expectedReceivers.ContainsKey(id);

    private async Task ReconnectKnownReceiversAsync((int Slot, TrustedDevice Peer)[] registered, CancellationToken ct)
    {
        var pending = registered.Where(item => NeedsReceiverConnection(item.Peer.Id)).ToArray();
        if (pending.Length == 0) return;
        var search = DiscoveryService.DiscoverReceiverCandidatesAsync(_settings.DiscoveryPort, ct);
        await Task.WhenAll(pending.Select(item => TryReconnectReceiverAsync(item.Slot, item.Peer, search, ct))).ConfigureAwait(false);
    }

    private async Task TryReconnectReceiverAsync(int slot, TrustedDevice target, Task<DiscoveredReceiver[]> search, CancellationToken ct)
    {
        DiscoveredReceiver? hint;
        lock (_settingsLock) _receiverHints.TryGetValue(target.Id, out hint);
        var direct = ProbeRememberedReceiverAsync(hint, ct);
        await Task.WhenAll(search, direct).ConfigureAwait(false);
        var found = await search.ConfigureAwait(false);
        var remembered = await direct.ConfigureAwait(false);
        bool Matches(DiscoveredReceiver receiver) => receiver.DeviceId == target.Id &&
            WireProtocol.SameFingerprint(receiver.Fingerprint, target.Fingerprint);
        if (remembered is not null && !Matches(remembered))
            Status("以前のIPでslaveの識別情報が変わりました。登録済みの指紋でLANを検索します。");

        // A fresh address or interface takes priority over an endpoint from an earlier network.
        var candidates = (remembered is null ? found : found.Append(remembered))
            .Where(receiver => Matches(receiver) && !receiver.AlreadyConnected)
            .DistinctBy(receiver => (receiver.Host, receiver.Port, receiver.SearchInterface)).Take(3);
        foreach (var candidate in candidates)
        {
            if (!NeedsReceiverConnection(target.Id)) return;
            var result = await ConnectReceiverAsync(candidate, slot, allowEnrollment: false, ct).ConfigureAwait(false);
            if (result.Success) return;
        }
    }

    private static async Task<DiscoveredReceiver?> ProbeRememberedReceiverAsync(DiscoveredReceiver? hint, CancellationToken ct)
    {
        if (hint is null) return null;
        try { return await DiscoveryService.DiscoverReceiverAtAsync(hint.Host, hint.Port, ct).ConfigureAwait(false); }
        catch (SocketException) { return null; }
    }

    private void RememberReceiverEndpoint(DiscoveredReceiver receiver, CancellationTokenSource lifetime)
    {
        lock (_settingsLock)
        {
            if (ReferenceEquals(_stop, lifetime) && !lifetime.IsCancellationRequested &&
                _settings.TrustedDevices.Any(p => p.Id == receiver.DeviceId && WireProtocol.SameFingerprint(p.Fingerprint, receiver.Fingerprint)) &&
                _settings.SlotAssignments.TryGetValue(receiver.DeviceId, out var slot) && slot is >= 2 and <= 4 &&
                (_receiverHints.ContainsKey(receiver.DeviceId) || _receiverHints.Count < 3))
                _receiverHints[receiver.DeviceId] = receiver with { AlreadyConnected = false, SearchInterface = null };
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
        timeout.CancelAfter(TimeSpan.FromSeconds(allowEnrollment ? 20 : 6));
        var permit = new ExpectedReceiver(receiver.Fingerprint, requestedSlot, Environment.TickCount64 + 30_000,
            allowEnrollment, new(TaskCreationOptions.RunContinuationsAsynchronously));
        if (!_expectedReceivers.TryAdd(receiver.DeviceId, permit)) return new(false, "このPCへの接続を処理中です。");
        try
        {
            using var socket = new UdpClient(AddressFamily.InterNetwork);
            if (receiver.SearchInterface is { } local) socket.Client.Bind(new IPEndPoint(local, 0));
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
                (int Slot, TrustedDevice Peer)[] registered;
                lock (_settingsLock)
                {
                    registered = _settings.TrustedDevices.Select(peer => (Slot: _settings.SlotAssignments.GetValueOrDefault(peer.Id), Peer: peer))
                        .Where(item => item.Slot is >= 2 and <= 4).ToArray();
                    foreach (var id in _receiverHints.Where(h => !registered.Any(item => item.Peer.Id == h.Key &&
                        WireProtocol.SameFingerprint(item.Peer.Fingerprint, h.Value.Fingerprint))).Select(h => h.Key).ToArray())
                        _receiverHints.Remove(id);
                }
                try { await ReconnectKnownReceiversAsync(registered, ct).ConfigureAwait(false); }
                catch (SocketException) { Status("ネットワークの準備を待ち、登録済みPCを再検索します。"); }
                await Task.Delay(5000, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }
}
