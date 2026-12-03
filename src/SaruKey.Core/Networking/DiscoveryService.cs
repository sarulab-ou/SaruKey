using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace SaruKey.Core.Networking;

public sealed record DiscoveredController(string Name, string Host, int Port, string DeviceId);

/// <summary>Best-effort LAN discovery. Results are untrusted hints, never pairing authorization.</summary>
public static partial class DiscoveryService
{
    internal sealed record DiscoveryPacket(string Type, string Nonce, string? Name = null, string? Id = null, int Port = 0);

    public static async Task<IReadOnlyList<DiscoveredController>> DiscoverAsync(int port = 47123, CancellationToken cancellationToken = default)
    {
        if (port is < 1024 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        using var socket = new UdpClient(AddressFamily.InterNetwork) { EnableBroadcast = true };
        socket.Client.Bind(new IPEndPoint(IPAddress.Any, 0));
        string nonce = Guid.NewGuid().ToString("N");
        byte[] query = JsonSerializer.SerializeToUtf8Bytes(new DiscoveryPacket("sarukey-discover-1", nonce));
        await socket.SendAsync(query, new IPEndPoint(IPAddress.Broadcast, port), cancellationToken).ConfigureAwait(false);
        await socket.SendAsync(query, new IPEndPoint(IPAddress.Loopback, port), cancellationToken).ConfigureAwait(false);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(2));
        var result = new Dictionary<string, DiscoveredController>();
        try
        {
            while (!timeout.IsCancellationRequested)
            {
                var packet = await socket.ReceiveAsync(timeout.Token).ConfigureAwait(false);
                if (packet.Buffer.Length > 2048) continue;
                DiscoveryPacket? response;
                try { response = JsonSerializer.Deserialize<DiscoveryPacket>(packet.Buffer); }
                catch (JsonException) { continue; }
                if (response is not null && response.Type == "sarukey-controller-1" && response.Nonce == nonce &&
                    Guid.TryParseExact(response.Id, "N", out _) && !string.IsNullOrWhiteSpace(response.Name) &&
                    response.Name.Length <= 128 && !response.Name.Any(char.IsControl) && response.Port is >= 1024 and <= 65535)
                    result[response.Id!] = new(response.Name, packet.RemoteEndPoint.Address.ToString(), response.Port, response.Id!);
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
        return result.Values.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToArray();
    }
}

public sealed partial class PeerTransport
{
    private void StartDiscovery(CancellationToken ct)
    {
        try
        {
            _discovery = new UdpClient(new IPEndPoint(IPAddress.Any, _settings.DiscoveryPort));
            Track(RespondToDiscoveryAsync(_discovery, ct));
        }
        catch (SocketException) { Status("masterの検索応答を開始できません。masterからslaveを検索する機能は引き続き利用できます。"); }
    }

    private async Task RespondToDiscoveryAsync(UdpClient socket, CancellationToken ct)
    {
        long lastResponse = 0;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var received = await socket.ReceiveAsync(ct).ConfigureAwait(false);
                if (received.Buffer.Length > 512 || Environment.TickCount64 - lastResponse < 100) continue;
                DiscoveryService.DiscoveryPacket? query;
                try { query = JsonSerializer.Deserialize<DiscoveryService.DiscoveryPacket>(received.Buffer); }
                catch (JsonException) { continue; }
                if (query is null || query.Type != "sarukey-discover-1" || !Guid.TryParseExact(query.Nonce, "N", out _)) continue;
                byte[] reply = JsonSerializer.SerializeToUtf8Bytes(new DiscoveryService.DiscoveryPacket(
                    "sarukey-controller-1", query.Nonce, _settings.DeviceName, _settings.DeviceId, _settings.ControlPort));
                await socket.SendAsync(reply, received.RemoteEndPoint, ct).ConfigureAwait(false);
                lastResponse = Environment.TickCount64;
            }
        }
        catch (Exception e) when (ct.IsCancellationRequested && e is OperationCanceledException or SocketException or ObjectDisposedException) { }
    }
}
