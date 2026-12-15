using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;
using SaruKey.Core.Services;

namespace SaruKey.Core.Networking;

/// <summary>Authenticated LAN transport. All peers are subordinate to one controller.</summary>
public sealed partial class PeerTransport : IPeerTransport
{
    public const long MaximumFileBytes = 100_000_000;
    public const long MaximumClipboardBytes = 32L * 1024 * 1024;
    public const int MaximumTextCharacters = 4_194_304;
    private readonly string _dataDirectory;
    private readonly Action<AppSettings>? _saveSettings;
    private readonly X509Certificate2 _certificate;
    private readonly bool _ownsCertificate;
    private readonly ConcurrentDictionary<string, Connection> _connections = new();
    private readonly ConcurrentDictionary<int, Task> _tasks = new();
    private readonly ConcurrentDictionary<string, TaskCompletionSource<ClipboardOffer>> _proposals = new();
    private readonly ConcurrentDictionary<string, ClipboardOffer> _knownOffers = new();
    private readonly SemaphoreSlim _clipboardOrder = new(1, 1);
    private readonly SemaphoreSlim _pairingOrder = new(1, 1);
    private readonly object _settingsLock = new();
    private readonly object _peersLock = new();
    private CancellationTokenSource? _stop;
    private TcpListener? _controlListener;
    private TcpListener? _bulkListener;
    private UdpClient? _discovery;
    private AppSettings _settings = new();
    private DesktopInfo _desktop = new([new(0, 0, 1920, 1080)]);
    private ClipboardOffer? _activeOffer;
    private long _version;
    private int _taskNumber;
    private string? _pendingLocalTransfer;
    private bool _disposed;
    private ReceiverState? _receiverState;
    private readonly ConcurrentDictionary<string, TaskCompletionSource<RemoteCommandResult>> _commands = new();
    private volatile bool _authenticationFailed;

    public PeerTransport(string dataDirectory, Action<AppSettings>? saveSettings = null, X509Certificate2? certificate = null)
    {
        _dataDirectory = Path.GetFullPath(dataDirectory);
        _saveSettings = saveSettings;
        _ownsCertificate = certificate is null;
        _certificate = certificate ?? DeviceIdentity.LoadOrCreate(_dataDirectory);
        if (!_certificate.HasPrivateKey) throw new ArgumentException("The device certificate must include its private key.", nameof(certificate));
        LocalFingerprint = WireProtocol.Fingerprint(_certificate);
        Directory.CreateDirectory(Path.Combine(_dataDirectory, "received"));
    }

    public event Action<DeviceInfo>? PeerConnected;
    public event Action<string>? PeerDisconnected;
    public event Action<string, InputEvent>? InputReceived;
    public event Action<string, ClipboardContent>? ClipboardReceived;
    public event Action<TransferProgress>? TransferProgressChanged;
    public event Action<string>? StatusChanged;
    public event Action<string, string>? ReceiverDiagnostic;
    public event Action<string, ReceiverState>? PeerStateChanged;
    public Func<PairingRequest, Task<bool>>? ConfirmPairingAsync { get; set; }
    public string LocalFingerprint { get; }
    public IReadOnlyList<DeviceInfo> Peers => _connections.Values.Select(p => p.Info).OrderBy(p => p.Slot).ToArray();
    public IReadOnlyDictionary<string, ReceiverState> PeerStates => _connections.ToDictionary(p => p.Key, p => p.Value.State);
    public Func<long, CancellationToken, Task<RemoteCommandResult>>? SecureAttentionHandler { get; set; }

    public Task StartAsync(AppSettings settings, DesktopInfo desktop, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_stop is not null) throw new InvalidOperationException("Transport is already running.");
        if (settings.ControlPort is < 1024 or > 65535 || settings.BulkPort is < 1024 or > 65535 ||
            settings.DiscoveryPort is < 1024 or > 65535 || settings.ControlPort == settings.BulkPort)
            throw new ArgumentException("Use distinct control/bulk ports between 1024 and 65535.");
        _sharedKey = SharedConnectionKey.Normalize(settings.SharedKey);
        if (settings.Role == DeviceRole.Client && (settings.ClientSlot is < 2 or > 4 || string.IsNullOrWhiteSpace(settings.ControllerHost) && _sharedKey.Length == 0))
            throw new ArgumentException("slaveには共通キー、またはmasterのアドレスとPC番号2〜4が必要です。");
        WireProtocol.ValidateIdentity(new() { Type = "hello", Id = settings.DeviceId, Name = settings.DeviceName, Desktop = desktop });
        _settings = settings;
        _desktop = desktop;
        _receiverState ??= new(1, true, false, true, false, desktop, "通常デスクトップ");
        _authenticationFailed = false;
        _stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (settings.Role == DeviceRole.Controller)
        {
            try
            {
                _controlListener = CreateListener(settings.ControlPort);
                _bulkListener = CreateListener(settings.BulkPort);
                Track(AcceptLoopAsync(_controlListener, false, _stop.Token));
                Track(AcceptLoopAsync(_bulkListener, true, _stop.Token));
                StartDiscovery(_stop.Token);
                if (_sharedKey.Length != 0) Track(DiscoverKnownReceiversAsync(_stop.Token));
                Status("LAN内の接続を待っています。");
            }
            catch
            {
                _controlListener?.Stop(); _bulkListener?.Stop();
                _stop.Cancel(); _stop.Dispose(); _stop = null;
                throw;
            }
        }
        else
        {
            try
            {
                if (string.IsNullOrWhiteSpace(settings.ControllerHost)) StartReceiverDiscovery(_stop.Token);
                else ReportReceiverDiagnostic("manual", "手動接続モードです。masterからの検索・IP指定には応答しません。");
                Track(ReconnectLoopAsync(_stop.Token));
            }
            catch (Exception e)
            {
                _discovery?.Dispose(); _discovery = null;
                _stop.Cancel(); _stop.Dispose(); _stop = null;
                if (e is SocketException socketError)
                {
                    ReportReceiverDiagnostic("bind-error", $"検索の待受を開始できません。UDP {settings.DiscoveryPort} ({socketError.SocketErrorCode})。");
                    throw new IOException("slaveの検索用ポートを使用できません。このPCの別のSaruKeyやポート設定を確認して再開してください。", e);
                }
                throw;
            }
        }
        return Task.CompletedTask;
    }

    private static TcpListener CreateListener(int port)
    {
        var listener = new TcpListener(IPAddress.IPv6Any, port);
        listener.Server.DualMode = true;
        listener.Start(8);
        return listener;
    }

    public Task SendInputAsync(string peerId, InputEvent input, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_settings.Role != DeviceRole.Controller) throw new InvalidOperationException("Only the controller may send input.");
        if (!_connections.TryGetValue(peerId, out var peer)) throw new IOException("The selected computer is disconnected.");
        ValidateInput(input);
        var state = peer.State;
        if (!state.Ready || input.ReceiverEpoch != 0 && input.ReceiverEpoch != state.Epoch) return Task.CompletedTask;
        peer.Enqueue(new() { Type = "input", Epoch = state.Epoch, Input = input with { ReceiverEpoch = state.Epoch } });
        return Task.CompletedTask;
    }

    public async Task SendClipboardAsync(ClipboardContent content, string? targetPeerId = null,
        CancellationToken cancellationToken = default)
    {
        if (_stop is null || _stop.IsCancellationRequested) return;
        if (!_settings.ClipboardEnabled || !LocalClipboardAvailable) { Status("クリップボード・ファイル共有は無効です。"); return; }
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stop.Token);
        var ct = linked.Token;
        var payload = PreparePayload(content, targetPeerId);
        // The OS clipboard backend suppresses its own writes. Do not deduplicate here:
        // users must be able to retry failures and copy an edited file at the same path.
        if (_settings.Role == DeviceRole.Controller)
        {
            var granted = await GrantOfferAsync(payload.Offer, ct).ConfigureAwait(false);
            await ForwardPayloadAsync(granted, payload, null, ct).ConfigureAwait(false);
        }
        else
        {
            var controller = _connections.Values.SingleOrDefault() ?? throw new IOException("Controller is disconnected.");
            var completion = new TaskCompletionSource<ClipboardOffer>(TaskCreationOptions.RunContinuationsAsynchronously);
            _proposals[payload.Offer.TransferId] = completion;
            Volatile.Write(ref _pendingLocalTransfer, payload.Offer.TransferId);
            try
            {
                controller.Enqueue(new() { Type = "offer", Offer = payload.Offer });
                var granted = await completion.Task.WaitAsync(TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
                await SendPayloadAsync(controller, granted, payload, ct).ConfigureAwait(false);
            }
            finally
            {
                _proposals.TryRemove(payload.Offer.TransferId, out _);
                ClearPendingTransfer(payload.Offer.TransferId);
            }
        }
    }

    public async Task StopAsync()
    {
        var stop = _stop;
        if (stop is null) return;
        stop.Cancel();
        _controlListener?.Stop(); _bulkListener?.Stop(); _discovery?.Dispose();
        foreach (var peer in _connections.Values) peer.Abort();
        foreach (var proposal in _proposals.Values) proposal.TrySetCanceled();
        foreach (var command in _commands.Values) command.TrySetCanceled();
        foreach (var permit in _expectedReceivers.Values) permit.Connected.TrySetCanceled();
        try { await Task.WhenAll(_tasks.Values.ToArray()).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); }
        catch (Exception e) when (e is OperationCanceledException or TimeoutException or IOException or SocketException) { }
        _connections.Clear(); _proposals.Clear(); _knownOffers.Clear(); _commands.Clear();
        _expectedReceivers.Clear(); while (_invitations.Reader.TryRead(out _)) { }
        lock (_settingsLock) _receiverHints.Clear();
        _activeOffer = null; _version = 0; _pendingLocalTransfer = null;
        stop.Dispose(); _stop = null;
        Status("接続を終了しました。");
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        await StopAsync().ConfigureAwait(false);
        _disposed = true;
        if (_ownsCertificate) _certificate.Dispose();
    }

    private void Track(Task task)
    {
        int id = Interlocked.Increment(ref _taskNumber);
        _tasks[id] = task;
        _ = task.ContinueWith(completed =>
        {
            _tasks.TryRemove(id, out _);
            if (completed.IsFaulted && completed.Exception is not null)
                Status(completed.Exception.GetBaseException().Message);
        }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    private async Task AcceptLoopAsync(TcpListener listener, bool bulk, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var tcp = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                if (_tasks.Count > 32) { tcp.Dispose(); continue; }
                tcp.NoDelay = true;
                Track(HandleAcceptedAsync(tcp, bulk, ct));
            }
        }
        catch (Exception e) when (ct.IsCancellationRequested && e is OperationCanceledException or SocketException or ObjectDisposedException) { }
    }

    private async Task HandleAcceptedAsync(TcpClient tcp, bool bulk, CancellationToken ct)
    {
        Connection? connection = null;
        BulkChannel? ownedBulk = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            var authenticated = await AuthenticateAsync(tcp, true, bulk ? "bulk" : "control", null, timeout.Token).ConfigureAwait(false);
            var hello = authenticated.Hello;
            var stream = authenticated.Stream;
            if (bulk)
            {
                if (!_connections.TryGetValue(hello.Id!, out var candidate) ||
                    !WireProtocol.SameFingerprint(candidate.Fingerprint, authenticated.Fingerprint) ||
                    !SameSession(candidate.Session, hello.Session) || candidate.Token.IsCancellationRequested ||
                    !LocalClipboardAvailable || !ClipboardAvailable(candidate.State))
                    throw new AuthenticationException("Bulk channel has no matching authenticated control session.");
                var channel = new BulkChannel(tcp, stream);
                if (!candidate.TryAttachBulk(channel))
                    throw new AuthenticationException("The control session already has a bulk channel.");
                // This handler only owns the control session after successful attachment.
                // Rejected stale/duplicate attempts must not terminate an existing connection.
                connection = candidate;
                ownedBulk = channel;
                await WireProtocol.WriteAsync(stream, new() { Type = "ready", Session = connection.Session }, timeout.Token).ConfigureAwait(false);
                connection.SignalBulkReady(channel);
                await ReceiveBulkLoopAsync(connection, channel, connection.Token).ConfigureAwait(false);
                return;
            }

            int slot;
            lock (_peersLock)
            {
                if (_connections.ContainsKey(hello.Id!)) throw new IOException("This device is already connected.");
                slot = AssignSlot(hello.Id!);
                connection = new Connection(new(hello.Id!, hello.Name!, slot, hello.Desktop!), authenticated.Fingerprint,
                    Convert.ToHexString(RandomNumberGenerator.GetBytes(32)), tcp, stream, ct)
                    { SharingEnabled = hello.ClipboardEnabled, State = hello.State! };
                if (!_connections.TryAdd(hello.Id!, connection)) throw new IOException("Duplicate device connection.");
            }
            await WireProtocol.WriteAsync(stream, new() { Type = "ready", Slot = slot, Session = connection.Session }, timeout.Token).ConfigureAwait(false);
            SafeInvoke(PeerConnected, connection.Info);
            SafeInvoke(PeerStateChanged, connection.Info.Id, connection.State);
            if (_expectedReceivers.TryGetValue(connection.Info.Id, out var pending) &&
                WireProtocol.SameFingerprint(pending.Fingerprint, connection.Fingerprint)) pending.Connected.TrySetResult(true);
            Status($"接続しました: {connection.Info.Name}（PC {slot}）");
            await RunConnectionAsync(connection).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or SocketException or AuthenticationException or OperationCanceledException or InvalidDataException or TimeoutException)
        {
            if (!ct.IsCancellationRequested) Status($"接続を終了しました: {e.GetBaseException().Message}");
        }
        finally
        {
            if (!bulk && connection is not null) RemoveConnection(connection);
            if (bulk && connection is not null && ownedBulk is not null) connection.DetachBulk(ownedBulk);
            tcp.Dispose();
        }
    }

    private int AssignSlot(string id)
    {
        lock (_settingsLock)
        {
            int slot;
            if (_settings.SlotAssignments.TryGetValue(id, out int saved)) slot = saved;
            else if (_expectedReceivers.TryGetValue(id, out var selected)) slot = selected.Slot;
            else
            {
                // Old manual clients can still connect, but their proposed slot is not authoritative.
                slot = Enumerable.Range(2, 3).FirstOrDefault(number => !_settings.SlotAssignments.ContainsValue(number) &&
                    !_connections.Values.Any(peer => peer.Info.Slot == number));
                if (slot == 0) throw new IOException("masterに空いているPC番号がありません。");
            }
            if (slot is < 2 or > 4) throw new InvalidDataException("Client slot must be 2, 3, or 4.");
            if (_settings.SlotAssignments.Any(p => p.Key != id && p.Value == slot) ||
                _connections.Values.Any(p => p.Info.Id != id && p.Info.Slot == slot))
                throw new IOException($"PC {slot} は別の端末に割り当て済みです。別の番号を選ぶか、以前の登録を解除してください。");
            _settings.SlotAssignments[id] = slot;
            _saveSettings?.Invoke(_settings);
            return slot;
        }
    }

    private async Task ReconnectLoopAsync(CancellationToken ct)
    {
        int failures = 0;
        bool automatic = string.IsNullOrWhiteSpace(_settings.ControllerHost);
        while (!ct.IsCancellationRequested && (automatic || !_authenticationFailed))
        {
            Connection? connection = null;
            TcpClient? tcp = null;
            string stage = "masterからの接続依頼待ち";
            try
            {
                var endpoint = automatic
                    ? await _invitations.Reader.ReadAsync(ct).ConfigureAwait(false)
                    : new InvitedController(_settings.ControllerHost, _settings.ControlPort, _settings.BulkPort, "", "", _settings.ClientSlot);
                long remaining = endpoint.Expires - Environment.TickCount64;
                if (automatic && remaining <= 0)
                {
                    ReportReceiverDiagnostic("invite-expired", "期限切れの接続依頼を破棄しました。新しい検索と接続依頼を待っています。");
                    continue;
                }
                Status(automatic ? "masterからの接続要求を確認しています…" : $"{endpoint.Host} に接続しています…");
                tcp = new TcpClient { NoDelay = true };
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(automatic ? TimeSpan.FromMilliseconds(remaining) : TimeSpan.FromMinutes(2));
                stage = "masterへのTCP接続";
                ReportReceiverDiagnostic("tcp-start", $"masterへのTCP接続を開始します。{(automatic ? endpoint.Host + ":" : "ポート ")}{endpoint.ControlPort}。");
                using (var connect = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token))
                {
                    if (automatic) connect.CancelAfter(TimeSpan.FromSeconds(4));
                    await tcp.ConnectAsync(endpoint.Host, endpoint.ControlPort, connect.Token).ConfigureAwait(false);
                }
                stage = _settings.UseSignedTcp ? "平文TCPの端末認証" : "TLS・端末認証";
                ReportReceiverDiagnostic("auth-start", $"TCP接続が成立しました。{stage}を開始します。");
                var authenticated = await AuthenticateAsync(tcp, false, "control", null, timeout.Token, endpoint).ConfigureAwait(false);
                stage = "masterからのPC番号割り当て";
                var ready = await WireProtocol.ReadAsync(authenticated.Stream, timeout.Token).ConfigureAwait(false);
                if (ready.Type != "ready" || ready.Slot is < 2 or > 4 || ready.Session?.Length != 64)
                    throw new InvalidDataException("Controller rejected the connection or assigned an invalid slot.");
                var info = new DeviceInfo(authenticated.Hello.Id!, authenticated.Hello.Name!, 1, authenticated.Hello.Desktop!);
                connection = new Connection(info, authenticated.Fingerprint, ready.Session, tcp, authenticated.Stream, ct)
                    { SharingEnabled = authenticated.Hello.ClipboardEnabled, State = authenticated.Hello.State!, Endpoint = endpoint };
                _connections[info.Id] = connection;
                _settings.ClientSlot = ready.Slot;
                _saveSettings?.Invoke(_settings);
                failures = 0;
                SafeInvoke(PeerConnected, info);
                SafeInvoke(PeerStateChanged, info.Id, connection.State);
                Status($"{info.Name} にPC {ready.Slot} として接続しました。");
                ReportReceiverDiagnostic("connected", $"認証が完了し、PC {ready.Slot} として接続しました。" +
                    (_settings.UseSignedTcp ? "平文TCPで通信しています。" : ""));
                stage = "接続の維持";
                Track(OpenBulkClientAsync(connection, ct));
                await RunConnectionAsync(connection).ConfigureAwait(false);
            }
            catch (AuthenticationException e)
            {
                _authenticationFailed = !automatic;
                if (!ct.IsCancellationRequested)
                {
                    ReportReceiverDiagnostic("auth-error", e.GetBaseException() is Win32Exception { NativeErrorCode: unchecked((int)0x8009030E) }
                        ? "Windowsが受信側のTLS証明書を利用できませんでした (0x8009030E)。"
                        : $"{stage}に失敗しました。両PCの共通キーと端末登録を確認してください。");
                    Status($"認証を中止しました: {e.GetBaseException().Message} 接続を再開するには、設定を確認して再度接続してください。");
                }
            }
            catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or InvalidDataException or TimeoutException)
            {
                if (!ct.IsCancellationRequested)
                {
                    var reason = e.GetBaseException() switch
                    {
                        SocketException socketError => socketError.SocketErrorCode.ToString(),
                        OperationCanceledException or TimeoutException => "タイムアウト",
                        Exception error => error.GetType().Name
                    };
                    ReportReceiverDiagnostic("tcp-error", $"{stage}に失敗しました ({reason})。");
                    Status($"接続できません: {e.GetBaseException().Message}");
                }
            }
            finally
            {
                if (connection is not null) RemoveConnection(connection);
                else tcp?.Dispose();
            }
            if (!ct.IsCancellationRequested && !_authenticationFailed)
            {
                failures = automatic ? 1 : Math.Min(failures + 1, 5);
                try { await Task.Delay(TimeSpan.FromSeconds(failures), ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }
    }

    private async Task OpenBulkClientAsync(Connection connection, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && !connection.Token.IsCancellationRequested)
        {
          using var tcp = new TcpClient { NoDelay = true };
          BulkChannel? owned = null;
          try
          {
            while (!LocalClipboardAvailable || !ClipboardAvailable(connection.State))
                await Task.Delay(200, connection.Token).ConfigureAwait(false);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(connection.Token, ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            var endpoint = connection.Endpoint ?? throw new InvalidOperationException("Missing controller endpoint.");
            await tcp.ConnectAsync(endpoint.Host, endpoint.BulkPort, timeout.Token).ConfigureAwait(false);
            var authenticated = await AuthenticateAsync(tcp, false, "bulk", connection.Session, timeout.Token, endpoint).ConfigureAwait(false);
            if (authenticated.Hello.Id != connection.Info.Id || !WireProtocol.SameFingerprint(authenticated.Fingerprint, connection.Fingerprint))
                throw new AuthenticationException("Bulk channel identity differs from the controller.");
            var ready = await WireProtocol.ReadAsync(authenticated.Stream, timeout.Token).ConfigureAwait(false);
            if (ready.Type != "ready" || !SameSession(connection.Session, ready.Session))
                throw new AuthenticationException("Bulk channel session mismatch.");
            var channel = new BulkChannel(tcp, authenticated.Stream);
            if (!LocalClipboardAvailable || !ClipboardAvailable(connection.State)) continue;
            if (!connection.TryAttachBulk(channel)) throw new IOException("Bulk connection already attached.");
            owned = channel;
            connection.SignalBulkReady(channel);
            await ReceiveBulkLoopAsync(connection, channel, connection.Token).ConfigureAwait(false);
          }
          catch (AuthenticationException e)
          {
            _authenticationFailed = true;
            if (!ct.IsCancellationRequested) Status($"転送接続の認証を中止しました: {e.GetBaseException().Message}");
            connection.Abort();
          }
          catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or InvalidDataException or TimeoutException or ObjectDisposedException)
          {
            if (!ct.IsCancellationRequested && !connection.Token.IsCancellationRequested) Status($"転送接続を終了しました: {e.GetBaseException().Message}");
          }
          finally { if (owned is not null) connection.DetachBulk(owned); }
          try { await Task.Delay(250, connection.Token).ConfigureAwait(false); }
          catch (OperationCanceledException) { break; }
        }
    }

    private sealed record AuthenticatedPeer(Stream Stream, WireMessage Hello, string Fingerprint);

    private async Task<AuthenticatedPeer> AuthenticateAsync(TcpClient tcp, bool server, string channel,
        string? session, CancellationToken ct, InvitedController? endpoint = null)
    {
        var (stream, fingerprint) = _settings.UseSignedTcp
            ? await OpenSignedTcpAsync(tcp, server, channel, ct).ConfigureAwait(false)
            : await OpenTlsAsync(tcp, server, ct).ConfigureAwait(false);
        try
        {
            var hello = await AuthenticatePeerAsync(stream, fingerprint, server, channel, session, ct, endpoint).ConfigureAwait(false);
            return new(stream, hello, fingerprint);
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    private async Task<(Stream Stream, string Fingerprint)> OpenSignedTcpAsync(
        TcpClient tcp, bool server, string channel, CancellationToken ct)
    {
        var (stream, fingerprint) = await SignedTcpStream.AuthenticateAsync(tcp.GetStream(), _certificate, server, channel, ct).ConfigureAwait(false);
        return (stream, fingerprint);
    }

    private async Task<(Stream Stream, string Fingerprint)> OpenTlsAsync(TcpClient tcp, bool server, CancellationToken ct)
    {
        string? fingerprint = null;
        var stream = new SslStream(tcp.GetStream(), false, (_, certificate, _, _) =>
        {
            if (certificate is null) return false;
            using var remote = new X509Certificate2(certificate);
            fingerprint = WireProtocol.Fingerprint(remote);
            // Chain trust is replaced by explicit, bilateral certificate pinning below.
            // No application data or input is accepted until that check has completed.
            return remote.NotAfter.ToUniversalTime() > DateTime.UtcNow && remote.NotBefore.ToUniversalTime() <= DateTime.UtcNow;
        });
        try
        {
            if (server)
                await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = _certificate, ClientCertificateRequired = true,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    AllowRenegotiation = false
                }, ct).ConfigureAwait(false);
            else
                await stream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = "SaruKey", ClientCertificates = new X509CertificateCollection { _certificate },
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    AllowRenegotiation = false
                }, ct).ConfigureAwait(false);
            if (fingerprint is null) throw new AuthenticationException("Peer did not provide a certificate.");
            return (stream, fingerprint);
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    private async Task<WireMessage> AuthenticatePeerAsync(Stream stream, string fingerprint, bool server,
        string channel, string? session, CancellationToken ct, InvitedController? endpoint)
    {
        var localHello = new WireMessage
        {
            Type = "hello", Id = _settings.DeviceId, Name = _settings.DeviceName, Channel = channel,
            Slot = _settings.Role == DeviceRole.Controller ? 1 : endpoint?.Slot ?? _settings.ClientSlot,
            Session = session, Desktop = _desktop, ClipboardEnabled = _settings.ClipboardEnabled, State = _receiverState,
            KeyNonce = _sharedKey.Length == 0 ? null : Convert.ToHexString(RandomNumberGenerator.GetBytes(32))
        };
        await WireProtocol.WriteAsync(stream, localHello, ct).ConfigureAwait(false);
        var hello = await WireProtocol.ReadAsync(stream, ct).ConfigureAwait(false);
        WireProtocol.ValidateIdentity(hello);
        if (hello.State is null) throw new InvalidDataException("Protocol v2 receiver state is required. Update both computers.");
        if (hello.Channel != channel || hello.Id == _settings.DeviceId ||
            (server && hello.Slot is < 2 or > 4) || (!server && hello.Slot != 1))
            throw new AuthenticationException("Invalid peer role or connection channel.");
        if (endpoint is { Id.Length: > 0 } && (hello.Id != endpoint.Id || !WireProtocol.SameFingerprint(fingerprint, endpoint.Fingerprint)))
            throw new AuthenticationException("検索で選択したmasterとTLS接続の識別情報が一致しません。");

        bool sharedKeyVerified = false;
        if (_sharedKey.Length != 0 || hello.KeyNonce is not null)
        {
            if (_sharedKey.Length == 0 || !DiscoveryService.Hex(hello.KeyNonce, 64))
                throw new AuthenticationException("両PCに同じ共通キーを設定してください。");
            string Proof(WireMessage first, string firstFingerprint, WireMessage second, string secondFingerprint) =>
                SharedConnectionKey.Mac(_sharedKey, "SaruKey TLS shared key proof v2", channel,
                    first.Id!, firstFingerprint, first.KeyNonce!, first.Slot.ToString(System.Globalization.CultureInfo.InvariantCulture), first.Session ?? "",
                    second.Id!, secondFingerprint, second.KeyNonce!, second.Slot.ToString(System.Globalization.CultureInfo.InvariantCulture), second.Session ?? "");
            await WireProtocol.WriteAsync(stream, new() { Type = "key-proof", KeyProof = Proof(localHello, LocalFingerprint, hello, fingerprint) }, ct).ConfigureAwait(false);
            var proof = await WireProtocol.ReadAsync(stream, ct).ConfigureAwait(false);
            if (proof.Type != "key-proof" || !SharedConnectionKey.Matches(Proof(hello, fingerprint, localHello, LocalFingerprint), proof.KeyProof))
                throw new AuthenticationException("共通キーが一致しません。");
            sharedKeyVerified = true;
        }

        bool accepted = false;
        bool newTrust = false;
        ExpectedReceiver? enrollmentPermit = null;
        TrustedDevice? known;
        lock (_settingsLock) known = _settings.TrustedDevices.FirstOrDefault(p => p.Id == hello.Id);
        bool pairingLockHeld = known is null;
        if (pairingLockHeld) await _pairingOrder.WaitAsync(ct).ConfigureAwait(false);
        using var decisionCancellation = CancellationTokenSource.CreateLinkedTokenSource(ct);
        try
        {
            lock (_settingsLock) known = _settings.TrustedDevices.FirstOrDefault(p => p.Id == hello.Id);
            Task<WireMessage> remoteDecision = WireProtocol.ReadAsync(stream, decisionCancellation.Token);
            if (known is not null)
            {
                if (!WireProtocol.SameFingerprint(known.Fingerprint, fingerprint))
                    throw new AuthenticationException($"{hello.Name} の証明書が変更されています。再登録する場合は以前の登録を明示的に解除してください。");
                accepted = true;
            }
            else if (channel == "control" && sharedKeyVerified && server)
            {
                accepted = _expectedReceivers.TryGetValue(hello.Id!, out var expected) &&
                    expected.AllowEnrollment && expected.Expires >= Environment.TickCount64 && expected.Slot == hello.Slot &&
                    WireProtocol.SameFingerprint(expected.Fingerprint, fingerprint);
                if (accepted) enrollmentPermit = expected;
                newTrust = accepted;
            }
            else if (channel == "control" && ConfirmPairingAsync is not null)
            {
                Task<bool> localDecision = ConfirmPairingAsync(new(hello.Id!, hello.Name!, fingerprint, decisionCancellation.Token, sharedKeyVerified))
                    .WaitAsync(decisionCancellation.Token);
                if (await Task.WhenAny(localDecision, remoteDecision).ConfigureAwait(false) == remoteDecision)
                {
                    var earlyAnswer = await remoteDecision.ConfigureAwait(false);
                    if (earlyAnswer.Type != "auth" || !earlyAnswer.Accepted)
                    {
                        decisionCancellation.Cancel();
                        throw new AuthenticationException("slaveでペアリングが承認されませんでした。");
                    }
                }
                try { accepted = await localDecision.ConfigureAwait(false); }
                catch (OperationCanceledException) when (!(_stop?.IsCancellationRequested ?? true))
                { throw new AuthenticationException("接続承認がタイムアウトしました。"); }
                newTrust = accepted;
            }
            await WireProtocol.WriteAsync(stream, new() { Type = "auth", Accepted = accepted }, ct).ConfigureAwait(false);
            if (!accepted)
            {
                decisionCancellation.Cancel();
                throw new AuthenticationException("このPCでペアリングが承認されませんでした。");
            }
            var answer = await remoteDecision.ConfigureAwait(false);
            if (answer.Type != "auth" || !answer.Accepted)
                throw new AuthenticationException("両方のPCで接続の承認が必要です。");
            if (newTrust)
            {
                if (sharedKeyVerified && server && (enrollmentPermit is null || enrollmentPermit.Expires < Environment.TickCount64 ||
                    !_expectedReceivers.TryGetValue(hello.Id!, out var currentPermit) || !ReferenceEquals(currentPermit, enrollmentPermit)))
                    throw new AuthenticationException("接続要求が取り消されたか期限切れになりました。");
                // Enrollment may close while the other endpoint is deciding. Recheck
                // the service's administrative/desktop gate before persisting a pin.
                if (sharedKeyVerified && !server && (ConfirmPairingAsync is null ||
                    !await ConfirmPairingAsync(new(hello.Id!, hello.Name!, fingerprint, ct, true)).ConfigureAwait(false)))
                    throw new AuthenticationException("slaveの登録受付が終了しました。通常デスクトップで受付を開き直してください。");
                ct.ThrowIfCancellationRequested();
                lock (_settingsLock)
                {
                    _settings.TrustedDevices.Add(new(hello.Id!, hello.Name!, fingerprint));
                    _saveSettings?.Invoke(_settings);
                }
            }
        }
        finally
        {
            decisionCancellation.Cancel();
            if (pairingLockHeld) _pairingOrder.Release();
        }
        return hello;
    }

    private async Task RunConnectionAsync(Connection connection)
    {
        Task writer = WriteControlLoopAsync(connection);
        Task reader = ReadControlLoopAsync(connection);
        Task heartbeat = HeartbeatLoopAsync(connection);
        try
        {
            var first = await Task.WhenAny(writer, reader, heartbeat).ConfigureAwait(false);
            await first.ConfigureAwait(false);
        }
        finally
        {
            connection.Abort();
            try { await Task.WhenAll(writer, reader, heartbeat).ConfigureAwait(false); }
            catch (Exception e) when (e is OperationCanceledException or IOException or SocketException or ObjectDisposedException or InvalidDataException) { }
        }
    }

    private static async Task WriteControlLoopAsync(Connection connection)
    {
        await foreach (var message in connection.Output.Reader.ReadAllAsync(connection.Token).ConfigureAwait(false))
        {
            if ((message.Type is "input" or "sas") && (!connection.State.Ready || message.Epoch != connection.State.Epoch)) continue;
            await WireProtocol.WriteAsync(connection.Stream, message, connection.Token).ConfigureAwait(false);
        }
    }

    private async Task ReadControlLoopAsync(Connection connection)
    {
        while (!connection.Token.IsCancellationRequested)
        {
            var message = await WireProtocol.ReadAsync(connection.Stream, connection.Token).ConfigureAwait(false);
            connection.LastReceived = Stopwatch.GetTimestamp();
            switch (message.Type)
            {
                case "ping": break;
                case "state":
                    if (message.State is null) throw new InvalidDataException("Missing receiver state.");
                    WireProtocol.ValidateState(message.State);
                    if (message.State.Epoch < connection.State.Epoch ||
                        message.State.Epoch == connection.State.Epoch &&
                        !StatesEquivalent(connection.State with { Message = message.State.Message }, message.State))
                        throw new InvalidDataException("Receiver state changed without a new epoch.");
                    bool epochChanged = connection.State.Epoch != message.State.Epoch;
                    connection.State = message.State;
                    connection.Info = connection.Info with { Desktop = message.State.Desktop };
                    if (epochChanged || !ClipboardAvailable(message.State)) connection.CloseBulk();
                    if (epochChanged) await InvalidatePeerClipboardAsync(connection, connection.Token).ConfigureAwait(false);
                    SafeInvoke(PeerStateChanged, connection.Info.Id, message.State);
                    break;
                case "sas":
                    if (_settings.Role != DeviceRole.Client || message.Id is null || !Guid.TryParseExact(message.Id, "N", out _))
                        throw new InvalidDataException("Secure attention is only accepted from the authenticated controller.");
                    Track(HandleSecureAttentionAsync(connection, message));
                    break;
                case "sas-result":
                    if (_settings.Role != DeviceRole.Controller || message.Id is null || message.Result is null)
                        throw new InvalidDataException("Invalid secure attention result.");
                    if (_commands.TryGetValue(connection.Info.Id + ":" + message.Id, out var result)) result.TrySetResult(message.Result);
                    break;
                case "input":
                    if (_settings.Role != DeviceRole.Client || message.Input is null)
                        throw new InvalidDataException("Input can only originate from the controller.");
                    ValidateInput(message.Input);
                    var localState = Volatile.Read(ref _receiverState)!;
                    if (localState.Ready && message.Epoch == localState.Epoch && message.Input.ReceiverEpoch == localState.Epoch)
                        SafeInvoke(InputReceived, connection.Info.Id, message.Input);
                    break;
                case "offer":
                    if (_settings.Role != DeviceRole.Controller || message.Offer is null || message.Offer.OriginId != connection.Info.Id)
                        throw new InvalidDataException("Invalid clipboard proposal.");
                    if (!_settings.ClipboardEnabled || !LocalClipboardAvailable || !ClipboardAvailable(connection.State) || message.Offer.OriginEpoch != connection.State.Epoch)
                    {
                        connection.Enqueue(new() { Type = "offer-rejected", Id = message.Offer.TransferId, Error = "masterPCのクリップボード・ファイル共有は無効です。" });
                        break;
                    }
                    await GrantOfferAsync(message.Offer, connection.Token).ConfigureAwait(false);
                    break;
                case "offer-rejected":
                    if (_settings.Role != DeviceRole.Client || message.Id is null) throw new InvalidDataException("Invalid offer rejection.");
                    if (_proposals.TryGetValue(message.Id, out var rejected)) rejected.TrySetException(new IOException(message.Error ?? "転送が拒否されました。"));
                    ClearPendingTransfer(message.Id);
                    break;
                case "cancel":
                    if (_settings.Role != DeviceRole.Client || message.Id is null) throw new InvalidDataException("Invalid clipboard cancellation.");
                    await _clipboardOrder.WaitAsync(connection.Token).ConfigureAwait(false);
                    try
                    {
                        if (_activeOffer?.TransferId == message.Id) { _activeOffer = null; connection.CloseBulk(); }
                    }
                    finally { _clipboardOrder.Release(); }
                    break;
                case "grant":
                    if (_settings.Role != DeviceRole.Client || message.Offer is null)
                        throw new InvalidDataException("Invalid clipboard grant.");
                    ValidateOffer(message.Offer);
                    await _clipboardOrder.WaitAsync(connection.Token).ConfigureAwait(false);
                    try
                    {
                        if (message.Offer.Version <= _version) throw new InvalidDataException("Out-of-order clipboard update.");
                        _version = message.Offer.Version;
                        _activeOffer = message.Offer;
                        RememberOffer(message.Offer);
                        if (message.Offer.OriginId == _settings.DeviceId)
                        {
                            ClearPendingTransfer(message.Offer.TransferId);
                            if (_proposals.TryGetValue(message.Offer.TransferId, out var pending)) pending.TrySetResult(message.Offer);
                        }
                    }
                    finally { _clipboardOrder.Release(); }
                    break;
                default: throw new InvalidDataException("Unknown control message.");
            }
        }
    }

    private static void ValidateInput(InputEvent input)
    {
        if (!Enum.IsDefined(input.Kind) || !double.IsFinite(input.X) || !double.IsFinite(input.Y) ||
            !double.IsFinite(input.DeltaX) || !double.IsFinite(input.DeltaY) ||
            Math.Abs(input.X) > 1_000_000 || Math.Abs(input.Y) > 1_000_000 ||
            input.Code is < 0 or > 65535 || Math.Abs((long)input.Wheel) > 1_000_000)
            throw new InvalidDataException("Invalid input event.");
    }

    private static async Task HeartbeatLoopAsync(Connection connection)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(500));
        while (await timer.WaitForNextTickAsync(connection.Token).ConfigureAwait(false))
        {
            if (Stopwatch.GetElapsedTime(Volatile.Read(ref connection.LastReceived)) > TimeSpan.FromSeconds(2))
                throw new IOException("Peer heartbeat expired; remote input has been released.");
            connection.Enqueue(new() { Type = "ping" });
        }
    }

    private void RemoveConnection(Connection connection)
    {
        connection.Abort();
        if (((ICollection<KeyValuePair<string, Connection>>)_connections).Remove(new(connection.Info.Id, connection)))
        {
            if (_settings.Role == DeviceRole.Client)
            {
                _version = 0; _activeOffer = null; _knownOffers.Clear();
                foreach (var proposal in _proposals.Values) proposal.TrySetException(new IOException("Controller disconnected."));
            }
            SafeInvoke(PeerDisconnected, connection.Info.Id);
            Status($"切断されました: {connection.Info.Name}");
        }
    }

    private static bool SameSession(string expected, string? actual)
    {
        if (actual is null || actual.Length != expected.Length) return false;
        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(expected), Encoding.ASCII.GetBytes(actual));
    }

    private void ClearPendingTransfer(string transferId)
    {
        string? pending = Volatile.Read(ref _pendingLocalTransfer);
        if (string.Equals(pending, transferId, StringComparison.Ordinal))
            Interlocked.CompareExchange(ref _pendingLocalTransfer, null, pending);
    }

    private void Status(string message) => SafeInvoke(StatusChanged, message);
    private void ReportReceiverDiagnostic(string category, string message) => SafeInvoke(ReceiverDiagnostic, category, message);
    private static void SafeInvoke<T>(Action<T>? callback, T argument)
    {
        if (callback is null) return;
        foreach (Action<T> handler in callback.GetInvocationList()) { try { handler(argument); } catch { /* UI failures must not own transport lifetime. */ } }
    }
    private static void SafeInvoke<T, U>(Action<T, U>? callback, T first, U second)
    {
        if (callback is null) return;
        foreach (Action<T, U> handler in callback.GetInvocationList()) { try { handler(first, second); } catch { } }
    }

    private sealed class Connection
    {
        private readonly CancellationTokenSource _abort;
        private int _aborted;
        internal Connection(DeviceInfo info, string fingerprint, string session, TcpClient tcp, Stream stream, CancellationToken ct)
        { Info = info; Fingerprint = fingerprint; Session = session; Tcp = tcp; Stream = stream; _abort = CancellationTokenSource.CreateLinkedTokenSource(ct); }
        internal DeviceInfo Info { get; set; }
        internal ReceiverState State = ReceiverState.Unavailable();
        internal string Fingerprint { get; }
        internal string Session { get; }
        internal TcpClient Tcp { get; }
        internal Stream Stream { get; }
        internal CancellationToken Token => _abort.Token;
        internal long LastReceived = Stopwatch.GetTimestamp();
        internal BulkChannel? Bulk;
        private readonly object _bulkLock = new();
        internal bool SharingEnabled { get; init; }
        internal InvitedController? Endpoint { get; init; }
        internal bool TryAttachBulk(BulkChannel channel)
        {
            lock (_bulkLock)
            {
                if (Token.IsCancellationRequested || Bulk is not null) return false;
                Bulk = channel;
                return true;
            }
        }
        internal void SignalBulkReady(BulkChannel channel)
        {
            lock (_bulkLock) if (ReferenceEquals(Bulk, channel)) BulkReady.TrySetResult(channel);
        }
        internal TaskCompletionSource<BulkChannel> BulkReady = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal void DetachBulk(BulkChannel channel)
        {
            lock (_bulkLock)
                if (ReferenceEquals(Bulk, channel))
                {
                    Bulk = null;
                    BulkReady = new(TaskCreationOptions.RunContinuationsAsynchronously);
                }
            channel.Tcp.Dispose();
        }
        internal void CloseBulk()
        {
            var channel = Volatile.Read(ref Bulk);
            if (channel is not null) DetachBulk(channel);
        }
        internal Channel<WireMessage> Output { get; } = System.Threading.Channels.Channel.CreateBounded<WireMessage>(new BoundedChannelOptions(2048)
        { SingleReader = true, SingleWriter = false, FullMode = BoundedChannelFullMode.Wait });
        internal void Enqueue(WireMessage message)
        {
            if (Token.IsCancellationRequested || !Output.Writer.TryWrite(message))
            { Abort(); throw new IOException("Input queue overflow or disconnected peer; input session stopped safely."); }
        }
        internal void Abort()
        {
            if (Interlocked.Exchange(ref _aborted, 1) != 0) return;
            _abort.Cancel(); Output.Writer.TryComplete(); BulkReady.TrySetCanceled();
            Tcp.Dispose(); Bulk?.Tcp.Dispose();
        }
    }

    private sealed class BulkChannel(TcpClient tcp, Stream stream)
    {
        internal TcpClient Tcp { get; } = tcp;
        internal Stream Stream { get; } = stream;
        internal SemaphoreSlim WriteLock { get; } = new(1, 1);
    }
}
