using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using SaruKey.Core;
using SaruKey.Core.Networking;
using SaruKey.Core.Services;
using SaruKey.Windows.Services;

namespace SaruKey.Receiver;

/// <summary>Unprivileged service coordinator. The broker owns all desktop handles and input injection.</summary>
public sealed partial class ReceiverHost : IAsyncDisposable
{
    private readonly string _directory;
    private readonly ReceiverSettingsStore _store;
    private readonly Func<Action<AppSettings>, IPeerTransport> _createTransport;
    private readonly Func<BrokerRequest, CancellationToken, Task<BrokerResponse>> _broker;
    private readonly SemaphoreSlim _operations = new(1, 1), _stateGate = new(1, 1), _brokerGate = new(1, 1);
    private readonly ConcurrentDictionary<string, PairingWait> _pairings = new();
    private readonly Channel<QueuedInput> _inputs = Channel.CreateBounded<QueuedInput>(new BoundedChannelOptions(2048)
        { SingleReader = false, FullMode = BoundedChannelFullMode.Wait });
    private readonly CancellationTokenSource _stop = new();
    private readonly ReceiverDiagnosticLog _diagnostics = new();
    private readonly string _fingerprint;
    private readonly Func<long> _monotonicMilliseconds;
    private long _sharedKeyPairingUntil;
    private AppSettings _settings;
    private AppSettings _settingsSnapshot;
    private IPeerTransport? _transport;
    private ReceiverState _state = ReceiverState.Unavailable();
    private ReceiverState _brokerState = ReceiverState.Unavailable();
    private RoutingState _route = new(ReceiverState.Unavailable(), 0);
    private bool _paused, _connected;
    // A fast service restart must not reuse a public epoch while the UI still has
    // an old clipboard version or controller queue from the previous lifetime.
    private long _epoch = (System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(RandomNumberGenerator.GetBytes(8)) & 0x3FFF_FFFF_FFFF_FFFF) + 1;
    private long _bridgeSeen, _brokerGeneration, _connectionGeneration, _leaseEpoch;
    private string _message = "受信サービスの設定を待っています。";
    private Task? _pollTask, _inputTask;
    private bool _disposed;

    public ReceiverHost(string directory, X509Certificate2 certificate)
        : this(directory, Convert.ToHexString(SHA256.HashData(certificate.RawData)),
            save => new PeerTransport(directory, save, certificate), new BrokerInputClient().RequestAsync) { }

    // Dependency injection permits fixture tests without installing services or touching desktops.
    public ReceiverHost(string directory, string fingerprint, Func<Action<AppSettings>, IPeerTransport> createTransport,
        Func<BrokerRequest, CancellationToken, Task<BrokerResponse>> broker, Func<long>? monotonicMilliseconds = null)
    {
        _directory = Path.GetFullPath(directory);
        _store = new(_directory);
        _settings = _store.Load();
        _settings.Role = DeviceRole.Client;
        _settingsSnapshot = ReceiverSettingsStore.Clone(_settings);
        _fingerprint = fingerprint;
        _createTransport = createTransport;
        _broker = broker;
        _monotonicMilliseconds = monotonicMilliseconds ?? (() => Environment.TickCount64);
    }

    public ReceiverStatus GetStatus(bool includeSharedKey = false)
    {
        var settings = ReceiverSettingsStore.Clone(Volatile.Read(ref _settingsSnapshot));
        bool keyConfigured = !string.IsNullOrEmpty(settings.SharedKey);
        if (!includeSharedKey) settings.SharedKey = "";
        return new(_store.Configured, _transport is not null, _paused, _fingerprint,
            Volatile.Read(ref _state), settings, _pairings.Values.Select(p => p.Request).ToArray(), _message,
            keyConfigured, NormalPairingDesktop && keyConfigured
                ? (int)Math.Clamp((Interlocked.Read(ref _sharedKeyPairingUntil) - _monotonicMilliseconds() + 999) / 1000, 0, 300) : 0,
            _diagnostics.Snapshot());
    }

    private bool NormalPairingDesktop => _store.Configured && !Volatile.Read(ref _paused) &&
        Volatile.Read(ref _brokerState) is { Ready: true, SecureDesktop: false };

    private void ClosePairingWindow() => Interlocked.Exchange(ref _sharedKeyPairingUntil, 0);

    private void SaveSettings(AppSettings settings)
    {
        // The transport invokes this callback while holding its settings lock. Query
        // uses an independently published snapshot, never its mutable trust list.
        _store.Save(settings);
        Volatile.Write(ref _settingsSnapshot, ReceiverSettingsStore.Clone(settings));
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        await RefreshBrokerAsync(ct).ConfigureAwait(false);
        if (_store.Configured)
        {
            try { await RestartTransportAsync(ct).ConfigureAwait(false); }
            catch (Exception e) when (e is ArgumentException or IOException or InvalidOperationException)
            {
                // Keep the administration pipe available when a port or saved setting
                // needs repair; a failed network start must not take down the service.
                _message = e.Message;
            }
        }
        _pollTask ??= PollBrokerAsync(_stop.Token);
        _inputTask ??= PumpInputsAsync(_stop.Token);
    }

    public async Task RunAsync(CancellationToken ct)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _stop.Token);
        using var stopRegistration = ct.Register(_stop.Cancel);
        var token = linked.Token;
        await InitializeAsync(token).ConfigureAwait(false);
        Task[] workers = [_pollTask!, _inputTask!,
            LocalPipeServer.RunAsync<ReceiverRequest, ReceiverResponse>(ServicePaths.ReceiverPipe,
                PipeAccessPolicy.ElevatedAdministrator | PipeAccessPolicy.ActiveConsoleUser | PipeAccessPolicy.System,
                HandleRequestAsync, token, 256 * 1024),
            LocalPipeServer.RunAsync<ReceiverClipboardRequest, ReceiverClipboardResponse>(ServicePaths.ClipboardPipe,
                PipeAccessPolicy.ActiveConsoleUser, HandleClipboardAsync, token)];
        try
        {
            await (await Task.WhenAny(workers).ConfigureAwait(false)).ConfigureAwait(false);
        }
        finally
        {
            _stop.Cancel(); linked.Cancel();
            await StopTransportAsync().ConfigureAwait(false);
            try { await Task.WhenAll(workers).ConfigureAwait(false); } catch (OperationCanceledException) { }
        }
    }

    public async Task<ReceiverResponse> HandleRequestAsync(PipeCaller caller, ReceiverRequest request, CancellationToken ct)
    {
        if (!caller.IsActiveConsoleUser && !caller.IsElevatedAdministrator && !caller.IsSystem)
            return new(false, "このセッションからは操作できません。");
        if (request.Operation == ReceiverOperation.Query) return new(true, _message,
            GetStatus(caller.IsElevatedAdministrator && !caller.IsSystem));
        if (request.Operation is not (ReceiverOperation.Pause or ReceiverOperation.Resume) && !caller.IsElevatedAdministrator && !caller.IsSystem)
            return new(false, "設定や信頼の変更には管理者権限が必要です。", GetStatus());
        await _operations.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            switch (request.Operation)
            {
                case ReceiverOperation.Configure:
                    var updated = ReceiverSettingsStore.ApplyConfiguration(_settings, request.Settings ?? throw new ArgumentException("設定がありません。"));
                    await RefreshBrokerAsync(ct).ConfigureAwait(false);
                    bool allowRegistration = caller.IsElevatedAdministrator && !caller.IsSystem &&
                        _brokerState is { Ready: true, SecureDesktop: false } && updated.SharedKey.Length > 0;
                    ClosePairingWindow();
                    await StopTransportAsync().ConfigureAwait(false);
                    _settings = updated; SaveSettings(updated); _store.SetEnabled(true); _paused = false;
                    if (allowRegistration) Interlocked.Exchange(ref _sharedKeyPairingUntil, _monotonicMilliseconds() + 300_000);
                    await RefreshStateAsync(ct).ConfigureAwait(false);
                    await RestartTransportAsync(ct).ConfigureAwait(false);
                    if (allowRegistration) _diagnostics.Add("新しいmasterの登録待ちを開始しました（5分間）。");
                    break;
                case ReceiverOperation.AllowSharedKeyPairing:
                    await RefreshBrokerAsync(ct).ConfigureAwait(false);
                    if (!caller.IsElevatedAdministrator || caller.IsSystem || !NormalPairingDesktop || string.IsNullOrEmpty(_settings.SharedKey))
                        return new(false, "登録済みの共通キーを使い、通常デスクトップの管理者設定から登録待ちを開始してください。", GetStatus());
                    Interlocked.Exchange(ref _sharedKeyPairingUntil, _monotonicMilliseconds() + 300_000);
                    _message = "同じ共通キーのmasterを5分間登録できます。";
                    _diagnostics.Add(_message);
                    break;
                case ReceiverOperation.Disable:
                    ClosePairingWindow();
                    _store.SetEnabled(false); _paused = false;
                    await StopTransportAsync().ConfigureAwait(false);
                    await RefreshStateAsync(ct).ConfigureAwait(false);
                    _message = "受信サービスを無効にしました。masterとして利用できます。";
                    _diagnostics.Add(_message);
                    break;
                case ReceiverOperation.Pause:
                case ReceiverOperation.Resume:
                    _paused = request.Operation == ReceiverOperation.Pause;
                    if (_paused) ClosePairingWindow();
                    await RefreshStateAsync(ct).ConfigureAwait(false);
                    if (_paused) await ReleaseAsync(ct).ConfigureAwait(false);
                    _diagnostics.Add(_paused ? "入力の受信を停止しました。新規登録の受付も終了しました。" : "入力の受信を再開しました。");
                    break;
                case ReceiverOperation.PairingDecision:
                    await RefreshBrokerAsync(ct).ConfigureAwait(false);
                    if (request.Approved && !NormalPairingDesktop)
                        return new(false, "新しいmasterの登録はログイン・ロック解除後の通常デスクトップで行ってください。", GetStatus());
                    if (request.PairingId is null || !_pairings.TryGetValue(request.PairingId, out var pairing))
                        return new(false, "この承認依頼は期限切れです。", GetStatus());
                    pairing.Completion.TrySetResult(request.Approved);
                    break;
                case ReceiverOperation.ForgetPeer:
                    if (request.PeerId is null) return new(false, "端末を選択してください。", GetStatus());
                    await StopTransportAsync().ConfigureAwait(false);
                    _settings.TrustedDevices.RemoveAll(p => p.Id == request.PeerId);
                    _settings.SlotAssignments.Remove(request.PeerId);
                    SaveSettings(_settings);
                    if (_store.Configured) await RestartTransportAsync(ct).ConfigureAwait(false);
                    break;
                default: return new(false, "未対応の操作です。", GetStatus());
            }
            return new(true, _message, GetStatus());
        }
        catch (Exception e) when (e is ArgumentException or IOException or InvalidOperationException)
        { _message = e.Message; return new(false, e.Message, GetStatus()); }
        finally { _operations.Release(); }
    }

    private async Task RestartTransportAsync(CancellationToken ct)
    {
        if (_transport is not null) await StopTransportAsync().ConfigureAwait(false);
        var transport = _createTransport(SaveSettings);
        _transport = transport;
        transport.ConfirmPairingAsync = ConfirmPairingAsync;
        transport.StatusChanged += message => _message = message;
        transport.ReceiverDiagnostic += (category, message) =>
        {
            if (ReferenceEquals(_transport, transport)) _diagnostics.Add(message, category);
        };
        transport.PeerConnected += peer =>
        {
            if (!ReferenceEquals(_transport, transport)) return;
            Interlocked.Increment(ref _connectionGeneration); _connected = true;
        };
        transport.PeerDisconnected += peerId =>
        {
            if (!ReferenceEquals(_transport, transport)) return;
            _connected = false; Interlocked.Increment(ref _connectionGeneration); _ = ReleaseQuietlyAsync();
            _diagnostics.Add("masterとの接続が切れました。");
        };
        transport.InputReceived += (peerId, input) =>
        {
            if (!ReferenceEquals(_transport, transport)) return;
            if (!_inputs.Writer.TryWrite(new(input, Interlocked.Read(ref _connectionGeneration)))) { _connected = false; _ = FailInputAsync(); }
        };
        transport.ClipboardReceived += (peerId, content) => _ = ReceiveClipboardAsync(content);
        transport.SecureAttentionHandler = SecureAttentionAsync;
        try
        {
            await transport.SetReceiverStateAsync(_state, ct).ConfigureAwait(false);
            var desktop = _state.Desktop.Screens.Length > 0 ? _state.Desktop : new DesktopInfo([new(0, 0, 1920, 1080)]);
            await transport.StartAsync(_settings, desktop, _stop.Token).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            if (e is not OperationCanceledException)
                _diagnostics.Add($"通信を開始できませんでした ({e.GetType().Name})。");
            ClosePairingWindow();
            await StopTransportAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async Task StopTransportAsync()
    {
        _connected = false;
        Interlocked.Increment(ref _connectionGeneration);
        var transport = Interlocked.Exchange(ref _transport, null);
        foreach (var wait in _pairings.Values) wait.Completion.TrySetResult(false);
        if (transport is not null) await transport.DisposeAsync().ConfigureAwait(false);
        while (_inputs.Reader.TryRead(out _)) { }
        await ReleaseQuietlyAsync().ConfigureAwait(false);
    }

    private async Task<bool> ConfirmPairingAsync(PairingRequest request)
    {
        // Possession of the common key never permits enrollment at boot, lock, or UAC.
        // Only a bounded window explicitly opened by an elevated local configuration can do so.
        await RefreshBrokerAsync(request.CancellationToken).ConfigureAwait(false);
        if (!NormalPairingDesktop)
        {
            _diagnostics.Add("新しいmasterを登録できません。受信を再開し、slaveの通常デスクトップで登録待ちを開始してください。", "pairing-desktop");
            return false;
        }
        if (request.SharedKeyVerified)
        {
            bool accepted = !string.IsNullOrEmpty(Volatile.Read(ref _settingsSnapshot).SharedKey) &&
                Interlocked.Read(ref _sharedKeyPairingUntil) > _monotonicMilliseconds();
            _diagnostics.Add(accepted ? "共通キーを確認しました。新しいmasterの登録を許可します。"
                : "新しいmasterを登録できません。管理者設定で「登録待ちを開始（5分）」を選んでください。",
                accepted ? "pairing-accepted" : "pairing-closed");
            return accepted;
        }
        if (!string.IsNullOrEmpty(Volatile.Read(ref _settingsSnapshot).SharedKey)) return false;
        string id = Guid.NewGuid().ToString("N");
        var wait = new PairingWait(new(id, request.DeviceId, request.Name, request.Fingerprint),
            new(TaskCreationOptions.RunContinuationsAsynchronously));
        _pairings[id] = wait;
        try { return await wait.Completion.Task.WaitAsync(request.CancellationToken).ConfigureAwait(false) && NormalPairingDesktop; }
        finally { _pairings.TryRemove(id, out _); }
    }

    public async Task RefreshBrokerAsync(CancellationToken ct = default)
    {
        ReceiverState next;
        try { next = (await CallBrokerAsync(new(BrokerOperation.Status), ct).ConfigureAwait(false)).State; }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or TimeoutException or OperationCanceledException)
        { next = ReceiverState.Unavailable("入力サービスの準備を待っています。"); }
        if (_brokerState.Epoch != next.Epoch || _brokerState.SecureDesktop != next.SecureDesktop || !_brokerState.Desktop.Screens.SequenceEqual(next.Desktop.Screens))
        {
            Interlocked.Increment(ref _brokerGeneration);
            Interlocked.Exchange(ref _bridgeSeen, 0);
        }
        Volatile.Write(ref _brokerState, next);
        if (!next.Ready || next.SecureDesktop)
        {
            ClosePairingWindow();
            foreach (var wait in _pairings.Values) wait.Completion.TrySetResult(false);
        }
        await RefreshStateAsync(ct).ConfigureAwait(false);
    }

    private async Task RefreshStateAsync(CancellationToken ct)
    {
        await _stateGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var broker = _brokerState;
            bool ready = _store.Configured && !_paused && broker.Ready;
            bool bridge = Environment.TickCount64 - Interlocked.Read(ref _bridgeSeen) < 3000 && Interlocked.Read(ref _bridgeSeen) != 0;
            bool clipboard = ready && !broker.SecureDesktop && broker.ClipboardAvailable && bridge && _settings.ClipboardEnabled;
            var previous = _state;
            string message = !_store.Configured ? "受信サービスは未設定または無効です。" : _paused ? "受信を一時停止しています。" : broker.Message;
            var next = new ReceiverState(_epoch, ready, broker.SecureDesktop, clipboard, ready && broker.SasAvailable, broker.Desktop, message);
            bool changed = previous.Ready != next.Ready || previous.SecureDesktop != next.SecureDesktop || previous.ClipboardAvailable != next.ClipboardAvailable ||
                previous.SasAvailable != next.SasAvailable || !previous.Desktop.Screens.SequenceEqual(next.Desktop.Screens) || _publishedBrokerGeneration != _brokerGeneration;
            if (!changed && previous.Message == message) return;
            if (changed || _epoch == 0) next = next with { Epoch = ++_epoch };
            bool localClipboardChange = changed && previous.Ready && next.Ready && _publishedBrokerGeneration == _brokerGeneration;
            _publishedBrokerGeneration = _brokerGeneration;
            Volatile.Write(ref _state, next);
            Volatile.Write(ref _route, new(next, broker.Epoch));
            if (changed)
            {
                Interlocked.Exchange(ref _pendingClipboard, null);
                // Broker transitions already release input and advance their epoch. Calling
                // Release here would create an endless Release -> epoch -> Release cycle.
                // A bridge-only change resets held keys without invalidating the broker epoch.
                if (localClipboardChange && _connected)
                {
                    try { await CallBrokerAsync(new(BrokerOperation.Input, broker.Epoch, new(InputKind.Reset, ReceiverEpoch: broker.Epoch)), ct).ConfigureAwait(false); }
                    catch (Exception e) when (e is IOException or InvalidDataException or TimeoutException or OperationCanceledException) { }
                }
            }
            var transport = _transport;
            if (transport is not null) await transport.SetReceiverStateAsync(next, ct).ConfigureAwait(false);
        }
        finally { _stateGate.Release(); }
    }
    private long _publishedBrokerGeneration;

    private async Task PollBrokerAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(250));
        while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
        {
            await RefreshBrokerAsync(ct).ConfigureAwait(false);
            if (_connected && _state.Ready && !_paused)
            {
                try { await RenewLeaseAsync(ct).ConfigureAwait(false); }
                catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or TimeoutException or OperationCanceledException) { await ReleaseQuietlyAsync().ConfigureAwait(false); }
            }
        }
    }

    private async Task PumpInputsAsync(CancellationToken ct)
    {
        await foreach (var queued in _inputs.Reader.ReadAllAsync(ct).ConfigureAwait(false))
        {
            await _brokerGate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var input = queued.Input;
                var route = Volatile.Read(ref _route);
                if (!_connected || !route.State.Ready || input.ReceiverEpoch != route.State.Epoch || queued.Generation != Interlocked.Read(ref _connectionGeneration)) continue;
                long epoch = route.BrokerEpoch;
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct); deadline.CancelAfter(1000);
                if (_leaseEpoch != epoch)
                {
                    var lease = await _broker(new(BrokerOperation.Heartbeat, epoch), deadline.Token).ConfigureAwait(false);
                    if (!lease.Success) continue;
                    _leaseEpoch = epoch;
                }
                var result = await _broker(new(BrokerOperation.Input, epoch, input with { ReceiverEpoch = epoch }), deadline.Token).ConfigureAwait(false);
                if (!result.Success) _message = result.Message;
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or TimeoutException or OperationCanceledException) { _message = "入力サービスとの接続が切れました。"; }
            finally { _brokerGate.Release(); }
        }
    }

    private async Task<RemoteCommandResult> SecureAttentionAsync(long epoch, CancellationToken ct)
    {
        if (!_connected || !_state.Ready || !_state.SasAvailable || epoch != _state.Epoch) return new(false, "slaveの状態が変わりました。");
        await _brokerGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var route = Volatile.Read(ref _route);
            if (!_connected || !route.State.Ready || !route.State.SasAvailable || epoch != route.State.Epoch) return new(false, "slaveの状態が変わりました。");
            if (_leaseEpoch != route.BrokerEpoch)
            {
                var lease = await _broker(new(BrokerOperation.Heartbeat, route.BrokerEpoch), ct).ConfigureAwait(false);
                if (!lease.Success) return new(false, lease.Message);
                _leaseEpoch = route.BrokerEpoch;
            }
            var response = await _broker(new(BrokerOperation.SecureAttention, route.BrokerEpoch), ct).ConfigureAwait(false);
            return new(response.Success, response.Message);
        }
        finally { _brokerGate.Release(); }
    }
    private async Task<BrokerResponse> CallBrokerAsync(BrokerRequest request, CancellationToken ct)
    {
        await _brokerGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct); deadline.CancelAfter(1000);
            return await _broker(request, deadline.Token).ConfigureAwait(false);
        }
        finally { _brokerGate.Release(); }
    }
    private async Task RenewLeaseAsync(CancellationToken ct)
    {
        await _brokerGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var route = Volatile.Read(ref _route);
            if (!_connected || !route.State.Ready || _paused) return;
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct); deadline.CancelAfter(1000);
            var result = await _broker(new(BrokerOperation.Heartbeat, route.BrokerEpoch), deadline.Token).ConfigureAwait(false);
            _leaseEpoch = result.Success ? route.BrokerEpoch : 0;
        }
        finally { _brokerGate.Release(); }
    }
    private async Task ReleaseAsync(CancellationToken ct)
    {
        await _brokerGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            _leaseEpoch = 0;
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct); deadline.CancelAfter(1000);
            await _broker(new(BrokerOperation.Release), deadline.Token).ConfigureAwait(false);
        }
        finally { _brokerGate.Release(); }
    }
    private async Task ReleaseQuietlyAsync()
    { try { await ReleaseAsync(CancellationToken.None).ConfigureAwait(false); } catch (Exception e) when (e is IOException or InvalidDataException or TimeoutException or OperationCanceledException or UnauthorizedAccessException) { } }
    private async Task FailInputAsync() { await ReleaseQuietlyAsync().ConfigureAwait(false); var transport = _transport; if (transport is not null) await transport.StopAsync().ConfigureAwait(false); }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return; _disposed = true; _stop.Cancel();
        await StopTransportAsync().ConfigureAwait(false);
        foreach (var task in new[] { _pollTask, _inputTask })
            if (task is not null) try { await task.ConfigureAwait(false); } catch (OperationCanceledException) { }
        _stop.Dispose();
    }
    private sealed record PairingWait(PendingPairing Request, TaskCompletionSource<bool> Completion);
    private sealed record QueuedInput(InputEvent Input, long Generation);
    private sealed record RoutingState(ReceiverState State, long BrokerEpoch);
}
