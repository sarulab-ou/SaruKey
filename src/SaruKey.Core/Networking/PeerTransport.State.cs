using SaruKey.Core.Services;

namespace SaruKey.Core.Networking;

public sealed partial class PeerTransport
{
    private readonly SemaphoreSlim _sasGate = new(1, 1);
    private bool LocalClipboardAvailable => ClipboardAvailable(Volatile.Read(ref _receiverState));
    private static bool ClipboardAvailable(ReceiverState? state) => state is { Ready: true, SecureDesktop: false, ClipboardAvailable: true };

    public async Task SetReceiverStateAsync(ReceiverState state, CancellationToken cancellationToken = default)
    {
        WireProtocol.ValidateState(state);
        await _clipboardOrder.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var previous = Volatile.Read(ref _receiverState);
            if (previous is not null && StatesEquivalent(previous, state)) return;
            if (previous is not null && previous.Epoch == state.Epoch &&
                (previous.Ready != state.Ready || previous.SecureDesktop != state.SecureDesktop ||
                 previous.ClipboardAvailable != state.ClipboardAvailable || previous.SasAvailable != state.SasAvailable ||
                 !previous.Desktop.Screens.SequenceEqual(state.Desktop.Screens)))
                throw new InvalidOperationException("Change the receiver epoch when desktop capabilities change.");
            Volatile.Write(ref _receiverState, state);
            if (previous is null || previous.Epoch != state.Epoch || !ClipboardAvailable(state))
            {
                _activeOffer = null;
                foreach (var proposal in _proposals.Values) proposal.TrySetException(new IOException("デスクトップが切り替わったため共有を中止しました。"));
                Volatile.Write(ref _pendingLocalTransfer, null);
                foreach (var peer in _connections.Values) peer.CloseBulk();
            }
            foreach (var peer in _connections.Values)
            {
                try { peer.Enqueue(new() { Type = "state", State = state }); }
                catch (IOException) { peer.Abort(); }
            }
        }
        finally { _clipboardOrder.Release(); }
    }

    private static bool StatesEquivalent(ReceiverState left, ReceiverState right) =>
        left.Epoch == right.Epoch && left.Ready == right.Ready && left.SecureDesktop == right.SecureDesktop &&
        left.ClipboardAvailable == right.ClipboardAvailable && left.SasAvailable == right.SasAvailable &&
        left.Message == right.Message && left.Desktop.Screens.SequenceEqual(right.Desktop.Screens);

    private async Task InvalidatePeerClipboardAsync(Connection peer, CancellationToken ct)
    {
        await _clipboardOrder.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var offer = _activeOffer;
            if (_settings.Role == DeviceRole.Client)
            {
                _activeOffer = null;
                foreach (var proposal in _proposals.Values) proposal.TrySetException(new IOException("masterのデスクトップが変わったため共有を中止しました。"));
            }
            else if (offer?.OriginId == peer.Info.Id)
            {
                _activeOffer = null;
                foreach (var recipient in _connections.Values)
                {
                    try { recipient.Enqueue(new() { Type = "cancel", Id = offer.TransferId }); recipient.CloseBulk(); }
                    catch (IOException) { }
                }
            }
        }
        finally { _clipboardOrder.Release(); }
    }

    public async Task<RemoteCommandResult> RequestSecureAttentionAsync(string peerId, CancellationToken cancellationToken = default)
    {
        if (_settings.Role != DeviceRole.Controller) return new(false, "masterからのみ実行できます。");
        if (!_connections.TryGetValue(peerId, out var peer) || !peer.State.Ready)
            return new(false, "slaveが未接続か、入力の準備ができていません。");
        if (!peer.State.SasAvailable)
            return new(false, "slaveのWindowsでサービスからのCtrl+Alt+Delete送信が許可されていません。管理者に送信許可ポリシーを確認してください。");
        string id = Guid.NewGuid().ToString("N");
        string key = peerId + ":" + id;
        var completion = new TaskCompletionSource<RemoteCommandResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        _commands[key] = completion;
        try
        {
            peer.Enqueue(new() { Type = "sas", Id = id, Epoch = peer.State.Epoch });
            return await completion.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException) { return new(false, "操作先の状態が変わったか、応答がありません。再確認してください。"); }
        finally { _commands.TryRemove(key, out _); }
    }

    private async Task HandleSecureAttentionAsync(Connection connection, WireMessage message)
    {
        RemoteCommandResult result;
        if (!await _sasGate.WaitAsync(0, connection.Token).ConfigureAwait(false)) result = new(false, "別の操作を処理中です。");
        else
        {
            try
            {
                var state = Volatile.Read(ref _receiverState)!;
                result = !state.Ready || !state.SasAvailable || state.Epoch != message.Epoch || SecureAttentionHandler is null
                    ? new(false, "slaveの状態が変わったか、この操作を利用できません。")
                    : await SecureAttentionHandler(message.Epoch, connection.Token).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException) { result = new(false, e.Message); }
            finally { _sasGate.Release(); }
        }
        if (!connection.Token.IsCancellationRequested)
        {
            try { connection.Enqueue(new() { Type = "sas-result", Id = message.Id, Epoch = message.Epoch, Result = result }); }
            catch (IOException) { }
        }
    }
}
