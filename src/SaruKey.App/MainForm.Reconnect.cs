using System.Net.Sockets;
using SaruKey.Core;
using SaruKey.Core.Networking;

namespace SaruKey.App;

internal sealed partial class MainForm
{
    private sealed record ReceiverSwitch(int Slot, string Id, CancellationTokenSource Deadline);
    private ReceiverSwitch? pendingReceiverSwitch;
    private bool pausedForDesktop;

    private void SwitchTo(int slotNumber)
    {
        lock (routeGate)
        {
            if (settings.Role != DeviceRole.Controller || router is null) return;
            if (slotNumber == 1)
            {
                CancelPendingReceiverSwitch();
                router.ReturnLocal();
                return;
            }

            if (input?.SessionAvailable != true || session is null || transport is null || busy) return;
            if (paused && !pausedForDesktop)
            {
                Log("共有が一時停止中です。「共有を再開」を選んでください。");
                return;
            }
            if (pendingReceiverSwitch?.Slot == slotNumber) return;
            CancelPendingReceiverSwitch();

            var ready = router.Devices.FirstOrDefault(device => device.Slot == slotNumber);
            var registered = transport.GetRegisteredReceiver(slotNumber);
            if (ready is null && registered is null)
            {
                Log($"PC {slotNumber} は接続されていません。");
                return;
            }

            if (paused)
            {
                ResumeController();
                Ui(UpdateControls);
                Log("共有を再開しました。");
            }
            if (ready is not null)
            {
                router.SwitchTo(slotNumber);
                return;
            }

            // Keep input local until this exact registered receiver reports ready.
            router.ReturnLocal();
            var deadline = CancellationTokenSource.CreateLinkedTokenSource(session.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(25));
            var request = new ReceiverSwitch(slotNumber, registered!.Id, deadline);
            pendingReceiverSwitch = request;
            Log($"PC {slotNumber} の再接続と入力の準備を待っています。Ctrl + Alt + 1で取り消せます。");
            Ui(RefreshComputers);
            _ = ReconnectAndSwitchAsync(transport, request);
        }
    }

    // All pending-switch state is protected by routeGate, including commands from the keyboard hook.
    private void CancelPendingReceiverSwitch()
    {
        var current = pendingReceiverSwitch;
        pendingReceiverSwitch = null;
        current?.Deadline.Cancel();
    }

    private void CompletePendingReceiverSwitch(string id)
    {
        if (pendingReceiverSwitch is not { } current || current.Id != id || current.Deadline.IsCancellationRequested ||
            paused || input?.SessionAvailable != true || router is null ||
            !router.Devices.Any(device => device.Id == id && device.Slot == current.Slot)) return;
        pendingReceiverSwitch = null;
        if (router.SwitchTo(current.Slot)) Log($"PC {current.Slot} へ切り替えました。");
    }

    private async Task ReconnectAndSwitchAsync(PeerTransport target, ReceiverSwitch request)
    {
        var token = request.Deadline.Token;
        string? failure = null;
        try
        {
            for (;;)
            {
                token.ThrowIfCancellationRequested();
                lock (routeGate)
                {
                    CompletePendingReceiverSwitch(request.Id);
                    if (!ReferenceEquals(pendingReceiverSwitch, request)) return;
                }
                try { await target.ReconnectRegisteredReceiverAsync(request.Slot, token).ConfigureAwait(false); }
                catch (SocketException) { /* The receiver may still be changing desktops or network interfaces. */ }
                await Task.Delay(750, token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception error)
        {
            failure = $"PC {request.Slot} に再接続できません: {error.Message}";
        }
        finally
        {
            lock (routeGate)
            {
                if (ReferenceEquals(pendingReceiverSwitch, request))
                {
                    pendingReceiverSwitch = null;
                    Log(failure ?? (target.Peers.Any(peer => peer.Id == request.Id)
                        ? $"PC {request.Slot} に接続しましたが、入力の準備を確認できませんでした。slaveの受信状態を確認してください。"
                        : $"PC {request.Slot} に再接続できませんでした。両PCのLAN接続とslaveの受信状態を確認してください。"));
                    Ui(RefreshComputers);
                }
                request.Deadline.Dispose();
            }
        }
    }
}
