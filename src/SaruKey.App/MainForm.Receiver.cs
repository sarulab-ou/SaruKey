using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using SaruKey.Core;
using SaruKey.Core.Services;
using SaruKey.Core.Updates;
using SaruKey.Windows;
using SaruKey.Windows.Services;

namespace SaruKey.App;

internal sealed partial class MainForm
{
    private CancellationTokenSource? receiverSession;
    private Task? receiverMonitor, receiverClipboardMonitor;
    private volatile ReceiverStatus? receiverStatus;
    private long receiverClipboardVersion, receiverPublishSequence, receiverClipboardEpoch, receiverClipboardGeneration;
    private bool receiverHadConfiguration, receiverConfigurationOpen;
    private Guid receiverLogInstance;
    private long receiverLogSequence;

    internal static Task<ReceiverResponse> ReceiverRequestAsync(ReceiverRequest request, CancellationToken ct = default) =>
        LocalPipeClient.RequestAsync<ReceiverRequest, ReceiverResponse>(ServicePaths.ReceiverPipe, request, ct, 1_048_576);

    private async Task ConfigureReceiverAsync()
    {
        if (updaterBusy)
        { Log("更新の処理中です。更新が完了してから管理者設定を開いてください。"); return; }
        if (receiverConfigurationOpen)
        { Log("接続先の管理者設定は既に開いています。設定後にそのウィンドウを閉じてください。"); return; }
        if (exiting || IsDisposed) return;
        receiverConfigurationOpen = true;
        try
        {
            var startInfo = new ProcessStartInfo(Environment.ProcessPath ?? throw new InvalidOperationException("実行ファイルが不明です。"))
                { UseShellExecute = true, Verb = "runas" };
            startInfo.ArgumentList.Add("--configure-receiver");
            startInfo.ArgumentList.Add("--receiver-defaults");
            startInfo.ArgumentList.Add(new ReceiverConfigurationDefaults(deviceName.Text, host.Text,
                Math.Clamp(slot.SelectedIndex + 2, 2, 4), clipboardEnabled.Checked,
                settings.ControlPort, settings.BulkPort, settings.DiscoveryPort).Encode());
            using var administrator = Process.Start(startInfo) ?? throw new IOException("管理者設定を起動できませんでした。");
            await administrator.WaitForExitAsync();
            if (exiting || IsDisposed) return;
            if (session != null)
            { Log("管理者設定を閉じました。操作元としての接続を継続しています。"); return; }
            await TryAttachConfiguredReceiverAsync(reportUnconfigured: true);
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223) { Log("管理者設定をキャンセルしました。"); }
        catch (Exception ex) { Log("サービス設定を開けません: " + ex.Message); }
        finally { receiverConfigurationOpen = false; }
    }

    private async Task TryAttachConfiguredReceiverAsync(bool reportUnconfigured = false)
    {
        if (session != null || receiverSession != null || exiting || IsDisposed) return;
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var response = await ReceiverRequestAsync(new(ReceiverOperation.Query), timeout.Token);
            // A controller may have started while the service query was pending.
            if (session != null || receiverSession != null || exiting || IsDisposed) return;
            if (response.Success && response.Status is { Configured: true, Settings: not null })
            {
                ApplyReceiverSettings(response.Status);
                await AttachReceiverAsync();
            }
            else if (reportUnconfigured)
                Log("受信サービスは未設定または無効です。受信する場合は管理者設定で「保存して受信を開始」を選んでください。");
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException or UnauthorizedAccessException)
        { if (settings.Role == DeviceRole.Client) Log("受信サービスを確認できません。v0.2.0のインストーラで導入してください。"); }
    }

    private void ApplyReceiverSettings(ReceiverStatus value)
    {
        receiverStatus = value;
        if (!value.Configured) return;
        if (value.Settings is not { } machine) return;
        settings.Role = DeviceRole.Client;
        settings.DeviceName = machine.DeviceName; settings.ControllerHost = machine.ControllerHost;
        settings.ClientSlot = machine.ClientSlot; settings.ClipboardEnabled = machine.ClipboardEnabled;
        deviceName.Text = machine.DeviceName; host.Text = machine.ControllerHost;
        role.SelectedIndex = 1; slot.SelectedIndex = machine.ClientSlot - 2;
        clipboardEnabled.Checked = machine.ClipboardEnabled;
        signedTcp.Checked = machine.UseSignedTcp;
    }

    private async Task AttachReceiverAsync()
    {
        if (receiverSession != null || session != null || exiting || IsDisposed || receiverStatus?.Configured != true) return;
        receiverHadConfiguration = true;
        receiverSession = new();
        receiverClipboardVersion = 0; receiverClipboardEpoch = 0;
        Interlocked.Increment(ref receiverClipboardGeneration);
        var token = receiverSession.Token;
        input = CreateReceiverInputMonitor();
        clipboard = new WindowsClipboardBackend { SharingAllowed = ReceiverClipboardAllowed };
        clipboard.Diagnostic += Log;
        clipboard.Changed += content => _ = PublishReceiverClipboardAsync(content);
        input.Start(false); clipboard.Start();
        AppendLog("[接続先] このPCの現在のIPv4: " + ReceiverLocalAddresses(), DateTimeOffset.Now);
        receiverMonitor = Task.Run(async () =>
        {
            string previous = "";
            while (!token.IsCancellationRequested)
            {
                try
                {
                    var response = await ReceiverRequestAsync(new(ReceiverOperation.Query), token);
                    receiverStatus = response.Status;
                    if (response.Status is { } value)
                    {
                        var message = value.Message + " " + value.State.Message;
                        Ui(async () =>
                        {
                            if (token.IsCancellationRequested) return;
                            AppendReceiverDiagnostics(value.Diagnostics);
                            if (!value.Configured && receiverHadConfiguration)
                            {
                                receiverHadConfiguration = false;
                                await StopInternalAsync();
                                settings.Role = DeviceRole.Controller; role.SelectedIndex = 0;
                                UpdateControls(); RefreshComputers();
                                return;
                            }
                            receiverHadConfiguration = value.Configured;
                            ApplyReceiverSettings(value);
                            fingerprint.Text = "受信サービスの指紋: " + value.Fingerprint;
                            tray.Text = value.Paused ? "SaruKey — 受信を停止中" : "SaruKey — 受信サービス接続中";
                            if (previous != message) { Log(message); previous = message; }
                            UpdateControls(); RefreshComputers();
                        });
                    }
                }
                catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException or UnauthorizedAccessException)
                {
                    receiverStatus = null;
                    Ui(() =>
                    {
                        if (token.IsCancellationRequested || previous == "offline") return;
                        previous = "offline";
                        Log($"受信サービスとのローカル通信を確認できません ({ex.GetType().Name})。再確認します。");
                    });
                }
                await Task.Delay(750, token);
            }
        }, token);
        receiverClipboardMonitor = Task.Run(() => PollReceiverClipboardAsync(token), token);
        UpdateControls();
        await Task.CompletedTask;
    }

    private void AppendReceiverDiagnostics(ReceiverLogSnapshot? snapshot)
    {
        if (snapshot is null) return;
        if (receiverLogInstance != snapshot.ServiceInstance)
        {
            receiverLogInstance = snapshot.ServiceInstance;
            receiverLogSequence = 0;
        }
        foreach (var entry in snapshot.Entries)
        {
            if (entry.Sequence <= receiverLogSequence) continue;
            AppendLog("[接続先] " + entry.Message, entry.Time);
            receiverLogSequence = entry.Sequence;
        }
    }

    private static string ReceiverLocalAddresses()
    {
        try
        {
            var addresses = NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up)
                .SelectMany(adapter => adapter.GetIPProperties().UnicastAddresses)
                .Select(address => address.Address)
                .Where(address => address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(address))
                .Distinct().Take(12).ToArray();
            return addresses.Length == 0 ? "有効なIPv4が見つかりません。" : string.Join(", ", addresses.Select(address => address.ToString()));
        }
        catch (NetworkInformationException) { return "IPv4の一覧を取得できません。"; }
    }

    private WindowsInputBackend CreateReceiverInputMonitor()
    {
        var monitor = new WindowsInputBackend();
        void FenceClipboard()
        {
            Interlocked.Increment(ref receiverClipboardGeneration);
            Interlocked.Increment(ref receiverPublishSequence);
        }
        monitor.SessionAvailableChanged += _ => FenceClipboard();
        monitor.DesktopChanged += _ => Ui(() =>
        {
            if (!ReferenceEquals(input, monitor) || receiverSession == null || exiting) return;
            FenceClipboard();
            // Recreate only the normal-user availability monitor. The machine receiver and clipboard bridge keep running.
            input = null;
            monitor.Dispose();
            var replacement = CreateReceiverInputMonitor();
            try { replacement.Start(false); input = replacement; }
            catch (Exception ex) { replacement.Dispose(); Log("画面構成の監視を再開できません: " + ex.Message); }
            UpdateControls();
        });
        return monitor;
    }

    private bool ReceiverClipboardAllowed() => receiverSession is { IsCancellationRequested: false } &&
        receiverStatus is { Running: true, Paused: false, State: { Ready: true, SecureDesktop: false, ClipboardAvailable: true } } &&
        input?.SessionAvailable == true;

    private async Task SetReceiverPausedAsync(bool stop)
    {
        try
        {
            var response = await ReceiverRequestAsync(new(stop ? ReceiverOperation.Pause : ReceiverOperation.Resume));
            receiverStatus = response.Status;
            Log(response.Message); UpdateControls();
        }
        catch (Exception ex) { Log("受信状態を変更できません: " + ex.Message); }
    }

    private async Task PublishReceiverClipboardAsync(ClipboardContent content)
    {
        if (!ReceiverClipboardAllowed() || receiverSession == null) return;
        var epoch = receiverStatus!.State.Epoch;
        var generation = Interlocked.Read(ref receiverClipboardGeneration);
        var sequence = Interlocked.Increment(ref receiverPublishSequence);
        var ct = receiverSession.Token;
        try
        {
            ClipboardPacket packet;
            if (content.Kind == ClipboardKind.File)
            {
                if (content.FilePath == null) return;
                using var file = new FileStream(content.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, true);
                if (file.Length > 100_000_000) throw new IOException("ファイルは100MBまでです。");
                var bytes = new byte[checked((int)file.Length)]; await file.ReadExactlyAsync(bytes, ct);
                packet = new(ClipboardKind.File, Data: bytes, FileName: Path.GetFileName(content.FilePath));
            }
            else packet = new(content.Kind, content.Text, content.Png);
            if (sequence != Interlocked.Read(ref receiverPublishSequence) || generation != Interlocked.Read(ref receiverClipboardGeneration) ||
                !ReceiverClipboardAllowed() || receiverStatus?.State.Epoch != epoch) return;
            var result = await LocalPipeClient.RequestAsync<ReceiverClipboardRequest, ReceiverClipboardResponse>(
                ServicePaths.ClipboardPipe, new(ClipboardOperation.Publish, epoch, packet), ct);
            if (!result.Success) Log(result.Message);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { Log("共有できません: " + ex.Message); }
    }

    private async Task PollReceiverClipboardAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var state = receiverStatus?.State;
                if (state?.Epoch != receiverClipboardEpoch)
                { receiverClipboardVersion = 0; receiverClipboardEpoch = state?.Epoch ?? 0; }
                if (state is { Ready: true, SecureDesktop: false } && input?.SessionAvailable == true)
                {
                    var generation = Interlocked.Read(ref receiverClipboardGeneration);
                    var response = await LocalPipeClient.RequestAsync<ReceiverClipboardRequest, ReceiverClipboardResponse>(
                        ServicePaths.ClipboardPipe, new(ClipboardOperation.Poll, state.Epoch, AfterVersion: receiverClipboardVersion), ct);
                    if (response.Success && response.Payload is { } packet && response.State is { } current &&
                        packet.Version > receiverClipboardVersion && current.Epoch == receiverStatus?.State.Epoch && ReceiverClipboardAllowed())
                    {
                        receiverClipboardVersion = packet.Version;
                        ClipboardContent content;
                        if (packet.Kind == ClipboardKind.File)
                        {
                            if (packet.Data == null || packet.Data.Length > 100_000_000 || string.IsNullOrWhiteSpace(packet.FileName))
                                throw new InvalidDataException("受信ファイルが不正です。");
                            var cache = Path.Combine(store.DirectoryPath, "receiver-clipboard", Guid.NewGuid().ToString("N"));
                            UpdatePackage.EnsureNoReparsePoints(cache);
                            var path = UpdatePackage.ContainedPath(cache, packet.FileName);
                            if (Path.GetFileName(path) != packet.FileName) throw new InvalidDataException("受信ファイル名が不正です。");
                            Directory.CreateDirectory(cache);
                            await File.WriteAllBytesAsync(path, packet.Data, ct);
                            content = new(ClipboardKind.File, FilePath: path, FileName: packet.FileName);
                        }
                        else content = new(packet.Kind, packet.Text, packet.Data);
                        var target = clipboard;
                        if (target != null && current.Epoch == receiverStatus?.State.Epoch && ReceiverClipboardAllowed())
                            await target.SetAsync(content, ct, () => current.Epoch == receiverStatus?.State.Epoch &&
                                generation == Interlocked.Read(ref receiverClipboardGeneration) &&
                                ReferenceEquals(clipboard, target) && ReceiverClipboardAllowed());
                    }
                }
                else receiverClipboardVersion = 0;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or OperationCanceledException or ArgumentException)
            { /* Transitions and service restarts are retried without replaying an old payload. */ }
            await Task.Delay(300, ct);
        }
    }

    private async Task DetachReceiverAsync()
    {
        if (receiverSession == null) return;
        Interlocked.Increment(ref receiverClipboardGeneration);
        Interlocked.Increment(ref receiverPublishSequence);
        receiverSession.Cancel();
        foreach (var task in new[] { receiverMonitor, receiverClipboardMonitor })
            if (task != null) try { await task; } catch (OperationCanceledException) { }
        receiverSession.Dispose(); receiverSession = null; receiverMonitor = receiverClipboardMonitor = null;
        receiverStatus = null;
        // No service Pause/Stop request here: input reception survives UI exit.
    }

    private async Task SendSecureAttentionAsync()
    {
        var current = transport;
        string? target;
        lock (routeGate) target = router?.ActiveSlot is > 1 ? router.Devices.FirstOrDefault(d => d.Slot == router.ActiveSlot)?.Id : null;
        if (current == null || target == null || paused) { Log("操作する接続先PCを選んでください。"); return; }
        try
        {
            var result = await current.RequestSecureAttentionAsync(target, session?.Token ?? CancellationToken.None);
            Log(result.Message);
        }
        catch (Exception ex) { Log("Ctrl + Alt + Deleteを送信できません: " + ex.Message); }
    }
}
