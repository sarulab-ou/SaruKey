using System.Diagnostics;
using System.Reflection;
using System.Threading.Channels;
using Microsoft.Win32;
using SaruKey.Core;
using SaruKey.Core.Networking;
using SaruKey.Core.Updates;
using SaruKey.Core.Services;
using SaruKey.Windows;
using SaruKey.Windows.Updates;

namespace SaruKey.App;

internal sealed partial class MainForm : Form
{
    private readonly SettingsStore store = new();
    private readonly AppSettings settings;
    private readonly NotifyIcon tray;
    private readonly TextBox deviceName = new() { Dock = DockStyle.Fill };
    private readonly ComboBox role = new() { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill };
    private readonly TextBox host = new() { Dock = DockStyle.Fill, PlaceholderText = "空欄で自動発見（共通キーは管理者設定で登録）" };
    private readonly SharedKeyEditor sharedKey = new() { Dock = DockStyle.Fill };
    private readonly ComboBox slot = new() { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill };
    private readonly ComboBox layout = new() { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill };
    private readonly CheckBox clipboardEnabled = new() { Text = "クリップボード・ファイル共有を有効にする", AutoSize = true };
    private readonly CheckBox autoStart = new() { Text = "Windowsへのログイン時に起動する", AutoSize = true };
    private readonly CheckBox signedTcp = new() { Text = "平文TCP（暗号化なし・両PCで有効にする）", AutoSize = true };
    private readonly Button start = new() { Text = "接続を開始", AutoSize = true };
    private readonly Button discover = new() { Text = "LAN内を探す", AutoSize = true };
    private readonly Button connectByAddress = new() { Text = "IPアドレスで接続…", AutoSize = true };
    private readonly Button pause = new() { Text = "一時停止", AutoSize = true, Enabled = false };
    private readonly Button sendFile = new() { Text = "ファイルを送る…", AutoSize = true, Enabled = false };
    private readonly Label status = new() { Text = "停止中", Dock = DockStyle.Fill, AutoEllipsis = true, Padding = new(0, 8, 0, 0) };
    private readonly Label fingerprint = new() { AutoSize = true, MaximumSize = new(730, 0), Text = "接続開始後、端末確認用の指紋を表示します。" };
    private readonly FlowLayoutPanel computers = new() { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
    private readonly TextBox log = new() { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BorderStyle = BorderStyle.FixedSingle };
    private readonly ToolStripMenuItem updateMenu = new("更新を確認…");
    private readonly ToolStripMenuItem secureAttentionMenu = new("接続先へ Ctrl + Alt + Delete を送信");
    private readonly ToolStripMenuItem exitMenu = new("終了"), trayExitMenu = new("終了");
    private readonly object routeGate = new();
    private readonly object receiveGate = new();
    private WindowsInputBackend? input;
    private WindowsClipboardBackend? clipboard;
    private PeerTransport? transport;
    private InputRouter? router;
    private CancellationTokenSource? session;
    private Channel<(string Peer, long Epoch, InputEvent Input)>? outgoing;
    private readonly Dictionary<string, long> peerEpochs = [];
    private readonly HashSet<string> connectedPeers = [];
    private Task? sender;
    private volatile bool paused;
    private long controllerClipboardGeneration;
    private long controllerStateEpoch = DateTime.UtcNow.Ticks;
    private Task controllerStatePublication = Task.CompletedTask;
    private bool exiting, busy, updaterBusy, clientConnected, discovering;
    private CancellationTokenSource? updateCancellation;
    private readonly bool startMinimized;
    private readonly Dictionary<int, Button> computerButtons = [];
    private readonly ToolTip computerNames = new();
    private string Version => Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.1.0";

    public MainForm(bool minimized, bool receiverStartup = false)
    {
        settings = store.Load(); startMinimized = minimized;
        Text = $"SaruKey {Version}"; Size = new(900, 810); MinimumSize = new(840, 740);
        StartPosition = FormStartPosition.CenterScreen; Font = new Font("Yu Gothic UI", 10);
        var menu = new MenuStrip();
        var fileMenu = new ToolStripMenuItem("ファイル");
        fileMenu.DropDownItems.Add(exitMenu);
        exitMenu.Click += async (_, _) => await ExitAsync();
        var optionsMenu = new ToolStripMenuItem("設定");
        optionsMenu.DropDownItems.Add("登録端末を管理…", null, (_, _) => ManageTrust());
        optionsMenu.DropDownItems.Add("接続先サービスを設定・端末登録…", null, async (_, _) => await ConfigureReceiverAsync());
        optionsMenu.DropDownItems.Add(secureAttentionMenu);
        secureAttentionMenu.Click += async (_, _) => await SendSecureAttentionAsync();
        optionsMenu.DropDownItems.Add("保存フォルダーを開く", null, (_, _) => Process.Start(new ProcessStartInfo(store.DirectoryPath) { UseShellExecute = true }));
        var help = new ToolStripMenuItem("ヘルプ");
        help.DropDownItems.Add("使い方", null, (_, _) => ShowHelp());
        help.DropDownItems.Add(updateMenu);
        help.DropDownItems.Add("バージョン情報", null, (_, _) => MessageBox.Show(this,
            $"SaruKey {Version}\nWindows用 マウス・キーボード共有\nhttps://github.com/sarulab-ou/SaruKey", "SaruKey"));
        menu.Items.AddRange([fileMenu, optionsMenu, help]); MainMenuStrip = menu;

        var body = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new(18), ColumnCount = 2, RowCount = 13 };
        body.ColumnStyles.Add(new(SizeType.Absolute, 150)); body.ColumnStyles.Add(new(SizeType.Percent, 100));
        body.RowStyles.Add(new(SizeType.Absolute, 40));
        AddRow(body, 0, "このPCの名前", deviceName);
        AddRow(body, 1, "役割", role); AddRow(body, 2, "操作元（任意）", host); AddRow(body, 3, "このPCの番号", slot);
        AddRow(body, 4, "PCの配置", layout);
        for (int i = 1; i <= 4; i++) body.RowStyles.Add(new(SizeType.Absolute, 40));
        AddRow(body, 5, "共通キー", sharedKey); body.RowStyles.Add(new(SizeType.Absolute, 40));
        var options = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, FlowDirection = FlowDirection.TopDown };
        options.Controls.AddRange([clipboardEnabled, autoStart, signedTcp]);
        body.Controls.Add(options, 0, 6); body.SetColumnSpan(options, 2); body.RowStyles.Add(new(SizeType.Absolute, 96));
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
        actions.Controls.AddRange([start, discover, connectByAddress, pause, sendFile]); body.Controls.Add(actions, 0, 7); body.SetColumnSpan(actions, 2); body.RowStyles.Add(new(SizeType.Absolute, 45));
        body.Controls.Add(computers, 0, 8); body.SetColumnSpan(computers, 2); body.RowStyles.Add(new(SizeType.Absolute, 88));
        body.Controls.Add(fingerprint, 0, 9); body.SetColumnSpan(fingerprint, 2); body.RowStyles.Add(new(SizeType.Absolute, 60));
        body.Controls.Add(status, 0, 10); body.SetColumnSpan(status, 2); body.RowStyles.Add(new(SizeType.Absolute, 38));
        body.Controls.Add(log, 0, 11); body.SetColumnSpan(log, 2); body.RowStyles.Add(new(SizeType.Percent, 100));
        var hint = new Label { Text = "Ctrl + Alt + 1：操作元へ戻る　　2 / 3 / 4：各PCへ切替", Dock = DockStyle.Fill, AutoSize = true, Padding = new(0, 8, 0, 0) };
        body.Controls.Add(hint, 0, 12); body.SetColumnSpan(hint, 2); body.RowStyles.Add(new(SizeType.Absolute, 32));
        Controls.Add(body); Controls.Add(menu);
        role.Items.AddRange(["操作元（PC 1）", "接続先（PC 2〜4）"]); slot.Items.AddRange(["2", "3", "4"]); layout.Items.AddRange(["横一列：1 → 2 → 3 → 4", "2 × 2：上段 1・2 ／ 下段 3・4"]);
        deviceName.Text = settings.DeviceName; role.SelectedIndex = (int)settings.Role; slot.SelectedIndex = settings.ClientSlot - 2;
        host.Text = settings.ControllerHost; layout.SelectedIndex = (int)settings.Layout; clipboardEnabled.Checked = settings.ClipboardEnabled; autoStart.Checked = settings.AutoStart;
        sharedKey.Key = settings.SharedKey;
        signedTcp.Checked = settings.UseSignedTcp;
        role.SelectedIndexChanged += (_, _) => UpdateControls();
        start.Click += async (_, _) => { if (receiverSession != null) await SetReceiverPausedAsync(true); else if (session == null) await StartAsync(); else await StopAsync(); };
        pause.Click += (_, _) => TogglePause();
        sendFile.Click += async (_, _) => await SendFileAsync();
        discover.Click += async (_, _) => await DiscoverAsync();
        connectByAddress.Click += async (_, _) => await ConnectReceiverByAddressAsync();
        updateMenu.Click += async (_, _) => await CheckUpdateAsync();
        var trayMenu = new ContextMenuStrip();
        trayMenu.Items.Add("設定を開く", null, (_, _) => ShowSettings());
        trayMenu.Items.Add("操作元に戻る（Ctrl+Alt+1）", null, (_, _) => SwitchTo(1));
        trayMenu.Items.Add("共有を一時停止／再開", null, (_, _) => TogglePause());
        trayMenu.Items.Add("更新を確認…", null, async (_, _) => { ShowSettings(); await CheckUpdateAsync(); });
        trayMenu.Items.Add("接続先へ Ctrl + Alt + Delete", null, async (_, _) => await SendSecureAttentionAsync());
        trayMenu.Items.Add(trayExitMenu);
        trayExitMenu.Click += async (_, _) => await ExitAsync();
        tray = new NotifyIcon { Icon = SystemIcons.Application, Text = "SaruKey — 停止中", ContextMenuStrip = trayMenu, Visible = true };
        tray.DoubleClick += (_, _) => ShowSettings();
        FormClosing += (_, e) => { if (!exiting) { e.Cancel = true; Hide(); tray.ShowBalloonTip(2000, "SaruKey", "通知領域に常駐しています。終了はトレイメニューから選択できます。", ToolTipIcon.Info); } };
        Shown += async (_, _) =>
        {
            await TryAttachConfiguredReceiverAsync();
            if (startMinimized) { Hide(); if (!receiverStartup && receiverSession == null && settings.Role == DeviceRole.Controller) await StartAsync(); }
        };
        UpdateControls(); RefreshComputers();
    }
    private static void AddRow(TableLayoutPanel panel, int row, string text, Control control)
    {
        panel.Controls.Add(new Label { Text = text, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft }, 0, row);
        panel.Controls.Add(control, 1, row);
    }
    private void Ui(Action action)
    {
        if (IsDisposed || Disposing) return;
        if (InvokeRequired) { try { BeginInvoke(action); } catch (InvalidOperationException) { } }
        else action();
    }
    private void Log(string message) => Ui(() =>
    {
        status.Text = message;
        AppendLog(message, DateTimeOffset.Now);
    });
    private void AppendLog(string message, DateTimeOffset time)
    {
        if (log.TextLength > 30000) log.Text = log.Text[^16000..];
        log.AppendText($"{time.ToLocalTime():HH:mm:ss}  {message}{Environment.NewLine}");
    }
    private void UpdateControls()
    {
        exitMenu.Text = trayExitMenu.Text = receiverSession != null ? "設定アプリを終了（受信は継続）" : "終了";
        bool stopped = session == null && receiverSession == null && !busy;
        foreach (var control in new Control[] { deviceName, role, slot, host, layout, clipboardEnabled, autoStart }) control.Enabled = stopped;
        host.Enabled = slot.Enabled = stopped && role.SelectedIndex == 1;
        layout.Enabled = stopped && role.SelectedIndex == 0;
        sharedKey.Enabled = receiverSession == null && role.SelectedIndex == 0;
        sharedKey.ReadOnly = !stopped;
        signedTcp.Enabled = stopped && role.SelectedIndex == 0;
        discover.Text = role.SelectedIndex == 0 ? "接続先を探す…" : "操作元を探す（従来方式）…";
        discover.Enabled = !discovering && !busy && !paused && receiverSession == null && (role.SelectedIndex == 0 || stopped);
        connectByAddress.Enabled = !discovering && !busy && !paused && receiverSession == null && role.SelectedIndex == 0;
        start.Enabled = !busy; start.Text = receiverSession != null ? "受信を停止" : session == null ? "接続を開始" : "接続を停止";
        pause.Enabled = (session != null || receiverSession != null) && !busy;
        sendFile.Enabled = !busy && (receiverSession != null ? ReceiverClipboardAllowed() : session != null && !paused && settings.ClipboardEnabled);
        pause.Text = (receiverSession != null ? receiverStatus?.Paused == true : paused) ? "共有を再開" : "一時停止";
        secureAttentionMenu.Enabled = session != null && settings.Role == DeviceRole.Controller && !paused;
    }
    private void SaveUiSettings()
    {
        if (string.IsNullOrWhiteSpace(deviceName.Text) || deviceName.Text.Length > 80) throw new InvalidOperationException("PC名は1〜80文字で入力してください。");
        settings.DeviceName = deviceName.Text.Trim(); settings.Role = (DeviceRole)role.SelectedIndex;
        if (settings.Role == DeviceRole.Controller)
        {
            settings.SharedKey = SharedConnectionKey.Normalize(sharedKey.Key);
            settings.UseSignedTcp = signedTcp.Checked;
        }
        settings.ClientSlot = slot.SelectedIndex + 2; settings.ControllerHost = host.Text.Trim();
        settings.Layout = (LayoutKind)layout.SelectedIndex; settings.ClipboardEnabled = clipboardEnabled.Checked; settings.AutoStart = autoStart.Checked;
        store.Save(settings);
        using var key = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run");
        if (settings.AutoStart) key.SetValue("SaruKey", $"\"{Environment.ProcessPath}\" --minimized"); else key.DeleteValue("SaruKey", false);
    }
    private async Task StartAsync()
    {
        if (busy || session != null) return;
        busy = true; UpdateControls();
        try
        {
            SaveUiSettings();
            if (settings.Role == DeviceRole.Client)
            {
                await ConfigureReceiverAsync();
                return;
            }
            session = new(); paused = false;
            Interlocked.Increment(ref controllerClipboardGeneration);
            input = new WindowsInputBackend(); clipboard = new WindowsClipboardBackend { SharingAllowed = ControllerClipboardAllowed };
            input.Diagnostic += Log; clipboard.Diagnostic += Log;
            input.DesktopChanged += desktop => Ui(async () =>
            {
                await StopAsync();
                Log("画面構成または表示倍率が変わったため接続を停止しました。接続を開始し直してください。");
            });
            transport = new PeerTransport(store.DirectoryPath, store.Save);
            transport.ConfirmPairingAsync = ConfirmPairingAsync;
            router = new InputRouter(new(settings.DeviceId, settings.DeviceName, 1, input.Desktop)) { Layout = settings.Layout };
            outgoing = Channel.CreateBounded<(string, long, InputEvent)>(new BoundedChannelOptions(2048) { SingleReader = true, FullMode = BoundedChannelFullMode.Wait });
            var localTransport = transport; var token = session.Token; var reader = outgoing.Reader;
            sender = Task.Run(async () =>
            {
                try
                {
                    await foreach (var item in reader.ReadAllAsync(token))
                    {
                        bool current; lock (routeGate) current = connectedPeers.Contains(item.Peer) && peerEpochs.GetValueOrDefault(item.Peer) == item.Epoch;
                        if (!current) continue;
                        try { await localTransport.SendInputAsync(item.Peer, item.Input, token); }
                        catch (IOException) when (!localTransport.Peers.Any(p => p.Id == item.Peer)) { /* Disconnection callback restores local input. */ }
                    }
                }
                catch (OperationCanceledException) { }
                catch (Exception ex) { Log("入力接続エラー: " + ex.Message); Ui(async () => { SwitchTo(1); await StopAsync(); }); }
            });
            router.Send += (peer, e) =>
            {
                if (!connectedPeers.Contains(peer)) return;
                if (!localTransport.PeerStates.TryGetValue(peer, out var target) || !target.Ready) return;
                if (outgoing?.Writer.TryWrite((peer, peerEpochs.GetValueOrDefault(peer), e with { ReceiverEpoch = target.Epoch })) != true)
                    Ui(async () => { SwitchTo(1); Log("通信が混雑したため共有を停止しました。"); await StopAsync(); });
            };
            router.LocalInject += e =>
            {
                // ReturnLocal also places the pointer. A desktop transition must not abort the reset path.
                if (input?.SessionAvailable != true) return;
                try { input.Inject(e); } catch (Exception ex) { Log("操作元のポインターを復元できません: " + ex.Message); }
            };
            router.Notice += Log;
            router.ActiveChanged += active => { input?.SetRemoteCapture(active != 1); Ui(RefreshComputers); };
            input.InputCaptured += e => { lock (routeGate) { if (!paused) router?.Handle(e); } };
            input.SwitchRequested += n => { if (!paused || n == 1) SwitchTo(n); };
            // Capture the selected peer synchronously before a later target-switch hotkey can change it.
            input.SecureAttentionRequested += () => _ = SendSecureAttentionAsync();
            input.SessionAvailableChanged += available =>
            {
                if (!available)
                {
                    SuspendController();
                    Ui(() => { UpdateControls(); Log("ロックまたはセッション変更のため一時停止しました。再開は手動で行ってください。"); });
                }
            };
            transport.PeerConnected += device =>
            {
                if (token.IsCancellationRequested) return;
                lock (routeGate)
                {
                    connectedPeers.Add(device.Id); peerEpochs[device.Id] = peerEpochs.GetValueOrDefault(device.Id) + 1;
                    if (localTransport.PeerStates.TryGetValue(device.Id, out var state) && state.Ready)
                        router?.SetDevice(device with { Desktop = state.Desktop });
                }
                lock (receiveGate) clientConnected = true;
                Ui(RefreshComputers); Log($"PC {device.Slot}: {device.Name} に接続しました。");
            };
            transport.PeerStateChanged += (id, state) =>
            {
                if (token.IsCancellationRequested) return;
                lock (routeGate)
                {
                    peerEpochs[id] = peerEpochs.GetValueOrDefault(id) + 1;
                    var device = localTransport.Peers.FirstOrDefault(p => p.Id == id);
                    if (device == null || !state.Ready) router?.RemoveDevice(id);
                    else
                    {
                        if (router?.ActiveSlot == device.Slot) router.Handle(new(InputKind.Reset));
                        router?.SetDevice(device with { Desktop = state.Desktop });
                    }
                }
                Ui(RefreshComputers);
            };
            transport.PeerDisconnected += id =>
            {
                if (token.IsCancellationRequested) return;
                lock (routeGate) { connectedPeers.Remove(id); peerEpochs[id] = peerEpochs.GetValueOrDefault(id) + 1; router?.RemoveDevice(id); }
                if (settings.Role == DeviceRole.Client) lock (receiveGate) { clientConnected = false; input?.ReleaseAll(); }
                Ui(RefreshComputers); Log("接続が切れました。押下中の入力を解放しました。");
            };
            transport.InputReceived += (_, e) =>
            {
                lock (receiveGate)
                {
                    if (!token.IsCancellationRequested && settings.Role == DeviceRole.Client && clientConnected && (!paused || e.Kind == InputKind.Reset))
                        try { input?.Inject(e); } catch (Exception ex) { input?.ReleaseAll(); Log("入力できません: " + ex.Message); }
                }
            };
            clipboard.Changed += content => { if (!paused && settings.ClipboardEnabled) _ = ShareClipboardAsync(content); };
            transport.ClipboardReceived += (peerId, content) => { if (!token.IsCancellationRequested && !paused && settings.ClipboardEnabled) _ = ApplyClipboardAsync(content); };
            transport.TransferProgressChanged += p => Log($"転送: {p.Name}  {p.Completed:N0} / {p.Total:N0} バイト");
            transport.StatusChanged += Log;
            input.Start(settings.Role == DeviceRole.Controller); clipboard.Start();
            Task initialState;
            lock (routeGate) initialState = QueueControllerState();
            await initialState;
            token.ThrowIfCancellationRequested();
            await transport.StartAsync(settings, input.Desktop, token);
            fingerprint.Text = "このPCの確認用指紋（相手側の表示と照合）: " + transport.LocalFingerprint;
            tray.Text = "SaruKey — 接続中";
            Log(settings.SharedKey.Length != 0 ? "操作元として待機中です。「接続先を探す」から接続してください。" : "手動接続を待っています。自動発見へ切り替える場合は、接続を停止して両PCに共通キーを設定してください。");
        }
        catch (Exception ex) { Log("開始できません: " + ex.Message); await StopInternalAsync(); }
        finally { busy = false; UpdateControls(); RefreshComputers(); }
    }
    private async Task<bool> ConfirmPairingAsync(PairingRequest request)
    {
        if (session == null) return false;
        using var pairingCancellation = CancellationTokenSource.CreateLinkedTokenSource(session.Token, request.CancellationToken);
        var pairingToken = pairingCancellation.Token;
        var completion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        Ui(() =>
        {
            if (pairingToken.IsCancellationRequested) { completion.TrySetResult(false); return; }
            ShowSettings();
            using var dialog = new Form { Text = "SaruKey — 端末を登録", Width = 680, Height = 360, StartPosition = FormStartPosition.CenterParent, MinimizeBox = false, MaximizeBox = false };
            var text = new TextBox { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 11), Text =
                $"接続するPC: {request.Name}\r\n\r\n相手PCの指紋:\r\n{request.Fingerprint}\r\n\r\nこのPCの指紋:\r\n{transport?.LocalFingerprint}\r\n\r\n両方のPCで指紋が一致していることを確認してください。\r\n登録した端末とは入力・クリップボード・ファイルを共有します。" };
            var controls = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 50, FlowDirection = FlowDirection.RightToLeft, Padding = new(8) };
            var accept = new Button { Text = "一致を確認して登録", AutoSize = true, DialogResult = DialogResult.OK };
            var reject = new Button { Text = "拒否", AutoSize = true, DialogResult = DialogResult.Cancel };
            controls.Controls.AddRange([reject, accept]); dialog.Controls.Add(text); dialog.Controls.Add(controls); dialog.CancelButton = reject;
            using var registration = pairingToken.Register(() => Ui(() => { if (!dialog.IsDisposed) dialog.Close(); }));
            completion.TrySetResult(dialog.ShowDialog(this) == DialogResult.OK);
        });
        return await completion.Task.WaitAsync(pairingToken);
    }
    private void SwitchTo(int n)
    {
        if (settings.Role != DeviceRole.Controller) return;
        lock (routeGate) router?.SwitchTo(n);
    }
    private void RefreshComputers()
    {
        computers.SuspendLayout(); computerNames.RemoveAll();
        foreach (var control in computers.Controls.Cast<Control>().ToArray()) control.Dispose();
        computers.Controls.Clear(); computerButtons.Clear();
        DeviceInfo[] devices; int active;
        lock (routeGate)
        {
            devices = settings.Role == DeviceRole.Client ? transport?.Peers.ToArray() ?? [] : router?.Devices.ToArray() ?? [];
            active = router?.ActiveSlot ?? 1;
        }
        for (int n = 1; n <= 4; n++)
        {
            int target = n;
            var d = devices.FirstOrDefault(p => p.Slot == n);
            bool thisPc = settings.Role == DeviceRole.Controller ? n == 1 : n == settings.ClientSlot;
            string name = thisPc ? settings.DeviceName + "（このPC）" : d?.Name ?? "未接続";
            string caption = n == 1 ? "操作元" : thisPc ? "このPC" : name.Length > 9 ? name[..8] + "…" : name;
            var button = new Button { Text = $"PC {n}  {caption}\nCtrl + Alt + {n}", Width = 178, Height = 68,
                Enabled = session != null && settings.Role == DeviceRole.Controller && (n == 1 || d != null),
                BackColor = active == n && settings.Role == DeviceRole.Controller ? Color.LightSkyBlue : SystemColors.Control };
            button.Click += (_, _) => SwitchTo(target); computers.Controls.Add(button); computerButtons[n] = button;
            computerNames.SetToolTip(button, name);
        }
        computers.ResumeLayout();
    }
    private void TogglePause()
    {
        if (receiverSession != null) { _ = SetReceiverPausedAsync(receiverStatus?.Paused != true); return; }
        if (session == null) return;
        if (!paused) SuspendController();
        else
        {
            if (input?.SessionAvailable != true) { Log("操作元の通常デスクトップに戻ってから再開してください。"); return; }
            lock (routeGate)
            {
                paused = false;
                settings.ClipboardEnabled = clipboardEnabled.Checked;
                _ = QueueControllerState();
            }
        }
        Log(paused ? "共有を一時停止しました。" : "共有を再開しました。"); UpdateControls();
    }
    private void SuspendController()
    {
        lock (routeGate)
        {
            paused = true;
            Interlocked.Increment(ref controllerClipboardGeneration);
            settings.ClipboardEnabled = false;
            _ = QueueControllerState();
            // Discard queued input from before the pause, while tagging ReturnLocal's Reset with the new generation.
            foreach (var peer in connectedPeers) peerEpochs[peer] = peerEpochs.GetValueOrDefault(peer) + 1;
            router?.ReturnLocal();
        }
        lock (receiveGate) input?.ReleaseAll();
    }

    // All callers hold routeGate: snapshot order is the same as pause/resume order. Each queued
    // update belongs to one transport lifetime; an old continuation cannot change a replacement.
    private Task QueueControllerState()
    {
        var target = transport; var lifetime = session; var backend = input;
        if (target == null || lifetime == null || backend == null) return Task.CompletedTask;
        var token = lifetime.Token;
        bool available = backend.SessionAvailable;
        bool ready = !paused && available;
        var state = new ReceiverState(++controllerStateEpoch, ready, !available,
            ready && settings.ClipboardEnabled, false, backend.Desktop,
            ready ? "操作元の共有を開始しました。" : "操作元の共有を停止しました。");
        return controllerStatePublication = PublishControllerStateAfterAsync(controllerStatePublication, target, lifetime, state, token);
    }
    private async Task PublishControllerStateAfterAsync(Task previous, PeerTransport target,
        CancellationTokenSource lifetime, ReceiverState state, CancellationToken token)
    {
        try
        {
            await previous.ConfigureAwait(false);
            if (token.IsCancellationRequested || !ReferenceEquals(transport, target) || !ReferenceEquals(session, lifetime)) return;
            // Core invalidates offers and closes bulk sockets before it publishes the state.
            await target.SetReceiverStateAsync(state, token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (!ReferenceEquals(transport, target) || !ReferenceEquals(session, lifetime)) return;
            // A failed stop announcement must not leave old transfers alive.
            lifetime.Cancel();
            try { await target.StopAsync().ConfigureAwait(false); } catch { }
            Log("共有状態を更新できないため接続を停止しました: " + ex.Message);
            Ui(async () => { if (ReferenceEquals(transport, target)) await StopAsync(); });
        }
    }
    private bool ControllerClipboardAllowed() => session is { IsCancellationRequested: false } && !paused &&
        settings.ClipboardEnabled && input?.SessionAvailable == true;
    private async Task ShareClipboardAsync(ClipboardContent content)
    {
        if (receiverSession != null) { await PublishReceiverClipboardAsync(content); return; }
        try { if (ControllerClipboardAllowed() && transport != null && session != null) await transport.SendClipboardAsync(content, cancellationToken: session.Token); }
        catch (OperationCanceledException) { }
        catch (Exception ex) { Log("共有できません: " + ex.Message); }
    }
    private async Task ApplyClipboardAsync(ClipboardContent content)
    {
        var generation = Interlocked.Read(ref controllerClipboardGeneration);
        var target = clipboard; var currentSession = session;
        try
        {
            if (target != null && currentSession != null && ControllerClipboardAllowed())
                await target.SetAsync(content, currentSession.Token, () => generation == Interlocked.Read(ref controllerClipboardGeneration) &&
                    ReferenceEquals(clipboard, target) && ControllerClipboardAllowed());
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { Log("クリップボードを更新できません: " + ex.Message); }
    }
    private async Task SendFileAsync()
    {
        using var picker = new OpenFileDialog { Title = "共有するファイル（100MBまで）", Multiselect = false };
        if (picker.ShowDialog(this) != DialogResult.OK) return;
        var file = new FileInfo(picker.FileName);
        if (file.Length > 100_000_000) { MessageBox.Show(this, "単一ファイル・100MBまで対応しています。", "SaruKey"); return; }
        await ShareClipboardAsync(new(ClipboardKind.File, FilePath: file.FullName, FileName: file.Name));
    }
    private async Task DiscoverAsync()
    {
        if (role.SelectedIndex == 0) { await DiscoverReceiversFromControllerAsync(); return; }
        discover.Enabled = false;
        try
        {
            var found = await DiscoveryService.DiscoverAsync(settings.DiscoveryPort, CancellationToken.None);
            // Discovery is advisory only; TLS pairing is still required.
            var candidates = found.ToArray();
            if (candidates.Length == 0) { Log("操作元が見つかりません。操作元で接続を開始するか、PC名・IPアドレスを直接指定してください。"); return; }
            using var dialog = new Form { Text = "操作元を選択", Width = 480, Height = 300, StartPosition = FormStartPosition.CenterParent };
            var list = new ListBox { Dock = DockStyle.Fill };
            foreach (var c in candidates) list.Items.Add($"{c.Name} — {c.Host}");
            list.SelectedIndex = 0;
            var select = new Button { Text = "選択", Dock = DockStyle.Bottom, DialogResult = DialogResult.OK, Height = 36 };
            dialog.Controls.Add(list); dialog.Controls.Add(select); dialog.AcceptButton = select;
            if (dialog.ShowDialog(this) == DialogResult.OK && list.SelectedIndex >= 0) host.Text = candidates[list.SelectedIndex].Host;
        }
        catch (Exception ex) { Log("端末を検索できません: " + ex.Message); }
        finally { UpdateControls(); }
    }
    private async Task StopAsync()
    {
        if (busy) return; busy = true; UpdateControls();
        try { await StopInternalAsync(); Log("停止しました。"); }
        finally { busy = false; UpdateControls(); RefreshComputers(); }
    }
    private async Task StopInternalAsync()
    {
        await DetachReceiverAsync();
        SuspendController();
        input?.SetRemoteCapture(false);
        lock (receiveGate) { clientConnected = false; input?.ReleaseAll(); }
        session?.Cancel(); outgoing?.Writer.TryComplete();
        if (transport != null) { await transport.StopAsync(); await transport.DisposeAsync(); transport = null; }
        if (sender != null) { try { await sender; } catch (OperationCanceledException) { } }
        clipboard?.Dispose(); input?.Dispose(); clipboard = null; input = null; router = null;
        session?.Dispose(); session = null; outgoing = null; sender = null; paused = false;
        lock (routeGate) connectedPeers.Clear();
        settings.ClipboardEnabled = clipboardEnabled.Checked;
        tray.Text = "SaruKey — 停止中";
    }
    private void ManageTrust()
    {
        if (settings.Role == DeviceRole.Client) { _ = ConfigureReceiverAsync(); return; }
        if (session != null) { MessageBox.Show(this, "登録の解除は接続を停止してから行ってください。", "SaruKey"); return; }
        using var dialog = new Form { Text = "登録端末を管理", Width = 640, Height = 340, StartPosition = FormStartPosition.CenterParent };
        var list = new ListBox { Dock = DockStyle.Fill };
        foreach (var d in settings.TrustedDevices) list.Items.Add($"{d.Name}  [{d.Id}]  PC {settings.SlotAssignments.GetValueOrDefault(d.Id, 0)}");
        var remove = new Button { Text = "選択した端末の登録を解除", Dock = DockStyle.Bottom, Height = 38 };
        remove.Click += (_, _) =>
        {
            int index = list.SelectedIndex; if (index < 0) return;
            var d = settings.TrustedDevices[index]; settings.TrustedDevices.RemoveAt(index); settings.SlotAssignments.Remove(d.Id); store.Save(settings); list.Items.RemoveAt(index);
        };
        dialog.Controls.Add(list); dialog.Controls.Add(remove); dialog.ShowDialog(this);
    }
    private async Task CheckUpdateAsync()
    {
        if (receiverConfigurationOpen)
        { MessageBox.Show(this, "接続先の管理者設定画面を閉じてから更新してください。", "SaruKey — 更新"); return; }
        if (updaterBusy) return; updaterBusy = true; updateMenu.Enabled = false;
        using var cancellation = new CancellationTokenSource(); updateCancellation = cancellation;
        try
        {
            Log("新しいバージョンを確認しています…");
            using var service = new GitHubUpdateService();
            var result = await service.CheckAsync(Version, cancellation.Token);
            if (result.Status != UpdateCheckStatus.UpdateAvailable || result.Release == null)
            { Log(result.Message); MessageBox.Show(this, result.Message, "SaruKey — 更新確認"); return; }
            var release = result.Release;
            var notes = release.ReleaseNotes.Length > 1800 ? release.ReleaseNotes[..1800] + "…" : release.ReleaseNotes;
            if (MessageBox.Show(this, $"新しいバージョン {release.Version} があります。\n現在: {Version}\n\n{notes}\n\n更新しますか？ 管理者承認後に自動で更新し、SaruKeyを再起動します。", "SaruKey — 更新", MessageBoxButtons.YesNo, MessageBoxIcon.Information) != DialogResult.Yes) return;
            using var progressDialog = new Form { Text = "SaruKey — 更新をダウンロード", Width = 520, Height = 150, StartPosition = FormStartPosition.CenterParent, ControlBox = false };
            var progressLabel = new Label { Dock = DockStyle.Fill, Padding = new(16), Text = "ダウンロードを開始しています…" };
            var cancel = new Button { Dock = DockStyle.Bottom, Height = 36, Text = "キャンセル" }; cancel.Click += (_, _) => cancellation.Cancel();
            progressDialog.Controls.Add(progressLabel); progressDialog.Controls.Add(cancel); progressDialog.Show(this);
            InstallerDownload downloaded;
            try
            {
                downloaded = await service.DownloadInstallerAsync(release, new Progress<UpdateDownloadProgress>(p =>
                { if (!progressLabel.IsDisposed) progressLabel.Text = $"{p.Phase}\n{p.BytesReceived:N0} / {p.TotalBytes:N0} バイト"; }), cancellation.Token);
            }
            finally { progressDialog.Close(); }
            cancellation.Token.ThrowIfCancellationRequested();
            if (exiting) return;
            // Keep the receiver alive until Windows has completed the elevation prompt.
            UpdateInstaller.Launch(downloaded);
            busy = true; UpdateControls();
            await ExitAsync();
        }
        catch (OperationCanceledException) { Log("更新をキャンセルしました。"); }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223) { Log("管理者承認をキャンセルしました。SaruKeyは終了していません。"); }
        catch (Exception ex) { Log("更新できません: " + ex.Message); MessageBox.Show(this, ex.Message, "SaruKey — 更新できません", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        finally { updaterBusy = false; busy = false; updateCancellation = null; if (!IsDisposed) { updateMenu.Enabled = true; UpdateControls(); } }
    }
    private void ShowHelp() => MessageBox.Show(this,
        "1. 操作元で「操作元（PC 1）」を選び、共通キーに自分で決めた英数字1〜12文字を入力します。「生成」も使えます。大文字・小文字は区別します。\n" +
        "2. 接続先で「設定 → 接続先サービスを設定・端末登録…」を開き、同じ共通キーを入力します。「手動指定」を空欄にして「保存して受信を開始」を選びます。\n" +
        "3. 接続先に「新しい操作元の登録待ち：残り…」が表示されたら、操作元の「接続先を探す」からPCと番号2〜4を選んで接続します。登録受付は5分間です。\n" +
        "4. 検索で見つからない場合は、操作元の「IPアドレスで接続…」に接続先のIPv4を入力し、PCと番号を選びます。pingだけでなく、SaruKeyのUDP/TCP通信が許可されている必要があります。\n" +
        "5. 登録済みのPCはLAN内で自動的に再発見・再接続します。IP指定した接続先は接続を続けている間だけ記憶します。停止・アプリ再起動後は、検索できなければIPを再指定してください。\n\n" +
        "Ctrl + Alt + 1：操作元へ戻る\nCtrl + Alt + 2 / 3 / 4：各PCへ切替\n画面端からも切り替えられます。\n\n" +
        "文字・画像・単一ファイル（100MBまで）をコピーして別PCで貼り付けできます。ファイルは転送完了を待って貼り付けてください。\n\n" +
        "見つからない場合は、接続先の「手動指定」が空欄か、両PCが同じLANのプライベート／ドメインネットワークかを確認してください。TCP 47121・47122、検索はUDP 47123を使用します。\n\n" +
        "接続先はサービスでログイン・ロック・UAC画面の入力を受け付けます。操作元をロックした場合は手動で共有を再開してください。\n" +
        "Ctrl + Alt + End：接続先へCtrl + Alt + Deleteを送信（Windowsの許可設定が必要）。\n\n" +
        "更新は「ヘルプ → 更新を確認」から行えます。閉じるボタンは通知領域へ格納し、終了はメニューから行います。",
        "SaruKey — 使い方");
    private void ShowSettings() { Show(); WindowState = FormWindowState.Normal; Activate(); }
    private async Task ExitAsync()
    {
        if (exiting) return;
        updateCancellation?.Cancel();
        exiting = true; await StopInternalAsync(); tray.Visible = false; tray.Dispose(); Close();
    }
}
