using SaruKey.Core;
using SaruKey.Core.Networking;
using SaruKey.Core.Services;

namespace SaruKey.App;

/// <summary>Explicitly elevated UI; normal tray clients cannot approve machine-level trust.</summary>
internal sealed class ReceiverConfigurationForm : Form
{
    private readonly TextBox device = new() { Text = Environment.MachineName, Dock = DockStyle.Fill };
    private readonly TextBox host = new() { Dock = DockStyle.Fill, PlaceholderText = "空欄で自動接続（従来の手動接続だけ入力）" };
    private readonly SharedKeyEditor sharedKey = new();
    private readonly NumericUpDown slot = new() { Minimum = 2, Maximum = 4, Value = 2, Dock = DockStyle.Fill };
    private readonly CheckBox sharing = new() { Text = "通常デスクトップでクリップボード・ファイル共有を許可", Checked = true, AutoSize = true };
    private readonly CheckBox signedTcp = new() { Text = "平文TCP（暗号化なし・両PCで有効にする）", AutoSize = true };
    private readonly Label fingerprint = new() { Dock = DockStyle.Fill, AutoSize = true, MaximumSize = new(690, 0) };
    private readonly Label status = new() { Dock = DockStyle.Fill, AutoSize = true };
    private readonly Label registration = new() { Dock = DockStyle.Fill, AutoSize = true };
    private readonly Button save = new() { Text = "保存して受信を開始", AutoSize = true };
    private readonly Button allowRegistration = new() { Text = "登録待ちを開始（5分）", AutoSize = true, Enabled = false };
    private readonly ListBox peers = new() { Dock = DockStyle.Fill };
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 800 };
    private readonly CancellationTokenSource stop = new();
    private readonly CancellationToken stopToken;
    private readonly ReceiverConfigurationDefaults? defaults;
    private readonly HashSet<string> displayed = [];
    private ReceiverStatus? latest;
    private bool polling, initialized, saving;
    private string savedSharedKey = "";

    public ReceiverConfigurationForm(ReceiverConfigurationDefaults? defaults = null)
    {
        this.defaults = defaults; stopToken = stop.Token;
        if (defaults != null)
        { device.Text = defaults.DeviceName; host.Text = defaults.ControllerHost; slot.Value = defaults.ClientSlot; sharing.Checked = defaults.ClipboardEnabled; }
        Text = "SaruKey — 接続先の管理者設定"; Size = new(820, 790); MinimumSize = new(740, 720);
        StartPosition = FormStartPosition.CenterScreen; Font = new Font("Yu Gothic UI", 10);
        var table = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new(18), ColumnCount = 2, RowCount = 11 };
        table.ColumnStyles.Add(new(SizeType.Absolute, 155)); table.ColumnStyles.Add(new(SizeType.Percent, 100));
        var explanation = new Label { Text = "操作元と同じ共通キー（英数字1〜12文字）を入力してください。\n「手動指定」を空欄にして「保存して受信を開始」を選び、操作元から検索します。\n登録した操作元は、このPCのログイン・ロック・UAC画面も操作できます。", AutoSize = true, Dock = DockStyle.Fill };
        table.Controls.Add(explanation, 0, 0); table.SetColumnSpan(explanation, 2);
        table.Controls.Add(new Label { Text = "このPCの名前", AutoSize = true }, 0, 1); table.Controls.Add(device, 1, 1);
        table.Controls.Add(new Label { Text = "共通キー", AutoSize = true }, 0, 2); table.Controls.Add(sharedKey, 1, 2);
        table.Controls.Add(new Label { Text = "手動指定（任意）", AutoSize = true }, 0, 3); table.Controls.Add(host, 1, 3);
        table.Controls.Add(new Label { Text = "手動接続時の番号", AutoSize = true }, 0, 4); table.Controls.Add(slot, 1, 4);
        var options = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        options.Controls.AddRange([sharing, signedTcp]);
        table.Controls.Add(options, 0, 5); table.SetColumnSpan(options, 2);
        table.Controls.Add(registration, 0, 6); table.SetColumnSpan(registration, 2);
        table.Controls.Add(fingerprint, 0, 7); table.SetColumnSpan(fingerprint, 2);
        table.Controls.Add(peers, 0, 8); table.SetColumnSpan(peers, 2);
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
        var forget = new Button { Text = "選択した登録を解除", AutoSize = true };
        var disable = new Button { Text = "受信を無効化（操作元に変更）", AutoSize = true };
        actions.Controls.AddRange([save, allowRegistration, forget, disable]); table.Controls.Add(actions, 0, 9); table.SetColumnSpan(actions, 2);
        table.Controls.Add(status, 0, 10); table.SetColumnSpan(status, 2);
        foreach (var height in new[] { 78, 38, 42, 38, 38, 64, 52, 62 }) table.RowStyles.Add(new(SizeType.Absolute, height));
        table.RowStyles.Add(new(SizeType.Percent, 100)); table.RowStyles.Add(new(SizeType.AutoSize)); table.RowStyles.Add(new(SizeType.Absolute, 52));
        Controls.Add(table);
        save.Click += async (_, _) => await ConfigureAsync();
        allowRegistration.Click += async (_, _) =>
        {
            try
            {
                if (SharedConnectionKey.Normalize(sharedKey.Key) != savedSharedKey)
                { status.Text = "共通キーを変更した場合は、先に「保存して受信を開始」を選んでください。"; return; }
                if (latest?.Settings is { } saved && signedTcp.Checked != saved.UseSignedTcp)
                { status.Text = "通信方式を変更した場合は、先に「保存して受信を開始」を選んでください。"; return; }
                await ChangeAsync(new(ReceiverOperation.AllowSharedKeyPairing));
            }
            catch (ArgumentException) { status.Text = "共通キーを確認してください。"; }
        };
        forget.Click += async (_, _) =>
        {
            if (latest?.Settings is not { } config || peers.SelectedIndex < 0 || peers.SelectedIndex >= config.TrustedDevices.Count) return;
            await ChangeAsync(new(ReceiverOperation.ForgetPeer, PeerId: config.TrustedDevices[peers.SelectedIndex].Id));
        };
        disable.Click += async (_, _) => await ChangeAsync(new(ReceiverOperation.Disable));
        timer.Tick += async (_, _) => await PollAsync();
        Shown += async (_, _) => { await PollAsync(); if (!IsDisposed) timer.Start(); };
        FormClosed += (_, _) => { timer.Stop(); timer.Dispose(); stop.Cancel(); stop.Dispose(); };
        UpdateRegistration();
    }

    private async Task ConfigureAsync()
    {
        if (saving) return;
        if (string.IsNullOrWhiteSpace(device.Text) || device.Text.Length > 80 || host.Text.Length > 253)
        { status.Text = "PC名と手動指定の内容を確認してください。"; return; }
        string key;
        try { key = SharedConnectionKey.Normalize(sharedKey.Key); }
        catch (ArgumentException e) { status.Text = e.Message; return; }
        if (key.Length == 0 && string.IsNullOrWhiteSpace(host.Text))
        { status.Text = "自動接続には、操作元と同じ共通キーを設定してください。"; return; }
        var current = latest?.Configured == true ? latest.Settings : null;
        var settings = new AppSettings
        {
            Role = DeviceRole.Client, DeviceName = device.Text.Trim(), ControllerHost = host.Text.Trim(),
            ClientSlot = (int)slot.Value, ClipboardEnabled = sharing.Checked, SharedKey = key, UseSignedTcp = signedTcp.Checked,
            ControlPort = current?.ControlPort ?? defaults?.ControlPort ?? 47121,
            BulkPort = current?.BulkPort ?? defaults?.BulkPort ?? 47122,
            DiscoveryPort = current?.DiscoveryPort ?? defaults?.DiscoveryPort ?? 47123
        };
        if (await ChangeAsync(new(ReceiverOperation.Configure, settings))) savedSharedKey = key;
    }

    private async Task<bool> ChangeAsync(ReceiverRequest request)
    {
        if (saving || stopToken.IsCancellationRequested) return false; saving = true; UpdateRegistration();
        try
        {
            var response = await MainForm.ReceiverRequestAsync(request, stopToken);
            if (!IsDisposed)
            { status.Text = response.Message; if (response.Status != null) latest = response.Status; }
            return response.Success;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException or UnauthorizedAccessException)
        { if (!IsDisposed) status.Text = ex.Message; return false; }
        finally { saving = false; if (!IsDisposed) UpdateRegistration(); }
    }

    private async Task PollAsync()
    {
        if (polling || saving || stopToken.IsCancellationRequested) return; polling = true;
        try
        {
            var response = await MainForm.ReceiverRequestAsync(new(ReceiverOperation.Query), stopToken);
            if (IsDisposed || response.Status == null) return;
            latest = response.Status;
            fingerprint.Text = "このPCの確認用指紋:\n" + latest.Fingerprint;
            if (!initialized && latest.Configured && latest.Settings is { } config)
            {
                device.Text = config.DeviceName; host.Text = config.ControllerHost; slot.Value = Math.Clamp(config.ClientSlot, 2, 4);
                sharing.Checked = config.ClipboardEnabled; sharedKey.Key = config.SharedKey; savedSharedKey = config.SharedKey;
                signedTcp.Checked = config.UseSignedTcp;
            }
            initialized = true;
            UpdateRegistration();
            var names = latest.Settings?.TrustedDevices.Select(d => $"{d.Name}  [{d.Id}]").ToArray() ?? [];
            if (!peers.Items.Cast<string>().SequenceEqual(names)) { peers.Items.Clear(); peers.Items.AddRange(names); }
            foreach (var pending in latest.PendingPairings)
            {
                if (IsDisposed || stopToken.IsCancellationRequested) break;
                if (!displayed.Add(pending.Id)) continue;
                var accepted = MessageBox.Show(this,
                    $"操作元: {pending.Name}\n\n相手の指紋:\n{pending.Fingerprint}\n\nこのPCの指紋:\n{latest.Fingerprint}\n\n両PCで指紋が一致していますか？登録するとログイン・管理者画面の操作も許可します。",
                    "操作元を登録", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
                await ChangeAsync(new(ReceiverOperation.PairingDecision, PairingId: pending.Id, Approved: accepted));
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException or UnauthorizedAccessException)
        { if (!IsDisposed) status.Text = "受信サービスを確認できません。インストーラで導入してください。"; }
        finally { polling = false; }
    }

    private void UpdateRegistration()
    {
        save.Enabled = !saving;
        sharedKey.ReadOnly = saving;
        signedTcp.Enabled = !saving;
        allowRegistration.Enabled = !saving && latest is { Configured: true, SharedKeyConfigured: true, Paused: false,
            State: { Ready: true, SecureDesktop: false } };
        registration.Text = latest switch
        {
            { Configured: true, Running: false } => "受信が動作していません。「保存して受信を開始」で再開し、下部の状態を確認してください。",
            { Paused: true } => "受信を停止中です。「保存して受信を開始」で受信と登録待ちを再開してください。",
            { SharedKeyConfigured: true, State.SecureDesktop: true } => "保護画面中は新しい操作元を登録できません。登録済みのPCだけが接続できます。",
            { SharedKeyConfigured: true, State.Ready: false } value => "入力サービスの準備待ちです。準備ができるまで新しい操作元を登録できません。\n" + value.State.Message,
            { SharedKeyConfigured: true, Settings.ControllerHost.Length: > 0 } => "手動指定のホストが設定されています。操作元から検索するには「手動指定」を空欄にして保存してください。",
            { SharedKeyConfigured: true, PairingSecondsRemaining: > 0 } value =>
                $"新しい操作元の登録待ち：残り {value.PairingSecondsRemaining / 60}:{value.PairingSecondsRemaining % 60:00}（通常デスクトップのみ）\n操作元の「接続先を探す」から、このPCを選んでください。",
            { SharedKeyConfigured: true } => "新しい操作元を登録するには、通常デスクトップで「登録待ちを開始（5分）」を選びます。\n登録済みのPCは、登録待ちが終わっても再接続できます。",
            _ => "共通キーを保存すると、通常デスクトップで5分間の登録待ちを開始します。\nキーを使わない従来の手動接続では、両PCで指紋を確認してください。"
        };
    }
}
