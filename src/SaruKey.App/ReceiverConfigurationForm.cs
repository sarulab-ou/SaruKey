using SaruKey.Core;
using SaruKey.Core.Services;

namespace SaruKey.App;

/// <summary>Explicitly elevated UI; normal tray clients cannot approve machine-level trust.</summary>
internal sealed class ReceiverConfigurationForm : Form
{
    private readonly TextBox device = new() { Text = Environment.MachineName, Dock = DockStyle.Fill };
    private readonly TextBox host = new() { Dock = DockStyle.Fill, PlaceholderText = "操作元のPC名 または IPアドレス" };
    private readonly NumericUpDown slot = new() { Minimum = 2, Maximum = 4, Value = 2, Dock = DockStyle.Fill };
    private readonly CheckBox sharing = new() { Text = "通常デスクトップでクリップボード・ファイル共有を許可", Checked = true, AutoSize = true };
    private readonly Label fingerprint = new() { Dock = DockStyle.Fill, AutoSize = true, MaximumSize = new(690, 0) };
    private readonly Label status = new() { Dock = DockStyle.Fill, AutoSize = true };
    private readonly ListBox peers = new() { Dock = DockStyle.Fill };
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 800 };
    private readonly CancellationTokenSource stop = new();
    private readonly CancellationToken stopToken;
    private readonly ReceiverConfigurationDefaults? defaults;
    private readonly HashSet<string> displayed = [];
    private ReceiverStatus? latest;
    private bool polling, initialized, saving;

    public ReceiverConfigurationForm(ReceiverConfigurationDefaults? defaults = null)
    {
        this.defaults = defaults; stopToken = stop.Token;
        if (defaults != null)
        { device.Text = defaults.DeviceName; host.Text = defaults.ControllerHost; slot.Value = defaults.ClientSlot; sharing.Checked = defaults.ClipboardEnabled; }
        Text = "SaruKey — 接続先の管理者設定"; Size = new(760, 620); MinimumSize = new(700, 580);
        StartPosition = FormStartPosition.CenterScreen; Font = new Font("Yu Gothic UI", 10);
        var table = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new(18), ColumnCount = 2, RowCount = 9 };
        table.ColumnStyles.Add(new(SizeType.Absolute, 145)); table.ColumnStyles.Add(new(SizeType.Percent, 100));
        var explanation = new Label { Text = "登録した操作元は、このPCのログイン・ロック・UAC画面を操作できます。\n初回は両PCの指紋を照合してから登録してください。", AutoSize = true, Dock = DockStyle.Fill };
        table.Controls.Add(explanation, 0, 0); table.SetColumnSpan(explanation, 2);
        table.Controls.Add(new Label { Text = "このPCの名前", AutoSize = true }, 0, 1); table.Controls.Add(device, 1, 1);
        table.Controls.Add(new Label { Text = "操作元", AutoSize = true }, 0, 2); table.Controls.Add(host, 1, 2);
        table.Controls.Add(new Label { Text = "PC番号", AutoSize = true }, 0, 3); table.Controls.Add(slot, 1, 3);
        table.Controls.Add(sharing, 0, 4); table.SetColumnSpan(sharing, 2);
        table.Controls.Add(fingerprint, 0, 5); table.SetColumnSpan(fingerprint, 2);
        table.Controls.Add(peers, 0, 6); table.SetColumnSpan(peers, 2);
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
        var save = new Button { Text = "保存して受信を開始", AutoSize = true };
        var forget = new Button { Text = "選択した登録を解除", AutoSize = true };
        var disable = new Button { Text = "受信を無効化（操作元に変更）", AutoSize = true };
        actions.Controls.AddRange([save, forget, disable]); table.Controls.Add(actions, 0, 7); table.SetColumnSpan(actions, 2);
        table.Controls.Add(status, 0, 8); table.SetColumnSpan(status, 2);
        for (var i = 0; i < 9; i++) table.RowStyles.Add(i == 6 ? new(SizeType.Percent, 100) : new(SizeType.Absolute, i is 0 or 5 ? 62 : 42));
        Controls.Add(table);
        save.Click += async (_, _) => await ConfigureAsync();
        forget.Click += async (_, _) =>
        {
            if (latest?.Settings is not { } config || peers.SelectedIndex < 0 || peers.SelectedIndex >= config.TrustedDevices.Count) return;
            await ChangeAsync(new(ReceiverOperation.ForgetPeer, PeerId: config.TrustedDevices[peers.SelectedIndex].Id));
        };
        disable.Click += async (_, _) => await ChangeAsync(new(ReceiverOperation.Disable));
        timer.Tick += async (_, _) => await PollAsync();
        Shown += async (_, _) => { await PollAsync(); if (!IsDisposed) timer.Start(); };
        FormClosed += (_, _) => { timer.Stop(); timer.Dispose(); stop.Cancel(); stop.Dispose(); };
    }

    private async Task ConfigureAsync()
    {
        if (saving) return;
        if (string.IsNullOrWhiteSpace(device.Text) || device.Text.Length > 80 || string.IsNullOrWhiteSpace(host.Text) || host.Text.Length > 255)
        { status.Text = "PC名と操作元を入力してください。"; return; }
        var current = latest?.Configured == true ? latest.Settings : null;
        var settings = new AppSettings
        {
            Role = DeviceRole.Client, DeviceName = device.Text.Trim(), ControllerHost = host.Text.Trim(),
            ClientSlot = (int)slot.Value, ClipboardEnabled = sharing.Checked,
            ControlPort = current?.ControlPort ?? defaults?.ControlPort ?? 47121,
            BulkPort = current?.BulkPort ?? defaults?.BulkPort ?? 47122,
            DiscoveryPort = current?.DiscoveryPort ?? defaults?.DiscoveryPort ?? 47123
        };
        await ChangeAsync(new(ReceiverOperation.Configure, settings));
    }

    private async Task ChangeAsync(ReceiverRequest request)
    {
        if (saving) return; saving = true;
        try { var response = await MainForm.ReceiverRequestAsync(request, stopToken); if (!IsDisposed) status.Text = response.Message; }
        catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException or UnauthorizedAccessException) { if (!IsDisposed) status.Text = ex.Message; }
        finally { saving = false; }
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
            { device.Text = config.DeviceName; host.Text = config.ControllerHost; slot.Value = Math.Clamp(config.ClientSlot, 2, 4); sharing.Checked = config.ClipboardEnabled; }
            initialized = true;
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
}
