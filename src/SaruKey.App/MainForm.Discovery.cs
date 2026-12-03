using SaruKey.Core.Networking;

namespace SaruKey.App;

internal sealed partial class MainForm
{
    private async Task ConnectReceiverByAddressAsync()
    {
        if (discovering || busy || paused || receiverSession != null || role.SelectedIndex != 0) return;
        using var dialog = new Form { Icon = AppIcon.Shared, Text = "IPアドレスで接続", Width = 540, Height = 230,
            StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog,
            MinimizeBox = false, MaximizeBox = false, Font = Font };
        var explanation = new Label { Text = "slaveのIPv4アドレスを入力してください。\nslaveでは同じ共通キーを保存し、受信を開始します。",
            Dock = DockStyle.Top, Height = 84, Padding = new(12) };
        var address = new TextBox { Dock = DockStyle.Top, PlaceholderText = "例: 192.168.0.10", MaxLength = 64 };
        var addressPanel = new Panel { Dock = DockStyle.Fill, Padding = new(12, 0, 12, 0) };
        addressPanel.Controls.Add(address);
        var find = new Button { Text = "slaveを確認", AutoSize = true, DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "キャンセル", AutoSize = true, DialogResult = DialogResult.Cancel };
        var actions = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 48, Padding = new(12, 4, 12, 4) };
        actions.Controls.AddRange([find, cancel]);
        dialog.Controls.Add(addressPanel); dialog.Controls.Add(explanation); dialog.Controls.Add(actions);
        dialog.AcceptButton = find; dialog.CancelButton = cancel;
        dialog.Shown += (_, _) => address.Focus();
        if (dialog.ShowDialog(this) == DialogResult.OK) await DiscoverReceiversFromControllerAsync(address.Text);
    }

    private async Task DiscoverReceiversFromControllerAsync(string? address = null)
    {
        if (discovering || role.SelectedIndex != 0) return;
        discovering = true; UpdateControls();
        try
        {
            if (session == null) await StartAsync();
            var activeTransport = transport;
            var activeSession = session;
            if (activeTransport == null || activeSession == null || paused) return;
            if (string.IsNullOrWhiteSpace(settings.SharedKey))
            { Log("接続を停止して共通キーを入力し、slaveの管理者設定にも同じキーを登録してください。「生成」も利用できます。"); return; }
            var token = activeSession.Token;
            DiscoveredReceiver[] candidates;
            if (address is null)
            {
                Log("LAN内のslaveを探しています…");
                candidates = (await DiscoveryService.DiscoverReceiversAsync(settings.DiscoveryPort, token))
                    .Where(p => p.DeviceId != settings.DeviceId).ToArray();
            }
            else
            {
                Log("指定したIPアドレスのslaveを確認しています…");
                var found = await DiscoveryService.DiscoverReceiverAtAsync(address, settings.DiscoveryPort, token);
                candidates = found is not null && found.DeviceId != settings.DeviceId ? [found] : [];
            }
            if (candidates.Length == 0)
            {
                Log(address is null
                    ? "slaveが見つかりません。slaveの管理者設定で受信を開始してください。両PCが同じLAN（プライベート／ドメイン）かも確認してください。"
                    : "指定したIPアドレスから応答がありません。slaveで受信を開始し、UDP " + settings.DiscoveryPort + " の通信許可とIPアドレスを確認してください。");
                return;
            }

            // Read the atomically saved snapshot, not the live transport's mutable assignments.
            var assignments = store.Load().SlotAssignments;
            using var dialog = new Form { Icon = AppIcon.Shared, Text = "slaveを選択", Width = 620, Height = 370,
                StartPosition = FormStartPosition.CenterParent, MinimizeBox = false, MaximizeBox = false };
            var hint = new Label { Text = "slaveにも同じ共通キーを設定してください。初回はslaveの管理者設定で登録待ちを開始します。",
                Dock = DockStyle.Top, Height = 60, Padding = new(10) };
            var list = new ListBox { Dock = DockStyle.Fill };
            var choices = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 80 };
            var connect = new Button { Text = "接続", AutoSize = true, DialogResult = DialogResult.OK };
            var cancel = new Button { Text = "閉じる", AutoSize = true, DialogResult = DialogResult.Cancel };
            var row = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 54, Padding = new(10) };
            row.Controls.AddRange([new Label { Text = "slaveのPC番号", AutoSize = true, Padding = new(0, 6, 0, 0) }, choices, connect, cancel]);
            foreach (var peer in candidates)
            {
                var connected = activeTransport.Peers.Any(p => p.Id == peer.DeviceId);
                var suffix = connected ? "（接続済み）" : peer.AlreadyConnected ? "（使用中）" : "";
                list.Items.Add(peer.Name + suffix);
            }
            list.SelectedIndexChanged += (_, _) =>
            {
                choices.Items.Clear();
                if (list.SelectedIndex < 0) { connect.Enabled = false; return; }
                var peer = candidates[list.SelectedIndex];
                foreach (var number in Enumerable.Range(2, 3).Where(n =>
                    !assignments.Any(p => p.Key != peer.DeviceId && p.Value == n) &&
                    !activeTransport.Peers.Any(p => p.Id != peer.DeviceId && p.Slot == n)))
                    if (!assignments.TryGetValue(peer.DeviceId, out var saved) || saved == number) choices.Items.Add(number);
                if (choices.Items.Count > 0) choices.SelectedIndex = 0;
                connect.Enabled = choices.Items.Count > 0 && !peer.AlreadyConnected && !activeTransport.Peers.Any(p => p.Id == peer.DeviceId);
                hint.Text = choices.Items.Count == 0
                    ? "空いているPC番号がありません。接続を停止し、「設定 → 登録端末を管理」で不要な登録を解除してください。"
                    : peer.AlreadyConnected ? "このPCは接続中です。別のmasterで使用中の場合は、先にその接続を停止してください。"
                    : "slaveにも同じ共通キーを設定してください。初回はslaveの管理者設定で登録待ちを開始します。";
            };
            dialog.Controls.Add(list); dialog.Controls.Add(hint); dialog.Controls.Add(row);
            dialog.AcceptButton = connect; dialog.CancelButton = cancel; list.SelectedIndex = 0;
            using var canceled = token.Register(() => Ui(() => { if (!dialog.IsDisposed) dialog.Close(); }));
            if (dialog.ShowDialog(this) != DialogResult.OK || choices.SelectedItem is not int slotNumber) return;
            if (token.IsCancellationRequested || !ReferenceEquals(transport, activeTransport) || paused || input?.SessionAvailable != true) return;
            var selected = candidates[list.SelectedIndex];
            Log(selected.Name + " に接続しています…");
            var result = address is null
                ? await activeTransport.ConnectDiscoveredReceiverAsync(selected, slotNumber, token)
                : await activeTransport.ConnectReceiverAtAsync(selected, slotNumber, token);
            Log(result.Message);
        }
        catch (OperationCanceledException) { }
        catch (Exception e) { Log("slaveを検索・接続できません: " + e.Message); }
        finally { discovering = false; UpdateControls(); }
    }
}
