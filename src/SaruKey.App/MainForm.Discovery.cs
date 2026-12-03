using SaruKey.Core.Networking;

namespace SaruKey.App;

internal sealed partial class MainForm
{
    private async Task DiscoverReceiversFromControllerAsync()
    {
        if (discovering) return;
        discovering = true; UpdateControls();
        try
        {
            if (session == null) await StartAsync();
            var activeTransport = transport;
            var activeSession = session;
            if (activeTransport == null || activeSession == null || paused) return;
            if (string.IsNullOrWhiteSpace(settings.SharedKey))
            { Log("接続を停止して共通キーを入力し、接続先の管理者設定にも同じキーを登録してください。「生成」も利用できます。"); return; }
            var token = activeSession.Token;
            Log("LAN内の接続先を探しています…");
            var candidates = (await DiscoveryService.DiscoverReceiversAsync(settings.DiscoveryPort, token))
                .Where(p => p.DeviceId != settings.DeviceId).ToArray();
            if (candidates.Length == 0)
            { Log("接続先が見つかりません。接続先の管理者設定で「手動指定」を空欄にして受信を開始してください。両PCが同じLAN（プライベート／ドメイン）かも確認してください。"); return; }

            // Read the atomically saved snapshot, not the live transport's mutable assignments.
            var assignments = store.Load().SlotAssignments;
            using var dialog = new Form { Text = "接続先を選択", Width = 620, Height = 370,
                StartPosition = FormStartPosition.CenterParent, MinimizeBox = false, MaximizeBox = false };
            var hint = new Label { Text = "接続先にも同じ共通キーを設定してください。初回は接続先の管理者設定で登録待ちを開始します。",
                Dock = DockStyle.Top, Height = 60, Padding = new(10) };
            var list = new ListBox { Dock = DockStyle.Fill };
            var choices = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 80 };
            var connect = new Button { Text = "接続", AutoSize = true, DialogResult = DialogResult.OK };
            var cancel = new Button { Text = "閉じる", AutoSize = true, DialogResult = DialogResult.Cancel };
            var row = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 54, Padding = new(10) };
            row.Controls.AddRange([new Label { Text = "接続先のPC番号", AutoSize = true, Padding = new(0, 6, 0, 0) }, choices, connect, cancel]);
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
                    : peer.AlreadyConnected ? "このPCは接続中です。別の操作元で使用中の場合は、先にその接続を停止してください。"
                    : "接続先にも同じ共通キーを設定してください。初回は接続先の管理者設定で登録待ちを開始します。";
            };
            dialog.Controls.Add(list); dialog.Controls.Add(hint); dialog.Controls.Add(row);
            dialog.AcceptButton = connect; dialog.CancelButton = cancel; list.SelectedIndex = 0;
            using var canceled = token.Register(() => Ui(() => { if (!dialog.IsDisposed) dialog.Close(); }));
            if (dialog.ShowDialog(this) != DialogResult.OK || choices.SelectedItem is not int slotNumber) return;
            if (token.IsCancellationRequested || !ReferenceEquals(transport, activeTransport) || paused || input?.SessionAvailable != true) return;
            var selected = candidates[list.SelectedIndex];
            Log(selected.Name + " に接続しています…");
            var result = await activeTransport.ConnectDiscoveredReceiverAsync(selected, slotNumber, token);
            Log(result.Message);
        }
        catch (OperationCanceledException) { }
        catch (Exception e) { Log("接続先を検索・接続できません: " + e.Message); }
        finally { discovering = false; UpdateControls(); }
    }
}
