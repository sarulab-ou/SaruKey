using SaruKey.Core.Updates;

namespace SaruKey.App;

internal sealed class UpdateDownloadForm : Form
{
    private const double BytesPerMegabyte = 1_000_000;
    private readonly CancellationTokenSource cancellation;
    private readonly Font headingFont;
    private readonly Label phase = new() { Text = "ダウンロードを準備中…", TextAlign = ContentAlignment.MiddleLeft };
    private readonly Label amount = new() { TextAlign = ContentAlignment.MiddleLeft };
    private readonly Label percent = new() { TextAlign = ContentAlignment.MiddleRight };
    private readonly ProgressBar bar = new()
    {
        AccessibleName = "ダウンロードの進捗",
        Style = ProgressBarStyle.Marquee
    };
    private readonly Button cancel = new() { Text = "キャンセル", Size = new(104, 32), UseVisualStyleBackColor = true };

    public UpdateDownloadForm(string version, CancellationTokenSource cancellation, Font font)
    {
        this.cancellation = cancellation;
        Text = "SaruKey — 更新";
        Icon = AppIcon.Shared;
        Font = font;
        AutoScaleDimensions = new(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new(464, 190);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        ShowInTaskbar = false;
        MinimizeBox = false;
        MaximizeBox = false;

        headingFont = new(font.FontFamily, 15, FontStyle.Bold);
        var heading = new Label { Text = $"バージョン {version} に更新", Font = headingFont, TextAlign = ContentAlignment.MiddleLeft };
        var content = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, Padding = new(24, 18, 24, 8),
            BackColor = SystemColors.Window, ForeColor = SystemColors.WindowText,
            ColumnCount = 2, RowCount = 4
        };
        content.ColumnStyles.Add(new(SizeType.Percent, 75));
        content.ColumnStyles.Add(new(SizeType.Percent, 25));
        content.RowStyles.Add(new(SizeType.Absolute, 36));
        content.RowStyles.Add(new(SizeType.Absolute, 28));
        content.RowStyles.Add(new(SizeType.Absolute, 12));
        content.RowStyles.Add(new(SizeType.Percent, 100));
        content.Controls.Add(heading, 0, 0);
        content.Controls.Add(phase, 0, 1);
        content.Controls.Add(bar, 0, 2);
        content.Controls.Add(amount, 0, 3);
        content.Controls.Add(percent, 1, 3);
        foreach (Control control in content.Controls)
        {
            control.Dock = DockStyle.Fill;
            control.Margin = Padding.Empty;
        }
        content.SetColumnSpan(heading, 2);
        content.SetColumnSpan(phase, 2);
        content.SetColumnSpan(bar, 2);

        var footer = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom, Height = 52, Padding = new(24, 9, 24, 0),
            FlowDirection = FlowDirection.RightToLeft, WrapContents = false
        };
        cancel.Margin = Padding.Empty;
        cancel.Click += (_, _) => CancelDownload();
        footer.Controls.Add(cancel);
        Controls.Add(content);
        Controls.Add(footer);
        CancelButton = cancel;
        cancel.DialogResult = DialogResult.None;
    }

    public void Report(UpdateDownloadProgress update)
    {
        if (IsDisposed || cancellation.IsCancellationRequested) return;

        phase.Text = update.Phase;
        double received = update.BytesReceived / BytesPerMegabyte;
        if (update.TotalBytes is > 0 and long total)
        {
            int value = (int)Math.Clamp(100d * update.BytesReceived / total, 0, 100);
            bar.Style = ProgressBarStyle.Continuous;
            bar.Value = value;
            amount.Text = $"{received:N1} / {total / BytesPerMegabyte:N1} MB";
            percent.Text = $"{value}%";
        }
        else
        {
            bar.Style = ProgressBarStyle.Marquee;
            amount.Text = $"{received:N1} MB 受信済み";
            percent.Text = "";
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (e.CloseReason == CloseReason.UserClosing)
        {
            CancelDownload();
            e.Cancel = true;
        }
        base.OnFormClosing(e);
    }

    private void CancelDownload()
    {
        if (cancellation.IsCancellationRequested) return;
        cancel.Enabled = false;
        phase.Text = "キャンセルしています…";
        cancellation.Cancel();
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing) headingFont.Dispose();
    }
}
