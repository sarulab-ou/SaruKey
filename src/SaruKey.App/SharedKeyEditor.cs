using System.Runtime.InteropServices;
using System.ComponentModel;
using SaruKey.Core.Networking;

namespace SaruKey.App;

/// <summary>The key stays in the editor until an explicit save; it never enters status messages.</summary>
internal sealed class SharedKeyEditor : UserControl
{
    private readonly TextBox text = new()
    {
        Dock = DockStyle.Fill, UseSystemPasswordChar = true, MaxLength = 256,
        PlaceholderText = "自分で決めた英数字1〜12文字", AccessibleName = "共通キー"
    };
    private readonly Button generate = new() { Text = "生成", AutoSize = true, AccessibleName = "新しい共通キーを生成" };
    private readonly Button copy = new() { Text = "コピー", AutoSize = true, Enabled = false, AccessibleName = "共通キーをコピー" };
    private readonly CheckBox reveal = new() { Text = "表示", AutoSize = true, AccessibleName = "共通キーを表示" };

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public string Key { get => text.Text; set => text.Text = value ?? ""; }
    [DefaultValue(false)]
    public bool ReadOnly
    {
        get => text.ReadOnly;
        set { text.ReadOnly = value; generate.Enabled = !value; }
    }

    public SharedKeyEditor()
    {
        Dock = DockStyle.Fill; MinimumSize = new(340, 32);
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 4, RowCount = 1, Margin = Padding.Empty, Padding = Padding.Empty };
        layout.ColumnStyles.Add(new(SizeType.Percent, 100));
        for (var i = 0; i < 3; i++) layout.ColumnStyles.Add(new(SizeType.AutoSize));
        text.Margin = new(0, 3, 3, 3);
        foreach (var control in new Control[] { generate, copy, reveal }) control.Anchor = AnchorStyles.Left;
        layout.Controls.Add(text, 0, 0); layout.Controls.Add(generate, 1, 0);
        layout.Controls.Add(copy, 2, 0); layout.Controls.Add(reveal, 3, 0);
        Controls.Add(layout);
        text.TextChanged += (_, _) => copy.Enabled = !string.IsNullOrWhiteSpace(text.Text);
        reveal.CheckedChanged += (_, _) => text.UseSystemPasswordChar = !reveal.Checked;
        reveal.Checked = true;
        generate.Click += (_, _) => Key = Format(SharedConnectionKey.Generate());
        copy.Click += (_, _) =>
        {
            try
            {
                var key = SharedConnectionKey.Normalize(Key);
                if (key.Length != 0) Clipboard.SetText(Format(key));
            }
            catch (ArgumentException e)
            { MessageBox.Show(FindForm(), e.Message, "SaruKey"); }
            catch (ExternalException)
            { MessageBox.Show(FindForm(), "クリップボードが使用中です。もう一度コピーしてください。", "SaruKey"); }
        };
    }

    private static string Format(string key) => key.Length == 32
        ? string.Join('-', Enumerable.Range(0, key.Length / 4).Select(i => key.Substring(i * 4, 4)))
        : key;
}
