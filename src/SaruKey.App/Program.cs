namespace SaruKey.App;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        using var mutex = new Mutex(true, @"Local\SaruKey.Desktop", out bool first);
        if (!first) { MessageBox.Show("SaruKey は既に起動しています。通知領域のアイコンから設定を開いてください。", "SaruKey"); return; }
        ApplicationConfiguration.Initialize();
        if (Environment.ProcessPath is { } executablePath)
            SaruKey.Windows.Installation.InstalledApplication.RefreshVersion(executablePath,
                typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "0.1.1");
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => MessageBox.Show(e.Exception.Message, "SaruKey エラー", MessageBoxButtons.OK, MessageBoxIcon.Error);
        try { Application.Run(new MainForm(args.Contains("--minimized"))); }
        catch (Exception e) { MessageBox.Show(e.Message, "SaruKey 起動エラー", MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }
}
