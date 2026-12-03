namespace SaruKey.App;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        if (args.Contains("--configure-receiver", StringComparer.Ordinal))
        {
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            if (!new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
            { MessageBox.Show("slaveサービスの設定には管理者承認が必要です。", "SaruKey"); return; }
            ApplicationConfiguration.Initialize();
            Application.Run(new ReceiverConfigurationForm(ReceiverConfigurationDefaults.Parse(args))); return;
        }
        var receiverStartup = args.Contains("--receiver-session", StringComparer.Ordinal);
        if (receiverStartup)
        {
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                    var state = MainForm.ReceiverRequestAsync(new(SaruKey.Core.Services.ReceiverOperation.Query), timeout.Token).GetAwaiter().GetResult();
                    if (state.Status?.Configured != true) return;
                    break;
                }
                catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException or UnauthorizedAccessException)
                {
                    if (attempt >= 9) return;
                    Thread.Sleep(1000);
                }
            }
        }
        using var mutex = new Mutex(true, @"Local\SaruKey.Desktop", out bool first);
        if (!first) { if (!receiverStartup) MessageBox.Show("SaruKey は既に起動しています。通知領域のアイコンから設定を開いてください。", "SaruKey"); return; }
        ApplicationConfiguration.Initialize();
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => MessageBox.Show(e.Exception.Message, "SaruKey エラー", MessageBoxButtons.OK, MessageBoxIcon.Error);
        try { Application.Run(new MainForm(receiverStartup || args.Contains("--minimized"), receiverStartup)); }
        catch (Exception e) { MessageBox.Show(e.Message, "SaruKey 起動エラー", MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }
}
