using System.Runtime.InteropServices;

namespace SaruKey.Linux;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "--help" or "-h")
        {
            Console.WriteLine("SaruKey Linux slave\nconfigure 幅x高さ [PC名]   共通キーと画面サイズを設定（平文TCP）\nserve / input-agent        systemd から起動");
            return 0;
        }
        if (!OperatingSystem.IsLinux())
        {
            Console.Error.WriteLine("SaruKey Linux slave は Linux 上で実行してください。");
            return 1;
        }
        using var stop = new CancellationTokenSource();
        using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, signal => { signal.Cancel = true; stop.Cancel(); });
        using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, signal => { signal.Cancel = true; stop.Cancel(); });
        try
        {
            switch (args[0])
            {
                case "configure":
                    using (ReceiverConfiguration.Lock(ReceiverConfiguration.DirectoryPath)) ReceiverConfiguration.Configure(args);
                    break;
                case "serve" when args.Length == 1:
                    using (ReceiverConfiguration.Lock(ReceiverConfiguration.DirectoryPath))
                    {
                        var config = ReceiverConfiguration.Load(ReceiverConfiguration.DirectoryPath)
                            ?? throw new InvalidOperationException("先に configure で端末を設定してください。");
                        await LinuxReceiver.RunAsync(config, ReceiverConfiguration.DirectoryPath, LinuxInputAgent.SocketPath, stop.Token).ConfigureAwait(false);
                    }
                    break;
                case "input-agent" when args.Length == 1:
                    await LinuxInputAgent.RunAsync(stop.Token).ConfigureAwait(false);
                    break;
                default:
                    throw new ArgumentException("引数が不正です。--help で使い方を表示できます。");
            }
            return 0;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return 0; }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex is OperationCanceledException ? "入力サービスへの接続がタイムアウトしました。" : ex.Message);
            return 1;
        }
    }
}
