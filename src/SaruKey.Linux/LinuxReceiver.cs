using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using SaruKey.Core;
using SaruKey.Core.Networking;

namespace SaruKey.Linux;

[SupportedOSPlatform("linux")]
internal static class LinuxReceiver
{
    private static readonly TimeSpan PairingDuration = TimeSpan.FromMinutes(5);

    public static async Task RunAsync(ReceiverConfiguration config, string directory, string socketPath, CancellationToken ct)
    {
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified) { SendTimeout = 300 };
        using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            deadline.CancelAfter(TimeSpan.FromSeconds(10));
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), deadline.Token).ConfigureAwait(false);
            byte[] hello = new byte[1];
            if (await socket.ReceiveAsync(hello, SocketFlags.None, deadline.Token).ConfigureAwait(false) != 1 || hello[0] != LinuxInputAgent.ProtocolVersion)
                throw new IOException("入力サービスを初期化できませんでした。");
        }
        using var stream = new NetworkStream(socket);
        var outputGate = new object();
        var failure = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        long pairingDeadline = 0;
        int trustedCount = config.Settings.TrustedDevices.Count;
        var screen = config.Screen;
        void Send(InputFrame frame)
        {
            lock (outputGate)
            {
                if (failure.Task.IsCompleted || ct.IsCancellationRequested) return;
                Span<byte> bytes = stackalloc byte[InputFrame.Size];
                frame.Write(bytes);
                try { stream.Write(bytes); }
                catch (IOException ex) { failure.TrySetException(ex); }
            }
        }

        await using var transport = new PeerTransport(directory, _ =>
        {
            try { config.Save(directory); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                failure.TrySetException(ex);
                throw;
            }
            if (config.Settings.TrustedDevices.Count > trustedCount)
            {
                trustedCount = config.Settings.TrustedDevices.Count;
                Interlocked.Exchange(ref pairingDeadline, 0);
                Console.WriteLine("masterを登録し、新規登録の受付を終了しました。");
            }
        });
        transport.ConfirmPairingAsync = request => Task.FromResult(request.SharedKeyVerified && config.MatchesMaster(request.Fingerprint) &&
            !ct.IsCancellationRequested && !request.CancellationToken.IsCancellationRequested &&
            Environment.TickCount64 < Volatile.Read(ref pairingDeadline));
        // Linux SIGUSR1 is 10 on the supported x64 and arm64 architectures.
        using var pairing = PosixSignalRegistration.Create((PosixSignal)10, signal =>
        {
            signal.Cancel = true;
            Interlocked.Exchange(ref pairingDeadline, Environment.TickCount64 + (long)PairingDuration.TotalMilliseconds);
            Console.WriteLine("新しいmasterの登録を5分間受け付けます。");
        });
        transport.StatusChanged += Console.WriteLine;
        transport.ReceiverDiagnostic += (_, message) => Console.WriteLine(message);
        transport.InputReceived += (_, input) =>
        {
            if (input.Kind is InputKind.KeyDown or InputKind.KeyUp && LinuxKeyMap.Keyboard(input.Code) == 0 ||
                input.Kind is InputKind.MouseDown or InputKind.MouseUp && LinuxKeyMap.Mouse(input.Code) == 0) return;
            Send(InputFrame.FromInput(input, screen));
        };
        transport.PeerDisconnected += _ => Send(new((int)InputKind.Reset));
        transport.PeerStateChanged += (_, state) =>
        {
            if (!state.Ready) Send(new((int)InputKind.Reset));
        };

        var desktop = new DesktopInfo([screen]);
        await transport.SetReceiverStateAsync(new(1, true, false, false, false, desktop, "Linuxの物理コンソール"), ct).ConfigureAwait(false);
        await transport.StartAsync(config.Settings, desktop, ct).ConfigureAwait(false);
        NotifySystemdReady();
        Console.WriteLine($"Linux slave {config.Width}x{config.Height}　指紋 {transport.LocalFingerprint}");
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(500));
        while (!ct.IsCancellationRequested)
        {
            var next = timer.WaitForNextTickAsync(ct).AsTask();
            var completed = await Task.WhenAny(next, failure.Task).ConfigureAwait(false);
            await completed.ConfigureAwait(false);
            Send(new(InputFrame.KeepAlive));
        }
    }

    private static void NotifySystemdReady()
    {
        if (Environment.GetEnvironmentVariable("NOTIFY_SOCKET") is not { Length: > 0 } address) return;
        using var notifier = new Socket(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);
        var endpoint = new UnixDomainSocketEndPoint(address[0] == '@' ? "\0" + address[1..] : address);
        notifier.SendTo("READY=1"u8, SocketFlags.None, endpoint);
    }
}
