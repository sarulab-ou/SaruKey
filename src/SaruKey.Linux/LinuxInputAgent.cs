using System.Net.Sockets;
using SaruKey.Core;

namespace SaruKey.Linux;

internal static class LinuxInputAgent
{
    public const byte ProtocolVersion = 1;
    public const string SocketPath = "/run/sarukey-linux-input.sock";

    public static async Task RunAsync(CancellationToken cancellationToken)
    {
        if (Environment.GetEnvironmentVariable("LISTEN_PID") != Environment.ProcessId.ToString() ||
            Environment.GetEnvironmentVariable("LISTEN_FDS") != "1")
            throw new InvalidOperationException("入力プロセスは systemd ソケットから起動してください。");
        using var listener = new Socket(new SafeSocketHandle(3, ownsHandle: true));
        if (listener.AddressFamily != AddressFamily.Unix || listener.LocalEndPoint?.ToString() != SocketPath)
            throw new InvalidOperationException("入力ソケットが不正です。");

        using var keyboard = new UInputDevice("SaruKey Virtual Keyboard",
            Enumerable.Range(0, 256).Select(LinuxKeyMap.Keyboard).Where(code => code != 0).Distinct().ToArray(), false);
        using var pointer = new UInputDevice("SaruKey Virtual Pointer",
            Enumerable.Range(1, 5).Select(LinuxKeyMap.Mouse).ToArray(), true);

        while (!cancellationToken.IsCancellationRequested)
        {
            using var socket = await listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
            using var stream = new NetworkStream(socket);
            await HandleClientAsync(stream, keyboard, pointer, cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task HandleClientAsync(Stream stream, UInputDevice keyboard, UInputDevice pointer, CancellationToken ct)
    {
        var keys = new HashSet<uint>();
        var buttons = new HashSet<uint>();
        var bytes = new byte[InputFrame.Size];
        int vertical = 0, horizontal = 0;
        try
        {
            await stream.WriteAsync(new byte[] { ProtocolVersion }, ct).ConfigureAwait(false);
            while (!ct.IsCancellationRequested)
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                deadline.CancelAfter(TimeSpan.FromSeconds(3));
                await stream.ReadExactlyAsync(bytes, deadline.Token).ConfigureAwait(false);
                var frame = InputFrame.Read(bytes);
                switch (frame.Kind)
                {
                    case (int)InputKind.MouseMove:
                        pointer.Write(UInputDevice.Absolute, 0, frame.X);
                        pointer.Write(UInputDevice.Absolute, 1, frame.Y);
                        pointer.Sync();
                        break;
                    case (int)InputKind.Wheel:
                        ref int remainder = ref (frame.Code == 0 ? ref vertical : ref horizontal);
                        remainder += frame.Wheel;
                        if (remainder / 120 != 0)
                        {
                            pointer.Write(UInputDevice.Relative, frame.Code == 0 ? 8u : 6u, remainder / 120);
                            pointer.Sync();
                            remainder %= 120;
                        }
                        break;
                    case (int)InputKind.MouseDown:
                    case (int)InputKind.MouseUp:
                        SetPressed(pointer, buttons, LinuxKeyMap.Mouse(frame.Code), frame.Kind == (int)InputKind.MouseDown);
                        break;
                    case (int)InputKind.KeyDown:
                    case (int)InputKind.KeyUp:
                        SetPressed(keyboard, keys, LinuxKeyMap.Keyboard(frame.Code), frame.Kind == (int)InputKind.KeyDown);
                        break;
                    case (int)InputKind.Reset:
                        Release(keyboard, keys);
                        Release(pointer, buttons);
                        vertical = horizontal = 0;
                        break;
                }
            }
        }
        catch (Exception ex) when (ex is EndOfStreamException or InvalidDataException or OperationCanceledException ||
                                    ex is IOException { InnerException: SocketException }) { }
        finally
        {
            Release(keyboard, keys);
            Release(pointer, buttons);
        }
    }

    private static void SetPressed(UInputDevice device, HashSet<uint> held, uint code, bool down)
    {
        if (code == 0 || !(down ? held.Add(code) : held.Remove(code))) return;
        device.Write(UInputDevice.Key, code, down ? 1 : 0);
        device.Sync();
    }

    private static void Release(UInputDevice device, HashSet<uint> held)
    {
        if (held.Count == 0) return;
        foreach (uint code in held) device.Write(UInputDevice.Key, code, 0);
        device.Sync();
        held.Clear();
    }
}
