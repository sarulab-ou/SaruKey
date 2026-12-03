using System.ComponentModel;
using System.Runtime.InteropServices;

namespace SaruKey.Windows.Services;

/// <summary>Noninteractive SCM host; production binaries have no console/interactive fallback.</summary>
public static class ServiceRunner
{
    public static int Run(string name, Func<CancellationToken, Task> run)
    {
        using var cancellation = new CancellationTokenSource();
        nint handle = 0; int exit = 0; uint checkpoint = 0; long stopStarted = 0;
        void Report(uint state, uint error = 0)
        {
            var status = new ServiceStatus { Type = 0x10, State = state, Controls = state == 4 ? 0x85u : 0,
                Win32ExitCode = error, WaitHint = state is 2 or 3 ? 10000u : 0, Checkpoint = state is 2 or 3 ? ++checkpoint : 0 };
            if (handle != 0) SetServiceStatus(handle, ref status);
        }
        Handler control = (code, eventType, eventData, context) =>
        {
            if (code is 1 or 5)
            {
                Interlocked.CompareExchange(ref stopStarted, Environment.TickCount64, 0);
                Report(3);
                _ = cancellation.CancelAsync(); // Never run arbitrary cancellation callbacks in the SCM control callback.
            }
            else if (code == 4) Report(cancellation.IsCancellationRequested ? 3u : 4u);
            else if (code == 14 && eventData != 0 && Marshal.ReadInt32(eventData) >= 8)
                SessionSecurity.ObserveServiceNotification(unchecked((uint)Marshal.ReadInt32(eventData, 4)), eventType);
            return 0;
        };
        ServiceMain main = (_, _) =>
        {
            handle = RegisterServiceCtrlHandlerEx(name, control, 0);
            if (handle == 0) { exit = Marshal.GetLastWin32Error(); return; }
            Report(2);
            try
            {
                Report(4);
                var worker = Task.Run(() => run(cancellation.Token));
                while (!worker.IsCompleted)
                {
                    if (Interlocked.Read(ref stopStarted) != 0)
                    {
                        Report(3);
                        if (Environment.TickCount64 - Interlocked.Read(ref stopStarted) >= 9000)
                        { exit = 1053; break; }
                    }
                    Task.WhenAny(worker, Task.Delay(250)).GetAwaiter().GetResult();
                }
                if (worker.IsCompleted) worker.GetAwaiter().GetResult();
            }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
            catch (Exception e) { exit = 1064; Console.Error.WriteLine(e.Message); }
            finally { Report(1, (uint)exit); }
        };
        var table = new[] { new ServiceEntry { Name = name, Main = main }, new ServiceEntry() };
        if (!StartServiceCtrlDispatcher(table)) throw new Win32Exception(Marshal.GetLastWin32Error(), "This application must be started by the Windows Service Control Manager.");
        GC.KeepAlive(main); GC.KeepAlive(control);
        return exit;
    }
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void ServiceMain(uint argc, nint argv);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate uint Handler(uint control, uint eventType, nint eventData, nint context);
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct ServiceEntry { [MarshalAs(UnmanagedType.LPWStr)] public string? Name; public ServiceMain? Main; }
    [StructLayout(LayoutKind.Sequential)] private struct ServiceStatus { public uint Type, State, Controls, Win32ExitCode, ServiceExitCode, Checkpoint, WaitHint; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool StartServiceCtrlDispatcher([In] ServiceEntry[] entries);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern nint RegisterServiceCtrlHandlerEx(string name, Handler handler, nint context);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetServiceStatus(nint handle, ref ServiceStatus status);
}
