using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using SaruKey.Core;

namespace SaruKey.Windows.Services;

public static class DesktopNative
{
    public static uint ActiveConsoleSessionId => PipeSecurity.WTSGetActiveConsoleSessionId();
    public static bool IsExpectedDesktop(string desktop) => desktop is "Default" or "Winlogon";
    public static bool IsActive(uint session, string desktop) => ActiveConsoleSessionId == session && string.Equals(InputDesktopName(), desktop, StringComparison.OrdinalIgnoreCase);
    public static string? InputDesktopName()
    {
        var handle = NativeMethods.OpenInputDesktop(0, false, 1);
        if (handle == 0) return null;
        try
        {
            var name = new StringBuilder(256);
            return NativeMethods.GetUserObjectInformation(handle, 2, name, name.Capacity * 2, out _) ? name.ToString() : null;
        }
        finally { NativeMethods.CloseDesktop(handle); }
    }
    public static DesktopInfo GetLayout()
    {
        NativeMethods.SetThreadDpiAwarenessContext(new nint(-4));
        var screens = new List<ScreenRect>();
        MonitorCallback callback = (nint monitor, nint hdc, ref Rect r, nint data) =>
        {
            double scale = NativeMethods.GetDpiForMonitor(monitor, 0, out var dpi, out _) == 0 ? dpi / 96d : 1;
            screens.Add(new(r.Left, r.Top, r.Right - r.Left, r.Bottom - r.Top, scale)); return true;
        };
        if (!EnumDisplayMonitors(0, 0, callback, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
        return new(screens.OrderBy(s => s.X).ThenBy(s => s.Y).ToArray());
    }
    public static bool SameLayout(DesktopInfo x, DesktopInfo y) => x.Screens.SequenceEqual(y.Screens);
    [StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)] private struct Rect { public int Left, Top, Right, Bottom; }
    private delegate bool MonitorCallback(nint monitor, nint hdc, ref Rect rect, nint data);
    [DllImport("user32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool EnumDisplayMonitors(nint hdc, nint clip, MonitorCallback callback, nint data);
}

/// <summary>No windows, hooks, capture, cursor hiding, clipboard, or network. Only explicitly validated input.</summary>
public sealed class DesktopInputInjector : IDisposable
{
    private readonly HashSet<int> keys = [];
    private readonly HashSet<int> buttons = [];
    public void Inject(InputEvent input, DesktopInfo desktop)
    {
        if (!ServiceInputValidation.IsValid(input)) throw new InvalidDataException("Invalid input event.");
        if (input.Kind == InputKind.Reset) { ReleaseAll(); return; }
        NativeMethods.INPUT native;
        switch (input.Kind)
        {
            case InputKind.KeyDown: case InputKind.KeyUp:
                native = Key(input.Code, input.Kind == InputKind.KeyDown); break;
            case InputKind.MouseDown: case InputKind.MouseUp:
                native = Button(input.Code, input.Kind == InputKind.MouseDown); break;
            case InputKind.Wheel:
                native = Mouse(input.Horizontal ? NativeMethods.MOUSEEVENTF_HWHEEL : NativeMethods.MOUSEEVENTF_WHEEL, unchecked((uint)input.Wheel)); break;
            case InputKind.MouseMove:
                var r = desktop.Bounds;
                native = Mouse(NativeMethods.MOUSEEVENTF_MOVE | NativeMethods.MOUSEEVENTF_ABSOLUTE | NativeMethods.MOUSEEVENTF_VIRTUALDESK);
                native.U.mi.dx = (int)Math.Round(Math.Clamp((input.X - r.X) / Math.Max(1, r.Width - 1), 0, 1) * 65535);
                native.U.mi.dy = (int)Math.Round(Math.Clamp((input.Y - r.Y) / Math.Max(1, r.Height - 1), 0, 1) * 65535); break;
            default: throw new InvalidDataException("Unsupported input event.");
        }
        Send(native);
        if (input.Kind == InputKind.KeyDown) keys.Add(input.Code);
        if (input.Kind == InputKind.KeyUp) keys.Remove(input.Code);
        if (input.Kind == InputKind.MouseDown) buttons.Add(input.Code);
        if (input.Kind == InputKind.MouseUp) buttons.Remove(input.Code);
    }
    public void ReleaseAll()
    {
        // Retain failed releases for the next watchdog pass; never replay key-downs.
        foreach (var key in keys.ToArray()) if (TrySend(Key(key, false))) keys.Remove(key);
        foreach (var button in buttons.ToArray()) if (TrySend(Button(button, false))) buttons.Remove(button);
    }
    private static NativeMethods.INPUT Key(int usage, bool down)
    {
        if (!KeyMap.TryToScan(usage, out var scan, out var extended, out var vk)) throw new InvalidDataException("Unsupported key.");
        return new() { type = 1, U = new() { ki = new() { wVk = vk, wScan = scan,
            dwFlags = (scan != 0 ? NativeMethods.KEYEVENTF_SCANCODE : 0) | (extended ? NativeMethods.KEYEVENTF_EXTENDEDKEY : 0) | (down ? 0 : NativeMethods.KEYEVENTF_KEYUP), dwExtraInfo = NativeMethods.InjectedMarker } } };
    }
    private static NativeMethods.INPUT Button(int button, bool down) => Mouse(button switch
    {
        1 => down ? NativeMethods.MOUSEEVENTF_LEFTDOWN : NativeMethods.MOUSEEVENTF_LEFTUP,
        2 => down ? NativeMethods.MOUSEEVENTF_RIGHTDOWN : NativeMethods.MOUSEEVENTF_RIGHTUP,
        3 => down ? NativeMethods.MOUSEEVENTF_MIDDLEDOWN : NativeMethods.MOUSEEVENTF_MIDDLEUP,
        4 or 5 => down ? NativeMethods.MOUSEEVENTF_XDOWN : NativeMethods.MOUSEEVENTF_XUP,
        _ => throw new InvalidDataException("Unsupported mouse button.")
    }, button >= 4 ? (uint)(button - 3) : 0);
    private static NativeMethods.INPUT Mouse(uint flags, uint data = 0) => new() { type = 0, U = new() { mi = new() { dwFlags = flags, mouseData = data, dwExtraInfo = NativeMethods.InjectedMarker } } };
    private static bool TrySend(NativeMethods.INPUT value) => NativeMethods.SendInput(1, [value], Marshal.SizeOf<NativeMethods.INPUT>()) == 1;
    private static void Send(NativeMethods.INPUT value) { if (!TrySend(value)) throw new Win32Exception(Marshal.GetLastWin32Error(), "Windows rejected input injection."); }
    public void Dispose() => ReleaseAll();
}
