using System.ComponentModel;
using System.Runtime.InteropServices;
using SaruKey.Core;
using static SaruKey.Windows.NativeMethods;

namespace SaruKey.Windows;

/// <summary>Runs the capture hooks on a private STA message pump, never on the application UI thread.</summary>
public sealed class WindowsInputBackend : IInputBackend
{
    private readonly object _injectionLock = new();
    private readonly HashSet<int> _injectedKeys = [], _injectedButtons = [];
    private readonly HashSet<int> _physicalKeys = [], _shortcutKeys = [], _physicalButtons = [];
    private readonly ManualResetEventSlim _ready = new();
    private Thread? _thread;
    private InputWindow? _window;
    private ApplicationContext? _context;
    private Exception? _startupError;
    private HookProc? _keyboardProc, _mouseProc;
    private WinEventProc? _desktopProc;
    private nint _keyboardHook, _mouseHook, _desktopHook;
    private volatile bool _remote, _available = true, _disposed, _desktopInvalid;
    private long _captureRequest;
    private bool _capture, _cursorHidden, _locked;
    private POINT _anchor, _lastPosition, _returnPosition;
    private bool _hasLastPosition;
    private DesktopInfo _desktop = GetDesktop();

    public DesktopInfo Desktop => _desktop;
    public BackendCapabilities Capabilities => new(true, true, true, true);
    public event Action<InputEvent>? InputCaptured;
    public event Action<int>? SwitchRequested;
    public event Action? SecureAttentionRequested;
    public bool SessionAvailable => _available;
    public event Action<bool>? SessionAvailableChanged;
    public event Action<DesktopInfo>? DesktopChanged;
    public event Action<string>? Diagnostic;

    public void Start(bool capture)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_thread != null) throw new InvalidOperationException("入力バックエンドは既に起動しています。");
        _capture = capture;
        _thread = new Thread(Run) { IsBackground = true, Name = "SaruKey input pump" };
        _thread.SetApartmentState(ApartmentState.STA);
        _thread.Start();
        if (!_ready.Wait(TimeSpan.FromSeconds(10))) throw new TimeoutException("入力監視を開始できませんでした。");
        if (_startupError != null) throw new InvalidOperationException("入力監視を開始できませんでした。", _startupError);
    }

    private void Run()
    {
        try
        {
            SetThreadDpiAwarenessContext(new nint(-4));
            _desktop = GetDesktop();
            _window = new InputWindow(this);
            _ = _window.Handle;
            _context = new ApplicationContext();
            WTSRegisterSessionNotification(_window.Handle, 0);
            _desktopProc = (_, _, _, _, _, _, _) => UpdateAvailability();
            _desktopHook = SetWinEventHook(0x0020, 0x0020, 0, _desktopProc, 0, 0, 0);
            UpdateAvailability();
            if (_capture)
            {
                _keyboardProc = KeyboardHook;
                _mouseProc = MouseHook;
                var module = GetModuleHandle(null);
                _keyboardHook = SetWindowsHookEx(WH_KEYBOARD_LL, _keyboardProc, module, 0);
                _mouseHook = SetWindowsHookEx(WH_MOUSE_LL, _mouseProc, module, 0);
                if (_keyboardHook == 0 || _mouseHook == 0) throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            _ready.Set();
            Application.Run(_context);
        }
        catch (Exception ex) { _startupError = ex; _ready.Set(); Report(ex.Message); }
        finally
        {
            SetRemoteCore(false);
            if (_keyboardHook != 0) UnhookWindowsHookEx(_keyboardHook);
            if (_mouseHook != 0) UnhookWindowsHookEx(_mouseHook);
            if (_desktopHook != 0) UnhookWinEvent(_desktopHook);
            if (_window != null) { WTSUnRegisterSessionNotification(_window.Handle); _window.Dispose(); }
            _context?.Dispose();
        }
    }

    public void SetRemoteCapture(bool enabled)
    {
        if (_disposed && enabled) return;
        long request = Interlocked.Increment(ref _captureRequest);
        if (_window == null || _window.IsDisposed) return;
        if (Thread.CurrentThread == _thread) SetRemoteCore(enabled);
        else
        {
            // Ordered with hook callbacks, but does not deadlock a caller waiting on the UI thread.
            // A synchronous Ctrl+Alt+1 from the hook supersedes a queued reconnect.
            try { _window.BeginInvoke(() => { if (Volatile.Read(ref _captureRequest) == request) SetRemoteCore(enabled); }); }
            catch (InvalidOperationException) { }
        }
    }

    private void SetRemoteCore(bool enabled)
    {
        enabled &= _capture && _available && !_disposed;
        if (enabled == _remote) return;
        _remote = enabled;
        if (enabled)
        {
            GetCursorPos(out _returnPosition);
            var monitor = Screen.FromPoint(new Point(_returnPosition.X, _returnPosition.Y)).Bounds;
            _anchor = new POINT { X = monitor.Left + monitor.Width / 2, Y = monitor.Top + monitor.Height / 2 };
            // A modifier pressed before crossing must not remain logically held on the local PC.
            foreach (var key in _physicalKeys.ToArray()) SendKey(key, false, throwOnFailure: false);
            foreach (var button in _physicalButtons.ToArray()) SendButton(button, false, throwOnFailure: false);
            MoveCursor(_anchor.X, _anchor.Y, throwOnFailure: false);
            ShowCursor(false); _cursorHidden = true;
        }
        else
        {
            if (_cursorHidden) { ShowCursor(true); _cursorHidden = false; }
            MoveCursor(_returnPosition.X, _returnPosition.Y, throwOnFailure: false);
            _lastPosition = _returnPosition;
            _hasLastPosition = true;
        }
    }

    private nint KeyboardHook(int code, nint wParam, nint lParam)
    {
        if (code < 0) return CallNextHookEx(_keyboardHook, code, wParam, lParam);
        var wasRemote = _remote;
        try
        {
            var key = Marshal.PtrToStructure<KBDLLHOOKSTRUCT>(lParam);
            if ((key.flags & 0x10) != 0 || key.dwExtraInfo == InjectedMarker)
                return CallNextHookEx(_keyboardHook, code, wParam, lParam);
            var message = unchecked((int)wParam);
            var down = message is 0x100 or 0x104;
            var up = message is 0x101 or 0x105;
            if (!down && !up) return CallNextHookEx(_keyboardHook, code, wParam, lParam);
            var usage = KeyMap.ToUsage((int)key.scanCode, (key.flags & 1) != 0, (int)key.vkCode);
            if (usage != 0) { if (down) _physicalKeys.Add(usage); else _physicalKeys.Remove(usage); }
            if (_shortcutKeys.Contains(usage))
            {
                if (up)
                {
                    _shortcutKeys.Remove(usage);
                    // Router must forget modifiers carried into its "blocked until release" state.
                    if (usage is 0xe0 or 0xe4 or 0xe2 or 0xe6) RaiseInput(new InputEvent(InputKind.KeyUp, usage));
                }
                return 1;
            }
            var digit = KeyMap.GetSwitchSlot(usage, _physicalKeys);
            var secureAttention = _remote && KeyMap.IsSecureAttentionShortcut(usage, _physicalKeys);
            if (down && (digit != 0 || secureAttention))
            {
                _shortcutKeys.Add(usage);
                foreach (var modifier in _physicalKeys.Where(k => k is 0xe0 or 0xe4 or 0xe2 or 0xe6).ToArray())
                {
                    _shortcutKeys.Add(modifier);
                    SendKey(modifier, false, throwOnFailure: false);
                }
                // Clear modifiers already forwarded before recognizing the chord.
                RaiseInput(new InputEvent(InputKind.Reset));
                try
                {
                    if (secureAttention) SecureAttentionRequested?.Invoke();
                    else SwitchRequested?.Invoke(digit);
                }
                catch (Exception ex) { Report(ex.Message); }
                return 1;
            }
            if (usage != 0) RaiseInput(new InputEvent(down ? InputKind.KeyDown : InputKind.KeyUp, usage));
            return wasRemote || _remote ? 1 : CallNextHookEx(_keyboardHook, code, wParam, lParam);
        }
        catch (Exception ex) { Report(ex.Message); SetRemoteCore(false); return CallNextHookEx(_keyboardHook, code, wParam, lParam); }
    }

    private nint MouseHook(int code, nint wParam, nint lParam)
    {
        if (code < 0) return CallNextHookEx(_mouseHook, code, wParam, lParam);
        var wasRemote = _remote;
        try
        {
            var mouse = Marshal.PtrToStructure<MSLLHOOKSTRUCT>(lParam);
            if ((mouse.flags & 1) != 0 || mouse.dwExtraInfo == InjectedMarker)
                return CallNextHookEx(_mouseHook, code, wParam, lParam);
            InputEvent? input = null;
            switch (unchecked((int)wParam))
            {
                case 0x200:
                    var origin = _remote ? _anchor : _hasLastPosition ? _lastPosition : mouse.pt;
                    input = new(InputKind.MouseMove, X: mouse.pt.X, Y: mouse.pt.Y, DeltaX: mouse.pt.X - origin.X, DeltaY: mouse.pt.Y - origin.Y);
                    _lastPosition = mouse.pt; _hasLastPosition = true;
                    break;
                case 0x201: input = new(InputKind.MouseDown, 1); break;
                case 0x202: input = new(InputKind.MouseUp, 1); break;
                case 0x204: input = new(InputKind.MouseDown, 2); break;
                case 0x205: input = new(InputKind.MouseUp, 2); break;
                case 0x207: input = new(InputKind.MouseDown, 3); break;
                case 0x208: input = new(InputKind.MouseUp, 3); break;
                case 0x20b: input = new(InputKind.MouseDown, (mouse.mouseData >> 16) == 1 ? 4 : 5); break;
                case 0x20c: input = new(InputKind.MouseUp, (mouse.mouseData >> 16) == 1 ? 4 : 5); break;
                case 0x20a: input = new(InputKind.Wheel, Wheel: unchecked((short)(mouse.mouseData >> 16))); break;
                case 0x20e: input = new(InputKind.Wheel, Wheel: unchecked((short)(mouse.mouseData >> 16)), Horizontal: true); break;
            }
            if (input != null)
            {
                if (input.Kind == InputKind.MouseDown) _physicalButtons.Add(input.Code);
                if (input.Kind == InputKind.MouseUp) _physicalButtons.Remove(input.Code);
                RaiseInput(input);
            }
            // A remote-to-local edge crossing injects the re-entry position during the callback.
            // Do not then replay the original anchored movement over that injected position.
            return wasRemote || _remote ? 1 : CallNextHookEx(_mouseHook, code, wParam, lParam);
        }
        catch (Exception ex) { Report(ex.Message); SetRemoteCore(false); return CallNextHookEx(_mouseHook, code, wParam, lParam); }
    }

    public void Inject(InputEvent input)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_capture && Thread.CurrentThread != _thread && _window != null)
        {
            // Preserve order with a preceding SetRemoteCapture(false) issued by the router.
            try { _window.BeginInvoke(() => { try { InjectCore(input); } catch (Exception ex) { Report(ex.Message); } }); }
            catch (InvalidOperationException) when (_disposed) { }
            return;
        }
        InjectCore(input);
    }

    private void InjectCore(InputEvent input)
    {
        lock (_injectionLock)
        {
            if (input.Kind == InputKind.Reset) { ReleaseAllCore(); return; }
            if (!_available) throw new InvalidOperationException("ロック画面や保護されたデスクトップには入力できません。");
            switch (input.Kind)
            {
                case InputKind.MouseMove:
                    MoveCursor(input.X, input.Y, true); break;
                case InputKind.KeyDown:
                    SendKey(input.Code, true, true); _injectedKeys.Add(input.Code); break;
                case InputKind.KeyUp:
                    SendKey(input.Code, false, true); _injectedKeys.Remove(input.Code); break;
                case InputKind.MouseDown:
                    SendButton(input.Code, true, true); _injectedButtons.Add(input.Code); break;
                case InputKind.MouseUp:
                    SendButton(input.Code, false, true); _injectedButtons.Remove(input.Code); break;
                case InputKind.Wheel:
                    SendMouse(input.Horizontal ? MOUSEEVENTF_HWHEEL : MOUSEEVENTF_WHEEL, unchecked((uint)input.Wheel), true); break;
            }
        }
    }

    public void ReleaseAll() { lock (_injectionLock) ReleaseAllCore(); }
    private void ReleaseAllCore()
    {
        foreach (var key in _injectedKeys.ToArray()) if (SendKey(key, false, false)) _injectedKeys.Remove(key);
        foreach (var button in _injectedButtons.ToArray()) if (SendButton(button, false, false)) _injectedButtons.Remove(button);
    }

    private bool SendKey(int usage, bool down, bool throwOnFailure)
    {
        if (!KeyMap.TryToScan(usage, out var scan, out var extended, out var virtualKey))
        {
            if (throwOnFailure) throw new ArgumentOutOfRangeException(nameof(usage), "未対応のキーコードです。");
            return false;
        }
        return Send([new INPUT { type = 1, U = new INPUTUNION { ki = new KEYBDINPUT { wVk = virtualKey, wScan = scan,
            dwFlags = (scan != 0 ? KEYEVENTF_SCANCODE : 0) | (extended ? KEYEVENTF_EXTENDEDKEY : 0) | (down ? 0 : KEYEVENTF_KEYUP), dwExtraInfo = InjectedMarker } } }], throwOnFailure);
    }

    private bool SendButton(int button, bool down, bool throwOnFailure)
    {
        var flags = button switch { 1 => down ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP,
            2 => down ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP, 3 => down ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP,
            4 or 5 => down ? MOUSEEVENTF_XDOWN : MOUSEEVENTF_XUP, _ => 0u };
        if (flags == 0) { if (throwOnFailure) throw new ArgumentOutOfRangeException(nameof(button)); return false; }
        return SendMouse(flags, button >= 4 ? (uint)(button - 3) : 0, throwOnFailure);
    }

    private bool SendMouse(uint flags, uint data, bool throwOnFailure) => Send([new INPUT { type = 0,
        U = new INPUTUNION { mi = new MOUSEINPUT { dwFlags = flags, mouseData = data, dwExtraInfo = InjectedMarker } } }], throwOnFailure);

    private bool MoveCursor(double x, double y, bool throwOnFailure)
    {
        if (!double.IsFinite(x) || !double.IsFinite(y)) { if (throwOnFailure) throw new ArgumentOutOfRangeException(nameof(x)); return false; }
        var bounds = Desktop.Bounds;
        var dx = (int)Math.Round(Math.Clamp((x - bounds.X) / Math.Max(1, bounds.Width - 1), 0, 1) * 65535);
        var dy = (int)Math.Round(Math.Clamp((y - bounds.Y) / Math.Max(1, bounds.Height - 1), 0, 1) * 65535);
        return Send([new INPUT { type = 0, U = new INPUTUNION { mi = new MOUSEINPUT { dx = dx, dy = dy,
            dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK, dwExtraInfo = InjectedMarker } } }], throwOnFailure);
    }

    private bool Send(INPUT[] inputs, bool throwOnFailure)
    {
        if (SendInput((uint)inputs.Length, inputs, Marshal.SizeOf<INPUT>()) == inputs.Length) return true;
        var error = Marshal.GetLastWin32Error();
        const string message = "入力を送信できません。管理者アプリ・UAC・ロック画面は初期版の対象外です。";
        if (throwOnFailure) throw new Win32Exception(error, message);
        Report(message); return false;
    }

    private static DesktopInfo GetDesktop()
    {
        return new(Screen.AllScreens.Select(screen =>
        {
            var r = screen.Bounds; double scale = 1;
            try
            {
                var monitor = MonitorFromPoint(new POINT { X = r.Left + r.Width / 2, Y = r.Top + r.Height / 2 }, 2);
                if (GetDpiForMonitor(monitor, 0, out var x, out _) == 0) scale = x / 96d;
            }
            catch (DllNotFoundException) { }
            return new ScreenRect(r.X, r.Y, r.Width, r.Height, scale);
        }).ToArray());
    }

    internal static bool SameDesktopGeometry(DesktopInfo first, DesktopInfo second)
    {
        if (first.Screens.Length != second.Screens.Length) return false;
        static IOrderedEnumerable<ScreenRect> Ordered(DesktopInfo desktop) => desktop.Screens
            .OrderBy(s => s.X).ThenBy(s => s.Y).ThenBy(s => s.Width).ThenBy(s => s.Height).ThenBy(s => s.Scale);
        return Ordered(first).SequenceEqual(Ordered(second));
    }

    private void UpdateDesktop()
    {
        var updated = GetDesktop();
        if (SameDesktopGeometry(_desktop, updated)) return;
        _desktop = updated;
        // Geometry was advertised during the handshake. Fail closed until a fresh backend/session
        // is created, so input can never use stale peer coordinates between notification and stop.
        _desktopInvalid = true;
        _available = false;
        SetRemoteCore(false);
        if (_keyboardHook != 0) { UnhookWindowsHookEx(_keyboardHook); _keyboardHook = 0; }
        if (_mouseHook != 0) { UnhookWindowsHookEx(_mouseHook); _mouseHook = 0; }
        ReleaseAll();
        // ReleaseAll's injection lock has been released before invoking application handlers.
        try { DesktopChanged?.Invoke(updated); } catch (Exception ex) { Report(ex.Message); }
    }

    private void UpdateAvailability()
    {
        bool available = !_locked && !_desktopInvalid;
        using (var process = System.Diagnostics.Process.GetCurrentProcess())
        {
            var console = Services.DesktopNative.ActiveConsoleSessionId;
            available &= process.SessionId > 0 && (uint)process.SessionId == console &&
                !Services.SessionSecurity.Query(console).IsSecure("Default");
        }
        var desktop = OpenInputDesktop(0, false, 1);
        if (desktop == 0) available = false;
        else
        {
            try
            {
                var name = new System.Text.StringBuilder(256);
                available &= GetUserObjectInformation(desktop, 2, name, name.Capacity * 2, out _) && name.ToString().Equals("Default", StringComparison.OrdinalIgnoreCase);
            }
            finally { CloseDesktop(desktop); }
        }
        if (available == _available) return;
        _available = available;
        if (!available) SetRemoteCore(false);
        ReleaseAll();
        try { SessionAvailableChanged?.Invoke(available); } catch (Exception ex) { Report(ex.Message); }
    }

    private void RaiseInput(InputEvent input) { try { InputCaptured?.Invoke(input); } catch (Exception ex) { Report(ex.Message); } }
    private void Report(string message) { try { Diagnostic?.Invoke(message); } catch { /* Never unwind through a native callback. */ } }

    public void Dispose()
    {
        if (_disposed) return;
        ReleaseAll();
        _disposed = true;
        try { _window?.BeginInvoke(() => { SetRemoteCore(false); _context?.ExitThread(); }); } catch (InvalidOperationException) { }
        if (_thread != null && Thread.CurrentThread != _thread) _thread.Join(TimeSpan.FromSeconds(3));
        _ready.Dispose();
    }

    private sealed class InputWindow(WindowsInputBackend owner) : Control
    {
        protected override void WndProc(ref Message message)
        {
            if (message.Msg == 0x2b1)
            {
                var change = unchecked((int)message.WParam);
                if (change is 2 or 4 or 6 or 7) owner._locked = true;
                if (change is 1 or 3 or 5 or 8) owner._locked = false;
                owner.UpdateAvailability();
            }
            if (message.Msg is 0x7e or 0x2e0) owner.UpdateDesktop();
            base.WndProc(ref message);
        }
    }
}
