using System.Runtime.InteropServices;

namespace SaruKey.Windows;

internal static class NativeMethods
{
    internal const int WH_KEYBOARD_LL=13, WH_MOUSE_LL=14;
    internal const uint KEYEVENTF_EXTENDEDKEY=1, KEYEVENTF_KEYUP=2, KEYEVENTF_SCANCODE=8;
    internal const uint MOUSEEVENTF_MOVE=1, MOUSEEVENTF_LEFTDOWN=2, MOUSEEVENTF_LEFTUP=4, MOUSEEVENTF_RIGHTDOWN=8, MOUSEEVENTF_RIGHTUP=16,
        MOUSEEVENTF_MIDDLEDOWN=32, MOUSEEVENTF_MIDDLEUP=64, MOUSEEVENTF_XDOWN=128, MOUSEEVENTF_XUP=256,
        MOUSEEVENTF_WHEEL=0x800, MOUSEEVENTF_HWHEEL=0x1000, MOUSEEVENTF_VIRTUALDESK=0x4000, MOUSEEVENTF_ABSOLUTE=0x8000;
    internal static readonly nuint InjectedMarker = 0x53415255;
    internal delegate nint HookProc(int code, nint wParam, nint lParam);
    internal delegate void WinEventProc(nint hook, uint eventId, nint hwnd, int objectId, int childId, uint threadId, uint eventTime);

    [StructLayout(LayoutKind.Sequential)] internal struct POINT { public int X,Y; }
    [StructLayout(LayoutKind.Sequential)] internal struct MSLLHOOKSTRUCT { public POINT pt; public uint mouseData,flags,time; public nuint dwExtraInfo; }
    [StructLayout(LayoutKind.Sequential)] internal struct KBDLLHOOKSTRUCT { public uint vkCode,scanCode,flags,time; public nuint dwExtraInfo; }
    [StructLayout(LayoutKind.Sequential)] internal struct INPUT { public uint type; public INPUTUNION U; }
    [StructLayout(LayoutKind.Explicit)] internal struct INPUTUNION { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }
    [StructLayout(LayoutKind.Sequential)] internal struct MOUSEINPUT { public int dx,dy; public uint mouseData,dwFlags,time; public nuint dwExtraInfo; }
    [StructLayout(LayoutKind.Sequential)] internal struct KEYBDINPUT { public ushort wVk,wScan; public uint dwFlags,time; public nuint dwExtraInfo; }

    [DllImport("user32.dll",SetLastError=true)] internal static extern nint SetWindowsHookEx(int idHook, HookProc callback,nint module,uint threadId);
    [DllImport("user32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] internal static extern bool UnhookWindowsHookEx(nint hook);
    [DllImport("user32.dll")] internal static extern nint CallNextHookEx(nint hook,int code,nint wParam,nint lParam);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] internal static extern nint GetModuleHandle(string? moduleName);
    [DllImport("user32.dll",SetLastError=true)] internal static extern uint SendInput(uint count,INPUT[] inputs,int size);
    [DllImport("user32.dll")] [return:MarshalAs(UnmanagedType.Bool)] internal static extern bool GetCursorPos(out POINT point);
    [DllImport("user32.dll")] internal static extern short GetAsyncKeyState(int virtualKey);
    [DllImport("user32.dll")] internal static extern int ShowCursor(bool show);
    [DllImport("user32.dll")] internal static extern nint SetThreadDpiAwarenessContext(nint context);
    [DllImport("user32.dll")] internal static extern nint MonitorFromPoint(POINT point,uint flags);
    [DllImport("shcore.dll")] internal static extern int GetDpiForMonitor(nint monitor,int dpiType,out uint dpiX,out uint dpiY);
    [DllImport("user32.dll",SetLastError=true)] internal static extern nint SetWinEventHook(uint eventMin,uint eventMax,nint module,WinEventProc callback,uint process,uint thread,uint flags);
    [DllImport("user32.dll")] [return:MarshalAs(UnmanagedType.Bool)] internal static extern bool UnhookWinEvent(nint hook);
    [DllImport("wtsapi32.dll")] [return:MarshalAs(UnmanagedType.Bool)] internal static extern bool WTSRegisterSessionNotification(nint handle,uint flags);
    [DllImport("wtsapi32.dll")] [return:MarshalAs(UnmanagedType.Bool)] internal static extern bool WTSUnRegisterSessionNotification(nint handle);
    [DllImport("user32.dll",SetLastError=true)] internal static extern nint OpenInputDesktop(uint flags,bool inherit,uint access);
    [DllImport("user32.dll")] [return:MarshalAs(UnmanagedType.Bool)] internal static extern bool CloseDesktop(nint desktop);
    [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] internal static extern bool GetUserObjectInformation(nint obj,int index,System.Text.StringBuilder name,int length,out int needed);
    [DllImport("user32.dll")] [return:MarshalAs(UnmanagedType.Bool)] internal static extern bool AddClipboardFormatListener(nint handle);
    [DllImport("user32.dll")] [return:MarshalAs(UnmanagedType.Bool)] internal static extern bool RemoveClipboardFormatListener(nint handle);
    [DllImport("user32.dll")] internal static extern uint GetClipboardSequenceNumber();
}
