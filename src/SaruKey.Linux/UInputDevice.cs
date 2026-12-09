using System.Runtime.InteropServices;

namespace SaruKey.Linux;

internal sealed class UInputDevice : IDisposable
{
    public const uint Key = 1, Relative = 2, Absolute = 3;
    private const int OpenManaged = -2;
    private readonly nint device;

    public UInputDevice(string name, uint[] keys, bool pointer)
    {
        nint description = Native.libevdev_new();
        if (description == 0) throw new IOException("仮想入力デバイスの初期化に失敗しました。");
        try
        {
            Native.libevdev_set_name(description, name);
            foreach (uint code in keys)
                Check(Native.libevdev_enable_event_code(description, Key, code, 0));
            if (pointer) ConfigurePointerAxes(description);
            Check(Native.libevdev_uinput_create_from_device(description, OpenManaged, out device));
        }
        finally { Native.libevdev_free(description); }
    }

    internal static void ConfigurePointerAxes(nint description)
    {
        var axis = new AxisInfo { Maximum = InputFrame.AxisMaximum, Resolution = 20 };
        Check(Native.EnableAxis(description, Absolute, 0, ref axis));
        Check(Native.EnableAxis(description, Absolute, 1, ref axis));
        // Motion uses ABS_X/Y; advertising REL_X/Y makes Xorg prefer relative motion.
        foreach (uint code in new uint[] { 6, 8 }) // REL_HWHEEL, REL_WHEEL
            Check(Native.libevdev_enable_event_code(description, Relative, code, 0));
    }

    public void Write(uint type, uint code, int value) => Check(Native.libevdev_uinput_write_event(device, type, code, value));
    public void Sync() => Write(0, 0, 0);
    public void Dispose() => Native.libevdev_uinput_destroy(device);

    private static void Check(int result)
    {
        if (result < 0) throw new IOException($"uinput の操作に失敗しました。/dev/uinput と入力サービスの権限を確認してください（errno {-result}）。");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AxisInfo
    {
        public int Value, Minimum, Maximum, Fuzz, Flat, Resolution;
    }

    private static class Native
    {
        private const string Library = "libevdev.so.2";
        [DllImport(Library)] internal static extern nint libevdev_new();
        [DllImport(Library)] internal static extern void libevdev_free(nint device);
        [DllImport(Library)] internal static extern void libevdev_set_name(nint device, [MarshalAs(UnmanagedType.LPUTF8Str)] string name);
        [DllImport(Library)] internal static extern int libevdev_enable_event_code(nint device, uint type, uint code, nint data);
        [DllImport(Library, EntryPoint = "libevdev_enable_event_code")]
        internal static extern int EnableAxis(nint device, uint type, uint code, ref AxisInfo data);
        [DllImport(Library)] internal static extern int libevdev_uinput_create_from_device(nint device, int file, out nint uinput);
        [DllImport(Library)] internal static extern int libevdev_uinput_write_event(nint device, uint type, uint code, int value);
        [DllImport(Library)] internal static extern void libevdev_uinput_destroy(nint device);
    }
}
