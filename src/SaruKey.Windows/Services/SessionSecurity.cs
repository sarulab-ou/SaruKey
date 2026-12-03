using System.Collections.Concurrent;
using System.Runtime.InteropServices;

namespace SaruKey.Windows.Services;

public enum ConsoleLockState { Unknown, Locked, Unlocked }
public sealed record ConsoleSessionSecurity(ConsoleLockState LockState, bool HasLoggedOnUser, long Transition)
{
    public bool IsSecure(string desktopName) => desktopName != "Default" || LockState != ConsoleLockState.Unlocked || !HasLoggedOnUser;
}

/// <summary>Desktop name alone is insufficient: LockApp can appear while Default remains the input desktop.</summary>
public static class SessionSecurity
{
    private static readonly ConcurrentDictionary<uint,long> transitions = new();
    public static void ObserveServiceNotification(uint session, uint eventType)
    {
        if (eventType is >= 1 and <= 11) transitions.AddOrUpdate(session, 1, (_, value) => unchecked(value + 1));
    }
    public static ConsoleSessionSecurity Classify(int flags, bool hasUser, bool active, long transition = 0) =>
        new(active ? flags switch { 0 => ConsoleLockState.Locked, 1 => ConsoleLockState.Unlocked, _ => ConsoleLockState.Unknown } : ConsoleLockState.Unknown,
            hasUser, transition);
    public static ConsoleSessionSecurity Query(uint session)
    {
        long transition = transitions.GetValueOrDefault(session);
        if (session is 0 or uint.MaxValue || !WTSQuerySessionInformation(0, session, 25, out var memory, out var bytes))
            return Classify(-1, false, false, transition);
        try
        {
            if (bytes < Marshal.SizeOf<WtsInfoEx>()) return Classify(-1, false, false, transition);
            var info = Marshal.PtrToStructure<WtsInfoEx>(memory);
            if (info.Level != 1 || info.Data.SessionId != session) return Classify(-1, false, false, transition);
            return Classify(info.Data.SessionFlags, !string.IsNullOrEmpty(info.Data.UserName), info.Data.SessionState == 0, transition);
        }
        finally { WTSFreeMemory(memory); }
    }
    // Native LARGE_INTEGER fields give the union 8-byte alignment on supported Windows x64.
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct WtsInfoEx { public uint Level; public WtsLevel1 Data; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct WtsLevel1
    {
        public uint SessionId; public int SessionState, SessionFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 33)] public string WinStationName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 21)] public string UserName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 18)] public string DomainName;
        public long LogonTime, ConnectTime, DisconnectTime, LastInputTime, CurrentTime;
        public uint IncomingBytes, OutgoingBytes, IncomingFrames, OutgoingFrames, IncomingCompressedBytes, OutgoingCompressedBytes;
    }
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool WTSQuerySessionInformation(nint server, uint session, int kind, out nint memory, out uint bytes);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(nint memory);
}
