using SaruKey.Core;

namespace SaruKey.Windows.Services;

/// <summary>Fail-closed input lease, driven by a monotonic clock. Status queries never renew it.</summary>
public sealed class InputLease(Func<long>? clock = null, long timeoutMilliseconds = 2000)
{
    private readonly Func<long> now = clock ?? (() => Environment.TickCount64);
    private long lastHeartbeat;
    public long Epoch { get; private set; }
    public bool Armed { get; private set; }
    public void Reset(long epoch) { Epoch = epoch; Armed = false; lastHeartbeat = 0; }
    public bool Heartbeat(long epoch)
    {
        if (epoch <= 0 || epoch != Epoch) return false;
        if (Armed && now() - lastHeartbeat >= timeoutMilliseconds) { Reset(0); return false; }
        lastHeartbeat = now(); Armed = true; return true;
    }
    public bool Accepts(long epoch) => epoch > 0 && epoch == Epoch && Armed && now() - lastHeartbeat < timeoutMilliseconds;
    public bool Expire()
    {
        if (!Armed || now() - lastHeartbeat < timeoutMilliseconds) return false;
        Armed = false; return true;
    }
}

public static class ServiceInputValidation
{
    public static bool IsValid(InputEvent input) => input.Kind switch
    {
        InputKind.Reset => true,
        InputKind.KeyDown or InputKind.KeyUp => KeyMap.TryToScan(input.Code, out _, out _, out _),
        InputKind.MouseDown or InputKind.MouseUp => input.Code is >= 1 and <= 5,
        InputKind.MouseMove => double.IsFinite(input.X) && double.IsFinite(input.Y) && Math.Abs(input.X) <= 1_000_000 && Math.Abs(input.Y) <= 1_000_000,
        InputKind.Wheel => input.Wheel is >= -12000 and <= 12000,
        _ => false
    };
}

public enum AgentOperation { Status, Activate, Heartbeat, Input, Release, Stop }
public sealed record AgentRequest(AgentOperation Operation, long Epoch = 0, InputEvent? Input = null);
public sealed record AgentResponse(bool Success, bool Active, DesktopInfo Desktop, string Message);
