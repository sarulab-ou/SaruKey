using SaruKey.Core;

namespace SaruKey.Windows.Services;

/// <summary>Input worker state machine. Pure injected dependencies allow watchdog and transition tests without touching a desktop.</summary>
public sealed class AgentInputSession(Action<InputEvent,DesktopInfo> inject, Action release, Func<long>? monotonicClock = null)
{
    private readonly object gate = new();
    private readonly InputLease lease = new(monotonicClock);
    private DesktopInfo layout = new([]);
    private bool active;

    public AgentResponse Handle(AgentRequest request, bool currentDesktopActive, DesktopInfo currentLayout)
    {
        lock (gate)
        {
            Observe(currentDesktopActive, currentLayout);
            bool ok = true; string message = "";
            switch (request.Operation)
            {
                case AgentOperation.Status: break;
                case AgentOperation.Release: case AgentOperation.Stop: release(); lease.Reset(0); break;
                case AgentOperation.Activate:
                    release(); ok = active && request.Epoch > 0; lease.Reset(ok ? request.Epoch : 0); break;
                case AgentOperation.Heartbeat: ok = active && lease.Heartbeat(request.Epoch); break;
                case AgentOperation.Input:
                    ok = active && lease.Accepts(request.Epoch) && request.Input != null && ServiceInputValidation.IsValid(request.Input);
                    if (ok)
                    {
                        try { inject(request.Input!, layout); }
                        catch (Exception e) { release(); lease.Reset(0); ok = false; message = e.Message; }
                    }
                    break;
                default: ok = false; break;
            }
            return new(ok, active, layout, ok ? message : message.Length == 0 ? "入力の世代またはデスクトップが変更されました。" : message);
        }
    }
    public void Tick(bool currentDesktopActive, DesktopInfo currentLayout)
    {
        lock (gate)
        {
            Observe(currentDesktopActive, currentLayout);
            if (lease.Expire()) lease.Reset(0);
            if (!active || !lease.Armed) release();
        }
    }
    private void Observe(bool next, DesktopInfo geometry)
    {
        if (active != next || !DesktopNative.SameLayout(layout, geometry))
        { release(); lease.Reset(0); layout = geometry; }
        active = next;
    }
}
