using System.Diagnostics;
using System.Security.Principal;
using SaruKey.Core;
using SaruKey.Windows.Services;

namespace SaruKey.InputAgent;

internal static class Program
{
    // This process is started with lpDesktop already selected. It creates no window, hook or UI.
    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            if (args.Length != 8 || args[0] != "--session" || args[2] != "--desktop" || args[4] != "--pipe" || args[6] != "--parent" ||
                !uint.TryParse(args[1], out var session) || !int.TryParse(args[7], out var parentId) || !DesktopNative.IsExpectedDesktop(args[3]) ||
                !args[5].StartsWith(ServicePaths.AgentPipePrefix, StringComparison.Ordinal) ||
                !Guid.TryParseExact(args[5][ServicePaths.AgentPipePrefix.Length..], "N", out _) || session == 0 || session == uint.MaxValue)
                return 2;
            using var identity = WindowsIdentity.GetCurrent();
            if (identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true) return 3;
            var ownPath = ProtectedInstallation.RequireBinary("SaruKey.InputAgent.exe");
            if (!string.Equals(Environment.ProcessPath, ownPath, StringComparison.OrdinalIgnoreCase)) return 3;
            using var parent = Process.GetProcessById(parentId);
            _ = parent.SafeHandle; // Retain the exact process object even if the PID is subsequently reused.
            if (parent.SessionId != 0 || !string.Equals(parent.MainModule?.FileName, ProtectedInstallation.RequireBinary("SaruKey.Broker.exe"), StringComparison.OrdinalIgnoreCase)) return 3;
            using var current = Process.GetCurrentProcess();
            if ((uint)current.SessionId != session) return 3;
            new AgentHost(session, args[3], args[5], parent).RunAsync().GetAwaiter().GetResult();
            return 0;
        }
        catch (Exception e) { Console.Error.WriteLine(e.Message); return 1; }
    }
}

internal sealed class AgentHost(uint session, string desktopName, string pipeName, Process parent)
{
    private readonly DesktopInputInjector injector = new();

    public async Task RunAsync()
    {
        using var shutdown = new CancellationTokenSource();
        var input = new AgentInputSession(injector.Inject, injector.ReleaseAll);
        var pipe = LocalPipeServer.RunAsync<AgentRequest, AgentResponse>(pipeName, PipeAccessPolicy.System,
            (caller, request, _) =>
            {
                if (caller.ProcessId != parent.Id) throw new UnauthorizedAccessException("Only the supervising broker may control this agent.");
                var response = input.Handle(request, DesktopNative.IsActive(session, desktopName), DesktopNative.GetLayout());
                if (request.Operation == AgentOperation.Stop) shutdown.Cancel();
                return Task.FromResult(response);
            }, shutdown.Token, 65536);
        try
        {
            while (!shutdown.IsCancellationRequested && !parent.HasExited && !pipe.IsCompleted)
            {
                input.Tick(DesktopNative.IsActive(session, desktopName), DesktopNative.GetLayout());
                await Task.Delay(100, shutdown.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
        finally
        {
            shutdown.Cancel();
            try { await pipe.ConfigureAwait(false); } catch (OperationCanceledException) { }
            finally { input.Handle(new(AgentOperation.Stop), false, new DesktopInfo([])); injector.Dispose(); }
        }
    }
}
