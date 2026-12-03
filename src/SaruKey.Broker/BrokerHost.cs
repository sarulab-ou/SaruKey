using System.Diagnostics;
using SaruKey.Core;
using SaruKey.Core.Services;
using SaruKey.Windows.Services;

namespace SaruKey.Broker;

internal sealed class BrokerHost
{
    private readonly SemaphoreSlim gate = new(1);
    private readonly List<AgentConnection> agents = [];
    private readonly InputLease lease = new();
    private AgentConnection? active;
    private uint session = uint.MaxValue;
    private long epoch = DateTime.UtcNow.Ticks;
    private ReceiverState state = ReceiverState.Unavailable();
    private ConsoleSessionSecurity safety = SessionSecurity.Classify(-1, false, false);

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        _ = ProtectedInstallation.RequireBinary("SaruKey.Broker.exe");
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var server = LocalPipeServer.RunAsync<BrokerRequest, BrokerResponse>(ServicePaths.BrokerPipe, PipeAccessPolicy.ReceiverService,
            async (_, request, ct) =>
            {
                await gate.WaitAsync(ct).ConfigureAwait(false);
                try { return await HandleAsync(request, ct).ConfigureAwait(false); }
                finally { gate.Release(); }
            }, lifetime.Token, 65536);
        try
        {
            while (!lifetime.IsCancellationRequested && !server.IsCompleted)
            {
                await gate.WaitAsync(lifetime.Token).ConfigureAwait(false);
                try { await RefreshAsync(lifetime.Token).ConfigureAwait(false); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or InvalidOperationException or OperationCanceledException)
                { await InvalidateAsync("入力エージェントを準備できません: " + e.Message).ConfigureAwait(false); }
                finally { gate.Release(); }
                await Task.Delay(200, lifetime.Token).ConfigureAwait(false);
            }
            await server.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        finally
        {
            lifetime.Cancel();
            await gate.WaitAsync().ConfigureAwait(false);
            try { await Task.WhenAll(agents.Select(a => a.DisposeAsync().AsTask())).ConfigureAwait(false); agents.Clear(); }
            finally { gate.Release(); }
            try { await server.ConfigureAwait(false); } catch (OperationCanceledException) { }
        }
    }
    private async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken ct)
    {
        var currentSafety = SessionSecurity.Query(session);
        if (currentSafety != safety)
        {
            safety = currentSafety;
            await InvalidateAsync("Windowsのロック状態またはログイン状態が変わりました。").ConfigureAwait(false);
        }
        if (request.Operation == BrokerOperation.Status) return new(true, state.Message, state);
        if (request.Operation == BrokerOperation.Release)
        {
            await InvalidateAsync("押下中の入力を解放しました。").ConfigureAwait(false);
            return new(true, "押下中の入力を解放しました。", state);
        }
        if (!state.Ready || active == null || request.Epoch <= 0 || request.Epoch != state.Epoch ||
            session != DesktopNative.ActiveConsoleSessionId)
            return new(false, "slaveの入力状態が変更されました。", state);
        try
        {
            if (request.Operation == BrokerOperation.Heartbeat)
            {
                var answer = await active.CallAsync(new(AgentOperation.Heartbeat, request.Epoch), ct).ConfigureAwait(false);
                if (answer.Success) lease.Heartbeat(request.Epoch);
                else await InvalidateAsync(answer.Message).ConfigureAwait(false);
                return new(answer.Success, answer.Message, state);
            }
            if (!lease.Accepts(request.Epoch)) return new(false, "入力接続の有効期限が切れました。", state);
            if (request.Operation == BrokerOperation.SecureAttention)
            {
                var check = await active.CallAsync(new(AgentOperation.Status), ct).ConfigureAwait(false);
                if (!check.Active) { await InvalidateAsync("デスクトップが変更されました。").ConfigureAwait(false); return new(false, state.Message, state); }
                SystemAgentLauncher.RequestSecureAttention(session);
                return new(true, "Ctrl+Alt+Delの送信を要求しました。", state);
            }
            if (request.Operation != BrokerOperation.Input || request.Input == null || !ServiceInputValidation.IsValid(request.Input))
                return new(false, "無効な入力要求です。", state);
            var result = await active.CallAsync(new(AgentOperation.Input, request.Epoch, request.Input), ct).ConfigureAwait(false);
            if (!result.Success) await InvalidateAsync(result.Message).ConfigureAwait(false);
            return new(result.Success, result.Message, state);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or InvalidOperationException or OperationCanceledException)
        { await InvalidateAsync(e.Message).ConfigureAwait(false); return new(false, e.Message, state); }
    }
    private async Task RefreshAsync(CancellationToken ct)
    {
        uint nextSession = DesktopNative.ActiveConsoleSessionId;
        if (session != nextSession || agents.Any(a => a.Process.HasExited))
        {
            await InvalidateAsync("コンソールセッションを切り替えています。").ConfigureAwait(false);
            await Task.WhenAll(agents.Select(a => a.DisposeAsync().AsTask())).ConfigureAwait(false);
            agents.Clear(); session = nextSession;
        }
        if (session is 0 or uint.MaxValue) return;
        var currentSafety = SessionSecurity.Query(session);
        if (currentSafety != safety)
        {
            safety = currentSafety;
            await InvalidateAsync("Windowsのロック状態またはログイン状態が変わりました。").ConfigureAwait(false);
        }
        if (agents.Count != 2)
        {
            foreach (var desktop in new[] { "Default", "Winlogon" })
            {
                if (agents.Any(a => a.DesktopName == desktop)) continue;
                var pipe = ServicePaths.AgentPipePrefix + Guid.NewGuid().ToString("N");
                agents.Add(new(SystemAgentLauncher.Launch(session, desktop, pipe), pipe, desktop));
            }
        }
        AgentConnection? candidate = null; AgentResponse? status = null;
        foreach (var agent in agents)
        {
            var reply = await agent.CallAsync(new(AgentOperation.Status), ct).ConfigureAwait(false);
            if (reply.Active) { if (candidate != null) throw new InvalidOperationException("Multiple input desktops were reported."); candidate = agent; status = reply; }
        }
        if (candidate == null || status == null)
        { if (state.Ready) await InvalidateAsync("操作可能なデスクトップを待っています。").ConfigureAwait(false); return; }
        if (active != candidate || !state.Ready || !DesktopNative.SameLayout(state.Desktop, status.Desktop))
        {
            await InvalidateAsync("入力デスクトップを切り替えています。").ConfigureAwait(false);
            active = candidate;
            var activation = await active.CallAsync(new(AgentOperation.Activate, epoch), ct).ConfigureAwait(false);
            if (!activation.Success) { active = null; return; }
            bool secure = safety.IsSecure(active.DesktopName);
            state = new(epoch, true, secure, !secure, SystemAgentLauncher.ServicesMaySendSas(), status.Desktop, secure ? "保護されたデスクトップに接続しています。" : "slaveを操作できます。");
            lease.Reset(epoch);
        }
        else if (state.SasAvailable != SystemAgentLauncher.ServicesMaySendSas()) state = state with { SasAvailable = SystemAgentLauncher.ServicesMaySendSas() };
        if (lease.Expire())
        {
            await InvalidateAsync("入力接続の有効期限が切れたため押下状態を解放しました。").ConfigureAwait(false);
        }
    }
    private async Task InvalidateAsync(string message)
    {
        epoch = checked(epoch + 1); lease.Reset(epoch); active = null;
        state = new(epoch, false, false, false, false, new DesktopInfo([]), message);
        foreach (var agent in agents) await agent.TryReleaseAsync().ConfigureAwait(false);
    }
}

internal sealed class AgentConnection(Process process, string pipe, string desktop) : IAsyncDisposable
{
    public Process Process { get; } = process;
    public string DesktopName { get; } = desktop;
    public async Task<AgentResponse> CallAsync(AgentRequest request, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(2));
        return await LocalPipeClient.RequestAsync<AgentRequest, AgentResponse>(pipe, request, timeout.Token, 65536, (uint)Process.Id).ConfigureAwait(false);
    }
    public async Task TryReleaseAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
        try { await CallAsync(new(AgentOperation.Release), timeout.Token).ConfigureAwait(false); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or OperationCanceledException or InvalidOperationException) { }
    }
    public async ValueTask DisposeAsync()
    {
        try
        {
            if (!Process.HasExited)
            {
                await TryReleaseAsync().ConfigureAwait(false);
                using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
                try { await CallAsync(new(AgentOperation.Stop), stop.Token).ConfigureAwait(false); } catch (Exception e) when (e is IOException or OperationCanceledException or UnauthorizedAccessException) { }
                using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(1));
                try { await Process.WaitForExitAsync(wait.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { if (!Process.HasExited) Process.Kill(); }
            }
        }
        finally { Process.Dispose(); }
    }
}
