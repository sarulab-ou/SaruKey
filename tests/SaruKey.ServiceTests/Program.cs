using System.Buffers.Binary;
using System.ComponentModel;
using System.IO.Pipes;
using System.Security.Principal;
using SaruKey.Core;
using SaruKey.Windows;
using SaruKey.Windows.Services;

int assertions = 0;
void Check(bool result, string name) { if (!result) throw new Exception(name); assertions++; }
async Task Reject<T>(Func<Task> action, string name) where T : Exception
{ try { await action(); throw new Exception(name + ": accepted"); } catch (T) { assertions++; } }

var serviceSnapshot = new ServiceServerSnapshot(123, 4, 0x10, 0x10,
    '"' + Path.Combine(ServicePaths.InstallDirectory, "SaruKey.Receiver.exe") + '"', @"NT AUTHORITY\LocalService", 3);
Check(ServiceServerIdentity.Matches(ServicePaths.ReceiverPipe, 123, serviceSnapshot), "SCM receiver identity without process-token access");
Check(ServiceServerIdentity.Matches(ServicePaths.ClipboardPipe, 123, serviceSnapshot), "clipboard pipe requires the same receiver service");
Check(!ServiceServerIdentity.Matches(ServicePaths.ReceiverPipe, 124, serviceSnapshot), "SCM PID mismatch rejects squatted pipe");
Check(!ServiceServerIdentity.Matches(ServicePaths.ReceiverPipe, 0, serviceSnapshot with { ProcessId = 0 }), "SCM zero PID never authenticates");
Check(!ServiceServerIdentity.Matches(ServicePaths.ReceiverPipe, 123, serviceSnapshot with { State = 1 }), "stopped SCM service rejected");
Check(!ServiceServerIdentity.Matches(ServicePaths.ReceiverPipe, 123, serviceSnapshot with { State = 2 }), "starting SCM service waits until running");
Check(!ServiceServerIdentity.Matches(ServicePaths.ReceiverPipe, 123, serviceSnapshot with { StatusType = 0x20 }), "shared-process status rejected");
Check(!ServiceServerIdentity.Matches(ServicePaths.ReceiverPipe, 123, serviceSnapshot with { ConfiguredType = 0x20 }), "shared-process configuration rejected");
Check(!ServiceServerIdentity.Matches(ServicePaths.ReceiverPipe, 123, serviceSnapshot with { Account = "LocalSystem" }), "unexpected receiver account rejected");
Check(!ServiceServerIdentity.Matches(ServicePaths.ReceiverPipe, 123, serviceSnapshot with { SidType = 0 }), "disabled service SID rejected");
Check(!ServiceServerIdentity.Matches(ServicePaths.ReceiverPipe, 123, serviceSnapshot with { SidType = 1 }), "receiver must retain restricted service SID");
Check(!ServiceServerIdentity.Matches(ServicePaths.ReceiverPipe, 123, serviceSnapshot with { BinaryPath = serviceSnapshot.BinaryPath + " --other" }), "unexpected service arguments rejected");
Check(!ServiceServerIdentity.Matches(ServicePaths.ReceiverPipe, 123, serviceSnapshot with { BinaryPath = @"C:\Users\Public\SaruKey.Receiver.exe" }), "unprotected service path rejected");
Check(!ServiceServerIdentity.Matches(ServicePaths.BrokerPipe, 123, serviceSnapshot), "receiver cannot impersonate broker");
var brokerSnapshot = serviceSnapshot with { BinaryPath = '"' + Path.Combine(ServicePaths.InstallDirectory, "SaruKey.Broker.exe") + '"', Account = "LocalSystem", SidType = 1 };
Check(ServiceServerIdentity.Matches(ServicePaths.BrokerPipe, 123, brokerSnapshot), "SCM broker identity for restricted receiver caller");
Check(!ServiceServerIdentity.Matches(ServicePaths.BrokerPipe, 123, brokerSnapshot with { SidType = 0 }), "broker SID requirement preserved");

long clock = 100;
var lease = new InputLease(() => clock);
Check(!lease.Accepts(1), "unarmed rejects");
lease.Reset(7);
Check(!lease.Heartbeat(6), "stale heartbeat rejected");
Check(lease.Heartbeat(7), "current heartbeat arms");
Check(lease.Accepts(7) && !lease.Accepts(6), "only current epoch accepted");
clock += 1999;
Check(lease.Accepts(7), "lease before deadline");
clock++;
Check(!lease.Accepts(7), "deadline fails closed");
Check(!lease.Heartbeat(7), "late heartbeat cannot revive lease");
Check(lease.Epoch == 0, "expired lease needs new activation");
lease.Reset(8); lease.Heartbeat(8); clock += 2000;
Check(lease.Expire() && !lease.Armed, "watchdog expires independently");

var normal = new DesktopInfo([new(0, 0, 1920, 1080)]);
var changed = new DesktopInfo([new(-1000, 0, 2920, 1080)]);
var events = new List<InputEvent>(); int releases = 0;
var session = new AgentInputSession((e, _) => events.Add(e), () => releases++, () => clock);
AgentResponse Call(AgentOperation op, long epoch = 0, InputEvent? value = null, bool active = true, DesktopInfo? layout = null) => session.Handle(new(op, epoch, value), active, layout ?? normal);
Check(Call(AgentOperation.Status).Active, "status reports desktop");
Check(!Call(AgentOperation.Input, 1, new(InputKind.KeyDown, 4)).Success, "activation required");
Check(Call(AgentOperation.Activate, 42).Success, "activate normal desktop");
Check(!Call(AgentOperation.Input, 42, new(InputKind.KeyDown, 4)).Success, "heartbeat required after activation");
Check(Call(AgentOperation.Heartbeat, 42).Success, "lease armed through heartbeat");
Check(Call(AgentOperation.Input, 42, new(InputKind.KeyDown, 4)).Success && events.Count == 1, "accepted key delivered once");
int before = releases; clock += 2001;
Call(AgentOperation.Status);
session.Tick(true, normal);
Check(releases > before, "status polling does not suppress watchdog release");
Check(!Call(AgentOperation.Heartbeat, 42).Success, "watchdog revoked epoch cannot revive");
Call(AgentOperation.Activate, 43); Call(AgentOperation.Heartbeat, 43);
before = releases;
Check(!Call(AgentOperation.Input, 43, new(InputKind.KeyDown, 4), false).Success && releases > before, "desktop switch releases and rejects pending key");
Check(!Call(AgentOperation.Heartbeat, 43).Success, "return to desktop requires new activation");
Call(AgentOperation.Activate, 44); Call(AgentOperation.Heartbeat, 44);
Check(!Call(AgentOperation.Input, 44, new(InputKind.MouseMove, X: 10, Y: 10), layout: changed).Success, "layout change fences coordinates");
Call(AgentOperation.Activate, 45, layout: changed); Call(AgentOperation.Heartbeat, 45, layout: changed);
Check(Call(AgentOperation.Release, layout: changed).Success, "release ignores missing epoch");
Check(!Call(AgentOperation.Input, 45, new(InputKind.KeyDown, 4), layout: changed).Success, "release disarms held stream");
Check(events.Count == 1, "rejected events never reach injector");
Check(!Call((AgentOperation)999).Success, "unknown operations rejected");
var failure = new AgentInputSession((_, _) => throw new IOException("test"), () => releases++, () => clock);
failure.Handle(new(AgentOperation.Activate, 50), true, normal); failure.Handle(new(AgentOperation.Heartbeat, 50), true, normal);
Check(!failure.Handle(new(AgentOperation.Input, 50, new(InputKind.KeyDown, 4)), true, normal).Success, "injection failure fails closed");
Check(!failure.Handle(new(AgentOperation.Heartbeat, 50), true, normal).Success, "injection failure revokes lease");

Check(ServiceInputValidation.IsValid(new(InputKind.KeyDown, 0x89)), "JIS physical usage accepted");
Check(!ServiceInputValidation.IsValid(new(InputKind.KeyDown, 0xFFFFFF)), "unknown HID rejected");
Check(!ServiceInputValidation.IsValid(new(InputKind.MouseMove, X: double.NaN)), "nonfinite position rejected");
Check(!ServiceInputValidation.IsValid(new(InputKind.MouseMove, X: 1000001)), "oversized position rejected");
Check(!ServiceInputValidation.IsValid(new(InputKind.MouseDown, 6)), "unknown mouse button rejected");
Check(!ServiceInputValidation.IsValid(new(InputKind.Wheel, Wheel: int.MinValue)), "overflow wheel rejected");
Check(!ServiceInputValidation.IsValid(new((InputKind)999)), "unknown input kind rejected");
Check(SystemAgentLauncher.SasPolicyAllowsServices(1) && SystemAgentLauncher.SasPolicyAllowsServices(3), "services SAS policy values");
Check(!SystemAgentLauncher.SasPolicyAllowsServices(0) && !SystemAgentLauncher.SasPolicyAllowsServices(2) && !SystemAgentLauncher.SasPolicyAllowsServices(-1), "SAS defaults deny");
Check(DesktopNative.IsExpectedDesktop("Default") && DesktopNative.IsExpectedDesktop("Winlogon") && !DesktopNative.IsExpectedDesktop("ScreenSaver") && !DesktopNative.IsExpectedDesktop("../Default"), "fixed desktop allow list");
var unlocked = SessionSecurity.Classify(1, true, true);
var locked = SessionSecurity.Classify(0, true, true);
Check(!unlocked.IsSecure("Default") && unlocked.IsSecure("Winlogon"), "only unlocked Default may share clipboard");
Check(locked.IsSecure("Default") && locked != unlocked, "LockApp on Default changes security epoch classification");
Check(SessionSecurity.Classify(-1, true, true).IsSecure("Default"), "unknown lock state disables clipboard");
Check(SessionSecurity.Classify(1, false, true).IsSecure("Default"), "prelogon disables clipboard even with unlocked flag");
Check(SessionSecurity.Classify(1, true, false).IsSecure("Default"), "disconnected session disables clipboard");
Check(SessionSecurity.Classify(1, true, true, 2) != SessionSecurity.Classify(1, true, true, 1), "notification sequence fences short lock-unlock even when final state matches");
Check(ServicePaths.ServiceSid("TrustedInstaller").Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", "service SID algorithm known Windows SID");
var consoleCaller = new PipeCaller("S-1-5-21-1", 1, 100, false, true, false, false);
Check(consoleCaller.IsAllowed(PipeAccessPolicy.ActiveConsoleUser) && !consoleCaller.IsAllowed(PipeAccessPolicy.ElevatedAdministrator) && !consoleCaller.IsAllowed(PipeAccessPolicy.ReceiverService), "console caller cannot invoke broker/admin");
var receiverCaller = consoleCaller with { IsActiveConsoleUser = false, IsReceiverService = true, SessionId = 0 };
Check(receiverCaller.IsAllowed(PipeAccessPolicy.ReceiverService) && !receiverCaller.IsAllowed(PipeAccessPolicy.ActiveConsoleUser), "receiver principal is independent of console user");

// The same commit guard used by the real STA writer; callbacks only increment counters, never write a clipboard.
long clipboardEpoch = 10; bool sharing = true; int commits = 0;
long expectedEpoch = clipboardEpoch;
var clipboardGuard = new ClipboardWriteGuard(() => sharing && clipboardEpoch == expectedEpoch);
Check(clipboardGuard.Allowed, "clipboard write starts in allowed epoch");
sharing = false;
Check(!clipboardGuard.TryCommit(() => commits++), "clipboard busy retry cannot write after lock");
clipboardEpoch++; sharing = true;
Check(!clipboardGuard.TryCommit(() => commits++), "quick unlock does not revive old clipboard write");
var newGuard = new ClipboardWriteGuard(() => sharing && clipboardEpoch == 11);
Check(newGuard.TryCommit(() => commits++) && commits == 1, "new epoch clipboard request can commit");
bool stopped = false;
var pendingDecode = new ClipboardWriteGuard(() => !stopped);
Check(pendingDecode.Allowed, "image allowed before decoding");
stopped = true;
Check(!pendingDecode.TryCommit(() => commits++) && commits == 1, "permission checked again after decoding immediately before commit");

var sourceRouter = new InputRouter(new("local", "local", 1, normal));
sourceRouter.SetDevice(new("remote", "remote", 2, normal));
bool sourceDesktop = true; int localMoves = 0; long queuedGeneration = 1;
var queuedEvents = new List<(long Generation, InputEvent Input)>();
sourceRouter.LocalInject += _ => { if (sourceDesktop) localMoves++; };
sourceRouter.Send += (_, value) => queuedEvents.Add((queuedGeneration, value));
sourceRouter.SwitchTo(2); sourceRouter.Handle(new(InputKind.KeyDown, 4));
sourceDesktop = false; queuedGeneration++; sourceRouter.ReturnLocal();
Check(sourceRouter.ActiveSlot == 1 && localMoves == 0, "source lock returns local without injecting onto unavailable desktop");
var retained = queuedEvents.Where(e => e.Generation == queuedGeneration).ToArray();
Check(retained.Length == 1 && retained[0].Input.Kind == InputKind.Reset, "source pause discards queued keys but preserves newly tagged Reset");

await using (var frame = new MemoryStream())
{
    await PipeFrame.WriteAsync(frame, new AgentRequest(AgentOperation.Status), 1024); frame.Position = 0;
    Check((await PipeFrame.ReadAsync<AgentRequest>(frame, 1024)).Operation == AgentOperation.Status, "frame roundtrip");
}
foreach (int length in new[] { -1, 0, 1025, int.MaxValue })
{
    var header = new byte[4]; BinaryPrimitives.WriteInt32LittleEndian(header, length);
    await using var frame = new MemoryStream(header);
    await Reject<InvalidDataException>(() => PipeFrame.ReadAsync<AgentRequest>(frame, 1024), "reject oversized or invalid frame before allocation");
}
await Reject<InvalidDataException>(() => PipeFrame.WriteAsync(new MemoryStream(), new string('x', 1025), 1024), "bounded writes");
await Reject<EndOfStreamException>(() => PipeFrame.ReadAsync<AgentRequest>(new MemoryStream([1, 0]), 1024), "truncated header");

// Only random SaruKey.Test.* pipes: no service installation, native input injection, registry changes, or desktop switching.
string pipeName = "SaruKey.Test." + Guid.NewGuid().ToString("N");
using var stop = new CancellationTokenSource();
int handled = 0;
var server = LocalPipeServer.RunAsync<AgentRequest, AgentResponse>(pipeName, PipeAccessPolicy.CurrentUserForTests,
    (caller, request, _) =>
    {
        Check(caller.UserSid == WindowsIdentity.GetCurrent().User!.Value, "authenticated pipe caller SID");
        Interlocked.Increment(ref handled);
        return Task.FromResult(new AgentResponse(true, false, normal, request.Operation == AgentOperation.Activate ? new string('x', 200_000) : request.Operation.ToString()));
    }, stop.Token, 262144);
try
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    var answer = await LocalPipeClient.RequestAsync<AgentRequest, AgentResponse>(pipeName, new(AgentOperation.Status), deadline.Token, 1024, (uint)Environment.ProcessId);
    Check(answer.Success && answer.Message == "Status", "real isolated named pipe roundtrip");
    await Reject<UnauthorizedAccessException>(() => LocalPipeClient.RequestAsync<AgentRequest, AgentResponse>(pipeName, new(AgentOperation.Status), deadline.Token, 1024, (uint)Environment.ProcessId + 1), "server PID mismatch rejected");
    Check(handled == 1, "spoofed server request never dispatched");
    var duplicate = LocalPipeServer.RunAsync<AgentRequest, AgentResponse>(pipeName, PipeAccessPolicy.CurrentUserForTests,
        (_, _, _) => throw new Exception("must not run"), deadline.Token, 1024);
    await Reject<Win32Exception>(() => duplicate, "first pipe instance rejects squatting");
    using (var raw = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation))
    {
        await raw.ConnectAsync(deadline.Token);
        byte[] oversized = new byte[4]; BinaryPrimitives.WriteInt32LittleEndian(oversized, int.MaxValue);
        await raw.WriteAsync(oversized, deadline.Token); await raw.FlushAsync(deadline.Token);
    }
    answer = await LocalPipeClient.RequestAsync<AgentRequest, AgentResponse>(pipeName, new(AgentOperation.Status), deadline.Token, 1024);
    Check(answer.Success && handled == 2, "malformed caller cannot terminate pipe server");
    using (var slow = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation))
    {
        await slow.ConnectAsync(deadline.Token);
        await PipeFrame.WriteAsync(slow, new AgentRequest(AgentOperation.Activate), 1024, deadline.Token);
        var header = new byte[4]; await slow.ReadExactlyAsync(header, deadline.Token);
        var body = new byte[BinaryPrimitives.ReadInt32LittleEndian(header)];
        for (int offset = 0; offset < body.Length;)
        {
            int count = Math.Min(4096, body.Length - offset);
            await Task.Delay(2, deadline.Token); // Leave unread output in the server's pipe buffer.
            await slow.ReadExactlyAsync(body.AsMemory(offset, count), deadline.Token); offset += count;
        }
        var large = System.Text.Json.JsonSerializer.Deserialize<AgentResponse>(body)!;
        Check(large.Message.Length == 200_000, "slow reader receives complete response before server disconnects");
        await slow.WriteAsync(new byte[] { 0x06 }, deadline.Token);
        await slow.FlushAsync(deadline.Token);
    }
}
finally { stop.Cancel(); await server; }
Console.WriteLine($"Passed {assertions} service assertions. No real service or desktop was modified.");
