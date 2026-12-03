using System.Text.Json;
using SaruKey.Setup;

var repository = new DirectoryInfo(AppContext.BaseDirectory);
while (repository is not null && !File.Exists(Path.Combine(repository.FullName, "Directory.Build.props"))) repository = repository.Parent;
if (repository is null) throw new InvalidOperationException("Run setup tests from the project build output.");
var root = Path.GetFullPath(args.Length == 1 ? args[0] : Path.Combine(repository.FullName, "artifacts", "setup-tests-" + Guid.NewGuid().ToString("N")));
if (!Path.GetFileName(root).StartsWith("setup-tests-", StringComparison.Ordinal) || !string.Equals(Path.GetFileName(Path.GetDirectoryName(root)), "artifacts", StringComparison.Ordinal)) throw new InvalidOperationException("Tests require an isolated artifacts/setup-tests-* directory.");
SafePaths.NoLinks(root); Directory.CreateDirectory(root);
var count = 0;
void Check(bool condition, string message) { if (!condition) throw new Exception(message); Console.WriteLine("PASS setup: " + message); count++; }
void Reject(Action action, string message) { try { action(); } catch (Exception e) when (e is InvalidDataException or IOException or InvalidOperationException or AggregateException) { Check(true, message); return; } throw new Exception("Expected rejection: " + message); }
void MakePayload(string path, string version, params (string Path, string Text)[] files)
{
    Directory.CreateDirectory(path); var list = new List<PayloadFile>();
    foreach (var (relative, text) in files) { var destination = SafePaths.Child(path, relative); Directory.CreateDirectory(Path.GetDirectoryName(destination)!); File.WriteAllText(destination, text); list.Add(SafePaths.Describe(path, relative)); }
    File.WriteAllText(Path.Combine(path, Payload.ManifestName), JsonSerializer.Serialize(new Payload(version, list)));
}
foreach (var path in new[] { "../escape", @"..\escape", @"C:\Windows\file", "file:ads", "CON.txt", "folder./file", "folder//file", "file. ", "folder/../file" }) Reject(() => SafePaths.Relative(path), "reject unsafe payload path " + path);
Check(SasPolicy.Decide(null) == SasPolicyAction.InstallServicesPermission, "SAS requires explicit installer opt-in for an unset policy");
foreach (var value in new object[] { 0, 2, 99, "1" }) Check(SasPolicy.Decide(value) == SasPolicyAction.RefuseExistingRestriction, "preserve restrictive/unrecognized SAS policy " + value);
foreach (var value in new[] { 1, 3 }) Check(SasPolicy.Decide(value) == SasPolicyAction.AlreadyAllowed, "preserve existing allowed SAS policy " + value);
Check(SasPolicy.CanRestore(1, 1) && !SasPolicy.CanRestore(0, 1) && !SasPolicy.CanRestore(null, 1), "restore SAS only when installed value remains");
var priorMarker = System.Text.Encoding.UTF8.GetBytes("{\"Existed\":false,\"Previous\":null,\"Installed\":1}");
var retryRollback = SasPolicy.PlanRollback(1, null, priorMarker);
Check(retryRollback.RestorePolicy && retryRollback.PreviousValue is null && retryRollback.PreviousMarker!.SequenceEqual(priorMarker), "failed SAS retry restores prior unset policy and existing marker independently");
var externalChange = SasPolicy.PlanRollback(0, null, priorMarker);
Check(!externalChange.RestorePolicy && externalChange.PreviousMarker!.SequenceEqual(priorMarker), "SAS rollback preserves policy changed externally during setup");
var initialRollback = SasPolicy.PlanRollback(1, null, null);
Check(initialRollback.RestorePolicy && initialRollback.PreviousValue is null && initialRollback.PreviousMarker is null, "first-enable rollback removes only the new SAS value and marker");
var source = Path.Combine(root, "source"); var install = Path.Combine(root, "install");
MakePayload(source, "0.2.0", ("app.exe", "new-app"), (@"docs\help.md", "new-help"));
MakePayload(install, "0.1.1", ("app.exe", "old-app"), ("obsolete.dll", "old-only"));
File.WriteAllText(Path.Combine(install, "unrelated.txt"), "keep");
var tx = new FileTransaction(install, Path.Combine(root, "transaction-success")); var payload = tx.Stage(source); tx.Backup(payload); tx.Apply(payload);
Check(File.ReadAllText(Path.Combine(install, "app.exe")) == "new-app", "replace staged and verified payload");
Check(!File.Exists(Path.Combine(install, "obsolete.dll")), "remove only obsolete manifest-owned file");
Check(File.ReadAllText(Path.Combine(install, "unrelated.txt")) == "keep", "preserve unrelated install file");
tx.Rollback();
Check(File.ReadAllText(Path.Combine(install, "app.exe")) == "old-app", "failed health path restores previous binary");
Check(File.ReadAllText(Path.Combine(install, "obsolete.dll")) == "old-only", "rollback restores obsolete owned file");
Check(!File.Exists(Path.Combine(install, @"docs\help.md")), "rollback removes newly introduced file");
Check(Payload.Read(install).Version == "0.1.1", "rollback restores prior ownership manifest");
File.WriteAllText(Path.Combine(source, "app.exe"), "tampered");
var bad = new FileTransaction(install, Path.Combine(root, "transaction-tamper"));
Reject(() => bad.Stage(source), "tampered staged payload is rejected before install mutation");
Check(File.ReadAllText(Path.Combine(install, "app.exe")) == "old-app", "tamper rejection leaves installed data intact");
MakePayload(source, "0.2.0", ("app.exe", "new-app"), (@"docs\help.md", "new-help"));
var lockedTx = new FileTransaction(install, Path.Combine(root, "transaction-locked")); var next = lockedTx.Stage(source);
using (var locked = new FileStream(Path.Combine(install, "app.exe"), FileMode.Open, FileAccess.Read, FileShare.None)) Reject(() => lockedTx.Backup(next), "locked old file aborts before replacing any file");
Check(File.ReadAllText(Path.Combine(install, "obsolete.dll")) == "old-only", "backup failure preserves other installed files");
var older = new Payload("0.1.0", next.Files);
Reject(() => new FileTransaction(install, Path.Combine(root, "transaction-old")).Backup(older), "installed manifest prevents downgrade");
FileTransaction.RemoveOwned(install);
Check(!File.Exists(Path.Combine(install, "app.exe")) && !File.Exists(Path.Combine(install, "obsolete.dll")), "uninstall removes only owned payload files");
Check(File.ReadAllText(Path.Combine(install, "unrelated.txt")) == "keep", "uninstall preserves unknown file and nonempty installation directory");
count += CertificatePrivateKeyTests.Run();
count += InteractiveAppRestartTests.Run();
Console.WriteLine($"All {count} isolated setup assertions passed. Certificate fixtures used temporary CurrentUser keys only; no machine certificates, services, firewall or machine registry were changed.");
