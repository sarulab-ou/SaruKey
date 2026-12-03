using Microsoft.Win32;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;

namespace SaruKey.Setup;

internal static class MachineResources
{
    internal const string AppKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\SaruKey";
    internal const string ConfigKey = @"Software\SaruKey";
    internal const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    internal const string SasKey = @"Software\Microsoft\Windows\CurrentVersion\Policies\System";
    internal const string SasValue = "SoftwareSASGeneration";
    internal static RegistryKey Machine => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
    internal static SecurityIdentifier ReceiverSid
    {
        get
        {
            var digest = SHA1.HashData(System.Text.Encoding.Unicode.GetBytes("SARUKEYRECEIVER"));
            return new SecurityIdentifier("S-1-5-80-" + string.Join('-', Enumerable.Range(0, 5).Select(i => System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(digest.AsSpan(i * 4, 4)))));
        }
    }
    internal static void CheckProtectedOwner(string directory)
    {
        if (!Directory.Exists(directory)) return;
        var owner = new DirectoryInfo(directory).GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null || !(owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || owner.IsWellKnown(WellKnownSidType.LocalSystemSid))) throw new UnauthorizedAccessException("The existing machine data directory has an unexpected owner. Refusing to adopt it.");
    }
    internal static void VerifyRuntimeTree(string directory)
    {
        if (!Directory.Exists(directory)) return;
        void Verify(FileSystemInfo item)
        {
            if ((item.Attributes & FileAttributes.ReparsePoint) != 0) throw new UnauthorizedAccessException("Linked runtime dependency.");
            FileSystemSecurity acl = item is DirectoryInfo child ? child.GetAccessControl() : ((FileInfo)item).GetAccessControl();
            bool Trusted(SecurityIdentifier sid) => sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
            if (acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !Trusted(owner)) throw new UnauthorizedAccessException("An existing runtime dependency has an untrusted owner.");
            const FileSystemRights writes = FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                if (rule.AccessControlType == AccessControlType.Allow && !rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) && (rule.FileSystemRights & writes) != 0 && !Trusted((SecurityIdentifier)rule.IdentityReference)) throw new UnauthorizedAccessException("An existing runtime dependency is writable by an unprivileged account.");
            if (item is DirectoryInfo folder) foreach (var entry in folder.EnumerateFileSystemInfos()) Verify(entry);
        }
        Verify(new DirectoryInfo(directory));
    }
    internal static void ProtectDirectory(string directory, SecurityIdentifier? receiver, FileSystemRights receiverRights = FileSystemRights.ReadAndExecute)
    {
        SafePaths.NoLinks(directory);
        var acl = new DirectorySecurity(); acl.SetAccessRuleProtection(true, false);
        acl.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid }) acl.AddAccessRule(new(new SecurityIdentifier(sid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        if (receiver is not null) acl.AddAccessRule(new(receiver, receiverRights, inherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(directory).Create(acl);
        new DirectoryInfo(directory).SetAccessControl(acl);
    }
    internal static void GrantRuntimeRead(string installRoot, Payload payload)
    {
        ProtectDirectory(installRoot, ReceiverSid);
        var directory = new DirectoryInfo(installRoot); var rootAcl = directory.GetAccessControl();
        rootAcl.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        directory.SetAccessControl(rootAcl);
        foreach (var relative in payload.Files.Select(x => Path.GetDirectoryName(x.Path)).Where(x => !string.IsNullOrEmpty(x)).Distinct())
        {
            var path = SafePaths.Child(installRoot, relative!);
            for (var child = new DirectoryInfo(path); !child.FullName.Equals(installRoot, StringComparison.OrdinalIgnoreCase); child = child.Parent!) child.SetAccessControl(rootAcl);
        }
        foreach (var item in payload.Files.Append(SafePaths.Describe(installRoot, Payload.ManifestName)))
        {
            var path = SafePaths.Child(installRoot, item.Path); var acl = new FileSecurity(); acl.SetAccessRuleProtection(true, false);
            acl.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid }) acl.AddAccessRule(new(new SecurityIdentifier(sid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            acl.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            acl.AddAccessRule(new(ReceiverSid, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            new FileInfo(path).SetAccessControl(acl);
        }
    }
    internal static void ProvisionCertificate(string dataRoot)
    {
        var sid = ReceiverSid;
        ProtectDirectory(dataRoot, sid);
        ProtectDirectory(Path.Combine(dataRoot, "Receiver"), sid, FileSystemRights.Modify);
        using var machine = Machine;
        using var config = machine.CreateSubKey(ConfigKey, true);
        var registryAcl = config.GetAccessControl();
        registryAcl.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        registryAcl.AddAccessRule(new(sid, RegistryRights.ReadKey, InheritanceFlags.ContainerInherit, PropagationFlags.None, AccessControlType.Allow));
        config.SetAccessControl(registryAcl);
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine); store.Open(OpenFlags.ReadWrite);
        if (config.GetValue("ReceiverCertificateThumbprint") is string thumbprint)
        {
            var matches = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
            if (matches.Count != 1 || !matches[0].HasPrivateKey) throw new InvalidOperationException("The existing machine certificate is missing; repair trust explicitly instead of silently changing identity.");
            using var certificate = matches[0];
            using var existingKey = certificate.GetRSAPrivateKey();
            if (existingKey is not RSACryptoServiceProvider csp) throw new InvalidOperationException("Unexpected receiver private key provider.");
            ProtectPrivateKey(csp, sid); return;
        }
        var parameters = new CspParameters(24) { KeyContainerName = "SaruKey.Receiver." + Guid.NewGuid().ToString("N"), Flags = CspProviderFlags.UseMachineKeyStore };
        using var rsa = new RSACryptoServiceProvider(3072, parameters) { PersistKeyInCsp = true };
        var request = new CertificateRequest("CN=SaruKey Receiver", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1"), new("1.3.6.1.5.5.7.3.2") }, true));
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(10));
        ProtectPrivateKey(rsa, sid);
        store.Add(created);
        config.SetValue("ReceiverCertificateThumbprint", created.Thumbprint, RegistryValueKind.String);
    }
    private static void ProtectPrivateKey(RSACryptoServiceProvider rsa, SecurityIdentifier receiver)
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Crypto\RSA\MachineKeys", rsa.CspKeyContainerInfo.UniqueKeyContainerName);
        SafePaths.NoLinks(path);
        var acl = new FileSecurity(); acl.SetAccessRuleProtection(true, false);
        acl.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        foreach (var type in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid }) acl.AddAccessRule(new(new SecurityIdentifier(type, null), FileSystemRights.FullControl, AccessControlType.Allow));
        acl.AddAccessRule(new(receiver, FileSystemRights.Read, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(acl);
    }
    internal sealed record SasSnapshot(object? Value, RegistryValueKind? Kind, byte[]? Marker);
    internal static SasSnapshot CaptureSas(string dataRoot)
    {
        using var machine = Machine; using var policy = machine.OpenSubKey(SasKey);
        var value = policy?.GetValue(SasValue);
        var marker = SafePaths.Child(dataRoot, @"Setup\sas-policy.json");
        return new(value, value is null ? null : policy!.GetValueKind(SasValue), File.Exists(marker) ? File.ReadAllBytes(marker) : null);
    }
    internal static void RestoreSasAttempt(string dataRoot, SasSnapshot snapshot)
    {
        using var machine = Machine; using var policy = machine.OpenSubKey(SasKey, true);
        var plan = SasPolicy.PlanRollback(policy?.GetValue(SasValue), snapshot.Value, snapshot.Marker);
        if (plan.RestorePolicy)
        {
            if (plan.PreviousValue is null) policy!.DeleteValue(SasValue, false);
            else policy!.SetValue(SasValue, plan.PreviousValue, snapshot.Kind!.Value);
        }
        var marker = SafePaths.Child(dataRoot, @"Setup\sas-policy.json");
        if (plan.PreviousMarker is null) File.Delete(marker); else File.WriteAllBytes(marker, plan.PreviousMarker);
    }
    internal static bool EnableSas(string dataRoot, SasSnapshot before)
    {
        using var machine = Machine; using var policy = machine.CreateSubKey(SasKey, true);
        var existing = policy.GetValue(SasValue);
        var action = SasPolicy.Decide(existing);
        if (action == SasPolicyAction.AlreadyAllowed) return false;
        if (action == SasPolicyAction.RefuseExistingRestriction) throw new InvalidOperationException("Software Secure Attention Sequence is restricted by an existing policy. SaruKey will not override it.");
        var marker = SafePaths.Child(dataRoot, @"Setup\sas-policy.json");
        try
        {
            File.WriteAllText(marker, JsonSerializer.Serialize(new SasOwnership(false, null, 1)));
            policy.SetValue(SasValue, 1, RegistryValueKind.DWord);
            return true;
        }
        catch { RestoreSasAttempt(dataRoot, before); throw; }
    }
    internal static void RestoreOwnedSas(string dataRoot)
    {
        var marker = SafePaths.Child(dataRoot, @"Setup\sas-policy.json");
        if (!File.Exists(marker)) return;
        var ownership = JsonSerializer.Deserialize<SasOwnership>(File.ReadAllText(marker)) ?? throw new InvalidDataException("Invalid SAS ownership.");
        using var machine = Machine; using var policy = machine.OpenSubKey(SasKey, true);
        if (SasPolicy.CanRestore(policy?.GetValue(SasValue), ownership.Installed))
        {
            if (ownership.Existed && ownership.Previous.HasValue) policy!.SetValue(SasValue, ownership.Previous.Value, RegistryValueKind.DWord);
            else policy!.DeleteValue(SasValue, false);
        }
        File.Delete(marker);
    }
    private sealed record SasOwnership(bool Existed, int? Previous, int Installed);
    internal static Dictionary<string, string>? ReadRegistration()
    {
        using var machine = Machine; using var key = machine.OpenSubKey(AppKey);
        return key?.GetValueNames().ToDictionary(x => x, x => JsonSerializer.Serialize(new RegistryEntry((int)key.GetValueKind(x), Convert.ToString(key.GetValue(x)) ?? "")));
    }
    internal static void RestoreRegistration(Dictionary<string, string>? values)
    {
        using var machine = Machine; machine.DeleteSubKeyTree(AppKey, false);
        if (values is null) return;
        using var key = machine.CreateSubKey(AppKey, true);
        foreach (var pair in values)
        {
            var entry = JsonSerializer.Deserialize<RegistryEntry>(pair.Value)!;
            key.SetValue(pair.Key, entry.Kind == (int)RegistryValueKind.DWord ? int.Parse(entry.Value) : entry.Value, (RegistryValueKind)entry.Kind);
        }
    }
    private sealed record RegistryEntry(int Kind, string Value);
    internal static void Register(string installRoot, string version)
    {
        using var machine = Machine; using var key = machine.CreateSubKey(AppKey, true);
        foreach (var pair in new Dictionary<string, string> { ["DisplayName"] = "SaruKey", ["DisplayVersion"] = version, ["Publisher"] = "SaruLab", ["InstallLocation"] = installRoot, ["DisplayIcon"] = Path.Combine(installRoot, "SaruKey.exe"), ["UninstallString"] = '"' + Path.Combine(installRoot, "Uninstall.exe") + '"', ["QuietUninstallString"] = '"' + Path.Combine(installRoot, "Uninstall.exe") + "\" /S", ["URLInfoAbout"] = "https://github.com/sarulab-ou/SaruKey" }) key.SetValue(pair.Key, pair.Value);
        key.SetValue("NoModify", 1, RegistryValueKind.DWord); key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        using var run = machine.CreateSubKey(RunKey, true); var expected = '"' + Path.Combine(installRoot, "SaruKey.exe") + "\" --receiver-session";
        if (run.GetValue("SaruKeyReceiverUi") is string current && current != expected) throw new InvalidOperationException("An unrelated startup registration uses SaruKeyReceiverUi.");
        run.SetValue("SaruKeyReceiverUi", expected);
    }
    internal static void Unregister(string installRoot)
    {
        using var machine = Machine; using (var key = machine.OpenSubKey(AppKey))
            if (key?.GetValue("InstallLocation") is not string path || !path.Equals(installRoot, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Uninstall registration does not match.");
        machine.DeleteSubKeyTree(AppKey, false);
        using var run = machine.OpenSubKey(RunKey, true);
        if (run?.GetValue("SaruKeyReceiverUi") is string value && value == '"' + Path.Combine(installRoot, "SaruKey.exe") + "\" --receiver-session") run.DeleteValue("SaruKeyReceiverUi");
    }
}
