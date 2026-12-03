using System.Runtime.InteropServices;

namespace SaruKey.Setup;

internal sealed record FirewallRule(string Name, string Application, string Ports, string RemotePorts, int Protocol, int Profiles, string Remote, bool Enabled, int Action, int Direction, string Grouping);

internal static class Integration
{
    private const string Group = "SaruKey v2 owned rules";
    private static readonly string[] RuleNames = ["SaruKey v2 controller TCP", "SaruKey v2 controller discovery", "SaruKey v2 receiver TCP", "SaruKey v2 receiver discovery"];
    private static dynamic Firewall() => Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2") ?? throw new InvalidOperationException("Windows Firewall unavailable."))!;
    public static List<FirewallRule> ReadFirewall(string installRoot)
    {
        dynamic policy = Firewall(); var result = new List<FirewallRule>();
        try
        {
            foreach (dynamic rule in policy.Rules)
            {
                try
                {
                    if (!RuleNames.Contains((string)rule.Name)) continue;
                    if ((string)rule.Grouping != Group || !new[] { Path.Combine(installRoot, "SaruKey.exe"), Path.Combine(installRoot, "SaruKey.Receiver.exe") }.Contains((string)rule.ApplicationName, StringComparer.OrdinalIgnoreCase)) throw new InvalidOperationException("An unrelated firewall rule uses a SaruKey rule name.");
                    result.Add(new(rule.Name, rule.ApplicationName, rule.LocalPorts, rule.RemotePorts, rule.Protocol, rule.Profiles, rule.RemoteAddresses, rule.Enabled, rule.Action, rule.Direction, rule.Grouping));
                }
                finally { Marshal.FinalReleaseComObject(rule); }
            }
        }
        finally { Marshal.FinalReleaseComObject(policy); }
        return result;
    }
    public static void SetFirewall(string installRoot)
    {
        var rules = new List<FirewallRule>();
        rules.Add(new(RuleNames[0], Path.Combine(installRoot, "SaruKey.exe"), "47121,47122", "*", 6, 3, "LocalSubnet", true, 1, 1, Group));
        rules.Add(new(RuleNames[1], Path.Combine(installRoot, "SaruKey.exe"), "47123", "*", 17, 3, "LocalSubnet", true, 1, 1, Group));
        // Data channels remain outbound; only bounded LAN discovery/invitations listen on UDP.
        rules.Add(new(RuleNames[2], Path.Combine(installRoot, "SaruKey.Receiver.exe"), "*", "47121,47122", 6, 3, "LocalSubnet", true, 1, 2, Group));
        rules.Add(new(RuleNames[3], Path.Combine(installRoot, "SaruKey.Receiver.exe"), "47123", "*", 17, 3, "LocalSubnet", true, 1, 1, Group));
        RestoreFirewall(installRoot, rules);
    }
    public static void RestoreFirewall(string installRoot, List<FirewallRule> rules)
    {
        var current = ReadFirewall(installRoot);
        dynamic policy = Firewall();
        try
        {
            foreach (var rule in current) policy.Rules.Remove(rule.Name);
            foreach (var item in rules)
            {
                dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule")!)!;
                try
                {
                    rule.Name = item.Name; rule.ApplicationName = item.Application; rule.Protocol = item.Protocol; rule.LocalPorts = item.Ports; rule.RemotePorts = item.RemotePorts; rule.RemoteAddresses = item.Remote; rule.Profiles = item.Profiles; rule.Direction = item.Direction; rule.Action = item.Action; rule.Grouping = item.Grouping; rule.Enabled = item.Enabled; rule.EdgeTraversal = false;
                    policy.Rules.Add(rule);
                }
                finally { Marshal.FinalReleaseComObject(rule); }
            }
        }
        finally { Marshal.FinalReleaseComObject(policy); }
    }
    public static string MenuPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "SaruKey", "SaruKey.lnk");
    public static string DesktopPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "SaruKey.lnk");
    public static void Shortcut(string path, string installRoot, bool create)
    {
        SafePaths.NoLinks(path);
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;
        dynamic? link = null;
        try
        {
            var exists = File.Exists(path);
            if (!create && !exists) return;
            link = shell.CreateShortcut(path);
            var target = Path.Combine(installRoot, "SaruKey.exe");
            if (exists && !target.Equals((string)link.TargetPath, StringComparison.OrdinalIgnoreCase))
            {
                if (create) throw new IOException("An unrelated shortcut uses the SaruKey shortcut path.");
                return;
            }
            if (create)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                link.TargetPath = target; link.WorkingDirectory = installRoot; link.Description = "SaruKey"; link.Save();
            }
            else File.Delete(path);
        }
        finally { if (link is not null) Marshal.FinalReleaseComObject(link); Marshal.FinalReleaseComObject(shell); }
    }
}
