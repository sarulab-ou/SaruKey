using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace SaruKey.Windows.Services;

public static class ServicePaths
{
    public const string BrokerServiceName = "SaruKeyBroker";
    public const string ReceiverServiceName = "SaruKeyReceiver";
    public const string BrokerPipe = "SaruKey.Broker.v2";
    public const string ReceiverPipe = "SaruKey.Receiver.v2";
    public const string ClipboardPipe = "SaruKey.Clipboard.v2";
    public const string AgentPipePrefix = "SaruKey.Agent.";
    public static string InstallDirectory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SaruKey");
    public static string DataDirectory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SaruKey");
    public static SecurityIdentifier ReceiverSid => ServiceSid(ReceiverServiceName);
    public static SecurityIdentifier BrokerSid => ServiceSid(BrokerServiceName);

    // Service SIDs are the SHA-1 of the uppercase Unicode service name, not a secret.
    public static SecurityIdentifier ServiceSid(string serviceName)
    {
        var hash = SHA1.HashData(Encoding.Unicode.GetBytes(serviceName.ToUpperInvariant()));
        return new SecurityIdentifier("S-1-5-80-" + string.Join('-', Enumerable.Range(0, 5).Select(i =>
            System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(hash.AsSpan(i * 4, 4)))));
    }
}
