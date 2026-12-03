using SaruKey.Windows.Services;

namespace SaruKey.Broker;

internal static class Program
{
    private static int Main()
    {
        try { return ServiceRunner.Run(ServicePaths.BrokerServiceName, token => new BrokerHost().RunAsync(token)); }
        catch (Exception e) { Console.Error.WriteLine(e.Message); return 1; }
    }
}
