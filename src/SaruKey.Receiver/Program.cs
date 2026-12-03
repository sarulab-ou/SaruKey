using SaruKey.Receiver;
using SaruKey.Windows.Services;

return ServiceRunner.Run(ServicePaths.ReceiverServiceName, async cancellationToken =>
{
    using var certificate = MachineIdentity.Load();
    await using var receiver = new ReceiverHost(Path.Combine(ServicePaths.DataDirectory, "Receiver"), certificate);
    await receiver.RunAsync(cancellationToken);
});
