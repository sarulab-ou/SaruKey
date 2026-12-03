using SaruKey.Core.Services;

namespace SaruKey.Windows.Services;

public sealed class BrokerInputClient
{
    public Task<BrokerResponse> RequestAsync(BrokerRequest request, CancellationToken cancellationToken = default) =>
        LocalPipeClient.RequestAsync<BrokerRequest, BrokerResponse>(ServicePaths.BrokerPipe, request, cancellationToken, 65536);
    public Task<BrokerResponse> GetStatusAsync(CancellationToken cancellationToken = default) => RequestAsync(new(BrokerOperation.Status), cancellationToken);
}
