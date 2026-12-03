using SaruKey.Core.Services;

namespace SaruKey.Receiver;

// Local service history survives UI exit. No packet contents or secrets enter this buffer.
internal sealed class ReceiverDiagnosticLog
{
    private const int Capacity = 40;
    private readonly object _gate = new();
    private readonly Guid _instance = Guid.NewGuid();
    private readonly Queue<ReceiverLogEntry> _entries = new();
    private readonly Dictionary<string, long> _lastByCategory = new();
    private long _sequence;

    public void Add(string message, string? category = null)
    {
        lock (_gate)
        {
            // Network categories are fixed by the application. Repeated LAN queries
            // must not crowd out every useful result before the UI can read it.
            if (category != null)
            {
                long now = Environment.TickCount64;
                if (_lastByCategory.TryGetValue(category, out long previous) && now - previous < 1000) return;
                _lastByCategory[category] = now;
            }
            if (_entries.Count == Capacity) _entries.Dequeue();
            _entries.Enqueue(new(++_sequence, DateTimeOffset.UtcNow, message));
        }
    }

    public ReceiverLogSnapshot Snapshot()
    {
        lock (_gate) return new(_instance, _entries.ToArray());
    }
}
