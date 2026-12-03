using System.Buffers.Binary;
using SaruKey.Core;
using SaruKey.Core.Networking;
using SaruKey.Core.Services;
using SaruKey.Windows.Services;

namespace SaruKey.Receiver;

public sealed partial class ReceiverHost
{
    private sealed record PendingClipboard(long Epoch, ClipboardPacket Packet);
    private PendingClipboard? _pendingClipboard;
    private long _clipboardVersion;
    private readonly SemaphoreSlim _clipboardPublish = new(1, 1);

    public async Task<ReceiverClipboardResponse> HandleClipboardAsync(PipeCaller caller, ReceiverClipboardRequest request, CancellationToken ct)
    {
        if (!caller.IsActiveConsoleUser) return new(false, "現在のコンソール利用者だけが共有できます。", _state);
        if (_brokerState is not { Ready: true, SecureDesktop: false, ClipboardAvailable: true })
            return new(false, "保護されたデスクトップでは共有できません。", _state);
        if (request.Operation == ClipboardOperation.Poll)
        {
            // A bridge must be allowed to register before ClipboardAvailable becomes true.
            Interlocked.Exchange(ref _bridgeSeen, Environment.TickCount64);
            await RefreshStateAsync(ct).ConfigureAwait(false);
            var state = _state;
            var pending = Volatile.Read(ref _pendingClipboard);
            return new(true, state.Message, state,
                state.ClipboardAvailable && request.Epoch == state.Epoch && pending?.Epoch == state.Epoch && pending.Packet.Version > request.AfterVersion
                    ? pending.Packet : null);
        }
        if (request.Operation != ClipboardOperation.Publish || request.Payload is null)
            return new(false, "共有データがありません。", _state);
        await _clipboardPublish.WaitAsync(ct).ConfigureAwait(false);
        string? temporary = null;
        try
        {
            var state = _state;
            if (!ClipboardCurrent(state.Epoch) || state.Epoch != request.Epoch || _transport is null)
                return new(false, "デスクトップの状態が変わったため共有を中止しました。", state);
            ValidatePacket(request.Payload);
            Interlocked.Increment(ref _clipboardVersion);
            Interlocked.Exchange(ref _pendingClipboard, null);
            var packet = request.Payload;
            ClipboardContent content;
            if (packet.Kind == ClipboardKind.File)
            {
                string directory = Path.Combine(_directory, "outgoing", Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(directory);
                temporary = Path.Combine(directory, packet.FileName!);
                await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, FileOptions.Asynchronous))
                    await output.WriteAsync(packet.Data!, ct).ConfigureAwait(false);
                content = new(ClipboardKind.File, FilePath: temporary, FileName: packet.FileName);
            }
            else content = new(packet.Kind, packet.Text, packet.Data);
            if (!ClipboardCurrent(request.Epoch)) return new(false, "共有を中止しました。", _state);
            var transport = _transport;
            if (transport is null) return new(false, "接続していません。", _state);
            await transport.SendClipboardAsync(content, cancellationToken: ct).ConfigureAwait(false);
            return new(true, "共有データを送信しました。", _state);
        }
        catch (Exception e) when (e is ArgumentException or IOException or InvalidDataException or TimeoutException or InvalidOperationException)
        { return new(false, e.Message, _state); }
        finally
        {
            if (temporary is not null)
                try { File.Delete(temporary); Directory.Delete(Path.GetDirectoryName(temporary)!); } catch (IOException) { }
            _clipboardPublish.Release();
        }
    }

    private async Task ReceiveClipboardAsync(ClipboardContent content)
    {
        long epoch = _state.Epoch;
        long version = Interlocked.Increment(ref _clipboardVersion);
        if (!ClipboardCurrent(epoch)) return;
        try
        {
            byte[]? bytes = content.Png;
            if (content.Kind == ClipboardKind.File)
            {
                string path = Path.GetFullPath(content.FilePath ?? throw new InvalidDataException("転送ファイルがありません。"));
                string prefix = Path.Combine(_directory, "received") + Path.DirectorySeparatorChar;
                if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("転送キャッシュの外にはアクセスできません。");
                var info = new FileInfo(path);
                if (info.Length > PeerTransport.MaximumFileBytes || info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    throw new InvalidDataException("転送ファイルが無効です。");
                bytes = await File.ReadAllBytesAsync(path, _stop.Token).ConfigureAwait(false);
            }
            var packet = new ClipboardPacket(content.Kind, content.Text, bytes, content.FileName, version);
            ValidatePacket(packet);
            if (ClipboardCurrent(epoch) && version == Interlocked.Read(ref _clipboardVersion))
                Volatile.Write(ref _pendingClipboard, new(epoch, packet));
        }
        catch (Exception e) when (e is IOException or InvalidDataException or OperationCanceledException or UnauthorizedAccessException)
        { _message = "クリップボード共有を中止しました: " + e.Message; }
    }

    private bool ClipboardCurrent(long epoch)
    {
        var route = Volatile.Read(ref _route);
        var broker = Volatile.Read(ref _brokerState);
        return route.State.Epoch == epoch && route.State.ClipboardAvailable && route.BrokerEpoch == broker.Epoch && broker.Ready && !broker.SecureDesktop;
    }

    public static void ValidatePacket(ClipboardPacket packet)
    {
        switch (packet.Kind)
        {
            case ClipboardKind.Text:
                if ((packet.Text?.Length ?? 0) > PeerTransport.MaximumTextCharacters || packet.Data is not null || packet.FileName is not null)
                    throw new InvalidDataException("共有テキストが無効か上限を超えています。");
                break;
            case ClipboardKind.Png:
                byte[] bytes = packet.Data ?? throw new InvalidDataException("PNGデータがありません。");
                ReadOnlySpan<byte> signature = [137, 80, 78, 71, 13, 10, 26, 10];
                if (bytes.Length is < 24 || bytes.LongLength > PeerTransport.MaximumClipboardBytes || !bytes.AsSpan(0, 8).SequenceEqual(signature) || packet.FileName is not null)
                    throw new InvalidDataException("PNGデータが無効か32MiBを超えています。");
                uint width = BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(16, 4)), height = BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(20, 4));
                if (width is 0 or > 32768 || height is 0 or > 32768 || (ulong)width * height > 32_000_000)
                    throw new InvalidDataException("画像サイズが上限を超えています。");
                break;
            case ClipboardKind.File:
                if (packet.Data is null || packet.Data.LongLength > PeerTransport.MaximumFileBytes) throw new InvalidDataException("ファイルは100MBまでです。");
                var name = packet.FileName;
                if (string.IsNullOrWhiteSpace(name) || name.Length > 240 || name is "." or ".." || name.EndsWith(' ') || name.EndsWith('.') ||
                    name.Any(c => char.IsControl(c) || "\\/:*?\"<>|".Contains(c))) throw new InvalidDataException("ファイル名が無効です。");
                string stem = name.Split('.')[0].ToUpperInvariant();
                if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CLOCK$" ||
                    (stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal)) && stem[3] is >= '1' and <= '9'))
                    throw new InvalidDataException("予約されたファイル名は使用できません。");
                break;
            default: throw new InvalidDataException("未対応の共有形式です。");
        }
    }
}
