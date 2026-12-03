using System.Text;

namespace SaruKey.Core.Networking;

public sealed partial class PeerTransport
{
    private sealed record Payload(ClipboardOffer Offer, byte[]? Bytes, string? Path);

    private Payload PreparePayload(ClipboardContent content, string? target)
    {
        byte[]? bytes = null;
        string? path = null;
        string? name = null;
        long length;
        switch (content.Kind)
        {
            case ClipboardKind.Text:
                if ((content.Text?.Length ?? 0) > MaximumTextCharacters) throw new InvalidDataException("テキストは4,194,304文字まで共有できます。");
                bytes = Encoding.UTF8.GetBytes(content.Text ?? "");
                length = bytes.Length;
                break;
            case ClipboardKind.Png:
                bytes = content.Png?.ToArray() ?? throw new InvalidDataException("An image is required.");
                ValidatePng(bytes);
                length = bytes.Length;
                break;
            case ClipboardKind.File:
                path = Path.GetFullPath(content.FilePath ?? throw new InvalidDataException("A file path is required."));
                var file = new FileInfo(path);
                if (!file.Exists || file.Attributes.HasFlag(FileAttributes.Directory) || file.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    throw new InvalidDataException("Only a regular single file can be transferred; folders and symbolic links are unsupported.");
                length = file.Length;
                name = content.FileName ?? file.Name;
                ValidateFileName(name);
                break;
            default: throw new InvalidDataException("Unsupported clipboard format.");
        }
        var offer = new ClipboardOffer(Guid.NewGuid().ToString("N"), 0, _settings.DeviceId, content.Kind, length, name, target,
            Volatile.Read(ref _receiverState)!.Epoch);
        ValidateOffer(offer);
        return new(offer, bytes, path);
    }

    private static void ValidateOffer(ClipboardOffer offer)
    {
        if (!Guid.TryParseExact(offer.TransferId, "N", out _) || !Guid.TryParseExact(offer.OriginId, "N", out _) ||
            (offer.TargetId is not null && !Guid.TryParseExact(offer.TargetId, "N", out _)) ||
            !Enum.IsDefined(offer.Kind) || offer.Version < 0 || offer.Length < 0 || offer.OriginEpoch <= 0 ||
            offer.Length > (offer.Kind == ClipboardKind.File ? MaximumFileBytes : MaximumClipboardBytes))
            throw new InvalidDataException("Invalid transfer offer or transfer exceeds the size limit.");
        if (offer.Kind == ClipboardKind.Text && offer.Length > MaximumTextCharacters * 3L)
            throw new InvalidDataException("Text clipboard exceeds the supported limit.");
        if (offer.RecipientEpochs is not null && (offer.RecipientEpochs.Count > 4 ||
            offer.RecipientEpochs.Any(p => !Guid.TryParseExact(p.Key, "N", out _) || p.Value < 0)))
            throw new InvalidDataException("Invalid clipboard receiver epochs.");
        if (offer.Kind == ClipboardKind.File) ValidateFileName(offer.FileName);
        if (offer.Kind == ClipboardKind.Png && offer.Length < 24) throw new InvalidDataException("Invalid PNG image.");
    }

    private static void ValidateFileName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 240 || name is "." or ".." ||
            name.EndsWith(' ') || name.EndsWith('.') || name.Any(c => char.IsControl(c) || "\\/:*?\"<>|".Contains(c)))
            throw new InvalidDataException("Unsafe file name.");
        string stem = name.Split('.')[0].ToUpperInvariant();
        if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CLOCK$" ||
            (stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal)) && stem[3] is >= '1' and <= '9'))
            throw new InvalidDataException("Reserved file name.");
    }

    private static void ValidatePng(byte[] bytes)
    {
        ReadOnlySpan<byte> magic = [137, 80, 78, 71, 13, 10, 26, 10];
        if (bytes.Length < 24 || !bytes.AsSpan(0, 8).SequenceEqual(magic)) throw new InvalidDataException("Invalid PNG image.");
        uint width = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(16, 4));
        uint height = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(20, 4));
        if (width is 0 or > 32768 || height is 0 or > 32768 || (ulong)width * height > 32_000_000)
            throw new InvalidDataException("Image dimensions exceed the supported limit.");
    }

    private async Task<ClipboardOffer> GrantOfferAsync(ClipboardOffer proposed, CancellationToken ct)
    {
        ValidateOffer(proposed);
        if (proposed.TargetId is not null && proposed.TargetId != _settings.DeviceId && !_connections.ContainsKey(proposed.TargetId))
            throw new InvalidDataException("The transfer destination is not connected.");
        await _clipboardOrder.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_knownOffers.ContainsKey(proposed.TransferId)) throw new InvalidDataException("Duplicate transfer identifier.");
            var epochs = _connections.ToDictionary(p => p.Key, p => p.Value.State.Epoch);
            epochs[_settings.DeviceId] = Volatile.Read(ref _receiverState)!.Epoch;
            var granted = proposed with { Version = ++_version, RecipientEpochs = epochs };
            _activeOffer = granted;
            RememberOffer(granted);
            foreach (var peer in _connections.Values)
            {
                try { peer.Enqueue(new() { Type = "grant", Offer = granted }); }
                catch (IOException) { peer.Abort(); }
            }
            return granted;
        }
        finally { _clipboardOrder.Release(); }
    }

    private void RememberOffer(ClipboardOffer offer)
    {
        _knownOffers[offer.TransferId] = offer;
        if (_knownOffers.Count > 64)
            foreach (var previous in _knownOffers.Values.OrderBy(x => x.Version).Take(_knownOffers.Count - 64))
                _knownOffers.TryRemove(previous.TransferId, out _);
    }

    private bool IsCurrent(ClipboardOffer offer) =>
        _settings.ClipboardEnabled && LocalClipboardAvailable &&
        offer.RecipientEpochs?.GetValueOrDefault(_settings.DeviceId, -1) == Volatile.Read(ref _receiverState)!.Epoch &&
        Volatile.Read(ref _activeOffer)?.TransferId == offer.TransferId &&
        Volatile.Read(ref _pendingLocalTransfer) is null;

    private async Task ForwardPayloadAsync(ClipboardOffer offer, Payload payload, string? exclude, CancellationToken ct)
    {
        var recipients = _connections.Values.Where(p => p.SharingEnabled && ClipboardAvailable(p.State) && p.Info.Id != exclude &&
            (offer.TargetId is null || offer.TargetId == p.Info.Id)).ToArray();
        await Task.WhenAll(recipients.Select(async peer =>
        {
            try { await SendPayloadAsync(peer, offer, payload, ct).ConfigureAwait(false); }
            catch (Exception e) when (e is IOException or OperationCanceledException or TimeoutException or ObjectDisposedException)
            { if (!ct.IsCancellationRequested) Status($"{peer.Info.Name} への転送を中止しました: {e.Message}"); }
        })).ConfigureAwait(false);
    }

    private async Task SendPayloadAsync(Connection peer, ClipboardOffer offer, Payload payload, CancellationToken ct)
    {
        var bulk = await peer.BulkReady.Task.WaitAsync(TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, peer.Token);
        await bulk.WriteLock.WaitAsync(linked.Token).ConfigureAwait(false);
        try
        {
            if (!IsCurrent(offer) || !ClipboardAvailable(peer.State) || offer.RecipientEpochs?.GetValueOrDefault(peer.Info.Id, -1) != peer.State.Epoch) return;
            using var source = payload.Bytes is not null
                ? (Stream)new MemoryStream(payload.Bytes, false)
                : new FileStream(payload.Path!, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
            if (source.Length != offer.Length) throw new IOException("File changed before transfer; copy it again.");
            await WireProtocol.WriteAsync(bulk.Stream, new() { Type = "transfer", Offer = offer }, linked.Token).ConfigureAwait(false);
            await CopyExactlyAsync(source, bulk.Stream, offer.Length, offer.FileName, linked.Token).ConfigureAwait(false);
            Status(offer.Kind == ClipboardKind.File ? $"{peer.Info.Name} に {offer.FileName} を送信しました。" : $"{peer.Info.Name} にクリップボードを送信しました。");
        }
        catch
        {
            // A partially written byte stream cannot be reused at an unknown frame boundary.
            peer.CloseBulk();
            throw;
        }
        finally { bulk.WriteLock.Release(); }
    }

    private async Task ReceiveBulkLoopAsync(Connection peer, BulkChannel channel, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var message = await WireProtocol.ReadAsync(channel.Stream, ct).ConfigureAwait(false);
            if (message.Type != "transfer" || message.Offer is null) throw new InvalidDataException("Invalid transfer frame.");
            var offer = message.Offer;
            ValidateOffer(offer);
            if (_settings.Role == DeviceRole.Controller && offer.OriginId != peer.Info.Id)
                throw new InvalidDataException("Peer attempted to impersonate a transfer origin.");
            // Control and bulk sockets are independent; the authorized grant can arrive later.
            long started = Environment.TickCount64;
            while (!_knownOffers.ContainsKey(offer.TransferId) && Environment.TickCount64 - started < 3000)
                await Task.Delay(10, ct).ConfigureAwait(false);
            if (!_knownOffers.TryGetValue(offer.TransferId, out var authorized) || !SameOffer(authorized, offer))
                throw new InvalidDataException("Transfer was not authorized by the current control session.");
            await ReceivePayloadAsync(peer, channel, offer, ct).ConfigureAwait(false);
        }
    }

    private static bool SameOffer(ClipboardOffer a, ClipboardOffer b) =>
        a.TransferId == b.TransferId && a.Version == b.Version && a.OriginId == b.OriginId && a.OriginEpoch == b.OriginEpoch &&
        a.Kind == b.Kind && a.Length == b.Length && a.FileName == b.FileName && a.TargetId == b.TargetId &&
        a.RecipientEpochs is not null && b.RecipientEpochs is not null &&
        a.RecipientEpochs.OrderBy(x => x.Key).SequenceEqual(b.RecipientEpochs.OrderBy(x => x.Key));

    private async Task ReceivePayloadAsync(Connection peer, BulkChannel channel, ClipboardOffer offer, CancellationToken ct)
    {
        bool eligible = IsCurrent(offer);
        string? temporary = null;
        string? finalPath = null;
        MemoryStream? memory = null;
        Stream destination;
        if (!eligible) destination = Stream.Null;
        else if (offer.Kind == ClipboardKind.File)
        {
            string directory = Path.Combine(_dataDirectory, "received", offer.TransferId);
            Directory.CreateDirectory(directory);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            temporary = Path.Combine(directory, ".partial");
            finalPath = Path.Combine(directory, offer.FileName!);
            destination = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
        }
        else destination = memory = new MemoryStream((int)offer.Length);

        try
        {
            try { await CopyExactlyAsync(channel.Stream, destination, offer.Length, offer.FileName, ct).ConfigureAwait(false); }
            finally { if (memory is null && destination != Stream.Null) await destination.DisposeAsync().ConfigureAwait(false); }
            if (!eligible || !IsCurrent(offer)) return;
            ClipboardContent content;
            byte[]? bytes = null;
            if (offer.Kind == ClipboardKind.File)
            {
                // Cache paths are generated locally. Remote paths are never used or executed.
                File.Move(temporary!, finalPath!, false);
                temporary = null;
                content = new(ClipboardKind.File, FilePath: finalPath, FileName: offer.FileName);
            }
            else
            {
                bytes = memory!.ToArray();
                if (offer.Kind == ClipboardKind.Png) ValidatePng(bytes);
                content = offer.Kind == ClipboardKind.Text
                    ? new(ClipboardKind.Text, Text: new UTF8Encoding(false, true).GetString(bytes))
                    : new(ClipboardKind.Png, Png: bytes);
                if (content.Text?.Length > MaximumTextCharacters) throw new InvalidDataException("Text clipboard exceeds the supported limit.");
            }
            await _clipboardOrder.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (!IsCurrent(offer)) return;
                if (offer.TargetId is null || offer.TargetId == _settings.DeviceId)
                {
                    SafeInvoke(ClipboardReceived, offer.OriginId, content);
                }
            }
            finally { _clipboardOrder.Release(); }
            if (_settings.Role == DeviceRole.Controller && IsCurrent(offer))
                await ForwardPayloadAsync(offer, new(offer, bytes, finalPath), peer.Info.Id, ct).ConfigureAwait(false);
            if (offer.Kind == ClipboardKind.File && IsCurrent(offer)) Status($"{offer.FileName} を受信しました。");
        }
        finally
        {
            memory?.Dispose();
            if (temporary is not null)
            {
                try { File.Delete(temporary); Directory.Delete(Path.GetDirectoryName(temporary)!); }
                catch (IOException) { }
            }
        }
    }

    private async Task CopyExactlyAsync(Stream source, Stream destination, long length, string? name, CancellationToken ct)
    {
        byte[] buffer = new byte[64 * 1024];
        long completed = 0;
        long lastProgress = 0;
        using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
        while (completed < length)
        {
            idle.CancelAfter(TimeSpan.FromSeconds(30));
            int count = await source.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, length - completed)), idle.Token).ConfigureAwait(false);
            if (count == 0) throw new EndOfStreamException("Transfer ended before the advertised length.");
            await destination.WriteAsync(buffer.AsMemory(0, count), idle.Token).ConfigureAwait(false);
            completed += count;
            if (name is not null && (Environment.TickCount64 - lastProgress > 100 || completed == length))
            {
                lastProgress = Environment.TickCount64;
                SafeInvoke(TransferProgressChanged, new TransferProgress(name, completed, length));
            }
        }
        if (name is not null && length == 0) SafeInvoke(TransferProgressChanged, new TransferProgress(name, 0, 0));
    }
}
