using System.Collections.Specialized;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using SaruKey.Core;

namespace SaruKey.Windows;

/// <summary>Clipboard access lives on its own STA. No clipboard contents are logged.</summary>
public sealed class WindowsClipboardBackend : IClipboardBackend
{
    public const long MaximumFileBytes = 100_000_000;
    public const int MaximumImageBytes = 32 * 1024 * 1024;
    public const int MaximumTextCharacters = 4 * 1024 * 1024;
    private readonly ManualResetEventSlim _ready = new();
    private readonly CancellationTokenSource _stopping = new();
    private Thread? _thread;
    private ClipboardWindow? _window;
    private ApplicationContext? _context;
    private Exception? _startupError;
    private volatile bool _disposed;
    private uint _ownSequence, _lastReadSequence;
    private long _writeRequest;
    private System.Windows.Forms.Timer? _readRetry;
    private int _readAttempts;
    private bool _writing;

    public event Action<ClipboardContent>? Changed;
    public event Action<string>? Diagnostic;

    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_thread != null) throw new InvalidOperationException("クリップボード監視は既に起動しています。");
        _thread = new Thread(Run) { IsBackground = true, Name = "SaruKey clipboard pump" };
        _thread.SetApartmentState(ApartmentState.STA);
        _thread.Start();
        if (!_ready.Wait(TimeSpan.FromSeconds(10))) throw new TimeoutException("クリップボード監視を開始できませんでした。");
        if (_startupError != null) throw new InvalidOperationException("クリップボード監視を開始できませんでした。", _startupError);
    }

    private void Run()
    {
        try
        {
            _window = new ClipboardWindow(this);
            _ = _window.Handle;
            _context = new ApplicationContext();
            _readRetry = new System.Windows.Forms.Timer { Interval = 60 };
            _readRetry.Tick += (_, _) => ReadClipboard();
            _lastReadSequence = NativeMethods.GetClipboardSequenceNumber();
            if (!NativeMethods.AddClipboardFormatListener(_window.Handle)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            _ready.Set();
            Application.Run(_context);
        }
        catch (Exception ex) { _startupError = ex; _ready.Set(); Report(ex.Message); }
        finally
        {
            _readRetry?.Dispose();
            if (_window != null) { NativeMethods.RemoveClipboardFormatListener(_window.Handle); _window.Dispose(); }
            _context?.Dispose();
        }
    }

    private void ClipboardChanged()
    {
        if (_writing) return;
        _readAttempts = 0;
        ReadClipboard();
    }

    private void ReadClipboard()
    {
        _readRetry?.Stop();
        var sequence = NativeMethods.GetClipboardSequenceNumber();
        if (SharingAllowed?.Invoke() == false) { _lastReadSequence = sequence; return; }
        if (sequence == _ownSequence || sequence == _lastReadSequence || _disposed) return;
        try
        {
            var data = Clipboard.GetDataObject();
            if (data == null) return;
            ClipboardContent? content = null;
            if (data.GetDataPresent(DataFormats.FileDrop, false))
            {
                if (data.GetData(DataFormats.FileDrop, false) is string[] { Length: 1 } paths)
                {
                    var info = new FileInfo(paths[0]);
                    if (info.Exists && info.Length <= MaximumFileBytes && (info.Attributes & FileAttributes.ReparsePoint) == 0)
                        content = new(ClipboardKind.File, FilePath: info.FullName, FileName: info.Name);
                    else Report("共有できるのは100MB以下の通常ファイル1個です。");
                }
                else Report("複数ファイル・フォルダーの共有は初期版では利用できません。");
            }
            else if (data.GetDataPresent("PNG", false))
            {
                var value = data.GetData("PNG", false);
                using var buffer = new MemoryStream();
                if (value is MemoryStream png)
                {
                    var bytes = png.ToArray();
                    if (bytes.Length <= MaximumImageBytes) content = new(ClipboardKind.Png, Png: bytes);
                }
                else if (value is byte[] bytes && bytes.Length <= MaximumImageBytes) content = new(ClipboardKind.Png, Png: bytes);
            }
            else if (data.GetDataPresent(DataFormats.Bitmap, true))
            {
                // GetImage returns an owned image which must be released after encoding.
                using var image = Clipboard.GetImage();
                if (image != null && (long)image.Width * image.Height <= 32_000_000)
                {
                    using var stream = new MemoryStream();
                    image.Save(stream, ImageFormat.Png);
                    if (stream.Length <= MaximumImageBytes) content = new(ClipboardKind.Png, Png: stream.ToArray());
                }
            }
            else if (data.GetDataPresent(DataFormats.UnicodeText, true))
            {
                if (data.GetData(DataFormats.UnicodeText, true) is string text && text.Length <= MaximumTextCharacters)
                    content = new(ClipboardKind.Text, Text: text);
            }
            // A new local copy wins over a pending asynchronous remote SetAsync retry.
            if (NativeMethods.GetClipboardSequenceNumber() != sequence) { _readRetry?.Start(); return; }
            _lastReadSequence = sequence;
            Interlocked.Increment(ref _writeRequest);
            if (content != null && SharingAllowed?.Invoke() != false) { try { Changed?.Invoke(content); } catch (Exception ex) { Report(ex.Message); } }
        }
        catch (Exception ex) when (ex is ExternalException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            if (++_readAttempts < 8) _readRetry?.Start();
            else Report("クリップボードを読み取れませんでした。コピーし直してください。");
        }
    }

    public Func<bool>? SharingAllowed { get; set; }

    public Task SetAsync(ClipboardContent content, CancellationToken cancellationToken = default) => SetAsync(content, cancellationToken, null);

    /// <summary>The operation predicate is checked on the STA immediately before committing, including retries.</summary>
    public async Task SetAsync(ClipboardContent content, CancellationToken cancellationToken, Func<bool>? operationAllowed)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_window == null) throw new InvalidOperationException("クリップボード監視を開始してください。");
        Validate(content);
        var request = Interlocked.Increment(ref _writeRequest);
        var originalSequence = NativeMethods.GetClipboardSequenceNumber();
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stopping.Token);
        var token = linked.Token;
        var permission = new ClipboardWriteGuard(() => !token.IsCancellationRequested && SharingAllowed?.Invoke() != false && operationAllowed?.Invoke() != false);
        for (var attempt = 0; attempt < 8; attempt++)
        {
            token.ThrowIfCancellationRequested();
            var completion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            try
            {
                _window.BeginInvoke(() =>
                {
                    if (token.IsCancellationRequested) { completion.TrySetCanceled(token); return; }
                    if (!permission.Allowed) { completion.TrySetResult(true); return; }
                    if (request != Interlocked.Read(ref _writeRequest)) { completion.TrySetResult(true); return; }
                    var currentSequence = NativeMethods.GetClipboardSequenceNumber();
                    if (currentSequence != originalSequence && currentSequence != _ownSequence)
                    {
                        // Do not replace something copied locally while we were waiting for the clipboard.
                        completion.TrySetResult(true); ClipboardChanged(); return;
                    }
                    try
                    {
                        _writing = true;
                        if (WriteClipboard(content, permission))
                        {
                            _ownSequence = NativeMethods.GetClipboardSequenceNumber();
                            _lastReadSequence = _ownSequence;
                        }
                        completion.TrySetResult(true);
                    }
                    catch (ExternalException) { completion.TrySetResult(false); }
                    catch (Exception ex) { completion.TrySetException(ex); }
                    finally { _writing = false; }
                });
            }
            catch (InvalidOperationException) when (_disposed) { throw new OperationCanceledException(_stopping.Token); }
            if (await completion.Task.WaitAsync(token).ConfigureAwait(false)) return;
            await Task.Delay(60 * (attempt + 1), token).ConfigureAwait(false);
        }
        throw new IOException("クリップボードが他のアプリで使用中のため更新できませんでした。");
    }

    private static void Validate(ClipboardContent content)
    {
        switch (content.Kind)
        {
            case ClipboardKind.Text when content.Text == null || content.Text.Length > MaximumTextCharacters:
                throw new ArgumentException("テキストが空か、サイズ上限を超えています。");
            case ClipboardKind.Png when content.Png == null || content.Png.Length > MaximumImageBytes:
                throw new ArgumentException("画像が空か、サイズ上限を超えています。");
            case ClipboardKind.File:
                if (string.IsNullOrWhiteSpace(content.FilePath)) throw new ArgumentException("ファイルパスがありません。");
                var info = new FileInfo(content.FilePath);
                if (!info.Exists || info.Length > MaximumFileBytes || (info.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("100MB以下の通常ファイルを指定してください。");
                break;
        }
    }

    private static bool WriteClipboard(ClipboardContent content, ClipboardWriteGuard permission)
    {
        var data = new DataObject();
        switch (content.Kind)
        {
            case ClipboardKind.Text:
                data.SetData(DataFormats.UnicodeText, true, content.Text!);
                return permission.TryCommit(() => Clipboard.SetDataObject(data, true, 0, 0));
            case ClipboardKind.Png:
                var png = content.Png!;
                if (png.Length < 24 || !png.AsSpan(0, 8).SequenceEqual(new byte[] {137,80,78,71,13,10,26,10}))
                    throw new ArgumentException("PNG形式の画像ではありません。");
                var width = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(png.AsSpan(16,4));
                var height = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(png.AsSpan(20,4));
                if (width == 0 || height == 0 || (ulong)width * height > 32_000_000) throw new ArgumentException("画像の寸法が大きすぎます。");
                using (var encoded = new MemoryStream(png, false))
                using (var image = Image.FromStream(encoded, true, true))
                using (var bitmap = new Bitmap(image))
                using (var raw = new MemoryStream(png, false))
                {
                    data.SetData("PNG", false, raw);
                    data.SetData(DataFormats.Bitmap, true, bitmap);
                    return permission.TryCommit(() => Clipboard.SetDataObject(data, true, 0, 0));
                }
            case ClipboardKind.File:
                data.SetFileDropList(new StringCollection { Path.GetFullPath(content.FilePath!) });
                using (var effect = new MemoryStream(BitConverter.GetBytes(1)))
                {
                    data.SetData("Preferred DropEffect", false, effect); // Always copy, never move/delete source.
                    return permission.TryCommit(() => Clipboard.SetDataObject(data, true, 0, 0));
                }
            default: throw new ArgumentOutOfRangeException(nameof(content));
        }
    }

    private void Report(string message) { try { Diagnostic?.Invoke(message); } catch { } }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _stopping.Cancel();
        try { _window?.BeginInvoke(() => _context?.ExitThread()); } catch (InvalidOperationException) { }
        if (_thread != null && Thread.CurrentThread != _thread) _thread.Join(TimeSpan.FromSeconds(3));
        _ready.Dispose();
        // Keep the CTS alive until any queued callback has observed cancellation.
    }

    private sealed class ClipboardWindow(WindowsClipboardBackend owner) : Control
    {
        protected override void WndProc(ref Message message)
        {
            if (message.Msg == 0x31d) owner.ClipboardChanged();
            base.WndProc(ref message);
        }
    }
}

/// <summary>Evaluates current permission at commit time, after decoding or a busy-clipboard retry.</summary>
internal sealed class ClipboardWriteGuard(Func<bool> permitted)
{
    public bool Allowed => permitted();
    public bool TryCommit(Action write)
    {
        if (!Allowed) return false;
        write(); return true;
    }
}
