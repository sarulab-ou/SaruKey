using System.Buffers.Binary;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace SaruKey.Core.Networking;

/// <summary>Opt-in cleartext transport with certificate authentication and per-record integrity.</summary>
internal sealed class SignedTcpStream(Stream inner, byte[] readKey, byte[] writeKey) : Stream
{
    private const int HeaderSize = 12, TagSize = 32, MaxPayload = 64 * 1024;
    private static ReadOnlySpan<byte> Magic => "SaruKey-signed-tcp-1\n"u8;
    private readonly byte[] _readFrame = new byte[HeaderSize + MaxPayload + TagSize];
    private int _readOffset, _readLength;
    private ulong _readSequence, _writeSequence;
    private bool _disposed;

    internal static async Task<(SignedTcpStream Stream, string Fingerprint)> AuthenticateAsync(Stream transport,
        X509Certificate2 certificate, bool server, string channel, CancellationToken ct)
    {
        try
        {
            using var keyAgreement = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            var publicKey = keyAgreement.ExportSubjectPublicKeyInfo();
            var local = Pack(certificate.RawData, publicKey);
            await transport.WriteAsync(Magic.ToArray(), ct).ConfigureAwait(false);
            await WriteBlobAsync(transport, local, ct).ConfigureAwait(false);
            var magic = new byte[Magic.Length];
            await transport.ReadExactlyAsync(magic, ct).ConfigureAwait(false);
            if (!magic.AsSpan().SequenceEqual(Magic))
                throw new AuthenticationException("両PCで「平文TCP（暗号化なし）」の設定をそろえてください。");

            var remote = await ReadBlobAsync(transport, 16 * 1024, ct).ConfigureAwait(false);
            int certificateLength = BinaryPrimitives.ReadInt32BigEndian(remote);
            if (certificateLength <= 0 || certificateLength >= remote.Length - 4)
                throw new AuthenticationException("接続相手の証明書データが無効です。");
            using var remoteCertificate = X509CertificateLoader.LoadCertificate(remote.AsSpan(4, certificateLength));
            var now = DateTime.UtcNow;
            if (remoteCertificate.NotBefore.ToUniversalTime() > now || remoteCertificate.NotAfter.ToUniversalTime() <= now)
                throw new AuthenticationException("接続相手の証明書の有効期間を確認してください。");

            // Both role signatures cover both certificates, both ephemeral keys,
            // and the control/bulk channel. Role labels prevent reflection.
            var domain = Encoding.ASCII.GetBytes($"SaruKey signed TCP v1/{channel}\0");
            var transcript = server ? Pack(remote, local) : Pack(local, remote);
            var roleTranscript = new byte[domain.Length + transcript.Length + 1];
            domain.CopyTo(roleTranscript, 0);
            transcript.CopyTo(roleTranscript, domain.Length);
            roleTranscript[^1] = server ? (byte)1 : (byte)0;
            using var signingKey = certificate.GetRSAPrivateKey() ?? throw new AuthenticationException("端末の秘密鍵を利用できません。");
            var signature = signingKey.SignData(roleTranscript, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            await WriteBlobAsync(transport, signature, ct).ConfigureAwait(false);
            var remoteSignature = await ReadBlobAsync(transport, 1024, ct).ConfigureAwait(false);
            roleTranscript[^1] = server ? (byte)0 : (byte)1;
            using var verifyKey = remoteCertificate.GetRSAPublicKey();
            if (verifyKey is null || verifyKey.KeySize < 2048 ||
                !verifyKey.VerifyData(roleTranscript, remoteSignature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                throw new AuthenticationException("接続相手の署名を確認できません。");

            using var remoteKey = ECDiffieHellman.Create();
            remoteKey.ImportSubjectPublicKeyInfo(remote.AsSpan(4 + certificateLength), out int consumed);
            if (consumed != remote.Length - 4 - certificateLength || remoteKey.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
                throw new AuthenticationException("接続相手の鍵交換データが無効です。");
            using var remotePublicKey = remoteKey.PublicKey;
            var secret = keyAgreement.DeriveRawSecretAgreement(remotePublicKey);
            byte[] keys;
            try { keys = HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 2 * TagSize, SHA256.HashData(transcript), domain); }
            finally { CryptographicOperations.ZeroMemory(secret); }
            try
            {
                var fingerprint = WireProtocol.Fingerprint(remoteCertificate);
                var reader = server ? keys[..TagSize] : keys[TagSize..];
                var writer = server ? keys[TagSize..] : keys[..TagSize];
                return (new(transport, reader, writer), fingerprint);
            }
            finally { CryptographicOperations.ZeroMemory(keys); }
        }
        catch (CryptographicException error)
        {
            throw new AuthenticationException("平文TCPの端末認証に失敗しました。", error);
        }
    }

    private static byte[] Pack(byte[] first, byte[] second)
    {
        var result = new byte[4 + first.Length + second.Length];
        BinaryPrimitives.WriteInt32BigEndian(result, first.Length);
        first.CopyTo(result, 4);
        second.CopyTo(result, 4 + first.Length);
        return result;
    }

    private static Task WriteBlobAsync(Stream stream, byte[] value, CancellationToken ct) =>
        stream.WriteAsync(Pack(value, []), ct).AsTask();

    private static async Task<byte[]> ReadBlobAsync(Stream stream, int limit, CancellationToken ct)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, ct).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32BigEndian(header);
        if (length < 5 || length > limit) throw new AuthenticationException("平文TCPの認証データの長さが無効です。");
        var value = new byte[length];
        await stream.ReadExactlyAsync(value, ct).ConfigureAwait(false);
        return value;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (buffer.IsEmpty) return 0;
        if (_readOffset == _readLength)
        {
            int first = await inner.ReadAsync(_readFrame.AsMemory(0, HeaderSize), cancellationToken).ConfigureAwait(false);
            if (first == 0) return 0;
            await inner.ReadExactlyAsync(_readFrame.AsMemory(first, HeaderSize - first), cancellationToken).ConfigureAwait(false);
            int length = BinaryPrimitives.ReadInt32BigEndian(_readFrame);
            ulong sequence = BinaryPrimitives.ReadUInt64BigEndian(_readFrame.AsSpan(4));
            if (length is < 1 or > MaxPayload || sequence != _readSequence || sequence == ulong.MaxValue)
                throw new InvalidDataException("平文TCPのフレーム長または順序が無効です。");
            await inner.ReadExactlyAsync(_readFrame.AsMemory(HeaderSize, length + TagSize), cancellationToken).ConfigureAwait(false);
            VerifyTag(HeaderSize + length);
            _readSequence++;
            _readOffset = 0;
            _readLength = length;
        }
        int count = Math.Min(buffer.Length, _readLength - _readOffset);
        _readFrame.AsMemory(HeaderSize + _readOffset, count).CopyTo(buffer);
        _readOffset += count;
        return count;
    }

    private void VerifyTag(int bodyLength)
    {
        Span<byte> tag = stackalloc byte[TagSize];
        HMACSHA256.HashData(readKey, _readFrame.AsSpan(0, bodyLength), tag);
        if (!CryptographicOperations.FixedTimeEquals(tag, _readFrame.AsSpan(bodyLength, TagSize)))
            throw new InvalidDataException("平文TCPの改ざん検知により接続を終了します。");
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        while (!buffer.IsEmpty)
        {
            if (_writeSequence == ulong.MaxValue) throw new IOException("平文TCPのフレーム番号の上限に達しました。");
            int length = Math.Min(buffer.Length, MaxPayload);
            int bodyLength = HeaderSize + length;
            var frame = new byte[bodyLength + TagSize];
            BinaryPrimitives.WriteInt32BigEndian(frame, length);
            BinaryPrimitives.WriteUInt64BigEndian(frame.AsSpan(4), _writeSequence++);
            buffer[..length].CopyTo(frame.AsMemory(HeaderSize));
            HMACSHA256.HashData(writeKey, frame.AsSpan(0, bodyLength), frame.AsSpan(bodyLength));
            await inner.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
            buffer = buffer[length..];
        }
    }

    public override bool CanRead => !_disposed && inner.CanRead;
    public override bool CanWrite => !_disposed && inner.CanWrite;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Flush() => inner.Flush();
    public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);
    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct) => WriteAsync(buffer.AsMemory(offset, count), ct).AsTask();

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            CryptographicOperations.ZeroMemory(readKey);
            CryptographicOperations.ZeroMemory(writeKey);
            inner.Dispose();
        }
        base.Dispose(disposing);
    }
}
