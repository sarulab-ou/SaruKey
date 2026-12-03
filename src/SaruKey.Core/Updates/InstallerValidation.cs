using System.Buffers.Binary;
using System.Security.Cryptography;

namespace SaruKey.Core.Updates;

public static class InstallerValidation
{
    public static void ValidateExecutable(Stream stream)
    {
        if (!stream.CanSeek || stream.Length < 68) throw new InvalidDataException("インストーラの形式が不正です。");
        Span<byte> header = stackalloc byte[64];
        stream.Position = 0; stream.ReadExactly(header);
        if (header[0] != 'M' || header[1] != 'Z') throw new InvalidDataException("Windows実行ファイルではありません。");
        var offset = BinaryPrimitives.ReadInt32LittleEndian(header[60..]);
        if (offset < 64 || offset > stream.Length - 4) throw new InvalidDataException("実行ファイルのヘッダーが不正です。");
        Span<byte> signature = stackalloc byte[4];
        stream.Position = offset; stream.ReadExactly(signature);
        if (!signature.SequenceEqual("PE\0\0"u8)) throw new InvalidDataException("実行ファイルの署名が不正です。");
        stream.Position = 0;
    }

    public static void Verify(Stream stream, string hash)
    {
        if (hash.Length != 64 || !hash.All(Uri.IsHexDigit)) throw new InvalidDataException("SHA-256が不正です。");
        ValidateExecutable(stream);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(stream), Convert.FromHexString(hash)))
            throw new InvalidDataException("ダウンロード後にインストーラが変更されました。");
        stream.Position = 0;
    }
}
