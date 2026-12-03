using System.Security.Cryptography;
using System.Text.Json;

namespace SaruKey.Core.Networking;

/// <summary>A generated 128-bit secret, never a short password or network identifier.</summary>
public static class SharedConnectionKey
{
    public static string Generate() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
    public static string Normalize(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length > 256) throw Invalid();
        var normalized = string.Concat(value.Where(c => c != '-' && !char.IsWhiteSpace(c))).ToUpperInvariant();
        if (normalized.Length == 0) return "";
        if (normalized.Length != 32 || normalized.Any(c => !char.IsAsciiHexDigit(c))) throw Invalid();
        return normalized;
    }
    private static ArgumentException Invalid() => new("共通キーは「生成」で作成した32桁の英数字（0〜9、A〜F）を入力してください。");
    internal static string Mac(string key, params string[] transcript)
    {
        var bytes = Convert.FromHexString(key);
        try { return Convert.ToHexString(HMACSHA256.HashData(bytes, JsonSerializer.SerializeToUtf8Bytes(transcript))); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    internal static bool Matches(string expected, string? supplied)
    {
        if (supplied?.Length != 64) return false;
        try { return CryptographicOperations.FixedTimeEquals(Convert.FromHexString(expected), Convert.FromHexString(supplied)); }
        catch (FormatException) { return false; }
    }
}
