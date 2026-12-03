using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SaruKey.Core.Networking;

/// <summary>A user-chosen short key, with compatibility for previously generated hexadecimal keys.</summary>
public static class SharedConnectionKey
{
    public static string Generate()
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        return string.Create(12, alphabet, (result, choices) =>
        {
            for (var i = 0; i < result.Length; i++) result[i] = choices[RandomNumberGenerator.GetInt32(choices.Length)];
        });
    }
    public static string Normalize(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length > 256) throw Invalid();
        var trimmed = value.Trim();
        if (trimmed.Length == 0) return "";
        if (trimmed.Length <= 12 && trimmed.All(char.IsAsciiLetterOrDigit)) return trimmed;
        // Retain the exact normalization and key bytes used by v0.2.0–0.2.2.
        // Only a full legacy key may contain separators or ignore character case.
        var legacy = string.Concat(value.Where(c => c != '-' && !char.IsWhiteSpace(c))).ToUpperInvariant();
        if (legacy.Length == 32 && legacy.All(char.IsAsciiHexDigit)) return legacy;
        throw Invalid();
    }
    private static ArgumentException Invalid() => new("共通キーは1〜12文字の半角英数字で入力してください。大文字と小文字は区別します（以前の32桁キーも使用できます）。");
    internal static string Mac(string key, params string[] transcript)
    {
        var bytes = key.Length == 32 ? Convert.FromHexString(key) : Encoding.UTF8.GetBytes(key);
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
