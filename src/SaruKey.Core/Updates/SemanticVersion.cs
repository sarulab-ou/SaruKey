using System.Globalization;
using System.Text.RegularExpressions;

namespace SaruKey.Core.Updates;

public sealed record SemanticVersion(int Major, int Minor, int Patch, string? PreRelease = null) : IComparable<SemanticVersion>
{
    private static readonly Regex Pattern = new(@"^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$", RegexOptions.CultureInvariant);

    public static bool TryParse(string? value, out SemanticVersion? version)
    {
        version = null;
        if (value is null || value.Length > 128) return false;
        var match = Pattern.Match(value);
        if (!match.Success || !int.TryParse(match.Groups[1].Value, out var major) ||
            !int.TryParse(match.Groups[2].Value, out var minor) || !int.TryParse(match.Groups[3].Value, out var patch)) return false;
        var pre = match.Groups[4].Success ? match.Groups[4].Value : null;
        if (pre?.Split('.').Any(s => s.Length > 1 && s[0] == '0' && s.All(char.IsAsciiDigit)) == true) return false;
        version = new(major, minor, patch, pre);
        return true;
    }

    public int CompareTo(SemanticVersion? other)
    {
        if (other is null) return 1;
        var compare = Major.CompareTo(other.Major);
        if (compare == 0) compare = Minor.CompareTo(other.Minor);
        if (compare == 0) compare = Patch.CompareTo(other.Patch);
        if (compare != 0) return compare;
        if (PreRelease is null) return other.PreRelease is null ? 0 : 1;
        if (other.PreRelease is null) return -1;
        var left = PreRelease.Split('.');
        var right = other.PreRelease.Split('.');
        for (var i = 0; i < Math.Min(left.Length, right.Length); i++)
        {
            var aNumeric = left[i].All(char.IsAsciiDigit);
            var bNumeric = right[i].All(char.IsAsciiDigit);
            compare = aNumeric && bNumeric ? (left[i].Length != right[i].Length ? left[i].Length.CompareTo(right[i].Length) : string.CompareOrdinal(left[i], right[i]))
                : aNumeric != bNumeric ? (aNumeric ? -1 : 1) : string.CompareOrdinal(left[i], right[i]);
            if (compare != 0) return compare;
        }
        return left.Length.CompareTo(right.Length);
    }

    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"{Major}.{Minor}.{Patch}{(PreRelease is null ? "" : "-" + PreRelease)}");
}
