using System.Globalization;
using System.Text.RegularExpressions;

namespace PrScan.Dependencies;

/// <summary>Version ordering of one ecosystem. A version that cannot be parsed makes the comparison fail; callers must treat that as "not checked", never as "safe".</summary>
public interface IVersionScheme
{
    string Name { get; }
    bool TryCompare(string a, string b, out int result);
}

public static class VersionSchemes
{
    public static readonly IVersionScheme SemVer = new SemVerScheme();
    public static readonly IVersionScheme NuGet = new NuGetScheme();
    public static readonly IVersionScheme Pep440 = new Pep440Scheme();
    public static readonly IVersionScheme Maven = new MavenScheme();

    /// <summary>Scheme for the ecosystem's own ordering (OSV range type ECOSYSTEM).</summary>
    public static IVersionScheme? For(string ecosystem) => ecosystem switch
    {
        Ecosystems.Npm or Ecosystems.Go => SemVer,
        Ecosystems.NuGet => NuGet,
        Ecosystems.PyPI => Pep440,
        Ecosystems.Maven => Maven,
        _ => null,
    };

    internal static int CompareNumeric(string a, string b)
    {
        a = a.TrimStart('0');
        b = b.TrimStart('0');
        if (a.Length != b.Length) return a.Length < b.Length ? -1 : 1;
        return Math.Sign(string.CompareOrdinal(a, b));
    }

    internal static bool IsDigits(string s) => s.Length > 0 && s.All(c => c is >= '0' and <= '9');
}

internal sealed partial class SemVerScheme : IVersionScheme
{
    public string Name => "SemVer";

    // Go versions carry a leading v and may end in +incompatible (build metadata); npm may have a leading v or =.
    [GeneratedRegex(@"^[v=]?([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?(?:-([0-9A-Za-z.\-]+))?(?:\+([0-9A-Za-z.\-]+))?$", RegexOptions.CultureInvariant, 200)]
    private static partial Regex Pattern();

    private readonly record struct Parsed(string Major, string Minor, string Patch, string[] Pre);

    private static bool TryParse(string s, out Parsed p)
    {
        p = default;
        if (s.Length is 0 or > 256) return false;
        var m = Pattern().Match(s.Trim());
        if (!m.Success) return false;
        string[] pre = m.Groups[4].Success ? m.Groups[4].Value.Split('.') : [];
        if (pre.Any(x => x.Length == 0)) return false;
        p = new(m.Groups[1].Value, m.Groups[2].Success ? m.Groups[2].Value : "0", m.Groups[3].Success ? m.Groups[3].Value : "0", pre);
        return true;
    }

    public bool TryCompare(string a, string b, out int result)
    {
        result = 0;
        if (!TryParse(a, out var x) || !TryParse(b, out var y)) return false;
        result = Cmp(x, y);
        return true;
    }

    private static int Cmp(Parsed x, Parsed y)
    {
        var c = VersionSchemes.CompareNumeric(x.Major, y.Major);
        if (c != 0) return c;
        c = VersionSchemes.CompareNumeric(x.Minor, y.Minor);
        if (c != 0) return c;
        c = VersionSchemes.CompareNumeric(x.Patch, y.Patch);
        if (c != 0) return c;
        return ComparePre(x.Pre, y.Pre, ignoreCase: false);
    }

    internal static int ComparePre(string[] a, string[] b, bool ignoreCase)
    {
        if (a.Length == 0 && b.Length == 0) return 0;
        if (a.Length == 0) return 1;
        if (b.Length == 0) return -1;
        for (var i = 0; i < Math.Min(a.Length, b.Length); i++)
        {
            var an = VersionSchemes.IsDigits(a[i]);
            var bn = VersionSchemes.IsDigits(b[i]);
            int c;
            if (an && bn) c = VersionSchemes.CompareNumeric(a[i], b[i]);
            else if (an) c = -1;
            else if (bn) c = 1;
            else c = Math.Sign(string.Compare(a[i], b[i], ignoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal));
            if (c != 0) return c;
        }
        return a.Length.CompareTo(b.Length);
    }
}

internal sealed partial class NuGetScheme : IVersionScheme
{
    public string Name => "NuGet";

    [GeneratedRegex(@"^([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?(?:\.([0-9]+))?(?:-([0-9A-Za-z.\-]+))?(?:\+([0-9A-Za-z.\-]+))?$", RegexOptions.CultureInvariant, 200)]
    private static partial Regex Pattern();

    private readonly record struct Parsed(string[] Release, string[] Pre);

    private static bool TryParse(string s, out Parsed p)
    {
        p = default;
        if (s.Length is 0 or > 256) return false;
        var m = Pattern().Match(s.Trim());
        if (!m.Success) return false;
        var rel = new string[4];
        for (var i = 0; i < 4; i++) rel[i] = m.Groups[i + 1].Success ? m.Groups[i + 1].Value : "0";
        string[] pre = m.Groups[5].Success ? m.Groups[5].Value.Split('.') : [];
        if (pre.Any(x => x.Length == 0)) return false;
        p = new(rel, pre);
        return true;
    }

    public bool TryCompare(string a, string b, out int result)
    {
        result = 0;
        if (!TryParse(a, out var x) || !TryParse(b, out var y)) return false;
        for (var i = 0; i < 4; i++)
        {
            var c = VersionSchemes.CompareNumeric(x.Release[i], y.Release[i]);
            if (c != 0) { result = c; return true; }
        }
        // NuGet compares release labels case-insensitively.
        result = SemVerScheme.ComparePre(x.Pre, y.Pre, ignoreCase: true);
        return true;
    }
}

internal sealed partial class Pep440Scheme : IVersionScheme
{
    public string Name => "PEP 440";

    [GeneratedRegex(
        @"^\s*v?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?([0-9]+)?)?(?:-([0-9]+)|[-_.]?(post|rev|r)[-_.]?([0-9]+)?)?(?:[-_.]?(dev)[-_.]?([0-9]+)?)?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, 200)]
    private static partial Regex Pattern();

    private sealed record Parsed(string Epoch, string[] Release, int PreRank, string PreNum, string? Post, string? Dev, string[] Local);

    private static bool TryParse(string s, out Parsed p)
    {
        p = null!;
        if (s.Length is 0 or > 256) return false;
        var m = Pattern().Match(s);
        if (!m.Success) return false;
        var rel = m.Groups[2].Value.Split('.').ToList();
        while (rel.Count > 1 && rel[^1].TrimStart('0').Length == 0) rel.RemoveAt(rel.Count - 1);

        var preRank = 3; // no pre-release sorts after every pre-release
        var preNum = "0";
        if (m.Groups[3].Success)
        {
            preRank = m.Groups[3].Value.ToLowerInvariant() switch { "a" or "alpha" => 0, "b" or "beta" => 1, _ => 2 };
            if (m.Groups[4].Success) preNum = m.Groups[4].Value;
        }

        string? post = null;
        if (m.Groups[5].Success) post = m.Groups[5].Value;
        else if (m.Groups[6].Success) post = m.Groups[7].Success ? m.Groups[7].Value : "0";

        string? dev = null;
        if (m.Groups[8].Success) dev = m.Groups[9].Success ? m.Groups[9].Value : "0";

        if (!m.Groups[3].Success && post is null && dev is not null) preRank = -1; // 1.0.dev1 sorts before 1.0a1

        string[] local = m.Groups[10].Success ? m.Groups[10].Value.ToLowerInvariant().Split('-', '_', '.') : [];
        p = new(m.Groups[1].Success ? m.Groups[1].Value : "0", [.. rel], preRank, preNum, post, dev, local);
        return true;
    }

    public bool TryCompare(string a, string b, out int result)
    {
        result = 0;
        if (!TryParse(a, out var x) || !TryParse(b, out var y)) return false;
        result = Cmp(x, y);
        return true;
    }

    private static int Cmp(Parsed x, Parsed y)
    {
        var c = VersionSchemes.CompareNumeric(x.Epoch, y.Epoch);
        if (c != 0) return c;
        for (var i = 0; i < Math.Max(x.Release.Length, y.Release.Length); i++)
        {
            c = VersionSchemes.CompareNumeric(i < x.Release.Length ? x.Release[i] : "0", i < y.Release.Length ? y.Release[i] : "0");
            if (c != 0) return c;
        }
        c = x.PreRank.CompareTo(y.PreRank);
        if (c != 0) return c;
        c = VersionSchemes.CompareNumeric(x.PreNum, y.PreNum);
        if (c != 0) return c;
        if (x.Post is null || y.Post is null)
        {
            if (x.Post is null != y.Post is null) return x.Post is null ? -1 : 1;
        }
        else
        {
            c = VersionSchemes.CompareNumeric(x.Post, y.Post);
            if (c != 0) return c;
        }
        if (x.Dev is null || y.Dev is null)
        {
            if (x.Dev is null != y.Dev is null) return x.Dev is null ? 1 : -1;
        }
        else
        {
            c = VersionSchemes.CompareNumeric(x.Dev, y.Dev);
            if (c != 0) return c;
        }
        return CompareLocal(x.Local, y.Local);
    }

    private static int CompareLocal(string[] a, string[] b)
    {
        if (a.Length == 0 && b.Length == 0) return 0;
        if (a.Length == 0) return -1;
        if (b.Length == 0) return 1;
        for (var i = 0; i < Math.Min(a.Length, b.Length); i++)
        {
            var an = VersionSchemes.IsDigits(a[i]);
            var bn = VersionSchemes.IsDigits(b[i]);
            int c;
            if (an && bn) c = VersionSchemes.CompareNumeric(a[i], b[i]);
            else if (an) c = 1;
            else if (bn) c = -1;
            else c = Math.Sign(string.CompareOrdinal(a[i], b[i]));
            if (c != 0) return c;
        }
        return a.Length.CompareTo(b.Length);
    }
}

/// <summary>Port of Maven's ComparableVersion (3.x semantics).</summary>
internal sealed class MavenScheme : IVersionScheme
{
    public string Name => "Maven";

    private static readonly string[] Qualifiers = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
    private static readonly string ReleaseIndex = Array.IndexOf(Qualifiers, "").ToString(CultureInfo.InvariantCulture);

    private abstract class Item
    {
        public abstract bool IsNull { get; }
        public abstract int CompareTo(Item? other);
    }

    private sealed class IntItem(string value) : Item
    {
        public string Value { get; } = value.TrimStart('0');
        public override bool IsNull => Value.Length == 0;
        public override int CompareTo(Item? other) => other switch
        {
            null => IsNull ? 0 : 1,
            IntItem i => VersionSchemes.CompareNumeric(Value, i.Value),
            _ => 1, // int > string, int > list
        };
    }

    private sealed class StringItem : Item
    {
        private readonly string _value;
        public StringItem(string value, bool followedByDigit)
        {
            if (followedByDigit && value.Length == 1)
                value = value[0] switch { 'a' => "alpha", 'b' => "beta", 'm' => "milestone", _ => value };
            _value = value switch { "ga" or "final" or "release" => "", "cr" => "rc", _ => value };
        }
        public override bool IsNull => ComparableQualifier(_value) == ReleaseIndex;
        private static string ComparableQualifier(string q)
        {
            var i = Array.IndexOf(Qualifiers, q);
            return i == -1 ? Qualifiers.Length.ToString(CultureInfo.InvariantCulture) + "-" + q : i.ToString(CultureInfo.InvariantCulture);
        }
        public override int CompareTo(Item? other) => other switch
        {
            null => Math.Sign(string.CompareOrdinal(ComparableQualifier(_value), ReleaseIndex)),
            IntItem => -1,
            StringItem s => Math.Sign(string.CompareOrdinal(ComparableQualifier(_value), ComparableQualifier(s._value))),
            _ => -1, // string < list
        };
    }

    private sealed class ListItem : Item
    {
        public List<Item> Items { get; } = [];
        public override bool IsNull => Items.Count == 0;

        public void Normalize()
        {
            for (var i = Items.Count - 1; i >= 0; i--)
            {
                if (Items[i].IsNull) Items.RemoveAt(i);
                else if (Items[i] is not ListItem) break;
            }
        }

        public override int CompareTo(Item? other)
        {
            switch (other)
            {
                case null:
                    return Items.Count == 0 ? 0 : Items[0].CompareTo(null);
                case IntItem:
                    return -1;
                case StringItem:
                    return 1;
                case ListItem l:
                    for (var i = 0; i < Math.Max(Items.Count, l.Items.Count); i++)
                    {
                        var left = i < Items.Count ? Items[i] : null;
                        var right = i < l.Items.Count ? l.Items[i] : null;
                        var c = left is null ? (right is null ? 0 : -right.CompareTo(left)) : left.CompareTo(right);
                        if (c != 0) return c;
                    }
                    return 0;
                default:
                    return 0;
            }
        }
    }

    private static Item ParseItem(bool isDigit, string s) => isDigit ? new IntItem(s) : new StringItem(s, false);

    private static ListItem? Parse(string version)
    {
        if (version.Length is 0 or > 256) return null;
        version = version.ToLowerInvariant();
        var root = new ListItem();
        var list = root;
        var stack = new Stack<ListItem>();
        stack.Push(list);
        var isDigit = false;
        var start = 0;
        for (var i = 0; i < version.Length; i++)
        {
            var c = version[i];
            if (c == '.')
            {
                list.Items.Add(i == start ? new IntItem("0") : ParseItem(isDigit, version[start..i]));
                start = i + 1;
            }
            else if (c == '-')
            {
                list.Items.Add(i == start ? new IntItem("0") : ParseItem(isDigit, version[start..i]));
                start = i + 1;
                var next = new ListItem();
                list.Items.Add(next);
                list = next;
                stack.Push(list);
            }
            else if (c is >= '0' and <= '9')
            {
                if (!isDigit && i > start)
                {
                    list.Items.Add(new StringItem(version[start..i], true));
                    start = i;
                    var next = new ListItem();
                    list.Items.Add(next);
                    list = next;
                    stack.Push(list);
                }
                isDigit = true;
            }
            else
            {
                if (isDigit && i > start)
                {
                    list.Items.Add(ParseItem(true, version[start..i]));
                    start = i;
                    var next = new ListItem();
                    list.Items.Add(next);
                    list = next;
                    stack.Push(list);
                }
                isDigit = false;
            }
        }
        if (version.Length > start) list.Items.Add(ParseItem(isDigit, version[start..]));
        while (stack.Count > 0) stack.Pop().Normalize();
        return root;
    }

    public bool TryCompare(string a, string b, out int result)
    {
        result = 0;
        var x = Parse(a);
        var y = Parse(b);
        if (x is null || y is null) return false;
        result = x.CompareTo(y);
        return true;
    }
}
