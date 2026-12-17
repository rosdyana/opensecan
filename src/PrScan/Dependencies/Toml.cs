using System.Text;

namespace PrScan.Dependencies;

/// <summary>
/// Strict reader for the machine-written subset of TOML used by poetry.lock and uv.lock: tables, arrays of tables,
/// single-line and multi-line arrays or inline tables, basic and literal strings. Multi-line strings or anything else
/// unexpected throws <see cref="FormatException"/>, which becomes "not checked".
/// </summary>
public static class TomlLockParsers
{
    private sealed class Pkg
    {
        public int Line;
        public string? Name, Version, Category, Groups, Source;
        public string? SourceTableType;
    }

    public static ParseResult ParsePoetryLock(Stream stream, string file, ParseLimits? limits = null, CancellationToken ct = default) => Parse(stream, file, limits, poetry: true, ct);
    public static ParseResult ParseUvLock(Stream stream, string file, ParseLimits? limits = null, CancellationToken ct = default) => Parse(stream, file, limits, poetry: false, ct);

    private static ParseResult Parse(Stream stream, string file, ParseLimits? limits, bool poetry, CancellationToken ct)
    {
        var lim = limits ?? ParseLimits.Default;
        var res = new ParseResult();
        var budget = new Budget(lim.MaxEntries, ct);
        using var lines = new BoundedLines(new LimitedStream(stream, lim.MaxFileBytes, "the file", ct), lim.MaxLineChars);

        var packages = new List<Pkg>();
        Pkg? cur = null;
        var table = "";

        string? raw;
        while ((raw = lines.ReadLine()) is not null)
        {
            var line = StripComment(raw).Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith("[[", StringComparison.Ordinal))
            {
                if (!line.EndsWith("]]", StringComparison.Ordinal)) throw new FormatException($"unexpected line {lines.LineNumber}");
                table = line[2..^2].Trim();
                if (table == "package")
                {
                    budget.Tick();
                    cur = new Pkg { Line = lines.LineNumber };
                    packages.Add(cur);
                }
                continue;
            }
            if (line[0] == '[')
            {
                if (!line.EndsWith(']')) throw new FormatException($"unexpected line {lines.LineNumber}");
                table = line[1..^1].Trim();
                continue;
            }
            var eq = line.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0) throw new FormatException($"unexpected line {lines.LineNumber}");
            var key = line[..eq].Trim().Trim('"', '\'');
            var value = line[(eq + 1)..].Trim();
            if (value.Contains("\"\"\"", StringComparison.Ordinal) || value.Contains("'''", StringComparison.Ordinal))
                throw new FormatException($"multi-line string at line {lines.LineNumber}");

            // Multi-line arrays and inline tables: keep reading until the brackets balance.
            var depth = Depth(value);
            StringBuilder? joined = null;
            while (depth > 0)
            {
                var next = lines.ReadLine() ?? throw new FormatException("unterminated array or table");
                var piece = StripComment(next).Trim();
                if (piece.Contains("\"\"\"", StringComparison.Ordinal)) throw new FormatException($"multi-line string at line {lines.LineNumber}");
                joined ??= new StringBuilder(value);
                if (joined.Length + 1 + piece.Length > lim.MaxLineChars) throw new ParseLimitException("a value is longer than the allowed maximum");
                joined.Append(' ').Append(piece);
                depth += Depth(piece);
            }
            if (joined is not null) value = joined.ToString();
            if (depth < 0) throw new FormatException($"unbalanced brackets at line {lines.LineNumber}");

            if (cur is null) continue;
            if (table == "package")
            {
                switch (key)
                {
                    case "name": cur.Name = Str(value, lines.LineNumber); break;
                    case "version": cur.Version = Str(value, lines.LineNumber); break;
                    case "category": cur.Category = Str(value, lines.LineNumber); break;
                    case "groups": cur.Groups = value; break;
                    case "source": cur.Source = value; break;
                }
            }
            else if (table == "package.source" && key == "type") cur.SourceTableType = Str(value, lines.LineNumber);
        }

        foreach (var p in packages)
        {
            if (p.Name is null) { res.Skip(file, $"package entry at line {p.Line} has no name", Ecosystems.PyPI); continue; }
            if (p.Name.Length == 0 || p.Name.Length > lim.MaxNameChars || p.Name.Any(char.IsControl))
            {
                res.Skip(file, "a package name is empty, too long or has control characters", Ecosystems.PyPI);
                continue;
            }
            if (!poetry && p.Source is not null &&
                (p.Source.Contains("virtual", StringComparison.Ordinal) || p.Source.Contains("editable", StringComparison.Ordinal) || p.Source.Contains("directory", StringComparison.Ordinal)))
                continue; // the repository's own project
            if (p.Version is null) { res.Skip(file, "entry has no version", Ecosystems.PyPI, p.Name); continue; }
            if ((poetry && p.SourceTableType is not null and not "legacy") ||
                (!poetry && p.Source is not null && !p.Source.Contains("registry", StringComparison.Ordinal)))
            {
                res.Skip(file, "not a registry package (git, url or path)", Ecosystems.PyPI, p.Name, p.Version);
                continue;
            }
            var dev = p.Category == "dev" || (p.Groups is not null && p.Groups.Contains("dev", StringComparison.Ordinal) && !p.Groups.Contains("main", StringComparison.Ordinal));
            res.Packages.Add(new(Ecosystems.PyPI, p.Name, p.Version, file, p.Line, dev ? DependencyKind.Dev : DependencyKind.Unknown));
        }
        return res;
    }

    private static string StripComment(string line)
    {
        var quote = '\0';
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (quote != '\0')
            {
                if (c == '\\' && quote == '"') i++;
                else if (c == quote) quote = '\0';
            }
            else if (c is '"' or '\'') quote = c;
            else if (c == '#') return line[..i];
        }
        return line;
    }

    private static int Depth(string s)
    {
        var d = 0;
        var quote = '\0';
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (quote != '\0')
            {
                if (c == '\\' && quote == '"') i++;
                else if (c == quote) quote = '\0';
            }
            else if (c is '"' or '\'') quote = c;
            else if (c is '[' or '{') d++;
            else if (c is ']' or '}') d--;
        }
        return d;
    }

    private static string Str(string value, int line)
    {
        if (value.Length < 2 || (value[0] != '"' && value[0] != '\'') || value[^1] != value[0]) throw new FormatException($"a string was expected at line {line}");
        var inner = value[1..^1];
        if (value[0] == '\'') return inner;
        var sb = new StringBuilder(inner.Length);
        for (var i = 0; i < inner.Length; i++)
        {
            if (inner[i] != '\\') { sb.Append(inner[i]); continue; }
            if (++i >= inner.Length) throw new FormatException($"bad escape at line {line}");
            sb.Append(inner[i] switch
            {
                '"' => '"',
                '\\' => '\\',
                'n' => '\n',
                't' => '\t',
                _ => throw new FormatException($"unsupported escape at line {line}"),
            });
        }
        return sb.ToString();
    }
}
