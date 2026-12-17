using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace PrScan.Dependencies;

/// <summary>Line-based readers for yarn.lock, pnpm-lock.yaml, requirements.txt, go.mod and go.sum. Anything unexpected throws <see cref="FormatException"/>, which becomes "not checked".</summary>
public static partial class TextLockParsers
{
    private static BoundedLines Open(Stream s, ParseLimits lim, CancellationToken ct) => new(new LimitedStream(s, lim.MaxFileBytes, "the file", ct), lim.MaxLineChars);

    private static bool ValidName(string n, ParseLimits lim) => n.Length > 0 && n.Length <= lim.MaxNameChars && !n.Any(char.IsControl);

    // ---- yarn.lock (classic v1 and berry) ----
    public static ParseResult ParseYarnLock(Stream stream, string file, ParseLimits? limits = null, CancellationToken ct = default)
    {
        var lim = limits ?? ParseLimits.Default;
        var res = new ParseResult();
        var budget = new Budget(lim.MaxEntries, ct);
        using var lines = Open(stream, lim, ct);

        string? name = null, version = null, resolution = null, resolvedUrl = null;
        var keyLine = 0;
        var aliased = false;
        var skipEntry = false;

        void Flush()
        {
            if (name is null) return;
            if (skipEntry) { name = null; return; }
            if (aliased && !skipEntry)
            {
                // The real name is in berry's resolution ("real@npm:1.2.3") or in classic's resolved URL (.../real/-/real-1.2.3.tgz).
                string? real = null;
                if (resolution is not null && resolution.IndexOf("@npm:", 1, StringComparison.Ordinal) is var ri and > 0) real = resolution[..ri];
                else if (resolvedUrl is not null && Uri.TryCreate(resolvedUrl, UriKind.Absolute, out var ru))
                {
                    var p = ru.AbsolutePath.TrimStart('/');
                    var cut = p.IndexOf("/-/", StringComparison.Ordinal);
                    if (cut > 0) real = Uri.UnescapeDataString(p[..cut]);
                }
                if (real is null) res.Skip(file, "aliased package (npm: alias), real name not resolved", Ecosystems.Npm, name);
                else if (version is null) res.Skip(file, "entry has no version", Ecosystems.Npm, real);
                else if (!NpmVersions.TryResolve(real, version, out _, out var rv, out var why)) res.Skip(file, why!, Ecosystems.Npm, real, version);
                else if (!ValidName(real, lim)) res.Skip(file, "a package name is empty, too long or has control characters", Ecosystems.Npm);
                else res.Packages.Add(new(Ecosystems.Npm, real, rv, file, keyLine));
            }
            else if (resolution is not null && (resolution.Contains("@workspace:", StringComparison.Ordinal) || resolution.Contains("@link:", StringComparison.Ordinal)
                || resolution.Contains("@portal:", StringComparison.Ordinal))) { /* the repository's own code */ }
            else if (version is null) res.Skip(file, "entry has no version", Ecosystems.Npm, name);
            else if (!ValidName(name, lim)) res.Skip(file, "a package name is empty, too long or has control characters", Ecosystems.Npm);
            else if (!NpmVersions.TryResolve(name, version, out _, out _, out var why)) res.Skip(file, why!, Ecosystems.Npm, name, version);
            else res.Packages.Add(new(Ecosystems.Npm, name, version, file, keyLine));
            name = null;
        }

        string? line;
        while ((line = lines.ReadLine()) is not null)
        {
            if (line.Length == 0 || line.TrimStart().Length == 0 || line.TrimStart()[0] == '#') continue;
            if (line[0] == '\t') throw new FormatException($"tab indentation at line {lines.LineNumber}");
            if (line[0] != ' ')
            {
                Flush();
                if (!line.EndsWith(':')) throw new FormatException($"unexpected line {lines.LineNumber}");
                budget.Tick();
                var specs = SplitSpecs(line[..^1]);
                if (specs.Count == 0) throw new FormatException($"unexpected line {lines.LineNumber}");
                keyLine = lines.LineNumber;
                version = null; resolution = null; resolvedUrl = null; aliased = false; skipEntry = false;
                var first = specs[0];
                if (first == "__metadata") { skipEntry = true; name = "__metadata"; continue; }
                var at = first.IndexOf('@', 1);
                if (at <= 0) throw new FormatException($"unexpected key at line {lines.LineNumber}");
                name = first[..at];
                var rest = first[(at + 1)..];
                aliased = rest.StartsWith("npm:", StringComparison.Ordinal) && rest[4..].IndexOf('@', 1) > 0;
            }
            else if (name is not null && line.Length > 2 && line[2] != ' ')
            {
                var t = line.Trim();
                if (t.StartsWith("version", StringComparison.Ordinal)) version = Value(t["version".Length..]);
                else if (t.StartsWith("resolution", StringComparison.Ordinal)) resolution = Value(t["resolution".Length..]);
                else if (t.StartsWith("resolved", StringComparison.Ordinal)) resolvedUrl = Value(t["resolved".Length..]);
            }
        }
        Flush();
        return res;

        static string? Value(string rest)
        {
            rest = rest.TrimStart(':', ' ').Trim();
            if (rest.Length >= 2 && rest[0] == '"' && rest[^1] == '"') rest = rest[1..^1];
            return rest.Length == 0 ? null : rest;
        }
    }

    private static List<string> SplitSpecs(string key)
    {
        var res = new List<string>();
        var sb = new StringBuilder();
        var quoted = false;
        foreach (var ch in key)
        {
            if (ch == '"') { quoted = !quoted; continue; }
            if (ch == ',' && !quoted) { Add(); continue; }
            sb.Append(ch);
        }
        Add();
        return res;
        void Add()
        {
            var s = sb.ToString().Trim();
            sb.Clear();
            if (s.Length > 0) res.Add(s);
        }
    }

    // ---- pnpm-lock.yaml ----
    public static ParseResult ParsePnpmLock(Stream stream, string file, ParseLimits? limits = null, CancellationToken ct = default)
    {
        var lim = limits ?? ParseLimits.Default;
        var res = new ParseResult();
        var budget = new Budget(lim.MaxEntries, ct);
        using var lines = Open(stream, lim, ct);

        var major = -1;
        var inPackages = false;
        string? key = null;
        var keyLine = 0;
        var dev = false;
        var entries = new List<(string Key, int Line, bool Dev)>();

        void Flush()
        {
            if (key is not null) entries.Add((key, keyLine, dev));
            key = null; dev = false;
        }

        string? line;
        while ((line = lines.ReadLine()) is not null)
        {
            var trimmed = line.TrimEnd();
            if (trimmed.Length == 0 || trimmed.TrimStart()[0] == '#') continue;
            if (trimmed.Contains('\t')) throw new FormatException($"tab at line {lines.LineNumber}");
            if (trimmed[0] != ' ')
            {
                Flush();
                inPackages = false;
                var colon = trimmed.IndexOf(':');
                if (colon <= 0) throw new FormatException($"unexpected line {lines.LineNumber}");
                var k = trimmed[..colon];
                var v = trimmed[(colon + 1)..].Trim();
                if (k == "lockfileVersion")
                {
                    v = v.Trim('\'', '"');
                    var dot = v.IndexOf('.');
                    if (!int.TryParse(dot < 0 ? v : v[..dot], NumberStyles.None, CultureInfo.InvariantCulture, out major) || major < 3 || major > 9)
                        throw new FormatException("unsupported pnpm lockfileVersion");
                }
                else if (k == "packages" && v.Length == 0) inPackages = true;
                continue;
            }
            if (!inPackages) continue;
            var indent = trimmed.Length - trimmed.TrimStart().Length;
            if (indent == 2)
            {
                Flush();
                if (!trimmed.EndsWith(':')) throw new FormatException($"unexpected package line {lines.LineNumber}");
                budget.Tick();
                key = trimmed[2..^1].Trim().Trim('\'', '"');
                keyLine = lines.LineNumber;
            }
            else if (indent == 4 && trimmed.Trim() == "dev: true") dev = true;
        }
        Flush();
        if (major < 0) throw new FormatException("not a pnpm lock file: no lockfileVersion");

        foreach (var (k, ln, isDev) in entries)
        {
            var s = k.TrimStart('/');
            var paren = s.IndexOf('(', StringComparison.Ordinal);
            if (paren > 0) s = s[..paren];
            string name, version;
            if (major >= 6)
            {
                var at = s.LastIndexOf('@');
                if (at <= 0) throw new FormatException($"unexpected package key at line {ln}");
                name = s[..at];
                version = s[(at + 1)..];
            }
            else
            {
                if (!k.StartsWith('/'))
                {
                    res.Skip(file, "not a registry package (git, tarball or file)", Ecosystems.Npm, k);
                    continue;
                }
                var slash = s.LastIndexOf('/');
                if (slash <= 0) throw new FormatException($"unexpected package key at line {ln}");
                name = s[..slash];
                version = s[(slash + 1)..];
                var us = version.IndexOf('_', StringComparison.Ordinal);
                if (us > 0) version = version[..us];
            }
            if (!ValidName(name, lim) || version.Length == 0) throw new FormatException($"unexpected package key at line {ln}");
            if (version.Contains(':', StringComparison.Ordinal) || version.Contains('/', StringComparison.Ordinal) || name.Contains(':', StringComparison.Ordinal))
            {
                res.Skip(file, "not a registry package (git, tarball or file)", Ecosystems.Npm, name);
                continue;
            }
            res.Packages.Add(new(Ecosystems.Npm, name, version, file, ln, isDev ? DependencyKind.Dev : DependencyKind.Unknown));
        }
        return res;
    }

    // ---- requirements.txt ----
    [GeneratedRegex(@"^([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*(.*)$", RegexOptions.CultureInvariant, 200)]
    private static partial Regex ReqSpec();

    [GeneratedRegex(@"^===?\s*([A-Za-z0-9][A-Za-z0-9._!+\-]*)$", RegexOptions.CultureInvariant, 200)]
    private static partial Regex ReqPin();

    public static ParseResult ParseRequirements(Stream stream, string file, ParseLimits? limits = null, CancellationToken ct = default)
    {
        var lim = limits ?? ParseLimits.Default;
        var res = new ParseResult();
        var budget = new Budget(lim.MaxEntries, ct);
        using var lines = Open(stream, lim, ct);

        var sb = new StringBuilder();
        var firstLine = 0;
        string? raw;
        while ((raw = lines.ReadLine()) is not null)
        {
            if (sb.Length == 0) firstLine = lines.LineNumber;
            var t = raw.TrimEnd();
            if (t.EndsWith('\\') && sb.Length + t.Length < lim.MaxLineChars) { sb.Append(t, 0, t.Length - 1).Append(' '); continue; }
            sb.Append(t);
            var logical = sb.ToString();
            sb.Clear();
            Handle(logical, firstLine);
        }
        if (sb.Length > 0) Handle(sb.ToString(), firstLine);
        return res;

        void Handle(string l, int lineNo)
        {
            var hash = l.IndexOf(" #", StringComparison.Ordinal);
            if (l.TrimStart().StartsWith('#')) return;
            if (hash >= 0) l = l[..hash];
            l = l.Trim();
            if (l.Length == 0) return;
            if (l[0] == '-')
            {
                if (l.StartsWith("-e ", StringComparison.Ordinal) || l.StartsWith("--editable", StringComparison.Ordinal))
                    res.Skip(file, $"editable requirement at line {lineNo}", Ecosystems.PyPI);
                return; // -r, -c, --index-url and friends carry no package
            }
            budget.Tick();
            var opt = l.IndexOf(" --", StringComparison.Ordinal);
            if (opt >= 0) l = l[..opt].Trim();
            var semi = l.IndexOf(';', StringComparison.Ordinal);
            if (semi >= 0) l = l[..semi].Trim();
            if (l.Contains("://", StringComparison.Ordinal) || l.Contains(" @ ", StringComparison.Ordinal))
            {
                res.Skip(file, $"direct URL requirement at line {lineNo}", Ecosystems.PyPI);
                return;
            }
            var m = ReqSpec().Match(l);
            if (!m.Success) { res.Skip(file, $"requirement at line {lineNo} is not understood", Ecosystems.PyPI); return; }
            var name = m.Groups[1].Value;
            var pin = ReqPin().Match(m.Groups[2].Value.Trim());
            if (!pin.Success || pin.Groups[1].Value.Contains('*', StringComparison.Ordinal))
            {
                res.Skip(file, $"not pinned with == at line {lineNo}", Ecosystems.PyPI, name);
                return;
            }
            if (!ValidName(name, lim)) { res.Skip(file, "a package name is too long", Ecosystems.PyPI); return; }
            res.Packages.Add(new(Ecosystems.PyPI, name, pin.Groups[1].Value, file, lineNo)); // dev or not is not known from a requirements file
        }
    }

    // ---- go.mod / go.sum ----
    [GeneratedRegex(@"^go\s+(\d+)\.(\d+)", RegexOptions.CultureInvariant, 200)]
    private static partial Regex GoDirective();

    public static ParseResult ParseGoMod(Stream stream, string file, ParseLimits? limits = null, CancellationToken ct = default)
    {
        var lim = limits ?? ParseLimits.Default;
        var res = new ParseResult();
        var budget = new Budget(lim.MaxEntries, ct);
        using var lines = Open(stream, lim, ct);

        var requires = new List<(string Name, string Version, bool Indirect, int Line)>();
        var replaces = new List<(string Old, string? OldVer, string New, string? NewVer)>();
        string? block = null;
        string? l;
        while ((l = lines.ReadLine()) is not null)
        {
            var lineNo = lines.LineNumber;
            var indirect = false;
            var c = l.IndexOf("//", StringComparison.Ordinal);
            if (c >= 0)
            {
                indirect = l[(c + 2)..].Trim().StartsWith("indirect", StringComparison.Ordinal);
                l = l[..c];
            }
            l = l.Trim();
            if (l.Length == 0) continue;
            if (block is not null)
            {
                if (l == ")") { block = null; continue; }
                Directive(block, l, lineNo, indirect);
                continue;
            }
            if (l.EndsWith('(') )
            {
                block = l[..^1].Trim();
                if (block is not ("require" or "replace" or "exclude" or "retract" or "tool" or "godebug")) throw new FormatException($"unexpected block at line {lineNo}");
                continue;
            }
            var sp = l.IndexOfAny([' ', '\t']);
            if (sp < 0) throw new FormatException($"unexpected line {lineNo}");
            var word = l[..sp];
            var rest = l[(sp + 1)..].Trim();
            if (word == "go")
            {
                var m = GoDirective().Match(l);
                if (m.Success) res.GoModComplete = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) > 1 ||
                    int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture) >= 17;
                continue;
            }
            if (word is "require" or "replace") Directive(word, rest, lineNo, indirect);
        }
        if (block is not null) throw new FormatException("unterminated block");

        foreach (var (n, v, ind, ln) in requires)
        {
            var rep = replaces.FirstOrDefault(r => r.Old == n && (r.OldVer is null || r.OldVer == v));
            if (rep != default)
            {
                if (rep.NewVer is not null && !IsLocalPath(rep.New))
                    res.Packages.Add(new(Ecosystems.Go, rep.New, rep.NewVer, file, ln, ind ? DependencyKind.Transitive : DependencyKind.Direct));
                else res.Skip(file, "module is replaced by a local path; the replacement is repository code", Ecosystems.Go, n, v);
                continue;
            }
            res.Packages.Add(new(Ecosystems.Go, n, v, file, ln, ind ? DependencyKind.Transitive : DependencyKind.Direct));
        }
        return res;

        void Directive(string kind, string text, int lineNo, bool indirect)
        {
            var parts = text.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (kind == "require")
            {
                if (parts.Length != 2) throw new FormatException($"unexpected require at line {lineNo}");
                budget.Tick();
                if (!ValidName(parts[0], lim)) throw new FormatException($"unexpected module path at line {lineNo}");
                requires.Add((parts[0], parts[1], indirect, lineNo));
            }
            else if (kind == "replace")
            {
                var arrow = Array.IndexOf(parts, "=>");
                if (arrow < 1 || arrow > 2 || parts.Length - arrow - 1 is < 1 or > 2) throw new FormatException($"unexpected replace at line {lineNo}");
                replaces.Add((parts[0], arrow == 2 ? parts[1] : null, parts[arrow + 1], parts.Length - arrow - 1 == 2 ? parts[arrow + 2] : null));
            }
        }

        static bool IsLocalPath(string p) => p.StartsWith("./", StringComparison.Ordinal) || p.StartsWith("../", StringComparison.Ordinal) || p.StartsWith('/') || p == "." || p == "..";
    }

    public static ParseResult ParseGoSum(Stream stream, string file, ParseLimits? limits = null, CancellationToken ct = default)
    {
        var lim = limits ?? ParseLimits.Default;
        var res = new ParseResult();
        var budget = new Budget(lim.MaxEntries, ct);
        using var lines = Open(stream, lim, ct);
        string? l;
        while ((l = lines.ReadLine()) is not null)
        {
            if (l.Trim().Length == 0) continue;
            var parts = l.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 3 || !parts[2].StartsWith("h1:", StringComparison.Ordinal)) throw new FormatException($"unexpected line {lines.LineNumber}");
            budget.Tick();
            if (parts[1].EndsWith("/go.mod", StringComparison.Ordinal)) continue; // module graph only: its code is not part of the build
            if (!ValidName(parts[0], lim)) throw new FormatException($"unexpected module path at line {lines.LineNumber}");
            res.Packages.Add(new(Ecosystems.Go, parts[0], parts[1], file, lines.LineNumber));
        }
        return res;
    }
}
