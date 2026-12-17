using System.Text.Json;

namespace PrScan.Dependencies;

/// <summary>Counts entries across one file and fails past the cap.</summary>
internal sealed class Budget(int max, CancellationToken ct = default)
{
    private int _n;
    public void Tick()
    {
        if ((_n & 1023) == 0) ct.ThrowIfCancellationRequested();
        if (++_n > max) throw new ParseLimitException($"more than {max:N0} entries");
    }
}

internal static class JsonWalk
{
    /// <summary>Walks an object whose StartObject is the current token. The handler is called with the pull parser on the first token of the value and returns true when it consumed the whole value.</summary>
    public static void Props(JsonPull p, Func<string, int, bool> onProp)
    {
        if (p.Type != JsonTokenType.StartObject) throw new JsonException("an object was expected");
        var d = p.Depth;
        while (p.Read())
        {
            if (p.Type == JsonTokenType.EndObject && p.Depth == d) return;
            if (p.Type != JsonTokenType.PropertyName) throw new JsonException("unexpected token");
            var key = p.Text ?? "";
            var line = p.Line;
            if (!p.Read()) throw new JsonException("unexpected end of JSON");
            if (!onProp(key, line)) p.SkipValue();
        }
        throw new JsonException("unexpected end of JSON");
    }

    public static JsonPull Open(Stream s, ParseLimits lim, CancellationToken ct = default)
    {
        var p = new JsonPull(new LimitedStream(s, lim.MaxFileBytes, "the file", ct), lim);
        if (!p.Read() || p.Type != JsonTokenType.StartObject) { p.Dispose(); throw new JsonException("the JSON root is not an object"); }
        return p;
    }

    public static bool ValidName(string? n, ParseLimits lim) =>
        !string.IsNullOrEmpty(n) && n.Length <= lim.MaxNameChars && !n.Any(char.IsControl);
}

public static class JsonLockParsers
{
    private sealed record Entry(string Name, string Version, int Line, bool Dev, bool TopLevel);

    /// <summary>package-lock.json (lockfileVersion 1, 2 and 3) and npm-shrinkwrap.json.</summary>
    public static ParseResult ParsePackageLock(Stream stream, string file, ParseLimits? limits = null, CancellationToken ct = default)
    {
        var lim = limits ?? ParseLimits.Default;
        var res = new ParseResult();
        var budget = new Budget(lim.MaxEntries, ct);
        using var p = JsonWalk.Open(stream, lim, ct);

        var v1 = new List<Entry>();
        var v2 = new List<Entry>();
        var sawPackages = false;
        HashSet<string> rootDeps = [], rootDev = [];
        var haveRoot = false;

        JsonWalk.Props(p, (key, _) =>
        {
            switch (key)
            {
                case "packages":
                    if (p.Type != JsonTokenType.StartObject) return false;
                    sawPackages = true;
                    JsonWalk.Props(p, (path, line) =>
                    {
                        if (p.Type != JsonTokenType.StartObject) return false;
                        budget.Tick();
                        string? version = null, alias = null;
                        var dev = false;
                        var link = false;
                        HashSet<string> deps = [], devDeps = [];
                        var isRoot = path.Length == 0;
                        JsonWalk.Props(p, (k, _) =>
                        {
                            switch (k)
                            {
                                case "version" when p.Type == JsonTokenType.String: version = p.Text; return true;
                                case "name" when p.Type == JsonTokenType.String: alias = p.Text; return true;
                                case "dev" when p.Type is JsonTokenType.True: dev = true; return true;
                                case "link" when p.Type is JsonTokenType.True: link = true; return true;
                                case "dependencies" or "optionalDependencies" when isRoot && p.Type == JsonTokenType.StartObject:
                                    JsonWalk.Props(p, (dn, _) => { deps.Add(dn); return false; });
                                    return true;
                                case "devDependencies" when isRoot && p.Type == JsonTokenType.StartObject:
                                    JsonWalk.Props(p, (dn, _) => { devDeps.Add(dn); return false; });
                                    return true;
                                default: return false;
                            }
                        });
                        if (isRoot) { rootDeps = deps; rootDev = devDeps; haveRoot = true; return true; }
                        if (link || version is null) return true;
                        const string nm = "node_modules/";
                        var at = path.LastIndexOf(nm, StringComparison.Ordinal);
                        if (at < 0) return true; // a workspace package: it is the repository's own code
                        var name = path[(at + nm.Length)..];
                        var top = at == 0 && path.IndexOf(nm, nm.Length, StringComparison.Ordinal) < 0;
                        if (alias is not null && !alias.StartsWith("node_modules", StringComparison.Ordinal)) name = alias;
                        if (!JsonWalk.ValidName(name, lim)) { res.Skip(file, "a package name is empty, too long or has control characters", Ecosystems.Npm); return true; }
                        if (!NpmVersions.TryResolve(name, version, out var rn, out var rv, out var why)) { res.Skip(file, why!, Ecosystems.Npm, name, version); return true; }
                        v2.Add(new(rn, rv, line, dev, top));
                        return true;
                    });
                    return true;
                case "dependencies" when p.Type == JsonTokenType.StartObject:
                    ReadV1(p, true, v1, budget, lim, res, file);
                    return true;
                default:
                    return false;
            }
        });

        foreach (var e in sawPackages ? v2 : v1)
        {
            DependencyKind kind;
            if (e.Dev) kind = DependencyKind.Dev;
            else if (sawPackages && haveRoot) kind = e.TopLevel && rootDeps.Contains(e.Name) ? DependencyKind.Direct
                : e.TopLevel && rootDev.Contains(e.Name) ? DependencyKind.Dev : DependencyKind.Transitive;
            else kind = e.TopLevel ? DependencyKind.Unknown : DependencyKind.Transitive;
            res.Packages.Add(new(Ecosystems.Npm, e.Name, e.Version, file, e.Line, kind));
        }
        return res;
    }

    private static void ReadV1(JsonPull p, bool top, List<Entry> into, Budget budget, ParseLimits lim, ParseResult res, string file)
    {
        JsonWalk.Props(p, (name, line) =>
        {
            if (p.Type != JsonTokenType.StartObject) return false;
            budget.Tick();
            string? version = null;
            var dev = false;
            List<Entry>? nested = null;
            JsonWalk.Props(p, (k, _) =>
            {
                switch (k)
                {
                    case "version" when p.Type == JsonTokenType.String: version = p.Text; return true;
                    case "dev" when p.Type == JsonTokenType.True: dev = true; return true;
                    case "dependencies" when p.Type == JsonTokenType.StartObject:
                        nested = [];
                        ReadV1(p, false, nested, budget, lim, res, file);
                        return true;
                    default: return false;
                }
            });
            if (version is not null)
            {
                if (!JsonWalk.ValidName(name, lim)) res.Skip(file, "a package name is empty, too long or has control characters", Ecosystems.Npm);
                else if (!NpmVersions.TryResolve(name, version, out var rn, out var rv, out var why)) res.Skip(file, why!, Ecosystems.Npm, name, version);
                else into.Add(new(rn, rv, line, dev, top));
            }
            if (nested is not null) into.AddRange(nested);
            return true;
        });
    }

    /// <summary>NuGet packages.lock.json: dependencies by target framework; "Project" entries are the repository's own projects.</summary>
    public static ParseResult ParseNuGetLock(Stream stream, string file, ParseLimits? limits = null, CancellationToken ct = default)
    {
        var lim = limits ?? ParseLimits.Default;
        var res = new ParseResult();
        var budget = new Budget(lim.MaxEntries, ct);
        using var p = JsonWalk.Open(stream, lim, ct);
        JsonWalk.Props(p, (key, _) =>
        {
            if (key != "dependencies" || p.Type != JsonTokenType.StartObject) return false;
            JsonWalk.Props(p, (_, _) =>
            {
                if (p.Type != JsonTokenType.StartObject) return false;
                JsonWalk.Props(p, (name, line) =>
                {
                    if (p.Type != JsonTokenType.StartObject) return false;
                    budget.Tick();
                    string? type = null, resolved = null;
                    JsonWalk.Props(p, (k, _) =>
                    {
                        if (k == "type" && p.Type == JsonTokenType.String) { type = p.Text; return true; }
                        if (k == "resolved" && p.Type == JsonTokenType.String) { resolved = p.Text; return true; }
                        return false;
                    });
                    if (type == "Project") return true;
                    if (resolved is null) { res.Skip(file, "no resolved version", Ecosystems.NuGet, name); return true; }
                    if (!JsonWalk.ValidName(name, lim)) { res.Skip(file, "a package name is empty, too long or has control characters", Ecosystems.NuGet); return true; }
                    var kind = type == "Direct" ? DependencyKind.Direct : type is "Transitive" or "CentralTransitive" ? DependencyKind.Transitive : DependencyKind.Unknown;
                    res.Packages.Add(new(Ecosystems.NuGet, name, resolved, file, line, kind));
                    return true;
                });
                return true;
            });
            return true;
        });
        return res;
    }

    /// <summary>Pipfile.lock: "default" and "develop" sections with pinned versions like "==1.2.3".</summary>
    public static ParseResult ParsePipfileLock(Stream stream, string file, ParseLimits? limits = null, CancellationToken ct = default)
    {
        var lim = limits ?? ParseLimits.Default;
        var res = new ParseResult();
        var budget = new Budget(lim.MaxEntries, ct);
        using var p = JsonWalk.Open(stream, lim, ct);
        JsonWalk.Props(p, (section, _) =>
        {
            if (section is not ("default" or "develop") || p.Type != JsonTokenType.StartObject) return false;
            var dev = section == "develop";
            JsonWalk.Props(p, (name, line) =>
            {
                if (p.Type != JsonTokenType.StartObject) return false;
                budget.Tick();
                string? version = null;
                JsonWalk.Props(p, (k, _) =>
                {
                    if (k == "version" && p.Type == JsonTokenType.String) { version = p.Text; return true; }
                    return false;
                });
                if (!JsonWalk.ValidName(name, lim)) { res.Skip(file, "a package name is empty, too long or has control characters", Ecosystems.PyPI); return true; }
                if (version is null || !version.StartsWith("==", StringComparison.Ordinal))
                {
                    res.Skip(file, "no pinned version (git, path or editable dependency)", Ecosystems.PyPI, name);
                    return true;
                }
                res.Packages.Add(new(Ecosystems.PyPI, name, version.TrimStart('=').Trim(), file, line, dev ? DependencyKind.Dev : DependencyKind.Unknown));
                return true;
            });
            return true;
        });
        return res;
    }

    /// <summary>package.json: only counts declared ranges. Ranges are not versions, so without a lock file they are "not checked".</summary>
    public static ParseResult ParsePackageJson(Stream stream, string file, ParseLimits? limits = null, CancellationToken ct = default)
    {
        var lim = limits ?? ParseLimits.Default;
        var res = new ParseResult();
        using var p = JsonWalk.Open(stream, lim, ct);
        JsonWalk.Props(p, (key, _) =>
        {
            if (key is not ("dependencies" or "devDependencies" or "optionalDependencies") || p.Type != JsonTokenType.StartObject) return false;
            JsonWalk.Props(p, (_, _) => { res.DeclaredRanges++; return false; });
            return true;
        });
        return res;
    }
}
