using System.Text.RegularExpressions;
using System.Xml;

namespace PrScan.Dependencies;

/// <summary>csproj and MSBuild props, packages.config and pom.xml. DTDs are prohibited and no resolver is set, so nothing is ever fetched or expanded.</summary>
public static partial class XmlParsers
{
    private const int MaxText = 4096;

    private static XmlReader Open(Stream s, ParseLimits lim, CancellationToken ct = default) => XmlReader.Create(
        new LimitedStream(s, lim.MaxFileBytes, "the file", ct),
        new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = lim.MaxFileBytes,
            MaxCharactersFromEntities = 0,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
            IgnoreWhitespace = true,
            CloseInput = true,
        });

    private static int Line(XmlReader r) => r is IXmlLineInfo li && li.HasLineInfo() ? li.LineNumber : 0;

    private static string? ShortText(XmlReader r)
    {
        // The reader is positioned on a start element; reads its text content and leaves the reader after the end tag.
        if (r.IsEmptyElement) { r.Read(); return ""; }
        var s = r.ReadElementContentAsString();
        return s.Length > MaxText ? null : s.Trim();
    }

    [GeneratedRegex(@"\$\(([A-Za-z0-9_.\-]+)\)", RegexOptions.CultureInvariant, 200)]
    private static partial Regex MsbuildProp();

    [GeneratedRegex(@"\$\{([A-Za-z0-9_.\-]+)\}", RegexOptions.CultureInvariant, 200)]
    private static partial Regex MavenProp();

    /// <summary>Lower bound of a NuGet version spec, or null when it floats ("1.*") or has no inclusive lower bound.</summary>
    public static string? NuGetLiteralVersion(string spec)
    {
        spec = spec.Trim();
        if (spec.Length == 0 || spec.Contains('*', StringComparison.Ordinal)) return null;
        if (spec[0] == '(') return null;
        if (spec[0] == '[')
        {
            var end = spec.IndexOfAny([',', ']']);
            if (end < 0) return null;
            var v = spec[1..end].Trim();
            return v.Length == 0 ? null : v;
        }
        return spec.Contains(',', StringComparison.Ordinal) ? null : spec;
    }

    // ---- csproj, *.props, *.targets ----
    public static ParseResult ParseMsBuild(Stream stream, string file, ParseLimits? limits = null, CancellationToken ct = default)
    {
        var lim = limits ?? ParseLimits.Default;
        var res = new ParseResult();
        var budget = new Budget(lim.MaxEntries, ct);
        var props = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var items = new List<(string Kind, string Name, string? Version, int Line)>();

        using (var r = Open(stream, lim, ct))
        {
            var stack = new Stack<string>();
            var positioned = false; // ReadElementContentAsString and Skip already move to the next node
            while (positioned || r.Read())
            {
                positioned = false;
                if (r.NodeType == XmlNodeType.EndElement) { stack.Pop(); continue; }
                if (r.NodeType != XmlNodeType.Element) continue;
                if (stack.Count >= lim.MaxDepth) throw new ParseLimitException("XML is nested too deeply");
                var name = r.LocalName;
                var parent = stack.Count > 0 ? stack.Peek() : "";
                var line = Line(r);

                if (parent == "PropertyGroup")
                {
                    var text = ShortText(r);
                    if (text is not null) props.TryAdd(name, text);
                    positioned = true;
                    continue;
                }
                if (parent == "ItemGroup" && name is "PackageReference" or "PackageVersion" or "GlobalPackageReference")
                {
                    budget.Tick();
                    var include = r.GetAttribute("Include") ?? r.GetAttribute("Update");
                    var version = r.GetAttribute("VersionOverride") ?? r.GetAttribute("Version");
                    var empty = r.IsEmptyElement;
                    if (!empty)
                    {
                        // A <Version> child element is also allowed.
                        var d = r.Depth;
                        stack.Push(name);
                        var inner = false;
                        while (inner || r.Read())
                        {
                            inner = false;
                            if (r.NodeType == XmlNodeType.EndElement && r.Depth == d) { stack.Pop(); break; }
                            if (r.NodeType != XmlNodeType.Element) continue;
                            if (r.Depth == d + 1 && r.LocalName is "Version" or "VersionOverride" && version is null) version = ShortText(r);
                            else r.Skip();
                            inner = true;
                        }
                    }
                    if (include is not null) items.Add((name, include, version, line));
                    continue;
                }
                if (!r.IsEmptyElement) stack.Push(name);
            }
        }

        string? Resolve(string? v)
        {
            if (v is null) return null;
            for (var i = 0; i < 5 && v.Contains("$(", StringComparison.Ordinal); i++)
            {
                var changed = false;
                v = MsbuildProp().Replace(v, m =>
                {
                    if (props.TryGetValue(m.Groups[1].Value, out var pv)) { changed = true; return pv; }
                    return m.Value;
                });
                if (!changed) break;
            }
            return v.Contains("$(", StringComparison.Ordinal) ? null : v;
        }

        foreach (var (kind, name, rawVersion, line) in items)
        {
            if (name.Contains("$(", StringComparison.Ordinal) || name.Contains(';', StringComparison.Ordinal) || name.Length > lim.MaxNameChars)
            {
                res.Skip(file, $"package name at line {line} uses an MSBuild expression or list", Ecosystems.NuGet);
                continue;
            }
            if (kind == "PackageReference" && string.IsNullOrWhiteSpace(rawVersion)) { res.CentralReferences.Add((name, line, DependencyKind.Direct)); continue; }
            if (string.IsNullOrWhiteSpace(rawVersion)) { res.Skip(file, $"no version at line {line}", Ecosystems.NuGet, name); continue; }
            var resolved = Resolve(rawVersion);
            if (resolved is null) { res.Skip(file, $"version at line {line} uses an MSBuild property that cannot be resolved", Ecosystems.NuGet, name); continue; }
            var lit = NuGetLiteralVersion(resolved);
            if (lit is null) { res.Skip(file, $"version \"{Clip(resolved)}\" at line {line} is floating or has no inclusive lower bound", Ecosystems.NuGet, name); continue; }
            if (kind == "PackageVersion") res.CentralVersions[name] = (lit, line);
            else res.Packages.Add(new(Ecosystems.NuGet, name, lit, file, line, DependencyKind.Direct));
        }
        return res;
    }

    private static string Clip(string s) => s.Length > 40 ? s[..40] + "..." : s;

    // ---- packages.config ----
    public static ParseResult ParsePackagesConfig(Stream stream, string file, ParseLimits? limits = null, CancellationToken ct = default)
    {
        var lim = limits ?? ParseLimits.Default;
        var res = new ParseResult();
        var budget = new Budget(lim.MaxEntries, ct);
        using var r = Open(stream, lim, ct);
        var depth = 0;
        while (r.Read())
        {
            if (r.NodeType == XmlNodeType.Element)
            {
                if (r.Depth >= lim.MaxDepth) throw new ParseLimitException("XML is nested too deeply");
                depth = r.Depth;
                if (r.LocalName != "package" || depth != 1) continue;
                budget.Tick();
                var id = r.GetAttribute("id");
                var version = r.GetAttribute("version");
                var line = Line(r);
                if (string.IsNullOrWhiteSpace(id) || id.Length > lim.MaxNameChars) { res.Skip(file, $"package at line {line} has no usable id", Ecosystems.NuGet); continue; }
                if (string.IsNullOrWhiteSpace(version)) { res.Skip(file, $"package at line {line} has no version", Ecosystems.NuGet, id); continue; }
                var dev = string.Equals(r.GetAttribute("developmentDependency"), "true", StringComparison.OrdinalIgnoreCase);
                res.Packages.Add(new(Ecosystems.NuGet, id, version.Trim(), file, line, dev ? DependencyKind.Dev : DependencyKind.Direct));
            }
        }
        return res;
    }

    // ---- pom.xml ----
    private sealed class PomDep
    {
        public string? G, A, V, Scope;
        public int Line;
        public bool Managed;
    }

    public static ParseResult ParsePom(Stream stream, string file, ParseLimits? limits = null, CancellationToken ct = default)
    {
        var lim = limits ?? ParseLimits.Default;
        var res = new ParseResult();
        var budget = new Budget(lim.MaxEntries, ct);
        var props = new Dictionary<string, string>(StringComparer.Ordinal);
        var deps = new List<PomDep>();

        using (var r = Open(stream, lim, ct))
        {
            var path = new List<string>();
            PomDep? cur = null;
            var curDepth = -1;
            var positioned = false;
            while (positioned || r.Read())
            {
                positioned = false;
                if (r.NodeType == XmlNodeType.EndElement)
                {
                    path.RemoveAt(path.Count - 1);
                    if (cur is not null && path.Count == curDepth) { deps.Add(cur); cur = null; }
                    continue;
                }
                if (r.NodeType != XmlNodeType.Element) continue;
                if (path.Count >= lim.MaxDepth) throw new ParseLimitException("XML is nested too deeply");
                var name = r.LocalName;
                var parent = path.Count > 0 ? path[^1] : "";
                var empty = r.IsEmptyElement;

                if (cur is null && name == "dependency" && parent == "dependencies")
                {
                    budget.Tick();
                    cur = new PomDep { Line = Line(r), Managed = path.Contains("dependencyManagement") };
                    curDepth = path.Count;
                    if (empty) { deps.Add(cur); cur = null; }
                    else path.Add(name);
                    continue;
                }
                if (cur is not null && parent == "dependency" && path.Count == curDepth + 1)
                {
                    var t = ShortText(r);
                    switch (name)
                    {
                        case "groupId": cur.G = t; break;
                        case "artifactId": cur.A = t; break;
                        case "version": cur.V = t; break;
                        case "scope": cur.Scope = t; break;
                    }
                    positioned = true;
                    continue;
                }
                if (parent == "properties" && path.Count == 2 && path[0] == "project")
                {
                    var t = ShortText(r);
                    if (t is not null) props.TryAdd(name, t);
                    positioned = true;
                    continue;
                }
                if (path.Count == 1 && path[0] == "project" && name == "version") { var t = ShortText(r); if (t is not null) props.TryAdd("project.version", t); positioned = true; continue; }
                if (path.Count == 2 && path[0] == "project" && path[1] == "parent" && name == "version") { var t = ShortText(r); if (t is not null) props.TryAdd("project.parent.version", t); positioned = true; continue; }
                if (!empty) path.Add(name);
            }
        }
        if (props.TryGetValue("project.version", out var pv)) props.TryAdd("pom.version", pv);
        else if (props.TryGetValue("project.parent.version", out var ppv)) { props.TryAdd("project.version", ppv); props.TryAdd("pom.version", ppv); }

        string? Resolve(string? v)
        {
            if (v is null) return null;
            for (var i = 0; i < 5 && v.Contains("${", StringComparison.Ordinal); i++)
            {
                var changed = false;
                v = MavenProp().Replace(v, m =>
                {
                    if (props.TryGetValue(m.Groups[1].Value, out var x)) { changed = true; return x; }
                    return m.Value;
                });
                if (!changed) break;
            }
            return v.Contains("${", StringComparison.Ordinal) ? null : v;
        }

        var managed = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var d in deps.Where(d => d.Managed))
            if (Resolve(d.G) is { } g && Resolve(d.A) is { } a) managed.TryAdd(g + ":" + a, Resolve(d.V));

        foreach (var d in deps.Where(d => !d.Managed))
        {
            var g = Resolve(d.G);
            var a = Resolve(d.A);
            if (string.IsNullOrWhiteSpace(g) || string.IsNullOrWhiteSpace(a) || g.Length + a.Length > lim.MaxNameChars)
            {
                res.Skip(file, $"dependency at line {d.Line} has no resolvable groupId or artifactId", Ecosystems.Maven);
                continue;
            }
            var name = g + ":" + a;
            string? version;
            if (d.V is null)
            {
                if (!managed.TryGetValue(name, out version) || version is null)
                {
                    res.Skip(file, $"version at line {d.Line} comes from a parent pom or BOM, not from this file", Ecosystems.Maven, name);
                    continue;
                }
            }
            else version = Resolve(d.V);
            if (string.IsNullOrWhiteSpace(version)) { res.Skip(file, $"version at line {d.Line} uses a property that cannot be resolved", Ecosystems.Maven, name); continue; }
            version = version.Trim();
            if (version.Length >= 3 && version[0] == '[' && version[^1] == ']' && !version.Contains(',', StringComparison.Ordinal)) version = version[1..^1].Trim();
            if (version.Contains(',', StringComparison.Ordinal) || version[0] is '[' or '(' || version is "LATEST" or "RELEASE")
            {
                res.Skip(file, $"version \"{Clip(version)}\" at line {d.Line} is a range", Ecosystems.Maven, name);
                continue;
            }
            res.Packages.Add(new(Ecosystems.Maven, name, version, file, d.Line, d.Scope is "test" ? DependencyKind.Dev : DependencyKind.Direct));
        }
        return res;
    }
}
