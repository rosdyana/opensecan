using System.Text.Json;

namespace PrScan.Dependencies;

public sealed record RangeEvent(string Kind, string Version);
public sealed record AffectedRange(string Type, IReadOnlyList<RangeEvent> Events);
public sealed record AffectedEntry(string Ecosystem, string Name, IReadOnlyList<AffectedRange> Ranges, IReadOnlyList<string> Versions);

/// <summary>
/// One OSV advisory as stored locally. Id, aliases and summary are untrusted text from the vulnerability feed:
/// the publisher must neutralize Markdown, HTML and mentions before posting them.
/// </summary>
public sealed record AdvisoryRecord(
    string Id, IReadOnlyList<string> Aliases, string Summary, SeverityLevel Severity, bool SeverityKnown, double? Score,
    IReadOnlyList<AffectedEntry> Affected)
{
    public IEnumerable<string> Cves => Aliases.Where(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase));

    /// <summary>Malicious-package advisories (OSSF "MAL-" ids, possibly as an alias). The package itself is the problem; there is no safe version to upgrade to.</summary>
    public bool IsMalicious => Id.StartsWith("MAL-", StringComparison.OrdinalIgnoreCase) || Aliases.Any(a => a.StartsWith("MAL-", StringComparison.OrdinalIgnoreCase));

    /// <summary>A malicious package is always critical and known, whatever severity data the feed has (usually none).</summary>
    public AdvisoryRecord WithMaliciousSeverity() =>
        IsMalicious && (Severity != SeverityLevel.Critical || !SeverityKnown) ? this with { Severity = SeverityLevel.Critical, SeverityKnown = true } : this;
}

public enum MatchResult { NotAffected, Affected, Unknown }

/// <summary>Evaluates OSV <c>affected</c> data. Anything that cannot be compared yields Unknown, which callers report as "not checked", never as safe.</summary>
public static class AdvisoryMatcher
{
    public static MatchResult Evaluate(AdvisoryRecord adv, string ecosystem, string name, string version)
    {
        var key = Ecosystems.NameKey(ecosystem, name);
        var eco = VersionSchemes.For(ecosystem);
        if (eco is null) return MatchResult.Unknown;
        var unknown = false;
        foreach (var e in adv.Affected)
        {
            if (!string.Equals(e.Ecosystem, ecosystem, StringComparison.OrdinalIgnoreCase)) continue;
            if (Ecosystems.NameKey(ecosystem, e.Name) != key) continue;

            foreach (var v in e.Versions)
            {
                if (v == version) return MatchResult.Affected;
                if (eco.TryCompare(v, version, out var c) && c == 0) return MatchResult.Affected;
            }

            var evaluable = 0;
            foreach (var r in e.Ranges)
            {
                if (string.Equals(r.Type, "GIT", StringComparison.OrdinalIgnoreCase)) continue; // commit hashes cannot be ordered here
                evaluable++;
                var res = EvalRange(r, ecosystem, eco, version);
                if (res is true) return MatchResult.Affected;
                if (res is null) unknown = true;
            }
            if (evaluable == 0 && e.Versions.Count == 0 && e.Ranges.Count > 0) unknown = true;
        }
        return unknown ? MatchResult.Unknown : MatchResult.NotAffected;
    }

    private static bool? EvalRange(AffectedRange r, string ecosystem, IVersionScheme eco, string version)
    {
        // SEMVER ranges use semantic versioning; ECOSYSTEM ranges use the ecosystem's own ordering.
        var primary = string.Equals(r.Type, "SEMVER", StringComparison.OrdinalIgnoreCase) ? VersionSchemes.SemVer : eco;
        var res = EvalEvents(r.Events, primary, version);
        if (res is null && !ReferenceEquals(primary, eco) && ecosystem == Ecosystems.NuGet) res = EvalEvents(r.Events, eco, version);
        return res;
    }

    private static bool? EvalEvents(IReadOnlyList<RangeEvent> events, IVersionScheme s, string v)
    {
        var list = new List<(RangeEvent E, int Order)>();
        for (var i = 0; i < events.Count; i++)
        {
            var e = events[i];
            if (e.Kind is not ("introduced" or "fixed" or "last_affected" or "limit")) continue;
            if (!(e.Kind == "introduced" && e.Version == "0") && !(e.Version == "*" && e.Kind == "limit") && !s.TryCompare(e.Version, e.Version, out _)) return null;
            list.Add((e, i));
        }
        if (!s.TryCompare(v, v, out _)) return null;

        var failed = false;
        list.Sort((x, y) =>
        {
            var c = Cmp(s, x.E.Version, y.E.Version, ref failed);
            return c != 0 ? c : x.Order.CompareTo(y.Order);
        });
        if (failed) return null;

        var affected = false;
        foreach (var (e, _) in list)
        {
            switch (e.Kind)
            {
                case "introduced":
                    if (e.Version == "0") affected = true;
                    else
                    {
                        var c = Cmp(s, v, e.Version, ref failed);
                        if (c >= 0) affected = true;
                    }
                    break;
                case "fixed":
                    if (Cmp(s, v, e.Version, ref failed) >= 0) affected = false;
                    break;
                case "last_affected":
                    if (Cmp(s, v, e.Version, ref failed) > 0) affected = false;
                    break;
                case "limit":
                    if (e.Version != "*" && Cmp(s, v, e.Version, ref failed) >= 0) affected = false;
                    break;
            }
        }
        return failed ? null : affected;
    }

    private static int Cmp(IVersionScheme s, string a, string b, ref bool failed)
    {
        if (a == "0" && b == "0") return 0;
        if (a == "0") return -1;
        if (b == "0") return 1;
        if (!s.TryCompare(a, b, out var c)) { failed = true; return 0; }
        return c;
    }

    /// <summary>
    /// The lowest version above <paramref name="installed"/> that none of the advisories affect, chosen among the
    /// advisories' own <c>fixed</c> versions. Null when no such version is known.
    /// </summary>
    public static string? LowestCommonFix(IReadOnlyList<AdvisoryRecord> advisories, string ecosystem, string name, string installed)
    {
        var eco = VersionSchemes.For(ecosystem);
        if (eco is null || advisories.Count == 0) return null;
        var key = Ecosystems.NameKey(ecosystem, name);

        var candidates = new List<string>();
        foreach (var a in advisories)
            foreach (var e in a.Affected)
            {
                if (!string.Equals(e.Ecosystem, ecosystem, StringComparison.OrdinalIgnoreCase) || Ecosystems.NameKey(ecosystem, e.Name) != key) continue;
                foreach (var r in e.Ranges)
                    foreach (var ev in r.Events)
                        if (ev.Kind == "fixed" && ev.Version != "0" && eco.TryCompare(ev.Version, installed, out var c) && c > 0)
                            candidates.Add(ev.Version);
            }

        var ordered = new List<string>();
        foreach (var cand in candidates)
        {
            if (ordered.Any(o => eco.TryCompare(o, cand, out var c) && c == 0)) continue;
            ordered.Add(cand);
        }
        ordered.Sort((x, y) => eco.TryCompare(x, y, out var c) ? c : 0);

        foreach (var cand in ordered)
            if (advisories.All(a => Evaluate(a, ecosystem, name, cand) == MatchResult.NotAffected))
                return cand;
        return null;
    }
}

/// <summary>Reads one OSV JSON record into the compact form stored locally.</summary>
public static class OsvRecordParser
{
    public sealed record Parsed(AdvisoryRecord Record, bool Withdrawn, string ModifiedText);

    /// <summary>Returns null when the record is not valid OSV JSON or has no affected entry for the ecosystem.</summary>
    public static Parsed? TryParse(ReadOnlyMemory<byte> json, string ecosystem) => TryParse(json, ecosystem, out _);

    /// <summary><paramref name="malformed"/> separates "not valid OSV JSON" from "valid, but nothing for this ecosystem".</summary>
    public static Parsed? TryParse(ReadOnlyMemory<byte> json, string ecosystem, out bool malformed)
    {
        malformed = false;
        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) { malformed = true; return null; }
            var id = Str(root, "id");
            if (string.IsNullOrWhiteSpace(id) || id.Length > 256) { malformed = true; return null; }

            var withdrawn = root.TryGetProperty("withdrawn", out var w) && w.ValueKind == JsonValueKind.String && !string.IsNullOrEmpty(w.GetString());
            var aliases = new List<string>();
            if (root.TryGetProperty("aliases", out var al) && al.ValueKind == JsonValueKind.Array)
                foreach (var a in al.EnumerateArray())
                    if (a.ValueKind == JsonValueKind.String && a.GetString() is { Length: > 0 and <= 128 } s && aliases.Count < 50) aliases.Add(s);

            var affected = new List<AffectedEntry>();
            string? dbSeverity = DbSeverity(root);
            if (root.TryGetProperty("affected", out var aff) && aff.ValueKind == JsonValueKind.Array)
                foreach (var e in aff.EnumerateArray())
                {
                    if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty("package", out var pkg) || pkg.ValueKind != JsonValueKind.Object) continue;
                    var eco = Str(pkg, "ecosystem");
                    var name = Str(pkg, "name");
                    if (eco is null || name is null || !string.Equals(eco, ecosystem, StringComparison.OrdinalIgnoreCase)) continue;
                    dbSeverity ??= DbSeverity(e);

                    var ranges = new List<AffectedRange>();
                    if (e.TryGetProperty("ranges", out var rs) && rs.ValueKind == JsonValueKind.Array)
                        foreach (var r in rs.EnumerateArray())
                        {
                            var type = Str(r, "type");
                            if (type is null) continue;
                            var evs = new List<RangeEvent>();
                            if (r.TryGetProperty("events", out var es) && es.ValueKind == JsonValueKind.Array)
                                foreach (var ev in es.EnumerateArray())
                                    if (ev.ValueKind == JsonValueKind.Object)
                                        foreach (var p in ev.EnumerateObject())
                                            if (p.Value.ValueKind == JsonValueKind.String && p.Value.GetString() is { Length: > 0 } sv)
                                                evs.Add(new(p.Name, sv));
                            ranges.Add(new(type, evs));
                        }
                    var versions = new List<string>();
                    if (e.TryGetProperty("versions", out var vs) && vs.ValueKind == JsonValueKind.Array)
                        foreach (var v in vs.EnumerateArray())
                            if (v.ValueKind == JsonValueKind.String && v.GetString() is { Length: > 0 } sv) versions.Add(sv);
                    affected.Add(new(eco, name, ranges, versions));
                }
            if (affected.Count == 0) return null;

            // Severity: the worst of every source we can compute (CVSS v3, v2) and the database's own word.
            SeverityLevel? best = null;
            double? bestScore = null;
            if (root.TryGetProperty("severity", out var sv2) && sv2.ValueKind == JsonValueKind.Array)
                foreach (var s in sv2.EnumerateArray())
                {
                    var type = Str(s, "type");
                    if (type is not ("CVSS_V3" or "CVSS_V2")) continue; // CVSS_V4 is recognized but cannot be scored
                    if (Cvss.TryScore(Str(s, "score"), out var score))
                    {
                        var lvl = Cvss.Bucket(score);
                        if (best is null || lvl > best) best = lvl;
                        if (bestScore is null || score > bestScore) bestScore = score;
                    }
                }
            if (Cvss.FromWord(dbSeverity) is { } dbLvl && (best is null || dbLvl > best)) best = dbLvl;

            var summary = Str(root, "summary") ?? "";
            if (summary.Length > 500) summary = summary[..500];
            var modified = Str(root, "modified") ?? "";
            var rec = new AdvisoryRecord(id, aliases, summary, best ?? SeverityLevel.Medium, best is not null, bestScore, affected).WithMaliciousSeverity();
            return new(rec, withdrawn, modified);
        }
        catch (JsonException) { malformed = true; return null; }
    }

    private static string? DbSeverity(JsonElement e) =>
        e.TryGetProperty("database_specific", out var d) && d.ValueKind == JsonValueKind.Object ? Str(d, "severity") : null;

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    public static string SerializeAffected(IReadOnlyList<AffectedEntry> affected) => JsonSerializer.Serialize(affected);

    public static IReadOnlyList<AffectedEntry> DeserializeAffected(string json) =>
        JsonSerializer.Deserialize<List<AffectedEntry>>(json) ?? [];
}
