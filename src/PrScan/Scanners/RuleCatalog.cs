using System.Text.Json;
using System.Text.RegularExpressions;
using PrScan.Scanning;

namespace PrScan.Scanners;

/// <summary>One rule of the rules engine, loaded from a JSON file that ships inside the assembly.</summary>
public sealed class Rule
{
    public required string Id { get; init; }
    public required string Title { get; init; }
    public required string Severity { get; init; }
    public required string Category { get; init; }
    /// <summary>"code" or "config": which scanner runs it.</summary>
    public required string Scanner { get; init; }
    public required IReadOnlyList<string> Languages { get; init; }
    public required IReadOnlyList<string> Globs { get; init; }
    public required Regex Pattern { get; init; }
    public Regex? Exclude { get; init; }
    public required string Message { get; init; }
    public required string Fix { get; init; }
    public bool StripComments { get; init; } = true;
    public required IReadOnlyList<string> Matches { get; init; }
    public required IReadOnlyList<string> NonMatches { get; init; }
    internal IReadOnlyList<Regex> GlobRegexes { get; init; } = [];

    public bool IsMatch(string text) => Pattern.IsMatch(text) && (Exclude is null || !Exclude.IsMatch(text));

    public bool AppliesTo(string path, string? language) =>
        Languages.Contains("*") || (language is not null && Languages.Contains(language)) || GlobRegexes.Any(g => g.IsMatch(path));
}

public sealed class RuleException(string message) : Exception(message);

/// <summary>
/// Loads and validates the rule files at startup. A rule that is incomplete, has a pattern that does not compile, or fails its own
/// examples stops the application from starting: a broken rule must never silently stop finding things.
/// </summary>
public sealed class RuleCatalog
{
    private static readonly string[] Allowed =
        ["id", "title", "severity", "category", "scanner", "languages", "globs", "pattern", "exclude", "message", "fix", "stripComments", "matches", "nonMatches"];
    private static readonly string[] Scanners = ["code", "config"];
    private static readonly Regex IdRx = Rx.Make("^[a-z0-9]+(?:-[a-z0-9]+)*$");

    public IReadOnlyList<Rule> Rules { get; }

    // The embedded rules never change while the process runs, and compiling their expressions is slow: do it once per process.
    private static readonly Lazy<IReadOnlyList<Rule>> Embedded = new(() => new RuleCatalog(EmbeddedFiles()).Rules, LazyThreadSafetyMode.ExecutionAndPublication);

    public RuleCatalog() => Rules = Embedded.Value;

    internal RuleCatalog(IEnumerable<(string Name, string Json)> files)
    {
        List<Rule> rules = [];
        List<string> problems = [];
        HashSet<string> ids = [];
        foreach (var (name, json) in files)
        {
            JsonDocument doc;
            try { doc = JsonDocument.Parse(json); }
            catch (JsonException) { throw new RuleException($"rule file {name} is not valid JSON"); }
            using (doc)
            {
                if (doc.RootElement.ValueKind != JsonValueKind.Array) throw new RuleException($"rule file {name} must contain an array of rules");
                foreach (var el in doc.RootElement.EnumerateArray())
                {
                    var rule = Parse(name, el);
                    if (!ids.Add(rule.Id)) throw new RuleException($"rule id {rule.Id} is used twice");
                    problems.AddRange(Check(rule));
                    rules.Add(rule);
                }
            }
        }
        if (problems.Count > 0) throw new RuleException(string.Join("; ", problems));
        Rules = rules;
    }

    private static IEnumerable<(string, string)> EmbeddedFiles()
    {
        var asm = typeof(RuleCatalog).Assembly;
        foreach (var n in asm.GetManifestResourceNames().Where(n => n.Contains(".Scanners.Rules.", StringComparison.Ordinal) && n.EndsWith(".json", StringComparison.Ordinal)).Order(StringComparer.Ordinal))
        {
            using var s = asm.GetManifestResourceStream(n)!;
            using var r = new StreamReader(s);
            yield return (n, r.ReadToEnd());
        }
    }

    private static Rule Parse(string file, JsonElement el)
    {
        if (el.ValueKind != JsonValueKind.Object) throw new RuleException($"{file}: every rule must be an object");
        var id = Str(el, "id", file, null) ?? "";
        foreach (var p in el.EnumerateObject())
            if (!Allowed.Contains(p.Name)) throw new RuleException($"rule {id}: unknown property '{p.Name}'");
        var pattern = Str(el, "pattern", file, id)!;
        var exclude = Str(el, "exclude", file, id, required: false);
        Regex Compile(string text, string what)
        {
            try { return Rx.Make(text); }
            catch (Exception e) when (e is ArgumentException or NotSupportedException) { throw new RuleException($"rule {id}: the {what} is not a valid NonBacktracking regular expression"); }
        }
        var globs = List(el, "globs", id, required: false);
        return new Rule
        {
            Id = id,
            Title = Str(el, "title", file, id)!,
            Severity = Str(el, "severity", file, id)!,
            Category = Str(el, "category", file, id)!,
            Scanner = Str(el, "scanner", file, id)!,
            Languages = List(el, "languages", id, required: false),
            Globs = globs,
            GlobRegexes = [.. globs.Select(FileKinds.Glob)],
            Pattern = Compile(pattern, "pattern"),
            Exclude = exclude is null ? null : Compile(exclude, "exclude pattern"),
            Message = Str(el, "message", file, id)!,
            Fix = Str(el, "fix", file, id)!,
            StripComments = !el.TryGetProperty("stripComments", out var sc) || sc.ValueKind != JsonValueKind.False,
            Matches = List(el, "matches", id, required: true),
            NonMatches = List(el, "nonMatches", id, required: true),
        };
    }

    private static string? Str(JsonElement el, string name, string file, string? id, bool required = true)
    {
        if (el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(v.GetString())) return v.GetString();
        if (required) throw new RuleException($"{(id is null ? file : "rule " + id)}: '{name}' is required");
        return null;
    }

    private static List<string> List(JsonElement el, string name, string id, bool required)
    {
        if (!el.TryGetProperty(name, out var v) || v.ValueKind != JsonValueKind.Array)
            return required ? throw new RuleException($"rule {id}: '{name}' must be an array") : [];
        var list = v.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? x.GetString()! : throw new RuleException($"rule {id}: '{name}' must hold strings")).ToList();
        if (required && list.Count == 0) throw new RuleException($"rule {id}: '{name}' needs at least one example");
        return list;
    }

    private static List<string> Check(Rule r)
    {
        List<string> p = [];
        if (!IdRx.IsMatch(r.Id)) p.Add($"rule {r.Id}: the id must be lowercase words joined by '-'");
        if (r.Title.Length > 120) p.Add($"rule {r.Id}: the title is longer than 120 characters");
        if (!Severities.All.Contains(r.Severity)) p.Add($"rule {r.Id}: unknown severity '{r.Severity}'");
        if (!Severities.Categories.Contains(r.Category)) p.Add($"rule {r.Id}: unknown category '{r.Category}'");
        if (!Scanners.Contains(r.Scanner)) p.Add($"rule {r.Id}: scanner must be code or config");
        if (r.Languages.Count == 0 && r.Globs.Count == 0) p.Add($"rule {r.Id}: needs languages or globs");
        foreach (var l in r.Languages)
            if (l != "*" && !FileKinds.Languages.Contains(l)) p.Add($"rule {r.Id}: unknown language '{l}'");
        foreach (var m in r.Matches)
            if (!r.IsMatch(m)) p.Add($"rule {r.Id}: the example '{Cut(m)}' should match and does not");
        foreach (var m in r.NonMatches)
            if (r.IsMatch(m)) p.Add($"rule {r.Id}: the example '{Cut(m)}' should not match and does");
        return p;
    }

    private static string Cut(string s) => s.Length <= 60 ? s : s[..60] + "...";

    /// <summary>The (rule, 1-based line) pairs for the lines of one file that <paramref name="isAdded"/> accepts. Comments never match rules that skip them.</summary>
    public IEnumerable<(Rule Rule, int Line)> Evaluate(string scanner, string path, string[] lines, Func<int, bool> isAdded, CancellationToken ct)
    {
        var language = FileKinds.Language(path);
        var applicable = Rules.Where(r => r.Scanner == scanner && r.AppliesTo(path, language)).ToList();
        if (applicable.Count == 0) yield break;
        var code = applicable.Any(r => r.StripComments) ? FileKinds.StripComments(lines, FileKinds.Style(language)) : lines;
        for (var i = 0; i < lines.Length; i++)
        {
            if ((i & 255) == 0) ct.ThrowIfCancellationRequested();
            if (lines[i].Length == 0 || !isAdded(i + 1)) continue;
            foreach (var r in applicable)
            {
                var text = r.StripComments ? code[i] : lines[i];
                if (text.AsSpan().Trim().Length == 0) continue;
                if (r.IsMatch(text)) yield return (r, i + 1);
            }
        }
    }
}
