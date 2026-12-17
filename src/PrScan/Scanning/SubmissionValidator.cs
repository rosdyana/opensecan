using System.Text.Json;
using System.Text.RegularExpressions;

namespace PrScan.Scanning;

/// <summary>One line of the PR summary: a change or a risky area, tied to a file of the pull request.</summary>
public sealed record SummaryEntry(string File, string Text);

public sealed record Submission(IReadOnlyList<SummaryEntry> Changes, IReadOnlyList<SummaryEntry> Risks, List<RawFinding> Findings);

/// <summary>Strict check of submit_review input. Errors are returned to the model, which may correct them twice.</summary>
public static partial class SubmissionValidator
{
    public const int MaxTitle = 120, MaxBody = 4000, MaxFindings = 200, MaxSummaryText = 300, MaxChangesPerPart = 5, MaxRisksPerPart = 5;

    /// <summary>Quality findings are never worse than medium: they are advice, and a wrong one must not block a PR.</summary>
    public const string MaxQualitySeverity = "medium";

    // Who wrote the code is not the reviewer's business, and the claim is a guess.
    [GeneratedRegex(@"\b(?:ai|llm|chatgpt|gpt|copilot)[- ]?(?:generated|written|authored)|(?:generated|written|authored) (?:by|with) (?:an? )?(?:ai|llm|chatgpt|gpt|copilot)", RegexOptions.IgnoreCase)]
    private static partial Regex AuthorGuess();

    // known: earlier findings listed in this part (id to file). partFiles: a risky area outside them is dropped; a change that names
    // another file is attributed to the first one.
    public static (Submission? Ok, List<string> Errors) Validate(JsonElement input, IReadOnlyDictionary<long, string> known, IReadOnlyList<string>? partFiles = null)
    {
        List<string> errors = [];
        if (input.ValueKind != JsonValueKind.Object) return (null, ["input must be a JSON object"]);
        CheckKeys(input, ["what_changed", "risky_areas", "findings"], "input", errors);

        var changes = SummaryList(input, "what_changed", "text", MaxChangesPerPart, partFiles, dropUnknownFile: false, errors);
        var risks = SummaryList(input, "risky_areas", "why", MaxRisksPerPart, partFiles, dropUnknownFile: true, errors);

        List<RawFinding> findings = [];
        if (!input.TryGetProperty("findings", out var fa) || fa.ValueKind != JsonValueKind.Array) errors.Add("findings must be an array");
        else if (fa.GetArrayLength() > MaxFindings) errors.Add($"at most {MaxFindings} findings are accepted");
        else
        {
            var i = 0;
            foreach (var f in fa.EnumerateArray())
            {
                var at = $"findings[{i++}]";
                var before = errors.Count;
                if (f.ValueKind != JsonValueKind.Object) { errors.Add($"{at} must be an object"); continue; }
                CheckKeys(f, ["severity", "category", "file", "line", "title", "explanation", "suggestion", "known_id", "duplicate_of"], at, errors);
                var sev = Enum(f, "severity", Severities.All, at, errors);
                var cat = Enum(f, "category", Severities.Categories, at, errors);
                var file = Text(f, "file", 1024, at, errors, required: true);
                var title = Text(f, "title", MaxTitle, at, errors, required: true);
                var body = Text(f, "explanation", MaxBody, at, errors, required: true);
                var sug = f.TryGetProperty("suggestion", out var sg) && sg.ValueKind == JsonValueKind.Null ? null : Text(f, "suggestion", MaxBody, at, errors, required: false);
                long? knownId = null;
                if (!f.TryGetProperty("known_id", out var kid) || (kid.ValueKind != JsonValueKind.Null && !(kid.ValueKind == JsonValueKind.Number && kid.TryGetInt64(out _))))
                    errors.Add($"{at}.known_id must be an integer or null");
                else if (kid.ValueKind == JsonValueKind.Number)
                {
                    knownId = kid.GetInt64();
                    // It must name a finding that was listed in this part, and the finding must be in that finding's file.
                    if (!known.TryGetValue(knownId.Value, out var knownFile)) errors.Add($"{at}.known_id {knownId} is not one of the listed earlier finding ids");
                    else if (file is not null && file.TrimStart('/') != knownFile) errors.Add($"{at}.known_id {knownId} belongs to {knownFile}, not to {file}");
                }
                var dup = DuplicateOf(f, at, errors);
                int line = 0;
                if (!f.TryGetProperty("line", out var l) || l.ValueKind != JsonValueKind.Number || !l.TryGetInt32(out line) || line < 1)
                    errors.Add($"{at}.line must be a positive integer");
                if (cat == "quality" && AuthorGuess().IsMatch(string.Join('\n', title, body, sug)))
                    errors.Add($"{at} speculates about who or what wrote the code; describe the code only");
                if (errors.Count == before)
                {
                    // The validator lowers, it does not reject: the finding may still be right.
                    if (cat == "quality" && Severities.Rank(sev!) > Severities.Rank(MaxQualitySeverity)) sev = MaxQualitySeverity;
                    findings.Add(new RawFinding(sev!, cat!, file!.TrimStart('/'), line, title!.Trim(), body!.Trim(), string.IsNullOrWhiteSpace(sug) ? null : sug.Trim(), knownId, dup));
                }
            }
        }

        return errors.Count == 0 ? (new Submission(changes, risks, findings), errors) : (null, errors);
    }

    /// <summary>
    /// Reads what_changed or risky_areas. Too many entries are cut, not rejected: a retry would only cost tokens. An entry whose file is
    /// not in the part is dropped (risky areas) or attributed to the part's first file (changes), so a wrong path never fails a scan.
    /// </summary>
    private static List<SummaryEntry> SummaryList(JsonElement input, string name, string textKey, int max, IReadOnlyList<string>? partFiles, bool dropUnknownFile, List<string> errors)
    {
        List<SummaryEntry> result = [];
        if (!input.TryGetProperty(name, out var arr) || arr.ValueKind != JsonValueKind.Array) { errors.Add($"{name} must be an array"); return result; }
        var i = 0;
        foreach (var e in arr.EnumerateArray())
        {
            var at = $"{name}[{i++}]";
            if (e.ValueKind != JsonValueKind.Object) { errors.Add($"{at} must be an object"); continue; }
            CheckKeys(e, ["file", textKey], at, errors);
            var file = Text(e, "file", 1024, at, errors, required: true)?.Trim().TrimStart('/');
            var text = Text(e, textKey, MaxSummaryText, at, errors, required: true)?.Trim();
            if (file is null || text is null || result.Count >= max) continue;
            if (partFiles is not null && !partFiles.Contains(file, StringComparer.Ordinal))
            {
                if (dropUnknownFile || partFiles.Count == 0) continue;
                file = partFiles[0];
            }
            result.Add(new SummaryEntry(file, text));
        }
        return result;
    }

    /// <summary>A missing duplicate_of counts as null. Whether the named place exists is checked later, against the commit.</summary>
    private static CodeRef? DuplicateOf(JsonElement f, string at, List<string> errors)
    {
        if (!f.TryGetProperty("duplicate_of", out var d) || d.ValueKind == JsonValueKind.Null) return null;
        if (d.ValueKind != JsonValueKind.Object) { errors.Add($"{at}.duplicate_of must be an object or null"); return null; }
        CheckKeys(d, ["file", "line"], at + ".duplicate_of", errors);
        var file = Text(d, "file", 1024, at + ".duplicate_of", errors, required: true);
        if (!d.TryGetProperty("line", out var l) || l.ValueKind != JsonValueKind.Number || !l.TryGetInt32(out var line) || line < 1)
        {
            errors.Add($"{at}.duplicate_of.line must be a positive integer");
            return null;
        }
        return file is null ? null : new CodeRef(file.TrimStart('/'), line);
    }

    internal static void CheckKeys(JsonElement o, string[] allowed, string at, List<string> errors)
    {
        foreach (var p in o.EnumerateObject())
            if (!allowed.Contains(p.Name)) errors.Add($"{at} has an unknown property '{p.Name}'");
    }

    internal static string? Enum(JsonElement o, string name, string[] allowed, string at, List<string> errors)
    {
        if (o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && allowed.Contains(v.GetString()))
            return v.GetString();
        errors.Add($"{at}.{name} must be one of: {string.Join(", ", allowed)}");
        return null;
    }

    internal static string? Text(JsonElement o, string name, int max, string at, List<string> errors, bool required)
    {
        if (!o.TryGetProperty(name, out var v) || v.ValueKind != JsonValueKind.String)
        {
            if (required || (o.TryGetProperty(name, out v) && v.ValueKind != JsonValueKind.Null)) errors.Add($"{at}.{name} must be a string");
            return null;
        }
        var t = v.GetString()!;
        if (required && string.IsNullOrWhiteSpace(t)) { errors.Add($"{at}.{name} must not be empty"); return null; }
        if (t.Length > max) { errors.Add($"{at}.{name} is longer than {max} characters"); return null; }
        return t;
    }
}
