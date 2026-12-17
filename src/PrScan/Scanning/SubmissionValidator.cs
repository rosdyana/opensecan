using System.Text.Json;

namespace PrScan.Scanning;

public sealed record Submission(string Summary, List<RawFinding> Findings, List<PreviousClaim> Claims);

/// <summary>Strict check of submit_review input. Errors are returned to the model, which may correct them twice.</summary>
public static class SubmissionValidator
{
    public const int MaxTitle = 120, MaxBody = 4000, MaxSummary = 8000, MaxFindings = 200;

    public static (Submission? Ok, List<string> Errors) Validate(JsonElement input, ISet<long> knownEarlierIds)
    {
        List<string> errors = [];
        if (input.ValueKind != JsonValueKind.Object) return (null, ["input must be a JSON object"]);
        CheckKeys(input, ["summary", "findings", "previous"], "input", errors);

        var summary = "";
        if (!input.TryGetProperty("summary", out var s) || s.ValueKind != JsonValueKind.String) errors.Add("summary must be a string");
        else
        {
            summary = s.GetString()!;
            if (summary.Length > MaxSummary) errors.Add($"summary is longer than {MaxSummary} characters");
        }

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
                CheckKeys(f, ["severity", "category", "file", "line", "title", "explanation", "suggestion"], at, errors);
                var sev = Enum(f, "severity", Severities.All, at, errors);
                var cat = Enum(f, "category", Severities.Categories, at, errors);
                var file = Text(f, "file", 1024, at, errors, required: true);
                var title = Text(f, "title", MaxTitle, at, errors, required: true);
                var body = Text(f, "explanation", MaxBody, at, errors, required: true);
                var sug = f.TryGetProperty("suggestion", out var sg) && sg.ValueKind == JsonValueKind.Null ? null : Text(f, "suggestion", MaxBody, at, errors, required: false);
                int line = 0;
                if (!f.TryGetProperty("line", out var l) || l.ValueKind != JsonValueKind.Number || !l.TryGetInt32(out line) || line < 1)
                    errors.Add($"{at}.line must be a positive integer");
                if (errors.Count == before)
                    findings.Add(new RawFinding(sev!, cat!, file!.TrimStart('/'), line, title!.Trim(), body!.Trim(), string.IsNullOrWhiteSpace(sug) ? null : sug.Trim()));
            }
        }

        List<PreviousClaim> claims = [];
        if (!input.TryGetProperty("previous", out var pa) || pa.ValueKind != JsonValueKind.Array) errors.Add("previous must be an array");
        else
        {
            var i = 0;
            foreach (var p in pa.EnumerateArray())
            {
                var at = $"previous[{i++}]";
                if (p.ValueKind != JsonValueKind.Object) { errors.Add($"{at} must be an object"); continue; }
                CheckKeys(p, ["id", "state"], at, errors);
                if (!p.TryGetProperty("id", out var id) || id.ValueKind != JsonValueKind.Number || !id.TryGetInt64(out var idv))
                    errors.Add($"{at}.id must be an integer");
                else if (!knownEarlierIds.Contains(idv)) errors.Add($"{at}.id {idv} is not one of the earlier finding ids you were given");
                else
                {
                    var st = Enum(p, "state", ["present", "fixed"], at, errors);
                    if (st is not null) claims.Add(new PreviousClaim(idv, st));
                }
            }
        }
        return errors.Count == 0 ? (new Submission(summary, findings, claims), errors) : (null, errors);
    }

    private static void CheckKeys(JsonElement o, string[] allowed, string at, List<string> errors)
    {
        foreach (var p in o.EnumerateObject())
            if (!allowed.Contains(p.Name)) errors.Add($"{at} has an unknown property '{p.Name}'");
    }

    private static string? Enum(JsonElement o, string name, string[] allowed, string at, List<string> errors)
    {
        if (o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && allowed.Contains(v.GetString()))
            return v.GetString();
        errors.Add($"{at}.{name} must be one of: {string.Join(", ", allowed)}");
        return null;
    }

    private static string? Text(JsonElement o, string name, int max, string at, List<string> errors, bool required)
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
