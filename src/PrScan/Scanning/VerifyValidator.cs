using System.Text.Json;

namespace PrScan.Scanning;

/// <summary>Strict check of submit_verification input: one answer per finding id that was asked about, nothing else.</summary>
public static class VerifyValidator
{
    public const int MaxReason = 500;

    public static (Dictionary<int, VerifyVerdict>? Ok, List<string> Errors) Validate(JsonElement input, IReadOnlySet<int> asked)
    {
        List<string> errors = [];
        Dictionary<int, VerifyVerdict> answers = [];
        if (input.ValueKind != JsonValueKind.Object) return (null, ["input must be a JSON object"]);
        SubmissionValidator.CheckKeys(input, ["results"], "input", errors);
        if (!input.TryGetProperty("results", out var arr) || arr.ValueKind != JsonValueKind.Array) errors.Add("results must be an array");
        else
        {
            var i = 0;
            foreach (var r in arr.EnumerateArray())
            {
                var at = $"results[{i++}]";
                if (r.ValueKind != JsonValueKind.Object) { errors.Add($"{at} must be an object"); continue; }
                SubmissionValidator.CheckKeys(r, ["id", "verdict", "reason", "evidence_file", "evidence_line"], at, errors);
                var verdict = SubmissionValidator.Enum(r, "verdict", VerifyVerdicts.All, at, errors);
                var reason = SubmissionValidator.Text(r, "reason", MaxReason, at, errors, required: true);
                var file = r.TryGetProperty("evidence_file", out var ef) && ef.ValueKind == JsonValueKind.Null ? null : SubmissionValidator.Text(r, "evidence_file", 1024, at, errors, required: false);
                int? line = null;
                if (r.TryGetProperty("evidence_line", out var el) && el.ValueKind != JsonValueKind.Null)
                {
                    if (el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out var lv) && lv >= 1) line = lv;
                    else errors.Add($"{at}.evidence_line must be a positive integer or null");
                }
                if (!r.TryGetProperty("id", out var id) || id.ValueKind != JsonValueKind.Number || !id.TryGetInt32(out var idv))
                    errors.Add($"{at}.id must be an integer");
                else if (!asked.Contains(idv)) errors.Add($"{at}.id {idv} is not one of the finding ids you were asked about");
                else if (answers.ContainsKey(idv)) errors.Add($"{at}.id {idv} is answered twice");
                else if (verdict is not null && reason is not null) answers[idv] = new VerifyVerdict(verdict, reason.Trim(), file?.Trim().TrimStart('/'), line);
            }
        }
        // A missing answer is not an error: that finding simply stays confirmed.
        return errors.Count == 0 ? (answers, errors) : (null, errors);
    }
}
