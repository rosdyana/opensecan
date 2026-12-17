using System.Text.Json;

namespace PrScan.Scanning;

/// <summary>Strict check of submit_checks input: one answer per finding id that was asked about, nothing else.</summary>
public static class CheckValidator
{
    public const int MaxReason = 500;

    public static (Dictionary<long, CheckVerdict>? Ok, List<string> Errors) Validate(JsonElement input, IReadOnlySet<long> asked)
    {
        List<string> errors = [];
        Dictionary<long, CheckVerdict> answers = [];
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
                SubmissionValidator.CheckKeys(r, ["id", "verdict", "reason"], at, errors);
                var verdict = SubmissionValidator.Enum(r, "verdict", Verdicts.All, at, errors);
                var reason = SubmissionValidator.Text(r, "reason", MaxReason, at, errors, required: true);
                if (!r.TryGetProperty("id", out var id) || id.ValueKind != JsonValueKind.Number || !id.TryGetInt64(out var idv))
                    errors.Add($"{at}.id must be an integer");
                else if (!asked.Contains(idv)) errors.Add($"{at}.id {idv} is not one of the finding ids you were asked about");
                else if (answers.ContainsKey(idv)) errors.Add($"{at}.id {idv} is answered twice");
                else if (verdict is not null && reason is not null) answers[idv] = new CheckVerdict(verdict, reason.Trim());
            }
        }
        // A missing answer is not an error: that finding simply stays open.
        return errors.Count == 0 ? (answers, errors) : (null, errors);
    }
}
