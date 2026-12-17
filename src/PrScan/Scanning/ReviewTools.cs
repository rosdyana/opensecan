using System.Text.Json;
using PrScan.Ai;
using PrScan.Git;

namespace PrScan.Scanning;

/// <summary>The four tools of the review loop. The three research tools only read the scanned commit.</summary>
public static class ReviewTools
{
    public const string SubmitName = "submit_review";

    public const string SubmitChecksName = "submit_checks";

    public const string SubmitVerificationName = "submit_verification";

    private static readonly LlmTool[] Research =
    [
        new("read_file", "Read a file of the scanned commit with line numbers (at most 400 lines per call).",
            """{"type":"object","properties":{"path":{"type":"string","description":"Repository-relative path"},"start_line":{"type":"integer"},"end_line":{"type":"integer"}},"required":["path"]}"""),
        new("search", "Search the scanned commit with an extended regular expression (git grep -E). At most 100 matches.",
            """{"type":"object","properties":{"pattern":{"type":"string"},"path_glob":{"type":"string","description":"Optional glob such as src/**/*.cs"}},"required":["pattern"]}"""),
        new("list_dir", "List one folder of the scanned commit. Use an empty path for the repository root.",
            """{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}"""),
    ];

    public static readonly IReadOnlyList<LlmTool> Definitions =
        [.. Research, new(SubmitName, "Submit the final review. Call this exactly once, when you are done.", SubmitSchema, Strict: true)];

    public static readonly IReadOnlyList<LlmTool> CheckDefinitions =
        [.. Research, new(SubmitChecksName, "Submit your verdict for every earlier finding. Call this exactly once, when you are done.", CheckSchema, Strict: true)];

    public static readonly IReadOnlyList<LlmTool> VerifyDefinitions =
        [.. Research, new(SubmitVerificationName, "Submit your verdict for every finding. Call this exactly once, when you are done.", VerifySchema, Strict: true)];

    private const string VerifySchema = """
    {"type":"object","additionalProperties":false,"required":["results"],
     "properties":{"results":{"type":"array","description":"Exactly one entry per finding id you were given","items":{"type":"object","additionalProperties":false,
       "required":["id","verdict","reason","evidence_file","evidence_line"],
       "properties":{"id":{"type":"integer"},
         "verdict":{"type":"string","enum":["confirmed","rejected"],"description":"confirmed: you could not disprove it or you are unsure; rejected: you found concrete evidence that the problem cannot happen"},
         "reason":{"type":"string","description":"One or two sentences that say why, at most 500 characters"},
         "evidence_file":{"type":["string","null"],"description":"For rejected: repository-relative path of the code that shows the problem cannot happen. Otherwise null"},
         "evidence_line":{"type":["integer","null"],"description":"For rejected: the line in that file. Otherwise null"}}}}}}
    """;

    private const string SubmitSchema = """
    {"type":"object","additionalProperties":false,"required":["what_changed","risky_areas","findings"],
     "properties":{
       "what_changed":{"type":"array","description":"Two to five short bullets about what this part of the change does, at most 300 characters each. Each names the changed file it is mostly about.",
         "items":{"type":"object","additionalProperties":false,"required":["file","text"],
           "properties":{"file":{"type":"string","description":"Repository-relative path of a changed file in this part"},"text":{"type":"string"}}}},
       "risky_areas":{"type":"array","description":"Zero to five places where a mistake would be costly or hard to notice: the file and why, at most 300 characters. Empty when nothing stands out.",
         "items":{"type":"object","additionalProperties":false,"required":["file","why"],
           "properties":{"file":{"type":"string","description":"Repository-relative path of a changed file in this part"},"why":{"type":"string"}}}},
       "findings":{"type":"array","items":{"type":"object","additionalProperties":false,
         "required":["severity","category","file","line","title","explanation","suggestion","known_id","duplicate_of_file","duplicate_of_line"],
         "properties":{
           "severity":{"type":"string","enum":["critical","high","medium","low"]},
           "category":{"type":"string","enum":["bug","security","performance","maintainability","quality"]},
           "file":{"type":"string","description":"Repository-relative path of a changed file"},
           "line":{"type":"integer","description":"Line number on the new side of the diff"},
           "title":{"type":"string","description":"At most 120 characters"},
           "explanation":{"type":"string","description":"What is wrong and why, at most 4000 characters"},
           "suggestion":{"type":["string","null"],"description":"A concrete fix, or null"},
           "known_id":{"type":["integer","null"],"description":"The id of the listed earlier finding when this is the same problem, otherwise null"},
           "duplicate_of_file":{"type":["string","null"],"description":"Quality findings about duplicated code only: repository-relative path of the existing helper. Otherwise null"},
           "duplicate_of_line":{"type":["integer","null"],"description":"Quality findings about duplicated code only: the line of the existing helper. Otherwise null"}}}}}}
    """;

    private const string CheckSchema = """
    {"type":"object","additionalProperties":false,"required":["results"],
     "properties":{"results":{"type":"array","description":"Exactly one entry per earlier finding id you were given","items":{"type":"object","additionalProperties":false,
       "required":["id","verdict","reason"],
       "properties":{"id":{"type":"integer"},
         "verdict":{"type":"string","enum":["fixed","present","unsure"],"description":"fixed: the problem is gone; present: it is still there; unsure: you cannot tell"},
         "reason":{"type":"string","description":"One or two sentences that say why, at most 500 characters"}}}}}}
    """;

    public static bool IsResearch(string name) => name is "read_file" or "search" or "list_dir";

    public static async Task<ToolOutput> RunResearchAsync(LlmToolCall call, ICodeReader reader, CancellationToken ct)
    {
        if (call.Error is not null) return new(call.Error, true);
        var a = call.Input;
        if (a.ValueKind != JsonValueKind.Object) return new("arguments must be a JSON object", true);
        try
        {
            switch (call.Name)
            {
                case "read_file":
                    return await reader.ReadFileAsync(Str(a, "path"), Int(a, "start_line"), Int(a, "end_line"), ct);
                case "search":
                    return await reader.SearchAsync(Str(a, "pattern"), Str(a, "path_glob"), ct);
                case "list_dir":
                    return await reader.ListDirAsync(Str(a, "path") ?? "", ct);
                default:
                    return new($"unknown tool {call.Name}", true);
            }
        }
        catch (ArgumentException e) { return new(e.Message, true); }
        catch (GitException) { return new("the tool failed; try something else", true); }
    }

    private static string? Str(JsonElement o, string name)
    {
        if (!o.TryGetProperty(name, out var v) || v.ValueKind == JsonValueKind.Null) return null;
        return v.ValueKind == JsonValueKind.String ? v.GetString() : throw new ArgumentException($"{name} must be a string");
    }

    private static int? Int(JsonElement o, string name)
    {
        if (!o.TryGetProperty(name, out var v) || v.ValueKind == JsonValueKind.Null) return null;
        return v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var i) ? i : throw new ArgumentException($"{name} must be an integer");
    }
}
