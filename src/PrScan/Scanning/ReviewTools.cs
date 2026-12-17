using System.Text.Json;
using PrScan.Ai;
using PrScan.Git;

namespace PrScan.Scanning;

/// <summary>The four tools of the review loop. The three research tools only read the scanned commit.</summary>
public static class ReviewTools
{
    public const string SubmitName = "submit_review";

    public static readonly IReadOnlyList<LlmTool> Definitions =
    [
        new("read_file", "Read a file of the scanned commit with line numbers (at most 400 lines per call).",
            """{"type":"object","properties":{"path":{"type":"string","description":"Repository-relative path"},"start_line":{"type":"integer"},"end_line":{"type":"integer"}},"required":["path"]}"""),
        new("search", "Search the scanned commit with an extended regular expression (git grep -E). At most 100 matches.",
            """{"type":"object","properties":{"pattern":{"type":"string"},"path_glob":{"type":"string","description":"Optional glob such as src/**/*.cs"}},"required":["pattern"]}"""),
        new("list_dir", "List one folder of the scanned commit. Use an empty path for the repository root.",
            """{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}"""),
        new(SubmitName, "Submit the final review. Call this exactly once, when you are done.", SubmitSchema, Strict: true),
    ];

    private const string SubmitSchema = """
    {"type":"object","additionalProperties":false,"required":["summary","findings","previous"],
     "properties":{
       "summary":{"type":"string","description":"Two to five sentences about this part of the change."},
       "findings":{"type":"array","items":{"type":"object","additionalProperties":false,
         "required":["severity","category","file","line","title","explanation","suggestion"],
         "properties":{
           "severity":{"type":"string","enum":["critical","high","medium","low"]},
           "category":{"type":"string","enum":["bug","security","performance","maintainability"]},
           "file":{"type":"string","description":"Repository-relative path of a changed file"},
           "line":{"type":"integer","description":"Line number on the new side of the diff"},
           "title":{"type":"string","description":"At most 120 characters"},
           "explanation":{"type":"string","description":"What is wrong and why, at most 4000 characters"},
           "suggestion":{"type":["string","null"],"description":"A concrete fix, or null"}}}},
       "previous":{"type":"array","description":"One entry per earlier finding id you were given","items":{"type":"object","additionalProperties":false,
         "required":["id","state"],"properties":{"id":{"type":"integer"},"state":{"type":"string","enum":["present","fixed"]}}}}}}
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
