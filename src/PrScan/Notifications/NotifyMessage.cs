using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PrScan.Scanning;

namespace PrScan.Notifications;

/// <summary>What a notification says. No finding text: a finding may quote code.</summary>
public sealed record NotifyMessage(string Event, string Repo, int PrId, string PrTitle, string Result, IReadOnlyDictionary<string, int> Counts,
    string ReportUrl, string PrUrl, bool Trial)
{
    public const int MaxTitle = 200;

    public static string Clean(string? s, int max)
    {
        var t = new string([.. (s ?? "").Select(c => char.IsControl(c) ? ' ' : c)]).Trim();
        return t.Length > max ? t[..max] + "..." : t;
    }

    public string Subject => PrId == 0 ? $"[PrScan] Test message: {Repo}" : $"[PrScan] {Result}: {Repo} PR #{PrId}";

    public string CountsText => Counts.Count == 0 ? "no open findings" : string.Join(", ", Severities.All.OrderByDescending(Severities.Rank).Where(Counts.ContainsKey).Select(s => $"{Counts[s]} {s}"));

    public string PlainBody()
    {
        var sb = new StringBuilder();
        sb.Append("Repository: ").Append(Repo).Append('\n');
        sb.Append("Pull request: #").Append(PrId).Append(' ').Append(Clean(PrTitle, MaxTitle)).Append('\n');
        sb.Append("Result: ").Append(Result).Append('\n');
        sb.Append("Open findings: ").Append(CountsText).Append('\n');
        if (Trial) sb.Append("Trial mode: the pull request status was not failed.\n");
        sb.Append("Report: ").Append(ReportUrl).Append('\n');
        if (PrUrl.Length > 0) sb.Append("Pull request link: ").Append(PrUrl).Append('\n');
        sb.Append("\nThis message has no finding text. Open the report to read the findings.\n");
        return sb.ToString();
    }

    /// <summary>The Teams Workflows payload: a message with one Adaptive Card attachment (Microsoft Learn, "Create incoming webhooks with Workflows").</summary>
    public string TeamsJson()
    {
        // TextBlock renders Markdown: the PR title is untrusted, so links, raw HTML and mentions are neutralized first.
        var title = MarkdownSanitizer.Neutralize(Clean(PrTitle, MaxTitle));
        JsonArray facts =
        [
            Fact("Repository", MarkdownSanitizer.Neutralize(Repo)),
            Fact("Pull request", $"#{PrId} {title}"),
            Fact("Open findings", CountsText),
        ];
        if (Trial) facts.Add(Fact("Trial mode", "the pull request status was not failed"));
        JsonArray actions = [new JsonObject { ["type"] = "Action.OpenUrl", ["title"] = "Open the report", ["url"] = ReportUrl }];
        if (PrUrl.Length > 0) actions.Add(new JsonObject { ["type"] = "Action.OpenUrl", ["title"] = "Open the pull request", ["url"] = PrUrl });
        var card = new JsonObject
        {
            ["type"] = "message",
            ["attachments"] = new JsonArray
            {
                new JsonObject
                {
                    ["contentType"] = "application/vnd.microsoft.card.adaptive",
                    ["contentUrl"] = null,
                    ["content"] = new JsonObject
                    {
                        ["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json",
                        ["type"] = "AdaptiveCard",
                        ["version"] = "1.2",
                        ["body"] = new JsonArray
                        {
                            new JsonObject { ["type"] = "TextBlock", ["text"] = "PrScan: " + Result, ["weight"] = "Bolder", ["size"] = "Medium", ["wrap"] = true },
                            new JsonObject { ["type"] = "FactSet", ["facts"] = facts },
                        },
                        ["actions"] = actions,
                    },
                },
            },
        };
        return card.ToJsonString(new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.Default });
    }

    private static JsonObject Fact(string title, string value) => new() { ["title"] = title, ["value"] = value };
}
