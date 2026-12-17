using Microsoft.Extensions.Options;
using PrScan.Ai;
using PrScan.Data;
using PrScan.Git;
using PrScan.Options;
using PrScan.Scanners;

namespace PrScan.Scanning;

public sealed record CheckRequest(
    string RepoId, string SourceCommit, IReadOnlyList<FindingRow> Findings, IReadOnlyList<string> ChangedSinceFiles,
    ILlmProvider Provider, ScanBudget Budget);

/// <summary>
/// Asks the model, separately from the review, whether earlier findings are still present. The answer is only advice
/// for the reconciler: a missing, unsure or failed answer leaves the finding open.
/// </summary>
public sealed class EarlierChecker(GitService git, IOptions<PrScanOptions> options, ILogger<EarlierChecker> log)
{
    private const int MaxPerGroup = 6, ContextLines = 6, MaxChangeChars = 6000;
    private const double GroupContextShare = 0.3;

    private PrScanOptions O => options.Value;

    public async Task<Dictionary<long, CheckVerdict>> CheckAsync(CheckRequest req, CancellationToken ct)
    {
        if (req.Findings.Count == 0) return [];
        var reader = git.OpenReader(req.RepoId, req.SourceCommit);
        List<(FindingRow Row, CheckItem Item)> items = [];
        foreach (var f in req.Findings) items.Add((f, await BuildItemAsync(req, f, ct)));

        var limit = (int)(req.Provider.Limits.ContextTokens * GroupContextShare);
        List<List<CheckItem>> groups = [];
        List<CheckItem> current = [];
        var used = Batcher.Estimate(Prompts.CheckSystem()) + 1000;
        foreach (var (_, item) in items)
        {
            var size = Batcher.Estimate(Prompts.CheckUser("x", 1, 1, [item], []));
            if (current.Count > 0 && (current.Count >= MaxPerGroup || used + size > limit)) { groups.Add(current); current = []; used = Batcher.Estimate(Prompts.CheckSystem()) + 1000; }
            current.Add(item);
            used += size;
        }
        if (current.Count > 0) groups.Add(current);

        var tasks = groups.Select((g, i) => RunGroupAsync(req, reader, g, i + 1, groups.Count, ct)).ToArray();
        await Task.WhenAll(tasks);
        Dictionary<long, CheckVerdict> all = [];
        foreach (var t in tasks) foreach (var (id, v) in t.Result) all[id] = v;
        return all;
    }

    private async Task<Dictionary<long, CheckVerdict>> RunGroupAsync(CheckRequest req, ICodeReader reader, List<CheckItem> group, int index, int count, CancellationToken ct)
    {
        try
        {
            var asked = group.Select(i => i.Id).ToHashSet();
            var user = Prompts.CheckUser(Prompts.NewDelimiterId(), index, count, group, req.ChangedSinceFiles);
            var session = req.Provider.Start(Prompts.CheckSystem(), ReviewTools.CheckDefinitions);
            var verdicts = await ToolLoop.RunAsync(new LoopSpec<Dictionary<long, CheckVerdict>>(session, user, ReviewTools.SubmitChecksName,
                json => CheckValidator.Validate(json, asked), reader, req.Budget, req.Provider.Limits), ct);
            return verdicts.ToDictionary(v => v.Key, v => v.Value with { Reason = SecretRedactor.Redact(v.Value.Reason) });
        }
        catch (Exception e) when (e is ScanFailedException or LlmException or GitException)
        {
            // A failed check never changes a finding.
            log.LogWarning("check {Index}/{Count} of earlier findings failed: {Message}", index, count, e.Message);
            return [];
        }
    }

    private async Task<CheckItem> BuildItemAsync(CheckRequest req, FindingRow f, CancellationToken ct)
    {
        var old = "(not available)";
        if (f.LastSeenCommit.Length > 0)
        {
            var o = await git.OpenReader(req.RepoId, f.LastSeenCommit).ReadFileAsync(f.File, Math.Max(1, f.Line - ContextLines), f.Line + ContextLines, ct);
            if (!o.IsError) old = o.Text;
        }

        var change = "(not available: the commit where the finding was last seen is gone)";
        if (f.LastSeenCommit.Length > 0 && await git.FileDiffBetweenAsync(req.RepoId, f.LastSeenCommit, req.SourceCommit, f.File, MaxChangeChars, ct) is { } d)
            change = d.Trim().Length == 0 ? "(this file did not change)" : d;

        var hint = "";
        var now = await git.ReadTextAsync(req.RepoId, req.SourceCommit, f.File, ct);
        if (now is null) hint = "Hint: the file does not exist, or is not text, at the current commit.";
        else if (f.LineText.Length > 0)
        {
            // The stored line text has its secrets replaced, so the current lines are compared the same way.
            var redacted = f.LineText.Contains("[REDACTED:", StringComparison.Ordinal);
            var still = now.ReplaceLineEndings("\n").Split('\n').Any(l => Anchoring.NormalizeLine(redacted ? SecretRedactor.RedactLine(l, int.MaxValue) : l) == f.LineText);
            hint = still
                ? "Hint: the reported line still exists in the file. That alone does not mean the problem is still there."
                : "Hint: the reported line no longer exists as written. That is only a hint: the problem may have moved, been rewritten, or been fixed elsewhere.";
        }
        return new CheckItem(f.Id, f.File, f.Line, f.Severity, f.Title, f.Body, f.LineText, hint, old, change);
    }
}
