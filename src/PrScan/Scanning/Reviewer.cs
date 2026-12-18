using System.Runtime.ExceptionServices;
using Microsoft.Extensions.Options;
using PrScan.Ai;
using PrScan.Git;
using PrScan.Options;
using PrScan.Scanners;

namespace PrScan.Scanning;

public sealed record ReviewInput(
    string Title, string? Description, IReadOnlyList<DiffFile> Diff, IReadOnlyList<EarlierFinding> Earlier,
    ILlmProvider Provider, ICodeReader Reader, ScanBudget Budget, IReadOnlyList<Skipped>? PreSkipped = null, IReadOnlyList<BuiltInNote>? BuiltIn = null, string? Guidance = null);

public sealed class Reviewer(IOptions<PrScanOptions> options, ILogger<Reviewer> log)
{
    private const double BatchContextShare = 0.4;
    private const int EarlierReserveTokens = 5000;

    /// <summary>
    /// Reviews the diff in parts that run in parallel. The provider's own request limit (shared by all scans) decides how many
    /// requests are really in flight. Results are merged in file order, so timing never changes the outcome.
    /// </summary>
    public async Task<ReviewResult> ReviewAsync(ReviewInput input, CancellationToken ct)
    {
        var scan = options.Value.Scan;
        var (kept, skipped) = SkipRules.Apply(input.Diff, scan.EffectiveSkipGlobs);
        skipped.InsertRange(0, input.PreSkipped ?? []);

        var total = kept.Sum(Batcher.Estimate);
        if (total > scan.MaxDiffTokens) throw new ScanFailedException("PR too large");
        if (kept.Count == 0) return new ReviewResult([], [], [], skipped);

        var limits = input.Provider.Limits;
        var fixedCost = Batcher.Estimate(Prompts.System()) + 1500
            + Batcher.Estimate(input.Title) + Batcher.Estimate(input.Guidance ?? "") + Math.Min(Batcher.Estimate(input.Description ?? ""), Prompts.MaxDescriptionChars / 3);
        var budget = (int)(limits.ContextTokens * BatchContextShare) - fixedCost - EarlierReserveTokens;
        if (budget < 1000) throw new ScanFailedException("the model's context is too small for this tool");
        var parts = Batcher.Pack(kept, budget);

        using var cancelSiblings = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var tasks = parts.Select((p, i) => RunPartAsync(input, p, i + 1, parts.Count, limits, cancelSiblings)).ToArray();
        try { await Task.WhenAll(tasks); }
        catch (Exception) { /* inspected below, in part order */ }

        // The first real failure in part order wins; siblings that were cancelled because of it are not the cause.
        var failure = tasks.Where(t => t.IsFaulted).Select(t => t.Exception!.InnerException!).FirstOrDefault(e => e is not OperationCanceledException);
        if (failure is not null) ExceptionDispatchInfo.Capture(failure).Throw();
        ct.ThrowIfCancellationRequested();

        var results = tasks.Select(t => t.Result).ToList();
        // Parts are in file order; PrSummary merges and caps the entries, so no extra model call is needed.
        return new ReviewResult([.. results.SelectMany(r => r.Changes)], [.. results.SelectMany(r => r.Risks)],
            MergeNearIdentical(results.SelectMany(r => r.Findings)), skipped);
    }

    private async Task<Submission> RunPartAsync(ReviewInput input, Batch part, int index, int count, LlmLimits limits, CancellationTokenSource cancelSiblings)
    {
        try
        {
            var ct = cancelSiblings.Token;
            var id = Prompts.NewDelimiterId();
            var paths = part.Files.Select(f => f.Path).Distinct(StringComparer.Ordinal).ToList();
            var earlier = input.Earlier.Where(e => paths.Contains(e.File)).ToList();
            var user = Prompts.User(id, input.Title, input.Description, index, count, part.Files.Select(DiffParser.Render), earlier,
                input.BuiltIn?.Where(b => paths.Contains(b.File)).ToList(), input.Guidance);
            // Exactly the findings the prompt lists (it shows at most 50 of each kind) may be named in known_id.
            var known = earlier.Where(e => !e.Waived).Take(Prompts.MaxListed).Concat(earlier.Where(e => e.Waived).Take(Prompts.MaxListed))
                .ToDictionary(e => e.Id, e => e.File);
            var session = input.Provider.Start(Prompts.System(), ReviewTools.Definitions);
            var result = await ToolLoop.RunAsync(new LoopSpec<Submission>(session, user, ReviewTools.SubmitName, json => SubmissionValidator.Validate(json, known, paths),
                input.Reader, input.Budget, limits), ct);
            log.LogDebug("review part {Index}/{Count} done", index, count);
            return Redacted(await AiQualityGuard.ApplyAsync(result, part.Files, input.Reader, ct));
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // One failed part fails the scan: stop the others instead of paying for results nobody will use.
            await cancelSiblings.CancelAsync();
            throw;
        }
    }

    /// <summary>What the model wrote is redacted before it is stored or posted: it may repeat something it saw in a tool result.</summary>
    private static Submission Redacted(Submission s) => new(
        [.. s.Changes.Select(e => e with { Text = SecretRedactor.Redact(e.Text) })], [.. s.Risks.Select(e => e with { Text = SecretRedactor.Redact(e.Text) })],
        [.. s.Findings.Select(f => f with { Title = SecretRedactor.Redact(f.Title), Explanation = SecretRedactor.Redact(f.Explanation), Suggestion = f.Suggestion is null ? null : SecretRedactor.Redact(f.Suggestion) })]);

    /// <summary>
    /// Two findings with the same file, line, category and title are one problem: the whole finding with the worse severity is kept.
    /// A different problem on the same line is never dropped.
    /// </summary>
    private static List<RawFinding> MergeNearIdentical(IEnumerable<RawFinding> all)
    {
        List<RawFinding> result = [];
        Dictionary<(string, int, string, string), int> at = [];
        foreach (var f in all)
        {
            var key = (f.File, f.Line, f.Category, Anchoring.NormalizeLine(f.Title).ToLowerInvariant());
            if (!at.TryGetValue(key, out var i)) { at[key] = result.Count; result.Add(f); continue; }
            if (Severities.Rank(f.Severity) > Severities.Rank(result[i].Severity)) result[i] = f;
        }
        return result;
    }
}
