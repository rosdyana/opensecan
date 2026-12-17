using Microsoft.Extensions.Options;
using PrScan.Ai;
using PrScan.Git;
using PrScan.Options;

namespace PrScan.Scanning;

public sealed record ReviewInput(
    string Title, string? Description, IReadOnlyList<DiffFile> Diff, IReadOnlyList<EarlierFinding> Earlier,
    ILlmProvider Provider, ICodeReader Reader, IReadOnlyList<Skipped>? PreSkipped = null);

/// <summary>Turns a parsed diff into findings: skip rules, size checks, batching, and one tool-using session per batch.</summary>
public sealed class Reviewer(IOptions<PrScanOptions> options, ILogger<Reviewer> log)
{
    private const int MaxReminders = 2, MaxInvalid = 2;
    private const double BatchContextShare = 0.4, SoftContextShare = 0.8;
    private const int EarlierReserveTokens = 5000, MaxParallelTools = 4;

    public async Task<ReviewResult> ReviewAsync(ReviewInput input, CancellationToken ct)
    {
        var scan = options.Value.Scan;
        var (kept, skipped) = SkipRules.Apply(input.Diff, scan.EffectiveSkipGlobs);
        skipped.InsertRange(0, input.PreSkipped ?? []);

        var total = kept.Sum(Batcher.Estimate);
        if (total > scan.MaxDiffTokens) throw new ScanFailedException("PR too large");
        if (kept.Count == 0)
            return new ReviewResult("No reviewable changes: every changed file was skipped.", [], [], Map(skipped), 0, 0, 0);

        var limits = input.Provider.Limits;
        var fixedCost = Batcher.Estimate(Prompts.System()) + 1500
            + Batcher.Estimate(input.Title) + Math.Min(Batcher.Estimate(input.Description ?? ""), Prompts.MaxDescriptionChars / 3);
        var budget = (int)(limits.ContextTokens * BatchContextShare) - fixedCost - EarlierReserveTokens;
        if (budget < 1000) throw new ScanFailedException("the model's context is too small for this tool");
        var batches = Batcher.Pack(kept, budget);

        // Earlier findings whose file is in no batch go to the first batch, so the model can still judge them.
        var batchPaths = batches.SelectMany(b => b.Files).Select(f => f.Path).ToHashSet();
        var orphans = input.Earlier.Where(e => !batchPaths.Contains(e.File)).ToList();

        long inTok = 0, outTok = 0;
        var toolCalls = 0;
        List<RawFinding> findings = [];
        List<PreviousClaim> claims = [];
        List<string> summaries = [];

        for (var i = 0; i < batches.Count; i++)
        {
            var sub = await RunBatchAsync(input, batches[i], i + 1, batches.Count, i == 0 ? orphans : [], scan, limits,
                () => (inTok, toolCalls), (inT, outT, tc) => { inTok += inT; outTok += outT; toolCalls += tc; }, ct);
            findings.AddRange(sub.Findings);
            claims.AddRange(sub.Claims);
            summaries.Add(sub.Summary);
        }

        var summary = string.Join("\n\n", summaries.Where(s => s.Length > 0));
        if (summary.Length > SubmissionValidator.MaxSummary) summary = summary[..SubmissionValidator.MaxSummary];
        return new ReviewResult(summary, findings, claims, Map(skipped), inTok, outTok, toolCalls);
    }

    private static async Task<LlmToolResult> RunLimitedAsync(LlmToolCall call, SemaphoreSlim gate, ICodeReader reader, CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            var o = await ReviewTools.RunResearchAsync(call, reader, ct);
            return new LlmToolResult(call.Id, o.Text, o.IsError);
        }
        finally { gate.Release(); }
    }

    private static List<Skipped> Map(List<Skipped> s) => s;

    private async Task<Submission> RunBatchAsync(
        ReviewInput input, Batch batch, int index, int count, List<EarlierFinding> orphans, ScanOptions scan, LlmLimits limits,
        Func<(long In, int Calls)> totals, Action<long, long, int> add, CancellationToken ct)
    {
        var id = Prompts.NewDelimiterId();
        var paths = batch.Files.Select(f => f.Path).ToHashSet();
        var earlier = input.Earlier.Where(e => paths.Contains(e.File)).Concat(orphans).ToList();
        var known = earlier.Where(e => !e.Waived).Select(e => e.Id).ToHashSet();

        var session = input.Provider.Start(Prompts.System(), ReviewTools.Definitions);
        var user = Prompts.User(id, input.Title, input.Description, index, count, batch.Files.Select(DiffParser.Render), earlier);

        long lastContext = 0, runningTotal = 0;
        long batchIn = 0, batchOut = 0;
        var calls = 0;
        var reminders = 0;
        var invalid = 0;
        // Token and call usage is added to the scan totals even when the batch fails.
        try
        {
            var turn = await session.SendAsync(user, ct);
            while (true)
            {
                batchIn += turn.InputTokens;
                batchOut += turn.OutputTokens;
                lastContext = turn.InputTokens;
                runningTotal = totals().In + batchIn + batchOut;
                if (runningTotal > scan.MaxTotalTokens) throw new ScanFailedException("token limit for this scan reached");

                switch (turn.Stop)
                {
                    case LlmStop.Refusal: throw new ScanFailedException("the model refused to review this change");
                    case LlmStop.MaxTokens: throw new ScanFailedException("the model's answer was cut off (output limit)");
                    case LlmStop.Other: throw new ScanFailedException("the model stopped for an unexpected reason");
                }

                if (turn.ToolCalls.Count == 0)
                {
                    if (++reminders > MaxReminders) throw new ScanFailedException("the model did not submit a review");
                    turn = await session.SendAsync("You must finish by calling submit_review. Call it now with your findings (empty arrays if none).", ct);
                    continue;
                }

                // Slots keep the answers in call order while the read-only tools run side by side (at most 4).
                var slots = new Task<LlmToolResult>[turn.ToolCalls.Count];
                var ranTool = false;
                var hitLimit = false;
                using var gate = new SemaphoreSlim(MaxParallelTools);
                for (var k = 0; k < turn.ToolCalls.Count; k++)
                {
                    var call = turn.ToolCalls[k];
                    if (call.Name == ReviewTools.SubmitName)
                    {
                        if (call.Error is null)
                        {
                            var (ok, errors) = SubmissionValidator.Validate(call.Input, known);
                            if (ok is not null) return ok;
                            if (++invalid > MaxInvalid) throw new ScanFailedException("the model submitted an invalid review");
                            slots[k] = Task.FromResult(new LlmToolResult(call.Id, "The review was rejected. Fix these problems and call submit_review again:\n- " + string.Join("\n- ", errors.Take(20)), true));
                        }
                        else
                        {
                            if (++invalid > MaxInvalid) throw new ScanFailedException("the model submitted an invalid review");
                            slots[k] = Task.FromResult(new LlmToolResult(call.Id, call.Error, true));
                        }
                        continue;
                    }

                    var overLimit = totals().Calls + calls >= scan.MaxToolCalls
                        || lastContext >= limits.ContextTokens * SoftContextShare;
                    if (!ReviewTools.IsResearch(call.Name)) slots[k] = Task.FromResult(new LlmToolResult(call.Id, $"unknown tool {call.Name}", true));
                    else if (overLimit) { hitLimit = true; slots[k] = Task.FromResult(new LlmToolResult(call.Id, "limit reached, submit now", true)); }
                    else
                    {
                        calls++;
                        ranTool = true;
                        slots[k] = RunLimitedAsync(call, gate, input.Reader, ct);
                    }
                }
                // A model that keeps calling tools after the limit is treated like one that never submits.
                if (hitLimit && !ranTool && ++reminders > MaxReminders) throw new ScanFailedException("the model did not submit a review");
                var results = new List<LlmToolResult>(await Task.WhenAll(slots));
                turn = await session.SendAsync(results, ct);
            }
        }
        finally
        {
            add(batchIn, batchOut, calls);
            log.LogDebug("batch {Index}/{Count} used {In} input and {Out} output tokens and {Calls} tool calls", index, count, batchIn, batchOut, calls);
        }
    }
}
