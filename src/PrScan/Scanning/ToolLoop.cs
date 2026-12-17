using System.Text.Json;
using PrScan.Ai;
using PrScan.Git;
using PrScan.Options;

namespace PrScan.Scanning;

/// <summary>Token and tool-call counters shared by every part of one scan; all updates are atomic.</summary>
public sealed class ScanBudget(ScanOptions limits)
{
    private long _in, _out;
    private int _calls;

    public long InputTokens => Interlocked.Read(ref _in);
    public long OutputTokens => Interlocked.Read(ref _out);
    public int ToolCalls => Volatile.Read(ref _calls);

    public void AddTokens(long input, long output)
    {
        Interlocked.Add(ref _in, input);
        Interlocked.Add(ref _out, output);
    }

    public bool TokenLimitReached => InputTokens + OutputTokens > limits.MaxTotalTokens;

    /// <summary>Takes one of the scan's tool calls; false when none are left.</summary>
    public bool TryTakeToolCall()
    {
        while (true)
        {
            var c = Volatile.Read(ref _calls);
            if (c >= limits.MaxToolCalls) return false;
            if (Interlocked.CompareExchange(ref _calls, c + 1, c) == c) return true;
        }
    }
}

public sealed record LoopSpec<T>(
    ILlmSession Session, string FirstUser, string SubmitName, Func<JsonElement, (T? Ok, List<string> Errors)> Validate,
    ICodeReader Reader, ScanBudget Budget, LlmLimits Limits) where T : class;

/// <summary>
/// One model conversation: the model may call the read-only tools, and ends by calling the submit tool with input that
/// passes validation. Used for both the review parts and the checks of earlier findings.
/// </summary>
public static class ToolLoop
{
    private const int MaxReminders = 2, MaxInvalid = 2, MaxParallelTools = 4;
    private const double SoftContextShare = 0.8;

    public static async Task<T> RunAsync<T>(LoopSpec<T> spec, CancellationToken ct) where T : class
    {
        var (session, budget, limits) = (spec.Session, spec.Budget, spec.Limits);
        long lastContext = 0;
        var reminders = 0;
        var invalid = 0;
        var turn = await session.SendAsync(spec.FirstUser, ct);
        while (true)
        {
            budget.AddTokens(turn.InputTokens, turn.OutputTokens);
            lastContext = turn.InputTokens;
            if (budget.TokenLimitReached) throw new ScanFailedException("token limit for this scan reached");

            switch (turn.Stop)
            {
                case LlmStop.Refusal: throw new ScanFailedException("the model refused to review this change");
                case LlmStop.MaxTokens: throw new ScanFailedException("the model's answer was cut off (output limit)");
                case LlmStop.Other: throw new ScanFailedException("the model stopped for an unexpected reason");
            }

            if (turn.ToolCalls.Count == 0)
            {
                if (++reminders > MaxReminders) throw new ScanFailedException("the model did not submit a review");
                turn = await session.SendAsync($"You must finish by calling {spec.SubmitName}. Call it now.", ct);
                continue;
            }

            var slots = new Task<LlmToolResult>[turn.ToolCalls.Count];
            var ranTool = false;
            var hitLimit = false;
            using var gate = new SemaphoreSlim(MaxParallelTools);
            for (var k = 0; k < turn.ToolCalls.Count; k++)
            {
                var call = turn.ToolCalls[k];
                if (call.Name == spec.SubmitName)
                {
                    if (call.Error is null)
                    {
                        var (ok, errors) = spec.Validate(call.Input);
                        if (ok is not null) return ok;
                        if (++invalid > MaxInvalid) throw new ScanFailedException("the model submitted an invalid review");
                        slots[k] = Task.FromResult(new LlmToolResult(call.Id, "The submission was rejected. Fix these problems and call " + spec.SubmitName + " again:\n- " + string.Join("\n- ", errors.Take(20)), true));
                    }
                    else
                    {
                        if (++invalid > MaxInvalid) throw new ScanFailedException("the model submitted an invalid review");
                        slots[k] = Task.FromResult(new LlmToolResult(call.Id, call.Error, true));
                    }
                    continue;
                }

                // Unknown tool names cost budget like any other call, so a model that keeps calling them is stopped.
                if (lastContext >= limits.ContextTokens * SoftContextShare || !budget.TryTakeToolCall())
                {
                    hitLimit = true;
                    slots[k] = Task.FromResult(new LlmToolResult(call.Id, "limit reached, submit now", true));
                }
                else if (!ReviewTools.IsResearch(call.Name)) slots[k] = Task.FromResult(new LlmToolResult(call.Id, $"unknown tool {call.Name}", true));
                else
                {
                    ranTool = true;
                    slots[k] = RunLimitedAsync(call, gate, spec.Reader, ct);
                }
            }
            if (hitLimit && !ranTool && ++reminders > MaxReminders) throw new ScanFailedException("the model did not submit a review");
            var results = new List<LlmToolResult>(await Task.WhenAll(slots));
            turn = await session.SendAsync(results, ct);
        }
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
}
