using System.Text.Json;

namespace PrScan.Ai;

public enum LlmStop { End, ToolUse, MaxTokens, Refusal, Other }

public sealed record LlmLimits(int ContextTokens, int MaxOutputTokens);

/// <summary>JSON schema is kept as raw JSON text so both providers can embed it unchanged.</summary>
public sealed record LlmTool(string Name, string Description, string InputSchemaJson, bool Strict = false);

/// <summary><see cref="Error"/> is set when the model produced arguments that are not a JSON object.</summary>
public sealed record LlmToolCall(string Id, string Name, JsonElement Input, string? Error = null);

public sealed record LlmToolResult(string ToolCallId, string Content, bool IsError);

public sealed record LlmTurn(string Text, IReadOnlyList<LlmToolCall> ToolCalls, LlmStop Stop, long InputTokens, long OutputTokens);

public interface ILlmSession
{
    Task<LlmTurn> SendAsync(string user, CancellationToken ct);
    Task<LlmTurn> SendAsync(IReadOnlyList<LlmToolResult> results, CancellationToken ct);
}

public interface ILlmProvider
{
    string Name { get; }
    string Model { get; }
    LlmLimits Limits { get; }
    ILlmSession Start(string system, IReadOnlyList<LlmTool> tools);
    Task CheckAsync(CancellationToken ct);
}

/// <summary>Short, secret-free message that is safe to store and show.</summary>
public sealed class LlmException(string message) : Exception(message);
