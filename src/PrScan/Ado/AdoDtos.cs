using System.Text.Json.Serialization;

namespace PrScan.Ado;

public sealed record AdoProject(string? Id, string? Name);

public sealed record AdoRepoRef(
    string Id, string Name, AdoProject? Project, string? RemoteUrl, bool? IsFork);

public sealed record AdoIdentity(string? Id, string? DisplayName, string? UniqueName);

public sealed record AdoCommitRef(string? CommitId);

public sealed record AdoForkSource(AdoRepoRef? Repository);

public sealed record AdoPullRequest(
    int PullRequestId, string Status, bool? IsDraft, string Title, string? Description,
    string SourceRefName, string TargetRefName, AdoCommitRef? LastMergeSourceCommit, AdoCommitRef? LastMergeTargetCommit,
    AdoRepoRef Repository, AdoForkSource? ForkSource, AdoIdentity? CreatedBy)
{
    public string SourceCommit => LastMergeSourceCommit?.CommitId ?? "";
}

public sealed record AdoIteration(int Id);

public sealed record AdoChangeItem(string? Path);

public sealed record AdoChange(int? ChangeTrackingId, int? ChangeId, string? ChangeType, AdoChangeItem? Item);

public sealed record AdoComment(int Id, string? Content, AdoIdentity? Author, string? CommentType, bool? IsDeleted, DateTimeOffset? PublishedDate = null);

public sealed record AdoFilePos(int Line, int Offset);

public sealed record AdoThreadContext(string? FilePath, AdoFilePos? RightFileStart, AdoFilePos? RightFileEnd);

public sealed record AdoIterationContext(int FirstComparingIteration, int SecondComparingIteration);

public sealed record AdoPrThreadContext(int? ChangeTrackingId, AdoIterationContext? IterationContext);

public sealed record AdoThread(
    int Id, string? Status, List<AdoComment>? Comments, AdoThreadContext? ThreadContext,
    AdoPrThreadContext? PullRequestThreadContext, Dictionary<string, AdoPropertyValue>? Properties, bool? IsDeleted)
{
    /// <summary>Thread properties come back as {"$type":..., "$value":...} objects.</summary>
    public string? Prop(string name) =>
        Properties is not null && Properties.TryGetValue(name, out var v) ? v.AsString() : null;
}

public sealed record AdoPropertyValue([property: JsonPropertyName("$value")] System.Text.Json.JsonElement Value)
{
    public string? AsString() => Value.ValueKind switch
    {
        System.Text.Json.JsonValueKind.String => Value.GetString(),
        System.Text.Json.JsonValueKind.Undefined or System.Text.Json.JsonValueKind.Null => null,
        _ => Value.GetRawText(),
    };
}

public sealed record AdoConnectionData(AdoIdentity? AuthenticatedUser);

/// <summary>Inline position for a new thread: one line on the right (new) side.</summary>
public sealed record NewThreadPosition(string FilePath, int Line, int ChangeTrackingId, int Iteration);

public sealed record AdoList<T>(List<T>? Value);

public sealed class AdoException(string message, int? statusCode = null, bool transient = false) : Exception(message)
{
    public int? StatusCode { get; } = statusCode;
    public bool Transient { get; } = transient;
}
