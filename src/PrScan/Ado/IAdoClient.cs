namespace PrScan.Ado;

public interface IAdoClient
{
    /// <summary>Identity of the bot account; doubles as the connection check.</summary>
    Task<AdoIdentity> GetSelfAsync(CancellationToken ct);
    Task<List<AdoRepoRef>> ListRepositoriesAsync(CancellationToken ct);
    Task<AdoPullRequest?> GetPullRequestAsync(string repoId, int prId, CancellationToken ct);
    Task<List<AdoPullRequest>> ListActivePullRequestsAsync(string repoId, CancellationToken ct);
    Task<List<AdoIteration>> ListIterationsAsync(string repoId, int prId, CancellationToken ct);
    Task<List<AdoChange>> GetIterationChangesAsync(string repoId, int prId, int iterationId, CancellationToken ct);
    Task<List<AdoThread>> ListThreadsAsync(string repoId, int prId, CancellationToken ct);
    Task<AdoThread> CreateThreadAsync(string repoId, int prId, string content, NewThreadPosition? position,
        IReadOnlyDictionary<string, string> properties, string status, CancellationToken ct);
    Task AddCommentAsync(string repoId, int prId, int threadId, string content, CancellationToken ct);
    Task SetThreadStatusAsync(string repoId, int prId, int threadId, string status, CancellationToken ct);
    Task UpdateCommentAsync(string repoId, int prId, int threadId, int commentId, string content, CancellationToken ct);
    Task SetStatusAsync(string repoId, int prId, string state, string description, string targetUrl, int? iterationId, CancellationToken ct);
}
