using PrScan.Ado;
using PrScan.Data;

namespace PrScan.Scanning;

/// <summary>Our own identity in Azure DevOps. Only threads whose first comment is by this identity are ever touched.</summary>
public sealed class BotIdentity(IAdoClient ado)
{
    private string? _id;

    public async Task<string> GetAsync(CancellationToken ct) =>
        _id ??= (await ado.GetSelfAsync(ct)).Id ?? throw new AdoException("Azure DevOps did not return the account id");

    public static bool IsOurs(AdoThread t, string ourId) =>
        t.IsDeleted != true && t.Comments is { Count: > 0 } c && c[0].Author?.Id == ourId;
}

/// <summary>Reads what people did to our threads and brings the stored findings in line.</summary>
public sealed class ThreadSync(FindingStore findings)
{
    public const string FingerprintProp = "PrScan.Fingerprint", KindProp = "PrScan.Kind";

    public static bool IsWaiverStatus(string? s) => s is "wontFix" or "byDesign";

    /// <summary>
    /// Returns the rows after the sync; changed rows are saved. This only reads what people did. Reopening a thread that a
    /// person resolved is the publisher's job, after a scan has verified that the problem is still there.
    /// </summary>
    public async Task<List<FindingRow>> SyncAsync(string repoId, int prId, IReadOnlyList<FindingRow> rows,
        IReadOnlyList<AdoThread> ourThreads, CancellationToken ct)
    {
        var byId = ourThreads.ToDictionary(t => (long)t.Id);
        List<FindingRow> result = [];
        foreach (var row in rows)
        {
            var r = row;
            if (r.ThreadId is null) { result.Add(r); continue; }
            if (!byId.TryGetValue(r.ThreadId.Value, out var t))
            {
                // The thread is gone; unlink it so a new one can be made if the finding is still open.
                r = r with { ThreadId = null, CommentId = null, ThreadStatus = null, RenderedHash = null };
            }
            else
            {
                var status = t.Status ?? "active";
                if (IsWaiverStatus(status))
                    r = r with { Waived = true, WaivedBy = r.Waived ? r.WaivedBy : WaivedBy(t), ThreadStatus = status };
                else if (status is "closed" or "fixed") r = r with { Waived = false, WaivedBy = null, ThreadStatus = status };
                else r = r with { Waived = false, WaivedBy = null, ThreadStatus = status };
            }
            if (r != row) await findings.UpdateThreadStateAsync(r, ct);
            result.Add(r);
        }
        return result;
    }

    /// <summary>Best effort: the author of the latest system comment that mentions the status, else "unknown".</summary>
    internal static string WaivedBy(AdoThread t)
    {
        var sys = (t.Comments ?? []).Where(c => c.CommentType == "system" && c.Author?.DisplayName is { Length: > 0 }).ToList();
        var hit = sys.LastOrDefault(c => c.Content is not null &&
            (c.Content.Contains("won't fix", StringComparison.OrdinalIgnoreCase) || c.Content.Contains("by design", StringComparison.OrdinalIgnoreCase)
             || c.Content.Contains("wontfix", StringComparison.OrdinalIgnoreCase) || c.Content.Contains("bydesign", StringComparison.OrdinalIgnoreCase)))
            ?? sys.LastOrDefault();
        return hit?.Author?.DisplayName ?? "unknown";
    }
}
