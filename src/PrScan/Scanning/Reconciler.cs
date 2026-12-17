using PrScan.Data;

namespace PrScan.Scanning;

/// <summary>What the diff of the current scan looks like, as far as matching earlier findings needs to know.</summary>
/// <param name="Kept">Parsed diff of the reviewed files.</param>
/// <param name="ChangedPaths">Every changed path that still exists (reviewed or skipped).</param>
/// <param name="SkippedPaths">Changed paths that were not reviewed.</param>
public sealed record DiffView(IReadOnlyList<DiffFile> Kept, IReadOnlySet<string> ChangedPaths, IReadOnlySet<string> SkippedPaths);

/// <summary>Matches the findings of a new scan with those of earlier scans of the same PR.</summary>
public static class Reconciler
{
    /// <summary>
    /// <c>currentCommit</c> is stored as last_seen_commit when a finding is seen again. <c>fileChangedSinceLastSeen</c> is true
    /// when the file differs between that stored commit and the current one; null (unknown, e.g. after a force push) never
    /// counts as changed.
    /// </summary>
    public static async Task<List<FindingRow>> ReconcileAsync(
        long scanId, string repoId, int prId, string currentCommit,
        IReadOnlyList<FindingRow> earlier, IReadOnlyList<AnchoredFinding> found, IReadOnlyList<PreviousClaim> claims,
        DiffView diff, Func<FindingRow, Task<bool?>> fileChangedSinceLastSeen)
    {
        List<FindingRow> output = [];
        HashSet<long> used = [];

        foreach (var n in found)
        {
            var match = Find(earlier, used, n, FindingState.Open) ?? Find(earlier, used, n, FindingState.Fixed);
            if (match is null)
            {
                output.Add(New(scanId, repoId, prId, currentCommit, n));
                continue;
            }
            used.Add(match.Id);
            var r = n.Raw;
            output.Add(match with
            {
                Severity = r.Severity, Category = r.Category, File = r.File, Line = r.Line, LineText = n.LineText,
                Title = r.Title, Body = r.Explanation, Suggestion = r.Suggestion, Anchored = n.Anchored,
                Fingerprint = n.Fingerprint, State = FindingState.Open, LastScanId = scanId, LastSeenCommit = currentCommit,
                // A finding that comes back after we resolved it gets one reactivation again.
                Reactivated = match.State == FindingState.Fixed ? false : match.Reactivated,
            });
        }

        var kept = diff.Kept.Where(f => !f.Binary && !f.Deleted).GroupBy(f => f.Path, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First());
        // "present" beats every automatic "fixed"; when batches disagree about one id, "present" wins.
        var presentIds = claims.Where(c => c.State == "present").Select(c => c.Id).ToHashSet();
        var fixedIds = claims.Where(c => c.State == "fixed").Select(c => c.Id).Where(id => !presentIds.Contains(id)).ToHashSet();

        foreach (var e in earlier.Where(e => e.State == FindingState.Open && !used.Contains(e.Id)))
        {
            if (presentIds.Contains(e.Id))
            {
                output.Add(e with { LastScanId = scanId, LastSeenCommit = currentCommit });
                continue;
            }

            var fixedNow = false;
            if (diff.ChangedPaths.Contains(e.File))
            {
                // Skipped files cannot be judged: the finding stays open.
                if (!diff.SkippedPaths.Contains(e.File) && kept.TryGetValue(e.File, out var file))
                {
                    if (e.Anchored && e.LineText.Length > 0 && !HasLine(file, e.LineText)) fixedNow = true;
                    // The model alone is not enough: the file must really have changed since the finding was last seen.
                    else if (fixedIds.Contains(e.Id) && await fileChangedSinceLastSeen(e) == true) fixedNow = true;
                }
            }
            else if (e.Anchored) fixedNow = true; // its file left the diff
            else if (fixedIds.Contains(e.Id) && e.LastSeenCommit != currentCommit) fixedNow = true; // unanchored: the model says fixed and the PR moved on

            // Not mentioned and not fixed: stays open and still counts in the gate. last_seen_commit is left as it was.
            output.Add(e with { State = fixedNow ? FindingState.Fixed : FindingState.Open, LastScanId = scanId });
        }
        return output;
    }

    private static FindingRow? Find(IReadOnlyList<FindingRow> earlier, HashSet<long> used, AnchoredFinding n, string state) =>
        earlier.FirstOrDefault(e => e.State == state && !used.Contains(e.Id) && e.Fingerprint == n.Fingerprint)
        ?? earlier.FirstOrDefault(e => e.State == state && !used.Contains(e.Id) && n.LineText.Length > 0
            && e.File == n.Raw.File && e.LineText == n.LineText);

    private static bool HasLine(DiffFile file, string normalizedLine) =>
        file.Hunks.Any(h => h.Lines.Any(l => l.NewLine is not null && Anchoring.NormalizeLine(l.Text) == normalizedLine));

    private static FindingRow New(long scanId, string repoId, int prId, string commit, AnchoredFinding n) => new(
        0, repoId, prId, n.Fingerprint, n.Raw.Severity, n.Raw.Category, n.Raw.File, n.Raw.Line, n.LineText, n.Raw.Title,
        n.Raw.Explanation, n.Raw.Suggestion, n.Anchored, FindingState.Open, scanId, scanId, null, null, null, false, null, false, null, commit);
}
