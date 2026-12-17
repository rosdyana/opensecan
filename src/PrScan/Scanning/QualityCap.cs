using PrScan.Data;

namespace PrScan.Scanning;

/// <summary>
/// F76: at most a few quality comment threads per PR, from all sources together. A finding that already has a thread keeps it and
/// uses up the cap, so a later scan never closes or re-creates a thread because of the cap. New threads go to the most serious
/// findings first (then file and line) and only into free slots; a slot frees up when a commented finding is fixed.
/// </summary>
public static class QualityCap
{
    private static bool IsCandidate(FindingRow r) => r.Category == Gate.QualityCategory && r.State == FindingState.Open && !r.Existing;

    /// <summary>Open quality findings that have no comment: waived ones are left out (nobody has to look at them).</summary>
    public static IEnumerable<FindingRow> WithoutComment(IEnumerable<FindingRow> rows) =>
        rows.Where(r => IsCandidate(r) && !r.Waived && r.ThreadId is null);

    /// <summary>Ids of the quality findings that get no new thread in this publish.</summary>
    public static HashSet<long> Suppressed(IReadOnlyList<FindingRow> rows, IReadOnlyList<Ado.AdoThread> threads, int cap)
    {
        var known = threads.Where(t => t.Prop(ThreadSync.KindProp) == "finding").Select(t => t.Prop(ThreadSync.FingerprintProp)).ToHashSet();
        // A thread that exists but was never saved (crash) is adopted by fingerprint, so it counts as commented.
        bool HasThread(FindingRow r) => r.ThreadId is not null || known.Contains(r.Fingerprint);
        var used = rows.Count(r => IsCandidate(r) && HasThread(r));
        var free = Math.Max(0, cap - used);
        return rows.Where(r => IsCandidate(r) && !r.Waived && !HasThread(r))
            .OrderByDescending(r => Severities.Rank(r.Severity)).ThenBy(r => r.File, StringComparer.Ordinal).ThenBy(r => r.Line).ThenBy(r => r.Id)
            .Skip(free).Select(r => r.Id).ToHashSet();
    }
}
