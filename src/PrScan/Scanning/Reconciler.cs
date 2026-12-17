using PrScan.Data;

namespace PrScan.Scanning;

/// <summary>What the PR's file list looks like now, as far as matching earlier findings needs to know.</summary>
/// <param name="ChangedPaths">Every path the PR changes, reviewed or not. A path that is not in it has left the PR.</param>
/// <param name="SkippedPaths">Changed paths that are never reviewed (lock files, generated code, ...).</param>
public sealed record DiffView(IReadOnlySet<string> ChangedPaths, IReadOnlySet<string> SkippedPaths);

/// <summary>Matches the findings of a new scan with those of earlier scans of the same PR.</summary>
public static class Reconciler
{
    /// <summary>
    /// <c>currentCommit</c> is stored as last_seen_commit when a finding is seen again. <c>verdicts</c> are the answers of the separate
    /// check; only checked findings have one, the rest stay as they are. <c>changedSince</c> are the earlier findings whose PR changed
    /// since they were last seen: only for those can "fixed" be accepted.
    /// </summary>
    public static List<FindingRow> Reconcile(
        long scanId, string repoId, int prId, string currentCommit,
        IReadOnlyList<FindingRow> earlier, IReadOnlyList<AnchoredFinding> found,
        IReadOnlyDictionary<long, CheckVerdict> verdicts, IReadOnlySet<long> changedSince, DiffView diff)
    {
        List<FindingRow> output = [];
        HashSet<long> used = [];
        // Fingerprints are unique among all rows of the PR, fixed ones included: the publisher adopts threads by fingerprint.
        var taken = earlier.Select(e => e.Fingerprint).ToHashSet();
        var openById = earlier.Where(e => e.State == FindingState.Open).ToDictionary(e => e.Id);

        foreach (var n in found)
        {
            // An open row is matched only through known_id: a finding on the same line is usually a different problem, and a
            // waiver must never be inherited by one. First finding per id updates the row, later ones are new rows.
            // A waived row absorbs only a finding that is no worse than what was waived: otherwise a PR could name a waived id to
            // hide a new, worse problem in the same file.
            if (n.Raw.KnownId is { } kid && !used.Contains(kid) && openById.TryGetValue(kid, out var known) && known.File == n.Raw.File
                && !(known.Waived && Severities.Rank(n.Raw.Severity) > Severities.Rank(known.Severity)))
            {
                used.Add(kid);
                output.Add(Update(known, n, scanId, currentCommit));
                continue;
            }

            // A fixed row comes back only by exact fingerprint and only if nobody waived it.
            var fixedRow = earlier.FirstOrDefault(e => e.State == FindingState.Fixed && !e.Waived && !used.Contains(e.Id) && e.Fingerprint == n.Fingerprint);
            if (fixedRow is not null)
            {
                used.Add(fixedRow.Id);
                output.Add(Reopen(Apply(fixedRow, n, scanId, currentCommit) with { FixedCommit = null },
                    "The review found the problem again: " + OneLine(n.Raw.Explanation, 300), currentCommit, returned: true));
                continue;
            }

            var fingerprint = n.Fingerprint;
            for (var k = 2; !taken.Add(fingerprint); k++) fingerprint = Anchoring.Fingerprint(n.Raw.File, n.Raw.Category, n.Basis + "\0#" + k);
            output.Add(New(scanId, repoId, prId, currentCommit, n, fingerprint));
        }

        foreach (var e in earlier.Where(e => e.State == FindingState.Open && !used.Contains(e.Id)))
        {
            var verdict = verdicts.GetValueOrDefault(e.Id);
            var changed = changedSince.Contains(e.Id);
            var row = e with { LastScanId = scanId };

            if (!diff.ChangedPaths.Contains(e.File))
            {
                // Anchored findings lived in the diff: with the file gone from the PR, so is the problem. An unanchored one was
                // never in the diff and needs the check to say fixed.
                if (e.Anchored) { output.Add(Fix(row, "the file is no longer part of this pull request", currentCommit)); continue; }
            }
            else if (diff.SkippedPaths.Contains(e.File)) { output.Add(row); continue; } // not reviewable, so not judged

            output.Add(verdict switch
            {
                { Verdict: Verdicts.Fixed } when changed => Fix(row, verdict.Reason, currentCommit),
                { Verdict: Verdicts.Present } => Reopen(row with { LastSeenCommit = currentCommit }, verdict.Reason, currentCommit, returned: false),
                _ => row, // unsure, no answer, a failed check, or "fixed" without any change in the PR: stays open as it was
            });
        }
        return output;
    }

    private static FindingRow Fix(FindingRow row, string reason, string commit) =>
        row with { State = FindingState.Fixed, FixedCommit = commit, Reason = reason, ReopenCommit = null };

    /// <summary>
    /// A resolved thread whose problem is verified present is reopened. When a person resolved it, that happens once; when the finding
    /// had been fixed (by us) and came back, it is a separate case that does not use up the person's one reopen.
    /// </summary>
    internal static FindingRow Reopen(FindingRow row, string reason, string commit, bool returned)
    {
        if (row.Waived || row.ThreadStatus is not ("closed" or "fixed")) return row;
        if (returned) return row with { ReopenCommit = commit, ReopenKind = "returned", Reason = reason };
        return row.Reactivated ? row : row with { Reactivated = true, ReopenCommit = commit, ReopenKind = "resolved", Reason = reason };
    }

    private static FindingRow Apply(FindingRow row, AnchoredFinding n, long scanId, string commit)
    {
        var r = n.Raw;
        return row with
        {
            Severity = r.Severity, Category = r.Category, File = r.File, Line = r.Line, LineText = n.LineText,
            Title = r.Title, Body = r.Explanation, Suggestion = r.Suggestion, Anchored = n.Anchored,
            State = FindingState.Open, LastScanId = scanId, LastSeenCommit = commit,
        };
    }

    private static FindingRow Update(FindingRow known, AnchoredFinding n, long scanId, string commit)
    {
        var reason = "The review found the problem again: " + OneLine(n.Raw.Explanation, 300);
        // The fingerprint stays: it ties the row to its thread. A waived row keeps its own text, severity and category, so a waiver
        // cannot be reused for other words; only where the problem is now moves.
        if (known.Waived)
            return known with { Line = n.Raw.Line, LineText = n.LineText, Anchored = n.Anchored, LastScanId = scanId, LastSeenCommit = commit };
        // Naming a known id never lowers its severity: that would let a PR talk an open critical finding down below the gate.
        var kept = Apply(known, n, scanId, commit);
        if (Severities.Rank(known.Severity) > Severities.Rank(kept.Severity)) kept = kept with { Severity = known.Severity };
        return Reopen(kept, reason, commit, returned: false);
    }

    private static string OneLine(string s, int max) { s = s.ReplaceLineEndings(" "); return s.Length <= max ? s : s[..max] + "..."; }

    private static FindingRow New(long scanId, string repoId, int prId, string commit, AnchoredFinding n, string fingerprint) => new(
        0, repoId, prId, fingerprint, n.Raw.Severity, n.Raw.Category, n.Raw.File, n.Raw.Line, n.LineText, n.Raw.Title,
        n.Raw.Explanation, n.Raw.Suggestion, n.Anchored, FindingState.Open, scanId, scanId, null, null, null, false, null, false, null, commit);
}
