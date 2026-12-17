using PrScan.Data;
using PrScan.Scanners;

namespace PrScan.Scanning;

/// <summary>
/// Matches the built-in findings of a scan with the earlier built-in rows of the PR. The scanner's own result decides: there is no
/// model, no known_id and no check of earlier findings. An open row is matched only by its exact fingerprint (scanner, rule, file and
/// line, or the HMAC of a secret), so the waiver of one rule or one secret value never covers another. AI rows are never touched.
/// </summary>
public static class BuiltInReconciler
{
    public const string SwitchedOff = "this check was switched off for the repository";

    public static List<FindingRow> Reconcile(
        long scanId, string repoId, int prId, string commit, IReadOnlyList<FindingRow> earlier, BuiltInRun run, IReadOnlySet<string> prPaths)
    {
        List<FindingRow> output = [];
        HashSet<long> used = [];
        var mine = earlier.Where(e => e.IsBuiltIn).ToList();
        var taken = mine.Select(e => e.Fingerprint).ToHashSet();
        Dictionary<string, FindingRow> open = [];
        Dictionary<string, FindingRow> fixedRows = [];
        foreach (var e in mine)
        {
            if (e.State == FindingState.Open) open.TryAdd(e.Fingerprint, e);
            else if (!e.Waived) fixedRows.TryAdd(e.Fingerprint, e);
        }

        foreach (var b in run.Findings)
        {
            if (open.TryGetValue(b.Fingerprint, out var known) && used.Add(known.Id))
            {
                output.Add(Update(known, b, scanId, commit));
                continue;
            }
            // A fixed row comes back only by exact fingerprint and only if nobody waived it.
            if (fixedRows.TryGetValue(b.Fingerprint, out var gone) && used.Add(gone.Id))
            {
                output.Add(ReopenAfterFix(Apply(gone, b, scanId, commit) with { FixedCommit = null }, commit));
                continue;
            }
            var fingerprint = b.Fingerprint;
            var basis = (b.Finding.Existing ? "existing:" : "") + b.Finding.Basis;
            for (var k = 2; !taken.Add(fingerprint); k++)
                fingerprint = BuiltInIdentity.Fingerprint(b.Source, b.Finding.RuleId, b.Finding.File, basis + "\0new#" + k);
            output.Add(New(scanId, repoId, prId, commit, b, fingerprint));
        }

        foreach (var e in mine.Where(e => e.State == FindingState.Open && !used.Contains(e.Id)))
        {
            var row = e with { LastScanId = scanId };
            if (!run.EnabledIds.Contains(e.Source)) output.Add(Fix(row, SwitchedOff, commit));
            // Not scanned (over a limit): nothing can be said, so the finding stays open as it was.
            else if (run.Unscanned.TryGetValue(e.Source, out var skipped) && skipped.Contains(e.File)) output.Add(row);
            else if (run.KeepOpen.TryGetValue(e.Source, out var keep) && keep(e.File)) output.Add(row);
            else output.Add(Fix(row, prPaths.Contains(e.File) ? "the scanner no longer reports it in this commit" : "the file is no longer part of this pull request", commit));
        }
        return output;
    }

    private static FindingRow Fix(FindingRow row, string reason, string commit) =>
        row with { State = FindingState.Fixed, FixedCommit = commit, Reason = reason, ReopenCommit = null };

    private static FindingRow ReopenAfterFix(FindingRow row, string commit) =>
        Reconciler.Reopen(row, "The scanner found the problem again.", commit, returned: true);

    private static FindingRow Apply(FindingRow row, BuiltInFinding b, long scanId, string commit)
    {
        var f = b.Finding;
        return row with
        {
            Severity = f.Severity, Category = f.Category, File = f.File, Line = f.Line, LineText = f.LineText, Title = f.Title, Body = f.Body,
            Suggestion = f.Suggestion, Anchored = f.Anchored, State = FindingState.Open, LastScanId = scanId, LastSeenCommit = commit,
            Source = b.Source, RuleId = f.RuleId, Existing = f.Existing,
        };
    }

    private static FindingRow Update(FindingRow known, BuiltInFinding b, long scanId, string commit)
    {
        // The fingerprint stays: it ties the row to its thread. A waived row keeps its own text and severity; only where it is moves.
        if (known.Waived)
            return known with { Line = b.Finding.Line, LineText = b.Finding.LineText, Anchored = b.Finding.Anchored, LastScanId = scanId, LastSeenCommit = commit };
        return Reconciler.Reopen(Apply(known, b, scanId, commit), "The scanner found the problem again.", commit, returned: false);
    }

    private static FindingRow New(long scanId, string repoId, int prId, string commit, BuiltInFinding b, string fingerprint)
    {
        var f = b.Finding;
        return new FindingRow(0, repoId, prId, fingerprint, f.Severity, f.Category, f.File, f.Line, f.LineText, f.Title, f.Body, f.Suggestion,
            f.Anchored, FindingState.Open, scanId, scanId, null, null, null, false, null, false, null, commit,
            Source: b.Source, RuleId: f.RuleId, Existing: f.Existing);
    }
}
