using PrScan.Git;
using PrScan.Scanning;

namespace PrScan.Scanners;

/// <summary>
/// Tells problems the PR introduced from problems it only moved or edited. A hit on an added line is not new when the same rule already
/// matched the same normalized line in the earlier version of the file, or in a file the PR deleted. Copies are counted: adding a second
/// copy of a flagged line still reports one. Shared by every scanner that reports by rule and line (code rules, config rules, quality rules).
/// One instance per scan: what deleted files hold is counted once and used up across files.
/// </summary>
internal sealed class KnownProblems(Func<string, LoadedFile, CancellationToken, IReadOnlyList<string>> keysOfEarlierFile)
{
    private Dictionary<string, int>? _deleted;

    /// <summary>The identity of a hit: the rule and the normalized line with secrets replaced.</summary>
    public static string Key(string ruleId, string rawLine) => ruleId + "\0" + Anchoring.NormalizeLine(SecretRedactor.RedactLine(rawLine, 2000));

    /// <summary>The hits that are new: not already present in the earlier version of the file or in a deleted file.</summary>
    /// <param name="input">The scan.</param>
    /// <param name="file">The changed file the hits are in.</param>
    /// <param name="added">Hits on added lines.</param>
    /// <param name="keysOnOtherLines">Keys of the hits on lines the PR did not add; they use up the earlier matches first.</param>
    /// <param name="ct">Cancellation.</param>
    public async Task<List<T>> NewOnlyAsync<T>(ScanInput input, ChangedFile file, IReadOnlyList<(T Hit, string Key)> added,
        IReadOnlyList<string> keysOnOtherLines, CancellationToken ct)
    {
        var rest = added;
        if (file.Status != 'A')
        {
            var same = await CountsAsync(input, file.Path, ct);
            foreach (var k in keysOnOtherLines) Use(same, k);
            rest = [.. rest.Where(h => !Use(same, h.Key))];
        }
        if (rest.Count > 0)
        {
            _deleted ??= await DeletedCountsAsync(input, ct);
            rest = [.. rest.Where(h => !Use(_deleted, h.Key))];
        }
        return [.. rest.Select(h => h.Hit)];
    }

    private static bool Use(Dictionary<string, int> counts, string key)
    {
        if (!counts.TryGetValue(key, out var n) || n <= 0) return false;
        counts[key] = n - 1;
        return true;
    }

    private async Task<Dictionary<string, int>> CountsAsync(ScanInput input, string path, CancellationToken ct)
    {
        Dictionary<string, int> counts = [];
        var lb = await input.Loader.LoadBaseAsync(path, ct);
        if (lb.Status != LoadStatus.Ok) return counts;
        foreach (var k in keysOfEarlierFile(path, lb, ct)) counts[k] = counts.GetValueOrDefault(k) + 1;
        return counts;
    }

    private async Task<Dictionary<string, int>> DeletedCountsAsync(ScanInput input, CancellationToken ct)
    {
        Dictionary<string, int> all = [];
        foreach (var e in input.Earlier.Where(e => e.Status == 'D' && !input.SkippedByRules(e.Path)))
            foreach (var (k, n) in await CountsAsync(input, e.Path, ct)) all[k] = all.GetValueOrDefault(k) + n;
        return all;
    }
}
