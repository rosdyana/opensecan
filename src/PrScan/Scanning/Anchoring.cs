using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using PrScan.Scanners;

namespace PrScan.Scanning;

public sealed record AnchoredFinding(RawFinding Raw, bool Anchored, string LineText, string Fingerprint, string Basis);

public static partial class Anchoring
{
    public static string NormalizeLine(string s) => Whitespace().Replace(s, " ").Trim();

    /// <summary>
    /// Anchored means: the file is changed in this PR and the line is inside a new-side hunk.
    /// Anything else is kept, but only shown in the summary comment.
    /// </summary>
    public static List<AnchoredFinding> Anchor(IReadOnlyList<RawFinding> raws, IReadOnlyList<DiffFile> files)
    {
        var byPath = files.Where(f => !f.Binary && !f.Deleted).GroupBy(f => f.Path, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First());
        var seen = new Dictionary<string, int>();
        List<AnchoredFinding> result = [];
        foreach (var r in raws)
        {
            string? text = null;
            if (byPath.TryGetValue(r.File, out var file))
            {
                var hunk = file.Hunks.FirstOrDefault(h => h.ContainsNewLine(r.Line));
                text = hunk?.Lines.FirstOrDefault(l => l.NewLine == r.Line)?.Text;
            }
            var anchored = text is not null;
            // The fingerprint is posted as a thread property: it is built from the line with secrets replaced, never from the raw line.
            var norm = anchored ? NormalizeLine(SecretRedactor.RedactLine(text!, int.MaxValue)) : "";
            // Without an anchored line, the title tells two findings in one file apart.
            var basis = anchored ? norm : "title:" + NormalizeLine(r.Title);
            var fp = Fingerprint(r.File, r.Category, basis);
            // Two findings on one line would share a fingerprint; number the later ones.
            seen[fp] = seen.GetValueOrDefault(fp) + 1;
            if (seen[fp] > 1) fp = Fingerprint(r.File, r.Category, basis + "\0#" + seen[fp]);
            result.Add(new AnchoredFinding(r, anchored, norm, fp, basis));
        }
        return result;
    }

    public static string Fingerprint(string file, string category, string normalizedLine)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(file + "\0" + category + "\0" + normalizedLine));
        return Convert.ToHexStringLower(hash);
    }

    [GeneratedRegex(@"\s+")]
    private static partial Regex Whitespace();
}
