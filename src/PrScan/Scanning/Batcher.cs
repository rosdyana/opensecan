namespace PrScan.Scanning;

public sealed record Batch(List<DiffFile> Files);

public static class Batcher
{
    /// <summary>Rough size of text for the model: 3 characters per token.</summary>
    public static int Estimate(string s) => (s.Length + 2) / 3;

    public static int Estimate(DiffFile f) => Estimate(DiffParser.Render(f));

    /// <summary>
    /// Packs files in order into batches of at most <paramref name="budgetTokens"/>. A file that is too large is split by hunk;
    /// a hunk that still does not fit is an error, never a silent skip.
    /// </summary>
    public static List<Batch> Pack(IReadOnlyList<DiffFile> files, int budgetTokens)
    {
        List<Batch> batches = [];
        List<DiffFile> current = [];
        var used = 0;

        void Flush()
        {
            if (current.Count > 0) batches.Add(new Batch(current));
            current = [];
            used = 0;
        }
        void Place(DiffFile piece, int tokens)
        {
            if (used + tokens > budgetTokens) Flush();
            current.Add(piece);
            used += tokens;
        }

        foreach (var f in files)
        {
            var size = Estimate(f);
            if (size <= budgetTokens) { Place(f, size); continue; }

            // Split by hunk; every piece repeats the file header so the model knows where it is.
            List<Hunk> group = [];
            var groupTokens = 0;
            foreach (var h in f.Hunks)
            {
                var ht = Estimate(DiffParser.RenderHunk(h)) + Estimate("### " + f.Path + "\n");
                if (ht > budgetTokens)
                    throw new ScanFailedException($"a single change in {f.Path} is too large to review within the model's context");
                if (groupTokens + ht > budgetTokens && group.Count > 0)
                {
                    Place(f with { Hunks = group }, groupTokens);
                    group = [];
                    groupTokens = 0;
                }
                group.Add(h);
                groupTokens += ht;
            }
            if (group.Count > 0) Place(f with { Hunks = group }, groupTokens);
        }
        Flush();
        return batches;
    }
}
