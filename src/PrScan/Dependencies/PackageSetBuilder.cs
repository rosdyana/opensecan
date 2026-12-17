using PrScan.Git;

namespace PrScan.Dependencies;

/// <summary>Finds every manifest and lock file in one commit and turns them into a <see cref="PackageSet"/>. Nothing is executed and nothing leaves the machine.</summary>
public sealed class PackageSetBuilder(ParseLimits? limits = null, int maxManifests = 5000, int parallel = 4)
{
    private readonly ParseLimits _lim = limits ?? ParseLimits.Default;

    private sealed record Parsed(string Path, ManifestKind Kind, ParseResult? Result, string? Failure);

    public async Task<PackageSet> BuildAsync(IBlobSource source, CancellationToken ct)
    {
        var notChecked = new List<NotCheckedItem>();
        IReadOnlyList<string> all;
        try { all = await source.ListFilesAsync(ct); }
        catch (Exception e) when (e is GitException or IOException)
        {
            notChecked.Add(new("(repository)", "the file listing failed: " + e.Message));
            return new PackageSet([], notChecked, listingFailed: true);
        }

        var manifests = all.Select(p => (Path: p, Kind: ManifestCatalog.Classify(p))).Where(x => x.Kind != ManifestKind.None).OrderBy(x => x.Path, StringComparer.Ordinal).ToList();
        if (manifests.Count > maxManifests)
        {
            notChecked.Add(new("(repository)", $"{manifests.Count - maxManifests} more manifest files than the limit of {maxManifests}; the rest were not read"));
            manifests = manifests[..maxManifests];
        }

        var parsed = new Parsed[manifests.Count];
        using var gate = new SemaphoreSlim(Math.Max(1, parallel));
        await Task.WhenAll(manifests.Select(async (m, i) =>
        {
            await gate.WaitAsync(ct);
            try { parsed[i] = await ParseOneAsync(source, m.Path, m.Kind, ct); }
            finally { gate.Release(); }
        }));

        return Assemble(parsed, notChecked);
    }

    private async Task<Parsed> ParseOneAsync(IBlobSource source, string path, ManifestKind kind, CancellationToken ct)
    {
        try
        {
            await using var s = await source.OpenAsync(path, _lim.MaxFileBytes, ct);
            if (s is null) return new(path, kind, null, "the file could not be found");
            var result = await Task.Run(() => ManifestCatalog.Parse(kind, s, path, _lim), ct);
            return new(path, kind, result, null);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception e)
        {
            return new(path, kind, null, ManifestCatalog.ReasonFor(e));
        }
    }

    private static string Dir(string path)
    {
        var i = path.LastIndexOf('/');
        return i < 0 ? "" : path[..i];
    }

    private static IEnumerable<string> SelfAndAncestors(string dir)
    {
        while (true)
        {
            yield return dir;
            if (dir.Length == 0) yield break;
            var i = dir.LastIndexOf('/');
            dir = i < 0 ? "" : dir[..i];
        }
    }

    private static PackageSet Assemble(Parsed[] parsed, List<NotCheckedItem> notChecked)
    {
        var packages = new List<PackageRef>();
        var seen = new Dictionary<(string, string, string, string), int>();
        var byDirKind = parsed.Where(p => p.Result is not null).ToLookup(p => (Dir(p.Path), p.Kind));

        bool HasLock(string dir, params ManifestKind[] kinds) => SelfAndAncestors(dir).Any(d => kinds.Any(k => byDirKind[(d, k)].Any()));

        foreach (var p in parsed)
        {
            var eco = ManifestCatalog.EcosystemOf(p.Kind);
            if (p.Result is null)
            {
                notChecked.Add(new(p.Path, p.Failure ?? "could not be read", eco));
                continue;
            }
            var r = p.Result;
            foreach (var n in r.NotChecked) notChecked.Add(n);
            if (r.NotCheckedOverflow > 0) notChecked.Add(new(p.Path, $"{r.NotCheckedOverflow} more entries were not checked (details cut)", eco));

            switch (p.Kind)
            {
                case ManifestKind.PackageJson:
                    if (r.DeclaredRanges > 0 && !HasLock(Dir(p.Path), ManifestKind.PackageLock, ManifestKind.YarnLock, ManifestKind.PnpmLock))
                        notChecked.Add(new(p.Path, $"{r.DeclaredRanges} dependency ranges are not checked: no lock file", eco));
                    continue;
                case ManifestKind.CentralProps:
                    foreach (var pk in r.Packages) Add(pk);
                    continue;
                case ManifestKind.MsBuild:
                    foreach (var pk in r.Packages) Add(pk);
                    foreach (var (name, line, kind) in r.CentralReferences)
                    {
                        var props = SelfAndAncestors(Dir(p.Path)).SelectMany(d => byDirKind[(d, ManifestKind.CentralProps)]).FirstOrDefault();
                        if (props?.Result is null) notChecked.Add(new(p.Path, $"version at line {line} comes from Directory.Packages.props, which was not found", eco, name));
                        else if (!props.Result.CentralVersions.TryGetValue(name, out var cv)) notChecked.Add(new(p.Path, $"line {line}: not listed in {props.Path}", eco, name));
                        else Add(new PackageRef(Ecosystems.NuGet, name, cv.Version, p.Path, line, kind));
                    }
                    continue;
                case ManifestKind.GoSum:
                    if (byDirKind[(Dir(p.Path), ManifestKind.GoMod)].Any(m => m.Result!.GoModComplete)) continue; // go.mod lists the full build set
                    break;
            }
            foreach (var pk in r.Packages) Add(pk);
        }

        var ordered = packages.OrderBy(x => x.Ecosystem, StringComparer.Ordinal).ThenBy(x => x.Name, StringComparer.Ordinal)
            .ThenBy(x => x.Version, StringComparer.Ordinal).ThenBy(x => x.File, StringComparer.Ordinal).ThenBy(x => x.Line).ToList();
        return new PackageSet(ordered, notChecked);

        void Add(PackageRef pk)
        {
            var key = (pk.Ecosystem, Ecosystems.NameKey(pk.Ecosystem, pk.Name), pk.Version, pk.File);
            if (seen.TryGetValue(key, out var i))
            {
                // Same package twice in one file (for example one entry per target framework): keep the more informative kind.
                if (pk.Kind != DependencyKind.Unknown && packages[i].Kind == DependencyKind.Unknown) packages[i] = packages[i] with { Kind = pk.Kind };
                return;
            }
            seen[key] = packages.Count;
            packages.Add(pk);
        }
    }
}
