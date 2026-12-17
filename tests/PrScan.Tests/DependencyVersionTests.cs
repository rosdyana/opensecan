using PrScan.Dependencies;

namespace PrScan.Tests;

public class DependencyVersionTests
{
    private static int Cmp(IVersionScheme s, string a, string b)
    {
        Assert.True(s.TryCompare(a, b, out var r), $"{s.Name}: could not compare {a} with {b}");
        return r;
    }

    private static void Table(IVersionScheme s, params (string A, string B, int Expected)[] rows)
    {
        foreach (var (a, b, e) in rows)
        {
            Assert.True(Cmp(s, a, b) == e, $"{s.Name}: {a} vs {b} expected {e}, got {Cmp(s, a, b)}");
            Assert.True(Cmp(s, b, a) == -e, $"{s.Name}: {b} vs {a} expected {-e}, got {Cmp(s, b, a)}");
        }
    }

    [Fact]
    public void SemVer_ordering_table() => Table(VersionSchemes.SemVer,
        ("1.0.0", "1.0.1", -1), ("1.0.0-alpha", "1.0.0", -1), ("1.0.0-alpha", "1.0.0-alpha.1", -1),
        ("1.0.0-alpha.1", "1.0.0-alpha.beta", -1), ("1.0.0-alpha.beta", "1.0.0-beta", -1), ("1.0.0-beta.2", "1.0.0-beta.11", -1),
        ("1.0.0-beta.11", "1.0.0-rc.1", -1), ("1.0.0-rc.1", "1.0.0", -1), ("1.10.0", "1.9.0", 1), ("v1.2.3", "1.2.3", 0),
        ("1.2.3+build5", "1.2.3", 0), ("v0.0.0-20190101000000-abcdef123456", "v0.0.1", -1), ("v2.0.0+incompatible", "v2.0.0", 0),
        ("99999999999999999999999.0.0", "1.0.0", 1), ("1.0.0-0123", "1.0.0-alpha", -1));

    [Fact]
    public void NuGet_ordering_table() => Table(VersionSchemes.NuGet,
        ("1.0", "1.0.0.0", 0), ("1.0.0", "1.0.1", -1), ("1.0.0-beta", "1.0.0", -1), ("1.0.0-BETA", "1.0.0-beta", 0),
        ("1.0.0.1", "1.0.1", -1), ("1.0.0-beta.2", "1.0.0-beta.10", -1), ("2.0.0", "10.0.0", -1), ("1.0.0-rc.1", "1.0.0-beta.9", 1),
        ("1.0.0+meta", "1.0.0", 0), ("4.7.0.1", "4.7.0.2", -1), ("13.0.3", "13.0.3-beta1", 1));

    [Fact]
    public void Pep440_ordering_table() => Table(VersionSchemes.Pep440,
        ("1.0", "1.0.0", 0), ("1.0.dev1", "1.0a1", -1), ("1.0a1", "1.0b1", -1), ("1.0b1", "1.0rc1", -1), ("1.0rc1", "1.0", -1),
        ("1.0", "1.0.post1", -1), ("1.0.post1", "1.1.dev1", -1), ("1.0a1", "1.0.a1", 0), ("1.0-1", "1.0.post1", 0), ("1!0.5", "2.0", 1),
        ("1.0+local.1", "1.0", 1), ("1.0+abc", "1.0+5", -1), ("1.0.post1.dev1", "1.0.post1", -1), ("1.0c1", "1.0rc1", 0),
        ("1.0alpha1", "1.0a1", 0), ("1.0.dev1", "1.0.dev2", -1), ("2.0", "10.0", -1), ("v1.0", "1.0", 0), ("1.0.0a2.dev3", "1.0.0a2", -1));

    [Fact]
    public void Maven_ordering_table() => Table(VersionSchemes.Maven,
        ("1.0", "1", 0), ("1.0-alpha-1", "1.0", -1), ("1.0-alpha-1", "1.0-beta-1", -1), ("1.0-beta-1", "1.0-milestone-1", -1),
        ("1.0-milestone-1", "1.0-rc-1", -1), ("1.0-rc-1", "1.0-snapshot", -1), ("1.0-snapshot", "1.0", -1), ("1.0", "1.0-sp-1", -1),
        ("1.0-ga", "1.0", 0), ("1.0.0.RELEASE", "1.0", 0), ("1.2.3", "1.10", -1), ("1.0-final", "1", 0), ("2.0.0-beta1", "2.0.0", -1),
        ("5.3.1", "5.3.10", -1), ("1.0-SNAPSHOT", "1.0-RC1", 1), ("1.0.1", "1.0", 1), ("1.0-cr1", "1.0-rc1", 0), ("2.9.10.8", "2.9.10.7", 1));

    [Theory]
    [InlineData("", "1.0.0")]
    [InlineData("not-a-version", "1.0.0")]
    public void Unparsable_versions_fail_to_compare_instead_of_comparing_equal(string a, string b)
    {
        Assert.False(VersionSchemes.SemVer.TryCompare(a, b, out _));
        Assert.False(VersionSchemes.NuGet.TryCompare(a, b, out _));
        Assert.False(VersionSchemes.Pep440.TryCompare(a, b, out _));
    }

    [Fact]
    public void Ecosystem_names_are_normalized_the_same_way_on_import_and_lookup()
    {
        Assert.Equal("my-pkg", Ecosystems.NameKey(Ecosystems.PyPI, "My_Pkg"));
        Assert.Equal("zope-interface", Ecosystems.NameKey(Ecosystems.PyPI, "zope.interface"));
        Assert.Equal("a-b", Ecosystems.NameKey(Ecosystems.PyPI, "A__-.B"));
        Assert.Equal("newtonsoft.json", Ecosystems.NameKey(Ecosystems.NuGet, "Newtonsoft.Json"));
        Assert.Equal("Lodash", Ecosystems.NameKey(Ecosystems.Npm, "Lodash"));
        Assert.Equal("org.x:Y", Ecosystems.NameKey(Ecosystems.Maven, "org.x:Y"));
    }

    // ---- OSV ranges ----
    private static AdvisoryRecord Adv(string id, string eco, string name, string[]? versions = null, params (string Type, (string Kind, string V)[] Events)[] ranges) =>
        new(id, [], "s", SeverityLevel.High, true, null,
            [new AffectedEntry(eco, name, ranges.Select(r => new AffectedRange(r.Type, r.Events.Select(e => new RangeEvent(e.Kind, e.V)).ToList())).ToList(), versions ?? [])]);

    private static (string, (string, string)[]) R(string type, params (string, string)[] events) => (type, events);

    [Theory]
    [InlineData("1.0.0", MatchResult.Affected)]
    [InlineData("1.9.9", MatchResult.Affected)]
    [InlineData("2.0.0", MatchResult.NotAffected)]
    [InlineData("0.9.0", MatchResult.NotAffected)]
    [InlineData("1.5.0-rc.1", MatchResult.Affected)]
    public void Introduced_and_fixed(string v, MatchResult expected)
    {
        var a = Adv("A", "npm", "x", null, R("SEMVER", ("introduced", "1.0.0"), ("fixed", "2.0.0")));
        Assert.Equal(expected, AdvisoryMatcher.Evaluate(a, "npm", "x", v));
    }

    [Theory]
    [InlineData("0.0.1", MatchResult.Affected)]
    [InlineData("1.2.3", MatchResult.Affected)]
    [InlineData("1.2.4", MatchResult.NotAffected)]
    public void Introduced_zero_and_last_affected_is_inclusive(string v, MatchResult expected)
    {
        var a = Adv("A", "npm", "x", null, R("SEMVER", ("introduced", "0"), ("last_affected", "1.2.3")));
        Assert.Equal(expected, AdvisoryMatcher.Evaluate(a, "npm", "x", v));
    }

    [Theory]
    [InlineData("1.1.0", MatchResult.Affected)]
    [InlineData("1.3.0", MatchResult.NotAffected)]
    [InlineData("1.6.0", MatchResult.Affected)]
    [InlineData("2.5.0", MatchResult.NotAffected)]
    public void Reopened_ranges_in_one_range_list(string v, MatchResult expected)
    {
        var a = Adv("A", "npm", "x", null, R("SEMVER", ("introduced", "1.0.0"), ("fixed", "1.2.0"), ("introduced", "1.5.0"), ("fixed", "2.0.0")));
        Assert.Equal(expected, AdvisoryMatcher.Evaluate(a, "npm", "x", v));
    }

    [Fact]
    public void Events_given_out_of_order_are_sorted_by_version()
    {
        var a = Adv("A", "npm", "x", null, R("SEMVER", ("fixed", "2.0.0"), ("introduced", "1.0.0")));
        Assert.Equal(MatchResult.Affected, AdvisoryMatcher.Evaluate(a, "npm", "x", "1.5.0"));
        Assert.Equal(MatchResult.NotAffected, AdvisoryMatcher.Evaluate(a, "npm", "x", "2.1.0"));
    }

    [Fact]
    public void Limit_closes_the_range()
    {
        var a = Adv("A", "npm", "x", null, R("SEMVER", ("introduced", "1.0.0"), ("limit", "3.0.0")));
        Assert.Equal(MatchResult.Affected, AdvisoryMatcher.Evaluate(a, "npm", "x", "2.0.0"));
        Assert.Equal(MatchResult.NotAffected, AdvisoryMatcher.Evaluate(a, "npm", "x", "3.0.0"));
    }

    [Fact]
    public void Explicit_versions_match_exactly_and_by_equal_ordering()
    {
        var a = Adv("A", "NuGet", "Some.Pkg", ["1.0.0", "2.0.0"]);
        Assert.Equal(MatchResult.Affected, AdvisoryMatcher.Evaluate(a, "NuGet", "some.pkg", "1.0"));
        Assert.Equal(MatchResult.Affected, AdvisoryMatcher.Evaluate(a, "NuGet", "Some.Pkg", "2.0.0"));
        Assert.Equal(MatchResult.NotAffected, AdvisoryMatcher.Evaluate(a, "NuGet", "Some.Pkg", "3.0.0"));
    }

    [Fact]
    public void Other_package_names_are_not_affected_and_names_use_ecosystem_normalization()
    {
        var a = Adv("A", "PyPI", "Zope.Interface", null, R("ECOSYSTEM", ("introduced", "0"), ("fixed", "5.0")));
        Assert.Equal(MatchResult.Affected, AdvisoryMatcher.Evaluate(a, "PyPI", "zope_interface", "4.7"));
        Assert.Equal(MatchResult.NotAffected, AdvisoryMatcher.Evaluate(a, "PyPI", "other", "4.7"));
    }

    [Fact]
    public void Unparsable_version_or_event_is_unknown_never_safe()
    {
        var a = Adv("A", "npm", "x", null, R("SEMVER", ("introduced", "0"), ("fixed", "2.0.0")));
        Assert.Equal(MatchResult.Unknown, AdvisoryMatcher.Evaluate(a, "npm", "x", "latest"));
        Assert.Equal(MatchResult.Unknown, AdvisoryMatcher.Evaluate(a, "npm", "x", "git+https://example.com/x.git"));
        var b = Adv("B", "npm", "x", null, R("SEMVER", ("introduced", "0"), ("fixed", "banana")));
        Assert.Equal(MatchResult.Unknown, AdvisoryMatcher.Evaluate(b, "npm", "x", "1.0.0"));
    }

    [Fact]
    public void Git_only_ranges_cannot_be_evaluated()
    {
        var a = Adv("A", "Go", "example.com/x", null, R("GIT", ("introduced", "0"), ("fixed", "abcdef")));
        Assert.Equal(MatchResult.Unknown, AdvisoryMatcher.Evaluate(a, "Go", "example.com/x", "v1.0.0"));
        var withVersions = Adv("A", "Go", "example.com/x", ["1.0.0"], R("GIT", ("introduced", "0"), ("fixed", "abcdef")));
        Assert.Equal(MatchResult.Affected, AdvisoryMatcher.Evaluate(withVersions, "Go", "example.com/x", "v1.0.0"));
        Assert.Equal(MatchResult.NotAffected, AdvisoryMatcher.Evaluate(withVersions, "Go", "example.com/x", "v1.0.1"));
    }

    [Fact]
    public void Maven_and_pep440_ecosystem_ranges()
    {
        var m = Adv("M", "Maven", "g:a", null, R("ECOSYSTEM", ("introduced", "0"), ("fixed", "2.0.0.RELEASE")));
        Assert.Equal(MatchResult.Affected, AdvisoryMatcher.Evaluate(m, "Maven", "g:a", "2.0.0-rc1"));
        Assert.Equal(MatchResult.NotAffected, AdvisoryMatcher.Evaluate(m, "Maven", "g:a", "2.0"));
        var p = Adv("P", "PyPI", "pkg", null, R("ECOSYSTEM", ("introduced", "1.0"), ("fixed", "1.2.post1")));
        Assert.Equal(MatchResult.Affected, AdvisoryMatcher.Evaluate(p, "PyPI", "pkg", "1.2"));
        Assert.Equal(MatchResult.NotAffected, AdvisoryMatcher.Evaluate(p, "PyPI", "pkg", "1.2.post1"));
    }

    // ---- lowest common fix ----
    [Fact]
    public void Lowest_common_fix_covers_all_advisories()
    {
        var a = Adv("A", "npm", "x", null, R("SEMVER", ("introduced", "0"), ("fixed", "1.2.0")));
        var b = Adv("B", "npm", "x", null, R("SEMVER", ("introduced", "0"), ("fixed", "1.4.0")));
        Assert.Equal("1.4.0", AdvisoryMatcher.LowestCommonFix([a, b], "npm", "x", "1.0.0"));
    }

    [Fact]
    public void Lowest_common_fix_skips_a_candidate_that_a_later_range_reopens()
    {
        // A: fixed in 1.2.0. B: affected from 1.2.0 up to 1.3.0 (fixed there). 1.2.0 fixes A but B affects it, so the answer is 1.3.0.
        var a = Adv("A", "npm", "x", null, R("SEMVER", ("introduced", "0"), ("fixed", "1.2.0")));
        var b = Adv("B", "npm", "x", null, R("SEMVER", ("introduced", "1.1.0"), ("fixed", "1.3.0")));
        Assert.Equal("1.3.0", AdvisoryMatcher.LowestCommonFix([a, b], "npm", "x", "1.0.0"));
    }

    [Fact]
    public void Lowest_common_fix_is_null_when_one_advisory_has_no_fix()
    {
        var a = Adv("A", "npm", "x", null, R("SEMVER", ("introduced", "0"), ("fixed", "1.2.0")));
        var b = Adv("B", "npm", "x", null, R("SEMVER", ("introduced", "0"), ("last_affected", "9.9.9")));
        Assert.Null(AdvisoryMatcher.LowestCommonFix([a, b], "npm", "x", "1.0.0"));
    }

    [Fact]
    public void Lowest_common_fix_ignores_fixes_below_the_installed_version()
    {
        var a = Adv("A", "npm", "x", null, R("SEMVER", ("introduced", "0"), ("fixed", "0.5.0"), ("introduced", "1.0.0"), ("fixed", "1.1.0")));
        Assert.Equal("1.1.0", AdvisoryMatcher.LowestCommonFix([a], "npm", "x", "1.0.5"));
    }

    // ---- CVSS ----
    [Theory]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1)]
    [InlineData("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0)]
    [InlineData("AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5)]
    [InlineData("AV:N/AC:L/Au:N/C:C/I:C/A:C", 10.0)]
    [InlineData("(AV:L/AC:H/Au:M/C:N/I:N/A:P)", 0.8)]
    public void Cvss_scores(string vector, double expected)
    {
        Assert.True(Cvss.TryScore(vector, out var s));
        Assert.Equal(expected, s);
    }

    [Theory]
    [InlineData("")]
    [InlineData("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")]
    [InlineData("CVSS:3.1/AV:N/AC:L")]
    [InlineData("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")]
    [InlineData("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")]
    [InlineData("garbage")]
    public void Cvss_rejects_bad_and_unscored_vectors(string vector) => Assert.False(Cvss.TryScore(vector, out _));

    [Fact]
    public void Cvss_v4_is_recognized_but_not_scored()
    {
        Assert.True(Cvss.TryParseV4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"));
        Assert.Equal(SeverityLevel.Critical, Cvss.Bucket(9.0));
        Assert.Equal(SeverityLevel.High, Cvss.Bucket(7.0));
        Assert.Equal(SeverityLevel.Medium, Cvss.Bucket(4.0));
        Assert.Equal(SeverityLevel.Low, Cvss.Bucket(3.9));
        Assert.Equal(SeverityLevel.Medium, Cvss.FromWord("moderate"));
        Assert.Null(Cvss.FromWord("weird"));
    }
}
