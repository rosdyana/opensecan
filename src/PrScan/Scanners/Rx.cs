using System.Text.RegularExpressions;

namespace PrScan.Scanners;

/// <summary>
/// Every regular expression of the built-in scanners and the redactor is made here: NonBacktracking (matching time is linear in the
/// input, so a hostile file cannot cause catastrophic backtracking) and CultureInvariant, with no exception.
/// NonBacktracking has no lookarounds, backreferences or atomic groups; patterns are written without them.
/// </summary>
public static class Rx
{
    public const RegexOptions Base = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    public static Regex Make(string pattern, bool ignoreCase = false) =>
        new(pattern, Base | (ignoreCase ? RegexOptions.IgnoreCase : RegexOptions.None), Timeout);
}
