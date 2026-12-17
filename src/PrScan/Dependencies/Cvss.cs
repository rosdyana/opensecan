using System.Globalization;

namespace PrScan.Dependencies;

public enum SeverityLevel { Low = 0, Medium = 1, High = 2, Critical = 3 }

/// <summary>CVSS v3.x and v2 base score computation. CVSS v4 vectors are recognized but not scored (no macro-vector table), see <see cref="TryParseV4"/>.</summary>
public static class Cvss
{
    public static SeverityLevel Bucket(double score) => score switch
    {
        >= 9.0 => SeverityLevel.Critical,
        >= 7.0 => SeverityLevel.High,
        >= 4.0 => SeverityLevel.Medium,
        _ => SeverityLevel.Low,
    };

    /// <summary>Maps the words databases use ("MODERATE" in GitHub advisories). Unknown words return null.</summary>
    public static SeverityLevel? FromWord(string? w) => w?.Trim().ToUpperInvariant() switch
    {
        "LOW" => SeverityLevel.Low,
        "MODERATE" or "MEDIUM" => SeverityLevel.Medium,
        "HIGH" or "IMPORTANT" => SeverityLevel.High,
        "CRITICAL" => SeverityLevel.Critical,
        _ => null,
    };

    /// <summary>True when the text is a syntactically plausible CVSS v4.0 vector. The score is not computed.</summary>
    public static bool TryParseV4(string vector) =>
        vector.StartsWith("CVSS:4.0/", StringComparison.Ordinal) && vector.Contains("/AV:", StringComparison.Ordinal);

    public static bool TryScore(string? vector, out double score)
    {
        score = 0;
        if (string.IsNullOrWhiteSpace(vector) || vector.Length > 400) return false;
        vector = vector.Trim().Trim('(', ')');
        if (vector.StartsWith("CVSS:3.", StringComparison.Ordinal)) return TryV3(vector, out score);
        if (vector.StartsWith("CVSS:", StringComparison.Ordinal)) return false;
        return TryV2(vector, out score);
    }

    private static Dictionary<string, string>? Metrics(string vector, bool skipFirst)
    {
        var d = new Dictionary<string, string>(StringComparer.Ordinal);
        var parts = vector.Split('/');
        for (var i = skipFirst ? 1 : 0; i < parts.Length; i++)
        {
            var kv = parts[i].Split(':');
            if (kv.Length != 2 || kv[0].Length == 0 || kv[1].Length == 0 || !d.TryAdd(kv[0], kv[1])) return null;
        }
        return d;
    }

    private static double RoundUp(double x)
    {
        var i = (long)Math.Round(x * 100000, MidpointRounding.AwayFromZero);
        return i % 10000 == 0 ? i / 100000.0 : (Math.Floor(i / 10000.0) + 1) / 10.0;
    }

    private static bool TryV3(string vector, out double score)
    {
        score = 0;
        var m = Metrics(vector, skipFirst: true);
        if (m is null) return false;
        if (!m.TryGetValue("AV", out var av) || !m.TryGetValue("AC", out var ac) || !m.TryGetValue("PR", out var pr) ||
            !m.TryGetValue("UI", out var ui) || !m.TryGetValue("S", out var s) || !m.TryGetValue("C", out var c) ||
            !m.TryGetValue("I", out var i) || !m.TryGetValue("A", out var a)) return false;

        var changed = s == "C";
        if (s is not ("U" or "C")) return false;
        double avW, acW, prW, uiW;
        switch (av) { case "N": avW = 0.85; break; case "A": avW = 0.62; break; case "L": avW = 0.55; break; case "P": avW = 0.2; break; default: return false; }
        switch (ac) { case "L": acW = 0.77; break; case "H": acW = 0.44; break; default: return false; }
        switch (pr)
        {
            case "N": prW = 0.85; break;
            case "L": prW = changed ? 0.68 : 0.62; break;
            case "H": prW = changed ? 0.5 : 0.27; break;
            default: return false;
        }
        switch (ui) { case "N": uiW = 0.85; break; case "R": uiW = 0.62; break; default: return false; }
        if (!Cia(c, out var cW) || !Cia(i, out var iW) || !Cia(a, out var aW)) return false;

        var iss = 1 - ((1 - cW) * (1 - iW) * (1 - aW));
        var impact = changed ? (7.52 * (iss - 0.029)) - (3.25 * Math.Pow(iss - 0.02, 15)) : 6.42 * iss;
        var expl = 8.22 * avW * acW * prW * uiW;
        if (impact <= 0) { score = 0; return true; }
        score = changed ? RoundUp(Math.Min(1.08 * (impact + expl), 10)) : RoundUp(Math.Min(impact + expl, 10));
        return true;

        static bool Cia(string v, out double w)
        {
            switch (v) { case "H": w = 0.56; return true; case "L": w = 0.22; return true; case "N": w = 0; return true; default: w = 0; return false; }
        }
    }

    private static bool TryV2(string vector, out double score)
    {
        score = 0;
        var m = Metrics(vector, skipFirst: false);
        if (m is null) return false;
        if (!m.TryGetValue("AV", out var av) || !m.TryGetValue("AC", out var ac) || !m.TryGetValue("Au", out var au) ||
            !m.TryGetValue("C", out var c) || !m.TryGetValue("I", out var i) || !m.TryGetValue("A", out var a)) return false;
        double avW, acW, auW;
        switch (av) { case "L": avW = 0.395; break; case "A": avW = 0.646; break; case "N": avW = 1.0; break; default: return false; }
        switch (ac) { case "H": acW = 0.35; break; case "M": acW = 0.61; break; case "L": acW = 0.71; break; default: return false; }
        switch (au) { case "M": auW = 0.45; break; case "S": auW = 0.56; break; case "N": auW = 0.704; break; default: return false; }
        if (!Cia(c, out var cW) || !Cia(i, out var iW) || !Cia(a, out var aW)) return false;
        var impact = 10.41 * (1 - ((1 - cW) * (1 - iW) * (1 - aW)));
        var expl = 20 * avW * acW * auW;
        var f = impact == 0 ? 0 : 1.176;
        score = Math.Round((((0.6 * impact) + (0.4 * expl) - 1.5) * f), 1, MidpointRounding.AwayFromZero);
        return true;

        static bool Cia(string v, out double w)
        {
            switch (v) { case "N": w = 0; return true; case "P": w = 0.275; return true; case "C": w = 0.660; return true; default: w = 0; return false; }
        }
    }

    public static string Format(double score) => score.ToString("0.0", CultureInfo.InvariantCulture);
}
