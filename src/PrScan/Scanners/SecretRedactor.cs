using System.Text;
using System.Text.RegularExpressions;

namespace PrScan.Scanners;

/// <summary>
/// Replaces secrets with [REDACTED:rule] in text that goes to a model or is stored. Uses the same detectors as the secrets scanner.
/// Line numbers never change: a multi-line private key becomes one marker per line. Tool output carries a prefix ("12: " from
/// read_file, "path:12: " from search, a line number in diffs); it is kept and never mistaken for content.
/// </summary>
public static class SecretRedactor
{
    private const string KeyMarker = "[REDACTED:" + SecretDetectors.PrivateKeyId + "]";
    private const string MaterialMarker = "[REDACTED:" + SecretDetectors.KeyMaterialId + "]";

    private static readonly Regex Prefix = Rx.Make(@"^(?:\s*\d+(?:: | [ +] )|\s{6}- |[^\s:][^\s]{0,300}?:\d+: )");

    public static string Redact(string? text)
    {
        if (string.IsNullOrEmpty(text)) return "";
        var lines = text.Split('\n');
        var changed = false;
        var bodies = new string[lines.Length];
        var prefixes = new string[lines.Length];
        var cr = new bool[lines.Length];
        var done = new bool[lines.Length];
        for (var i = 0; i < lines.Length; i++)
        {
            var l = lines[i];
            if (l.EndsWith('\r')) { cr[i] = true; l = l[..^1]; }
            var pm = Prefix.Match(l);
            prefixes[i] = pm.Success ? pm.Value : "";
            bodies[i] = pm.Success ? l[pm.Length..] : l;
        }

        var inKey = false;
        for (var i = 0; i < lines.Length; i++)
        {
            var body = bodies[i];
            if (inKey)
            {
                if (SecretDetectors.EndRx.IsMatch(body)) { bodies[i] = KeyMarker; done[i] = true; changed = true; inKey = false; continue; }
                if (body.Trim().Length == 0 || SecretDetectors.KeyMaterialRx.IsMatch(body)) { bodies[i] = KeyMarker; done[i] = true; changed = true; continue; }
                inKey = false;
            }
            var begin = SecretDetectors.BeginRx.Match(body);
            if (begin.Success)
            {
                var end = SecretDetectors.EndRx.Match(body, begin.Index + begin.Length);
                if (end.Success) bodies[i] = body[..begin.Index] + KeyMarker + body[(end.Index + end.Length)..];
                else { bodies[i] = body[..begin.Index] + KeyMarker; inKey = true; }
                done[i] = true; changed = true;
                continue;
            }
            if (SecretDetectors.EndRx.IsMatch(body))
            {
                // The start of the key is not in view (a tool returned only a part of the file): walk back over the key's body.
                bodies[i] = KeyMarker; done[i] = true; changed = true;
                for (var j = i - 1; j >= 0 && !done[j] && SecretDetectors.KeyMaterialRx.IsMatch(bodies[j]); j--) { bodies[j] = KeyMarker; done[j] = true; }
            }
        }

        for (var i = 0; i < lines.Length; i++)
        {
            if (done[i]) continue;
            var body = bodies[i];
            // A line that is only base64 is key material whose header is out of view.
            if (SecretDetectors.StandaloneBase64Rx.IsMatch(body) && !SecretDetectors.IsHexOnly(body.Trim()))
            {
                bodies[i] = MaterialMarker; changed = true; continue;
            }
            var hits = SecretDetectors.Find(body);
            if (hits.Count == 0) continue;
            var sb = new StringBuilder(body);
            for (var k = hits.Count - 1; k >= 0; k--) sb.Remove(hits[k].Start, hits[k].Length).Insert(hits[k].Start, $"[REDACTED:{hits[k].RuleId}]");
            bodies[i] = sb.ToString();
            changed = true;
        }
        if (!changed) return text;

        var result = new StringBuilder(text.Length);
        for (var i = 0; i < lines.Length; i++)
        {
            if (i > 0) result.Append('\n');
            result.Append(prefixes[i]).Append(bodies[i]);
            if (cr[i]) result.Append('\r');
        }
        return result.ToString();
    }

    /// <summary>The text with every secret replaced, cut to one short line; used for the stored line text of a finding.</summary>
    public static string RedactLine(string line, int max = 300)
    {
        var r = Redact(line).ReplaceLineEndings(" ").Trim();
        return r.Length <= max ? r : r[..max];
    }
}
