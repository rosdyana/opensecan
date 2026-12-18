using System.Globalization;
using System.Net;
using System.Text;
using Microsoft.AspNetCore.Html;

namespace PrScan.Pages;

public sealed record ChartSeries(string Name, string Css, IReadOnlyList<double> Values);

/// <summary>
/// Bar charts as inline SVG that use attributes only (the CSP allows no inline style and no inline script). Colours come from CSS classes,
/// which use the page's light/dark variables; text and axes use currentColor. Every bar has a title, and the page also shows a table.
/// </summary>
public static class TrendChart
{
    private const double W = 600, H = 190, Left = 44, Top = 12, Bottom = 28;

    public static IHtmlContent Bars(string id, string title, IReadOnlyList<string> labels, IReadOnlyList<ChartSeries> series, bool percent = false, string unit = "")
    {
        var n = labels.Count;
        var totals = Enumerable.Range(0, n).Select(i => series.Sum(s => s.Values[i])).ToList();
        var max = percent ? 100 : Math.Max(totals.DefaultIfEmpty(0).Max(), 1);
        max = percent ? 100 : Nice(max);
        var plotW = W - Left - 8;
        var plotH = H - Top - Bottom;
        var slot = plotW / Math.Max(n, 1);
        var bar = slot * 0.7;
        string F(double d) => d.ToString("0.##", CultureInfo.InvariantCulture);
        string E(string s) => WebUtility.HtmlEncode(s);

        var b = new StringBuilder();
        b.Append($"<svg class=\"chart\" role=\"img\" aria-labelledby=\"{E(id)}-t\" viewBox=\"0 0 {F(W)} {F(H)}\" width=\"{F(W)}\" height=\"{F(H)}\" preserveAspectRatio=\"xMidYMid meet\">");
        b.Append($"<title id=\"{E(id)}-t\">{E(title)}</title>");
        b.Append($"<line class=\"axis\" x1=\"{F(Left)}\" y1=\"{F(Top + plotH)}\" x2=\"{F(W - 8)}\" y2=\"{F(Top + plotH)}\" stroke=\"currentColor\" stroke-width=\"1\"/>");
        b.Append($"<line class=\"axis\" x1=\"{F(Left)}\" y1=\"{F(Top)}\" x2=\"{F(Left)}\" y2=\"{F(Top + plotH)}\" stroke=\"currentColor\" stroke-width=\"1\"/>");
        b.Append($"<text x=\"{F(Left - 4)}\" y=\"{F(Top + 4)}\" text-anchor=\"end\" font-size=\"11\" fill=\"currentColor\">{E(Short(max) + (percent ? "%" : ""))}</text>");
        b.Append($"<text x=\"{F(Left - 4)}\" y=\"{F(Top + plotH)}\" text-anchor=\"end\" font-size=\"11\" fill=\"currentColor\">0</text>");
        for (var i = 0; i < n; i++)
        {
            var x = Left + slot * i + (slot - bar) / 2;
            var y = Top + plotH;
            foreach (var s in series)
            {
                var v = s.Values[i];
                if (v <= 0) continue;
                var h = v / max * plotH;
                y -= h;
                var shown = percent ? F(v) + "%" : Short(v) + (unit.Length > 0 ? " " + unit : "");
                b.Append($"<rect class=\"{E(s.Css)}\" x=\"{F(x)}\" y=\"{F(y)}\" width=\"{F(bar)}\" height=\"{F(h)}\"><title>{E(labels[i])}, {E(s.Name)}: {E(shown)}</title></rect>");
            }
            var wk = labels[i].Contains('W') ? labels[i][(labels[i].IndexOf('W'))..] : labels[i];
            b.Append($"<text x=\"{F(x + bar / 2)}\" y=\"{F(H - 10)}\" text-anchor=\"middle\" font-size=\"10\" fill=\"currentColor\">{E(wk)}</text>");
        }
        b.Append("</svg>");
        return new HtmlString(b.ToString());
    }

    private static double Nice(double v)
    {
        var p = Math.Pow(10, Math.Floor(Math.Log10(v)));
        foreach (var m in new[] { 1, 2, 5, 10 }) if (v <= m * p) return m * p;
        return 10 * p;
    }

    private static string Short(double v) => v >= 1_000_000 ? (v / 1_000_000).ToString("0.#", CultureInfo.InvariantCulture) + "M"
        : v >= 1000 ? (v / 1000).ToString("0.#", CultureInfo.InvariantCulture) + "k" : v.ToString("0.##", CultureInfo.InvariantCulture);
}
