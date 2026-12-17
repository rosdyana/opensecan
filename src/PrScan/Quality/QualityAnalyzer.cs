namespace PrScan.Quality;

/// <summary>
/// Built-in quality and slop checks (PLAN F72, F73). Pure functions: no I/O, no process, no network.
/// Results are only produced for added lines. Text taken from the file into a message is untrusted: the publisher
/// must neutralize every <see cref="QualityResult.Message"/> and <see cref="QualityResult.Fix"/> like model text.
/// </summary>
public static class QualityAnalyzer
{
    /// <summary>The language for a path, or null when the file is not handled.</summary>
    public static QualityLanguage? LanguageOf(string path)
    {
        var p = path.ToLowerInvariant();
        if (p.EndsWith(".d.ts", StringComparison.Ordinal) || p.EndsWith(".d.mts", StringComparison.Ordinal) || p.EndsWith(".d.cts", StringComparison.Ordinal)) return null;
        var dot = p.LastIndexOf('.');
        if (dot < 0) return null;
        return p[dot..] switch
        {
            ".js" or ".jsx" or ".mjs" or ".cjs" => QualityLanguage.JavaScript,
            ".ts" or ".tsx" or ".mts" or ".cts" => QualityLanguage.TypeScript,
            ".cs" => QualityLanguage.CSharp,
            ".py" or ".pyw" => QualityLanguage.Python,
            _ => null,
        };
    }

    /// <summary>
    /// Analyzes one file. <paramref name="addedLines"/> are 1-based new-side line numbers. Never throws except
    /// <see cref="OperationCanceledException"/> when <paramref name="ct"/> is cancelled. Files over a cap, with
    /// unusable content or that take too long come back as not analyzed with a reason.
    /// </summary>
    public static QualityOutcome Analyze(string path, string text, IReadOnlySet<int> addedLines, QualityLimits? limits = null, CancellationToken ct = default)
    {
        limits ??= new QualityLimits();
        var lang = LanguageOf(path);
        if (lang is null) return QualityOutcome.Skipped("language not supported");
        if (text.Length > limits.MaxChars) return QualityOutcome.Skipped($"file is larger than {limits.MaxChars / 1000} thousand characters");
        if (addedLines.Count == 0) return new QualityOutcome([], null);
        if (text.Contains('\0')) return QualityOutcome.Skipped("file is not text");
        if (path.Contains(".min.", StringComparison.OrdinalIgnoreCase)) return QualityOutcome.Skipped("minified file");
        if (text.Length > 100_000 && text.Count('\n') < text.Length / 2000) return QualityOutcome.Skipped("lines are too long (minified or generated)");

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(limits.MaxTime);
        var c = new Collector(addedLines, limits);
        try
        {
            switch (lang)
            {
                case QualityLanguage.JavaScript:
                case QualityLanguage.TypeScript:
                    var ext = Path.GetExtension(path).ToLowerInvariant();
                    JsRules.Analyze(path, text, lang == QualityLanguage.TypeScript, ext is ".js" or ".jsx" or ".tsx" or ".mjs", c, limits, cts.Token);
                    break;
                case QualityLanguage.CSharp:
                    CSharpRules.Analyze(path, text, c, limits, cts.Token);
                    break;
                default:
                    PyRules.Analyze(path, text, c, limits, cts.Token);
                    break;
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return QualityOutcome.Skipped("time limit reached");
        }
        catch (NotAnalyzedException e)
        {
            return QualityOutcome.Skipped(e.Message);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return QualityOutcome.Skipped("analysis failed (" + e.GetType().Name + ")");
        }
        c.Results.Sort((a, b) => a.Line != b.Line ? a.Line.CompareTo(b.Line) : string.CompareOrdinal(a.RuleId, b.RuleId));
        return new QualityOutcome(c.Results, null);
    }
}
