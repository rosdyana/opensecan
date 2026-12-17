using System.Text;
using System.Text.RegularExpressions;

namespace PrScan.Scanning;

/// <summary>
/// Model text comes from untrusted PR content. Before it is posted as Markdown: raw HTML becomes text, images and
/// links become plain text, and @ mentions cannot notify anyone. Code spans and fenced blocks are left alone.
/// </summary>
public static partial class MarkdownSanitizer
{
    public static string Neutralize(string? text)
    {
        if (string.IsNullOrEmpty(text)) return "";
        var sb = new StringBuilder();
        var pos = 0;
        MatchCollection spans;
        try { spans = CodeSpan().Matches(text); _ = spans.Count; }
        catch (RegexMatchTimeoutException) { return Plain(text); } // treating it all as plain text is the safe side
        foreach (Match code in spans)
        {
            sb.Append(Plain(text[pos..code.Index]));
            // Mentions are broken inside code too: it cannot be verified that Azure DevOps ignores them there.
            sb.Append(code.Value.Replace("@<", "@\u200B<", StringComparison.Ordinal));
            pos = code.Index + code.Length;
        }
        sb.Append(Plain(text[pos..]));
        return sb.ToString();
    }

    private static string Plain(string s)
    {
        // A backtick outside a code span is literal text: as an entity it cannot open a span, and the backticks the rewrites below add
        // are then the only ones left, so BareUrl's look-behind sees only those.
        s = s.Replace("&", "&amp;").Replace("<", "&lt;").Replace("`", "&#96;");
        s = ImageInline().Replace(s, m => m.Groups[1].Value.Length > 0 ? $"[image: {m.Groups[1].Value}]" : "[image]");
        s = ImageRef().Replace(s, m => m.Groups[1].Value.Length > 0 ? $"[image: {m.Groups[1].Value}]" : "[image]");
        s = LinkInline().Replace(s, m => $"{m.Groups[1].Value} (`{m.Groups[2].Value.Trim()}`)");
        s = LinkRefDef().Replace(s, m => $"{m.Groups[1].Value} `{m.Groups[2].Value}`");
        s = BareUrl().Replace(s, m => $"`{m.Value}`");
        s = Mention().Replace(s, "$1&#64;");
        // Work item (#123) and pull request (!123) references would link and notify.
        s = Reference().Replace(s, m => m.Value == "#" ? "&#35;" : "&#33;");
        return s;
    }

    // A fence needs a closing fence and starts a line; an inline span cannot contain a blank line. Anything else is plain text.
    [GeneratedRegex(@"^(`{3,})[^\n`]*\n[\s\S]*?\n\1[ \t]*$|(?<![\\`])(`+)(?!`)(?:(?!\n[ \t]*\n|\n {0,3}(?:`{3}|~{3}))[\s\S])*?(?<!`)\2(?!`)", RegexOptions.Multiline, 1000)]
    private static partial Regex CodeSpan();

    [GeneratedRegex(@"!\[([^\]]*)\]\([^)]*\)")]
    private static partial Regex ImageInline();

    [GeneratedRegex(@"!\[([^\]]*)\]\[[^\]]*\]")]
    private static partial Regex ImageRef();

    [GeneratedRegex(@"\[([^\]]+)\]\(([^)]*)\)")]
    private static partial Regex LinkInline();

    [GeneratedRegex(@"(?m)^\s{0,3}\[([^\]]+)\]:\s*(\S+)")]
    private static partial Regex LinkRefDef();

    [GeneratedRegex(@"(?<!`)\b(?:(?:https?|ftp|file)://|www\.)[^\s`<>)\]]+", RegexOptions.IgnoreCase)]
    private static partial Regex BareUrl();

    [GeneratedRegex(@"(?<![\w&])[#!](?=\d)")]
    private static partial Regex Reference();

    [GeneratedRegex(@"(^|[^\w&])@")]
    private static partial Regex Mention();
}
