using System.Runtime.ExceptionServices;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using static PrScan.Quality.QualityRules;

namespace PrScan.Quality;

/// <summary>
/// C# rules on a Roslyn syntax tree. Syntax only: no compilation, no semantic model, no workspace, no analyzers.
/// Text is checked for absurd nesting before parsing and the work runs on a thread with a large stack, and the
/// tree is only walked with the iterative <c>Descendant*</c> APIs (never a recursive visitor).
/// </summary>
internal sealed partial class CSharpRules
{
    private const int StackBytes = 128 * 1024 * 1024;

    private readonly string _path;
    private readonly string _text;
    private readonly LineIndex _lines;
    private readonly Collector _c;
    private readonly CancellationToken _ct;
    private readonly SyntaxNode _root;
    private readonly List<CommentLine> _commentLines = [];
    private readonly Dictionary<SyntaxNode, Dictionary<string, int>> _memberNames = [];
    private readonly List<(int Line, string Method)> _consoleCalls = [];
    private bool _hasMain, _hasTestAttrs;
    private HashSet<int> _reasonLines = [];
    private HashSet<string>? _commentWords;

    private CSharpRules(string path, string text, SyntaxNode root, Collector c, CancellationToken ct)
    {
        _path = path; _text = text; _root = root; _c = c; _ct = ct;
        _lines = new LineIndex(text);
    }

    public static void Analyze(string path, string text, Collector c, QualityLimits limits, CancellationToken ct)
    {
        Preflight(text, limits);
        Exception? error = null;
        var thread = new Thread(() =>
        {
            try { Work(path, text, c, ct); }
            catch (Exception e) { error = e; }
        }, StackBytes);
        thread.Start();
        thread.Join();
        if (error is not null) ExceptionDispatchInfo.Capture(error).Throw();
    }

    private static void Work(string path, string text, Collector c, CancellationToken ct)
    {
        var options = new CSharpParseOptions(LanguageVersion.Latest, DocumentationMode.None, SourceCodeKind.Regular);
        var tree = CSharpSyntaxTree.ParseText(text, options, path: "", cancellationToken: ct);
        var errors = 0;
        foreach (var d in tree.GetDiagnostics(ct))
            if (d.Severity == DiagnosticSeverity.Error && ++errors >= 50) throw new NotAnalyzedException("the file does not parse as C#");
        var root = tree.GetRoot(ct);
        new CSharpRules(path, text, root, c, ct).Run();
    }

    /// <summary>Rejects nesting and expression chains deep enough to be a risk for the parser, without a parse.</summary>
    internal static void Preflight(string text, QualityLimits limits)
    {
        var depth = 0; var ops = 0;
        var n = text.Length;
        for (var i = 0; i < n; i++)
        {
            var ch = text[i];
            switch (ch)
            {
                case '/' when i + 1 < n && text[i + 1] == '/':
                    var e = text.IndexOf('\n', i);
                    i = e < 0 ? n : e;
                    break;
                case '/' when i + 1 < n && text[i + 1] == '*':
                    var ce = text.IndexOf("*/", i + 2, StringComparison.Ordinal);
                    i = ce < 0 ? n : ce + 1;
                    break;
                case '"':
                    i = SkipString(text, i);
                    break;
                case '\'':
                    for (i++; i < n && text[i] != '\'' && text[i] != '\n'; i++) if (text[i] == '\\') i++;
                    break;
                case '{' or '(' or '[':
                    if (++depth > limits.MaxNesting) throw new NotAnalyzedException("nesting too deep");
                    if (ch == '{') ops = 0;
                    break;
                case '}' or ')' or ']':
                    if (depth > 0) depth--;
                    if (ch == '}') ops = 0;
                    break;
                case ';':
                    ops = 0;
                    break;
                case '+' or '-' or '*' or '%' or '&' or '|' or '^' or '.' or '?':
                    if (++ops > 5000) throw new NotAnalyzedException("expression too long");
                    break;
            }
        }
    }

    private static int SkipString(string t, int i)
    {
        var n = t.Length;
        var verbatim = i > 0 && (t[i - 1] == '@' || (i > 1 && t[i - 1] == '$' && t[i - 2] == '@') || (i > 1 && t[i - 1] == '@' && t[i - 2] == '$'));
        var quotes = 1;
        while (i + quotes < n && t[i + quotes] == '"') quotes++;
        if (quotes >= 3)
        {
            // raw string: ends at the same number of quotes
            var close = new string('"', quotes);
            var e = t.IndexOf(close, i + quotes, StringComparison.Ordinal);
            return e < 0 ? n : e + quotes - 1;
        }
        if (quotes == 2) return i + 1; // empty string
        for (i++; i < n; i++)
        {
            if (verbatim) { if (t[i] == '"') { if (i + 1 < n && t[i + 1] == '"') i++; else return i; } }
            else
            {
                if (t[i] == '\\') i++;
                else if (t[i] == '"' || t[i] == '\n') return i;
            }
        }
        return n;
    }

    // ---------- helpers

    private static bool IsComment(SyntaxTrivia t) => t.IsKind(SyntaxKind.SingleLineCommentTrivia) || t.IsKind(SyntaxKind.MultiLineCommentTrivia);

    private int LineOf(SyntaxNode n) => _lines.LineOf(n.SpanStart);
    private int LineOf(SyntaxToken t) => _lines.LineOf(t.SpanStart);
    private int EndLineOf(SyntaxNode n) => _lines.LineOf(Math.Max(n.SpanStart, n.Span.End - 1));

    private static string NameOf(SyntaxNode? n) => n switch
    {
        IdentifierNameSyntax i => i.Identifier.ValueText,
        GenericNameSyntax g => g.Identifier.ValueText,
        QualifiedNameSyntax q => NameOf(q.Right),
        _ => "",
    };

    private static string AttrName(AttributeSyntax a)
    {
        var n = NameOf(a.Name);
        return n.EndsWith("Attribute", StringComparison.Ordinal) && n.Length > 9 ? n[..^9] : n;
    }

    private static bool HasCommentWithin(SyntaxNode node)
    {
        foreach (var t in node.DescendantTrivia(node.Span, descendIntoTrivia: false))
            if (IsComment(t)) return true;
        return false;
    }

    private static bool CommentMatches(SyntaxNode node, Func<string, bool> pred)
    {
        foreach (var t in node.DescendantTrivia(node.Span, descendIntoTrivia: false))
            if (IsComment(t) && pred(t.ToString())) return true;
        return false;
    }

    // ---------- main

    private void Run()
    {
        BuildComments();
        var rules = new CommentRuleSet(Flavor.CLike, CsTodo, CsCommentedCode, CsChat, CsPlaceholder, CsRepeat, CsFence);
        CommentRules.Run(_lines, _commentLines, rules, _c, _ct);
        CommentRules.Fences(_lines, IsOpaqueAt, CsFence, _c, _ct);

        // pass 1: facts needed by other rules
        var guard = 0;
        foreach (var node in _root.DescendantNodes())
        {
            if ((++guard & 0x3FFF) == 0) _ct.ThrowIfCancellationRequested();
            if (node is MethodDeclarationSyntax m && m.Identifier.ValueText == "Main" && m.Modifiers.Any(SyntaxKind.StaticKeyword)) _hasMain = true;
            else if (node is AttributeSyntax a && IsTestAttribute(AttrName(a))) _hasTestAttrs = true;
        }
        var cliLike = _hasMain || _root is CompilationUnitSyntax cu && cu.Members.OfType<GlobalStatementSyntax>().Any()
            || IsToolingPath(_path) || IsTestPath(_path);

        guard = 0;
        foreach (var node in _root.DescendantNodes())
        {
            if ((++guard & 0x3FFF) == 0) _ct.ThrowIfCancellationRequested();
            switch (node)
            {
                case MethodDeclarationSyntax m:
                    CheckMethod(m);
                    break;
                case LocalFunctionStatementSyntax lf:
                    CheckAsyncVoid(lf.Modifiers, lf.ReturnType, lf.Identifier, lf.ParameterList);
                    break;
                case CatchClauseSyntax cc:
                    CheckCatch(cc);
                    break;
                case ThrowStatementSyntax th:
                    CheckThrowEx(th);
                    break;
                case BlockSyntax b:
                    CheckUnreachable(b.Statements);
                    break;
                case SwitchSectionSyntax ss:
                    CheckUnreachable(ss.Statements);
                    break;
                case InvocationExpressionSyntax inv:
                    CheckInvocation(inv);
                    break;
                case MemberAccessExpressionSyntax ma when ma.Name.Identifier.ValueText == "Result":
                    CheckResult(ma);
                    break;
                case LocalDeclarationStatementSyntax ld:
                    CheckUnusedLocal(ld);
                    break;
                case AttributeSyntax at:
                    CheckAttribute(at);
                    break;
            }
        }
        if (!cliLike)
            foreach (var (line, method) in _consoleCalls)
                _c.Report(CsConsole, line, $"{method} looks like leftover debug output.");

        CheckUsings();
        CheckPragmas();
    }

    private static bool IsToolingPath(string path)
    {
        var p = "/" + path.Replace('\\', '/').ToLowerInvariant();
        string[] segs = ["/cli/", "/tools/", "/tool/", "/scripts/", "/samples/", "/sample/", "/examples/", "/benchmarks/", "/migrations/"];
        foreach (var s in segs) if (p.Contains(s, StringComparison.Ordinal)) return true;
        var file = p[(p.LastIndexOf('/') + 1)..];
        return file is "program.cs" or "startup.cs";
    }

    private static bool IsTestPath(string path)
    {
        var p = "/" + path.Replace('\\', '/').ToLowerInvariant();
        var file = p[(p.LastIndexOf('/') + 1)..];
        return p.Contains(".tests/", StringComparison.Ordinal) || p.Contains("/tests/", StringComparison.Ordinal)
            || p.Contains("/test/", StringComparison.Ordinal) || file.EndsWith("tests.cs", StringComparison.Ordinal)
            || file.EndsWith("test.cs", StringComparison.Ordinal);
    }

    private static bool IsTestAttribute(string n) =>
        n is "Fact" or "Theory" or "Test" or "TestCase" or "TestMethod" or "DataTestMethod" or "TestCaseSource";

    private void BuildComments()
    {
        foreach (var t in _root.DescendantTrivia(descendIntoTrivia: false))
        {
            if (!IsComment(t)) continue;
            var text = t.ToString();
            var start = t.SpanStart;
            var line = _lines.LineOf(start);
            if (t.IsKind(SyntaxKind.SingleLineCommentTrivia))
            {
                var body = text.AsSpan(2);
                var doc = body.StartsWith("/", StringComparison.Ordinal);
                if (doc) body = body[1..];
                _commentLines.Add(new CommentLine(line, body.ToString(), _lines.OnlyBlankBefore(start), doc));
            }
            else
            {
                var doc = text.StartsWith("/**", StringComparison.Ordinal) && !text.StartsWith("/**/", StringComparison.Ordinal);
                var end = text.EndsWith("*/", StringComparison.Ordinal) && text.Length >= 4 ? text.Length - 2 : text.Length;
                var body = text.AsSpan(2, Math.Max(0, end - 2));
                var first = true;
                var l = line;
                foreach (var part in body.EnumerateLines())
                {
                    var p = first ? part.ToString() : part.ToString().TrimStart().TrimStart('*');
                    if (first && doc && p.StartsWith('*')) p = p[1..];
                    _commentLines.Add(new CommentLine(l, p, first ? _lines.OnlyBlankBefore(start) : true, doc));
                    first = false;
                    l++;
                }
            }
        }
    }

    private bool IsOpaqueAt(int pos)
    {
        if (pos < 0 || pos >= _text.Length) return false;
        var trivia = _root.FindTrivia(pos);
        if (trivia.Span.Contains(pos) && trivia.SpanStart < pos
            && (IsComment(trivia) || trivia.IsKind(SyntaxKind.DisabledTextTrivia))) return true;
        var tok = _root.FindToken(pos);
        return tok.SpanStart < pos && tok.Span.Contains(pos) && tok.Kind() is SyntaxKind.StringLiteralToken
            or SyntaxKind.InterpolatedStringTextToken or SyntaxKind.SingleLineRawStringLiteralToken
            or SyntaxKind.MultiLineRawStringLiteralToken or SyntaxKind.InterpolatedMultiLineRawStringStartToken
            or SyntaxKind.InterpolatedRawStringEndToken;
    }

    // ---------- methods

    private void CheckMethod(MethodDeclarationSyntax m)
    {
        CheckAsyncVoid(m.Modifiers, m.ReturnType, m.Identifier, m.ParameterList);
        CheckTest(m);
        CheckStub(m);
        CheckWrapper(m);
    }

    private void CheckAsyncVoid(SyntaxTokenList mods, TypeSyntax ret, SyntaxToken id, ParameterListSyntax pl)
    {
        if (!mods.Any(SyntaxKind.AsyncKeyword) || ret is not PredefinedTypeSyntax p || !p.Keyword.IsKind(SyntaxKind.VoidKeyword)) return;
        // event handler shape: (object sender, SomethingEventArgs e)
        if (pl.Parameters.Count == 2 && pl.Parameters[0].Type is PredefinedTypeSyntax { Keyword.RawKind: (int)SyntaxKind.ObjectKeyword }) return;
        _c.Report(CsAsyncVoid, LineOf(id), "An async void method cannot be awaited and its exceptions can crash the process.");
    }

    private void CheckTest(MethodDeclarationSyntax m)
    {
        AttributeSyntax? testAttr = null;
        foreach (var list in m.AttributeLists)
            foreach (var a in list.Attributes)
            {
                var n = AttrName(a);
                if (IsTestAttribute(n)) testAttr ??= a;
                if (n is "Fact" or "Theory" && a.ArgumentList is { } al
                    && al.Arguments.Any(x => x.NameEquals?.Name.Identifier.ValueText == "Skip"))
                    _c.Report(CsSkippedTest, LineOf(a), "This test is skipped.");
            }
        if (testAttr is null || m.Modifiers.Any(SyntaxKind.AbstractKeyword)) return;
        var body = (SyntaxNode?)m.Body ?? m.ExpressionBody;
        if (body is null) return;
        foreach (var n in body.DescendantNodes())
        {
            if (n is InvocationExpressionSyntax inv && !IsConsoleOrDebug(inv)) return;
            if (n is ThrowStatementSyntax or ThrowExpressionSyntax or AwaitExpressionSyntax) return;
        }
        _c.Report(CsTestNoAssert, LineOf(m.Identifier), "This test never asserts anything.");
    }

    private static bool IsConsoleOrDebug(InvocationExpressionSyntax inv) =>
        inv.Expression is MemberAccessExpressionSyntax { Expression: IdentifierNameSyntax { Identifier.ValueText: "Console" or "Debug" or "Trace" } };

    private void CheckAttribute(AttributeSyntax a)
    {
        var n = AttrName(a);
        if (n == "Ignore" && _hasTestAttrs) _c.Report(CsSkippedTest, LineOf(a), "This test is ignored.");
        if (n == "SuppressMessage")
        {
            var args = a.ArgumentList?.Arguments;
            var just = args?.FirstOrDefault(x => x.NameEquals?.Name.Identifier.ValueText == "Justification");
            var ok = just?.Expression is LiteralExpressionSyntax lit
                && lit.Token.ValueText.Trim() is { Length: >= 3 } v && v != "<Pending>";
            if (!ok) _c.Report(CsPragma, LineOf(a), "This warning suppression has no justification.", "Add Justification = \"...\" with the reason.");
        }
    }

    private void CheckStub(MethodDeclarationSyntax m)
    {
        if (m.Modifiers.Any(SyntaxKind.AbstractKeyword) || m.Modifiers.Any(SyntaxKind.ExternKeyword)) return;
        if (m.ExpressionBody is { Expression: ThrowExpressionSyntax te } && IsNotImplemented(te.Expression))
        {
            _c.Report(CsStub, LineOf(m.Identifier), "This method only throws NotImplementedException.");
            return;
        }
        var body = m.Body;
        if (body is null) return;
        if (body.Statements.Count == 0)
        {
            if (CommentMatches(body, s => ImplementationRx().IsMatch(s)))
                _c.Report(CsStub, LineOf(m.Identifier), "This method body is empty and a comment says it still needs an implementation.");
            return;
        }
        if (body.Statements.Count != 1) return;
        var st = body.Statements[0];
        if (st is ThrowStatementSyntax ts && IsNotImplemented(ts.Expression))
            _c.Report(CsStub, LineOf(m.Identifier), "This method only throws NotImplementedException.");
        else if (st is ReturnStatementSyntax { Expression: { } e } && IsTrivialLiteral(e) && CommentMatches(body, s => StubWordRx().IsMatch(s)))
            _c.Report(CsStub, LineOf(m.Identifier), "This method returns a fixed value and a comment says it is a placeholder.");
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"implementation here|placeholder|\bstub\b|implement (?:me|this|later)", System.Text.RegularExpressions.RegexOptions.NonBacktracking | System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant)]
    private static partial System.Text.RegularExpressions.Regex ImplementationRx();

    [System.Text.RegularExpressions.GeneratedRegex(@"\b(?:stub|placeholder|mock|dummy|fake|for now|temporary|not implemented|simplified|implement)", System.Text.RegularExpressions.RegexOptions.NonBacktracking | System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant)]
    private static partial System.Text.RegularExpressions.Regex StubWordRx();

    private static bool IsNotImplemented(ExpressionSyntax? e) =>
        e is ObjectCreationExpressionSyntax oc && NameOf(oc.Type) == "NotImplementedException";

    private static bool IsTrivialLiteral(ExpressionSyntax e) =>
        e is LiteralExpressionSyntax || e is DefaultExpressionSyntax || e is PrefixUnaryExpressionSyntax { Operand: LiteralExpressionSyntax };

    private void CheckWrapper(MethodDeclarationSyntax m)
    {
        if (m.Modifiers.Any(SyntaxKind.AsyncKeyword) || m.Modifiers.Any(SyntaxKind.OverrideKeyword) || m.Modifiers.Any(SyntaxKind.VirtualKeyword)
            || m.Modifiers.Any(SyntaxKind.AbstractKeyword) || m.Modifiers.Any(SyntaxKind.PartialKeyword) || m.Modifiers.Any(SyntaxKind.ExternKeyword)) return;
        var isPrivate = m.Modifiers.Any(SyntaxKind.PrivateKeyword)
            || (!m.Modifiers.Any(SyntaxKind.PublicKeyword) && !m.Modifiers.Any(SyntaxKind.InternalKeyword) && !m.Modifiers.Any(SyntaxKind.ProtectedKeyword)
                && m.ExplicitInterfaceSpecifier is null && m.Parent is ClassDeclarationSyntax or StructDeclarationSyntax);
        if (!isPrivate || m.AttributeLists.Count > 0 || m.TypeParameterList is not null || m.ParameterList.Parameters.Count == 0) return;
        foreach (var p in m.ParameterList.Parameters) if (p.Default is not null || p.Modifiers.Count > 0) return;
        InvocationExpressionSyntax? call = null;
        if (m.ExpressionBody?.Expression is InvocationExpressionSyntax e1) call = e1;
        else if (m.Body is { Statements: [ReturnStatementSyntax { Expression: InvocationExpressionSyntax e2 }] }) call = e2;
        else if (m.Body is { Statements: [ExpressionStatementSyntax { Expression: InvocationExpressionSyntax e3 }] }
                 && m.ReturnType is PredefinedTypeSyntax pt && pt.Keyword.IsKind(SyntaxKind.VoidKeyword)) call = e3;
        if (call is null) return;
        var calleeName = call.Expression switch
        {
            IdentifierNameSyntax i => i.Identifier.ValueText,
            MemberAccessExpressionSyntax { Expression: ThisExpressionSyntax, Name: IdentifierNameSyntax i2 } => i2.Identifier.ValueText,
            _ => null,
        };
        if (calleeName is null || calleeName == m.Identifier.ValueText) return;
        var args = call.ArgumentList.Arguments;
        if (args.Count != m.ParameterList.Parameters.Count) return;
        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            if (a.NameColon is not null || !a.RefKindKeyword.IsKind(SyntaxKind.None)) return;
            if (a.Expression is not IdentifierNameSyntax id || id.Identifier.ValueText != m.ParameterList.Parameters[i].Identifier.ValueText) return;
        }
        _c.Report(CsWrapper, LineOf(m.Identifier), $"'{Safe.Name(m.Identifier.ValueText)}' only forwards its arguments to '{Safe.Name(calleeName)}'.");
    }

    // ---------- statements

    private void CheckCatch(CatchClauseSyntax cc)
    {
        if (cc.Filter is not null || cc.Block.Statements.Count > 0) return;
        if (cc.Declaration is { Type: var t })
        {
            var n = NameOf(t);
            if (n is not ("Exception" or "SystemException")) return;
        }
        if (HasCommentWithin(cc.Block)) return;
        if (cc.Parent is TryStatementSyntax ts && TryIsCleanup(ts.Block)) return;
        _c.ReportRange(CsSwallowed, LineOf(cc), EndLineOf(cc), "This empty catch block swallows the exception.");
    }

    /// <summary>The try block only calls cleanup methods (Close, Dispose, Delete ...), where ignoring failure is usual.</summary>
    private static bool TryIsCleanup(BlockSyntax block)
    {
        var calls = 0;
        foreach (var inv in block.DescendantNodes().OfType<InvocationExpressionSyntax>())
        {
            var name = inv.Expression switch
            {
                MemberAccessExpressionSyntax m => NameOf(m.Name),
                var e => NameOf(e),
            };
            calls++;
            if (!Cleanup.IsCleanupName(name) && !name.StartsWith("Delete", StringComparison.OrdinalIgnoreCase)) return false;
        }
        return calls > 0;
    }

    private void CheckThrowEx(ThrowStatementSyntax th)
    {
        if (th.Expression is not IdentifierNameSyntax id) return;
        for (SyntaxNode? p = th.Parent; p is not null and not MemberDeclarationSyntax; p = p.Parent)
        {
            if (p is CatchClauseSyntax { Declaration.Identifier.ValueText: { Length: > 0 } name } && name == id.Identifier.ValueText)
            {
                _c.Report(CsThrowEx, LineOf(th), "'throw " + Safe.Name(name) + ";' resets the stack trace.");
                return;
            }
        }
    }

    private void CheckUnreachable(SyntaxList<StatementSyntax> stmts)
    {
        for (var i = 0; i + 1 < stmts.Count; i++)
        {
            var s = stmts[i];
            string? kind = s switch
            {
                ReturnStatementSyntax => "return",
                ThrowStatementSyntax => "throw",
                ContinueStatementSyntax => "continue",
                GotoStatementSyntax => "goto",
                _ => null,
            };
            if (kind is null) continue;
            var next = stmts[i + 1];
            if (next is LocalFunctionStatementSyntax or LabeledStatementSyntax or EmptyStatementSyntax || next is BreakStatementSyntax) continue;
            _c.Report(CsUnreachable, LineOf(next), $"This code follows '{kind}' and can never run.");
            return;
        }
    }

    private void CheckInvocation(InvocationExpressionSyntax inv)
    {
        if (inv.Expression is not MemberAccessExpressionSyntax ma) return;
        var name = ma.Name.Identifier.ValueText;
        var recv = ma.Expression;
        if (recv is IdentifierNameSyntax { Identifier.ValueText: "Console" } && name is "WriteLine" or "Write")
            _consoleCalls.Add((LineOf(inv), "Console." + name));
        else if (recv is IdentifierNameSyntax { Identifier.ValueText: "Debugger" } && name is "Break" or "Launch")
            _c.Report(CsConsole, LineOf(inv), "Debugger." + name + " was left in the code.");
        else if (recv is IdentifierNameSyntax { Identifier.ValueText: "Task" } && name is "WaitAll" or "WaitAny")
            Blocking(inv, "Task." + name + " blocks the calling thread.");
        else if (name == "Wait" && inv.ArgumentList.Arguments.Count == 0 && IsAsyncCall(recv))
            Blocking(inv, "Wait() blocks on an async call.");
        else if (name == "GetResult" && inv.ArgumentList.Arguments.Count == 0
            && recv is InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax { Name.Identifier.ValueText: "GetAwaiter" } })
            Blocking(inv, "GetAwaiter().GetResult() blocks on an async call.");
    }

    private void CheckResult(MemberAccessExpressionSyntax ma)
    {
        if (IsAsyncCall(ma.Expression)) Blocking(ma, ".Result blocks on an async call.");
    }

    private static bool IsAsyncCall(ExpressionSyntax e)
    {
        if (e is not InvocationExpressionSyntax inv) return false;
        var name = inv.Expression switch
        {
            MemberAccessExpressionSyntax { Name: var n } => NameOf(n),
            var other => NameOf(other),
        };
        if (name.EndsWith("Async", StringComparison.Ordinal)) return true;
        return inv.Expression is MemberAccessExpressionSyntax { Expression: IdentifierNameSyntax { Identifier.ValueText: "Task" }, Name.Identifier.ValueText: "Run" or "WhenAll" or "WhenAny" };
    }

    private void Blocking(SyntaxNode n, string msg)
    {
        for (var p = n.Parent; p is not null; p = p.Parent)
        {
            if (p is MethodDeclarationSyntax { Identifier.ValueText: "Main" }) return;
            if (p is MemberDeclarationSyntax and not BaseTypeDeclarationSyntax) break;
        }
        _c.Report(CsBlocking, LineOf(n), msg);
    }

    // ---------- locals, usings, pragmas

    private void CheckUnusedLocal(LocalDeclarationStatementSyntax ld)
    {
        if (ld.UsingKeyword.IsKind(SyntaxKind.UsingKeyword) || ld.Declaration.Variables.Count != 1) return;
        var v = ld.Declaration.Variables[0];
        var name = v.Identifier.ValueText;
        if (name.Length == 0 || name == "_" || name[0] == '_') return;
        SyntaxNode? member = null;
        for (var p = ld.Parent; p is not null; p = p.Parent)
        {
            if (p is GlobalStatementSyntax) return;
            if (p is MemberDeclarationSyntax and not BaseTypeDeclarationSyntax and not BaseNamespaceDeclarationSyntax) { member = p; break; }
        }
        if (member is null) return;
        if (!_memberNames.TryGetValue(member, out var names))
        {
            names = [];
            foreach (var id in member.DescendantNodes().OfType<IdentifierNameSyntax>())
            {
                var k = id.Identifier.ValueText;
                names[k] = names.GetValueOrDefault(k) + 1;
            }
            _memberNames[member] = names;
        }
        if (!names.ContainsKey(name))
            _c.Report(CsUnusedLocal, LineOf(v.Identifier), $"'{Safe.Name(name)}' is assigned but never used.");
    }

    private void CheckUsings()
    {
        Dictionary<SyntaxNode, HashSet<string>> seen = [];
        Dictionary<string, int>? idCounts = null;
        foreach (var u in _root.DescendantNodes(n => n is CompilationUnitSyntax or BaseNamespaceDeclarationSyntax).OfType<UsingDirectiveSyntax>())
        {
            if (u.Name is null) continue;
            if (u.Alias is { } alias)
            {
                if (idCounts is null)
                {
                    idCounts = [];
                    foreach (var id in _root.DescendantNodes().OfType<IdentifierNameSyntax>())
                    {
                        if (id.Parent is NameEqualsSyntax { Parent: UsingDirectiveSyntax }) continue;
                        if (id.Parent is QualifiedNameSyntax q && q.Right == id) continue;
                        if (id.Parent is MemberAccessExpressionSyntax ma && ma.Name == id) continue;
                        idCounts[id.Identifier.ValueText] = idCounts.GetValueOrDefault(id.Identifier.ValueText) + 1;
                    }
                }
                var an = alias.Name.Identifier.ValueText;
                if (idCounts.GetValueOrDefault(an) == 0 && !(_commentWords ??= CommentRules.Words(_commentLines)).Contains(an))
                    _c.Report(CsUnusedUsing, LineOf(u), $"The alias '{Safe.Name(an)}' is never used.");
                continue;
            }
            if (u.GlobalKeyword.IsKind(SyntaxKind.GlobalKeyword)) continue;
            var parent = u.Parent!;
            if (!seen.TryGetValue(parent, out var set)) seen[parent] = set = [];
            var key = (u.StaticKeyword.IsKind(SyntaxKind.StaticKeyword) ? "static " : "") + u.Name.ToString();
            if (!set.Add(key))
                _c.Report(CsUnusedUsing, LineOf(u), $"'{Safe.Name(u.Name.ToString())}' is imported twice.");
        }
    }

    private void CheckPragmas()
    {
        HashSet<int> reasonLines = [];
        foreach (var cl in _commentLines) if (cl.Standalone && cl.Text.Trim().Length >= 3) reasonLines.Add(cl.Line);
        _reasonLines = reasonLines;
        foreach (var t in _root.DescendantTrivia(descendIntoTrivia: false))
        {
            if (!t.IsKind(SyntaxKind.PragmaWarningDirectiveTrivia)) continue;
            if (t.GetStructure() is not PragmaWarningDirectiveTriviaSyntax p || !p.DisableOrRestoreKeyword.IsKind(SyntaxKind.DisableKeyword)) continue;
            var line = _lines.LineOf(t.SpanStart);
            var trailing = _lines.Line(line).Contains("//", StringComparison.Ordinal) || p.EndOfDirectiveToken.LeadingTrivia.Any(IsComment);
            var before = _reasonLines.Contains(line - 1);
            if (!trailing && !before)
                _c.Report(CsPragma, line, "This warning is disabled without a reason.", "Add a comment with the reason, or fix the warning.");
        }
    }
}
