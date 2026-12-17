using static PrScan.Quality.QualityLanguage;
using static PrScan.Quality.QualitySeverity;

namespace PrScan.Quality;

/// <summary>Every rule the analyzer can report. Ids are "js." (JavaScript and TypeScript), "cs." and "py.".</summary>
public static class QualityRules
{
    private static readonly QualityLanguage[] Js = [JavaScript, TypeScript];
    private static readonly QualityLanguage[] Ts = [TypeScript];
    private static readonly QualityLanguage[] Cs = [CSharp];
    private static readonly QualityLanguage[] Py = [Python];

    private static QualityRule R(string id, string title, QualitySeverity s, QualityKind k, QualityLanguage[] l, string fix) =>
        new(id, title, s, k, l, fix);

    // Shared comment rules
    public static readonly QualityRule JsTodo = R("js.todo-no-reference", "TODO without a reference", Low, QualityKind.Quality, Js, "Add a ticket reference such as #123 or ABC-123, or do the work now.");
    public static readonly QualityRule CsTodo = R("cs.todo-no-reference", "TODO without a reference", Low, QualityKind.Quality, Cs, "Add a ticket reference such as #123 or ABC-123, or do the work now.");
    public static readonly QualityRule PyTodo = R("py.todo-no-reference", "TODO without a reference", Low, QualityKind.Quality, Py, "Add a ticket reference such as #123 or ABC-123, or do the work now.");

    public static readonly QualityRule JsCommentedCode = R("js.commented-code", "Commented-out code", Low, QualityKind.Quality, Js, "Delete it; version control keeps the history.");
    public static readonly QualityRule CsCommentedCode = R("cs.commented-code", "Commented-out code", Low, QualityKind.Quality, Cs, "Delete it; version control keeps the history.");
    public static readonly QualityRule PyCommentedCode = R("py.commented-code", "Commented-out code", Low, QualityKind.Quality, Py, "Delete it; version control keeps the history.");

    public static readonly QualityRule JsChat = R("js.chat-text", "Leftover chat text", Medium, QualityKind.Slop, Js, "Remove the pasted conversation text.");
    public static readonly QualityRule CsChat = R("cs.chat-text", "Leftover chat text", Medium, QualityKind.Slop, Cs, "Remove the pasted conversation text.");
    public static readonly QualityRule PyChat = R("py.chat-text", "Leftover chat text", Medium, QualityKind.Slop, Py, "Remove the pasted conversation text.");

    public static readonly QualityRule JsPlaceholder = R("js.placeholder-comment", "Placeholder comment", Medium, QualityKind.Slop, Js, "Write the missing code or remove the comment.");
    public static readonly QualityRule CsPlaceholder = R("cs.placeholder-comment", "Placeholder comment", Medium, QualityKind.Slop, Cs, "Write the missing code or remove the comment.");
    public static readonly QualityRule PyPlaceholder = R("py.placeholder-comment", "Placeholder comment", Medium, QualityKind.Slop, Py, "Write the missing code or remove the comment.");

    public static readonly QualityRule JsRepeat = R("js.comment-repeats-code", "Comments repeat the code", Low, QualityKind.Slop, Js, "Delete comments that only restate the next line; keep the ones that explain why.");
    public static readonly QualityRule CsRepeat = R("cs.comment-repeats-code", "Comments repeat the code", Low, QualityKind.Slop, Cs, "Delete comments that only restate the next line; keep the ones that explain why.");
    public static readonly QualityRule PyRepeat = R("py.comment-repeats-code", "Comments repeat the code", Low, QualityKind.Slop, Py, "Delete comments that only restate the next line; keep the ones that explain why.");

    public static readonly QualityRule JsStub = R("js.stub", "Stub function", Low, QualityKind.Slop, Js, "Implement it, or remove it until it is needed.");
    public static readonly QualityRule CsStub = R("cs.stub", "Stub method", Low, QualityKind.Slop, Cs, "Implement it, or remove it until it is needed.");
    public static readonly QualityRule PyStub = R("py.stub", "Stub function", Low, QualityKind.Slop, Py, "Implement it, or remove it until it is needed.");

    public static readonly QualityRule JsFence = R("js.markdown-fence", "Markdown fence in source", Medium, QualityKind.Slop, Js, "Remove the pasted code fence.");
    public static readonly QualityRule CsFence = R("cs.markdown-fence", "Markdown fence in source", Medium, QualityKind.Slop, Cs, "Remove the pasted code fence.");
    public static readonly QualityRule PyFence = R("py.markdown-fence", "Markdown fence in source", Medium, QualityKind.Slop, Py, "Remove the pasted code fence.");

    // Code rules
    public static readonly QualityRule JsConsole = R("js.console-log", "Debug output left in code", Low, QualityKind.Quality, Js, "Remove it or use the project's logger.");
    public static readonly QualityRule JsDebugger = R("js.debugger", "debugger statement", Medium, QualityKind.Quality, Js, "Remove the debugger statement.");
    public static readonly QualityRule JsAny = R("js.any", "Use of any", Low, QualityKind.Quality, Ts, "Use a specific type or unknown.");
    public static readonly QualityRule JsTsIgnore = R("js.ts-ignore", "TypeScript check silenced", Low, QualityKind.Quality, Ts, "Fix the type error, or use @ts-expect-error with a reason.");
    public static readonly QualityRule JsEslintDisable = R("js.eslint-disable", "Lint rule disabled without a reason", Low, QualityKind.Quality, Js, "Add a reason after -- or fix the code.");
    public static readonly QualityRule JsUnreachable = R("js.unreachable-code", "Unreachable code", Medium, QualityKind.Quality, Js, "Remove the code or the early exit above it.");
    public static readonly QualityRule JsSwallowed = R("js.swallowed-error", "Error swallowed", Medium, QualityKind.Quality, Js, "Handle, log or rethrow the error, or explain in a comment why it is ignored.");
    public static readonly QualityRule JsUnusedImport = R("js.unused-import", "Unused import", Low, QualityKind.Quality, Js, "Remove the import.");
    public static readonly QualityRule JsUnusedLocal = R("js.unused-local", "Unused local variable", Low, QualityKind.Quality, Js, "Remove the variable, keeping the call if it has side effects.");
    public static readonly QualityRule JsSkippedTest = R("js.skipped-test", "Skipped test", Low, QualityKind.Quality, Js, "Fix and enable the test, or delete it.");
    public static readonly QualityRule JsFocusedTest = R("js.focused-test", "Focused test", Medium, QualityKind.Quality, Js, "Remove .only so the whole suite runs.");
    public static readonly QualityRule JsTestNoAssert = R("js.test-no-assert", "Test without assertions", Low, QualityKind.Slop, Js, "Add an assertion for the behavior under test.");
    public static readonly QualityRule JsWrapper = R("js.meaningless-wrapper", "Wrapper adds nothing", Low, QualityKind.Slop, Js, "Call the wrapped function directly and delete the wrapper.");

    public static readonly QualityRule CsAsyncVoid = R("cs.async-void", "async void method", Medium, QualityKind.Quality, Cs, "Return Task so callers can await it and catch its exceptions.");
    public static readonly QualityRule CsBlocking = R("cs.blocking-async", "Blocking on async code", Medium, QualityKind.Quality, Cs, "Use await instead of blocking.");
    public static readonly QualityRule CsSwallowed = R("cs.swallowed-error", "Exception swallowed", Medium, QualityKind.Quality, Cs, "Handle, log or rethrow the exception, or explain in a comment why it is ignored.");
    public static readonly QualityRule CsPragma = R("cs.warning-suppression", "Warning suppressed without a reason", Low, QualityKind.Quality, Cs, "Add a comment with the reason, or fix the warning.");
    public static readonly QualityRule CsConsole = R("cs.console-write", "Debug output left in code", Low, QualityKind.Quality, Cs, "Remove it or use the project's logger.");
    public static readonly QualityRule CsUnreachable = R("cs.unreachable-code", "Unreachable code", Medium, QualityKind.Quality, Cs, "Remove the code or the early exit above it.");
    public static readonly QualityRule CsUnusedLocal = R("cs.unused-local", "Unused local variable", Low, QualityKind.Quality, Cs, "Remove the variable, keeping the call if it has side effects.");
    public static readonly QualityRule CsUnusedUsing = R("cs.unused-using", "Unused or duplicate using", Low, QualityKind.Quality, Cs, "Remove the using directive.");
    public static readonly QualityRule CsThrowEx = R("cs.throw-ex", "throw ex loses the stack trace", Low, QualityKind.Quality, Cs, "Use throw; to rethrow.");
    public static readonly QualityRule CsSkippedTest = R("cs.skipped-test", "Skipped test", Low, QualityKind.Quality, Cs, "Fix and enable the test, or delete it.");
    public static readonly QualityRule CsTestNoAssert = R("cs.test-no-assert", "Test without assertions", Low, QualityKind.Slop, Cs, "Add an assertion for the behavior under test.");
    public static readonly QualityRule CsWrapper = R("cs.meaningless-wrapper", "Wrapper adds nothing", Low, QualityKind.Slop, Cs, "Call the wrapped method directly and delete the wrapper.");

    public static readonly QualityRule PyBareExcept = R("py.bare-except", "Bare except", Medium, QualityKind.Quality, Py, "Catch a specific exception type.");
    public static readonly QualityRule PySwallowed = R("py.swallowed-error", "Error swallowed", Medium, QualityKind.Quality, Py, "Handle, log or re-raise the error, or explain in a comment why it is ignored.");
    public static readonly QualityRule PyMutableDefault = R("py.mutable-default", "Mutable default argument", Medium, QualityKind.Quality, Py, "Default to None and create the object inside the function.");
    public static readonly QualityRule PyPrint = R("py.print", "Debug output left in code", Low, QualityKind.Quality, Py, "Remove it or use the logging module.");
    public static readonly QualityRule PyBreakpoint = R("py.breakpoint", "Debugger call left in code", Medium, QualityKind.Quality, Py, "Remove the debugger call.");
    public static readonly QualityRule PyUnusedImport = R("py.unused-import", "Unused import", Low, QualityKind.Quality, Py, "Remove the import.");
    public static readonly QualityRule PyUnusedLocal = R("py.unused-local", "Unused local variable", Low, QualityKind.Quality, Py, "Remove the variable, keeping the call if it has side effects.");
    public static readonly QualityRule PyUnreachable = R("py.unreachable-code", "Unreachable code", Medium, QualityKind.Quality, Py, "Remove the code or the early exit above it.");
    public static readonly QualityRule PySkippedTest = R("py.skipped-test", "Skipped test", Low, QualityKind.Quality, Py, "Fix and enable the test, or delete it.");
    public static readonly QualityRule PyTestNoAssert = R("py.test-no-assert", "Test without assertions", Low, QualityKind.Slop, Py, "Add an assertion for the behavior under test.");
    public static readonly QualityRule PyBareSuppression = R("py.bare-suppression", "Check silenced without a reason", Low, QualityKind.Quality, Py, "Name the rule and add the reason.");
    public static readonly QualityRule PyWrapper = R("py.meaningless-wrapper", "Wrapper adds nothing", Low, QualityKind.Slop, Py, "Call the wrapped function directly and delete the wrapper.");

    /// <summary>All rules, in declaration order.</summary>
    public static IReadOnlyList<QualityRule> All { get; } = typeof(QualityRules)
        .GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
        .Where(f => f.FieldType == typeof(QualityRule))
        .Select(f => (QualityRule)f.GetValue(null)!)
        .ToList();
}
