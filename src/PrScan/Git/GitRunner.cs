using System.Diagnostics;
using System.Text;

namespace PrScan.Git;

public sealed record GitCommand(
    IReadOnlyList<string> Args, IReadOnlyDictionary<string, string> Env, TimeSpan Timeout, long MaxOutputBytes,
    string? WorkingDirectory = null);

public sealed record GitResult(int ExitCode, byte[] Stdout, string Stderr, bool Truncated)
{
    public string StdoutText => Encoding.UTF8.GetString(Stdout);
}

/// <summary>Short, secret-free message.</summary>
public sealed class GitException(string message) : Exception(message);

/// <summary>Raised when the fetched source commit is not the one the PR points at any more.</summary>
public sealed class OutdatedCommitException() : Exception("the pull request source moved while it was being fetched");

public interface IGitRunner
{
    Task<GitResult> RunAsync(GitCommand command, CancellationToken ct);
}

/// <summary>
/// Starts git with an argument list (never a shell) and exactly the environment given: nothing is inherited.
/// Output is capped and the whole process tree is killed on timeout or cancel.
/// </summary>
public sealed class ProcessGitRunner : IGitRunner
{
    private const int StderrCap = 64 * 1024;

    public async Task<GitResult> RunAsync(GitCommand command, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(OperatingSystem.IsWindows() ? "git.exe" : "git")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = command.WorkingDirectory ?? Directory.GetCurrentDirectory(),
            StandardOutputEncoding = Encoding.UTF8,
        };
        foreach (var a in command.Args) psi.ArgumentList.Add(a);
        psi.Environment.Clear();
        foreach (var (k, v) in command.Env) psi.Environment[k] = v;

        using var proc = new Process { StartInfo = psi };
        try { proc.Start(); }
        catch (Exception) { throw new GitException("git could not be started"); }
        proc.StandardInput.Close();

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(command.Timeout);

        var truncated = false;
        var stdout = new MemoryStream();
        var stderr = new MemoryStream();
        async Task Pump(Stream from, MemoryStream to, long cap, bool isOut)
        {
            var buf = new byte[16 * 1024];
            int n;
            while ((n = await from.ReadAsync(buf, timeout.Token)) > 0)
            {
                var room = cap - to.Length;
                if (room > 0) to.Write(buf, 0, (int)Math.Min(room, n));
                if (n > room && isOut)
                {
                    truncated = true;
                    Kill(proc);
                    return;
                }
            }
        }

        try
        {
            var o = Pump(proc.StandardOutput.BaseStream, stdout, command.MaxOutputBytes, true);
            var e = Pump(proc.StandardError.BaseStream, stderr, StderrCap, false);
            await Task.WhenAll(o, e);
            await proc.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            Kill(proc);
            if (ct.IsCancellationRequested) throw;
            throw new GitException("git timed out");
        }

        return new GitResult(truncated ? -1 : proc.ExitCode, stdout.ToArray(), Encoding.UTF8.GetString(stderr.ToArray()), truncated);
    }

    private static void Kill(Process p)
    {
        try { if (!p.HasExited) p.Kill(entireProcessTree: true); } catch { /* already gone */ }
    }
}
