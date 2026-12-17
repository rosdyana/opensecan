using PrScan.Ado;
using PrScan.Ai;
using PrScan.Data;
using PrScan.Git;

namespace PrScan.Scanning;

public sealed record HealthItem(string Name, bool Ok, string Detail);

/// <summary>Checks behind the health page. Details are short and never contain secrets.</summary>
public sealed class HealthService(IAdoClient ado, GitService git, IProviderRegistry providers, ScanStore scans, Db db, WorkerStatus worker, TimeProvider time)
{
    public async Task<List<HealthItem>> CheckAsync(CancellationToken ct)
    {
        List<HealthItem> items = [];
        await Try("Database", async () => { await using var c = await db.OpenAsync(ct); return "open"; });
        await Try("Azure DevOps", async () => "signed in as " + ((await ado.GetSelfAsync(ct)).DisplayName ?? "bot"));
        await Try("Git", async () => { await git.CheckAsync(ct); return "git runs"; });
        await Try("Queue", async () => $"{await scans.CountAsync(ScanStatus.Queued, ct)} queued, {await scans.CountAsync(ScanStatus.Running, ct)} running");
        await Try("Worker", () =>
        {
            var last = worker.LastLoopAt;
            if (last is null) throw new InvalidOperationException("this process has not run the worker loop (another process may hold the lock)");
            var age = time.GetUtcNow() - last.Value;
            return age < TimeSpan.FromMinutes(1) ? Task.FromResult($"last loop {last:O}") : throw new InvalidOperationException($"last loop {last:O} is {age.TotalSeconds:F0}s old");
        });
        foreach (var p in providers.All())
            await Try($"Provider {p.Name}", async () => { await p.CheckAsync(ct); return p.Model; });
        return items;

        async Task Try(string name, Func<Task<string>> f)
        {
            try { items.Add(new(name, true, await f())); }
            catch (Exception e) when (e is AdoException or LlmException or GitException) { items.Add(new(name, false, e.Message)); }
            catch (Exception e) when (e is not OperationCanceledException) { items.Add(new(name, false, e.GetType().Name)); }
        }
    }
}
