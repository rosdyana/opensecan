using System.Text;

namespace PrScan.Git;

public sealed record GitRemote(string Url, bool AllowFileProtocol = false);

/// <summary>Maps an Azure DevOps repository to a git remote. The only seam that tests replace.</summary>
public interface IGitRemoteResolver
{
    GitRemote Resolve(string project, string repoId);
}

/// <summary>Production resolver: always https, built from the configured collection, never from PR content.</summary>
public sealed class AdoGitRemoteResolver(string collectionUrl) : IGitRemoteResolver
{
    public GitRemote Resolve(string project, string repoId) =>
        new($"{collectionUrl.TrimEnd('/')}/{Uri.EscapeDataString(project)}/_git/{Uri.EscapeDataString(repoId)}");
}

/// <summary>Builds the complete environment for one git call. Nothing is inherited from the service process.</summary>
public static class GitEnvironment
{
    public static Dictionary<string, string> Build(string dataDirectory, string collectionUrl, string pat, GitRemote? remote)
    {
        var home = Path.Combine(dataDirectory, "githome");
        var emptyHooks = Path.Combine(dataDirectory, "emptyhooks");
        Directory.CreateDirectory(home);
        Directory.CreateDirectory(emptyHooks);

        var env = new Dictionary<string, string>
        {
            ["PATH"] = Environment.GetEnvironmentVariable("PATH") ?? "",
            ["HOME"] = home,
            ["USERPROFILE"] = home,
            ["XDG_CONFIG_HOME"] = home,
            ["GIT_CONFIG_NOSYSTEM"] = "1",
            ["GIT_CONFIG_GLOBAL"] = Path.Combine(home, "gitconfig"),
            ["GIT_TERMINAL_PROMPT"] = "0",
            ["GIT_LFS_SKIP_SMUDGE"] = "1",
            ["GIT_OPTIONAL_LOCKS"] = "0",
            ["GIT_ASKPASS"] = "",
            ["LC_ALL"] = "C",
        };
        foreach (var k in new[] { "SystemRoot", "TEMP", "TMP", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR" })
            if (Environment.GetEnvironmentVariable(k) is { Length: > 0 } v) env[k] = v;

        List<(string, string)> cfg =
        [
            ("core.hooksPath", emptyHooks),
            ("credential.helper", ""),
            ("http.followRedirects", "false"),
            ("core.quotePath", "false"),
            ("core.fsmonitor", "false"),
            ("gc.auto", "0"),
            ("submodule.recurse", "false"),
            ("fetch.recurseSubmodules", "false"),
            ("protocol.allow", "never"),
            ("protocol.https.allow", "always"),
        ];
        if (remote is { AllowFileProtocol: true }) cfg.Add(("protocol.file.allow", "always"));
        if (OperatingSystem.IsWindows()) cfg.Add(("http.sslBackend", "schannel"));

        if (remote is not null && AuthHeader(remote.Url, collectionUrl, pat) is { } header)
            cfg.Add((HeaderKey(remote.Url), header));

        env["GIT_CONFIG_COUNT"] = cfg.Count.ToString();
        for (var i = 0; i < cfg.Count; i++)
        {
            env[$"GIT_CONFIG_KEY_{i}"] = cfg[i].Item1;
            env[$"GIT_CONFIG_VALUE_{i}"] = cfg[i].Item2;
        }
        return env;
    }

    /// <summary>Only when scheme, host and port equal the collection's; any other remote gets no credentials.</summary>
    public static string? AuthHeader(string remoteUrl, string collectionUrl, string pat)
    {
        if (!Uri.TryCreate(remoteUrl, UriKind.Absolute, out var r) || !Uri.TryCreate(collectionUrl, UriKind.Absolute, out var c))
            return null;
        if (r.Scheme != c.Scheme || !string.Equals(r.Host, c.Host, StringComparison.OrdinalIgnoreCase) || r.Port != c.Port)
            return null;
        return "Authorization: Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(":" + pat));
    }

    // URL-scoped key as a second guard next to the host check above.
    private static string HeaderKey(string remoteUrl)
    {
        var u = new Uri(remoteUrl);
        return $"http.{u.Scheme}://{u.Host}{(u.IsDefaultPort ? "" : ":" + u.Port)}/.extraHeader";
    }
}
