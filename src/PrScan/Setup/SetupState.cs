using Microsoft.Extensions.Options;
using PrScan.Auth;
using PrScan.Options;

namespace PrScan.Setup;

/// <summary>
/// Setup mode: sign-in is not configured from any source (and it is not Development with the dev sign-in switch). The app then
/// only serves /setup and /healthz; background work stays off. Read on every call, so tests that swap options see it.
/// </summary>
public sealed class SetupState(IOptions<PrScanOptions> options, IHostEnvironment env)
{
    /// <summary>Development with the dev sign-in switch: no Microsoft sign-in, no setup code, no first-Admin rule.</summary>
    public bool DevSignInOn => env.IsDevelopment() && options.Value.DevSignIn;

    public bool SetupMode => !options.Value.Entra.IsConfigured() && !(env.IsDevelopment() && options.Value.DevSignIn);

    /// <summary>Everything the worker, poller and hook need. Without it they stay idle.</summary>
    public bool AdoConfigured
    {
        get
        {
            var a = options.Value.Ado;
            return a.CollectionUrl.Length > 0 && a.Pat.Length > 0 && a.HookUser.Length > 0 && a.HookPassword.Length > 0;
        }
    }

    /// <summary>True when background work must not run (setup mode, or Azure DevOps not entered yet).</summary>
    public bool Idle => SetupMode || !AdoConfigured;
}

/// <summary>Restarts the application after settings changed. Replaced in tests so the host keeps running.</summary>
public interface IAppRestarter
{
    void Restart();
}

/// <summary>StopApplication after a short delay (so the response reaches the browser); IIS starts the app again on the next request.</summary>
public sealed class HostAppRestarter(IHostApplicationLifetime lifetime, ILogger<HostAppRestarter> log) : IAppRestarter
{
    public void Restart()
    {
        log.LogInformation("settings changed: restarting the application");
        _ = Task.Delay(TimeSpan.FromSeconds(1.5)).ContinueWith(_ => lifetime.StopApplication(), TaskScheduler.Default);
    }
}
