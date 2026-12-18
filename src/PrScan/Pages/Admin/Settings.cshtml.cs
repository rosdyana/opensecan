using Microsoft.AspNetCore.Authorization;
using PrScan.Auth;
using PrScan.Pages.Setup;
using PrScan.Setup;

namespace PrScan.Pages.Admin;

/// <summary>The setup steps again, any time: sign-in (secret write-only), AI providers, Azure DevOps.</summary>
[Authorize(Policy = Roles.AdminPolicy)]
public sealed class SettingsModel(SettingsEditor editor, ISetupProbes probes) : SettingsPageBase(editor, probes);
