using Microsoft.AspNetCore.Authorization;
using PrScan.Auth;
using PrScan.Setup;

namespace PrScan.Pages.Setup;

/// <summary>Wizard step 3: AI providers.</summary>
[Authorize(Policy = Roles.AdminPolicy)]
public sealed class AiModel(SettingsEditor editor, ISetupProbes probes) : SettingsPageBase(editor, probes)
{
    public override string NextPage => "/Setup/Ado";
    public override string NextLabel => "Next: Azure DevOps";
}
