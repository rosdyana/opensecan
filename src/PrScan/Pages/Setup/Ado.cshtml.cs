using Microsoft.AspNetCore.Authorization;
using PrScan.Auth;
using PrScan.Setup;

namespace PrScan.Pages.Setup;

/// <summary>Wizard step 4: Azure DevOps.</summary>
[Authorize(Policy = Roles.AdminPolicy)]
public sealed class AdoModel(SettingsEditor editor, ISetupProbes probes) : SettingsPageBase(editor, probes)
{
    public override string NextPage => "/Setup/Done";
    public override string NextLabel => "Next: finish";
}
