using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PrScan.Auth;

namespace PrScan.Pages.Setup;

/// <summary>Wizard step 5: where to go next.</summary>
[Authorize(Policy = Roles.AdminPolicy)]
public sealed class DoneModel : PageModel
{
    public void OnGet() { }
}
