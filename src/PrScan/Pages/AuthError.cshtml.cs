using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace PrScan.Pages;

[AllowAnonymous]
public sealed class AuthErrorModel : PageModel
{
    public bool Config { get; private set; }
    public void OnGet(string? reason) => Config = reason == "config";
}
