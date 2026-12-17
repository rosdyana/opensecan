using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace PrScan.Pages;

[AllowAnonymous]
public sealed class SignedOutModel : PageModel;
