using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PrScan.Auth;
using PrScan.Data;

namespace PrScan.Pages.Admin;

/// <summary>Everyone who has signed in, with their PrScan role. An Admin changes roles and disables people; the last enabled Admin is protected.</summary>
[Authorize(Policy = Roles.AdminPolicy)]
public sealed class UsersModel(UserStore users, AuditStore audit) : PageModel
{
    public List<UserRow> Rows { get; private set; } = [];
    public string Me => User.OwnerId();

    public async Task OnGetAsync(CancellationToken ct) => Rows = await users.ListAsync(ct);

    public async Task<IActionResult> OnPostRoleAsync(string oid, string role, CancellationToken ct)
    {
        var result = await users.SetRoleAsync(oid, role, ct);
        if (result == UserChange.Ok) await audit.AddAsync(User.AuditActor(), "user-role", $"user: {oid}, role: {role}", ct);
        return RedirectToPage("/Admin/Users", new { msg = Notice(result, "role-changed") });
    }

    public async Task<IActionResult> OnPostDisableAsync(string oid, bool disabled, CancellationToken ct)
    {
        var result = await users.SetDisabledAsync(oid, disabled, ct);
        if (result == UserChange.Ok) await audit.AddAsync(User.AuditActor(), disabled ? "user-disable" : "user-enable", $"user: {oid}", ct);
        return RedirectToPage("/Admin/Users", new { msg = Notice(result, disabled ? "user-disabled" : "user-enabled") });
    }

    private static string Notice(UserChange r, string ok) => r switch
    {
        UserChange.Ok => ok,
        UserChange.LastAdmin => "last-admin",
        _ => "user-missing",
    };
}
