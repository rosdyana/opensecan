using System.Security.Claims;
using PrScan.Data;
using PrScan.Setup;

namespace PrScan.Auth;

/// <summary>
/// What happens to a person who passed Microsoft sign-in: the users row is created or updated and the PrScan role comes from it
/// (Entra's roles claim is ignored). The first person to sign in with the setup proof while no Admin exists becomes Admin.
/// </summary>
public sealed class UserProvisioning(UserStore users, AuditStore audit, SetupCode code)
{
    /// <summary>The person's current role, or null when the account is disabled.</summary>
    public async Task<string?> SignInAsync(ClaimsPrincipal principal, bool setupProof, CancellationToken ct)
    {
        var oid = principal.OwnerId();
        var name = principal.FindFirst("preferred_username")?.Value is { Length: > 0 } u ? u : principal.FindFirst("name")?.Value is { Length: > 0 } n ? n : oid;
        var (row, first) = await users.SignInAsync(oid, name, setupProof, ct);
        if (first)
        {
            code.Delete();
            await audit.AddAsync($"{name} ({oid})", "first-admin", "became the first Admin through setup", ct);
        }
        return row.Disabled ? null : row.Role;
    }
}
