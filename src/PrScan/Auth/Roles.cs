using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;

namespace PrScan.Auth;

/// <summary>
/// The three PrScan roles and the policies built on them. A person's role lives in the users table (set by an Admin under
/// /admin/users); the "roles" claim only exists on the principals PrScan itself builds, and Entra's own roles claim is ignored.
/// </summary>
public static class Roles
{
    public const string Admin = "Admin", Reviewer = "Reviewer", Viewer = "Viewer";
    public const string RoleClaim = "roles";

    public static readonly string[] All = [Viewer, Reviewer, Admin];

    public const string ViewPolicy = "View", ReviewPolicy = "Review", AdminPolicy = "Admin";
    /// <summary>The /mcp endpoint: personal access token only (never the cookie), View role.</summary>
    public const string McpPolicy = "Mcp";

    public static bool InAny(this ClaimsPrincipal user, params string[] roles) =>
        user.Claims.Any(c => c.Type == RoleClaim && roles.Contains(c.Value, StringComparer.Ordinal));

    public static bool CanView(this ClaimsPrincipal user) => user.InAny(Viewer, Reviewer, Admin);
    public static bool CanReview(this ClaimsPrincipal user) => user.InAny(Reviewer, Admin);
    public static bool IsAdmin(this ClaimsPrincipal user) => user.InAny(Admin);

    /// <summary>Who to put in the audit log: sign-in name, never a secret.</summary>
    public static string Actor(this ClaimsPrincipal user) =>
        user.FindFirstValue("preferred_username") ?? user.FindFirstValue("name") ?? user.FindFirstValue("sub") ?? "unknown";

    /// <summary>Audit actor: the display name plus the Entra object id, which cannot be changed by the user (preferred_username can).</summary>
    public static string AuditActor(this ClaimsPrincipal user) =>
        user.FindFirstValue("oid") is { Length: > 0 } oid ? $"{user.Actor()} ({oid})" : user.Actor();

    /// <summary>Stable owner key of a person for tokens: the Entra object id, else the subject, else the name.</summary>
    public static string OwnerId(this ClaimsPrincipal user) =>
        user.FindFirstValue("oid") is { Length: > 0 } oid ? oid : user.FindFirstValue("sub") is { Length: > 0 } sub ? sub : user.Actor();

    /// <summary>Highest role first, for display.</summary>
    public static string RoleLabel(this ClaimsPrincipal user) =>
        user.IsAdmin() ? Admin : user.CanReview() ? Reviewer : user.CanView() ? Viewer : "none";

    public static void AddPolicies(AuthorizationOptions o)
    {
        // Checks the claim values directly, so it does not depend on the identity's role claim type.
        o.AddPolicy(ViewPolicy, p => p.RequireAuthenticatedUser().RequireAssertion(c => c.User.CanView()));
        o.AddPolicy(ReviewPolicy, p => p.RequireAuthenticatedUser().RequireAssertion(c => c.User.CanReview()));
        o.AddPolicy(AdminPolicy, p => p.RequireAuthenticatedUser().RequireAssertion(c => c.User.IsAdmin()));
        o.AddPolicy(McpPolicy, p => p.AddAuthenticationSchemes(PatHandler.SchemeName).RequireAuthenticatedUser().RequireAssertion(c => c.User.CanView()));
        o.FallbackPolicy = o.GetPolicy(ViewPolicy);
    }
}
