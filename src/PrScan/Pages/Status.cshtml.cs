using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PrScan.Auth;

namespace PrScan.Pages;

/// <summary>Shown when a request ends in 400, 403 or 404. Plain text only; nothing from the request is echoed.</summary>
[AllowAnonymous]
[IgnoreAntiforgeryToken]
public sealed class StatusModel : PageModel
{
    public string Heading { get; private set; } = "Error";
    public string Text { get; private set; } = "Something went wrong.";

    public void OnGet(int code) => Fill(code);
    public void OnPost(int code) => Fill(code);

    private void Fill(int code)
    {
        // Re-executed pages start with status 200; keep the original status of the failed request.
        if (HttpContext.Features.Get<Microsoft.AspNetCore.Diagnostics.IStatusCodeReExecuteFeature>() is not null && code is >= 400 and <= 599)
            Response.StatusCode = code;
        switch (code)
        {
            case 403 when User.Identity?.IsAuthenticated == true && !User.CanView():
                (Heading, Text) = ("No access", "You are signed in, but your account has no PrScan role. Ask an administrator to assign you the Viewer, Reviewer or Admin app role in Microsoft Entra, then sign in again.");
                break;
            case 403:
                (Heading, Text) = ("Not allowed", "Your role does not allow this.");
                break;
            case 404:
                (Heading, Text) = ("Not found", "This page does not exist.");
                break;
            case 400:
                (Heading, Text) = ("Request rejected", "The request could not be checked. Go back, reload the page and try again.");
                break;
        }
    }
}
