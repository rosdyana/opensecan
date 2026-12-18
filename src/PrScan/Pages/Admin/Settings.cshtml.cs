using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using PrScan.Auth;
using PrScan.Notifications;
using PrScan.Pages.Setup;
using PrScan.Setup;

namespace PrScan.Pages.Admin;

[Authorize(Policy = Roles.AdminPolicy)]
public sealed class SettingsModel(SettingsEditor editor, ISetupProbes probes) : SettingsPageBase(editor, probes)
{
    [BindProperty] public SmtpForm Smtp { get; set; } = new();
    public string? SmtpTestMessage { get; private set; }
    public bool SmtpTestOk { get; private set; }
    private bool _smtpPosted;

    /// <summary>What the email form shows: the typed values after an email post, the current settings otherwise.</summary>
    public SmtpForm SmtpShown
    {
        get
        {
            if (!_smtpPosted) return Editor.SmtpFromOptions();
            Smtp.HasPassword = Editor.SmtpFromOptions().HasPassword;
            return Smtp;
        }
    }

    public async Task<IActionResult> OnPostSmtpAsync(CancellationToken ct)
    {
        _smtpPosted = true;
        var r = await Editor.SaveSmtpAsync(Smtp, User.AuditActor(), ct);
        Errors.AddRange(r.Errors);
        if (r.Ok && !r.Saved) Errors.Add("Nothing changed.");
        if (r.Saved) _smtpPosted = false;
        SmtpSaved = r.Saved;
        return Page();
    }

    public bool SmtpSaved { get; private set; }

    public async Task<IActionResult> OnPostTestSmtpAsync(CancellationToken ct)
    {
        _smtpPosted = true;
        var (o, error) = Editor.SmtpForTest(Smtp);
        var (list, errors) = Addresses.Parse(Smtp.TestTo);
        if (o is null) { SmtpTestMessage = error; return Page(); }
        if (errors.Count > 0 || list.Count != 1) { SmtpTestMessage = "Enter one email address to send the test to."; return Page(); }
        try
        {
            await SmtpMailer.SendAsync(o, list, "[PrScan] Test message", "This is a test message from PrScan. If you can read it, email notifications can be sent.\n", ct);
            SmtpTestOk = true;
            SmtpTestMessage = "The test email was sent to " + list[0] + ". Save to keep these settings.";
        }
        catch (NotifyException e) { SmtpTestMessage = "The test email failed: " + e.Message + "."; }
        return Page();
    }
}
