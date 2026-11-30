using System.Net;
using System.Text;

namespace Threatwatch.Ingestion.Alerts;

/// <summary>A subject with a plain-text and an HTML body, so every client has something readable.</summary>
public record EmailContent(string Subject, string Text, string Html);

/// <summary>
/// Branded transactional emails. HTML uses inline styles and tables only, because mail clients ignore
/// most modern CSS. Every dynamic value is encoded, and links are limited to http(s).
/// </summary>
public static class EmailTemplates
{
    private const string Ink = "#14181f";
    private const string Muted = "#5b6472";
    // The app's primary color (--color-primary in web/src/app/globals.css). Mail clients ignore oklch and CSS
    // variables, so it is repeated here as plain hex; keep the two in step.
    private const string Accent = "#6366f1";

    public static EmailContent VerifyEmail(string name, string link) => Build(
        "Verify your Peregrinet email",
        "Confirm your address to get alerts by email.",
        $"Hi {name},",
        "Confirm your email address to receive Peregrinet alerts by email. The link works for 24 hours.",
        ("Verify email", link),
        "If you did not create this account you can ignore this message.");

    public static EmailContent PasswordReset(string name, string link) => Build(
        "Reset your Peregrinet password",
        "Use this link to choose a new password.",
        $"Hi {name},",
        "Someone asked to reset the password for your Peregrinet account. The link can be used once and expires within 24 hours.",
        ("Choose a new password", link),
        "If this was not you, ignore this message. Your password stays as it is.");

    public static EmailContent OrganizationInvite(string inviter, string organization, string role, string link) => Build(
        $"{inviter} invited you to {organization} on Peregrinet",
        $"Join {organization} to share projects and triage.",
        "You have been invited",
        $"{inviter} invited you to join {organization} as {role}. Members share projects, findings and triage decisions. The invitation works for 7 days.",
        ("Accept invitation", link),
        "Sign in, or create an account, with the address this message was sent to.");

    public static EmailContent PasswordChanged(string name, string settingsLink) => Build(
        "Your Peregrinet password was changed",
        "Your password was changed.",
        $"Hi {name},",
        "The password for your Peregrinet account was just changed, and other sessions were signed out.",
        ("Review your account", settingsLink),
        "If this was not you, reset your password right away.");

    public static EmailContent Alert(AlertMessage message)
    {
        var text = message.ToPlainText();
        var body = new StringBuilder();
        foreach (var item in message.Items)
        {
            body.Append("<tr><td style=\"padding:12px 0;border-top:1px solid #e6e8ec\">");
            body.Append(Link(item.Url, item.Title, bold: true));
            if (!string.IsNullOrEmpty(item.Summary))
            {
                body.Append("<div style=\"color:").Append(Muted).Append(";font-size:14px;margin-top:4px\">")
                    .Append(Enc(item.Summary)).Append("</div>");
            }

            body.Append("</td></tr>");
        }

        if (message.MoreCount > 0)
        {
            body.Append("<tr><td style=\"padding:12px 0;border-top:1px solid #e6e8ec;color:").Append(Muted)
                .Append("\">and ").Append(message.MoreCount).Append(" more.</td></tr>");
        }

        var footer = IsHttp(message.FooterUrl)
            ? $"<a href=\"{Enc(message.FooterUrl!)}\" style=\"color:{Muted}\">Manage your alerts</a>"
            : "";
        var html = Wrap(message.Subject, message.Items.FirstOrDefault()?.Title ?? message.Subject,
            $"<h1 style=\"font-size:20px;margin:0 0 12px\">{Enc(message.Subject)}</h1>"
            + $"<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\">{body}</table>",
            footer);
        return new EmailContent(message.Subject, text, html);
    }

    private static EmailContent Build(
        string subject, string preheader, string heading, string paragraph, (string Label, string Url) button, string footerNote)
    {
        var text = $"{heading}\n\n{paragraph}\n\n{button.Label}: {button.Url}\n\n{footerNote}\n\nPeregrinet";
        var html = Wrap(subject, preheader,
            $"<h1 style=\"font-size:20px;margin:0 0 12px\">{Enc(heading)}</h1>"
            + $"<p style=\"margin:0 0 20px;line-height:1.5\">{Enc(paragraph)}</p>"
            + (IsHttp(button.Url)
                ? $"<p style=\"margin:0 0 20px\"><a href=\"{Enc(button.Url)}\" style=\"background:{Accent};color:#fff;text-decoration:none;padding:12px 20px;border-radius:6px;display:inline-block;font-weight:600\">{Enc(button.Label)}</a></p>"
                  + $"<p style=\"margin:0 0 20px;color:{Muted};font-size:13px;word-break:break-all\">Or paste this link into your browser:<br>{Enc(button.Url)}</p>"
                : ""),
            Enc(footerNote));
        return new EmailContent(subject, text, html);
    }

    private static string Wrap(string title, string preheader, string content, string footer) =>
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">"
        + $"<title>{Enc(title)}</title></head>"
        + $"<body style=\"margin:0;background:#f4f5f7;font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:{Ink}\">"
        + $"<div style=\"display:none;max-height:0;overflow:hidden\">{Enc(preheader)}</div>"
        + "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\"><tr><td align=\"center\" style=\"padding:24px 12px\">"
        + "<table role=\"presentation\" width=\"560\" style=\"max-width:100%;background:#fff;border-radius:10px\" cellpadding=\"0\" cellspacing=\"0\">"
        + $"<tr><td style=\"padding:20px 28px 0;font-weight:700;font-size:16px;color:{Accent}\">Peregrinet</td></tr>"
        + $"<tr><td style=\"padding:16px 28px 24px\">{content}</td></tr>"
        + $"<tr><td style=\"padding:16px 28px;border-top:1px solid #e6e8ec;color:{Muted};font-size:12px;line-height:1.5\">{footer}</td></tr>"
        + "</table></td></tr></table></body></html>";

    private static string Link(string? url, string text, bool bold) =>
        IsHttp(url)
            ? $"<a href=\"{Enc(url!)}\" style=\"color:{Ink};text-decoration:none;{(bold ? "font-weight:600" : "")}\">{Enc(text)}</a>"
            : $"<span style=\"{(bold ? "font-weight:600" : "")}\">{Enc(text)}</span>";

    private static bool IsHttp(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https";

    private static string Enc(string value) => WebUtility.HtmlEncode(value);
}
