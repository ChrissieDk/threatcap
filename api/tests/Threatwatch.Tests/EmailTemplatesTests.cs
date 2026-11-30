using Threatwatch.Ingestion.Alerts;

namespace Threatwatch.Tests;

public class EmailTemplatesTests
{
    [Fact]
    public void EmailsUseTheAppAccentColor()
    {
        var html = EmailTemplates.VerifyEmail("Sam", "https://peregrinet.com/verify-email?uid=1&token=abc").Html;

        Assert.Contains("#6366f1", html);          // the button and the wordmark
        Assert.DoesNotContain("#c2410c", html);    // the old orange
    }
}
