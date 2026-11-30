using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;
using Threatwatch.Core.Alerts;
using Threatwatch.Core.Entities;
using Threatwatch.Core.Identity;
using Threatwatch.Ingestion.Workers;

namespace Threatwatch.Api.Controllers;

/// <summary>Bound to the <c>GitHub</c> section. Sign-in with GitHub is off until both values are set.</summary>
public class GitHubAuthOptions
{
    public string? ClientId { get; set; }
    public string? ClientSecret { get; set; }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(ClientId) && !string.IsNullOrWhiteSpace(ClientSecret);
}

/// <summary>
/// "Sign in with GitHub". Only the profile and verified email are read (no repository access). Both
/// endpoints are plain browser navigations, so they redirect back to the web app instead of returning JSON.
/// </summary>
[ApiController]
[Route("api/v1/auth/github")]
[AllowAnonymous]
[EnableRateLimiting("auth")]
public class GitHubAuthController(
    UserManager<UserAccount> users,
    SignInManager<UserAccount> signIn,
    IngestionRunner ingestion,
    IHttpClientFactory httpFactory,
    IOptions<GitHubAuthOptions> options,
    IOptions<RegistrationOptions> registration,
    IOptions<AlertOptions> alertOptions,
    ILogger<GitHubAuthController> logger) : ControllerBase
{
    public const string HttpClientName = "github";
    private const string StateCookie = "peregrinet.oauth";
    private const string LoginProvider = "GitHub";

    private string WebBase => alertOptions.Value.WebBaseUrl.TrimEnd('/');

    [HttpGet("start")]
    public IActionResult Start()
    {
        if (!options.Value.IsConfigured) return NotFound();

        var state = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        Response.Cookies.Append(StateCookie, state, new CookieOptions
        {
            HttpOnly = true,
            Secure = !Request.Host.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase),
            SameSite = SameSiteMode.Lax,
            MaxAge = TimeSpan.FromMinutes(10),
            Path = "/",
        });

        var query = new Dictionary<string, string?>
        {
            ["client_id"] = options.Value.ClientId,
            ["redirect_uri"] = $"{WebBase}/api/v1/auth/github/callback",
            ["scope"] = "read:user user:email",
            ["state"] = state,
            ["allow_signup"] = "true",
        };
        return Redirect(Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString("https://github.com/login/oauth/authorize", query));
    }

    [HttpGet("callback")]
    public async Task<IActionResult> Callback([FromQuery] string? code, [FromQuery] string? state, CancellationToken ct)
    {
        if (!options.Value.IsConfigured) return NotFound();

        var expected = Request.Cookies[StateCookie];
        Response.Cookies.Delete(StateCookie, new CookieOptions { Path = "/" });
        if (string.IsNullOrEmpty(expected) || string.IsNullOrEmpty(state) || string.IsNullOrEmpty(code) || code.Length > 200
            || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(state)))
        {
            return Fail("github_state");
        }

        GitHubProfile? profile;
        try
        {
            profile = await FetchProfileAsync(code, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "GitHub sign-in failed while talking to GitHub.");
            return Fail("github_unavailable");
        }

        if (profile is null) return Fail("github_no_verified_email");

        var user = await users.FindByLoginAsync(LoginProvider, profile.Id);
        if (user is null)
        {
            user = await users.FindByEmailAsync(profile.Email);
            if (user is null)
            {
                if (!registration.Value.RegistrationOpen || registration.Value.HasInviteCode) return Fail("registration_closed");

                user = new UserAccount
                {
                    Id = Guid.NewGuid(),
                    UserName = profile.Email,
                    Email = profile.Email,
                    EmailConfirmed = true,
                    DisplayName = AccountRules.NormalizeDisplayName(profile.Name, profile.Email),
                    CreatedAt = DateTimeOffset.UtcNow,
                    LockoutEnabled = true,
                };
                if (!(await users.CreateAsync(user)).Succeeded) return Fail("github_failed");
            }
            else if (!user.EmailConfirmed)
            {
                // Someone may have registered this address with a password they chose before its owner arrived.
                // GitHub has verified the address, so confirm it and drop that password.
                user.EmailConfirmed = true;
                await users.UpdateAsync(user);
                if (await users.HasPasswordAsync(user)) await users.RemovePasswordAsync(user);
                await users.UpdateSecurityStampAsync(user);
            }

            if (!(await users.AddLoginAsync(user, new UserLoginInfo(LoginProvider, profile.Id, LoginProvider))).Succeeded)
            {
                return Fail("github_failed");
            }
        }

        if (await users.IsLockedOutAsync(user)) return Fail("locked");

        await signIn.SignInAsync(user, isPersistent: true);
        ingestion.RequestSync();
        return Redirect($"{WebBase}/");
    }

    private IActionResult Fail(string code) => Redirect($"{WebBase}/login?error={code}");

    private async Task<GitHubProfile?> FetchProfileAsync(string code, CancellationToken ct)
    {
        var http = httpFactory.CreateClient(HttpClientName);

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, "https://github.com/login/oauth/access_token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = options.Value.ClientId!,
                ["client_secret"] = options.Value.ClientSecret!,
                ["code"] = code,
                ["redirect_uri"] = $"{WebBase}/api/v1/auth/github/callback",
            }),
        };
        tokenRequest.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var tokenResponse = await http.SendAsync(tokenRequest, ct);
        tokenResponse.EnsureSuccessStatusCode();
        var token = (await tokenResponse.Content.ReadFromJsonAsync<GitHubToken>(ct))?.AccessToken;
        if (string.IsNullOrEmpty(token)) return null;

        async Task<T?> Get<T>(string url)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            using var response = await http.SendAsync(request, ct);
            response.EnsureSuccessStatusCode();
            return await response.Content.ReadFromJsonAsync<T>(ct);
        }

        var user = await Get<GitHubUser>("https://api.github.com/user");
        var emails = await Get<List<GitHubEmail>>("https://api.github.com/user/emails");
        // Only a verified primary address may identify the account.
        var primary = emails?.FirstOrDefault(e => e is { Primary: true, Verified: true });
        if (user is null || primary is null || !AccountRules.IsValidEmail(primary.Email)) return null;
        return new GitHubProfile(user.Id.ToString(), primary.Email.Trim(), user.Name ?? user.Login);
    }

    private sealed record GitHubProfile(string Id, string Email, string? Name);

    private sealed record GitHubToken([property: JsonPropertyName("access_token")] string? AccessToken);

    private sealed record GitHubUser(
        [property: JsonPropertyName("id")] long Id,
        [property: JsonPropertyName("login")] string? Login,
        [property: JsonPropertyName("name")] string? Name);

    private sealed record GitHubEmail(
        [property: JsonPropertyName("email")] string Email,
        [property: JsonPropertyName("primary")] bool Primary,
        [property: JsonPropertyName("verified")] bool Verified);
}
