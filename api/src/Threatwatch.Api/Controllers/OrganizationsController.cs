using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;
using Threatwatch.Api.Infrastructure;
using Threatwatch.Core.Alerts;
using Threatwatch.Core.Entities;
using Threatwatch.Core.Enums;
using Threatwatch.Core.Organizations;
using Threatwatch.Ingestion.Alerts;

namespace Threatwatch.Api.Controllers;

public record CreateOrganizationRequest(string? Name);

public record InviteRequest(string? Email, string? Role);

public record SetRoleRequest(string? Role);

public record AcceptInviteRequest(string? Token);

[ApiController]
[Route("api/v1/organizations")]
public class OrganizationsController(
    OrganizationService organizations,
    UserManager<UserAccount> users,
    SmtpMailer mailer,
    IOptions<AlertOptions> alertOptions,
    ILogger<OrganizationsController> logger) : ControllerBase
{
    [HttpGet]
    public async Task<IActionResult> List(CancellationToken ct) =>
        Ok(await organizations.ListAsync(CurrentUser.Id(User), ct));

    [HttpPost]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> Create([FromBody] CreateOrganizationRequest request, CancellationToken ct) =>
        ToResult(await organizations.CreateAsync(CurrentUser.Id(User), request.Name, ct));

    [HttpGet("{id:guid}")]
    public async Task<IActionResult> Get(Guid id, CancellationToken ct)
    {
        var org = await organizations.GetAsync(CurrentUser.Id(User), id, ct);
        return org is null ? NotFound() : Ok(org);
    }

    [HttpPut("{id:guid}")]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> Rename(Guid id, [FromBody] CreateOrganizationRequest request, CancellationToken ct) =>
        ToNoContent(await organizations.RenameAsync(CurrentUser.Id(User), id, request.Name, ct));

    [HttpDelete("{id:guid}")]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct) =>
        ToNoContent(await organizations.DeleteAsync(CurrentUser.Id(User), id, ct));

    [HttpPost("{id:guid}/invites")]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> Invite(Guid id, [FromBody] InviteRequest request, CancellationToken ct)
    {
        if (!Enum.TryParse<OrganizationRole>(request.Role ?? "Member", ignoreCase: true, out var role) || !Enum.IsDefined(role))
        {
            return ApiError.ToResult(ApiError.InvalidArgument("'role' must be Member or Admin."), StatusCodes.Status400BadRequest);
        }

        var result = await organizations.InviteAsync(CurrentUser.Id(User), id, request.Email, role, ct);
        if (result.Outcome != OrgOutcome.Ok) return ToResult(result);

        var created = result.Value!;
        var link = $"{alertOptions.Value.WebBaseUrl.TrimEnd('/')}/invite/{created.Secret}";
        var emailed = false;
        if (mailer.IsConfigured)
        {
            var me = await users.GetUserAsync(User);
            try
            {
                await mailer.SendAsync(
                    created.Invite.Email,
                    EmailTemplates.OrganizationInvite(me?.DisplayName ?? "A teammate", created.OrganizationName, created.Invite.Role.ToString().ToLowerInvariant(), link),
                    ct);
                emailed = true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // The link is still returned, so the inviter can share it by hand.
                logger.LogWarning(ex, "Could not email an organisation invitation.");
            }
        }

        return Ok(new { created.Invite, Link = link, Emailed = emailed });
    }

    [HttpDelete("{id:guid}/invites/{inviteId:guid}")]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> RevokeInvite(Guid id, Guid inviteId, CancellationToken ct) =>
        ToNoContent(await organizations.RevokeInviteAsync(CurrentUser.Id(User), id, inviteId, ct));

    [HttpGet("invites/{token}")]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> PreviewInvite(string token, CancellationToken ct) =>
        ToResult(await organizations.PreviewInviteAsync(CurrentUser.Id(User), token, ct));

    [HttpPost("invites/accept")]
    [RequireBrowserHeader]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> AcceptInvite([FromBody] AcceptInviteRequest request, CancellationToken ct) =>
        ToResult(await organizations.AcceptInviteAsync(CurrentUser.Id(User), request.Token, ct));

    [HttpPut("{id:guid}/members/{userId:guid}")]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> SetRole(Guid id, Guid userId, [FromBody] SetRoleRequest request, CancellationToken ct)
    {
        if (!Enum.TryParse<OrganizationRole>(request.Role, ignoreCase: true, out var role) || !Enum.IsDefined(role))
        {
            return ApiError.ToResult(ApiError.InvalidArgument("'role' must be Member or Admin."), StatusCodes.Status400BadRequest);
        }

        return ToNoContent(await organizations.SetRoleAsync(CurrentUser.Id(User), id, userId, role, ct));
    }

    [HttpDelete("{id:guid}/members/{userId:guid}")]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> RemoveMember(Guid id, Guid userId, CancellationToken ct) =>
        ToNoContent(await organizations.RemoveMemberAsync(CurrentUser.Id(User), id, userId, ct));

    private IActionResult ToResult<T>(OrgResult<T> result) => result.Outcome switch
    {
        OrgOutcome.Ok => Ok(result.Value),
        OrgOutcome.NotFound => NotFound(),
        OrgOutcome.Forbidden => ApiError.ToResult(new ApiError("forbidden", result.Error ?? "You do not have permission to do that."), StatusCodes.Status403Forbidden),
        _ => ApiError.ToResult(ApiError.InvalidArgument(result.Error ?? "Invalid request."), StatusCodes.Status400BadRequest),
    };

    private IActionResult ToNoContent(OrgResult<bool> result) =>
        result.Outcome == OrgOutcome.Ok ? NoContent() : ToResult(result);
}
