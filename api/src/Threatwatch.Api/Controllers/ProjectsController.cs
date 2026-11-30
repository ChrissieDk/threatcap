using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Threatwatch.Api.Infrastructure;
using Threatwatch.Core.Entities;
using Threatwatch.Core.Enums;
using Threatwatch.Core.Projects;

namespace Threatwatch.Api.Controllers;

public record CreateProjectRequest(string? Name, List<ProjectFileInput>? Files, Guid? OrganizationId = null);

public record MoveProjectRequest(Guid? OrganizationId);

public record CreateTokenRequest(string? Name);

public record UpdateProjectFilesRequest(List<ProjectFileInput>? Files);

public record SetTriageRequest(string? Status, int? SnoozeDays, string? Note = null);

[ApiController]
[Route("api/v1/projects")]
[RequestSizeLimit(12_000_000)]
public class ProjectsController(
    ProjectService projects, TriageService triage, ProjectTokenService tokens, UserManager<UserAccount> users) : ControllerBase
{
    [HttpGet]
    public async Task<IActionResult> List(CancellationToken ct) =>
        Ok(await projects.ListAsync(CurrentUser.Id(User), ct));

    [HttpGet("overview")]
    public async Task<IActionResult> Overview([FromQuery] int top = 5, CancellationToken ct = default) =>
        Ok(await projects.OverviewAsync(CurrentUser.Id(User), top, ct));

    [HttpGet("supported-files")]
    public IActionResult SupportedFiles() => Ok(DependencyFileParser.SupportedFiles);

    [HttpGet("{id:guid}")]
    public async Task<IActionResult> Get(Guid id, CancellationToken ct)
    {
        var project = await projects.GetAsync(CurrentUser.Id(User), id, ct);
        return project is null ? NotFound() : Ok(project);
    }

    [HttpPost]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> Create([FromBody] CreateProjectRequest request, CancellationToken ct)
    {
        var (result, error) = await projects.CreateAsync(CurrentUser.Id(User), request.Name, request.Files, ct, request.OrganizationId, allowEmpty: request.Files is null);
        return error is not null
            ? ApiError.ToResult(ApiError.InvalidArgument(error), StatusCodes.Status400BadRequest)
            : Ok(result);
    }

    [HttpPut("{id:guid}/files")]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> UpdateFiles(Guid id, [FromBody] UpdateProjectFilesRequest request, CancellationToken ct)
    {
        var (result, error, found) = await projects.UpdateFilesAsync(CurrentUser.Id(User), id, request.Files, ct);
        if (!found) return NotFound();
        return error is not null
            ? ApiError.ToResult(ApiError.InvalidArgument(error), StatusCodes.Status400BadRequest)
            : Ok(result);
    }

    [HttpDelete("{id:guid}")]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct) =>
        await projects.DeleteAsync(CurrentUser.Id(User), id, ct) ? NoContent() : NotFound();

    [HttpPut("{id:guid}/findings/{vulnerabilityId:guid}/triage")]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> SetTriage(
        Guid id, Guid vulnerabilityId, [FromBody] SetTriageRequest request, CancellationToken ct)
    {
        if (!Enum.TryParse<TriageStatus>(request.Status, ignoreCase: true, out var status) || !Enum.IsDefined(status))
        {
            return ApiError.ToResult(
                ApiError.InvalidArgument("'status' must be Acknowledged, Snoozed or Ignored."), StatusCodes.Status400BadRequest);
        }

        var me = await users.GetUserAsync(User);
        var (error, found) = await triage.SetAsync(
            CurrentUser.Id(User), id, vulnerabilityId, status, request.SnoozeDays, ct, request.Note, me?.DisplayName);
        if (!found) return NotFound();
        return error is not null
            ? ApiError.ToResult(ApiError.InvalidArgument(error), StatusCodes.Status400BadRequest)
            : NoContent();
    }

    [HttpDelete("{id:guid}/findings/{vulnerabilityId:guid}/triage")]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> ClearTriage(Guid id, Guid vulnerabilityId, CancellationToken ct) =>
        await triage.ClearAsync(CurrentUser.Id(User), id, vulnerabilityId, ct) ? NoContent() : NotFound();

    [HttpPut("{id:guid}/organization")]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> Move(Guid id, [FromBody] MoveProjectRequest request, CancellationToken ct)
    {
        var (error, found) = await projects.MoveAsync(CurrentUser.Id(User), id, request.OrganizationId, ct);
        if (!found) return NotFound();
        return error is not null
            ? ApiError.ToResult(ApiError.InvalidArgument(error), StatusCodes.Status400BadRequest)
            : NoContent();
    }

    [HttpGet("{id:guid}/tokens")]
    public async Task<IActionResult> ListTokens(Guid id, CancellationToken ct)
    {
        var list = await tokens.ListAsync(CurrentUser.Id(User), id, ct);
        return list is null ? NotFound() : Ok(list);
    }

    [HttpPost("{id:guid}/tokens")]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> CreateToken(Guid id, [FromBody] CreateTokenRequest request, CancellationToken ct)
    {
        var (created, error, found) = await tokens.CreateAsync(CurrentUser.Id(User), id, request.Name, ct);
        if (!found) return NotFound();
        return error is not null
            ? ApiError.ToResult(ApiError.InvalidArgument(error), StatusCodes.Status400BadRequest)
            : Ok(created);
    }

    [HttpDelete("{id:guid}/tokens/{tokenId:guid}")]
    [RequireBrowserHeader]
    [EnableRateLimiting("writes")]
    public async Task<IActionResult> RevokeToken(Guid id, Guid tokenId, CancellationToken ct) =>
        await tokens.RevokeAsync(CurrentUser.Id(User), id, tokenId, ct) ? NoContent() : NotFound();
}
