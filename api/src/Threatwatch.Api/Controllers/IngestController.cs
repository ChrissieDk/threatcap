using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Threatwatch.Api.Infrastructure;
using Threatwatch.Core.Projects;

namespace Threatwatch.Api.Controllers;

public record PushRequest(List<ProjectFileInput>? Files, bool? Replace, string? Source);

/// <summary>
/// Lets a CI job keep a project current with a project token instead of a login: no repository access,
/// just the dependency file. Reached through the web app at /api/ingest, which forwards the token.
/// </summary>
[ApiController]
[Route("api/v1/ingest")]
[AllowAnonymous]
[RequestSizeLimit(12_000_000)]
public class IngestController(ProjectTokenService tokens, ProjectService projects) : ControllerBase
{
    public const string TokenHeader = "X-Project-Token";

    /// <summary>
    /// JSON body <c>{ "files": [{ "name", "content" }], "replace": true, "source": "ci" }</c>, or a single raw
    /// file as the body with <c>?name=package-lock.json</c>, or a multipart form with one or more files. With
    /// <c>?fail_on=critical|high|exploited</c> the response is 422 when the project has such a finding.
    /// </summary>
    [HttpPut]
    [HttpPost]
    [DisableFormValueProvider]
    [EnableRateLimiting("ingest")]
    public async Task<IActionResult> Push(
        [FromQuery] string? name, [FromQuery] string? source, [FromQuery] bool? replace,
        [FromQuery(Name = "fail_on")] string? failOn, CancellationToken ct)
    {
        if (failOn is not null && !FailOnValues.Contains(failOn.ToLowerInvariant()))
        {
            return ApiError.ToResult(
                ApiError.Validation("fail_on must be 'critical', 'high' or 'exploited'."), StatusCodes.Status400BadRequest);
        }

        var project = await tokens.AuthenticateAsync(Request.Headers[TokenHeader].ToString(), ct);
        if (project is null)
        {
            return ApiError.ToResult(
                new ApiError("unauthorized", "That project token is not valid. It may have been revoked."),
                StatusCodes.Status401Unauthorized);
        }

        List<ProjectFileInput> files;
        var pushReplace = replace;
        var pushSource = source;
        if (Request.ContentType?.StartsWith("application/json", StringComparison.OrdinalIgnoreCase) == true)
        {
            PushRequest? body;
            try
            {
                body = await Request.ReadFromJsonAsync<PushRequest>(ct);
            }
            catch (System.Text.Json.JsonException)
            {
                return ApiError.ToResult(ApiError.Validation("The request body is not valid JSON."), StatusCodes.Status400BadRequest);
            }

            files = body?.Files ?? [];
            pushReplace ??= body?.Replace;
            pushSource ??= body?.Source;
        }
        else if (Request.HasFormContentType && Request.ContentType!.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase))
        {
            // curl -F files=@package-lock.json -F files=@requirements.txt
            var form = await Request.ReadFormAsync(ct);
            files = [];
            foreach (var file in form.Files)
            {
                if (file.Length > ProjectService.MaxFileBytes)
                {
                    return ApiError.ToResult(
                        ApiError.InvalidArgument($"{file.FileName} is larger than {ProjectService.MaxFileBytes / 1_000_000} MB."),
                        StatusCodes.Status400BadRequest);
                }

                using var reader = new StreamReader(file.OpenReadStream(), Encoding.UTF8);
                files.Add(new ProjectFileInput(file.FileName, await reader.ReadToEndAsync(ct)));
            }

            pushReplace ??= bool.TryParse(form["replace"], out var formReplace) ? formReplace : null;
            pushSource ??= form["source"].ToString() is { Length: > 0 } formSource ? formSource : null;
        }
        else
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                return ApiError.ToResult(
                    ApiError.Validation("Send JSON with a 'files' list, or a raw file with ?name=<file name>."),
                    StatusCodes.Status400BadRequest);
            }

            using var reader = new StreamReader(Request.Body, Encoding.UTF8);
            files = [new ProjectFileInput(name, await reader.ReadToEndAsync(ct))];
        }

        var (result, error) = await projects.PushAsync(project, files, pushReplace ?? true, pushSource ?? "api", ct);
        if (error is not null)
        {
            return ApiError.ToResult(ApiError.InvalidArgument(error), StatusCodes.Status400BadRequest);
        }

        // The data is stored either way; the status code is what lets a CI job fail the build.
        var tripped = failOn?.ToLowerInvariant() switch
        {
            "critical" => result!.CriticalCount > 0,
            "high" => result!.CriticalCount + result.HighCount > 0,
            "exploited" => result!.KnownExploitedCount > 0,
            _ => false,
        };
        return tripped ? StatusCode(StatusCodes.Status422UnprocessableEntity, result) : Ok(result);
    }

    private static readonly HashSet<string> FailOnValues = ["critical", "high", "exploited"];
}
