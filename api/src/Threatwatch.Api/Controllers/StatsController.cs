using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Threatwatch.Core.Services;

namespace Threatwatch.Api.Controllers;

[ApiController]
[Route("api/v1/stats")]
public class StatsController(PublicStatsService stats) : ControllerBase
{
    /// <summary>
    /// Aggregate counts and recent public incident titles for the landing page. Needs the API key like every
    /// route (only the web server holds it), but no user session. Nothing user-specific is returned.
    /// </summary>
    [AllowAnonymous]
    [HttpGet("public")]
    public async Task<IActionResult> Public(CancellationToken ct) => Ok(await stats.GetAsync(ct));
}
