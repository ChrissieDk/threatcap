using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Threatwatch.Core.Data;
using Threatwatch.Core.Entities;

namespace Threatwatch.Core.Projects;

public record ProjectTokenDto(
    Guid Id, string Name, string Prefix, DateTimeOffset CreatedAt, DateTimeOffset? LastUsedAt, DateTimeOffset? RevokedAt);

/// <summary>The only time the plain token is available.</summary>
public record CreatedProjectTokenDto(ProjectTokenDto Token, string Secret);

/// <summary>
/// Project tokens let a CI job keep a project's dependencies current without giving Peregrinet any
/// access to the repository: the job sends the lockfile, and the token only authorises that one call.
/// </summary>
public class ProjectTokenService(ThreatwatchDbContext db)
{
    public const string TokenPrefix = "pgn_";
    public const int MaxTokensPerProject = 10;
    private static readonly TimeSpan LastUsedGranularity = TimeSpan.FromMinutes(1);

    public static string Hash(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token))).ToLowerInvariant();

    public static bool LooksLikeToken(string? token) =>
        token is { Length: >= 20 and <= 80 } && token.StartsWith(TokenPrefix, StringComparison.Ordinal);

    public async Task<IReadOnlyList<ProjectTokenDto>?> ListAsync(Guid userId, Guid projectId, CancellationToken ct)
    {
        if (!await ProjectAccess.VisibleTo(db, userId).AnyAsync(p => p.Id == projectId, ct)) return null;
        return await db.ProjectTokens.AsNoTracking()
            .Where(t => t.ProjectId == projectId && t.RevokedAt == null)
            .OrderByDescending(t => t.CreatedAt)
            .Select(t => new ProjectTokenDto(t.Id, t.Name, t.Prefix, t.CreatedAt, t.LastUsedAt, t.RevokedAt))
            .ToListAsync(ct);
    }

    public async Task<(CreatedProjectTokenDto? Created, string? Error, bool Found)> CreateAsync(
        Guid userId, Guid projectId, string? name, CancellationToken ct)
    {
        var project = await ProjectAccess.VisibleTo(db, userId).FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null || !await ProjectAccess.CanManageAsync(db, userId, project, ct)) return (null, null, false);

        var label = name?.Trim() ?? "";
        if (label.Length is 0 or > 80) return (null, "Give the token a name (at most 80 characters), for example the CI system that will use it.", true);
        if (await db.ProjectTokens.CountAsync(t => t.ProjectId == projectId && t.RevokedAt == null, ct) >= MaxTokensPerProject)
        {
            return (null, $"A project can have at most {MaxTokensPerProject} active tokens. Revoke one first.", true);
        }

        var secret = TokenPrefix + WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var token = new ProjectToken
        {
            Id = Guid.NewGuid(),
            ProjectId = projectId,
            Name = label,
            Prefix = secret[..(TokenPrefix.Length + 4)],
            TokenHash = Hash(secret),
            CreatedByUserId = userId,
            CreatedAt = DateTimeOffset.UtcNow,
        };
        db.ProjectTokens.Add(token);
        await db.SaveChangesAsync(ct);
        return (new CreatedProjectTokenDto(ToDto(token), secret), null, true);
    }

    public async Task<bool> RevokeAsync(Guid userId, Guid projectId, Guid tokenId, CancellationToken ct)
    {
        var project = await ProjectAccess.VisibleTo(db, userId).FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null || !await ProjectAccess.CanManageAsync(db, userId, project, ct)) return false;

        var token = await db.ProjectTokens.FirstOrDefaultAsync(t => t.Id == tokenId && t.ProjectId == projectId && t.RevokedAt == null, ct);
        if (token is null) return false;
        token.RevokedAt = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(ct);
        return true;
    }

    /// <summary>Finds the project a plain token belongs to, or null. Records the use, at most once a minute.</summary>
    public async Task<Project?> AuthenticateAsync(string? secret, CancellationToken ct)
    {
        if (!LooksLikeToken(secret)) return null;
        var hash = Hash(secret!);
        var token = await db.ProjectTokens.Include(t => t.Project)
            .FirstOrDefaultAsync(t => t.TokenHash == hash && t.RevokedAt == null, ct);
        if (token is null) return null;

        var now = DateTimeOffset.UtcNow;
        if (token.LastUsedAt is null || now - token.LastUsedAt > LastUsedGranularity)
        {
            token.LastUsedAt = now;
            await db.SaveChangesAsync(ct);
        }

        return token.Project;
    }

    private static ProjectTokenDto ToDto(ProjectToken t) =>
        new(t.Id, t.Name, t.Prefix, t.CreatedAt, t.LastUsedAt, t.RevokedAt);
}
