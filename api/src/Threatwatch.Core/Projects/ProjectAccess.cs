using Microsoft.EntityFrameworkCore;
using Threatwatch.Core.Data;
using Threatwatch.Core.Entities;
using Threatwatch.Core.Enums;

namespace Threatwatch.Core.Projects;

/// <summary>
/// Who may see and change a project. A project is visible to its creator and to every member of the
/// organisation it belongs to. Changing its files or triage is open to all of them; deleting it,
/// moving it and managing its tokens needs the creator or an organisation admin.
/// </summary>
public static class ProjectAccess
{
    public static IQueryable<Project> VisibleTo(ThreatwatchDbContext db, Guid userId) =>
        db.Projects.Where(p => p.UserId == userId
            || (p.OrganizationId != null
                && db.OrganizationMembers.Any(m => m.OrganizationId == p.OrganizationId && m.UserId == userId)));

    public static async Task<bool> CanManageAsync(ThreatwatchDbContext db, Guid userId, Project project, CancellationToken ct)
    {
        if (project.UserId == userId) return true;
        if (project.OrganizationId is null) return false;
        return await db.OrganizationMembers.AnyAsync(
            m => m.OrganizationId == project.OrganizationId && m.UserId == userId && m.Role >= OrganizationRole.Admin, ct);
    }

    /// <summary>Users who can see each of the given projects, for fanning alerts out to a whole team.</summary>
    public static async Task<Dictionary<Guid, List<Guid>>> AudienceAsync(
        ThreatwatchDbContext db, IReadOnlyCollection<Guid> projectIds, CancellationToken ct)
    {
        var projects = await db.Projects.AsNoTracking()
            .Where(p => projectIds.Contains(p.Id))
            .Select(p => new { p.Id, p.UserId, p.OrganizationId })
            .ToListAsync(ct);
        var orgIds = projects.Where(p => p.OrganizationId != null).Select(p => p.OrganizationId!.Value).Distinct().ToList();
        var members = (await db.OrganizationMembers.AsNoTracking()
                .Where(m => orgIds.Contains(m.OrganizationId))
                .Select(m => new { m.OrganizationId, m.UserId })
                .ToListAsync(ct))
            .ToLookup(m => m.OrganizationId, m => m.UserId);

        return projects.ToDictionary(
            p => p.Id,
            p => p.OrganizationId is { } org ? members[org].Append(p.UserId).Distinct().ToList() : [p.UserId]);
    }
}
