using Microsoft.EntityFrameworkCore;
using Threatwatch.Core.Data;
using Threatwatch.Core.Entities;
using Threatwatch.Core.Enums;

namespace Threatwatch.Core.Projects;

public record ProjectFileInput(string? Name, string? Content);

public record ProjectFindingDto(
    Guid VulnerabilityId,
    string CanonicalId,
    string Title,
    Severity Severity,
    decimal? CvssScore,
    double? EpssScore,
    bool IsKnownExploited,
    double? PriorityScore,
    Ecosystem Ecosystem,
    string Package,
    string Version,
    VersionKind VersionKind,
    bool IsDirect,
    bool IsDev,
    string? FixedIn,
    TriageStatus? Triage = null,
    DateTimeOffset? SnoozedUntil = null,
    string? TriageNote = null,
    string? TriageBy = null,
    DateTimeOffset? TriageAt = null);

public record ProjectDependencyDto(
    Ecosystem Ecosystem, string Name, string? Version, VersionKind VersionKind, bool IsDirect, bool IsDev);

public record ProjectSummaryDto(
    Guid Id,
    string Name,
    int DependencyCount,
    int DirectCount,
    int UncheckedCount,
    int FindingCount,
    int CriticalHighCount,
    int KnownExploitedCount,
    IReadOnlyList<string> SourceFiles,
    DateTimeOffset UpdatedAt,
    Guid? OrganizationId = null,
    string? OrganizationName = null,
    DateTimeOffset? LastPushedAt = null,
    string? LastPushSource = null,
    bool CanManage = true);

public record ProjectDetailDto(
    ProjectSummaryDto Summary,
    IReadOnlyList<ProjectFindingDto> Findings,
    IReadOnlyList<ProjectDependencyDto> Dependencies);

public record ProjectFindingWithProjectDto(Guid ProjectId, string ProjectName, ProjectFindingDto Finding);

public record ProjectOverviewDto(
    int ProjectCount,
    int ProjectsAffected,
    int FindingCount,
    int CriticalHighCount,
    int KnownExploitedCount,
    IReadOnlyList<ProjectFindingWithProjectDto> Top);

public record ProjectUploadResultDto(Guid Id, int DependencyCount, IReadOnlyList<string> Warnings);

/// <summary>What a CI job gets back from a push: enough to print a one-line verdict and decide whether to fail.</summary>
public record ProjectPushResultDto(
    Guid Id,
    string Name,
    int DependencyCount,
    int FindingCount,
    int CriticalCount,
    int HighCount,
    int KnownExploitedCount,
    IReadOnlyList<string> Warnings);

/// <summary>A project dependency flattened for matching (used by alerts too).</summary>
public record ProjectDep(
    Guid ProjectId,
    string ProjectName,
    Ecosystem Ecosystem,
    string Name,
    string DisplayName,
    string? Version,
    VersionKind VersionKind,
    bool IsDirect,
    bool IsDev);

public class ProjectService(ThreatwatchDbContext db)
{
    public const int MaxProjectsPerUser = 20;
    public const int MaxProjectsPerOrganization = 50;
    public const int MaxFilesPerUpload = 10;
    public const int MaxFileBytes = 5_000_000;
    public const int MaxTotalBytes = 8_000_000;
    public const int MaxRawDependencies = 20_000;
    private const int QueryChunk = 1000;

    public async Task<IReadOnlyList<ProjectSummaryDto>> ListAsync(Guid userId, CancellationToken ct)
    {
        var projects = await ProjectAccess.VisibleTo(db, userId).AsNoTracking()
            .Include(p => p.Organization)
            .OrderByDescending(p => p.UpdatedAt)
            .ToListAsync(ct);
        var ids = projects.Select(p => p.Id).ToList();
        var deps = await LoadMergedForProjectsAsync(db, ids, ct);
        var triaged = await TriageService.ActiveForProjectsAsync(db, ids, ct);
        var findings = (await ComputeFindingsAsync(db, deps.Values.SelectMany(d => d).ToList(), ct))
            .Where(f => !triaged.ContainsKey((f.ProjectId, f.Finding.VulnerabilityId)))
            .ToList();
        var files = await SourceFilesAsync(ids, ct);

        var result = new List<ProjectSummaryDto>();
        foreach (var p in projects)
        {
            var summary = Summarize(p, deps.GetValueOrDefault(p.Id) ?? [], findings.Where(f => f.ProjectId == p.Id).Select(f => f.Finding).ToList(), files.GetValueOrDefault(p.Id) ?? []);
            result.Add(summary with { CanManage = await ProjectAccess.CanManageAsync(db, userId, p, ct) });
        }

        return result;
    }

    /// <summary>Cross-project rollup for the Overview and Act now pages.</summary>
    public async Task<ProjectOverviewDto> OverviewAsync(Guid userId, int top, CancellationToken ct)
    {
        var projectIds = await ProjectAccess.VisibleTo(db, userId).Select(p => p.Id).ToListAsync(ct);
        var projectCount = projectIds.Count;
        if (projectCount == 0) return new ProjectOverviewDto(0, 0, 0, 0, 0, []);

        var deps = (await LoadMergedForProjectsAsync(db, projectIds, ct)).Values.SelectMany(d => d).ToList();
        var names = deps.GroupBy(d => d.ProjectId).ToDictionary(g => g.Key, g => g.First().ProjectName);
        // One entry per vulnerability per project, however many packages or versions it hits.
        var triaged = await TriageService.ActiveForProjectsAsync(db, projectIds, ct);
        var findings = (await ComputeFindingsAsync(db, deps, ct))
            .Where(f => !triaged.ContainsKey((f.ProjectId, f.Finding.VulnerabilityId)))
            .GroupBy(f => (f.ProjectId, f.Finding.VulnerabilityId))
            .Select(g => g.OrderByDescending(x => x.Finding.IsDirect).First())
            .ToList();

        var ordered = findings
            .OrderByDescending(f => f.Finding.IsKnownExploited)
            .ThenByDescending(f => f.Finding.PriorityScore ?? 0)
            .ThenByDescending(f => f.Finding.Severity)
            .ToList();

        return new ProjectOverviewDto(
            projectCount,
            findings.Select(f => f.ProjectId).Distinct().Count(),
            findings.Count,
            findings.Count(f => f.Finding.Severity >= Severity.High),
            findings.Count(f => f.Finding.IsKnownExploited),
            ordered.Take(Math.Clamp(top, 1, 50))
                .Select(f => new ProjectFindingWithProjectDto(f.ProjectId, names.GetValueOrDefault(f.ProjectId, ""), f.Finding))
                .ToList());
    }

    public async Task<ProjectDetailDto?> GetAsync(Guid userId, Guid projectId, CancellationToken ct)
    {
        var project = await ProjectAccess.VisibleTo(db, userId).AsNoTracking()
            .Include(p => p.Organization)
            .FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null) return null;

        var deps = (await LoadMergedForProjectsAsync(db, [projectId], ct)).GetValueOrDefault(projectId) ?? [];
        var triaged = await TriageService.ActiveForProjectsAsync(db, [projectId], ct);
        var findings = (await ComputeFindingsAsync(db, deps, ct))
            .Select(f => triaged.TryGetValue((projectId, f.Finding.VulnerabilityId), out var t)
                ? f.Finding with { Triage = t.Status, SnoozedUntil = t.SnoozedUntil, TriageNote = t.Note, TriageBy = t.DecidedByName, TriageAt = t.UpdatedAt }
                : f.Finding)
            .OrderByDescending(f => f.IsKnownExploited)
            .ThenByDescending(f => f.PriorityScore ?? 0)
            .ThenByDescending(f => f.Severity)
            .ToList();
        var files = (await SourceFilesAsync([projectId], ct)).GetValueOrDefault(projectId) ?? [];

        var listed = deps
            .OrderByDescending(d => d.IsDirect).ThenBy(d => d.Name)
            .Take(1000)
            .Select(d => new ProjectDependencyDto(d.Ecosystem, d.DisplayName, d.Version, d.VersionKind, d.IsDirect, d.IsDev))
            .ToList();
        // Open findings drive the counts; triaged ones are still listed so they can be reopened.
        var summary = Summarize(project, deps, findings.Where(f => f.Triage is null).ToList(), files)
            with { CanManage = await ProjectAccess.CanManageAsync(db, userId, project, ct) };
        return new ProjectDetailDto(summary, findings, listed);
    }

    /// <summary>
    /// Creates a project. With <paramref name="allowEmpty"/> and no files it starts empty, ready for a CI job to fill through a project token.
    /// Pass an organisation id to share it with a team; the caller must be a member.
    /// </summary>
    public async Task<(ProjectUploadResultDto? Result, string? Error)> CreateAsync(
        Guid userId, string? name, IReadOnlyList<ProjectFileInput>? files, CancellationToken ct,
        Guid? organizationId = null, bool allowEmpty = false)
    {
        var trimmed = name?.Trim() ?? "";
        if (trimmed.Length is 0 or > 80) return (null, "Project name is required (at most 80 characters).");

        if (organizationId is { } orgId)
        {
            if (!await db.OrganizationMembers.AnyAsync(m => m.OrganizationId == orgId && m.UserId == userId, ct))
            {
                return (null, "You are not a member of that organisation.");
            }

            if (await db.Projects.CountAsync(p => p.OrganizationId == orgId, ct) >= MaxProjectsPerOrganization)
            {
                return (null, $"An organisation can have at most {MaxProjectsPerOrganization} projects.");
            }
        }
        else if (await db.Projects.CountAsync(p => p.UserId == userId && p.OrganizationId == null, ct) >= MaxProjectsPerUser)
        {
            return (null, $"You can have at most {MaxProjectsPerUser} personal projects.");
        }

        var empty = allowEmpty && (files is null || files.Count == 0);
        var (parsed, warnings, error) = empty
            ? ([], [], null)
            : ParseUpload(files);
        if (error is not null) return (null, error);

        var now = DateTimeOffset.UtcNow;
        var project = new Project { Id = Guid.NewGuid(), UserId = userId, OrganizationId = organizationId, Name = trimmed, CreatedAt = now, UpdatedAt = now };
        db.Projects.Add(project);
        db.ProjectDependencies.AddRange(parsed.Select(p => ToEntity(project.Id, p.File, p.Dep)));
        await db.SaveChangesAsync(ct);

        var merged = DependencyMerger.Merge(parsed.Select(p => p.Dep));
        return (new ProjectUploadResultDto(project.Id, merged.Count, warnings), null);
    }

    /// <summary>Adds files to a project; a file with the same name as an existing one replaces it.</summary>
    public async Task<(ProjectUploadResultDto? Result, string? Error, bool Found)> UpdateFilesAsync(
        Guid userId, Guid projectId, IReadOnlyList<ProjectFileInput>? files, CancellationToken ct)
    {
        var project = await ProjectAccess.VisibleTo(db, userId).FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null) return (null, null, false);

        var (result, error) = await ApplyFilesAsync(project, files, replaceAll: false, source: null, ct);
        return (result, error, true);
    }

    /// <summary>
    /// Applies a push authenticated by a project token. By default the pushed files become the whole
    /// project, so a lockfile deleted in the repository also disappears here.
    /// </summary>
    public async Task<(ProjectPushResultDto? Result, string? Error)> PushAsync(
        Project project, IReadOnlyList<ProjectFileInput>? files, bool replaceAll, string? source, CancellationToken ct)
    {
        var tracked = await db.Projects.FirstAsync(p => p.Id == project.Id, ct);
        var (upload, error) = await ApplyFilesAsync(tracked, files, replaceAll, source, ct);
        if (error is not null || upload is null) return (null, error);

        var deps = (await LoadMergedForProjectsAsync(db, [tracked.Id], ct)).GetValueOrDefault(tracked.Id) ?? [];
        var triaged = await TriageService.ActiveForProjectsAsync(db, [tracked.Id], ct);
        var open = (await ComputeFindingsAsync(db, deps, ct))
            .Where(f => !triaged.ContainsKey((tracked.Id, f.Finding.VulnerabilityId)))
            .Select(f => f.Finding)
            .GroupBy(f => f.VulnerabilityId)
            .Select(g => g.First())
            .ToList();
        return (new ProjectPushResultDto(
            tracked.Id, tracked.Name, upload.DependencyCount, open.Count,
            open.Count(f => f.Severity == Severity.Critical), open.Count(f => f.Severity == Severity.High),
            open.Count(f => f.IsKnownExploited), upload.Warnings), null);
    }

    private async Task<(ProjectUploadResultDto? Result, string? Error)> ApplyFilesAsync(
        Project project, IReadOnlyList<ProjectFileInput>? files, bool replaceAll, string? source, CancellationToken ct)
    {
        var (parsed, warnings, error) = ParseUpload(files);
        if (error is not null) return (null, error);

        var uploadedNames = (files ?? []).Select(f => FileLabel(f.Name)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var existing = (await db.ProjectDependencies.Where(d => d.ProjectId == project.Id).ToListAsync(ct))
            .Where(d => replaceAll || uploadedNames.Contains(d.SourceFile, StringComparer.OrdinalIgnoreCase))
            .ToList();
        db.ProjectDependencies.RemoveRange(existing);

        var total = await db.ProjectDependencies.CountAsync(d => d.ProjectId == project.Id, ct) - existing.Count + parsed.Count;
        if (total > MaxRawDependencies) return (null, $"A project can have at most {MaxRawDependencies} dependency entries.");

        db.ProjectDependencies.AddRange(parsed.Select(p => ToEntity(project.Id, p.File, p.Dep)));
        var now = DateTimeOffset.UtcNow;
        project.UpdatedAt = now;
        if (source is not null)
        {
            project.LastPushedAt = now;
            project.LastPushSource = Truncate(source.Trim(), 100);
        }

        await db.SaveChangesAsync(ct);

        var count = (await LoadMergedForProjectsAsync(db, [project.Id], ct)).GetValueOrDefault(project.Id)?.Count ?? 0;
        return (new ProjectUploadResultDto(project.Id, count, warnings), null);
    }

    public async Task<bool> DeleteAsync(Guid userId, Guid projectId, CancellationToken ct)
    {
        var project = await ProjectAccess.VisibleTo(db, userId).FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null || !await ProjectAccess.CanManageAsync(db, userId, project, ct)) return false;
        db.Projects.Remove(project);
        await db.SaveChangesAsync(ct);
        return true;
    }

    /// <summary>Moves a project into an organisation the caller belongs to, or back to personal when null.</summary>
    public async Task<(string? Error, bool Found)> MoveAsync(Guid userId, Guid projectId, Guid? organizationId, CancellationToken ct)
    {
        var project = await ProjectAccess.VisibleTo(db, userId).FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null) return (null, false);
        if (!await ProjectAccess.CanManageAsync(db, userId, project, ct)) return (null, false);
        // Only the creator can pull a project out of a team into their own space.
        if (organizationId is null && project.UserId != userId) return ("Only the person who created a project can make it personal.", true);
        if (organizationId is { } orgId)
        {
            if (!await db.OrganizationMembers.AnyAsync(m => m.OrganizationId == orgId && m.UserId == userId, ct))
            {
                return ("You are not a member of that organisation.", true);
            }

            if (project.OrganizationId != orgId
                && await db.Projects.CountAsync(p => p.OrganizationId == orgId, ct) >= MaxProjectsPerOrganization)
            {
                return ($"An organisation can have at most {MaxProjectsPerOrganization} projects.", true);
            }
        }

        project.OrganizationId = organizationId;
        project.UpdatedAt = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(ct);
        return (null, true);
    }

    // ---------------------------------------------------------------- shared helpers

    /// <summary>
    /// Every project dependency visible to each of the given users, merged across each project's files.
    /// A team project appears under every member, so alerts reach the whole team.
    /// </summary>
    public static async Task<Dictionary<Guid, List<ProjectDep>>> LoadMergedAsync(
        ThreatwatchDbContext db, IReadOnlyCollection<Guid> userIds, CancellationToken ct)
    {
        var projectIds = await db.Projects.AsNoTracking()
            .Where(p => userIds.Contains(p.UserId)
                || (p.OrganizationId != null
                    && db.OrganizationMembers.Any(m => m.OrganizationId == p.OrganizationId && userIds.Contains(m.UserId))))
            .Select(p => p.Id)
            .ToListAsync(ct);
        var byProject = await LoadMergedForProjectsAsync(db, projectIds, ct);
        var audience = await ProjectAccess.AudienceAsync(db, byProject.Keys.ToList(), ct);

        var result = new Dictionary<Guid, List<ProjectDep>>();
        foreach (var (projectId, deps) in byProject)
        {
            foreach (var user in audience[projectId].Where(userIds.Contains))
            {
                if (!result.TryGetValue(user, out var list)) result[user] = list = [];
                list.AddRange(deps);
            }
        }

        return result;
    }

    /// <summary>Merged dependencies keyed by project id.</summary>
    public static async Task<Dictionary<Guid, List<ProjectDep>>> LoadMergedForProjectsAsync(
        ThreatwatchDbContext db, IReadOnlyCollection<Guid> projectIds, CancellationToken ct)
    {
        var rows = new List<(Guid ProjectId, string ProjectName, ParsedDependency Dep)>();
        foreach (var chunk in projectIds.Chunk(QueryChunk))
        {
            var part = await db.ProjectDependencies.AsNoTracking()
                .Where(d => chunk.Contains(d.ProjectId))
                .Select(d => new
                {
                    d.ProjectId, ProjectName = d.Project.Name,
                    d.Ecosystem, d.Name, d.DisplayName, d.Version, d.VersionKind, d.IsDev, d.IsDirect,
                })
                .ToListAsync(ct);
            rows.AddRange(part.Select(r => (r.ProjectId, r.ProjectName,
                new ParsedDependency(r.Ecosystem, r.Name, r.DisplayName, r.Version, r.VersionKind, r.IsDev, r.IsDirect))));
        }

        var result = new Dictionary<Guid, List<ProjectDep>>();
        foreach (var project in rows.GroupBy(r => r.ProjectId))
        {
            var name = project.First().ProjectName;
            result[project.Key] = DependencyMerger.Merge(project.Select(r => r.Dep))
                .Select(m => new ProjectDep(project.Key, name, m.Ecosystem, m.Name, m.DisplayName, m.Version, m.Kind, m.IsDirect, m.IsDev))
                .ToList();
        }

        return result;
    }

    /// <summary>Checks dependencies with a known version against the stored advisories.</summary>
    public static async Task<List<(Guid ProjectId, ProjectFindingDto Finding)>> ComputeFindingsAsync(
        ThreatwatchDbContext db, IReadOnlyList<ProjectDep> deps, CancellationToken ct)
    {
        var output = new List<(Guid, ProjectFindingDto)>();
        foreach (var byEco in deps.Where(d => d.Version is not null).GroupBy(d => d.Ecosystem))
        {
            var names = byEco.Select(d => d.Name).Distinct().ToList();
            for (var i = 0; i < names.Count; i += QueryChunk)
            {
                var chunk = names.Skip(i).Take(QueryChunk).ToList();
                var eco = byEco.Key;
                var candidates = await db.AffectedPackages.AsNoTracking()
                    .Where(p => p.Ecosystem == eco && chunk.Contains(p.PackageName) && !p.Vulnerability.IsWithdrawn)
                    .Select(p => new
                    {
                        p.PackageName, p.AffectedRanges,
                        v = new { p.Vulnerability.Id, p.Vulnerability.CanonicalId, p.Vulnerability.Title, p.Vulnerability.Severity,
                                  p.Vulnerability.CvssScore, p.Vulnerability.EpssScore, p.Vulnerability.IsKnownExploited, p.Vulnerability.PriorityScore },
                    })
                    .ToListAsync(ct);

                var byName = candidates.ToLookup(c => c.PackageName);
                var seen = new HashSet<(Guid, Guid, string)>();
                foreach (var dep in byEco.Where(d => chunk.Contains(d.Name)))
                {
                    foreach (var c in byName[dep.Name])
                    {
                        var result = OsvRangeEvaluator.Evaluate(eco, c.AffectedRanges, dep.Version);
                        if (result.Verdict != RangeVerdict.Affected) continue;
                        if (!seen.Add((dep.ProjectId, c.v.Id, dep.Name + "@" + dep.Version))) continue;

                        output.Add((dep.ProjectId, new ProjectFindingDto(
                            c.v.Id, c.v.CanonicalId, c.v.Title, c.v.Severity, c.v.CvssScore, c.v.EpssScore,
                            c.v.IsKnownExploited, c.v.PriorityScore, eco, dep.DisplayName, dep.Version!,
                            dep.VersionKind, dep.IsDirect, dep.IsDev, result.FixedIn)));
                    }
                }
            }
        }

        return output;
    }

    private static ProjectSummaryDto Summarize(
        Project p, List<ProjectDep> deps, List<ProjectFindingDto> findings, IReadOnlyList<string> files) =>
        new(p.Id, p.Name, deps.Count, deps.Count(d => d.IsDirect), deps.Count(d => d.Version is null),
            findings.Select(f => f.VulnerabilityId).Distinct().Count(),
            findings.Where(f => f.Severity >= Severity.High).Select(f => f.VulnerabilityId).Distinct().Count(),
            findings.Where(f => f.IsKnownExploited).Select(f => f.VulnerabilityId).Distinct().Count(),
            files, p.UpdatedAt, p.OrganizationId, p.Organization?.Name, p.LastPushedAt, p.LastPushSource);

    private async Task<Dictionary<Guid, IReadOnlyList<string>>> SourceFilesAsync(IReadOnlyCollection<Guid> projectIds, CancellationToken ct) =>
        (await db.ProjectDependencies.AsNoTracking()
            .Where(d => projectIds.Contains(d.ProjectId))
            .Select(d => new { d.ProjectId, d.SourceFile })
            .Distinct()
            .ToListAsync(ct))
        .GroupBy(x => x.ProjectId)
        .ToDictionary(g => g.Key, g => (IReadOnlyList<string>)g.Select(x => x.SourceFile).Order().ToList());

    private static string FileLabel(string? name)
    {
        var label = Path.GetFileName((name ?? "").Replace('\\', '/'));
        return label.Length > 200 ? label[..200] : label;
    }

    private static ProjectDependency ToEntity(Guid projectId, string file, ParsedDependency d) => new()
    {
        Id = Guid.NewGuid(),
        ProjectId = projectId,
        SourceFile = file,
        Ecosystem = d.Ecosystem,
        Name = Truncate(d.Name, 300),
        DisplayName = Truncate(d.DisplayName, 300),
        Version = d.Version is null ? null : Truncate(d.Version, 100),
        VersionKind = d.Kind,
        IsDev = d.IsDev,
        IsDirect = d.IsDirect,
    };

    private static string Truncate(string v, int max) => v.Length <= max ? v : v[..max];

    private static (List<(string File, ParsedDependency Dep)> Parsed, List<string> Warnings, string? Error) ParseUpload(
        IReadOnlyList<ProjectFileInput>? files)
    {
        var parsed = new List<(string, ParsedDependency)>();
        var warnings = new List<string>();
        if (files is null || files.Count == 0) return (parsed, warnings, "Add at least one dependency file.");
        if (files.Count > MaxFilesPerUpload) return (parsed, warnings, $"Upload at most {MaxFilesPerUpload} files at a time.");

        long total = 0;
        foreach (var file in files)
        {
            var label = FileLabel(file.Name);
            if (label.Length == 0) return (parsed, warnings, "Every file needs a name.");
            var content = file.Content ?? "";
            total += content.Length;
            if (content.Length > MaxFileBytes) return (parsed, warnings, $"{label} is larger than {MaxFileBytes / 1_000_000} MB.");

            var result = DependencyFileParser.Parse(label, content);
            warnings.AddRange(result.Warnings);
            parsed.AddRange(result.Dependencies.Select(d => (label, d)));
        }

        if (total > MaxTotalBytes) return (parsed, warnings, $"Files are larger than {MaxTotalBytes / 1_000_000} MB in total.");
        if (parsed.Count > MaxRawDependencies) return (parsed, warnings, $"Too many dependencies (limit {MaxRawDependencies}).");
        if (parsed.Count == 0) return (parsed, warnings, warnings.FirstOrDefault() ?? "No dependencies were found in the files.");
        return (parsed, warnings, null);
    }
}
