using Microsoft.EntityFrameworkCore;
using Threatwatch.Core.Data;

namespace Threatwatch.Core.Services;

/// <summary>One recent incident from a public status page: only what a visitor may see.</summary>
public record PublicIncidentDto(string Vendor, string Title);

/// <summary>Aggregate counts and recent public incidents, for the signed-out landing page.</summary>
public record PublicStatsDto(int VulnerabilitiesPickedUp, DateTimeOffset? Since, IReadOnlyList<PublicIncidentDto> RecentIncidents);

public class PublicStatsService(ThreatwatchDbContext db)
{
    /// <summary>Running total of advisories that retention removed, so the lifetime counter never goes down.</summary>
    public const string PrunedSettingKey = "stats.vulnerabilities.pruned";

    private const int RecentIncidentCount = 12;
    private const int RecentIncidentPool = 100;
    private const int MaxTitleLength = 120;

    /// <summary>
    /// Every advisory the instance has picked up, not only the ones still stored: what retention has
    /// removed is added back. Withdrawn advisories are not counted.
    /// </summary>
    public async Task<PublicStatsDto> GetAsync(CancellationToken ct)
    {
        var stored = db.Vulnerabilities.Where(v => !v.IsWithdrawn);
        var count = await stored.CountAsync(ct);
        DateTimeOffset? first = count == 0 ? null : await stored.MinAsync(v => v.CreatedAt, ct);

        var pruned = (await db.AppSettings.AsNoTracking()
            .Where(s => s.Key == PrunedSettingKey).Select(s => s.ProtectedValue).FirstOrDefaultAsync(ct)) is { } raw
            && int.TryParse(raw, out var n) ? n : 0;

        var recent = await db.SecurityIncidents.AsNoTracking()
            .OrderByDescending(i => i.StartedAt)
            .Take(RecentIncidentPool)
            .Select(i => new { i.VendorName, i.Title })
            .ToListAsync(ct);

        var incidents = Interleave(recent.Select(i => new PublicIncidentDto(i.VendorName, Truncate(i.Title))));
        return new PublicStatsDto(count + pruned, first, incidents);
    }

    /// <summary>
    /// Newest first, without repeated titles, and rotating through vendors so one noisy status page does not
    /// fill the whole list.
    /// </summary>
    public static IReadOnlyList<PublicIncidentDto> Interleave(IEnumerable<PublicIncidentDto> newestFirst)
    {
        var queues = newestFirst
            .DistinctBy(i => (i.Vendor, i.Title))
            .GroupBy(i => i.Vendor)
            .Select(g => new Queue<PublicIncidentDto>(g))
            .ToList();

        var result = new List<PublicIncidentDto>();
        while (result.Count < RecentIncidentCount && queues.Any(q => q.Count > 0))
        {
            foreach (var queue in queues)
            {
                if (queue.Count > 0 && result.Count < RecentIncidentCount) result.Add(queue.Dequeue());
            }
        }

        return result;
    }
    /// <summary>Adds advisories that retention just deleted to the lifetime total.</summary>
    public static async Task AddPrunedAsync(ThreatwatchDbContext db, int removed, CancellationToken ct)
    {
        if (removed <= 0) return;
        var row = await db.AppSettings.FirstOrDefaultAsync(s => s.Key == PrunedSettingKey, ct);
        if (row is null)
        {
            db.AppSettings.Add(new Entities.AppSetting
            {
                Key = PrunedSettingKey, ProtectedValue = removed.ToString(), UpdatedAt = DateTimeOffset.UtcNow,
            });
        }
        else
        {
            row.ProtectedValue = (int.TryParse(row.ProtectedValue, out var n) ? n + removed : removed).ToString();
            row.UpdatedAt = DateTimeOffset.UtcNow;
        }

        await db.SaveChangesAsync(ct);
    }

    private static string Truncate(string title) =>
        title.Length <= MaxTitleLength ? title : title[..(MaxTitleLength - 1)] + "…";
}
