using Microsoft.EntityFrameworkCore;
using Threatwatch.Core.Data;
using Threatwatch.Core.Entities;
using Threatwatch.Core.Services;

namespace Threatwatch.Tests;

public class PublicStatsServiceTests : IDisposable
{
    private readonly ThreatwatchDbContext _db = new(
        new DbContextOptionsBuilder<ThreatwatchDbContext>().UseInMemoryDatabase(Guid.NewGuid().ToString()).Options);

    public void Dispose() => _db.Dispose();

    private void Add(string id, DateTimeOffset createdAt, bool withdrawn = false)
    {
        _db.Vulnerabilities.Add(new Vulnerability
        {
            Id = Guid.NewGuid(), CanonicalId = id, Title = id, IsWithdrawn = withdrawn,
            PublishedAt = createdAt, ModifiedAt = createdAt, CreatedAt = createdAt, UpdatedAt = createdAt,
        });
        _db.SaveChanges();
    }

    [Fact]
    public async Task Counts_every_advisory_ever_picked_up_and_skips_withdrawn_ones()
    {
        var first = new DateTimeOffset(2026, 10, 1, 0, 0, 0, TimeSpan.Zero);
        Add("a", first);
        Add("b", first.AddDays(5));
        Add("withdrawn", first.AddDays(1), withdrawn: true);

        var result = await new PublicStatsService(_db).GetAsync(default);

        Assert.Equal((2, (DateTimeOffset?)first), (result.VulnerabilitiesPickedUp, result.Since));
    }

    [Fact]
    public async Task Advisories_removed_by_retention_stay_in_the_total()
    {
        Add("a", DateTimeOffset.UtcNow);
        await PublicStatsService.AddPrunedAsync(_db, 40, default);
        await PublicStatsService.AddPrunedAsync(_db, 2, default);
        await PublicStatsService.AddPrunedAsync(_db, 0, default);

        var result = await new PublicStatsService(_db).GetAsync(default);

        Assert.Equal(43, result.VulnerabilitiesPickedUp);
    }

    [Fact]
    public async Task Empty_database_has_no_start_date_and_no_incidents()
    {
        var result = await new PublicStatsService(_db).GetAsync(default);
        Assert.Equal((0, (DateTimeOffset?)null), (result.VulnerabilitiesPickedUp, result.Since));
        Assert.Empty(result.RecentIncidents);
    }

    [Fact]
    public async Task Lists_the_newest_incidents_with_only_vendor_and_a_bounded_title()
    {
        var now = DateTimeOffset.UtcNow;
        for (var i = 0; i < 20; i++)
        {
            _db.SecurityIncidents.Add(new SecurityIncident
            {
                Id = Guid.NewGuid(), Title = i == 19 ? new string('x', 500) : $"Incident {i}", ExternalId = $"e{i}",
                VendorSlug = "npm", VendorName = "npm", StartedAt = now.AddHours(-20 + i), CreatedAt = now, UpdatedAt = now,
            });
        }

        await _db.SaveChangesAsync();
        var result = await new PublicStatsService(_db).GetAsync(default);

        Assert.Equal(12, result.RecentIncidents.Count);
        Assert.Equal(120, result.RecentIncidents[0].Title.Length);
        Assert.Equal("Incident 18", result.RecentIncidents[1].Title);
    }

    [Fact]
    public void Incidents_are_deduplicated_and_rotate_through_vendors()
    {
        var list = PublicStatsService.Interleave([
            new("Cloudflare", "R2 errors"), new("Cloudflare", "R2 errors"), new("Cloudflare", "Workers down"),
            new("GitHub", "Actions"), new("npm", "Registry"),
        ]);

        Assert.Equal(
            ["Cloudflare|R2 errors", "GitHub|Actions", "npm|Registry", "Cloudflare|Workers down"],
            list.Select(i => $"{i.Vendor}|{i.Title}").ToArray());
    }
}
