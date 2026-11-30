using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Threatwatch.Core.Entities;
using Threatwatch.Core.Identity;

namespace Threatwatch.Core.Data;

public class ThreatwatchDbContext(DbContextOptions<ThreatwatchDbContext> options)
    : IdentityDbContext<UserAccount, IdentityRole<Guid>, Guid>(options)
{
    public DbSet<Vulnerability> Vulnerabilities => Set<Vulnerability>();
    public DbSet<VulnerabilityAlias> VulnerabilityAliases => Set<VulnerabilityAlias>();
    public DbSet<AffectedPackage> AffectedPackages => Set<AffectedPackage>();
    public DbSet<Technology> Technologies => Set<Technology>();
    public DbSet<UserFollow> UserFollows => Set<UserFollow>();
    public DbSet<SourceReference> SourceReferences => Set<SourceReference>();
    public DbSet<SecurityIncident> SecurityIncidents => Set<SecurityIncident>();
    public DbSet<VulnerabilityEvent> VulnerabilityEvents => Set<VulnerabilityEvent>();
    public DbSet<IngestionState> IngestionStates => Set<IngestionState>();
    public DbSet<AlertPreference> AlertPreferences => Set<AlertPreference>();
    public DbSet<AlertChannel> AlertChannels => Set<AlertChannel>();
    public DbSet<AlertDelivery> AlertDeliveries => Set<AlertDelivery>();
    public DbSet<AppSetting> AppSettings => Set<AppSetting>();
    public DbSet<Project> Projects => Set<Project>();
    public DbSet<ProjectDependency> ProjectDependencies => Set<ProjectDependency>();
    public DbSet<FindingTriage> FindingTriages => Set<FindingTriage>();
    public DbSet<ProjectToken> ProjectTokens => Set<ProjectToken>();
    public DbSet<Organization> Organizations => Set<Organization>();
    public DbSet<OrganizationMember> OrganizationMembers => Set<OrganizationMember>();
    public DbSet<OrganizationInvite> OrganizationInvites => Set<OrganizationInvite>();

    public override Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
    {
        NormalizeDateTimeOffsetsToUtc();
        return base.SaveChangesAsync(cancellationToken);
    }

    public override Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default)
    {
        NormalizeDateTimeOffsetsToUtc();
        return base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
    }

    /// <summary>
    /// PostgreSQL 'timestamp with time zone' only accepts offset 0. Source feeds may
    /// yield DateTimeOffset values with local/feed offsets; convert everything to UTC
    /// before persisting so ingestion never fails on offset mismatches. Boxing means a
    /// DateTimeOffset? with a value already matches the non-nullable pattern below.
    /// </summary>
    private void NormalizeDateTimeOffsetsToUtc()
    {
        foreach (var entry in ChangeTracker.Entries())
        {
            foreach (var property in entry.Properties)
            {
                if (property.CurrentValue is DateTimeOffset dto && dto.Offset != TimeSpan.Zero)
                {
                    property.CurrentValue = dto.ToUniversalTime();
                }
            }
        }
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.Entity<UserAccount>().ToTable("Users");
        modelBuilder.Entity<IdentityRole<Guid>>().ToTable("Roles");
        modelBuilder.Entity<IdentityUserRole<Guid>>().ToTable("UserRoles");
        modelBuilder.Entity<IdentityUserClaim<Guid>>().ToTable("UserClaims");
        modelBuilder.Entity<IdentityUserLogin<Guid>>().ToTable("UserLogins");
        modelBuilder.Entity<IdentityUserToken<Guid>>().ToTable("UserTokens");
        modelBuilder.Entity<IdentityRoleClaim<Guid>>().ToTable("RoleClaims");
        modelBuilder.Entity<Vulnerability>(b =>
        {
            b.HasIndex(x => x.CanonicalId).IsUnique();
            b.HasIndex(x => x.PublishedAt);
            b.HasIndex(x => x.ModifiedAt);
            b.HasIndex(x => x.Severity);
            b.HasIndex(x => x.IsKnownExploited);
            b.Property(x => x.Severity).HasConversion<string>();
            b.Property(x => x.ProductType).HasConversion<string>();
        });

        modelBuilder.Entity<VulnerabilityAlias>(b =>
        {
            b.HasIndex(x => x.Alias).IsUnique();
            b.HasOne(x => x.Vulnerability)
                .WithMany(v => v.Aliases)
                .HasForeignKey(x => x.VulnerabilityId)
                .OnDelete(DeleteBehavior.Cascade);
            b.Property(x => x.AliasType).HasConversion<string>();
        });

        modelBuilder.Entity<AffectedPackage>(b =>
        {
            b.HasIndex(x => new { x.VulnerabilityId, x.Ecosystem, x.PackageName }).IsUnique();
            b.HasIndex(x => new { x.Ecosystem, x.PackageName });
            b.HasOne(x => x.Vulnerability)
                .WithMany(v => v.AffectedPackages)
                .HasForeignKey(x => x.VulnerabilityId)
                .OnDelete(DeleteBehavior.Cascade);
            b.Property(x => x.Ecosystem).HasConversion<string>();
            b.Property(x => x.AffectedRanges).HasColumnType("jsonb");
            b.Property(x => x.FixedVersions).HasColumnType("text[]");
        });

        modelBuilder.Entity<Technology>(b =>
        {
            b.HasIndex(x => x.Slug).IsUnique();
            b.Property(x => x.Type).HasConversion<string>();
            b.Property(x => x.Ecosystem).HasConversion<string>();
            b.Property(x => x.Aliases).HasColumnType("text[]");
            b.Property(x => x.MatchingRules).HasColumnType("jsonb");
        });

        modelBuilder.Entity<UserAccount>(b =>
        {
            b.HasIndex(x => x.ExternalId).IsUnique();
            b.Property(x => x.ExternalId).IsRequired(false);
            b.Property(x => x.DisplayName).HasMaxLength(AccountRules.MaxDisplayNameLength);
            b.HasIndex(x => x.NormalizedEmail).IsUnique().HasDatabaseName("EmailIndex");
        });

        modelBuilder.Entity<UserFollow>(b =>
        {
            b.HasIndex(x => new { x.UserId, x.TechnologyId }).IsUnique();
            b.HasOne(x => x.User).WithMany(u => u.Follows).HasForeignKey(x => x.UserId);
            b.HasOne(x => x.Technology).WithMany().HasForeignKey(x => x.TechnologyId);
        });

        modelBuilder.Entity<SourceReference>(b =>
        {
            b.HasIndex(x => new { x.SourceType, x.ExternalId }).IsUnique();
            b.HasIndex(x => x.VulnerabilityId);
            b.HasOne(x => x.Vulnerability)
                .WithMany(v => v.SourceReferences)
                .HasForeignKey(x => x.VulnerabilityId)
                .OnDelete(DeleteBehavior.SetNull);
            b.Property(x => x.SourceType).HasConversion<string>();
        });

        modelBuilder.Entity<SecurityIncident>(b =>
        {
            b.HasIndex(x => x.StartedAt);
            b.HasIndex(x => x.Status);
            b.HasIndex(x => x.VendorSlug);
            b.HasIndex(x => new { x.SourceType, x.ExternalId }).IsUnique();
            b.Property(x => x.Type).HasConversion<string>();
            b.Property(x => x.Status).HasConversion<string>();
            b.Property(x => x.SourceType).HasConversion<string>();
            b.Property(x => x.Ecosystem).HasConversion<string>();
            b.Property(x => x.ExternalId).HasMaxLength(200);
            b.Property(x => x.VendorSlug).HasMaxLength(80);
            b.Property(x => x.VendorName).HasMaxLength(120);
        });

        modelBuilder.Entity<VulnerabilityEvent>(b =>
        {
            b.HasIndex(x => new { x.VulnerabilityId, x.EventType, x.EventAt }).IsUnique();
            b.HasOne(x => x.Vulnerability)
                .WithMany(v => v.Events)
                .HasForeignKey(x => x.VulnerabilityId)
                .OnDelete(DeleteBehavior.Cascade);
            b.Property(x => x.EventType).HasConversion<string>();
        });

        modelBuilder.Entity<IngestionState>(b =>
        {
            b.HasIndex(x => x.Source).IsUnique();
            b.Property(x => x.Source).HasConversion<string>();
        });

        modelBuilder.Entity<AlertPreference>(b =>
        {
            b.HasIndex(x => x.UserId).IsUnique();
            b.HasOne(x => x.User).WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
            b.Property(x => x.MinSeverity).HasConversion<string>();
            b.Property(x => x.Mode).HasConversion<string>();
        });

        modelBuilder.Entity<AlertChannel>(b =>
        {
            b.HasIndex(x => x.UserId);
            b.HasOne(x => x.User).WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
            b.Property(x => x.Type).HasConversion<string>();
            b.Property(x => x.Label).HasMaxLength(80);
            b.Property(x => x.TargetHint).HasMaxLength(200);
            b.Property(x => x.LastError).HasMaxLength(500);
        });

        modelBuilder.Entity<AlertDelivery>(b =>
        {
            b.HasIndex(x => new { x.ChannelId, x.ItemKind, x.ItemId }).IsUnique();
            b.HasIndex(x => new { x.SentAt, x.AbandonedAt, x.NextAttemptAt });
            b.HasOne(x => x.Channel).WithMany().HasForeignKey(x => x.ChannelId).OnDelete(DeleteBehavior.Cascade);
            b.Property(x => x.ItemKind).HasConversion<string>();
            b.Property(x => x.Title).HasMaxLength(300);
            b.Property(x => x.Summary).HasMaxLength(600);
            b.Property(x => x.Url).HasMaxLength(500);
        });

        modelBuilder.Entity<AppSetting>(b =>
        {
            b.HasKey(x => x.Key);
            b.Property(x => x.Key).HasMaxLength(100);
        });

        modelBuilder.Entity<Project>(b =>
        {
            b.HasIndex(x => x.UserId);
            b.HasIndex(x => x.OrganizationId);
            b.HasOne(x => x.User).WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
            b.HasOne(x => x.Organization).WithMany().HasForeignKey(x => x.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            b.Property(x => x.Name).HasMaxLength(80);
            b.Property(x => x.LastPushSource).HasMaxLength(100);
        });

        modelBuilder.Entity<ProjectToken>(b =>
        {
            b.HasIndex(x => x.TokenHash).IsUnique();
            b.HasIndex(x => x.ProjectId);
            b.HasOne(x => x.Project).WithMany(p => p.Tokens).HasForeignKey(x => x.ProjectId).OnDelete(DeleteBehavior.Cascade);
            b.Property(x => x.Name).HasMaxLength(80);
            b.Property(x => x.Prefix).HasMaxLength(16);
            b.Property(x => x.TokenHash).HasMaxLength(64);
        });

        modelBuilder.Entity<Organization>(b =>
        {
            b.Property(x => x.Name).HasMaxLength(80);
        });

        modelBuilder.Entity<OrganizationMember>(b =>
        {
            b.HasIndex(x => new { x.OrganizationId, x.UserId }).IsUnique();
            b.HasIndex(x => x.UserId);
            b.HasOne(x => x.Organization).WithMany(o => o.Members).HasForeignKey(x => x.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            b.HasOne(x => x.User).WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
            b.Property(x => x.Role).HasConversion<string>();
        });

        modelBuilder.Entity<OrganizationInvite>(b =>
        {
            b.HasIndex(x => x.TokenHash).IsUnique();
            b.HasIndex(x => x.OrganizationId);
            b.HasOne(x => x.Organization).WithMany().HasForeignKey(x => x.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            b.Property(x => x.Role).HasConversion<string>();
            b.Property(x => x.Email).HasMaxLength(254);
            b.Property(x => x.TokenHash).HasMaxLength(64);
        });

        modelBuilder.Entity<ProjectDependency>(b =>
        {
            b.HasIndex(x => x.ProjectId);
            b.HasIndex(x => new { x.Ecosystem, x.Name });
            b.HasOne(x => x.Project).WithMany(p => p.Dependencies).HasForeignKey(x => x.ProjectId).OnDelete(DeleteBehavior.Cascade);
            b.Property(x => x.Ecosystem).HasConversion<string>();
            b.Property(x => x.VersionKind).HasConversion<string>();
            b.Property(x => x.SourceFile).HasMaxLength(200);
            b.Property(x => x.Name).HasMaxLength(300);
            b.Property(x => x.DisplayName).HasMaxLength(300);
            b.Property(x => x.Version).HasMaxLength(100);
        });

        modelBuilder.Entity<FindingTriage>(b =>
        {
            b.HasIndex(x => new { x.ProjectId, x.VulnerabilityId }).IsUnique();
            b.HasOne(x => x.Project).WithMany().HasForeignKey(x => x.ProjectId).OnDelete(DeleteBehavior.Cascade);
            b.HasOne(x => x.Vulnerability).WithMany().HasForeignKey(x => x.VulnerabilityId).OnDelete(DeleteBehavior.Cascade);
            b.Property(x => x.Status).HasConversion<string>();
            b.Property(x => x.Note).HasMaxLength(500);
            b.Property(x => x.DecidedByName).HasMaxLength(80);
        });
    }
}
