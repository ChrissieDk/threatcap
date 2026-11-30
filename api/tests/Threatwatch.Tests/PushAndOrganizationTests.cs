using Microsoft.EntityFrameworkCore;
using Threatwatch.Core.Data;
using Threatwatch.Core.Entities;
using Threatwatch.Core.Enums;
using Threatwatch.Core.Organizations;
using Threatwatch.Core.Projects;

namespace Threatwatch.Tests;

public class PushAndOrganizationTests : IDisposable
{
    private const string Ranges = """[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]""";
    private const string Lock = """{"packages":{"node_modules/lodash":{"version":"4.17.20"}}}""";
    private const string FixedLock = """{"packages":{"node_modules/lodash":{"version":"4.17.21"}}}""";

    private readonly ThreatwatchDbContext _db;
    private readonly ProjectService _projects;
    private readonly ProjectTokenService _tokens;
    private readonly OrganizationService _orgs;
    private readonly TriageService _triage;
    private readonly Guid _alice = NewUser("alice@example.com");
    private readonly Guid _bob = NewUser("bob@example.com");
    private readonly Guid _carol = NewUser("carol@example.com");
    private readonly Guid _vulnId = Guid.NewGuid();

    public PushAndOrganizationTests()
    {
        _db = new ThreatwatchDbContext(new DbContextOptionsBuilder<ThreatwatchDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString()).Options);
        _projects = new ProjectService(_db);
        _tokens = new ProjectTokenService(_db);
        _orgs = new OrganizationService(_db);
        _triage = new TriageService(_db);
        foreach (var (id, email) in new[] { (_alice, "alice@example.com"), (_bob, "bob@example.com"), (_carol, "carol@example.com") })
        {
            _db.Users.Add(new UserAccount
            {
                Id = id, Email = email, NormalizedEmail = email.ToUpperInvariant(), UserName = email,
                DisplayName = email.Split('@')[0], CreatedAt = DateTimeOffset.UtcNow,
            });
        }

        var v = new Vulnerability
        {
            Id = _vulnId, CanonicalId = "GHSA-lodash", Title = "lodash", Severity = Severity.High,
            PublishedAt = DateTimeOffset.UtcNow, ModifiedAt = DateTimeOffset.UtcNow,
            CreatedAt = DateTimeOffset.UtcNow, UpdatedAt = DateTimeOffset.UtcNow,
        };
        v.AffectedPackages.Add(new AffectedPackage
        {
            Id = Guid.NewGuid(), VulnerabilityId = v.Id, Ecosystem = Ecosystem.Npm,
            PackageName = "lodash", DisplayName = "lodash", AffectedRanges = Ranges, FixedVersions = ["4.17.21"],
        });
        _db.Vulnerabilities.Add(v);
        _db.SaveChanges();
    }

    public void Dispose() => _db.Dispose();

    private static Guid NewUser(string _) => Guid.NewGuid();

    private static ProjectFileInput File(string name, string content) => new(name, content);

    private async Task<Guid> EmptyProjectAsync(Guid owner, Guid? org = null)
    {
        var (created, error) = await _projects.CreateAsync(owner, "api", null, default, org, allowEmpty: true);
        Assert.Null(error);
        return created!.Id;
    }

    // ------------------------------------------------------------------ tokens and push

    [Fact]
    public async Task A_token_authenticates_only_while_active_and_is_never_stored_in_clear()
    {
        var projectId = await EmptyProjectAsync(_alice);
        var (created, error, found) = await _tokens.CreateAsync(_alice, projectId, "GitHub Actions", default);
        Assert.True(found);
        Assert.Null(error);
        Assert.StartsWith("pgn_", created!.Secret);
        Assert.DoesNotContain(created.Secret, _db.ProjectTokens.Single().TokenHash);

        Assert.Equal(projectId, (await _tokens.AuthenticateAsync(created.Secret, default))!.Id);
        Assert.NotNull(_db.ProjectTokens.Single().LastUsedAt);
        Assert.Null(await _tokens.AuthenticateAsync(created.Secret + "x", default));
        Assert.Null(await _tokens.AuthenticateAsync("not-a-token", default));

        Assert.True(await _tokens.RevokeAsync(_alice, projectId, created.Token.Id, default));
        Assert.Null(await _tokens.AuthenticateAsync(created.Secret, default));
    }

    [Fact]
    public async Task Strangers_cannot_create_or_revoke_tokens()
    {
        var projectId = await EmptyProjectAsync(_alice);
        Assert.False((await _tokens.CreateAsync(_bob, projectId, "x", default)).Found);
        var (created, _, _) = await _tokens.CreateAsync(_alice, projectId, "ci", default);
        Assert.False(await _tokens.RevokeAsync(_bob, projectId, created!.Token.Id, default));
        Assert.Null(await _tokens.ListAsync(_bob, projectId, default));
    }

    [Fact]
    public async Task Push_replaces_the_whole_project_and_reports_findings()
    {
        var projectId = await EmptyProjectAsync(_alice);
        var (created, _, _) = await _tokens.CreateAsync(_alice, projectId, "ci", default);
        var project = (await _tokens.AuthenticateAsync(created!.Secret, default))!;

        var (first, error) = await _projects.PushAsync(project, [File("package-lock.json", Lock)], true, "github-actions", default);
        Assert.Null(error);
        Assert.Equal((1, 1, 1), (first!.DependencyCount, first.FindingCount, first.HighCount));
        Assert.Equal("github-actions", _db.Projects.Single().LastPushSource);
        Assert.NotNull(_db.Projects.Single().LastPushedAt);

        // The fix lands in the repository, the next push clears the finding.
        var (second, _) = await _projects.PushAsync(project, [File("package-lock.json", FixedLock)], true, "github-actions", default);
        Assert.Equal(0, second!.FindingCount);

        // A lockfile that was removed from the repository disappears with a replacing push.
        await _projects.PushAsync(project, [File("package-lock.json", Lock), File("other-lock.json", Lock)], false, "ci", default);
        await _projects.PushAsync(project, [File("package-lock.json", FixedLock)], true, "ci", default);
        Assert.Equal(["package-lock.json"], _db.ProjectDependencies.Select(d => d.SourceFile).Distinct().ToList());
    }

    [Fact]
    public async Task Push_without_files_is_rejected()
    {
        var projectId = await EmptyProjectAsync(_alice);
        var project = _db.Projects.Single(p => p.Id == projectId);
        var (result, error) = await _projects.PushAsync(project, [], true, "ci", default);
        Assert.Null(result);
        Assert.NotNull(error);
    }

    // ------------------------------------------------------------------ organisations

    private async Task<Guid> OrgWithMembersAsync(params (Guid User, OrganizationRole Role)[] members)
    {
        var created = await _orgs.CreateAsync(_alice, "Acme", default);
        var orgId = created.Value!.Id;
        foreach (var (user, role) in members)
        {
            _db.OrganizationMembers.Add(new OrganizationMember
            {
                Id = Guid.NewGuid(), OrganizationId = orgId, UserId = user, Role = role, JoinedAt = DateTimeOffset.UtcNow,
            });
        }

        await _db.SaveChangesAsync();
        return orgId;
    }

    [Fact]
    public async Task Members_share_projects_and_triage_but_outsiders_see_nothing()
    {
        var orgId = await OrgWithMembersAsync((_bob, OrganizationRole.Member));
        var (created, _) = await _projects.CreateAsync(_alice, "shared", [File("package-lock.json", Lock)], default, orgId);

        Assert.Single(await _projects.ListAsync(_bob, default));
        Assert.Empty(await _projects.ListAsync(_carol, default));
        Assert.Null(await _projects.GetAsync(_carol, created!.Id, default));

        // Bob triages; Alice sees who decided and why.
        var (error, found) = await _triage.SetAsync(_bob, created.Id, _vulnId, TriageStatus.Ignored, null, default, "not reachable", "bob");
        Assert.True(found);
        Assert.Null(error);
        var finding = Assert.Single((await _projects.GetAsync(_alice, created.Id, default))!.Findings);
        Assert.Equal((TriageStatus.Ignored, "not reachable", "bob"), (finding.Triage, finding.TriageNote, finding.TriageBy));

        // Carol cannot triage a project she cannot see.
        Assert.False((await _triage.SetAsync(_carol, created.Id, _vulnId, TriageStatus.Ignored, null, default)).Found);
    }

    [Fact]
    public async Task Only_creators_and_admins_can_delete_projects_or_manage_tokens()
    {
        var orgId = await OrgWithMembersAsync((_bob, OrganizationRole.Member), (_carol, OrganizationRole.Admin));
        var projectId = await EmptyProjectAsync(_alice, orgId);

        Assert.False(await _projects.DeleteAsync(_bob, projectId, default));
        Assert.False((await _tokens.CreateAsync(_bob, projectId, "ci", default)).Found);
        Assert.True((await _tokens.CreateAsync(_carol, projectId, "ci", default)).Found);
        Assert.True(await _projects.DeleteAsync(_carol, projectId, default));
    }

    [Fact]
    public async Task Team_projects_feed_every_member_alerts_and_notifications()
    {
        var orgId = await OrgWithMembersAsync((_bob, OrganizationRole.Member));
        await _projects.CreateAsync(_alice, "shared", [File("package-lock.json", Lock)], default, orgId);

        var byUser = await ProjectService.LoadMergedAsync(_db, [_alice, _bob, _carol], default);
        Assert.Equal(new[] { _alice, _bob }.Order(), byUser.Keys.Order());
        Assert.DoesNotContain(_carol, byUser.Keys);
    }

    [Fact]
    public async Task Cannot_create_a_team_project_without_membership()
    {
        var orgId = await OrgWithMembersAsync();
        var (_, error) = await _projects.CreateAsync(_bob, "sneaky", null, default, orgId, allowEmpty: true);
        Assert.NotNull(error);
    }

    [Fact]
    public async Task Invitations_must_be_accepted_by_the_invited_address_and_expire_after_use()
    {
        var orgId = (await _orgs.CreateAsync(_alice, "Acme", default)).Value!.Id;
        var invite = await _orgs.InviteAsync(_alice, orgId, "bob@example.com", OrganizationRole.Member, default);
        Assert.Equal(OrgOutcome.Ok, invite.Outcome);
        var secret = invite.Value!.Secret;

        Assert.Equal(OrgOutcome.Forbidden, (await _orgs.AcceptInviteAsync(_carol, secret, default)).Outcome);
        Assert.Equal(OrgOutcome.NotFound, (await _orgs.AcceptInviteAsync(_bob, "wrong", default)).Outcome);
        Assert.Equal(OrgOutcome.Ok, (await _orgs.AcceptInviteAsync(_bob, secret, default)).Outcome);
        Assert.Equal(OrgOutcome.NotFound, (await _orgs.AcceptInviteAsync(_bob, secret, default)).Outcome);

        var detail = (await _orgs.GetAsync(_alice, orgId, default))!;
        Assert.Equal(2, detail.Members.Count);
        Assert.Empty(detail.Invites);
    }

    [Fact]
    public async Task Members_cannot_invite_and_only_the_owner_can_make_admins()
    {
        var orgId = await OrgWithMembersAsync((_bob, OrganizationRole.Member), (_carol, OrganizationRole.Admin));
        Assert.Equal(OrgOutcome.Forbidden, (await _orgs.InviteAsync(_bob, orgId, "x@example.com", OrganizationRole.Member, default)).Outcome);
        Assert.Equal(OrgOutcome.Forbidden, (await _orgs.InviteAsync(_carol, orgId, "x@example.com", OrganizationRole.Admin, default)).Outcome);
        Assert.Equal(OrgOutcome.Ok, (await _orgs.InviteAsync(_carol, orgId, "x@example.com", OrganizationRole.Member, default)).Outcome);
        Assert.Equal(OrgOutcome.Forbidden, (await _orgs.SetRoleAsync(_carol, orgId, _bob, OrganizationRole.Admin, default)).Outcome);
        Assert.Equal(OrgOutcome.Ok, (await _orgs.SetRoleAsync(_alice, orgId, _bob, OrganizationRole.Admin, default)).Outcome);
    }

    [Fact]
    public async Task The_owner_cannot_be_removed_and_a_leaving_members_projects_stay_with_the_team()
    {
        var orgId = await OrgWithMembersAsync((_bob, OrganizationRole.Member));
        var projectId = await EmptyProjectAsync(_bob, orgId);

        Assert.Equal(OrgOutcome.Invalid, (await _orgs.RemoveMemberAsync(_alice, orgId, _alice, default)).Outcome);
        Assert.Equal(OrgOutcome.Ok, (await _orgs.RemoveMemberAsync(_bob, orgId, _bob, default)).Outcome);
        Assert.Equal(_alice, _db.Projects.Single(p => p.Id == projectId).UserId);
        Assert.Null(await _projects.GetAsync(_bob, projectId, default));
    }

    [Fact]
    public async Task Deleting_a_user_hands_the_team_to_someone_else_or_removes_an_empty_one()
    {
        var shared = await OrgWithMembersAsync((_bob, OrganizationRole.Member));
        var solo = (await _orgs.CreateAsync(_alice, "Solo", default)).Value!.Id;
        var teamProject = await EmptyProjectAsync(_alice, shared);

        await _orgs.PrepareUserDeletionAsync(_alice, default);

        Assert.Equal(OrganizationRole.Owner, _db.OrganizationMembers.Single(m => m.OrganizationId == shared && m.UserId == _bob).Role);
        Assert.Equal(_bob, _db.Projects.Single(p => p.Id == teamProject).UserId);
        Assert.False(await _db.Organizations.AnyAsync(o => o.Id == solo));
    }

    [Fact]
    public async Task Moving_a_project_needs_membership_of_the_target()
    {
        var orgId = await OrgWithMembersAsync();
        var projectId = await EmptyProjectAsync(_bob);
        Assert.NotNull((await _projects.MoveAsync(_bob, projectId, orgId, default)).Error);
        var mine = await EmptyProjectAsync(_alice);
        Assert.Null((await _projects.MoveAsync(_alice, mine, orgId, default)).Error);
        Assert.Equal(orgId, _db.Projects.Single(p => p.Id == mine).OrganizationId);
    }
}
