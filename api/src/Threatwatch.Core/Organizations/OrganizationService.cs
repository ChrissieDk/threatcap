using System.Security.Cryptography;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Threatwatch.Core.Data;
using Threatwatch.Core.Entities;
using Threatwatch.Core.Enums;
using Threatwatch.Core.Identity;
using Threatwatch.Core.Projects;

namespace Threatwatch.Core.Organizations;

public record OrganizationSummaryDto(Guid Id, string Name, OrganizationRole Role, int MemberCount, int ProjectCount);

public record OrganizationMemberDto(Guid UserId, string DisplayName, string Email, OrganizationRole Role, DateTimeOffset JoinedAt);

public record OrganizationInviteDto(Guid Id, string Email, OrganizationRole Role, DateTimeOffset CreatedAt, DateTimeOffset ExpiresAt);

public record OrganizationDetailDto(
    Guid Id,
    string Name,
    OrganizationRole Role,
    IReadOnlyList<OrganizationMemberDto> Members,
    IReadOnlyList<OrganizationInviteDto> Invites,
    int ProjectCount);

/// <summary>The link secret is only returned when the invitation is created.</summary>
public record CreatedInviteDto(OrganizationInviteDto Invite, string Secret, string OrganizationName);

public record InvitePreviewDto(string OrganizationName, string Email, OrganizationRole Role, string InvitedBy, bool EmailMatches);

public enum OrgOutcome { Ok, NotFound, Forbidden, Invalid }

public record OrgResult<T>(OrgOutcome Outcome, T? Value = default, string? Error = null)
{
    public static OrgResult<T> Ok(T value) => new(OrgOutcome.Ok, value);
    public static OrgResult<T> NotFound() => new(OrgOutcome.NotFound);
    public static OrgResult<T> Forbidden(string? message = null) => new(OrgOutcome.Forbidden, default, message);
    public static OrgResult<T> Invalid(string message) => new(OrgOutcome.Invalid, default, message);
}

/// <summary>Teams: shared projects and triage. Roles are Owner, Admin and Member.</summary>
public class OrganizationService(ThreatwatchDbContext db)
{
    public const int MaxOrganizationsOwnedPerUser = 5;
    public const int MaxMembersPerOrganization = 25;
    public const int MaxPendingInvites = 25;
    public static readonly TimeSpan InviteLifetime = TimeSpan.FromDays(7);

    public async Task<IReadOnlyList<OrganizationSummaryDto>> ListAsync(Guid userId, CancellationToken ct)
    {
        var mine = await db.OrganizationMembers.AsNoTracking()
            .Where(m => m.UserId == userId)
            .Select(m => new { m.OrganizationId, m.Organization.Name, m.Role })
            .ToListAsync(ct);
        var ids = mine.Select(m => m.OrganizationId).ToList();
        var members = await db.OrganizationMembers.Where(m => ids.Contains(m.OrganizationId))
            .GroupBy(m => m.OrganizationId).Select(g => new { g.Key, N = g.Count() }).ToListAsync(ct);
        var projects = await db.Projects.Where(p => p.OrganizationId != null && ids.Contains(p.OrganizationId.Value))
            .GroupBy(p => p.OrganizationId!.Value).Select(g => new { g.Key, N = g.Count() }).ToListAsync(ct);
        return mine.OrderBy(m => m.Name)
            .Select(m => new OrganizationSummaryDto(
                m.OrganizationId, m.Name, m.Role,
                members.FirstOrDefault(x => x.Key == m.OrganizationId)?.N ?? 0,
                projects.FirstOrDefault(x => x.Key == m.OrganizationId)?.N ?? 0))
            .ToList();
    }

    public async Task<OrgResult<OrganizationSummaryDto>> CreateAsync(Guid userId, string? name, CancellationToken ct)
    {
        var trimmed = name?.Trim() ?? "";
        if (trimmed.Length is 0 or > 80) return OrgResult<OrganizationSummaryDto>.Invalid("Organisation name is required (at most 80 characters).");
        if (await db.OrganizationMembers.CountAsync(m => m.UserId == userId && m.Role == OrganizationRole.Owner, ct) >= MaxOrganizationsOwnedPerUser)
        {
            return OrgResult<OrganizationSummaryDto>.Invalid($"You can own at most {MaxOrganizationsOwnedPerUser} organisations.");
        }

        var now = DateTimeOffset.UtcNow;
        var org = new Organization { Id = Guid.NewGuid(), Name = trimmed, CreatedAt = now };
        db.Organizations.Add(org);
        db.OrganizationMembers.Add(new OrganizationMember
        {
            Id = Guid.NewGuid(), OrganizationId = org.Id, UserId = userId, Role = OrganizationRole.Owner, JoinedAt = now,
        });
        await db.SaveChangesAsync(ct);
        return OrgResult<OrganizationSummaryDto>.Ok(new OrganizationSummaryDto(org.Id, org.Name, OrganizationRole.Owner, 1, 0));
    }

    public async Task<OrganizationDetailDto?> GetAsync(Guid userId, Guid orgId, CancellationToken ct)
    {
        var me = await db.OrganizationMembers.AsNoTracking()
            .Include(m => m.Organization)
            .FirstOrDefaultAsync(m => m.OrganizationId == orgId && m.UserId == userId, ct);
        if (me is null) return null;

        var members = await db.OrganizationMembers.AsNoTracking()
            .Where(m => m.OrganizationId == orgId)
            .OrderByDescending(m => m.Role).ThenBy(m => m.JoinedAt)
            .Select(m => new OrganizationMemberDto(m.UserId, m.User.DisplayName, m.User.Email ?? "", m.Role, m.JoinedAt))
            .ToListAsync(ct);
        var now = DateTimeOffset.UtcNow;
        // Only admins see who has been invited.
        var invites = me.Role >= OrganizationRole.Admin
            ? await db.OrganizationInvites.AsNoTracking()
                .Where(i => i.OrganizationId == orgId && i.AcceptedAt == null && i.ExpiresAt > now)
                .OrderByDescending(i => i.CreatedAt)
                .Select(i => new OrganizationInviteDto(i.Id, i.Email, i.Role, i.CreatedAt, i.ExpiresAt))
                .ToListAsync(ct)
            : [];
        var projectCount = await db.Projects.CountAsync(p => p.OrganizationId == orgId, ct);
        return new OrganizationDetailDto(orgId, me.Organization.Name, me.Role, members, invites, projectCount);
    }

    public async Task<OrgResult<bool>> RenameAsync(Guid userId, Guid orgId, string? name, CancellationToken ct)
    {
        var role = await RoleAsync(userId, orgId, ct);
        if (role is null) return OrgResult<bool>.NotFound();
        if (role < OrganizationRole.Admin) return OrgResult<bool>.Forbidden("Only admins can rename the organisation.");
        var trimmed = name?.Trim() ?? "";
        if (trimmed.Length is 0 or > 80) return OrgResult<bool>.Invalid("Organisation name is required (at most 80 characters).");

        var org = await db.Organizations.FirstAsync(o => o.Id == orgId, ct);
        org.Name = trimmed;
        await db.SaveChangesAsync(ct);
        return OrgResult<bool>.Ok(true);
    }

    /// <summary>Deletes the organisation and every project in it.</summary>
    public async Task<OrgResult<bool>> DeleteAsync(Guid userId, Guid orgId, CancellationToken ct)
    {
        var role = await RoleAsync(userId, orgId, ct);
        if (role is null) return OrgResult<bool>.NotFound();
        if (role < OrganizationRole.Owner) return OrgResult<bool>.Forbidden("Only the owner can delete the organisation.");

        db.Organizations.Remove(await db.Organizations.FirstAsync(o => o.Id == orgId, ct));
        await db.SaveChangesAsync(ct);
        return OrgResult<bool>.Ok(true);
    }

    public async Task<OrgResult<CreatedInviteDto>> InviteAsync(
        Guid userId, Guid orgId, string? email, OrganizationRole role, CancellationToken ct)
    {
        var mine = await RoleAsync(userId, orgId, ct);
        if (mine is null) return OrgResult<CreatedInviteDto>.NotFound();
        if (mine < OrganizationRole.Admin) return OrgResult<CreatedInviteDto>.Forbidden("Only admins can invite people.");
        if (role is not (OrganizationRole.Member or OrganizationRole.Admin))
        {
            return OrgResult<CreatedInviteDto>.Invalid("Invite people as a member or an admin.");
        }

        if (role == OrganizationRole.Admin && mine < OrganizationRole.Owner)
        {
            return OrgResult<CreatedInviteDto>.Forbidden("Only the owner can invite admins.");
        }

        var address = email?.Trim() ?? "";
        if (!AccountRules.IsValidEmail(address)) return OrgResult<CreatedInviteDto>.Invalid("Enter a valid email address.");

        var now = DateTimeOffset.UtcNow;
        var memberCount = await db.OrganizationMembers.CountAsync(m => m.OrganizationId == orgId, ct);
        var pending = await db.OrganizationInvites.CountAsync(i => i.OrganizationId == orgId && i.AcceptedAt == null && i.ExpiresAt > now, ct);
        if (memberCount + pending >= MaxMembersPerOrganization)
        {
            return OrgResult<CreatedInviteDto>.Invalid($"An organisation can have at most {MaxMembersPerOrganization} members, counting open invitations.");
        }

        if (pending >= MaxPendingInvites) return OrgResult<CreatedInviteDto>.Invalid("Too many open invitations. Revoke some first.");
        if (await db.OrganizationMembers.AnyAsync(m => m.OrganizationId == orgId && m.User.NormalizedEmail == address.ToUpperInvariant(), ct))
        {
            return OrgResult<CreatedInviteDto>.Invalid("That person is already a member.");
        }

        // One open invitation per address: a fresh one replaces the old.
        var stale = await db.OrganizationInvites
            .Where(i => i.OrganizationId == orgId && i.AcceptedAt == null && i.Email == address.ToLowerInvariant())
            .ToListAsync(ct);
        db.OrganizationInvites.RemoveRange(stale);

        var secret = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var invite = new OrganizationInvite
        {
            Id = Guid.NewGuid(),
            OrganizationId = orgId,
            Email = address.ToLowerInvariant(),
            Role = role,
            TokenHash = ProjectTokenService.Hash(secret),
            InvitedByUserId = userId,
            CreatedAt = now,
            ExpiresAt = now + InviteLifetime,
        };
        db.OrganizationInvites.Add(invite);
        await db.SaveChangesAsync(ct);
        var orgName = (await db.Organizations.AsNoTracking().FirstAsync(o => o.Id == orgId, ct)).Name;
        return OrgResult<CreatedInviteDto>.Ok(new CreatedInviteDto(
            new OrganizationInviteDto(invite.Id, invite.Email, invite.Role, invite.CreatedAt, invite.ExpiresAt), secret, orgName));
    }

    public async Task<OrgResult<bool>> RevokeInviteAsync(Guid userId, Guid orgId, Guid inviteId, CancellationToken ct)
    {
        var role = await RoleAsync(userId, orgId, ct);
        if (role is null) return OrgResult<bool>.NotFound();
        if (role < OrganizationRole.Admin) return OrgResult<bool>.Forbidden("Only admins can revoke invitations.");
        var invite = await db.OrganizationInvites.FirstOrDefaultAsync(i => i.Id == inviteId && i.OrganizationId == orgId, ct);
        if (invite is null) return OrgResult<bool>.NotFound();
        db.OrganizationInvites.Remove(invite);
        await db.SaveChangesAsync(ct);
        return OrgResult<bool>.Ok(true);
    }

    public async Task<OrgResult<InvitePreviewDto>> PreviewInviteAsync(Guid userId, string? secret, CancellationToken ct)
    {
        var invite = await FindOpenInviteAsync(secret, ct);
        if (invite is null) return OrgResult<InvitePreviewDto>.NotFound();
        var inviter = await db.Users.AsNoTracking().Where(u => u.Id == invite.InvitedByUserId).Select(u => u.DisplayName).FirstOrDefaultAsync(ct);
        var email = await db.Users.AsNoTracking().Where(u => u.Id == userId).Select(u => u.Email).FirstOrDefaultAsync(ct);
        return OrgResult<InvitePreviewDto>.Ok(new InvitePreviewDto(
            invite.Organization.Name, invite.Email, invite.Role, inviter ?? "A teammate",
            string.Equals(email, invite.Email, StringComparison.OrdinalIgnoreCase)));
    }

    public async Task<OrgResult<OrganizationSummaryDto>> AcceptInviteAsync(Guid userId, string? secret, CancellationToken ct)
    {
        var invite = await FindOpenInviteAsync(secret, ct);
        if (invite is null) return OrgResult<OrganizationSummaryDto>.NotFound();

        var email = await db.Users.AsNoTracking().Where(u => u.Id == userId).Select(u => u.Email).FirstOrDefaultAsync(ct);
        if (!string.Equals(email, invite.Email, StringComparison.OrdinalIgnoreCase))
        {
            return OrgResult<OrganizationSummaryDto>.Forbidden($"This invitation was sent to {invite.Email}. Sign in with that address to accept it.");
        }

        var now = DateTimeOffset.UtcNow;
        if (!await db.OrganizationMembers.AnyAsync(m => m.OrganizationId == invite.OrganizationId && m.UserId == userId, ct))
        {
            if (await db.OrganizationMembers.CountAsync(m => m.OrganizationId == invite.OrganizationId, ct) >= MaxMembersPerOrganization)
            {
                return OrgResult<OrganizationSummaryDto>.Invalid("This organisation is full.");
            }

            db.OrganizationMembers.Add(new OrganizationMember
            {
                Id = Guid.NewGuid(), OrganizationId = invite.OrganizationId, UserId = userId, Role = invite.Role, JoinedAt = now,
            });
        }

        invite.AcceptedAt = now;
        await db.SaveChangesAsync(ct);
        var summary = (await ListAsync(userId, ct)).First(o => o.Id == invite.OrganizationId);
        return OrgResult<OrganizationSummaryDto>.Ok(summary);
    }

    public async Task<OrgResult<bool>> SetRoleAsync(Guid userId, Guid orgId, Guid memberUserId, OrganizationRole role, CancellationToken ct)
    {
        var mine = await RoleAsync(userId, orgId, ct);
        if (mine is null) return OrgResult<bool>.NotFound();
        if (mine < OrganizationRole.Owner) return OrgResult<bool>.Forbidden("Only the owner can change roles.");
        if (role is not (OrganizationRole.Member or OrganizationRole.Admin)) return OrgResult<bool>.Invalid("Choose member or admin.");
        var member = await db.OrganizationMembers.FirstOrDefaultAsync(m => m.OrganizationId == orgId && m.UserId == memberUserId, ct);
        if (member is null) return OrgResult<bool>.NotFound();
        if (member.Role == OrganizationRole.Owner) return OrgResult<bool>.Invalid("The owner's role cannot be changed.");
        member.Role = role;
        await db.SaveChangesAsync(ct);
        return OrgResult<bool>.Ok(true);
    }

    /// <summary>Removes a member, or lets someone leave. The owner cannot be removed or leave; delete the organisation instead.</summary>
    public async Task<OrgResult<bool>> RemoveMemberAsync(Guid userId, Guid orgId, Guid memberUserId, CancellationToken ct)
    {
        var mine = await RoleAsync(userId, orgId, ct);
        if (mine is null) return OrgResult<bool>.NotFound();
        var member = await db.OrganizationMembers.FirstOrDefaultAsync(m => m.OrganizationId == orgId && m.UserId == memberUserId, ct);
        if (member is null) return OrgResult<bool>.NotFound();
        if (member.Role == OrganizationRole.Owner) return OrgResult<bool>.Invalid("The owner cannot be removed. Delete the organisation instead.");

        var leaving = memberUserId == userId;
        if (!leaving && (mine < OrganizationRole.Admin || (member.Role >= OrganizationRole.Admin && mine < OrganizationRole.Owner)))
        {
            return OrgResult<bool>.Forbidden("You do not have permission to remove this member.");
        }

        // Projects they created for the team stay with the team: hand them to the owner.
        var ownerId = await db.OrganizationMembers
            .Where(m => m.OrganizationId == orgId && m.Role == OrganizationRole.Owner)
            .Select(m => m.UserId).FirstAsync(ct);
        foreach (var project in await db.Projects.Where(p => p.OrganizationId == orgId && p.UserId == memberUserId).ToListAsync(ct))
        {
            project.UserId = ownerId;
        }

        db.OrganizationMembers.Remove(member);
        await db.SaveChangesAsync(ct);
        return OrgResult<bool>.Ok(true);
    }

    /// <summary>
    /// Called before a user is deleted. Organisations they solely own are deleted when nobody else is in them,
    /// otherwise ownership passes to the longest-standing admin or member; their team projects move to the new owner.
    /// </summary>
    public async Task PrepareUserDeletionAsync(Guid userId, CancellationToken ct)
    {
        var owned = await db.OrganizationMembers.Where(m => m.UserId == userId && m.Role == OrganizationRole.Owner).ToListAsync(ct);
        foreach (var membership in owned)
        {
            var successor = await db.OrganizationMembers
                .Where(m => m.OrganizationId == membership.OrganizationId && m.UserId != userId)
                .OrderByDescending(m => m.Role).ThenBy(m => m.JoinedAt)
                .FirstOrDefaultAsync(ct);
            if (successor is null)
            {
                db.Organizations.Remove(await db.Organizations.FirstAsync(o => o.Id == membership.OrganizationId, ct));
                continue;
            }

            successor.Role = OrganizationRole.Owner;
        }

        foreach (var project in await db.Projects.Where(p => p.UserId == userId && p.OrganizationId != null).ToListAsync(ct))
        {
            var successor = await db.OrganizationMembers
                .Where(m => m.OrganizationId == project.OrganizationId && m.UserId != userId)
                .OrderByDescending(m => m.Role).ThenBy(m => m.JoinedAt)
                .Select(m => (Guid?)m.UserId).FirstOrDefaultAsync(ct);
            if (successor is { } next) project.UserId = next;
        }

        await db.SaveChangesAsync(ct);
    }

    private async Task<OrganizationRole?> RoleAsync(Guid userId, Guid orgId, CancellationToken ct) =>
        await db.OrganizationMembers.AsNoTracking()
            .Where(m => m.OrganizationId == orgId && m.UserId == userId)
            .Select(m => (OrganizationRole?)m.Role)
            .FirstOrDefaultAsync(ct);

    private async Task<OrganizationInvite?> FindOpenInviteAsync(string? secret, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(secret) || secret.Length > 100) return null;
        var hash = ProjectTokenService.Hash(secret);
        var now = DateTimeOffset.UtcNow;
        return await db.OrganizationInvites.Include(i => i.Organization)
            .FirstOrDefaultAsync(i => i.TokenHash == hash && i.AcceptedAt == null && i.ExpiresAt > now, ct);
    }
}
