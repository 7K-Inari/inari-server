package tenancy

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

// assertLegacyAdminAfterRemoval preserves the V1-only lifecycle guard. Semantic
// membership flows use the IAM member-aware guard alone, never legacy role behavior.
func (s *Service) assertLegacyAdminAfterRemoval(ctx context.Context, q db.Querier, orgID, userID, teamID string, organization bool) error {
	if s.pureIAMLifecycle {
		return nil
	}
	return s.store.assertLegacyAdminAfterRemoval(ctx, q, orgID, userID, teamID, organization)
}

// teamByName resolves a team and the org role its membership grants.
func (s *Service) teamByName(ctx context.Context, orgID, teamName string) (*types.Team, error) {
	return s.store.GetTeamByName(ctx, s.db.Pool, orgID, teamName)
}

// resolveMemberSubject resolves a member subject: a Keycloak user UUID, or a
// user email (the console's invite form submits an email). It returns the
// user profile; callers must use user.ID for all subsequent operations.
func (s *Service) resolveMemberSubject(ctx context.Context, subject string) (*types.User, error) {
	user, err := s.idp.GetUser(ctx, subject)
	if err == nil {
		return user, nil
	}
	if !errors.Is(err, ErrUserNotFound) || !strings.Contains(subject, "@") {
		return nil, err
	}
	return s.idp.GetUserByEmail(ctx, subject)
}

// InviteMember adds organization membership and optional teams without
// replacing any existing membership or RoleBinding.
func (s *Service) InviteMember(ctx context.Context, actor, slug, userID string, teamNames []string) error {
	user, err := s.resolveMemberSubject(ctx, userID)
	if err != nil {
		return err
	}
	userID = user.ID
	org, err := s.store.GetOrganizationBySlug(ctx, s.db.Pool, slug)
	if err != nil {
		return err
	}
	uniqueNames := append([]string(nil), teamNames...)
	sort.Strings(uniqueNames)
	teams := make([]*types.Team, 0, len(uniqueNames))
	previous := ""
	for _, name := range uniqueNames {
		if name == "" {
			return ErrTeamNotFound
		}
		if name == previous {
			continue
		}
		team, err := s.teamByName(ctx, org.ID, name)
		if err != nil {
			return err
		}
		teams = append(teams, team)
		previous = name
	}
	releaseSeat, err := s.admitNewSeat(ctx, org, userID)
	if err != nil {
		return err
	}
	defer releaseSeat()
	return s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.LockOrgForGuardrail(ctx, tx, org.ID); err != nil {
			return err
		}
		// Re-resolve every team under the same organization lock used by
		// retirement so an invite cannot join a concurrently retired team.
		for index, team := range teams {
			current, err := s.store.GetTeamByName(ctx, tx, org.ID, team.Name)
			if err != nil {
				return err
			}
			teams[index] = current
		}
		if err := s.store.UpsertUser(ctx, tx, user); err != nil {
			return err
		}
		if err := s.idp.AddOrganizationMember(ctx, org.KeycloakOrgID, userID); err != nil {
			return fmt.Errorf("tenancy: add org member: %w", err)
		}
		for _, team := range teams {
			if err := s.idp.AddGroupMember(ctx, team.KeycloakGroupPath, userID); err != nil {
				return fmt.Errorf("tenancy: add group member: %w", err)
			}
		}
		organizationChanged, err := s.store.UpsertOrganizationMember(ctx, tx, org.ID, userID)
		if err != nil {
			return err
		}
		for _, team := range teams {
			inserted, err := s.store.AddTeamMembership(ctx, tx, org.ID, team.ID, userID)
			if err != nil {
				return err
			}
			if !inserted {
				continue
			}
			if err := s.audit.Record(ctx, tx, &types.AuditEvent{
				OrgID: org.ID, Actor: actor, Action: "membership.added", ObjectType: "user", ObjectID: userID,
				Payload: []byte(fmt.Sprintf(`{"teamId":%q,"team":%q}`, team.ID, team.Name)),
			}); err != nil {
				return err
			}
			if err := audit.AppendOutbox(ctx, tx, org.ID, types.EventMembershipAdded, membershipEventPayload{
				OrgID: org.ID, TeamID: team.ID, UserID: userID,
			}); err != nil {
				return err
			}
		}
		if !organizationChanged {
			return nil
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: org.ID, Actor: actor, Action: "member.added", ObjectType: "user", ObjectID: userID,
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, org.ID, iam.EventOrganizationMemberAdded, organizationMemberLifecyclePayload{
			OrgID: org.ID, UserID: userID, Actor: actor,
		})
	})
}

// AddMember validates the subject and delegates to the organization invitation
// path with exactly one optional team.
func (s *Service) AddMember(ctx context.Context, actor, slug, teamName, userID string) error {
	teams := []string{}
	if teamName != "" {
		teams = append(teams, teamName)
	}
	return s.InviteMember(ctx, actor, slug, userID, teams)
}

// RemoveMember removes one team membership after checking that effective
// administration survives. Organization membership and direct-user bindings
// remain unchanged.
func (s *Service) RemoveMember(ctx context.Context, actor, slug, teamName, userID string) error {
	org, err := s.store.GetOrganizationBySlug(ctx, s.db.Pool, slug)
	if err != nil {
		return err
	}
	team, err := s.teamByName(ctx, org.ID, teamName)
	if err != nil {
		return err
	}
	lifecycle, err := s.iamLifecycle()
	if err != nil {
		return err
	}
	if err := lifecycle.AssertTeamMemberRemoval(ctx, s.db.Pool, org.ID, team.ID, userID); err != nil {
		return err
	}
	if err := s.assertLegacyAdminAfterRemoval(ctx, s.db.Pool, org.ID, userID, team.ID, false); err != nil {
		return err
	}
	return s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.LockOrgForGuardrail(ctx, tx, org.ID); err != nil {
			return err
		}
		current, err := s.store.GetTeamByName(ctx, tx, org.ID, team.Name)
		if err != nil {
			return err
		}
		team = current
		if err := lifecycle.AssertTeamMemberRemoval(ctx, tx, org.ID, team.ID, userID); err != nil {
			return err
		}
		if err := s.assertLegacyAdminAfterRemoval(ctx, tx, org.ID, userID, team.ID, false); err != nil {
			return err
		}
		if err := s.idp.RemoveGroupMember(ctx, team.KeycloakGroupPath, userID); err != nil {
			return fmt.Errorf("tenancy: remove group member: %w", err)
		}
		removed, err := s.store.RemoveTeamMembership(ctx, tx, org.ID, team.ID, userID)
		if err != nil {
			return err
		}
		if !removed {
			return nil
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: org.ID, Actor: actor, Action: "membership.removed", ObjectType: "user", ObjectID: userID,
			Payload: []byte(fmt.Sprintf(`{"teamId":%q,"team":%q}`, team.ID, team.Name)),
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, org.ID, types.EventMembershipRemoved, membershipEventPayload{
			OrgID: org.ID, TeamID: team.ID, UserID: userID,
		})
	})
}

// ListMembers returns the team's members for the console. A non-empty
// query filters by case-insensitive email substring.
func (s *Service) ListMembers(ctx context.Context, orgID, teamID, query string) ([]MemberView, error) {
	return s.store.ListMembers(ctx, s.db.Pool, orgID, teamID, query)
}

// ListOrgMembers returns the org-wide member view (highest role + teams). A
// non-empty query filters by case-insensitive email substring.
//
// The memberships projection only carries users with a team/role
// assignment; the Keycloak organization is the source of truth for org
// membership itself. Union both so a member with no role/team yet (e.g. a
// freshly invited user) is still discoverable by the console's user picker.
func (s *Service) ListOrgMembers(ctx context.Context, orgID, query string) ([]OrgMemberView, error) {
	members, err := s.store.ListOrgMembers(ctx, s.db.Pool, orgID, query)
	if err != nil {
		return nil, err
	}
	org, err := s.store.GetOrganizationByID(ctx, s.db.Pool, orgID)
	if err != nil {
		return nil, err
	}
	kcMembers, err := s.idp.ListOrganizationMembers(ctx, org.KeycloakOrgID)
	if err != nil {
		return nil, fmt.Errorf("tenancy: list org members: %w", err)
	}
	seen := make(map[string]bool, len(members))
	for _, m := range members {
		seen[m.UserID] = true
	}
	q := strings.ToLower(query)
	for _, u := range kcMembers {
		if seen[u.ID] {
			continue
		}
		seen[u.ID] = true
		if q != "" && !strings.Contains(strings.ToLower(u.Email), q) {
			continue
		}
		// Persist the profile so the member renders with email/display name
		// on subsequent reads even if the idp listing degrades.
		_ = s.store.UpsertUser(ctx, s.db.Pool, u)
		members = append(members, OrgMemberView{
			UserID:      u.ID,
			Email:       u.Email,
			DisplayName: u.DisplayName,
		})
	}
	return members, nil
}

// RemoveOrgMember removes a user from all teams and the Keycloak org after
// proving that another effective administrator remains. The organization lock
// is held across the transactional recheck and external mutations, closing the
// concurrent last-admin TOCTOU race.
func (s *Service) RemoveOrgMember(ctx context.Context, actor, slug, userID string) error {
	org, err := s.store.GetOrganizationBySlug(ctx, s.db.Pool, slug)
	if err != nil {
		return err
	}
	lifecycle, err := s.iamLifecycle()
	if err != nil {
		return err
	}
	if err := lifecycle.AssertOrganizationMemberRemoval(ctx, s.db.Pool, org.ID, userID); err != nil {
		return err
	}
	if err := s.assertLegacyAdminAfterRemoval(ctx, s.db.Pool, org.ID, userID, "", true); err != nil {
		return err
	}
	return s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.LockOrgForGuardrail(ctx, tx, org.ID); err != nil {
			return err
		}
		if err := lifecycle.AssertOrganizationMemberRemoval(ctx, tx, org.ID, userID); err != nil {
			return err
		}
		if err := s.assertLegacyAdminAfterRemoval(ctx, tx, org.ID, userID, "", true); err != nil {
			return err
		}
		current, err := s.store.ListTeamMembershipPaths(ctx, tx, org.ID, userID)
		if err != nil {
			return err
		}
		for _, membership := range current {
			if err := s.idp.RemoveGroupMember(ctx, membership.GroupPath, userID); err != nil {
				return fmt.Errorf("tenancy: remove group member: %w", err)
			}
		}
		if err := s.idp.RemoveOrganizationMember(ctx, org.KeycloakOrgID, userID); err != nil {
			return fmt.Errorf("tenancy: remove org member: %w", err)
		}
		removedTeams := 0
		for _, membership := range current {
			removed, err := s.store.RemoveTeamMembership(ctx, tx, org.ID, membership.TeamID, userID)
			if err != nil {
				return err
			}
			if !removed {
				continue
			}
			removedTeams++
			if err := audit.AppendOutbox(ctx, tx, org.ID, types.EventMembershipRemoved, membershipEventPayload{
				OrgID: org.ID, TeamID: membership.TeamID, UserID: userID,
			}); err != nil {
				return err
			}
		}
		deactivated, revision, err := lifecycle.DeactivateDirectUserBindingsAfterGuard(ctx, tx, org.ID, userID, actor)
		if err != nil {
			return err
		}
		removedOrganization, err := s.store.RemoveOrganizationMember(ctx, tx, org.ID, userID)
		if err != nil {
			return err
		}
		if !removedOrganization && removedTeams == 0 && len(deactivated) == 0 {
			return nil
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: org.ID, Actor: actor, Action: "member.removed", ObjectType: "user", ObjectID: userID,
			Payload: []byte(fmt.Sprintf(`{"teams":%d,"deactivatedRoleBindings":%d}`, removedTeams, len(deactivated))),
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, org.ID, iam.EventOrganizationMemberRemoved, organizationMemberLifecyclePayload{
			OrgID: org.ID, UserID: userID, Actor: actor, PolicyRevision: revision.Revision,
		})
	})
}
