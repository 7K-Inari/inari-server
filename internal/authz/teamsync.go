package authz

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/7K-Inari/inari-server/internal/types"
)

// TeamGroupRef pairs a team with the Keycloak group whose membership grants
// team membership (tenant-<slug>/<team>). OrgID and RoleID are retained for
// PostgreSQL tenancy compatibility; neither selects an authorization role.
type TeamGroupRef struct {
	TeamID      string
	OrgID       string
	RoleID      string
	Permissions []string
	GroupPath   string
}

// TeamGroupLister enumerates every server-owned team group across all
// tenants. Keycloak is the source of membership.
type TeamGroupLister interface {
	ListTeamGroups(ctx context.Context) ([]TeamGroupRef, error)
}

// TeamGroupListerFunc adapts a function to TeamGroupLister.
type TeamGroupListerFunc func(ctx context.Context) ([]TeamGroupRef, error)

func (f TeamGroupListerFunc) ListTeamGroups(ctx context.Context) ([]TeamGroupRef, error) {
	return f(ctx)
}

// GroupUserLister lists the full user profiles of a Keycloak group's members.
type GroupUserLister interface {
	ListGroupMemberUsers(ctx context.Context, groupPath string) ([]*types.User, error)
}

// TeamMemberProjector projects a Keycloak team group's membership into the
// pure PostgreSQL users/organization_members/team_memberships projection.
// Implementations must be idempotent and must not emit membership outbox events.
type TeamMemberProjector interface {
	SyncTeamMembers(ctx context.Context, ref TeamGroupRef, members []*types.User) error
}

// OrgTeamSync reconciles Keycloak and PostgreSQL membership for IdP-brokered
// managed members. The ModelV2 IAM projector is the sole owner of the resulting
// OpenFGA relationships.
type OrgTeamSync struct {
	users      GroupUserLister
	teams      TeamGroupLister
	projection TeamMemberProjector
	metrics    ReconciliationMetrics
}

func NewPureOrgTeamSync(users GroupUserLister, teams TeamGroupLister, projection TeamMemberProjector) *OrgTeamSync {
	return &OrgTeamSync{users: users, teams: teams, projection: projection}
}

// SyncOnce reconciles every team group. A failing group is logged and skipped
// so one tenant cannot starve the others; the joined error is returned for the
// Run loop's log. Idempotent.
func (s *OrgTeamSync) SyncOnce(ctx context.Context) error {
	groups, err := s.teams.ListTeamGroups(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, g := range groups {
		if g.GroupPath == "" {
			continue
		}
		if err := s.reconcileTeamGroup(ctx, g); err != nil {
			slog.Warn("org team sync", "group", g.GroupPath, "error", err)
			errs = append(errs, fmt.Errorf("%s: %w", g.GroupPath, err))
		}
	}
	return errors.Join(errs...)
}

func (s *OrgTeamSync) reconcileTeamGroup(ctx context.Context, g TeamGroupRef) error {
	users, err := s.users.ListGroupMemberUsers(ctx, g.GroupPath)
	if err != nil {
		return err
	}
	return s.projection.SyncTeamMembers(ctx, g, users)
}

// Run reconciles on a ticker until ctx is cancelled; errors are logged, not
// fatal. A non-positive interval (misconfiguration) falls back to 30s
// instead of panicking in time.NewTicker.
func (s *OrgTeamSync) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if err := s.syncOnceObserved(ctx); err != nil {
		slog.Warn("org team sync", "error", err)
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := s.syncOnceObserved(ctx); err != nil {
				slog.Warn("org team sync", "error", err)
			}
		}
	}
}
