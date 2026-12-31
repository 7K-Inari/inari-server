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
// team membership (tenant-<slug>/<team>). OrgID and RoleID are what the DB
// membership projection denormalizes onto membership rows; Permissions is
// the team's legacy role bundle snapshot retained for tenancy compatibility.
type TeamGroupRef struct {
	TeamID      string
	OrgID       string
	RoleID      string
	Permissions []string
	GroupPath   string
}

// TeamGroupLister enumerates every server-owned team group across all
// tenants (tenancy.Service seam; the teams projection is the source of
// group paths, Keycloak is the source of membership).
type TeamGroupLister interface {
	ListTeamGroups(ctx context.Context) ([]TeamGroupRef, error)
}

// TeamGroupListerFunc adapts a function to TeamGroupLister.
type TeamGroupListerFunc func(ctx context.Context) ([]TeamGroupRef, error)

func (f TeamGroupListerFunc) ListTeamGroups(ctx context.Context) ([]TeamGroupRef, error) {
	return f(ctx)
}

// GroupUserLister lists the full user profiles of a Keycloak group's
// members (tenancy.IdentityProvider seam). User IDs feed FGA tuple
// convergence; the profiles feed the DB membership projection, so one
// Keycloak read per group drives both.
type GroupUserLister interface {
	ListGroupMemberUsers(ctx context.Context, groupPath string) ([]*types.User, error)
}

// TeamMembershipReconciliation coordinates the current invocation's V1 tuple
// changes with the pure DB projection. Compensate undoes only Apply's own
// additions/deletions; it never restores a wholesale stale snapshot.
type TeamMembershipReconciliation struct {
	Apply      func(context.Context) error
	Compensate func(context.Context) error
}

// TeamMemberProjector projects a Keycloak team group's membership into the
// DB users/memberships projection (tenancy.Service seam). Implementations
// must be idempotent and must NOT emit membership outbox events: this
// reconciler converges the FGA tuples itself, and the outbox tuple writer
// stays scoped to the invite API (single-writer discipline, ADR-0004).
type TeamMemberProjector interface {
	SyncTeamMembers(ctx context.Context, ref TeamGroupRef, members []*types.User, reconciliation ...TeamMembershipReconciliation) error
}

// OrgTeamSync reconciles Keycloak org-team group membership to
// team:<id>#member tuples AND to the DB users/memberships projection for
// every tenant (M6.W7 + M1.W1, ADR-0004). It is the convergence mechanism
// for IdP-brokered managed members, who never pass through the inline
// invite path: reflected members appear in the console member list within
// one Run interval.
type OrgTeamSync struct {
	store      Store
	users      GroupUserLister
	teams      TeamGroupLister
	projection TeamMemberProjector
	metrics    ReconciliationMetrics
}

func NewOrgTeamSync(store Store, users GroupUserLister, teams TeamGroupLister, projection TeamMemberProjector) *OrgTeamSync {
	return &OrgTeamSync{store: store, users: users, teams: teams, projection: projection}
}

// NewPureOrgTeamSync reconciles only Keycloak and PostgreSQL membership. The
// IAM projector is the sole owner of the resulting OpenFGA membership tuples.
func NewPureOrgTeamSync(users GroupUserLister, teams TeamGroupLister, projection TeamMemberProjector) *OrgTeamSync {
	return &OrgTeamSync{users: users, teams: teams, projection: projection}
}

// SyncOnce reconciles every team group in both directions — FGA tuples and
// DB projection rows: missing members get tuples + rows, tuples/rows for
// principals no longer in the Keycloak group are deleted. A failing group
// is logged and skipped so one tenant cannot starve the others; the joined
// error is returned for the Run loop's log. Idempotent.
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

// reconcileTeamGroup fetches the group's members once and coordinates both
// derived states through the tenancy organization lock. The projector decides
// whether to commit or compensate this invocation's V1 tuple changes.
func (s *OrgTeamSync) reconcileTeamGroup(ctx context.Context, g TeamGroupRef) error {
	users, err := s.users.ListGroupMemberUsers(ctx, g.GroupPath)
	if err != nil {
		return err
	}
	if s.store == nil {
		return s.projection.SyncTeamMembers(ctx, g, users)
	}
	desired := make([]Tuple, 0, len(users))
	for _, user := range users {
		if user == nil {
			return fmt.Errorf("authz: nil Keycloak user in group %s", g.GroupPath)
		}
		tuple, err := MembershipTuple(user.ID, g.TeamID)
		if err != nil {
			return err
		}
		desired = append(desired, tuple)
	}
	var compensate func(context.Context) error
	reconciliation := TeamMembershipReconciliation{
		Apply: func(applyCtx context.Context) error {
			var err error
			compensate, err = s.applyTeamMembership(applyCtx, desired, TeamObject(g.TeamID))
			return err
		},
		Compensate: func(compensateCtx context.Context) error {
			if compensate == nil {
				return nil
			}
			return compensate(compensateCtx)
		},
	}
	return s.projection.SyncTeamMembers(ctx, g, users, reconciliation)
}

// applyTeamMembership records only this invocation's changes and returns their
// idempotent inverse. It does not snapshot or restore unrelated tuple writes.
func (s *OrgTeamSync) applyTeamMembership(ctx context.Context, desired []Tuple, object string) (func(context.Context) error, error) {
	existing, err := s.store.ReadTuples(ctx, object, RelationMember)
	if err != nil {
		return nil, err
	}
	want := make(map[string]bool, len(desired))
	for _, tuple := range desired {
		want[tuple.User] = true
	}
	actual := make(map[string]bool, len(existing))
	for _, tuple := range existing {
		actual[tuple.User] = true
	}
	var writes, deletes []Tuple
	for _, tuple := range desired {
		if !actual[tuple.User] {
			writes = append(writes, tuple)
		}
	}
	for _, tuple := range existing {
		if !want[tuple.User] {
			deletes = append(deletes, tuple)
		}
	}
	compensate := func(compensateCtx context.Context) error {
		var errs []error
		if len(writes) > 0 {
			if err := s.store.DeleteTuples(compensateCtx, writes); err != nil {
				errs = append(errs, err)
			}
		}
		if len(deletes) > 0 {
			if err := s.store.WriteTuples(compensateCtx, deletes); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	if len(writes) > 0 {
		if err := s.store.WriteTuples(ctx, writes); err != nil {
			return compensate, err
		}
	}
	if len(deletes) > 0 {
		if err := s.store.DeleteTuples(ctx, deletes); err != nil {
			return compensate, err
		}
	}
	return compensate, nil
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
