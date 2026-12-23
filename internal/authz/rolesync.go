// OrgRoleSync reconciles the per-permission organization tuples from the DB
// teams/roles projection (ADR-0013): the TupleWriter applies outbox deltas,
// this reconciler converges drift in both directions. Keycloak group
// membership feeds team#member tuples via OrgTeamSync; this reconciler only
// manages team:<id>#member → organization:<id>#<permission> userset tuples.
package authz

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"
)

// RoleScope is the complete organization/team scope used by role
// reconciliation. Organizations includes active organizations with no teams.
type RoleScope struct {
	Organizations []string
	Teams         []TeamGroupRef
}

// RoleScopeLister enumerates the complete active role projection scope.
type RoleScopeLister interface {
	ListRoleScope(ctx context.Context) (RoleScope, error)
}

// OrgRoleSync converges organization permission tuples with the DB
// teams/roles projection for every tenant.
type OrgRoleSync struct {
	store   Store
	teams   TeamGroupLister
	metrics ReconciliationMetrics
}

func NewOrgRoleSync(store Store, teams TeamGroupLister) *OrgRoleSync {
	return &OrgRoleSync{store: store, teams: teams}
}

// SyncOnce runs one full desired-vs-actual convergence pass for every active
// organization, including organizations with no teams. Idempotent; failures
// are joined and returned so critical reconciliation cannot report success.
func (s *OrgRoleSync) SyncOnce(ctx context.Context) error {
	organizations, groups, err := s.roleScope(ctx)
	if err != nil {
		return err
	}
	desired := make(map[string]map[string]map[string]bool, len(organizations))
	for _, orgID := range organizations {
		desired[orgID] = map[string]map[string]bool{}
	}
	var errs []error
	for _, group := range groups {
		if _, active := desired[group.OrgID]; !active {
			continue
		}
		tuples, err := RolePermissionTuples(group.OrgID, group.TeamID, group.Permissions)
		if err != nil {
			errs = append(errs, fmt.Errorf("team %s: %w", group.TeamID, err))
			continue
		}
		for _, tuple := range tuples {
			if desired[group.OrgID][tuple.Relation] == nil {
				desired[group.OrgID][tuple.Relation] = map[string]bool{}
			}
			desired[group.OrgID][tuple.Relation][tuple.User] = true
		}
	}
	for _, orgID := range organizations {
		if err := s.convergeOrg(ctx, OrgObject(orgID), desired[orgID]); err != nil {
			slog.Warn("org role sync", "org", orgID, "error", err)
			errs = append(errs, fmt.Errorf("%s: %w", orgID, err))
		}
	}
	return errors.Join(errs...)
}

func (s *OrgRoleSync) roleScope(ctx context.Context) ([]string, []TeamGroupRef, error) {
	if lister, ok := s.teams.(RoleScopeLister); ok {
		scope, err := lister.ListRoleScope(ctx)
		if err != nil {
			return nil, nil, err
		}
		organizations := append([]string(nil), scope.Organizations...)
		sort.Strings(organizations)
		return organizations, scope.Teams, nil
	}
	// Compatibility for existing composition: older TeamGroupLister seams do
	// not expose empty organizations. The rebuild-aware PostgreSQL source
	// implements RoleScopeLister and supplies the complete scope.
	groups, err := s.teams.ListTeamGroups(ctx)
	if err != nil {
		return nil, nil, err
	}
	seen := map[string]bool{}
	var organizations []string
	for _, group := range groups {
		if !seen[group.OrgID] {
			seen[group.OrgID] = true
			organizations = append(organizations, group.OrgID)
		}
	}
	sort.Strings(organizations)
	return organizations, groups, nil
}

// convergeOrg diffs desired vs actual for every permission relation of one
// org and writes/deletes the difference. Relations with no desired tuples
// are still read so stray actual tuples are retracted.
func (s *OrgRoleSync) convergeOrg(ctx context.Context, orgObject string, desired map[string]map[string]bool) error {
	var errs []error
	for _, p := range PermissionCatalog() {
		rel, _ := PermissionRelation(p.Slug)
		actual, err := s.store.ReadTuples(ctx, orgObject, rel)
		if err != nil {
			errs = append(errs, fmt.Errorf("read %s: %w", rel, err))
			continue
		}
		want := desired[rel]
		var add, del []Tuple
		seen := map[string]bool{}
		for _, t := range actual {
			seen[t.User] = true
			if !want[t.User] {
				del = append(del, t)
			}
		}
		for userset := range want {
			if !seen[userset] {
				add = append(add, Tuple{User: userset, Relation: rel, Object: orgObject})
			}
		}
		if len(del) > 0 {
			if err := s.store.DeleteTuples(ctx, del); err != nil {
				errs = append(errs, fmt.Errorf("delete %s: %w", rel, err))
				continue
			}
		}
		if len(add) > 0 {
			if err := s.store.WriteTuples(ctx, add); err != nil {
				errs = append(errs, fmt.Errorf("write %s: %w", rel, err))
			}
		}
	}
	return errors.Join(errs...)
}

// Run reconciles on a ticker until ctx is cancelled; errors are logged, not
// fatal. Mirrors OrgTeamSync.Run (non-positive interval falls back to 30s).
func (s *OrgRoleSync) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if err := s.syncOnceObserved(ctx); err != nil {
		slog.Warn("org role sync", "error", err)
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := s.syncOnceObserved(ctx); err != nil {
				slog.Warn("org role sync", "error", err)
			}
		}
	}
}
