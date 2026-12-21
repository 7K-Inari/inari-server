package authz

import (
	"context"
	"log/slog"
	"time"
)

// GroupMemberLister lists the Keycloak user ids of the platform admin group
// (tenancy.IdentityProvider seam).
type GroupMemberLister interface {
	ListGroupMembers(ctx context.Context, groupPath string) ([]string, error)
}

// PlatformGroupSync reconciles the Keycloak platform admin group to
// platform:inari org_creator tuples (M1.W2, ADR-0003). It is the single
// writer for org_creator tuples; superuser is out of scope. Consistency
// window: one Run interval after a group membership change.
type PlatformGroupSync struct {
	store   Store
	members GroupMemberLister
	group   string
	metrics ReconciliationMetrics
}

func NewPlatformGroupSync(store Store, members GroupMemberLister, group string) *PlatformGroupSync {
	return &PlatformGroupSync{store: store, members: members, group: group}
}

// SyncOnce reconciles the platform admin group to org_creator tuples on
// platform:inari. Idempotent.
func (s *PlatformGroupSync) SyncOnce(ctx context.Context) error {
	return reconcileGroup(ctx, s.store, s.members, s.group, ObjectPlatform, RelationOrgCreator)
}

// reconcileGroup diffs Keycloak group membership against the stored tuples
// for (object, relation) and writes/deletes the set difference in both
// directions. Keycloak is the source of truth; FGA state is derived from
// group membership on every pass. Idempotent.
func reconcileGroup(ctx context.Context, store Store, members GroupMemberLister, groupPath, object, relation string) error {
	ids, err := members.ListGroupMembers(ctx, groupPath)
	if err != nil {
		return err
	}
	desired, err := PlatformAdminTuples(ids)
	if err != nil {
		return err
	}
	return reconcileDesiredTuples(ctx, store, desired, object, relation)
}

// reconcileDesiredTuples converges one object/relation to the pure builder's
// desired set. It is shared by platform and team membership reconciliation.
func reconcileDesiredTuples(ctx context.Context, store Store, desired []Tuple, object, relation string) error {
	existing, err := store.ReadTuples(ctx, object, relation)
	if err != nil {
		return err
	}
	want := make(map[string]bool, len(desired))
	for _, tuple := range desired {
		want[tuple.User] = true
	}
	actual := map[string]bool{}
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
	if len(writes) > 0 {
		if err := store.WriteTuples(ctx, writes); err != nil {
			return err
		}
	}
	if len(deletes) > 0 {
		if err := store.DeleteTuples(ctx, deletes); err != nil {
			return err
		}
	}
	return nil
}

// Run reconciles on a ticker until ctx is cancelled; errors are logged, not fatal.
// A non-positive interval (misconfiguration) falls back to 30s instead of
// panicking in time.NewTicker.
func (s *PlatformGroupSync) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if err := s.syncOnceObserved(ctx); err != nil {
		slog.Warn("platform group sync", "error", err)
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := s.syncOnceObserved(ctx); err != nil {
				slog.Warn("platform group sync", "error", err)
			}
		}
	}
}
