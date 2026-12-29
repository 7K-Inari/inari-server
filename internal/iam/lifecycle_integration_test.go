//go:build integration

package iam

import (
	"context"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/jackc/pgx/v5"
)

func TestLifecycleLastAdminAndDirectBindingRestoration(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	ctx := context.Background()
	orgID := fixture.orgs[0]
	if _, err := fixture.store.SeedDefaultsAtomic(ctx, orgID, &fakeResolver{}); err != nil {
		t.Fatal(err)
	}
	lifecycle, err := NewLifecycle(fixture.database, audit.NewStore())
	if err != nil {
		t.Fatal(err)
	}
	binding := RoleBinding{
		DocumentMeta: DocumentMeta{OrgID: orgID, Name: "direct-alice-admin"},
		RoleRef:      "admin",
		Subjects:     []Subject{{Kind: SubjectUser, Name: "user-a"}, {Kind: SubjectTeam, Name: "org-admins"}},
	}
	if _, err := fixture.store.ApplyBundle(ctx, Bundle{RoleBindings: []RoleBinding{binding}}, ApplyOptions{ExpectedRevision: 1, Actor: "root", Source: "test"}); err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.AssertOrganizationMemberRemoval(ctx, fixture.database.Pool, orgID, "user-a"); !errors.Is(err, ErrLastEffectiveAdmin) {
		t.Fatalf("last direct admin removal error = %v, want ErrLastEffectiveAdmin", err)
	}
	var active bool
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT active FROM iam_role_bindings WHERE org_id=$1 AND name='direct-alice-admin'`, orgID).Scan(&active); err != nil || !active {
		t.Fatalf("last-admin preflight changed binding: active=%t err=%v", active, err)
	}

	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO team_memberships(org_id,team_id,user_id)
		VALUES ($1,$2,'user-b')`, orgID, fixture.teamIDs[orgID]["org-admins"]); err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.AssertOrganizationMemberRemoval(ctx, fixture.database.Pool, orgID, "user-a"); err != nil {
		t.Fatalf("removal with another active admin: %v", err)
	}
	var names []string
	var result ApplyResult
	err = fixture.database.WithTx(ctx, func(tx pgx.Tx) error {
		if err := lockActiveLifecycleOrganization(ctx, tx, orgID); err != nil {
			return err
		}
		if err := lifecycle.AssertOrganizationMemberRemoval(ctx, tx, orgID, "user-a"); err != nil {
			return err
		}
		var err error
		names, result, err = lifecycle.DeactivateDirectUserBindingsAfterGuard(ctx, tx, orgID, "user-a", "root")
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE organization_members SET removed_at=now() WHERE org_id=$1 AND user_id='user-a'`, orgID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Revision != 3 || len(names) != 1 || names[0] != "direct-alice-admin" {
		t.Fatalf("deactivation = names:%v revision:%d", names, result.Revision)
	}
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT active FROM iam_role_bindings WHERE org_id=$1 AND name='direct-alice-admin'`, orgID).Scan(&active); err != nil || active {
		t.Fatalf("binding after removal: active=%t err=%v", active, err)
	}

	// Rejoining only reactivates organization membership; it never restores IAM.
	if _, err := fixture.database.Pool.Exec(ctx, `UPDATE organization_members SET removed_at=NULL WHERE org_id=$1 AND user_id='user-a'`, orgID); err != nil {
		t.Fatal(err)
	}
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT active FROM iam_role_bindings WHERE org_id=$1 AND name='direct-alice-admin'`, orgID).Scan(&active); err != nil || active {
		t.Fatalf("rejoin restored binding: active=%t err=%v", active, err)
	}
	restored, err := lifecycle.RestoreDirectUserRoleBinding(ctx, orgID, "direct-alice-admin", "user-a", "root")
	if err != nil || restored.Revision != 4 {
		t.Fatalf("explicit restore = %+v, %v", restored, err)
	}
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT active FROM iam_role_bindings WHERE org_id=$1 AND name='direct-alice-admin'`, orgID).Scan(&active); err != nil || !active {
		t.Fatalf("binding after explicit restore: active=%t err=%v", active, err)
	}
	// Idempotent retry does not write another revision or audit/outbox event.
	again, err := lifecycle.RestoreDirectUserRoleBinding(ctx, orgID, "direct-alice-admin", "user-a", "root")
	if err != nil || again.Revision != 4 {
		t.Fatalf("idempotent restore = %+v, %v", again, err)
	}
	var versions, audits, events int
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM iam_role_binding_versions v JOIN iam_role_bindings b ON b.org_id=v.org_id AND b.id=v.binding_id WHERE b.org_id=$1 AND b.name='direct-alice-admin'),
		(SELECT count(*) FROM audit_events WHERE org_id=$1 AND action IN ('iam.role_binding.deactivated','iam.role_binding.restored')),
		(SELECT count(*) FROM outbox WHERE org_id=$1 AND event_type IN ('iam.role_binding.deactivated','iam.role_binding.restored'))`, orgID).
		Scan(&versions, &audits, &events); err != nil {
		t.Fatal(err)
	}
	if versions != 1 || audits != 2 || events != 2 {
		t.Fatalf("history/audit/outbox = %d/%d/%d, want 1/2/2", versions, audits, events)
	}
}

func TestLifecycleRestoreRejectsRetiredTeamSubject(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	ctx := context.Background()
	orgID := fixture.orgs[0]
	if _, err := fixture.store.SeedDefaultsAtomic(ctx, orgID, &fakeResolver{}); err != nil {
		t.Fatal(err)
	}
	binding := RoleBinding{
		DocumentMeta: DocumentMeta{OrgID: orgID, Name: "mixed-restore"},
		RoleRef:      "viewer",
		Subjects:     []Subject{{Kind: SubjectUser, Name: "user-a"}, {Kind: SubjectTeam, Name: "viewers"}},
	}
	if _, err := fixture.store.ApplyBundle(ctx, Bundle{RoleBindings: []RoleBinding{binding}}, ApplyOptions{ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `UPDATE iam_role_bindings SET active=false,deactivated_at=now() WHERE org_id=$1 AND name='mixed-restore'`, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `UPDATE teams SET deleted_at=now() WHERE org_id=$1 AND name='viewers'`, orgID); err != nil {
		t.Fatal(err)
	}
	lifecycle, err := NewLifecycle(fixture.database, audit.NewStore())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lifecycle.RestoreDirectUserRoleBinding(ctx, orgID, "mixed-restore", "user-a", "root"); !errors.Is(err, ErrInactiveSubject) {
		t.Fatalf("restore with retired team error = %v, want ErrInactiveSubject", err)
	}
}

func TestLifecycleRestoreRejectsRemovedDirectUser(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	ctx := context.Background()
	orgID := fixture.orgs[0]
	if _, err := fixture.store.SeedDefaultsAtomic(ctx, orgID, &fakeResolver{}); err != nil {
		t.Fatal(err)
	}
	binding := RoleBinding{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "direct-alice"}, RoleRef: "viewer", Subjects: []Subject{{Kind: SubjectUser, Name: "user-a"}}}
	if _, err := fixture.store.ApplyBundle(ctx, Bundle{RoleBindings: []RoleBinding{binding}}, ApplyOptions{ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	lifecycle, err := NewLifecycle(fixture.database, audit.NewStore())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lifecycle.RestoreDirectUserRoleBinding(ctx, orgID, "direct-alice", "user-removed", "root"); !errors.Is(err, ErrInvalidReference) {
		t.Fatalf("wrong direct user restore error = %v", err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `UPDATE iam_role_bindings SET active=false,deactivated_at=now() WHERE org_id=$1 AND name='direct-alice'`, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `UPDATE organization_members SET removed_at=now() WHERE org_id=$1 AND user_id='user-a'`, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := lifecycle.RestoreDirectUserRoleBinding(ctx, orgID, "direct-alice", "user-a", "root"); !errors.Is(err, ErrInactiveSubject) {
		t.Fatalf("removed direct user restore error = %v, want ErrInactiveSubject", err)
	}
}
