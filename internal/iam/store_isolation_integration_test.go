//go:build integration

package iam

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestIAMCompositeForeignKeysRejectCrossOrganizationRows(t *testing.T) {
	fixture := newIAMStoreFixture(t)
	ctx := context.Background()
	for _, orgID := range fixture.orgs {
		bundle := customBundle(orgID)
		bundle.ResourcePolicies[0].Statements[0].ClusterIDs = []string{"cluster-a"}
		if orgID == fixture.orgs[1] {
			bundle.ResourcePolicies[0].Statements[0].ClusterIDs = []string{"cluster-b"}
		}
		if _, err := fixture.store.ApplyBundle(ctx, bundle, ApplyOptions{ExpectedRevision: 0, Resolver: &fakeResolver{}}); err != nil {
			t.Fatal(err)
		}
	}
	var roleA, bindingA, policyB, resourcePolicyA string
	for query, target := range map[string]*string{
		`SELECT id FROM iam_roles WHERE org_id=$1 AND name='custom-role'`:                    &roleA,
		`SELECT id FROM iam_role_bindings WHERE org_id=$1 AND name='custom-binding'`:         &bindingA,
		`SELECT id FROM iam_resource_policies WHERE org_id=$1 AND name='custom-publication'`: &resourcePolicyA,
	} {
		if err := fixture.database.Pool.QueryRow(ctx, query, fixture.orgs[0]).Scan(target); err != nil {
			t.Fatal(err)
		}
	}
	if err := fixture.database.Pool.QueryRow(ctx, `SELECT id FROM iam_policies WHERE org_id=$1 AND name='custom-catalog-read'`, fixture.orgs[1]).Scan(&policyB); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO users(id) VALUES ('user-only-b')`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO organization_members(org_id,user_id) VALUES ($1,'user-only-b')`, fixture.orgs[1]); err != nil {
		t.Fatal(err)
	}
	teamA := fixture.teamIDs[fixture.orgs[0]]["developers"]
	teamB := fixture.teamIDs[fixture.orgs[1]]["developers"]
	hash := "sha256:" + strings.Repeat("0", 64)
	tests := []struct {
		name string
		sql  string
		args []any
	}{
		{"Policy version", `INSERT INTO iam_policy_versions(org_id,policy_id,version,document,content_hash) VALUES ($1,$2,99,'{}',$3)`, []any{fixture.orgs[0], policyB, hash}},
		{"Role policyRef", `INSERT INTO iam_role_version_policy_refs(org_id,role_id,role_version,policy_id) VALUES ($1,$2,1,$3)`, []any{fixture.orgs[0], roleA, policyB}},
		{"RoleBinding direct user", `INSERT INTO iam_role_binding_version_users(org_id,binding_id,binding_version,user_id) VALUES ($1,$2,1,$3)`, []any{fixture.orgs[0], bindingA, "user-only-b"}},
		{"ResourcePolicy cluster", `INSERT INTO iam_resource_policy_version_clusters(org_id,resource_policy_id,resource_policy_version,cluster_id) VALUES ($1,$2,1,$3)`, []any{fixture.orgs[0], resourcePolicyA, "cluster-b"}},
		{"team membership", `INSERT INTO team_memberships(org_id,team_id,user_id) VALUES ($1,$2,$3)`, []any{fixture.orgs[0], teamB, "user-a"}},
		{"ClusterAccessGrant", `INSERT INTO cluster_access_grants(org_id,cluster_id,team_id,profile) VALUES ($1,$2,$3,'admin')`, []any{fixture.orgs[0], "cluster-b", teamA}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := fixture.database.Pool.Exec(ctx, test.sql, test.args...)
			if err == nil {
				t.Fatal("cross-organization row was accepted")
			}
			var state interface{ SQLState() string }
			if !errors.As(err, &state) || state.SQLState() != "23503" {
				t.Fatalf("error = %v, want SQLSTATE 23503", err)
			}
		})
	}
	if _, err := fixture.database.Pool.Exec(ctx, `INSERT INTO team_memberships(org_id,team_id,user_id) VALUES ($1,$2,$3)`, fixture.orgs[0], teamA, "user-a"); err != nil {
		t.Fatalf("valid same-organization team membership was rejected: %v", err)
	}
}
