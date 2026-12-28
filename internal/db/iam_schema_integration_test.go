//go:build integration

package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestMigrateAdditiveIAMFoundationBaseline(t *testing.T) {
	dsn := startPostgres(t)
	name := fmt.Sprintf("iam_foundation_%d", time.Now().UnixNano())
	createDatabase(t, dsn("inari"), name)
	database, err := Connect(context.Background(), dsn(name))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(context.Background()); err != nil {
		t.Fatalf("fresh additive IAM migration: %v", err)
	}
	for _, table := range []string{
		"organization_members", "team_memberships",
		"iam_policies", "iam_policy_versions", "iam_roles", "iam_role_versions", "iam_role_version_policy_refs",
		"iam_role_bindings", "iam_role_binding_versions", "iam_role_binding_version_teams", "iam_role_binding_version_users",
		"iam_resource_policies", "iam_resource_policy_versions", "iam_resource_policy_version_clusters",
		"iam_policy_sets", "iam_projection_status", "cluster_access_grants",
	} {
		var present bool
		if err := database.Pool.QueryRow(context.Background(), "SELECT to_regclass($1) IS NOT NULL", "public."+table).Scan(&present); err != nil {
			t.Fatal(err)
		}
		if !present {
			t.Errorf("required additive IAM table public.%s is absent", table)
		}
	}
	for _, table := range []string{"roles", "memberships", "resource_target_grants", "catalog_visibility", "catalog_org_visibility"} {
		var present bool
		if err := database.Pool.QueryRow(context.Background(), "SELECT to_regclass($1) IS NOT NULL", "public."+table).Scan(&present); err != nil {
			t.Fatal(err)
		}
		if !present {
			t.Errorf("legacy table public.%s was removed during additive W2", table)
		}
	}
	var roleColumns int
	if err := database.Pool.QueryRow(context.Background(), `SELECT count(*) FROM information_schema.columns
		WHERE table_schema='public' AND table_name IN ('teams','memberships') AND column_name='role_id'`).Scan(&roleColumns); err != nil {
		t.Fatal(err)
	}
	if roleColumns != 2 {
		t.Fatalf("legacy role_id columns = %d, want both retained", roleColumns)
	}
	if err := database.Migrate(context.Background()); err != nil {
		t.Fatalf("idempotent additive IAM migration: %v", err)
	}
}
