//go:build integration

package iam

import (
	"context"
	"testing"

	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

func TestCompilerCompilesSeededDefaultLibrary(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES('org:acme','acme','Acme','kc-acme')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO roles(org_id,name,display_name) VALUES('org:acme','legacy','Legacy')`); err != nil {
		t.Fatal(err)
	}
	for _, team := range []string{"org-admins", "platform-team", "developers", "viewers"} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO teams(org_id,name,role_id,keycloak_group_path) SELECT 'org:acme',$1,id,$2 FROM roles WHERE org_id='org:acme'`, team, "tenant-acme/"+team); err != nil {
			t.Fatal(err)
		}
	}
	resolver, err := NewSQLResourceResolver(database.Pool, DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(database)
	if _, err := store.SeedDefaultsAtomic(ctx, "org:acme", resolver); err != nil {
		t.Fatalf("SeedDefaultsAtomic with concrete resolver: %v", err)
	}
	snapshot, err := store.LoadOrganizationSnapshot(ctx, "org:acme")
	if err != nil {
		t.Fatal(err)
	}
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile(ctx, snapshot, resolver)
	if err != nil {
		t.Fatalf("Compile seeded defaults: %v", err)
	}
	if len(compiled.Relationships) == 0 || len(compiled.Dependencies) == 0 || compiled.DocumentHash == "" || compiled.SelectorHash == "" {
		t.Fatalf("default compilation is incomplete: relationships=%d dependencies=%d hashes=%+v", len(compiled.Relationships), len(compiled.Dependencies), compiled)
	}
	for _, tuple := range compiled.Relationships {
		if tuple.Object == "organization:acme" && tuple.Relation == "allow_organization_read" {
			return
		}
	}
	t.Fatal("default organization-read whole-organization grant was not compiled")
}
