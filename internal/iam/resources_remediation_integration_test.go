//go:build integration

package iam

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

func remediationDatabase(t *testing.T) *pgxpool.Pool {
	t.Helper()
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
	return database.Pool
}

func remediationResolver(t *testing.T, pool *pgxpool.Pool, matches, candidates int) *SQLResourceResolver {
	t.Helper()
	resolver, err := NewSQLResourceResolver(pool, ResolverLimits{MaxMatches: matches, MaxCandidates: candidates, MaxWork: 64})
	if err != nil {
		t.Fatal(err)
	}
	return resolver
}

func compileRemediationStatements(t *testing.T, pool *pgxpool.Pool, resolver *SQLResourceResolver, statements []Statement) Compilation {
	t.Helper()
	const orgID = "org:acme"
	input := ResolvedOrganization{
		Snapshot:            wholeTypeStructuralSnapshot(t, orgID, statements),
		Subjects:            SubjectSnapshot{Users: map[string]struct{}{"alice": {}}, Teams: map[string]string{}},
		IdentityResolutions: map[string]StatementResolution{},
	}
	for _, statement := range statements {
		resolved, err := resolver.ResolveIdentitySelection(context.Background(), orgID, statement)
		if err != nil {
			t.Fatalf("resolve %s: %v", statement.Sid, err)
		}
		input.IdentityResolutions[identityResolutionKey("cluster-read", statement.Sid)] = resolved
	}
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.CompileResolved(input)
	if err != nil {
		t.Fatal(err)
	}
	return compiled
}

func assertRemediationAllowAndDeny(t *testing.T, compiled Compilation, action, kind, id string) {
	t.Helper()
	relation, err := authz.CanonicalActionRegistry().IdentityRelation(action, kind)
	if err != nil {
		t.Fatal(err)
	}
	object, err := (authz.ResourceRef{OrgID: "org:acme", Kind: kind, ID: id}).OpenFGAObject()
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"allow_", "deny_"} {
		tuple := authz.Tuple{User: "user:alice", Relation: prefix + relation, Object: object}
		if !containsTuple(compiled.Relationships, tuple) {
			t.Errorf("exact allow plus typed deny lost %s: %+v", prefix, compiled.Relationships)
		}
	}
}

func TestSQLResourceResolverInventoryFiltersBeforeCandidateBound(t *testing.T) {
	ctx := context.Background()
	pool := remediationDatabase(t)
	for _, id := range []string{"cluster-a", "cluster-b", "cluster-c"} {
		if _, err := pool.Exec(ctx, `INSERT INTO clusters(id,org_id,name,state,capability_checksum) VALUES($1,'org:acme',$1,'active','generation-1')`, id); err != nil {
			t.Fatal(err)
		}
	}
	limited := remediationResolver(t, pool, 1, 1)
	deny := Statement{Sid: "DenyC", Effect: EffectDeny, Actions: []string{"clusters.clusters.read"}, ResourceSelector: &ResourceSelector{ResourceType: "cluster", ClusterID: "cluster-c"}}
	allowIRN, err := NewIRN("org:acme", "cluster", "cluster-c")
	if err != nil {
		t.Fatal(err)
	}
	allow := Statement{Sid: "AllowC", Effect: EffectAllow, Actions: []string{"clusters.clusters.read"}, Resources: []string{allowIRN.String()}}

	t.Run("matching deny follows earlier nonmatches", func(t *testing.T) {
		resolved, err := limited.ResolveIdentitySelection(ctx, "org:acme", deny)
		if err != nil {
			t.Fatal(err)
		}
		if len(resolved.Attestations) != 1 || resolved.Attestations[0].Resource.ResourceID != "cluster-c" {
			t.Fatalf("selector returned incomplete matches: %+v", resolved.Attestations)
		}
		compiled := compileRemediationStatements(t, pool, limited, []Statement{allow, deny})
		assertRemediationAllowAndDeny(t, compiled, "clusters.clusters.read", "cluster", "cluster-c")
	})

	t.Run("stable order", func(t *testing.T) {
		resolver := remediationResolver(t, pool, 4, 4)
		statement := Statement{Sid: "All", Effect: EffectAllow, Actions: []string{"clusters.clusters.read"}, ResourceSelector: &ResourceSelector{ResourceType: "cluster"}}
		var previous []string
		for range 3 {
			resolved, err := resolver.ResolveIdentitySelection(ctx, "org:acme", statement)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, attestation := range resolved.Attestations {
				ids = append(ids, attestation.Resource.ResourceID)
			}
			if !reflect.DeepEqual(ids, []string{"cluster-a", "cluster-b", "cluster-c"}) {
				t.Fatalf("stable IDs = %v", ids)
			}
			if previous != nil && !reflect.DeepEqual(ids, previous) {
				t.Fatalf("order changed: %v versus %v", ids, previous)
			}
			previous = ids
		}
		structural, err := resolver.LoadStructuralParents(ctx, "org:acme")
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, attestation := range structural {
			ids = append(ids, attestation.Resource.ResourceID)
			if attestation.Parent == nil || attestation.Parent.Kind != "organization" || attestation.Parent.ID != "acme" {
				t.Fatalf("invalid structural parent: %+v", attestation)
			}
		}
		if !reflect.DeepEqual(ids, []string{"cluster-a", "cluster-b", "cluster-c"}) {
			t.Fatalf("structural IDs = %v", ids)
		}
	})

	t.Run("overflow remains typed", func(t *testing.T) {
		_, err := limited.ResolveIdentitySelection(ctx, "org:acme", Statement{Sid: "All", Effect: EffectAllow, Actions: []string{"clusters.clusters.read"}, ResourceSelector: &ResourceSelector{ResourceType: "cluster"}})
		if !errors.Is(err, ErrResourceResolutionLimit) {
			t.Fatalf("overflow error = %v, want ErrResourceResolutionLimit", err)
		}
		if _, err := limited.LoadStructuralParents(ctx, "org:acme"); !errors.Is(err, ErrResourceResolutionLimit) {
			t.Fatalf("structural overflow error = %v, want ErrResourceResolutionLimit", err)
		}
	})
}

func TestSQLResourceResolverStoredCatalogFiltersBeforeCandidateBound(t *testing.T) {
	ctx := context.Background()
	pool := remediationDatabase(t)
	for _, item := range []struct {
		id   string
		kind string
	}{{"core/a", "Other"}, {"core/b", "Other"}, {"core/c", "Widget"}} {
		if _, err := pool.Exec(ctx, `INSERT INTO catalog_items(id,source,name,capability_ref,snapshot_present) VALUES($1,'curated',$1,jsonb_build_object('apiGroup','example.io','kind',$2::text),TRUE)`, item.id, item.kind); err != nil {
			t.Fatal(err)
		}
	}
	limited := remediationResolver(t, pool, 1, 1)
	deny := Statement{Sid: "DenyC", Effect: EffectDeny, Actions: []string{"catalog.items.read"}, ResourceSelector: &ResourceSelector{ResourceType: "catalog_item", Source: "curated", CapabilityRef: &CapabilitySelector{APIGroup: "example.io", Kind: "Widget"}}}
	allowIRN, err := NewIRN("org:acme", "catalog_item", "core/c")
	if err != nil {
		t.Fatal(err)
	}
	allow := Statement{Sid: "AllowC", Effect: EffectAllow, Actions: []string{"catalog.items.read"}, Resources: []string{allowIRN.String()}}

	t.Run("matching deny follows earlier nonmatches", func(t *testing.T) {
		resolved, err := limited.ResolveIdentitySelection(ctx, "org:acme", deny)
		if err != nil {
			t.Fatal(err)
		}
		if len(resolved.Attestations) != 1 || resolved.Attestations[0].Resource.ResourceID != "core/c" {
			t.Fatalf("selector returned incomplete matches: %+v", resolved.Attestations)
		}
		compiled := compileRemediationStatements(t, pool, limited, []Statement{allow, deny})
		assertRemediationAllowAndDeny(t, compiled, "catalog.items.read", "catalog_item", "core/c")
	})

	t.Run("stable order", func(t *testing.T) {
		resolver := remediationResolver(t, pool, 4, 4)
		statement := Statement{Sid: "All", Effect: EffectAllow, Actions: []string{"catalog.items.read"}, ResourceSelector: &ResourceSelector{ResourceType: "catalog_item", Source: "curated"}}
		var previous []string
		for range 3 {
			resolved, err := resolver.ResolveIdentitySelection(ctx, "org:acme", statement)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, attestation := range resolved.Attestations {
				ids = append(ids, attestation.Resource.ResourceID)
			}
			if !reflect.DeepEqual(ids, []string{"core/a", "core/b", "core/c"}) {
				t.Fatalf("stable IDs = %v", ids)
			}
			if previous != nil && !reflect.DeepEqual(ids, previous) {
				t.Fatalf("order changed: %v versus %v", ids, previous)
			}
			previous = ids
		}
	})

	t.Run("overflow remains typed", func(t *testing.T) {
		_, err := limited.ResolveIdentitySelection(ctx, "org:acme", Statement{Sid: "All", Effect: EffectAllow, Actions: []string{"catalog.items.read"}, ResourceSelector: &ResourceSelector{ResourceType: "catalog_item", Source: "curated"}})
		if !errors.Is(err, ErrResourceResolutionLimit) {
			t.Fatalf("overflow error = %v, want ErrResourceResolutionLimit", err)
		}
	})
}
