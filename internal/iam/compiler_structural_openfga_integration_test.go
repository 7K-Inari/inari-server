//go:build integration

package iam

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/testutil"
)

func TestCompilerStructuralWholeTypeFutureClusterOpenFGA(t *testing.T) {
	const orgID = "org:acme"
	pool := remediationDatabase(t)
	for _, id := range []string{"cluster-allowed", "cluster-denied"} {
		if _, err := pool.Exec(context.Background(), `INSERT INTO clusters(id,org_id,name,state,capability_checksum) VALUES($1,$2,$1,'active','generation-1')`, id, orgID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(context.Background(), `INSERT INTO users(id) VALUES('alice'),('bob')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(context.Background(), `INSERT INTO organization_members(org_id,user_id) VALUES($1,'alice'),($1,'bob')`, orgID); err != nil {
		t.Fatal(err)
	}
	statements := wholeTypeStructuralStatements(t, orgID)
	resolver, err := NewSQLResourceResolver(pool, DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile(context.Background(), wholeTypeStructuralSnapshot(t, orgID, statements), resolver)
	if err != nil {
		t.Fatal(err)
	}
	resources := []authz.ResourceRef{
		{OrgID: orgID, Kind: "cluster", ID: "cluster-allowed"},
		{OrgID: orgID, Kind: "cluster", ID: "cluster-denied"},
	}
	for _, object := range []string{"cluster:cluster-allowed", "cluster:cluster-denied"} {
		parent := authz.Tuple{User: "organization:acme", Relation: authz.RelationParent, Object: object}
		count := 0
		for _, tuple := range compiled.Relationships {
			if tuple == parent {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("parent %s count = %d, want one deduplicated structural fact: %+v", object, count, compiled.Relationships)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	store, err := authz.NewOpenFGAStoreV2(ctx, endpoint, fmt.Sprintf("iam-structural-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	storeResolver, err := authz.NewOrganizationStoreResolver(store)
	if err != nil {
		t.Fatal(err)
	}
	semantic, err := authz.NewDirectSemanticAuthorizer(storeResolver)
	if err != nil {
		t.Fatal(err)
	}
	writeCompilerTuples(t, ctx, store, compiled.Relationships)

	assertSemanticCheck(t, ctx, semantic, "alice", "clusters.clusters.read", resources[0], true)
	assertSemanticCheck(t, ctx, semantic, "alice", "clusters.clusters.read", resources[1], false)
	assertSemanticCheck(t, ctx, semantic, "bob", "clusters.clusters.read", resources[0], false)
	if store.AuthorizationModelVersion() != authz.ModelV2Version {
		t.Fatalf("authorization model changed during structural compilation: %s", store.AuthorizationModelVersion())
	}
}
