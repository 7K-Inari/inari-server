//go:build integration

package capabilities

import (
	"context"
	"testing"

	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestSemanticCandidatesUseLiveSameOrgAttestationAndRetract(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES
		('org:a','a','A','kc-a'),('org:b','b','B','kc-b');
		INSERT INTO clusters(id,org_id,name,state,capability_checksum) VALUES
		('cluster:a','org:a','a','active','generation-a'),
		('cluster:b','org:b','b','active','generation-b'),
		('cluster:inactive','org:a','inactive','decommissioned','generation-inactive')`); err != nil {
		t.Fatal(err)
	}
	store := NewStore()
	item := types.CapabilityItem{Kind: types.CapabilityKindHelmRelease, Name: "monitoring/grafana", Group: "helm.sh", Version: "v1"}
	for _, clusterID := range []string{"cluster:a", "cluster:b", "cluster:inactive"} {
		if err := store.Upsert(ctx, database.Pool, clusterID, item); err != nil {
			t.Fatal(err)
		}
	}

	candidates, err := store.ListSemanticCandidates(ctx, database.Pool, "org:a", "a", "", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 {
		t.Fatalf("candidates = %+v, want only the live same-org usable-cluster row", candidates)
	}
	candidate := candidates[0]
	wantID := "discovered:cluster:a:helm-release/monitoring/grafana.helm.sh"
	if candidate.Item.ID != wantID || candidate.ClusterID != "a" || candidate.SourceGeneration != "a@generation-a" {
		t.Fatalf("candidate attestation = %+v, want ID %q, cluster a, and source generation", candidate, wantID)
	}
	wantRef, err := iam.ProjectionResourceRef("org:a", "catalog_item", wantID, iam.OwnershipOrganization)
	if err != nil {
		t.Fatal(err)
	}
	if candidate.Resource != wantRef {
		t.Fatalf("resource = %+v, want %+v", candidate.Resource, wantRef)
	}
	irn, err := iam.NewIRN("org:a", "catalog_item", "discovered/cluster/a/helm-release/monitoring/grafana.helm.sh")
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := iam.NewSQLResourceResolver(database.Pool, iam.DefaultResolverLimits())
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := resolver.ResolveIdentitySelection(ctx, "org:a", iam.Statement{
		Sid: "Read", Effect: iam.EffectAllow, Actions: []string{"catalog.items.read"}, Resources: []string{irn.String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resolved.Attestations) != 1 {
		t.Fatalf("W4 resolver attestations = %+v, want exact live match", resolved.Attestations)
	}
	attestation := resolved.Attestations[0]
	if attestation.StoredID != candidate.Item.ID || attestation.Ownership != iam.OwnershipOrganization || attestation.Resource.SourceGeneration != candidate.SourceGeneration {
		t.Fatalf("resolver/consumer attestation mismatch: resolver=%+v consumer=%+v", attestation, candidate)
	}
	resolverRef, err := iam.ProjectionResourceRef("org:a", "catalog_item", attestation.StoredID, attestation.Ownership)
	if err != nil {
		t.Fatal(err)
	}
	if resolverRef != candidate.Resource {
		t.Fatalf("resolver/consumer projection mismatch: resolver=%+v consumer=%+v", resolverRef, candidate.Resource)
	}

	if err := store.Upsert(ctx, database.Pool, "cluster:a", types.CapabilityItem{Kind: types.CapabilityKindCRD, Name: "widgets", Group: "acme.io", Version: "v1"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Upsert(ctx, database.Pool, "cluster:a", types.CapabilityItem{Kind: types.CapabilityKindCRD, Name: "widgets", Group: "acme.io", Version: "v2"}); err != nil {
		t.Fatal(err)
	}
	candidates, err = store.ListSemanticCandidates(ctx, database.Pool, "org:a", "a", "", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 2 {
		t.Fatalf("versioned capabilities produced duplicate logical candidates: %+v", candidates)
	}

	if changed, err := store.SoftDelete(ctx, database.Pool, "cluster:a", item); err != nil || !changed {
		t.Fatalf("soft delete = %t, %v", changed, err)
	}
	candidates, err = store.ListSemanticCandidates(ctx, database.Pool, "org:a", "a", "", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 || candidates[0].Item.ID == wantID {
		t.Fatalf("retracted candidate remains visible: %+v", candidates)
	}
	if _, err := store.GetSemanticCandidate(ctx, database.Pool, "org:a", "a", wantID); err != ErrSemanticCandidateNotFound {
		t.Fatalf("exact retracted candidate error = %v, want ErrSemanticCandidateNotFound", err)
	}
}

func TestSemanticCandidatesApplyQueryBeforeLimit(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES ('org:a','a','A','kc-a');
		INSERT INTO clusters(id,org_id,name,state) VALUES ('cluster:a','org:a','a','active')`); err != nil {
		t.Fatal(err)
	}
	store := NewStore()
	for _, name := range []string{"aaa", "bbb", "zzz-target", "literal%percent"} {
		if err := store.Upsert(ctx, database.Pool, "cluster:a", types.CapabilityItem{Kind: types.CapabilityKindCRD, Name: name, Version: "v1"}); err != nil {
			t.Fatal(err)
		}
	}
	candidates, err := store.ListSemanticCandidates(ctx, database.Pool, "org:a", "a", "zzz-target", 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 || candidates[0].Item.Name != "zzz-target" {
		t.Fatalf("query/limit candidates = %+v, want only zzz-target", candidates)
	}
	candidates, err = store.ListSemanticCandidates(ctx, database.Pool, "org:a", "a", "%", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 || candidates[0].Item.Name != "literal%percent" {
		t.Fatalf("literal wildcard candidates = %+v, want only literal%%percent", candidates)
	}
}
