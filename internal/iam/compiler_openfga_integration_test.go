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

func TestCompilerModelV2OpenFGAPublicationAndRetraction(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	store, err := authz.NewOpenFGAStoreV2(ctx, endpoint, fmt.Sprintf("iam-compiler-%d", time.Now().UnixNano()))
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
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.CompileResolved(openFGACompilerFixture(t, false))
	if err != nil {
		t.Fatal(err)
	}
	writeCompilerTuples(t, ctx, store, compiled.Relationships)
	teamID := "11111111-1111-1111-1111-111111111111"
	writeCompilerTuples(t, ctx, store, []authz.Tuple{{User: "user:bob", Relation: authz.RelationMember, Object: "team:" + teamID}})
	resource := authz.ResourceRef{OrgID: "org:acme", Kind: "catalog_item", ID: "core/payments"}
	for _, test := range []struct {
		user   string
		action authz.Action
		want   bool
	}{
		{"alice", "catalog.items.read", true},
		{"alice", "catalog.items.use", false},
		{"alice", "catalog.items.pin", true},
		{"bob", "catalog.items.read", true},
		{"bob", "catalog.items.use", false},
		{"carol", "catalog.items.read", false},
	} {
		assertSemanticCheck(t, ctx, semantic, test.user, test.action, resource, test.want)
	}

	withFuture, err := compiler.CompileResolved(openFGACompilerFixture(t, true))
	if err != nil {
		t.Fatal(err)
	}
	if withFuture.DocumentHash != compiled.DocumentHash {
		t.Fatal("inventory-only future match changed the document hash")
	}
	if withFuture.SelectorHash == compiled.SelectorHash || withFuture.PublicationHash == compiled.PublicationHash || withFuture.ResourceHash == compiled.ResourceHash {
		t.Fatal("future match did not change selector/publication/resource hashes")
	}
	changes, err := withFuture.Diff(compiled)
	if err != nil {
		t.Fatal(err)
	}
	applyCompilerChanges(t, ctx, store, changes)
	future := authz.ResourceRef{OrgID: "org:acme", Kind: "catalog_item", ID: "core/future"}
	assertSemanticCheck(t, ctx, semantic, "alice", "catalog.items.read", future, true)
	assertSemanticCheck(t, ctx, semantic, "bob", "catalog.items.read", future, true)
	compiled = withFuture

	withoutOrgWide, err := compiler.CompileResolved(openFGACompilerFixture(t, true, "org-wide", "platform-wide"))
	if err != nil {
		t.Fatal(err)
	}
	changes, err = withoutOrgWide.Diff(compiled)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes.Retract) != 2 {
		t.Fatalf("organization-wide retraction = %+v, want current and future organization edges", changes.Retract)
	}
	applyCompilerChanges(t, ctx, store, changes)
	assertSemanticCheck(t, ctx, semantic, "alice", "catalog.items.read", resource, true)
	assertSemanticCheck(t, ctx, semantic, "alice", "catalog.items.read", future, true)
	compiled = withoutOrgWide

	withoutPlatformCluster, err := compiler.CompileResolved(openFGACompilerFixture(t, true, "org-wide", "platform-wide", "platform-cluster"))
	if err != nil {
		t.Fatal(err)
	}
	changes, err = withoutPlatformCluster.Diff(compiled)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes.Retract) != 2 {
		t.Fatalf("cluster publication retraction = %+v, want current and future cluster edges", changes.Retract)
	}
	applyCompilerChanges(t, ctx, store, changes)
	// A direct exact identity allow intentionally remains a raw OpenFGA fact.
	// ADR-0024 requires domain candidate filtering and publication explanation;
	// raw Check alone is not the complete publishable-resource contract.
	assertSemanticCheck(t, ctx, semantic, "alice", "catalog.items.read", resource, true)
	assertSemanticCheck(t, ctx, semantic, "alice", "catalog.items.pin", resource, false)
	assertSemanticCheck(t, ctx, semantic, "bob", "catalog.items.read", future, false)
	assertSemanticCheck(t, ctx, semantic, "alice", "catalog.items.use", resource, false)
	explanation, err := withoutPlatformCluster.Explain(AccessQuery{Subject: authz.Subject{OrgID: "org:acme", UserID: "alice"}, TeamIDs: []string{teamID}, Action: "catalog.items.read", Resource: resource})
	if err != nil {
		t.Fatal(err)
	}
	if explanation.Allowed || explanation.Reason != ExplanationUnpublished || len(explanation.IdentityAllows) == 0 {
		t.Fatalf("retracted publication explanation = %+v, want unpublished direct identity allow", explanation)
	}
	if store.AuthorizationModelVersion() != authz.ModelV2Version {
		t.Fatalf("authorization model changed during inventory/publication compilation: %s", store.AuthorizationModelVersion())
	}
}

func openFGACompilerFixture(t *testing.T, includeFuture bool, excluded ...string) ResolvedOrganization {
	t.Helper()
	input := identityCompilerFixture(t)
	attestation := input.IdentityResolutions[identityResolutionKey("catalog-policy", "AllowExact")].Attestations[0]
	attestations := []ResourceAttestation{attestation}
	if includeFuture {
		attestations = append(attestations, selectorTestAttestation(t, "org:acme", "catalog_item", "core/future", "core@10"))
	}
	organization := authz.ResourceRef{OrgID: "org:acme", Kind: "organization", ID: "acme"}
	clusterIRN, err := NewIRN("org:acme", "cluster", "cluster-a")
	if err != nil {
		t.Fatal(err)
	}
	cluster := ResourceAttestation{Resource: ResolvedResource{IRN: clusterIRN.String(), ResourceType: "cluster", ResourceID: "cluster-a", Organization: "acme"}, StoredID: "cluster-a", Ownership: OwnershipOrganization, ClusterID: "cluster-a", Parent: &organization}
	policies := []StoredResourcePolicy{
		storedPublicationPolicy("org-wide", OwnershipOrganization, publicationStatement("Allow", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"))),
		storedPublicationPolicy("platform-wide", OwnershipPlatform, publicationStatement("Allow", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"))),
		storedPublicationPolicy("org-cluster", OwnershipOrganization, publicationStatement("Allow", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"), "cluster-a")),
		storedPublicationPolicy("platform-cluster", OwnershipPlatform, publicationStatement("Allow", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"), "cluster-a")),
	}
	excludedSet := map[string]struct{}{}
	for _, name := range excluded {
		excludedSet[name] = struct{}{}
	}
	input.PublicationResolutions = map[string]StatementResolution{}
	for _, stored := range policies {
		if _, skip := excludedSet[stored.Policy.Name]; skip {
			continue
		}
		input.Snapshot.ResourcePolicies = append(input.Snapshot.ResourcePolicies, stored)
		for _, statement := range stored.Policy.Statements {
			selection, err := classifyStatementSelection("org:acme", statement.Resources, statement.ResourceSelector)
			if err != nil {
				t.Fatal(err)
			}
			resolved, err := finishStatementResolution("org:acme", selection, append([]ResourceAttestation(nil), attestations...))
			if err != nil {
				t.Fatal(err)
			}
			if len(statement.ClusterIDs) > 0 {
				resolved.Clusters = []ResourceAttestation{cluster}
			}
			input.PublicationResolutions[publicationResolutionKey(stored.Policy.Name, statement.Sid)] = resolved
		}
	}
	return input
}

func assertSemanticCheck(t *testing.T, ctx context.Context, semantic authz.SemanticAuthorizer, user string, action authz.Action, resource authz.ResourceRef, want bool) {
	t.Helper()
	allowed, err := semantic.Check(ctx, authz.CheckRequest{OrgID: resource.OrgID, Subject: authz.Subject{OrgID: resource.OrgID, UserID: user}, Action: action, Resource: resource})
	if err != nil {
		t.Fatal(err)
	}
	if allowed != want {
		t.Fatalf("Check user=%s action=%s resource=%s = %t, want %t", user, action, resource.ID, allowed, want)
	}
}

func writeCompilerTuples(t *testing.T, ctx context.Context, store *authz.OpenFGAStore, tuples []authz.Tuple) {
	t.Helper()
	for start := 0; start < len(tuples); start += 100 {
		end := min(start+100, len(tuples))
		if err := store.WriteTuples(ctx, tuples[start:end]); err != nil {
			t.Fatal(err)
		}
	}
}

func applyCompilerChanges(t *testing.T, ctx context.Context, store *authz.OpenFGAStore, changes ProjectionChanges) {
	t.Helper()
	for start := 0; start < len(changes.Retract); start += 100 {
		end := min(start+100, len(changes.Retract))
		if err := store.DeleteTuples(ctx, changes.Retract[start:end]); err != nil {
			t.Fatal(err)
		}
	}
	writeCompilerTuples(t, ctx, store, changes.Grant)
}
