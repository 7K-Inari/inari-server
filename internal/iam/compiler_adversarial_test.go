package iam

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
)

type rejectingCompilerResolver struct {
	calls atomic.Int32
}

func (r *rejectingCompilerResolver) ResolveIdentitySelection(context.Context, string, Statement) (StatementResolution, error) {
	r.calls.Add(1)
	return StatementResolution{}, fmt.Errorf("identity resolver called beyond work budget")
}
func (r *rejectingCompilerResolver) ResolvePublicationSelection(context.Context, string, ResourcePolicyStatement) (StatementResolution, error) {
	r.calls.Add(1)
	return StatementResolution{}, fmt.Errorf("publication resolver called beyond work budget")
}
func (r *rejectingCompilerResolver) LoadSubjectSnapshot(context.Context, string) (SubjectSnapshot, error) {
	r.calls.Add(1)
	return SubjectSnapshot{}, fmt.Errorf("subject resolver called beyond work budget")
}
func (r *rejectingCompilerResolver) LoadStructuralParents(context.Context, string) ([]ResourceAttestation, error) {
	r.calls.Add(1)
	return nil, fmt.Errorf("structural resolver called beyond work budget")
}

func TestCompilerRejectsOversizedSnapshotBeforeResolution(t *testing.T) {
	compiler, err := NewCompiler(CompilerLimits{MaxRelationships: 100, MaxDependencies: 100, MaxWork: 1})
	if err != nil {
		t.Fatal(err)
	}
	resolver := &rejectingCompilerResolver{}
	_, err = compiler.Compile(context.Background(), identityCompilerFixture(t).Snapshot, resolver)
	if !errors.Is(err, ErrCompilerLimit) {
		t.Fatalf("Compile error = %v, want ErrCompilerLimit", err)
	}
	if calls := resolver.calls.Load(); calls != 0 {
		t.Fatalf("resolver was called %d times before snapshot budget rejection", calls)
	}
}

func TestCompilerConcurrentDeterminism(t *testing.T) {
	input := publicationCompilerFixture(t,
		storedPublicationPolicy("org-wide", OwnershipOrganization, publicationStatement("OrgWide", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"))),
		storedPublicationPolicy("platform-wide", OwnershipPlatform, publicationStatement("OrgWide", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"))),
		storedPublicationPolicy("org-a", OwnershipOrganization, publicationStatement("ClusterA", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"), "cluster-a")),
		storedPublicationPolicy("platform-a", OwnershipPlatform, publicationStatement("ClusterA", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"), "cluster-a")),
	)
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	want, err := compiler.CompileResolved(input)
	if err != nil {
		t.Fatal(err)
	}
	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := compiler.CompileResolved(input)
			if err != nil {
				errs <- err
				return
			}
			if !reflect.DeepEqual(got, want) {
				errs <- errors.New("concurrent compilation changed deterministic output")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	shuffled := input
	shuffled.Snapshot.ResourcePolicies = append([]StoredResourcePolicy(nil), input.Snapshot.ResourcePolicies...)
	for i, j := 0, len(shuffled.Snapshot.ResourcePolicies)-1; i < j; i, j = i+1, j-1 {
		shuffled.Snapshot.ResourcePolicies[i], shuffled.Snapshot.ResourcePolicies[j] = shuffled.Snapshot.ResourcePolicies[j], shuffled.Snapshot.ResourcePolicies[i]
	}
	got, err := compiler.CompileResolved(shuffled)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("ResourcePolicy input order changed compilation")
	}
}

func TestCompilerRejectsCrossOrgAndTamperedInputs(t *testing.T) {
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Run("cross organization policy", func(t *testing.T) {
		input := identityCompilerFixture(t)
		input.Snapshot.Policies[0].Policy.OrgID = "org:other"
		if _, err := compiler.CompileResolved(input); err == nil {
			t.Fatal("cross-organization Policy was accepted")
		}
	})
	t.Run("missing active role", func(t *testing.T) {
		input := identityCompilerFixture(t)
		input.Snapshot.Roles = nil
		if _, err := compiler.CompileResolved(input); err == nil {
			t.Fatal("RoleBinding with missing active Role was accepted")
		}
	})
	t.Run("tampered resource attestation", func(t *testing.T) {
		input := identityCompilerFixture(t)
		key := identityResolutionKey("catalog-policy", "AllowExact")
		resolution := input.IdentityResolutions[key]
		resolution.Attestations = append([]ResourceAttestation(nil), resolution.Attestations...)
		resolution.Attestations[0].Resource.ResourceID = "core/other"
		input.IdentityResolutions[key] = resolution
		if _, err := compiler.CompileResolved(input); err == nil {
			t.Fatal("tampered resource attestation was accepted")
		}
	})
	t.Run("duplicate resource policy", func(t *testing.T) {
		policy := storedPublicationPolicy("duplicate", OwnershipOrganization, publicationStatement("Allow", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item")))
		input := publicationCompilerFixture(t, policy, policy)
		if _, err := compiler.CompileResolved(input); err == nil {
			t.Fatal("duplicate active ResourcePolicy was accepted")
		}
	})
}
