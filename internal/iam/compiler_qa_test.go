package iam

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestQACompilerRejectsTamperedPublicationClusterIdentity(t *testing.T) {
	input := publicationCompilerFixture(t,
		storedPublicationPolicy("org-a", OwnershipOrganization, publicationStatement("ClusterA", EffectAllow, NewWholeTypeIRN("org:acme", "catalog_item"), "cluster-a")),
	)
	key := publicationResolutionKey("org-a", "ClusterA")
	resolution := input.PublicationResolutions[key]
	other := structuralClusterAttestation(t, "org:acme", "cluster-b")
	// Keep the lookup key for the requested cluster while pointing every other
	// canonical identity field at a different cluster.
	other.Resource.ResourceID = "cluster-a"
	other.ClusterID = "" // Force canonical IRN/stable-ID validation to detect the tamper.
	resolution.Clusters = []ResourceAttestation{other}
	input.PublicationResolutions[key] = resolution
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.CompileResolved(input)
	if !errors.Is(err, ErrInvalidCompilation) {
		t.Fatalf("tampered publication cluster error = %v, want ErrInvalidCompilation", err)
	}
	if !reflect.DeepEqual(compiled, Compilation{}) {
		t.Fatalf("tampered publication cluster produced output: %+v", compiled)
	}
}

func TestQACompilerRejectsMalformedActiveTeamID(t *testing.T) {
	input := identityCompilerFixture(t)
	input.Subjects.Teams["developers"] = "bad:id"
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.CompileResolved(input)
	if !errors.Is(err, ErrInvalidCompilation) {
		t.Fatalf("malformed active team ID error = %v, want ErrInvalidCompilation", err)
	}
	if !reflect.DeepEqual(compiled, Compilation{}) {
		t.Fatalf("malformed active team ID produced output: %+v", compiled)
	}
}

func TestQACompilerRejectsDuplicateActiveTeamStableIDs(t *testing.T) {
	input := identityCompilerFixture(t)
	input.Subjects.Teams["viewers"] = input.Subjects.Teams["developers"]
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.CompileResolved(input)
	if !errors.Is(err, ErrInvalidCompilation) || !reflect.DeepEqual(compiled, Compilation{}) {
		t.Fatalf("duplicate stable team IDs produced %+v, %v", compiled, err)
	}
}

type malformedSubjectResolver struct {
	rejectingCompilerResolver
}

func (r *malformedSubjectResolver) LoadSubjectSnapshot(context.Context, string) (SubjectSnapshot, error) {
	return SubjectSnapshot{Users: map[string]struct{}{"alice": {}}, Teams: map[string]string{"developers": "bad:id"}}, nil
}

func TestQACompilerRejectsMalformedSubjectsBeforeRemainingResolverIO(t *testing.T) {
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		t.Fatal(err)
	}
	resolver := &malformedSubjectResolver{}
	compiled, err := compiler.Compile(context.Background(), identityCompilerFixture(t).Snapshot, resolver)
	if !errors.Is(err, ErrInvalidCompilation) {
		t.Fatalf("Compile error = %v, want ErrInvalidCompilation", err)
	}
	if resolver.calls.Load() != 0 {
		t.Fatalf("malformed subjects triggered %d later resolver calls", resolver.calls.Load())
	}
	if !reflect.DeepEqual(compiled, Compilation{}) {
		t.Fatalf("malformed subjects produced output: %+v", compiled)
	}
}

func TestQACompilerAndResolverLimitBoundaries(t *testing.T) {
	validCompiler := DefaultCompilerLimits()
	for _, limits := range []CompilerLimits{
		{MaxRelationships: 0, MaxDependencies: validCompiler.MaxDependencies, MaxWork: validCompiler.MaxWork},
		{MaxRelationships: -1, MaxDependencies: validCompiler.MaxDependencies, MaxWork: validCompiler.MaxWork},
		{MaxRelationships: validCompiler.MaxRelationships, MaxDependencies: 0, MaxWork: validCompiler.MaxWork},
		{MaxRelationships: validCompiler.MaxRelationships, MaxDependencies: validCompiler.MaxDependencies, MaxWork: -1},
		{MaxRelationships: maxCompilerRelationships + 1, MaxDependencies: validCompiler.MaxDependencies, MaxWork: validCompiler.MaxWork},
	} {
		if _, err := NewCompiler(limits); err == nil {
			t.Fatalf("invalid compiler limits accepted: %+v", limits)
		}
	}

	if _, err := NewSQLResourceResolver(resolverAsQuerier(t), ResolverLimits{MaxMatches: 0, MaxCandidates: 1, MaxWork: 1}); err == nil {
		t.Fatal("zero MaxMatches accepted")
	}
	if _, err := NewSQLResourceResolver(resolverAsQuerier(t), ResolverLimits{MaxMatches: 1, MaxCandidates: -1, MaxWork: 1}); err == nil {
		t.Fatal("negative MaxCandidates accepted")
	}
	if _, err := NewSQLResourceResolver(resolverAsQuerier(t), ResolverLimits{MaxMatches: 1, MaxCandidates: 1, MaxWork: maxResolverWork + 1}); err == nil {
		t.Fatal("over-cap MaxWork accepted")
	}
}

// resolverAsQuerier supplies a non-nil query stub without making database calls.
func resolverAsQuerier(t *testing.T) *pgxpool.Pool {
	t.Helper()
	return &pgxpool.Pool{}
}
