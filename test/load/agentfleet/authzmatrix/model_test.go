package authzmatrix

import (
	"strings"
	"testing"

	openfga "github.com/openfga/go-sdk"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func evaluatorFixture(t *testing.T) *Evaluator {
	t.Helper()
	desired := []authz.Tuple{
		{User: "user:alice", Relation: "member", Object: "team:admins"},
		{User: "user:bob", Relation: "member", Object: "team:operators"},
		{User: "team:admins#member", Relation: "tenant_read", Object: "organization:acme"},
		{User: "team:admins#member", Relation: "resourcetargets_manage", Object: "organization:acme"},
		{User: "organization:acme", Relation: "parent", Object: "cluster:c1"},
		{User: "cluster:c1", Relation: "parent", Object: "resource_instance:i1"},
		{User: "organization:acme", Relation: "parent", Object: "resource_target:rt1"},
		{User: "team:operators#member", Relation: "use_grant", Object: "resource_target:rt1"},
	}
	evaluator, err := NewEvaluator(authz.ModelV1(), desired, []string{"root"})
	if err != nil {
		t.Fatal(err)
	}
	return evaluator
}

func TestCanonicalEvaluatorAllowDeny(t *testing.T) {
	evaluator := evaluatorFixture(t)
	tests := []struct {
		name                string
		user, relation, obj string
		want                bool
	}{
		{"direct team permission", "user:alice", "tenant_read", "organization:acme", true},
		{"cluster parent", "user:alice", "viewer", "cluster:c1", true},
		{"two hop instance", "user:alice", "viewer", "resource_instance:i1", true},
		{"unrelated org", "user:alice", "tenant_read", "organization:empty", false},
		{"outsider cluster", "user:bob", "viewer", "cluster:c1", false},
		{"direct use grant", "user:bob", "use", "resource_target:rt1", true},
		{"grant union viewer", "user:bob", "viewer", "resource_target:rt1", true},
		{"ungranted provision", "user:bob", "provision", "resource_target:rt1", false},
		{"manager target provision", "user:alice", "provision", "resource_target:rt1", true},
		{"approved break glass org creator", "user:root", "org_creator", "platform:inari", true},
		{"outsider org creator", "user:stranger", "org_creator", "platform:inari", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := evaluator.Check(tc.user, tc.relation, tc.obj)
			if err != nil || got != tc.want {
				t.Fatalf("Check(%s,%s,%s) = %t, %v; want %t", tc.user, tc.relation, tc.obj, got, err, tc.want)
			}
		})
	}
}

func TestCanonicalEvaluatorRejectsUnknownAndCyclicRelations(t *testing.T) {
	evaluator := evaluatorFixture(t)
	if _, err := evaluator.Check("user:alice", "not-a-relation", "organization:acme"); err == nil {
		t.Fatal("unknown relation passed")
	}
	model := authz.ModelV1()
	for i := range model.TypeDefinitions {
		definition := &model.TypeDefinitions[i]
		if definition.Type != authz.TypePlatform {
			continue
		}
		relations := *definition.Relations
		relations[authz.RelationSuperuser] = openfga.Userset{ComputedUserset: &openfga.ObjectRelation{Relation: openfga.PtrString(authz.RelationOrgCreator)}}
	}
	cyclic, err := NewEvaluator(model, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cyclic.Check("user:root", authz.RelationOrgCreator, authz.ObjectPlatform); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("cyclic model error = %v", err)
	}
}

func TestCanonicalEvaluatorRejectsUnsupportedExpression(t *testing.T) {
	model := authz.ModelV1()
	for i := range model.TypeDefinitions {
		definition := &model.TypeDefinitions[i]
		if definition.Type != authz.TypePlatform {
			continue
		}
		relations := *definition.Relations
		relations[authz.RelationOrgCreator] = openfga.Userset{Intersection: &openfga.Usersets{Child: []openfga.Userset{
			{ComputedUserset: &openfga.ObjectRelation{Relation: openfga.PtrString(authz.RelationSuperuser)}},
			{ComputedUserset: &openfga.ObjectRelation{Relation: openfga.PtrString(authz.RelationSuperuser)}},
		}}}
	}
	if _, err := NewEvaluator(model, nil, nil); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("unsupported expression error = %v", err)
	}
}

func TestSuperuserDependencyAudit(t *testing.T) {
	paths, err := SuperuserDependencyPaths(authz.ModelV1())
	if err != nil || len(paths) != 1 || !strings.Contains(paths[0], "org_creator") || !strings.Contains(paths[0], "superuser") {
		t.Fatalf("superuser paths = %v, err=%v", paths, err)
	}
	if err := ValidateSuperuserDependency(authz.ModelV1()); err != nil {
		t.Fatal(err)
	}
	model := authz.ModelV1()
	for i := range model.TypeDefinitions {
		definition := &model.TypeDefinitions[i]
		if definition.Type != authz.TypePlatform {
			continue
		}
		relations := *definition.Relations
		relations["additional_managed"] = openfga.Userset{ComputedUserset: &openfga.ObjectRelation{Relation: openfga.PtrString(authz.RelationSuperuser)}}
	}
	if err := ValidateSuperuserDependency(model); err == nil {
		t.Fatal("additional managed superuser dependency passed")
	}
}
