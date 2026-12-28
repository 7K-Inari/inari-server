package authz

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	openfga "github.com/openfga/go-sdk"
	"github.com/openfga/go-sdk/client"
)

func modelV2TypeDef(t *testing.T, model client.ClientWriteAuthorizationModelRequest, name string) openfga.TypeDefinition {
	t.Helper()
	for _, definition := range model.TypeDefinitions {
		if definition.Type == name {
			return definition
		}
	}
	t.Fatalf("type %s not in ModelV2", name)
	return openfga.TypeDefinition{}
}

func requireComputedRelation(t *testing.T, userset openfga.Userset, relation string) {
	t.Helper()
	if userset.ComputedUserset == nil || userset.ComputedUserset.Relation == nil || *userset.ComputedUserset.Relation != relation {
		t.Fatalf("userset = %+v, want computed relation %s", userset, relation)
	}
}

func requireExclusion(t *testing.T, userset openfga.Userset, allow, deny string) {
	t.Helper()
	if userset.Difference == nil {
		t.Fatalf("effective userset = %+v, want difference", userset)
	}
	requireComputedRelation(t, userset.Difference.Base, allow)
	requireComputedRelation(t, userset.Difference.Subtract, deny)
}

func requireDirectIdentityMetadata(t *testing.T, definition openfga.TypeDefinition, relation string) {
	t.Helper()
	if definition.Metadata == nil || definition.Metadata.Relations == nil {
		t.Fatalf("%s has no relation metadata", definition.Type)
	}
	metadata, ok := (*definition.Metadata.Relations)[relation]
	if !ok || metadata.DirectlyRelatedUserTypes == nil || len(*metadata.DirectlyRelatedUserTypes) != 2 {
		t.Fatalf("%s.%s metadata = %+v, want user and team#member", definition.Type, relation, metadata)
	}
	var user, team bool
	for _, reference := range *metadata.DirectlyRelatedUserTypes {
		if reference.Type == "user" && reference.Relation == nil {
			user = true
		}
		if reference.Type == TypeTeam && reference.Relation != nil && *reference.Relation == RelationMember {
			team = true
		}
	}
	if !user || !team {
		t.Fatalf("%s.%s directly related types = %+v", definition.Type, relation, *metadata.DirectlyRelatedUserTypes)
	}
}

func TestModelV2CanonicalRelations(t *testing.T) {
	model, err := ModelV2()
	if err != nil {
		t.Fatal(err)
	}
	registry := CanonicalActionRegistry()
	checked := 0
	for _, action := range registry.Actions() {
		if action.Class != ActionClassIdentity {
			continue
		}
		relation := relationNameForAction(action.ID)
		for _, resourceKind := range action.Resources {
			resource, _ := registry.LookupResource(resourceKind)
			definition := modelV2TypeDef(t, model, resource.OpenFGAType)
			if definition.Relations == nil {
				t.Fatalf("%s has no relations", resource.OpenFGAType)
			}
			relations := *definition.Relations
			allow, allowOK := relations["allow_"+relation]
			deny, denyOK := relations["deny_"+relation]
			effective, effectiveOK := relations[relation]
			if !allowOK || !denyOK || !effectiveOK {
				t.Fatalf("%s missing canonical relations for %s", resource.OpenFGAType, action.ID)
			}
			if len(resource.Parents) == 0 {
				if allow.This == nil || deny.This == nil {
					t.Fatalf("%s.%s root allow/deny must be direct", resource.OpenFGAType, relation)
				}
			} else {
				for _, userset := range []openfga.Userset{allow, deny} {
					if userset.Union == nil || len(userset.Union.Child) != 2 {
						t.Fatalf("%s.%s inherited allow/deny = %+v, want direct + parent", resource.OpenFGAType, relation, userset)
					}
					var direct, inherited bool
					for _, child := range userset.Union.Child {
						direct = direct || child.This != nil
						inherited = inherited || child.TupleToUserset != nil
					}
					if !direct || !inherited {
						t.Fatalf("%s.%s lacks direct or inherited branch", resource.OpenFGAType, relation)
					}
				}
			}
			requireExclusion(t, effective, "allow_"+relation, "deny_"+relation)
			requireDirectIdentityMetadata(t, definition, "allow_"+relation)
			requireDirectIdentityMetadata(t, definition, "deny_"+relation)
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no canonical action/resource pairs checked")
	}
}

func TestModelV2OrganizationWholeTypeRelations(t *testing.T) {
	model, err := ModelV2()
	if err != nil {
		t.Fatal(err)
	}
	definition := modelV2TypeDef(t, model, TypeOrganization)
	for _, action := range CanonicalActionRegistry().Actions() {
		if action.Class != ActionClassIdentity {
			continue
		}
		relation := relationNameForAction(action.ID)
		allow := (*definition.Relations)["allow_"+relation]
		deny := (*definition.Relations)["deny_"+relation]
		if allow.This == nil || deny.This == nil {
			t.Fatalf("organization %s must accept whole-type direct allow/deny tuples", action.ID)
		}
		requireDirectIdentityMetadata(t, definition, "allow_"+relation)
		requireDirectIdentityMetadata(t, definition, "deny_"+relation)
		requireExclusion(t, (*definition.Relations)[relation], "allow_"+relation, "deny_"+relation)
	}
}

func TestModelV2ClusterCarrierRelations(t *testing.T) {
	model, err := ModelV2()
	if err != nil {
		t.Fatal(err)
	}
	cluster := modelV2TypeDef(t, model, TypeCluster)
	for _, actionID := range []string{"catalog.items.read", "templates.templates.read", "resource_instances.read"} {
		relation := relationNameForAction(actionID)
		for _, prefix := range []string{"allow_", "deny_"} {
			carrier := (*cluster.Relations)[prefix+relation]
			if carrier.TupleToUserset == nil || carrier.TupleToUserset.ComputedUserset.Relation == nil || *carrier.TupleToUserset.ComputedUserset.Relation != prefix+relation {
				t.Fatalf("cluster %s%s = %+v, want parent carrier", prefix, relation, carrier)
			}
			if metadata, ok := (*cluster.Metadata.Relations)[prefix+relation]; ok && metadata.DirectlyRelatedUserTypes != nil {
				t.Fatalf("carrier %s%s unexpectedly accepts direct identity tuples", prefix, relation)
			}
		}
		requireExclusion(t, (*cluster.Relations)[relation], "allow_"+relation, "deny_"+relation)
		if _, err := CanonicalActionRegistry().IdentityRelation(actionID, "cluster"); err == nil && actionID != "resource_instances.create" {
			t.Fatalf("carrier-only action %s must not be a cluster PEP action", actionID)
		}
	}
}

func TestModelV2ParentMetadata(t *testing.T) {
	model, err := ModelV2()
	if err != nil {
		t.Fatal(err)
	}
	registry := CanonicalActionRegistry()
	for _, resource := range registry.Resources() {
		definition := modelV2TypeDef(t, model, resource.OpenFGAType)
		if len(resource.Parents) == 0 {
			if _, ok := (*definition.Relations)[RelationParent]; ok && resource.OpenFGAType == TypeOrganization {
				t.Fatal("organization root unexpectedly has a parent relation")
			}
			continue
		}
		parent, ok := (*definition.Relations)[RelationParent]
		if !ok || parent.This == nil {
			t.Fatalf("%s.parent = %+v, want direct relation", resource.OpenFGAType, parent)
		}
		metadata := (*definition.Metadata.Relations)[RelationParent]
		if metadata.DirectlyRelatedUserTypes == nil {
			t.Fatalf("%s.parent has no direct types", resource.OpenFGAType)
		}
		var got []string
		for _, reference := range *metadata.DirectlyRelatedUserTypes {
			got = append(got, reference.Type)
		}
		var want []string
		seen := map[string]bool{}
		for _, parentKind := range resource.Parents {
			parentResource, _ := registry.LookupResource(parentKind.Kind)
			if !seen[parentResource.OpenFGAType] {
				want = append(want, parentResource.OpenFGAType)
				seen[parentResource.OpenFGAType] = true
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("%s.parent types = %v, want %v", resource.OpenFGAType, got, want)
		}
	}
}

func TestModelV2FixedTypesAndNoDynamicDefinitions(t *testing.T) {
	model, err := ModelV2()
	if err != nil {
		t.Fatal(err)
	}
	if model.SchemaVersion != "1.1" || model.Conditions != nil {
		t.Fatalf("schema/conditions = %s / %+v", model.SchemaVersion, model.Conditions)
	}
	for _, forbidden := range []string{"role", "policy", "role_binding", "resource_policy"} {
		for _, definition := range model.TypeDefinitions {
			if definition.Type == forbidden {
				t.Errorf("dynamic control-plane type %q was generated", forbidden)
			}
		}
	}
	team := modelV2TypeDef(t, model, TypeTeam)
	metadata := (*team.Metadata.Relations)[RelationMember]
	if (*team.Relations)[RelationMember].This == nil || metadata.DirectlyRelatedUserTypes == nil || len(*metadata.DirectlyRelatedUserTypes) != 1 || (*metadata.DirectlyRelatedUserTypes)[0].Type != "user" {
		t.Fatalf("team.member is not [user]: %+v", team)
	}
	platform := modelV2TypeDef(t, model, TypePlatform)
	if (*platform.Relations)[RelationSuperuser].This == nil || (*platform.Relations)[RelationOrgCreator].Union == nil {
		t.Fatal("fixed platform break-glass scaffolding is missing")
	}
}

func TestModelV2ReleasePinAndGoldenDrift(t *testing.T) {
	const prefix = "v2-sha256-"
	if !strings.HasPrefix(ModelV2Version, prefix) || len(strings.TrimPrefix(ModelV2Version, prefix)) != 64 {
		t.Fatalf("ModelV2Version = %q, want a full content hash", ModelV2Version)
	}
	if err := ValidateModelV2Release(); err != nil {
		t.Fatalf("canonical model does not match release pin: %v", err)
	}
	first, err := MarshalModelV2Export()
	if err != nil {
		t.Fatal(err)
	}
	second, err := MarshalModelV2Export()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) == 0 || !bytes.Equal(first, second) {
		t.Fatal("model export is not deterministic")
	}
	golden, err := os.ReadFile("testdata/model-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, golden) {
		t.Fatal("ModelV2 export differs from testdata/model-v2.json")
	}
}

func TestModelV2IndependentOfDiscoveryAndDocuments(t *testing.T) {
	before, err := MarshalModelV2Export()
	if err != nil {
		t.Fatal(err)
	}
	registry := CanonicalActionRegistry()
	for _, injected := range []string{
		"crd.acme.widgets.read",
		"templates.malicious.relations",
		"catalog.items.#member",
		"organization.admin",
	} {
		action, found := registry.LookupAction(injected)
		if found != (injected == "organization.admin") {
			t.Fatalf("discovery lookup %q = %+v, %t", injected, action, found)
		}
	}
	after, err := MarshalModelV2Export()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("discovery/document lookups changed the model export")
	}
}
