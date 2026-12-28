//go:build integration

package authz

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/cache"
)

type modelV2BenchmarkCounts struct {
	memberships             int
	structuralParents       int
	organizationPublication int
	clusterPublication      int
	expandedAllows          int
	selectorAllows          int
	denies                  int
	sensitiveAllows         int
}

func (c modelV2BenchmarkCounts) total() int {
	return c.memberships + c.structuralParents + c.organizationPublication + c.clusterPublication + c.expandedAllows + c.selectorAllows + c.denies + c.sensitiveAllows
}

type modelV2BenchmarkDataset struct {
	store             *OpenFGAStore
	subject           Subject
	user              string
	candidates        []ResourceRef
	directRelation    string
	inheritedRelation string
	directObject      string
	inheritedObject   string
	deniedObject      string
	defaultObject     string
	sensitiveRelation string
	sensitiveObject   string
	preDedupExpanded  int
	counts            modelV2BenchmarkCounts
}

var modelV2BenchmarkDatasets = struct {
	sync.Mutex
	byOrganizations map[int]*modelV2BenchmarkDataset
}{byOrganizations: map[int]*modelV2BenchmarkDataset{}}

func modelV2BenchmarkDatasetFor(b *testing.B, organizations int) *modelV2BenchmarkDataset {
	b.Helper()
	modelV2BenchmarkDatasets.Lock()
	defer modelV2BenchmarkDatasets.Unlock()
	if dataset := modelV2BenchmarkDatasets.byOrganizations[organizations]; dataset != nil {
		return dataset
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	dataset := &modelV2BenchmarkDataset{store: newModelV2IntegrationStore(b, ctx)}
	registry := CanonicalActionRegistry()
	var identityActions []ActionSpec
	for _, action := range registry.Actions() {
		if action.Class == ActionClassIdentity {
			identityActions = append(identityActions, action)
		}
	}

	allTuples := map[Tuple]struct{}{}
	expandedSet := map[Tuple]struct{}{}
	add := func(tuple Tuple) {
		allTuples[tuple] = struct{}{}
	}
	for organizationIndex := 0; organizationIndex < organizations; organizationIndex++ {
		orgID := OrgID(fmt.Sprintf("org:bench-%02d", organizationIndex))
		organization := organizationResource(orgID)
		orgObject := modelV2Object(b, organization)
		userID := fmt.Sprintf("bench-%02d-team-0-user-00", organizationIndex)
		user := "user:" + userID
		if organizationIndex == 0 {
			dataset.subject = Subject{OrgID: orgID, UserID: userID}
			dataset.user = user
		}

		for teamIndex := 0; teamIndex < 4; teamIndex++ {
			teamID := fmt.Sprintf("bench-%02d-team-%d", organizationIndex, teamIndex)
			for userIndex := 0; userIndex < 20; userIndex++ {
				add(Tuple{User: fmt.Sprintf("user:bench-%02d-team-%d-user-%02d", organizationIndex, teamIndex, userIndex), Relation: RelationMember, Object: "team:" + teamID})
				dataset.counts.memberships++
			}
		}

		clusters := make([]ResourceRef, 25)
		clusterObjects := make([]string, 25)
		for clusterIndex := range clusters {
			clusters[clusterIndex] = ResourceRef{OrgID: orgID, Kind: "cluster", ID: fmt.Sprintf("bench-%02d-cluster-%03d", organizationIndex, clusterIndex)}
			clusterObjects[clusterIndex] = modelV2Object(b, clusters[clusterIndex])
			add(structuralParentTuple(b, clusters[clusterIndex], organization))
			dataset.counts.structuralParents++
		}

		items := make([]ResourceRef, 500)
		itemObjects := make([]string, 500)
		for itemIndex := range items {
			items[itemIndex] = ResourceRef{OrgID: orgID, Kind: "catalog_item", ID: fmt.Sprintf("bench-%02d-item-%03d", organizationIndex, itemIndex)}
			itemObjects[itemIndex] = modelV2Object(b, items[itemIndex])
			organizationEdge, err := (PublicationEdge{Resource: items[itemIndex], Parent: organization}).Tuple()
			if err != nil {
				b.Fatal(err)
			}
			add(organizationEdge)
			dataset.counts.organizationPublication++
			clusterEdge, err := (PublicationEdge{Resource: items[itemIndex], Parent: clusters[itemIndex%len(clusters)]}).Tuple()
			if err != nil {
				b.Fatal(err)
			}
			add(clusterEdge)
			dataset.counts.clusterPublication++
			if itemIndex < 250 {
				secondEdge, err := (PublicationEdge{Resource: items[itemIndex], Parent: clusters[(itemIndex+1)%len(clusters)]}).Tuple()
				if err != nil {
					b.Fatal(err)
				}
				add(secondEdge)
				dataset.counts.clusterPublication++
			}
		}

		for instanceIndex := 0; instanceIndex < 500; instanceIndex++ {
			instance := ResourceRef{OrgID: orgID, Kind: "resource_instance", ID: fmt.Sprintf("bench-%02d-instance-%03d", organizationIndex, instanceIndex)}
			add(structuralParentTuple(b, instance, clusters[instanceIndex%len(clusters)]))
			dataset.counts.structuralParents++
		}

		for roleIndex := 0; roleIndex < 4; roleIndex++ {
			for policyIndex := 0; policyIndex < 5; policyIndex++ {
				for statementIndex := 0; statementIndex < 4; statementIndex++ {
					expandedIndex := ((roleIndex*5+policyIndex)*4 + statementIndex)
					action := identityActions[(expandedIndex*7)%len(identityActions)]
					teamIndex := (roleIndex + policyIndex + statementIndex) % 4
					if expandedIndex == 0 {
						actionID := "catalog.items.read"
						action, _ = registry.LookupAction(actionID)
						teamIndex = 0
					}
					tuple := Tuple{
						User:     fmt.Sprintf("team:bench-%02d-team-%d#member", organizationIndex, teamIndex),
						Relation: "allow_" + relationNameForAction(action.ID),
						Object:   orgObject,
					}
					dataset.preDedupExpanded++
					expandedSet[tuple] = struct{}{}
					add(tuple)
				}
			}
		}

		for _, action := range identityActions[len(identityActions)-8:] {
			add(Tuple{User: user, Relation: "deny_" + relationNameForAction(action.ID), Object: orgObject})
			dataset.counts.denies++
		}

		useRelation := "allow_" + relationNameForAction("catalog.items.use")
		denyUseRelation := "deny_" + relationNameForAction("catalog.items.use")
		for itemIndex := 0; itemIndex < 200; itemIndex++ {
			add(Tuple{User: user, Relation: useRelation, Object: itemObjects[itemIndex]})
			dataset.counts.selectorAllows++
			if itemIndex < 20 {
				add(Tuple{User: user, Relation: denyUseRelation, Object: itemObjects[itemIndex]})
				dataset.counts.denies++
			}
		}
		add(Tuple{User: user, Relation: "allow_" + relationNameForAction("clusters.kubectl"), Object: clusterObjects[0]})
		dataset.counts.sensitiveAllows++

		if organizationIndex == 0 {
			dataset.directRelation = relationNameForAction("catalog.items.use")
			dataset.inheritedRelation = relationNameForAction("catalog.items.read")
			dataset.directObject = itemObjects[20]
			dataset.inheritedObject = itemObjects[400]
			dataset.deniedObject = itemObjects[0]
			dataset.defaultObject = itemObjects[400]
			dataset.sensitiveRelation = relationNameForAction("clusters.kubectl")
			dataset.sensitiveObject = clusterObjects[0]
			for candidateIndex := 0; candidateIndex < MaxBatchCheckCandidates; candidateIndex++ {
				dataset.candidates = append(dataset.candidates, items[candidateIndex*len(items)/MaxBatchCheckCandidates])
			}
		}
	}
	dataset.counts.expandedAllows = len(expandedSet)
	tuples := make([]Tuple, 0, len(allTuples))
	for tuple := range allTuples {
		tuples = append(tuples, tuple)
	}
	started := time.Now()
	writeModelV2Tuples(b, ctx, dataset.store, tuples)
	b.Logf("relationship dataset: organizations=%d teams/org=4 users/team=20 clusters/org=25 catalog_items/org=500 resource_instances/org=500 roles/org=4 policyRefs/role=5 expanded_statements/org=80 pre_dedup_expanded=%d unique_expanded_allow=%d memberships=%d structural_parents=%d organization_publication=%d cluster_publication=%d selector_allow=%d deny=%d sensitive_allow=%d total_relationships=%d write_time=%s",
		organizations, dataset.preDedupExpanded, dataset.counts.expandedAllows, dataset.counts.memberships, dataset.counts.structuralParents, dataset.counts.organizationPublication, dataset.counts.clusterPublication, dataset.counts.selectorAllows, dataset.counts.denies, dataset.counts.sensitiveAllows, len(tuples), time.Since(started))
	if len(tuples) != dataset.counts.total() {
		b.Fatalf("relationship count mismatch: tuples=%d categories=%d", len(tuples), dataset.counts.total())
	}
	modelV2BenchmarkDatasets.byOrganizations[organizations] = dataset
	return dataset
}

func BenchmarkModelV2Check(b *testing.B) {
	for _, organizations := range []int{1, 10} {
		dataset := modelV2BenchmarkDatasetFor(b, organizations)
		b.Run(fmt.Sprintf("organizations=%d", organizations), func(b *testing.B) {
			for _, test := range []struct {
				name     string
				relation string
				object   string
				want     bool
			}{
				{name: "direct_allow", relation: dataset.directRelation, object: dataset.directObject, want: true},
				{name: "inherited_allow", relation: dataset.inheritedRelation, object: dataset.inheritedObject, want: true},
				{name: "explicit_deny", relation: dataset.directRelation, object: dataset.deniedObject, want: false},
				{name: "default_deny", relation: dataset.directRelation, object: dataset.defaultObject, want: false},
				{name: "sensitive_direct", relation: dataset.sensitiveRelation, object: dataset.sensitiveObject, want: true},
			} {
				b.Run(test.name, func(b *testing.B) {
					b.ReportAllocs()
					var allowed bool
					var err error
					b.ResetTimer()
					for range b.N {
						allowed, err = dataset.store.Check(context.Background(), dataset.user, test.relation, test.object)
						if err != nil {
							b.Fatal(err)
						}
					}
					if allowed != test.want {
						b.Fatalf("decision = %t, want %t", allowed, test.want)
					}
					b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "checks/s")
				})
			}
		})
	}
}

func BenchmarkModelV2BatchCheck(b *testing.B) {
	for _, organizations := range []int{1, 10} {
		dataset := modelV2BenchmarkDatasetFor(b, organizations)
		resolver, err := NewOrganizationStoreResolver(dataset.store)
		if err != nil {
			b.Fatal(err)
		}
		checker, err := NewBoundedBatchChecker(resolver)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(fmt.Sprintf("organizations=%d", organizations), func(b *testing.B) {
			for _, size := range []int{1, 10, 50, 100} {
				b.Run(fmt.Sprintf("candidates=%d", size), func(b *testing.B) {
					request := BatchCheckRequest{
						OrgID: dataset.subject.OrgID, Subject: dataset.subject, Action: "catalog.items.use", ResourceKind: "catalog_item", Candidates: dataset.candidates[:size],
					}
					b.ReportAllocs()
					var decisions []BatchCheckDecision
					var err error
					b.ResetTimer()
					for range b.N {
						decisions, err = checker.BatchCheck(context.Background(), request)
						if err != nil {
							b.Fatal(err)
						}
					}
					if len(decisions) != size {
						b.Fatalf("decision count = %d, want %d", len(decisions), size)
					}
					b.ReportMetric(float64(b.N*size)/b.Elapsed().Seconds(), "checks/s")
					b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*size), "ns/check")
				})
			}
		})
	}
}

func BenchmarkModelV2CacheObservation(b *testing.B) {
	dataset := modelV2BenchmarkDatasetFor(b, 1)
	b.Log("cache observation: organization-scoped semantic cache and registry-fresh sensitive checks; BatchCheck remains uncached; no W7 latency claim")
	direct := directSemanticForIntegration(b, dataset.store)
	cached := NewCachedSemanticAuthorizer(direct, cache.NewMemory(10000), "memory", 2*time.Second)
	fresh := NewRegistryFreshCheckAuthorizer(cached, direct)
	ordinary := CheckRequest{
		OrgID: dataset.subject.OrgID, Subject: dataset.subject, Action: "catalog.items.use",
		Resource: ResourceRef{OrgID: dataset.subject.OrgID, Kind: "catalog_item", ID: strings.TrimPrefix(dataset.directObject, "catalog_item:")},
	}
	sensitive := CheckRequest{
		OrgID: dataset.subject.OrgID, Subject: dataset.subject, Action: "clusters.kubectl",
		Resource: ResourceRef{OrgID: dataset.subject.OrgID, Kind: "cluster", ID: strings.TrimPrefix(dataset.sensitiveObject, "cluster:")},
	}
	for _, test := range []struct {
		name       string
		authorizer SemanticAuthorizer
		request    CheckRequest
	}{
		{name: "direct_ordinary", authorizer: direct, request: ordinary},
		{name: "org_scoped_memory_cache", authorizer: fresh, request: ordinary},
		{name: "fresh_sensitive", authorizer: fresh, request: sensitive},
	} {
		b.Run(test.name, func(b *testing.B) {
			if allowed, err := test.authorizer.Check(context.Background(), test.request); err != nil || !allowed {
				b.Fatalf("warm-up Check = %t, %v", allowed, err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				allowed, err := test.authorizer.Check(context.Background(), test.request)
				if err != nil || !allowed {
					b.Fatalf("Check = %t, %v", allowed, err)
				}
			}
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "checks/s")
		})
	}
}
