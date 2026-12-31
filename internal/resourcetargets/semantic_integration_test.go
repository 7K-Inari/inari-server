//go:build integration

package resourcetargets

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestSemanticTargetStoreCandidatesUseStableFilteredPages(t *testing.T) {
	database, ctx, _, _ := setupStore(t)
	store := NewStore()
	fixtures := []*Target{
		{ID: "target-b", OrgID: "org:store", Name: "alpha", ResourceRef: TargetResourceRef{Kind: ResourceKindCluster, ID: "cluster:store"}, Capabilities: []string{CapabilityMonitoringGrafana}, Enabled: true, Revision: 1},
		{ID: "target-a", OrgID: "org:store", Name: "alpha", ResourceRef: TargetResourceRef{Kind: ResourceKindCluster, ID: "cluster:store"}, Capabilities: []string{CapabilityDeploymentCluster}, Enabled: true, Revision: 1},
	}
	for _, target := range fixtures {
		if err := store.Create(ctx, database.Pool, target); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	var cursor *TargetCursor
	pages := 0
	for {
		candidates, next, err := store.ListCandidates(ctx, database.Pool, "org:store", "", nil, cursor, 1)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, target := range candidates {
			got = append(got, target.ID)
		}
		if next == nil {
			break
		}
		cursor = next
	}
	if want := []string{"target-a", "target-b"}; !reflect.DeepEqual(got, want) {
		t.Errorf("candidate IDs = %v, want %v", got, want)
	}
	if pages != 2 {
		t.Errorf("pages = %d, want two one-row pages", pages)
	}
	candidates, next, err := store.ListCandidates(ctx, database.Pool, "org:store", CapabilityDeploymentCluster, &TargetResourceRef{Kind: ResourceKindCluster, ID: "missing"}, nil, 100)
	if err != nil || len(candidates) != 0 || next != nil {
		t.Errorf("resource-filtered candidates = %v, %v, %v", candidates, next, err)
	}
	for _, limit := range []int{0, 101} {
		if _, _, err := store.ListCandidates(ctx, database.Pool, "org:store", "", nil, nil, limit); err == nil {
			t.Errorf("limit %d accepted", limit)
		}
	}
}

func TestSemanticTargetListPageChecksCandidatesWithoutLegacyGrants(t *testing.T) {
	legacy, database, _, teamID, _ := serviceFixture(t)
	az := &targetSemanticRecorder{allow: true, decisions: map[authz.Action]map[string]bool{}}
	svc, err := NewSemanticService(legacy, az)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	targets := []*Target{
		{ID: "target-a", OrgID: "org:store", Name: "alpha", ResourceRef: TargetResourceRef{Kind: ResourceKindCluster, ID: "cluster:store"}, Capabilities: []string{CapabilityDeploymentCluster}, Enabled: true, Revision: 1},
		{ID: "target-b", OrgID: "org:store", Name: "alpha", ResourceRef: TargetResourceRef{Kind: ResourceKindCluster, ID: "cluster:store"}, Capabilities: []string{CapabilityMonitoringGrafana}, Config: json.RawMessage(strings.Replace(string(validGrafanaConfig()), "team-1", teamID, 1)), Enabled: true, Revision: 1},
	}
	for _, target := range targets {
		if err := svc.store.Create(ctx, database.Pool, target); err != nil {
			t.Fatal(err)
		}
	}
	ordered := []*Target{targets[0], targets[1]}
	az.decisions["resource_targets.read"] = map[string]bool{ordered[1].ID: true}
	az.decisions["resource_targets.use"] = map[string]bool{}
	az.decisions["resource_instances.create"] = map[string]bool{}
	first, err := svc.ListPage(ctx, "org:store", "alice", ListFilter{Action: ActionView, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Targets) != 0 || first.NextCursor == nil {
		t.Fatalf("first denied page = %+v, want empty page with a cursor", first)
	}
	second, err := svc.ListPage(ctx, "org:store", "alice", ListFilter{Action: ActionView, Limit: 1, Cursor: first.NextCursor})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Targets) != 1 || second.Targets[0].ID != ordered[1].ID || second.NextCursor != nil {
		t.Fatalf("second page = %+v, want final %s", second, ordered[1].ID)
	}
	var grants int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM resource_target_grants`).Scan(&grants); err != nil {
		t.Fatal(err)
	}
	if grants != 0 {
		t.Errorf("semantic path wrote/read legacy grants: %d rows", grants)
	}
	if _, err := svc.ListPage(ctx, "org:store", "alice", ListFilter{Limit: 101}); err == nil {
		t.Fatal("limit 101 accepted")
	}
}
