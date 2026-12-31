package iam

import (
	"encoding/json"
	"sort"
	"testing"

	"github.com/7K-Inari/inari-server/internal/types"
)

func TestCatalogReprojectionScope(t *testing.T) {
	for _, test := range []struct {
		name    string
		event   *types.OutboxEvent
		org     string
		global  bool
		wantErr bool
	}{
		{name: "global curated", event: projectionOutboxEvent(t, "platform", types.EventCatalogItemUpserted, types.CatalogItemPayload{ItemID: "item", Source: "platform"}), global: true},
		{name: "global template", event: projectionOutboxEvent(t, "platform", types.EventCatalogItemUpserted, types.CatalogItemPayload{ItemID: "template", Source: "template"}), global: true},
		{name: "organization", event: projectionOutboxEvent(t, "org:acme", types.EventCatalogItemUpserted, types.CatalogItemPayload{OrgID: "org:acme", ItemID: "item"}), org: "org:acme"},
		{name: "mismatch", event: projectionOutboxEvent(t, "org:acme", types.EventCatalogItemUpserted, types.CatalogItemPayload{OrgID: "org:other", ItemID: "item"}), wantErr: true},
		{name: "platform spoof", event: projectionOutboxEvent(t, "org:acme", types.EventCatalogItemUpserted, types.CatalogItemPayload{ItemID: "item"}), wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			org, global, err := catalogReprojectionScope(test.event)
			if (err != nil) != test.wantErr || org != test.org || global != test.global {
				t.Fatalf("scope = %q, %t, %v; want %q, %t, error=%t", org, global, err, test.org, test.global, test.wantErr)
			}
		})
	}
}

func TestReprojectionDocumentEventsAreInjectedAndCanonical(t *testing.T) {
	injected := []string{"iam.bundle.applied", "iam.bundle.applied", "iam.resource_policy.applied"}
	handler, err := NewReprojectionHandler(&Projector{}, ReprojectionOptions{DocumentEventTypes: injected})
	if err != nil {
		t.Fatal(err)
	}
	injected[0], injected[2] = "mutated", "mutated"
	events := handler.EventTypes()
	if !sort.StringsAreSorted(events) {
		t.Fatalf("events are not sorted: %+v", events)
	}
	if len(events) != len(compactProjectionStrings(append([]string(nil), events...))) {
		t.Fatalf("events contain duplicates: %+v", events)
	}
	for _, required := range []string{"iam.bundle.applied", "iam.resource_policy.applied", types.EventCatalogItemUpserted, types.EventScaffoldRunCreated, types.EventScaffoldRunReaped, EventRoleBindingDeactivated, "policy_pack.created", "notification_endpoint.created", "notification_endpoint.updated", "notification_endpoint.deleted"} {
		index := sort.SearchStrings(events, required)
		if index == len(events) || events[index] != required {
			t.Fatalf("missing event %q", required)
		}
	}
	if _, err := NewReprojectionHandler(&Projector{}, ReprojectionOptions{DocumentEventTypes: []string{"bad\nname"}}); err == nil {
		t.Fatal("accepted invalid document event")
	}
}

func projectionOutboxEvent(t *testing.T, orgID, eventType string, payload any) *types.OutboxEvent {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return &types.OutboxEvent{ID: 1, OrgID: orgID, EventType: eventType, Payload: json.RawMessage(raw)}
}
