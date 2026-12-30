//go:build integration

package notifications_test

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/7K-Inari/inari-server/internal/notifications"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestEndpointLifecycleEmitsTransactionalProjectionEvents(t *testing.T) {
	database := itDB(t)
	svc := newService(t, database, nil, nil)
	ctx := context.Background()
	ep, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{
		Name: "projection", Kind: types.NotificationKindWebhook, URL: "https://example.io/hook",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{
		Name: "projection", Kind: types.NotificationKindWebhook, URL: "https://example.io/hook",
	}); err == nil {
		t.Fatal("duplicate endpoint unexpectedly succeeded")
	}
	enabled := false
	if _, err := svc.UpdateEndpoint(ctx, "user-1", "org:1", ep.ID, notifications.EndpointInput{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteEndpoint(ctx, "user-1", "org:1", ep.ID); err != nil {
		t.Fatal(err)
	}
	rows, err := database.Pool.Query(ctx, `SELECT event_type,payload FROM outbox WHERE org_id='org:1' AND event_type LIKE 'notification_endpoint.%' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var events []string
	for rows.Next() {
		var eventType string
		var raw json.RawMessage
		if err := rows.Scan(&eventType, &raw); err != nil {
			t.Fatal(err)
		}
		var payload struct {
			OrgID      string `json:"orgId"`
			EndpointID string `json:"endpointId"`
			Name       string `json:"name"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		if payload.OrgID != "org:1" || payload.EndpointID != ep.ID || payload.Name == "" {
			t.Fatalf("invalid/non-attested endpoint payload: %+v", payload)
		}
		events = append(events, eventType)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{"notification_endpoint.created", "notification_endpoint.updated", "notification_endpoint.deleted"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("projection events = %v, want %v", events, want)
	}
}
