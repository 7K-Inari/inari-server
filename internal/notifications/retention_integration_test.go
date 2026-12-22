//go:build integration

package notifications_test

import (
	"context"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/notifications"
	"github.com/7K-Inari/inari-server/internal/types"
)

func TestPruneDeliveriesPreservesRetryAndRecentRows(t *testing.T) {
	database := itDB(t)
	ctx := context.Background()
	svc := newService(t, database, nil, nil)
	ep, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{Name: "retention", Kind: types.NotificationKindSlack, URL: "https://example.io/hook"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO notification_deliveries
		(endpoint_id,org_id,event_type,payload,status,attempts,created_at)
		SELECT $1,'org:1','approval.requested','{}',v.status,v.attempts,v.created_at FROM (VALUES
			('delivered',1,now()-interval '48 hours'),
			('failed',5,now()-interval '47 hours'),
			('failed',2,now()-interval '46 hours'),
			('pending',0,now()-interval '45 hours'),
			('delivered',1,now())) AS v(status,attempts,created_at)`, ep.ID); err != nil {
		t.Fatal(err)
	}
	store := notifications.NewStore()
	cutoff := time.Now().Add(-24 * time.Hour)
	for i, want := range []int{1, 1, 0} {
		got, err := store.PruneDeliveries(ctx, database.Pool, cutoff, 1)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("batch %d deleted %d, want %d", i, got, want)
		}
	}
	var remaining int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 3 {
		t.Fatalf("remaining = %d, want retryable/pending/recent rows = 3", remaining)
	}
	var terminal int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE status='delivered' AND attempts=1 AND created_at<now()-interval '24 hours'`).Scan(&terminal); err != nil {
		t.Fatal(err)
	}
	if terminal != 0 {
		t.Fatalf("old terminal rows remaining = %d", terminal)
	}
}
