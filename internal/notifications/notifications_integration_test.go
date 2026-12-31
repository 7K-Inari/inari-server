//go:build integration

package notifications_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/notifications"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/outboxtest"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

func itDB(t *testing.T) *db.DB {
	t.Helper()
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx,
		`INSERT INTO organizations (id, slug, display_name, keycloak_org_id) VALUES ('org:1','acme','Acme','kc-1');
		INSERT INTO outbox (id, org_id, event_type, payload) VALUES
		(1,'org:1','approval.requested','{}'),(2,'org:1','approval.requested','{}');
		SELECT setval(pg_get_serial_sequence('outbox','id'),2,true)`); err != nil {
		t.Fatal(err)
	}
	return database
}

func newService(t *testing.T, database *db.DB, slack *notifications.SlackSender, webhook *notifications.WebhookSender) *notifications.Service {
	t.Helper()
	// httptest servers listen on loopback; restore the SSRF guard afterwards
	// so shuffled unit tests (e.g. TestValidateEndpointRejectsPrivateTargets)
	// don't observe the relaxed state.
	notifications.AllowPrivateEndpoints = true
	t.Cleanup(func() { notifications.AllowPrivateEndpoints = false })
	return notifications.NewService(database, notifications.NewStore(), audit.NewStore(), slack, webhook)
}

func TestEndpointCRUD(t *testing.T) {
	database := itDB(t)
	svc := newService(t, database, nil, nil)
	ctx := context.Background()

	ep, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{
		Name: "alerts", Kind: types.NotificationKindWebhook, URL: "https://example.io/hook",
		Events: []string{types.EventApprovalRequested},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ep.ID == "" || !ep.Enabled {
		t.Fatalf("bad endpoint: %+v", ep)
	}
	if _, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{
		Name: "bad", Kind: "pagerduty", URL: "https://example.io",
	}); err == nil {
		t.Fatal("expected kind validation error")
	}

	got, err := svc.GetEndpoint(ctx, "org:1", ep.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "alerts" {
		t.Fatalf("got %+v", got)
	}
	if _, err := svc.GetEndpoint(ctx, "org:other", ep.ID); err == nil {
		t.Fatal("expected not-found for foreign org")
	}

	list, err := svc.ListEndpoints(ctx, "org:1")
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %d", err, len(list))
	}

	disabled := false
	up, err := svc.UpdateEndpoint(ctx, "user-1", "org:1", ep.ID, notifications.EndpointInput{
		Name: "alerts-2", Enabled: &disabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	if up.Name != "alerts-2" || up.Enabled {
		t.Fatalf("update: %+v", up)
	}

	if err := svc.DeleteEndpoint(ctx, "user-1", "org:1", ep.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GetEndpoint(ctx, "org:1", ep.ID); err == nil {
		t.Fatal("expected not-found after delete")
	}

	var actions []string
	rows, err := database.Pool.Query(ctx, `SELECT action FROM audit_events WHERE org_id='org:1' ORDER BY created_at`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		actions = append(actions, a)
	}
	rows.Close()
	if len(actions) != 3 || actions[0] != "notification_endpoint.created" || actions[1] != "notification_endpoint.updated" || actions[2] != "notification_endpoint.deleted" {
		t.Fatalf("audit actions: %v", actions)
	}
}

func TestHandleDeliversAndRecords(t *testing.T) {
	database := itDB(t)
	var hits int32
	var lastBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		lastBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	svc := newService(t, database, nil, nil)
	ctx := context.Background()

	if _, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{
		Name: "hook", Kind: types.NotificationKindWebhook, URL: srv.URL,
	}); err != nil {
		t.Fatal(err)
	}

	payload, _ := json.Marshal(types.ApprovalPayload{OrgID: "org:1", ApprovalID: "ap-1", ItemID: "postgres"})
	ev := &types.OutboxEvent{ID: 1, OrgID: "org:1", EventType: types.EventApprovalRequested, Payload: payload}
	handler := audit.Named("notifications", svc)
	if _, err := outboxtest.CrashBeforeOutcome(ctx, database, handler); err != nil {
		t.Fatal(err)
	}
	dispatcher := outboxtest.DispatcherWithOptions(t, database, time.Millisecond, []audit.NamedHandler{handler}, audit.WithWorkerBatch(1))
	if err := outboxtest.DispatchOnce(ctx, dispatcher); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("expected 1 delivery, got %d", hits)
	}
	var env struct {
		Event string `json:"event"`
		Text  string `json:"text"`
	}
	if err := json.Unmarshal(lastBody, &env); err != nil {
		t.Fatal(err)
	}
	if env.Event != types.EventApprovalRequested || env.Text == "" {
		t.Fatalf("bad envelope: %s", lastBody)
	}

	var status string
	var attempts int
	err := database.Pool.QueryRow(ctx,
		`SELECT status, attempts FROM notification_deliveries`).Scan(&status, &attempts)
	if err != nil {
		t.Fatal(err)
	}
	if status != types.DeliveryStatusDelivered || attempts != 1 {
		t.Fatalf("delivery: %s %d", status, attempts)
	}

	// A transient sender failure is durably recorded and returned for retry.
	// The already-delivered hook must not send again during that replay.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failSrv.Close()
	if _, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{
		Name: "broken", Kind: types.NotificationKindWebhook, URL: failSrv.URL,
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Handle(ctx, ev); err == nil {
		t.Fatal("transient sender failure was falsely acknowledged")
	}
	var failed int
	if err := database.Pool.QueryRow(ctx,
		`SELECT count(*) FROM notification_deliveries WHERE status='failed'`).Scan(&failed); err != nil {
		t.Fatal(err)
	}
	if failed != 1 {
		t.Fatalf("expected 1 failed delivery, got %d", failed)
	}

	// Events filter: endpoint subscribed to a different event is skipped.
	filtered, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{
		Name: "filtered", Kind: types.NotificationKindWebhook, URL: srv.URL,
		Events: []string{types.EventInstanceStatus},
	})
	if err != nil {
		t.Fatal(err)
	}
	before := atomic.LoadInt32(&hits)
	if err := svc.Handle(ctx, ev); err == nil {
		t.Fatal("still-failing endpoint was falsely acknowledged")
	}
	if atomic.LoadInt32(&hits) != before {
		t.Fatal("delivered endpoint sent a duplicate while filtered/broken endpoints were retried")
	}
	_ = filtered
}

func TestHandleRetriesTransientFailureAndSuppressesDeliveredReplay(t *testing.T) {
	database := itDB(t)
	ctx := context.Background()
	var hits int32
	var firstKey, secondKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt := atomic.AddInt32(&hits, 1)
		if attempt == 1 {
			firstKey = r.Header.Get("Idempotency-Key")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		secondKey = r.Header.Get("Idempotency-Key")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	svc := newService(t, database, nil, nil)
	ep, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{
		Name: "flaky-replay", Kind: types.NotificationKindWebhook, URL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	ev := &types.OutboxEvent{ID: 2, OrgID: "org:1", EventType: types.EventApprovalRequested, Payload: json.RawMessage(`{"orgId":"org:1"}`)}
	if err := svc.Handle(ctx, ev); err == nil {
		t.Fatal("transient failure was acknowledged")
	}
	if err := svc.Handle(ctx, ev); err != nil {
		t.Fatalf("retry did not recover: %v", err)
	}
	if firstKey == "" || firstKey != secondKey {
		t.Fatalf("idempotency keys changed across retry: %q -> %q", firstKey, secondKey)
	}
	if err := svc.Handle(ctx, ev); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&hits) != 2 {
		t.Fatalf("delivered replay caused another send: hits = %d", hits)
	}
	var rows, attempts int
	var status string
	if err := database.Pool.QueryRow(ctx, `SELECT count(*),max(attempts),max(status) FROM notification_deliveries WHERE endpoint_id=$1`, ep.ID).Scan(&rows, &attempts, &status); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || attempts != 2 || status != types.DeliveryStatusDelivered {
		t.Fatalf("durable delivery rows=%d attempts=%d status=%s", rows, attempts, status)
	}
}

func TestHandleTerminalFailureSuppressesRetry(t *testing.T) {
	database := itDB(t)
	ctx := context.Background()
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	svc := newService(t, database, nil, nil)
	if _, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{
		Name: "terminal", Kind: types.NotificationKindWebhook, URL: srv.URL,
	}); err != nil {
		t.Fatal(err)
	}
	ev := &types.OutboxEvent{ID: 2, OrgID: "org:1", EventType: types.EventApprovalRequested, Payload: json.RawMessage(`{"orgId":"org:1"}`)}
	for attempt := 1; attempt <= 5; attempt++ {
		err := svc.Handle(ctx, ev)
		if attempt < 5 && err == nil {
			t.Fatalf("attempt %d was falsely acknowledged before terminal state", attempt)
		}
		if attempt == 5 && err != nil {
			t.Fatalf("terminal failed delivery was not acknowledged: %v", err)
		}
	}
	if err := svc.Handle(ctx, ev); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&hits) != 5 {
		t.Fatalf("terminal failed delivery was sent again: hits = %d", hits)
	}
}

func TestHandleRetriesPersistenceFailure(t *testing.T) {
	database := itDB(t)
	ctx := context.Background()
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	svc := newService(t, database, nil, nil)
	if _, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{
		Name: "persistence", Kind: types.NotificationKindWebhook, URL: srv.URL,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `ALTER TABLE notification_deliveries RENAME TO notification_deliveries_offline`); err != nil {
		t.Fatal(err)
	}
	renamed := true
	t.Cleanup(func() {
		if renamed {
			_, _ = database.Pool.Exec(context.Background(), `ALTER TABLE notification_deliveries_offline RENAME TO notification_deliveries`)
		}
	})
	ev := &types.OutboxEvent{ID: 2, OrgID: "org:1", EventType: types.EventApprovalRequested, Payload: json.RawMessage(`{"orgId":"org:1"}`)}
	if err := svc.Handle(ctx, ev); err == nil {
		t.Fatal("persistence outage was falsely acknowledged")
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("sender ran before the persistence lookup succeeded")
	}
	if _, err := database.Pool.Exec(ctx, `ALTER TABLE notification_deliveries_offline RENAME TO notification_deliveries`); err != nil {
		t.Fatal(err)
	}
	renamed = false
	if err := svc.Handle(ctx, ev); err != nil {
		t.Fatalf("persistence recovery did not deliver: %v", err)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("hits = %d, want 1 after recovery", hits)
	}
}

func TestRetryFailed(t *testing.T) {
	database := itDB(t)
	ctx := context.Background()

	var fail int32 = 1
	var firstKey, retryKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.SwapInt32(&fail, 0) == 1 {
			firstKey = r.Header.Get("Idempotency-Key")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		retryKey = r.Header.Get("Idempotency-Key")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	svc := newService(t, database, nil, nil)
	ep, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{
		Name: "flaky", Kind: types.NotificationKindWebhook, URL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(types.ApprovalPayload{OrgID: "org:1", ApprovalID: "ap-9", ItemID: "redis"})
	if err := svc.Handle(ctx, &types.OutboxEvent{ID: 2, OrgID: "org:1", EventType: types.EventApprovalRequested, Payload: payload}); err == nil {
		t.Fatal("first transient send was falsely acknowledged")
	}
	var status string
	if err := database.Pool.QueryRow(ctx,
		`SELECT status FROM notification_deliveries WHERE endpoint_id=$1`, ep.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != types.DeliveryStatusFailed {
		t.Fatalf("expected failed, got %s", status)
	}

	retried, err := svc.RetryFailed(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if retried != 1 {
		t.Fatalf("retried %d, want 1", retried)
	}
	var attempts int
	var deliveredAt *string
	if err := database.Pool.QueryRow(ctx,
		`SELECT status, attempts, delivered_at::text FROM notification_deliveries WHERE endpoint_id=$1`,
		ep.ID).Scan(&status, &attempts, &deliveredAt); err != nil {
		t.Fatal(err)
	}
	if status != types.DeliveryStatusDelivered || attempts != 2 || deliveredAt == nil {
		t.Fatalf("after retry: %s attempts=%d deliveredAt=%v", status, attempts, deliveredAt)
	}
	if firstKey == "" || firstKey != retryKey {
		t.Fatalf("RetryFailed changed the stable idempotency key: %q -> %q", firstKey, retryKey)
	}

	// Nothing left to retry.
	retried, err = svc.RetryFailed(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if retried != 0 {
		t.Fatalf("retried %d, want 0", retried)
	}
}

func TestTestEndpoint(t *testing.T) {
	database := itDB(t)
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	svc := newService(t, database, nil, nil)
	ctx := context.Background()
	ep, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{
		Name: "t", Kind: types.NotificationKindSlack, URL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	d, err := svc.TestEndpoint(ctx, "user-1", "org:1", ep.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != types.DeliveryStatusDelivered || atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("test delivery: %+v hits=%d", d, hits)
	}
	var action string
	if err := database.Pool.QueryRow(ctx,
		`SELECT action FROM audit_events WHERE object_id=$1 AND action='notification_endpoint.tested'`,
		ep.ID).Scan(&action); err != nil {
		t.Fatalf("test audit row: %v", err)
	}
}
