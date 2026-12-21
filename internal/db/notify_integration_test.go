//go:build integration

package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func newNotificationDatabase(t *testing.T, channels ...string) (*DB, *pgx.Conn) {
	t.Helper()
	dsn := startPostgres(t)
	name := fmt.Sprintf("notify_%d", time.Now().UnixNano())
	createDatabase(t, dsn("inari"), name)
	ctx := context.Background()
	database, err := Connect(ctx, dsn(name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(database.Close)
	if err := database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	listener, err := pgx.Connect(ctx, dsn(name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close(context.Background()) })
	for _, channel := range channels {
		if _, err := listener.Exec(ctx, "LISTEN "+pgx.Identifier{channel}.Sanitize()); err != nil {
			t.Fatal(err)
		}
	}
	return database, listener
}

func waitPayload(t *testing.T, listener *pgx.Conn) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	notification, err := listener.WaitForNotification(ctx)
	if err != nil {
		t.Fatalf("wait for notification: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(notification.Payload), &payload); err != nil {
		t.Fatalf("decode notification %q: %v", notification.Payload, err)
	}
	return payload
}

func requireNoNotification(t *testing.T, listener *pgx.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	notification, err := listener.WaitForNotification(ctx)
	if err == nil {
		t.Fatalf("unexpected notification on %s: %s", notification.Channel, notification.Payload)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait for absent notification: %v", err)
	}
}

func seedCommandCluster(t *testing.T, database *DB) {
	t.Helper()
	ctx := context.Background()
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations (id, slug, display_name, keycloak_org_id)
		VALUES ('org:notify', 'notify', 'Notify', 'kc-notify')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO clusters (id, org_id, name)
		VALUES ('cluster-notify', 'org:notify', 'notify')`); err != nil {
		t.Fatal(err)
	}
}

func TestCommandNotifications(t *testing.T) {
	database, listener := newNotificationDatabase(t, AgentCommandsChannel)
	seedCommandCluster(t, database)
	ctx := context.Background()

	tx, err := database.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO agent_commands (id, cluster_id, type, payload)
		VALUES ('cmd-pending', 'cluster-notify', 'test', '{}')`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	payload := waitPayload(t, listener)
	if payload["clusterId"] != "cluster-notify" || payload["commandId"] != "cmd-pending" || payload["status"] != "pending" {
		t.Fatalf("pending payload = %#v", payload)
	}

	tx, err = database.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO agent_commands (id, cluster_id, type, payload)
		VALUES ('cmd-rollback', 'cluster-notify', 'test', '{}')`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	requireNoNotification(t, listener)

	if _, err := database.Pool.Exec(ctx, "UPDATE agent_commands SET status='delivered' WHERE id='cmd-pending'"); err != nil {
		t.Fatal(err)
	}
	requireNoNotification(t, listener)
	if _, err := database.Pool.Exec(ctx, "UPDATE agent_commands SET status='acked' WHERE id='cmd-pending'"); err != nil {
		t.Fatal(err)
	}
	payload = waitPayload(t, listener)
	if payload["commandId"] != "cmd-pending" || payload["status"] != "acked" {
		t.Fatalf("terminal payload = %#v", payload)
	}
}

func TestSessionNotifications(t *testing.T) {
	database, listener := newNotificationDatabase(t, AgentSessionsChannel)
	seedCommandCluster(t, database)
	ctx := context.Background()
	if _, err := database.Pool.Exec(ctx, `INSERT INTO agent_sessions
		(cluster_id, session_id, owner_instance, expires_at)
		VALUES ('cluster-notify', gen_random_uuid(), 'pod-a', now() + interval '1 minute')`); err != nil {
		t.Fatal(err)
	}
	payload := waitPayload(t, listener)
	if payload["clusterId"] != "cluster-notify" || payload["ownerInstance"] != "pod-a" || payload["sessionId"] == "" {
		t.Fatalf("session payload = %#v", payload)
	}

	if _, err := database.Pool.Exec(ctx, `UPDATE agent_sessions
		SET renewed_at=now(), expires_at=now()+interval '2 minutes' WHERE cluster_id='cluster-notify'`); err != nil {
		t.Fatal(err)
	}
	requireNoNotification(t, listener)
	if _, err := database.Pool.Exec(ctx, `UPDATE agent_sessions
		SET session_id=gen_random_uuid(), owner_instance='pod-b', expires_at=now()+interval '2 minutes'
		WHERE cluster_id='cluster-notify'`); err != nil {
		t.Fatal(err)
	}
	payload = waitPayload(t, listener)
	if payload["ownerInstance"] != "pod-b" {
		t.Fatalf("replacement payload = %#v", payload)
	}
}

func TestOutboxNotifications(t *testing.T) {
	database, listener := newNotificationDatabase(t, OutboxEventsChannel)
	ctx := context.Background()
	if _, err := database.Pool.Exec(ctx, `INSERT INTO outbox (org_id, event_type, payload)
		VALUES ('org:notify', 'test.committed', '{}')`); err != nil {
		t.Fatal(err)
	}
	payload := waitPayload(t, listener)
	if payload["eventType"] != "test.committed" || payload["eventId"] == nil {
		t.Fatalf("outbox payload = %#v", payload)
	}

	tx, err := database.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO outbox (org_id, event_type, payload)
		VALUES ('org:notify', 'test.rolled_back', '{}')`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	requireNoNotification(t, listener)
}
