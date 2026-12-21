//go:build integration

package agentgateway

import (
	"context"
	"io"
	"testing"
	"time"

	agentv1 "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1"
)

type commandRecordingConn struct {
	closed chan struct{}
	sent   chan *agentv1.ConnectResponse
}

func (c *commandRecordingConn) Receive() (*agentv1.ConnectRequest, error) {
	<-c.closed
	return nil, io.EOF
}

func (c *commandRecordingConn) Send(r *agentv1.ConnectResponse) error {
	c.sent <- r
	return nil
}

func startCommandTestSession(t *testing.T, r *rig, clusterID string) *commandRecordingConn {
	t.Helper()
	cluster, err := r.registry.GetCluster(context.Background(), clusterID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h := r.gw.registerSessionWithID(clusterID, "test-session", cancel)
	conn := &commandRecordingConn{closed: make(chan struct{}), sent: make(chan *agentv1.ConnectResponse, 8)}
	t.Cleanup(func() { close(conn.closed) })
	go func() { _ = r.gw.newSessionWithHandle(cluster, h).run(ctx, conn) }()
	return conn
}

func TestPendingCommandNotificationDispatchesImmediately(t *testing.T) {
	r := newRig(t, false)
	clusterID := activeClusterForSessions(t, r)
	r.gw.cfg.CommandPollInterval = time.Hour
	r.gw.Run(context.Background())
	conn := startCommandTestSession(t, r, clusterID)
	enqueueQueueTestCommand(t, r, clusterID, "cmd-notify-now")
	select {
	case got := <-conn.sent:
		if got.Event.ResourceId != "cmd-notify-now" {
			t.Fatalf("dispatched command = %s", got.Event.ResourceId)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("pending command was not dispatched without waiting for the fallback ticker")
	}
}

func TestMissedCommandNotificationUsesDurableFallback(t *testing.T) {
	r := newRig(t, false)
	clusterID := activeClusterForSessions(t, r)
	r.gw.cfg.CommandPollInterval = 40 * time.Millisecond
	r.gw.cfg.CommandRetryAfter = 40 * time.Millisecond
	r.gw.cfg.CommandPollJitter = 0
	r.gw.Run(context.Background())
	r.gw.runCancel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := waitForWG(ctx, &r.gw.runWG); err != nil {
		t.Fatal(err)
	}
	conn := startCommandTestSession(t, r, clusterID)
	enqueueQueueTestCommand(t, r, clusterID, "cmd-fallback")
	select {
	case got := <-conn.sent:
		if got.Event.ResourceId != "cmd-fallback" {
			t.Fatalf("fallback command = %s", got.Event.ResourceId)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("durable fallback did not recover the missed command notification")
	}
}
