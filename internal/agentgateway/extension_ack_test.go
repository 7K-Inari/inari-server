package agentgateway

import (
	"context"
	"testing"
	"time"

	connect "connectrpc.com/connect/v2"

	"github.com/7K-Inari/inari-server/internal/types"
)

type liveAckSessionStore struct{ sessionStore }

func (liveAckSessionStore) HasLive(context.Context, string) (bool, error) { return true, nil }

func TestAwaitAckDoesNotPollEvery500ms(t *testing.T) {
	q := &fakeQueue{rows: map[string]*types.AgentCommand{
		"cmd-wait": {ID: "cmd-wait", ClusterID: "cluster:a", Status: types.CommandStatusPending},
	}}
	gw := &Gateway{queue: q, sessionStore: liveAckSessionStore{}}
	_, err := gw.awaitAck(context.Background(), "cluster:a", "cmd-wait", 1100*time.Millisecond)
	if connect.CodeOf(err) != connect.CodeDeadlineExceeded {
		t.Fatalf("awaitAck error = %v", err)
	}
	if q.getCalls != 1 {
		t.Fatalf("durable reads without a wakeup = %d, want only the initial read", q.getCalls)
	}
}
