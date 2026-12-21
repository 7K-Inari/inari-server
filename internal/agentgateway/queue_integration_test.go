//go:build integration

package agentgateway

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"

	agentv1 "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1"
	"github.com/7K-Inari/inari-server/internal/types"
)

func enqueueQueueTestCommand(t *testing.T, r *rig, clusterID, commandID string) {
	t.Helper()
	payload, err := anypb.New(&agentv1.ApplyBundle{CommandId: commandID})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := protojson.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.gw.Queue().Enqueue(context.Background(), &types.AgentCommand{
		ID: commandID, ClusterID: clusterID,
		Type: agentv1.EventTypeString(agentv1.EventType_EVENT_TYPE_APPLY_BUNDLE), Payload: raw,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestACKCannotCompleteAnotherClustersCommand(t *testing.T) {
	r := newRig(t, false)
	ctx := context.Background()
	clusterA := activeClusterForSessions(t, r)
	clusterB := activeClusterNamedForSessions(t, r, "kind-dev-2")
	enqueueQueueTestCommand(t, r, clusterB, "register-argocd-app:shared")
	cluster, err := r.registry.GetCluster(ctx, clusterA)
	if err != nil {
		t.Fatal(err)
	}
	s := r.gw.newSession(cluster)
	if _, err := s.handleEvent(ctx, ackEvent(t, "shared", agentv1.CommandResult_COMMAND_RESULT_APPLIED)); err != nil {
		t.Fatal(err)
	}
	cmd, err := r.gw.Queue().Get(ctx, "register-argocd-app:shared")
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Status != types.CommandStatusPending {
		t.Fatalf("cross-cluster ACK changed command status to %s", cmd.Status)
	}
}

func TestResolveForAckRejectsAmbiguousJournalRows(t *testing.T) {
	r := newRig(t, false)
	ctx := context.Background()
	clusterID := activeClusterForSessions(t, r)
	enqueueQueueTestCommand(t, r, clusterID, "shared-ambiguous")
	enqueueQueueTestCommand(t, r, clusterID, "register-argocd-app:shared-ambiguous")
	_, err := r.gw.Queue().ResolveForAck(ctx, clusterID, "shared-ambiguous")
	if !errors.Is(err, ErrAmbiguousCommandID) {
		t.Fatalf("ResolveForAck error = %v, want ErrAmbiguousCommandID", err)
	}
}

func TestMarkDeliveredBatchDoesNotRevertTerminalACK(t *testing.T) {
	r := newRig(t, false)
	ctx := context.Background()
	clusterID := activeClusterForSessions(t, r)
	enqueueQueueTestCommand(t, r, clusterID, "cmd-terminal-race")
	if err := r.gw.Queue().Complete(ctx, clusterID, "cmd-terminal-race", types.CommandStatusAcked, "done"); err != nil {
		t.Fatal(err)
	}
	if err := r.gw.Queue().MarkDeliveredBatch(ctx, clusterID, []string{"cmd-terminal-race"}); err != nil {
		t.Fatal(err)
	}
	cmd, err := r.gw.Queue().Get(ctx, "cmd-terminal-race")
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Status != types.CommandStatusAcked || cmd.Attempts != 0 {
		t.Fatalf("terminal race status/attempts = %s/%d", cmd.Status, cmd.Attempts)
	}
}

func TestMarkDeliveredBatchUpdatesAllSuccessfulSends(t *testing.T) {
	r := newRig(t, false)
	ctx := context.Background()
	clusterID := activeClusterForSessions(t, r)
	enqueueQueueTestCommand(t, r, clusterID, "cmd-batch-1")
	enqueueQueueTestCommand(t, r, clusterID, "cmd-batch-2")
	if err := r.gw.Queue().MarkDeliveredBatch(ctx, clusterID, []string{"cmd-batch-1", "cmd-batch-2"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"cmd-batch-1", "cmd-batch-2"} {
		cmd, err := r.gw.Queue().Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if cmd.Status != types.CommandStatusDelivered || cmd.Attempts != 1 {
			t.Fatalf("command %s status/attempts = %s/%d", id, cmd.Status, cmd.Attempts)
		}
	}
}
