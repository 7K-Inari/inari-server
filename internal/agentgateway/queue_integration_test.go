//go:build integration

package agentgateway

import (
	"context"
	"errors"
	"fmt"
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
	if _, err := r.gw.Queue().Complete(ctx, clusterID, "cmd-terminal-race", types.CommandStatusAcked, "done"); err != nil {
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

func TestQueueCompleteAndDeliveryRaceAppliesTerminalOnce(t *testing.T) {
	r := newRig(t, false)
	ctx := context.Background()
	clusterID := activeClusterForSessions(t, r)
	for i := range 20 {
		commandID := fmt.Sprintf("cmd-ack-delivery-race-%d", i)
		enqueueQueueTestCommand(t, r, clusterID, commandID)
		start := make(chan struct{})
		type completion struct {
			applied bool
			err     error
		}
		completed := make(chan completion, 1)
		marked := make(chan error, 1)
		go func() {
			<-start
			applied, err := r.gw.Queue().Complete(ctx, clusterID, commandID, types.CommandStatusAcked, "done")
			completed <- completion{applied: applied, err: err}
		}()
		go func() {
			<-start
			marked <- r.gw.Queue().MarkDeliveredBatch(ctx, clusterID, []string{commandID})
		}()
		close(start)
		terminal := <-completed
		if terminal.err != nil || !terminal.applied {
			t.Fatalf("command %s first terminal = applied=%v err=%v, want true/nil", commandID, terminal.applied, terminal.err)
		}
		if err := <-marked; err != nil {
			t.Fatal(err)
		}
		applied, err := r.gw.Queue().Complete(ctx, clusterID, commandID, types.CommandStatusNacked, "duplicate")
		if err != nil || applied {
			t.Fatalf("command %s duplicate terminal = applied=%v err=%v, want false/nil", commandID, applied, err)
		}
		cmd, err := r.gw.Queue().Get(ctx, commandID)
		if err != nil {
			t.Fatal(err)
		}
		if cmd.Status != types.CommandStatusAcked || cmd.ResultMessage != "done" {
			t.Fatalf("command %s terminal state = %s/%q, want acked/done", commandID, cmd.Status, cmd.ResultMessage)
		}
		if cmd.Attempts < 0 || cmd.Attempts > 1 {
			t.Fatalf("command %s attempts = %d, want race-safe 0 or 1", commandID, cmd.Attempts)
		}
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

func TestCompletePendingByTypeReturnsOnlyAppliedCommandIDs(t *testing.T) {
	r := newRig(t, false)
	ctx := context.Background()
	clusterID := activeClusterForSessions(t, r)
	commandType := agentv1.EventTypeString(agentv1.EventType_EVENT_TYPE_APPLY_BUNDLE)
	for _, id := range []string{"cmd-type-1", "cmd-type-2"} {
		enqueueQueueTestCommand(t, r, clusterID, id)
	}
	if err := r.gw.Queue().MarkDeliveredBatch(ctx, clusterID, []string{"cmd-type-2"}); err != nil {
		t.Fatal(err)
	}
	ids, err := r.gw.Queue().CompletePendingByType(ctx, clusterID, commandType, "done")
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || !((ids[0] == "cmd-type-1" && ids[1] == "cmd-type-2") || (ids[0] == "cmd-type-2" && ids[1] == "cmd-type-1")) {
		t.Fatalf("transitioned command IDs = %v, want both pending/delivered rows", ids)
	}
	ids, err = r.gw.Queue().CompletePendingByType(ctx, clusterID, commandType, "duplicate")
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 0 {
		t.Fatalf("duplicate completion returned already terminal IDs: %v", ids)
	}
}
