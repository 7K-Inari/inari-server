package agentgateway

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1"
	"github.com/7K-Inari/inari-server/internal/types"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
)

type roundtripObservation struct {
	operation string
	result    string
	stage     string
	duration  time.Duration
}

func (m *sessionRecordingMetrics) CommandRoundtrip(_ context.Context, operation, result, stage string, duration time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roundtrips = append(m.roundtrips, roundtripObservation{operation: operation, result: result, stage: stage, duration: duration})
}

func (m *sessionRecordingMetrics) roundtripSnapshot() []roundtripObservation {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]roundtripObservation(nil), m.roundtrips...)
}

type commandMetricsStream struct {
	sendErr error
	sends   int
}

func (s *commandMetricsStream) Receive() (*agentv1.ConnectRequest, error) { return nil, nil }
func (s *commandMetricsStream) Send(*agentv1.ConnectResponse) error {
	s.sends++
	return s.sendErr
}

func commandForRoundtrip(t *testing.T) types.AgentCommand {
	t.Helper()
	payload, err := anypb.New(&agentv1.RegisterArgoCDApp{CommandId: "web"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := protojson.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return types.AgentCommand{
		ID: "register-argocd-app:web", ClusterID: "cluster:test",
		Type:    agentv1.EventTypeString(agentv1.EventType_EVENT_TYPE_REGISTER_ARGOCD_APP),
		Payload: raw, Status: types.CommandStatusPending, CreatedAt: time.Now().Add(-100 * time.Millisecond),
	}
}

func stageCounts(observations []roundtripObservation) map[string]int {
	counts := map[string]int{}
	for _, observation := range observations {
		counts[observation.stage]++
	}
	return counts
}

func newCommandRoundtripFixture(t *testing.T) (*session, *fakeQueue, *sessionRecordingMetrics, types.AgentCommand) {
	t.Helper()
	command := commandForRoundtrip(t)
	queue := &fakeQueue{rows: map[string]*types.AgentCommand{command.ID: &command}, due: []types.AgentCommand{command}}
	metrics := &sessionRecordingMetrics{}
	gateway := &Gateway{queue: queue, metrics: metrics}
	session := gateway.newSession(&types.Cluster{ID: "cluster:test", OrgID: "org:test"})
	return session, queue, metrics, command
}

func TestCommandDispatchToTerminalACKRecordsCanonicalStagesOnce(t *testing.T) {
	session, _, metrics, _ := newCommandRoundtripFixture(t)
	stream := &commandMetricsStream{}

	if err := session.dispatchDue(context.Background(), stream); err != nil {
		t.Fatal(err)
	}
	if _, err := session.handleEvent(context.Background(), ackEvent(t, "web", agentv1.CommandResult_COMMAND_RESULT_APPLIED)); err != nil {
		t.Fatal(err)
	}

	observations := metrics.roundtripSnapshot()
	counts := stageCounts(observations)
	for _, stage := range []string{"dispatch_wait", "delivery", "execution", "ack_processing", "total"} {
		if counts[stage] != 1 {
			t.Errorf("stage %s observations = %d, want 1 (all: %+v)", stage, counts[stage], observations)
		}
	}
	for _, observation := range observations {
		if observation.operation != "register_argocd_app" {
			t.Errorf("operation = %q, want register_argocd_app", observation.operation)
		}
		if observation.result != "success" {
			t.Errorf("stage %s result = %q, want success", observation.stage, observation.result)
		}
		if observation.duration < 0 {
			t.Errorf("stage %s duration = %s, want nonnegative", observation.stage, observation.duration)
		}
	}
}

func TestCommandNACKAndDuplicateTerminalDoNotDoubleCountTotal(t *testing.T) {
	session, queue, metrics, _ := newCommandRoundtripFixture(t)
	if err := session.dispatchDue(context.Background(), &commandMetricsStream{}); err != nil {
		t.Fatal(err)
	}
	if _, err := session.handleEvent(context.Background(), ackEvent(t, "web", agentv1.CommandResult_COMMAND_RESULT_FAILED)); err != nil {
		t.Fatal(err)
	}
	queue.resultSet = true
	queue.completeResult = false
	if _, err := session.handleEvent(context.Background(), ackEvent(t, "web", agentv1.CommandResult_COMMAND_RESULT_APPLIED)); err != nil {
		t.Fatal(err)
	}
	observations := metrics.roundtripSnapshot()
	counts := stageCounts(observations)
	if counts["total"] != 1 || counts["execution"] != 1 {
		t.Fatalf("duplicate terminal stages: execution=%d total=%d, want one each", counts["execution"], counts["total"])
	}
	if counts["ack_processing"] != 2 {
		t.Fatalf("ack_processing = %d, want one per processing attempt", counts["ack_processing"])
	}
	for _, observation := range observations {
		if observation.stage == "total" || observation.stage == "execution" {
			if observation.result != "error" {
				t.Errorf("NACK %s result = %q, want error", observation.stage, observation.result)
			}
		}
	}
	session.gw.commandMetricsMu.Lock()
	remaining := len(session.gw.commandTimings)
	session.gw.commandMetricsMu.Unlock()
	if remaining != 0 {
		t.Fatalf("command timing entries = %d after terminal cleanup, want 0", remaining)
	}
}

func TestCommandCompleteFailureDoesNotEmitTotalAndRetryUsesPendingTiming(t *testing.T) {
	session, queue, metrics, _ := newCommandRoundtripFixture(t)
	if err := session.dispatchDue(context.Background(), &commandMetricsStream{}); err != nil {
		t.Fatal(err)
	}
	queue.completeErr = errors.New("database unavailable")
	if _, err := session.handleEvent(context.Background(), ackEvent(t, "web", agentv1.CommandResult_COMMAND_RESULT_APPLIED)); err == nil {
		t.Fatal("ACK with failed durable completion unexpectedly succeeded")
	}
	if got := stageCounts(metrics.roundtripSnapshot())["total"]; got != 0 {
		t.Fatalf("failed Complete emitted %d total samples", got)
	}
	session.gw.commandMetricsMu.Lock()
	remaining := len(session.gw.commandTimings)
	session.gw.commandMetricsMu.Unlock()
	if remaining != 1 {
		t.Fatalf("failed Complete discarded process timing: entries=%d", remaining)
	}

	queue.completeErr = nil
	if _, err := session.handleEvent(context.Background(), ackEvent(t, "web", agentv1.CommandResult_COMMAND_RESULT_APPLIED)); err != nil {
		t.Fatal(err)
	}
	counts := stageCounts(metrics.roundtripSnapshot())
	if counts["total"] != 1 || counts["execution"] != 1 || counts["ack_processing"] != 2 {
		t.Fatalf("retry stage counts = %v, want total/execution=1 and ack_processing=2", counts)
	}
}

func TestCommandExecutionRequiresTrustworthyDeliveryTimestamp(t *testing.T) {
	for _, tc := range []struct {
		name          string
		attempts      int
		updatedAt     time.Time
		wantExecution int
	}{
		{name: "missing delivery", wantExecution: 0},
		{name: "durable delivered fallback", attempts: 1, updatedAt: time.Now().Add(-50 * time.Millisecond), wantExecution: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, queue, metrics, command := newCommandRoundtripFixture(t)
			command.Attempts = tc.attempts
			command.UpdatedAt = tc.updatedAt
			queue.rows[command.ID] = &command
			if _, err := session.handleEvent(context.Background(), ackEvent(t, "web", agentv1.CommandResult_COMMAND_RESULT_APPLIED)); err != nil {
				t.Fatal(err)
			}
			counts := stageCounts(metrics.roundtripSnapshot())
			if counts["execution"] != tc.wantExecution || counts["total"] != 1 {
				t.Fatalf("stage counts = %v, want execution=%d total=1", counts, tc.wantExecution)
			}
		})
	}
}

func TestCommandFirstSendFailureAndRedeliveryDoNotRepeatDispatchWait(t *testing.T) {
	session, _, metrics, _ := newCommandRoundtripFixture(t)
	stream := &commandMetricsStream{sendErr: errors.New("stream closed")}
	if err := session.dispatchDue(context.Background(), stream); err == nil {
		t.Fatal("failed Send unexpectedly succeeded")
	}
	stream.sendErr = nil
	if err := session.dispatchDue(context.Background(), stream); err != nil {
		t.Fatal(err)
	}
	observations := metrics.roundtripSnapshot()
	counts := stageCounts(observations)
	if counts["dispatch_wait"] != 1 || counts["delivery"] != 2 {
		t.Fatalf("first-send/redelivery counts = %v, want dispatch_wait=1 delivery=2", counts)
	}
	if observations[0].stage != "dispatch_wait" || observations[0].result != "error" || observations[1].stage != "delivery" || observations[1].result != "error" {
		t.Fatalf("failed first attempt observations = %+v", observations[:2])
	}
	if observations[2].stage != "delivery" || observations[2].result != "success" {
		t.Fatalf("redelivery observation = %+v, want successful delivery only", observations[2])
	}
}

func TestCommandTimingConcurrentTerminalCallsRecordOneAppliedTotal(t *testing.T) {
	_, _, metrics, command := newCommandRoundtripFixture(t)
	gateway := &Gateway{metrics: metrics}
	gateway.commandSendStarted(command.ClusterID, command.ID)
	gateway.commandSendFinished(context.Background(), command.ClusterID, &command, true, time.Now(), time.Now(), nil)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gateway.commandTerminal(context.Background(), command.ClusterID, command.ID, &command,
				types.CommandStatusAcked, i == 0, time.Now(), time.Now())
		}()
	}
	wg.Wait()
	counts := stageCounts(metrics.roundtripSnapshot())
	if counts["total"] != 1 || counts["execution"] != 1 {
		t.Fatalf("concurrent applied/duplicate totals = %v, want exactly one total/execution", counts)
	}
}

func TestCommandOperationAllowlistAndNegativeDurationClamp(t *testing.T) {
	for commandType, want := range map[string]string{
		agentv1.EventTypeString(agentv1.EventType_EVENT_TYPE_REGISTER_ARGOCD_APP): "register_argocd_app",
		"EVENT_TYPE_REGISTER_ARGOCD_APPSET":                                       "register_argocd_appset",
		"EVENT_TYPE_REGISTER_ARGOCD_APP_MANIFEST":                                 "register_argocd_app_manifest",
		agentv1.EventTypeString(agentv1.EventType_EVENT_TYPE_INVOKE_ACTION):       "invoke_action",
		agentv1.EventTypeString(agentv1.EventType_EVENT_TYPE_RESYNC_REQUEST):      "resync",
		"raw-private-command": "other",
	} {
		if got := commandOperation(commandType); got != want {
			t.Errorf("commandOperation(%q) = %q, want %q", commandType, got, want)
		}
	}
	now := time.Now()
	if got := nonNegativeDurationBetween(now, now.Add(-time.Second)); got != 0 {
		t.Fatalf("negative duration clamp = %s, want 0", got)
	}
}

func TestCommandNonTerminalOrUnknownACKDoesNotCompleteOrEmitTotal(t *testing.T) {
	for _, result := range []agentv1.CommandResult{
		agentv1.CommandResult_COMMAND_RESULT_ACCEPTED,
		agentv1.CommandResult_COMMAND_RESULT_UNSPECIFIED,
		agentv1.CommandResult(99),
	} {
		t.Run(result.String(), func(t *testing.T) {
			session, queue, metrics, _ := newCommandRoundtripFixture(t)
			if _, err := session.handleEvent(context.Background(), ackEvent(t, "web", result)); err != nil {
				t.Fatal(err)
			}
			if len(queue.completed) != 0 {
				t.Fatalf("nonterminal/unknown ACK completed commands: %v", queue.completed)
			}
			if got := stageCounts(metrics.roundtripSnapshot())["total"]; got != 0 {
				t.Fatalf("nonterminal/unknown ACK emitted %d terminal totals", got)
			}
		})
	}
}

func TestResyncResponseRetiresCommandTiming(t *testing.T) {
	session, queue, _, command := newCommandRoundtripFixture(t)
	session.gw.commandSendStarted(command.ClusterID, command.ID)
	queue.completedByType = []string{command.ID}
	payload, err := anypb.New(&agentv1.ResyncResponse{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = session.handleEvent(context.Background(), &agentv1.Event{
		Type:    agentv1.EventTypeString(agentv1.EventType_EVENT_TYPE_RESYNC_RESPONSE),
		Payload: payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	session.gw.commandMetricsMu.Lock()
	remaining := len(session.gw.commandTimings)
	session.gw.commandMetricsMu.Unlock()
	if remaining != 0 {
		t.Fatalf("resync response left %d terminal command timing entries", remaining)
	}
}
