package agentgateway

import (
	"context"
	"time"

	agentv1 "github.com/7K-Inari/inari-api/gen/go/inari/agent/v1"
	"github.com/7K-Inari/inari-server/internal/addons"
	"github.com/7K-Inari/inari-server/internal/types"
)

type commandTimingKey struct {
	clusterID string
	commandID string
}

type commandTiming struct {
	lastSuccessfulSend time.Time
}

// commandOperation maps only declared command contracts to their finite
// telemetry operation. Journal IDs and payloads never become attributes.
func commandOperation(commandType string) string {
	switch commandType {
	case agentv1.EventTypeString(agentv1.EventType_EVENT_TYPE_REGISTER_ARGOCD_APP):
		return "register_argocd_app"
	case addons.RegisterAppSetEventType:
		return "register_argocd_appset"
	case addons.RegisterAppManifestEventType:
		return "register_argocd_app_manifest"
	case agentv1.EventTypeString(agentv1.EventType_EVENT_TYPE_INVOKE_ACTION):
		return "invoke_action"
	case agentv1.EventTypeString(agentv1.EventType_EVENT_TYPE_RESYNC_REQUEST):
		return "resync"
	default:
		return "other"
	}
}

func nonNegativeDurationBetween(start, end time.Time) time.Duration {
	if start.IsZero() || end.IsZero() || end.Before(start) {
		return 0
	}
	return end.Sub(start)
}

// commandSendStarted returns true only for the first in-process Send attempt.
// The entry survives reconnects so a later terminal ACK can use the last send.
func (g *Gateway) commandSendStarted(clusterID, commandID string) bool {
	key := commandTimingKey{clusterID: clusterID, commandID: commandID}
	g.commandMetricsMu.Lock()
	defer g.commandMetricsMu.Unlock()
	if g.commandTimings == nil {
		g.commandTimings = map[commandTimingKey]*commandTiming{}
	}
	if _, exists := g.commandTimings[key]; exists {
		return false
	}
	g.commandTimings[key] = &commandTiming{}
	return true
}

func (g *Gateway) commandSendFinished(ctx context.Context, clusterID string, command *types.AgentCommand, first bool, started, ended time.Time, sendErr error) {
	operation := commandOperation(command.Type)
	result := "success"
	if sendErr != nil {
		result = "error"
	} else {
		key := commandTimingKey{clusterID: clusterID, commandID: command.ID}
		g.commandMetricsMu.Lock()
		if timing := g.commandTimings[key]; timing != nil {
			timing.lastSuccessfulSend = ended
		}
		g.commandMetricsMu.Unlock()
	}
	if first && !command.CreatedAt.IsZero() {
		g.commandRoundtrip(ctx, operation, result, "dispatch_wait", nonNegativeDurationBetween(command.CreatedAt, started))
	}
	g.commandRoundtrip(ctx, operation, result, "delivery", nonNegativeDurationBetween(started, ended))
}

func (g *Gateway) commandACKProcessingError(ctx context.Context, resolved *types.AgentCommand, started, ended time.Time) {
	operation := "other"
	if resolved != nil {
		operation = commandOperation(resolved.Type)
	}
	g.commandRoundtrip(ctx, operation, "error", "ack_processing", nonNegativeDurationBetween(started, ended))
}

func (g *Gateway) commandTimingDone(clusterID, commandID string) {
	g.commandMetricsMu.Lock()
	delete(g.commandTimings, commandTimingKey{clusterID: clusterID, commandID: commandID})
	g.commandMetricsMu.Unlock()
}

// commandTerminal observes one guarded DB terminal transition. Only an applied
// transition retires local timing; a duplicate cannot consume the send evidence
// needed by the single applied racer and never emits execution or total samples.
func (g *Gateway) commandTerminal(ctx context.Context, clusterID, commandID string, resolved *types.AgentCommand, status types.CommandStatus, applied bool, ackStarted, completed time.Time) {
	operation := "other"
	if resolved != nil {
		operation = commandOperation(resolved.Type)
	}
	result := "error"
	if applied && status == types.CommandStatusAcked {
		result = "success"
	}
	g.commandRoundtrip(ctx, operation, result, "ack_processing", nonNegativeDurationBetween(ackStarted, completed))

	var executionStarted time.Time
	key := commandTimingKey{clusterID: clusterID, commandID: commandID}
	g.commandMetricsMu.Lock()
	if timing := g.commandTimings[key]; timing != nil {
		executionStarted = timing.lastSuccessfulSend
	}
	if applied {
		delete(g.commandTimings, key)
	}
	g.commandMetricsMu.Unlock()
	if !applied || resolved == nil {
		return
	}
	if executionStarted.IsZero() && resolved.Attempts > 0 {
		executionStarted = resolved.UpdatedAt
	}
	if !executionStarted.IsZero() {
		g.commandRoundtrip(ctx, operation, result, "execution", nonNegativeDurationBetween(executionStarted, ackStarted))
	}
	if !resolved.CreatedAt.IsZero() {
		g.commandRoundtrip(ctx, operation, result, "total", nonNegativeDurationBetween(resolved.CreatedAt, completed))
	}
}
