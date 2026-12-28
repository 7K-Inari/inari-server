package agentgateway

import (
	"context"
	"log/slog"
	"time"
)

// pollSessionMetrics publishes one authoritative DB snapshot. Scrapes never
// call this method; the lifecycle loop is the only caller in production.
func (g *Gateway) pollSessionMetrics(ctx context.Context) {
	count, err := g.sessionStore.CountLive(ctx)
	if err != nil {
		g.globalSessions(context.WithoutCancel(ctx), 0, false)
		slog.Warn("agentgateway: poll global agent session snapshot", "error", err)
		return
	}
	g.globalSessions(context.WithoutCancel(ctx), count, true)
}

// sessionMetricsLoop owns one serial, low-frequency query per server pod.
// Each query has an independent bounded context; failed polls invalidate the
// global series until a later successful poll republishes fresh DB state.
func (g *Gateway) sessionMetricsLoop(ctx context.Context) {
	ticker := time.NewTicker(g.cfg.SessionMetricsInterval)
	defer ticker.Stop()
	for {
		pollCtx, cancel := context.WithTimeout(ctx, g.cfg.SessionMetricsTimeout)
		g.pollSessionMetrics(pollCtx)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func nonNegativeDurationSince(start time.Time) time.Duration {
	if start.IsZero() {
		return 0
	}
	duration := time.Since(start)
	if duration < 0 {
		return 0
	}
	return duration
}

// fencingStart selects the actual lease event that made a local handle stale.
// A replacement uses its DB created_at; an expired/deleted row uses the stale
// handle's lease expiry. No timestamp is invented for an unknown row.
func fencingStart(local *sessionHandle, current *agentSession) time.Time {
	if local == nil {
		return time.Time{}
	}
	if current != nil && current.SessionID != local.id && !current.CreatedAt.IsZero() {
		return current.CreatedAt
	}
	return local.leaseExpiry()
}
