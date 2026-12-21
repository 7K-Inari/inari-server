package agentgateway

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/db"
)

type sessionNotification struct {
	ClusterID     string `json:"clusterId"`
	SessionID     string `json:"sessionId"`
	OwnerInstance string `json:"ownerInstance"`
}

// commandNotifyLoop owns the single agentgateway LISTEN connection for this
// pod. Notifications only trigger authoritative database reconciliation.
func (g *Gateway) commandNotifyLoop(ctx context.Context, ready chan<- struct{}) {
	var readyOnce sync.Once
	delay := 100 * time.Millisecond
	for ctx.Err() == nil {
		err := g.listenForSessions(ctx, &readyOnce, ready)
		if ctx.Err() != nil {
			return
		}
		g.listenerEvent(ctx, "error")
		slog.Warn("agentgateway: session listener reconnecting", "error", err)
		wait := jitterReconnect(delay, g.cfg.ListenerReconnectMax)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		delay = minDuration(delay*2, g.cfg.ListenerReconnectMax)
	}
}

func jitterReconnect(d, maximum time.Duration) time.Duration {
	if maximum <= 0 {
		maximum = 5 * time.Second
	}
	if d <= 0 {
		d = 100 * time.Millisecond
	}
	wait := time.Duration(float64(d) * (0.5 + rand.Float64()*0.5))
	if wait > maximum {
		return maximum
	}
	return wait
}

func minDuration(a, b time.Duration) time.Duration {
	if b <= 0 {
		return a
	}
	return min(a, b)
}

func (g *Gateway) listenForSessions(ctx context.Context, readyOnce *sync.Once, ready chan<- struct{}) error {
	conn, err := g.db.Pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "LISTEN "+pgx.Identifier{db.AgentSessionsChannel}.Sanitize()); err != nil {
		return err
	}
	readyOnce.Do(func() { close(ready) })
	g.listenerEvent(ctx, "connected")
	for {
		notification, err := conn.Conn().WaitForNotification(ctx)
		if err != nil {
			return err
		}
		g.handleSessionNotification(ctx, notification.Payload)
	}
}

func (g *Gateway) handleSessionNotification(ctx context.Context, payload string) {
	var n sessionNotification
	if err := json.Unmarshal([]byte(payload), &n); err != nil || n.ClusterID == "" || n.SessionID == "" {
		g.listenerEvent(ctx, "invalid")
		slog.Warn("agentgateway: ignoring malformed session notification", "error", err)
		return
	}
	local := g.localSession(n.ClusterID)
	if local == nil || local.id == n.SessionID {
		return
	}
	current, err := g.sessionStore.Current(ctx, n.ClusterID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		slog.Warn("agentgateway: reconcile session notification", "cluster", n.ClusterID, "error", err)
		return
	}
	if current == nil || current.SessionID != local.id {
		g.evictSession(local, "fenced")
	}
}

func (g *Gateway) renewalLoop(ctx context.Context) {
	for {
		delay := g.cfg.SessionRenewInterval
		if g.cfg.SessionRenewJitter > 0 {
			delay += time.Duration(rand.Float64() * float64(g.cfg.SessionRenewJitter))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
			g.renewSessions(ctx)
		}
	}
}
