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
	"github.com/7K-Inari/inari-server/internal/types"
)

type sessionNotification struct {
	ClusterID     string `json:"clusterId"`
	SessionID     string `json:"sessionId"`
	OwnerInstance string `json:"ownerInstance"`
}

type commandNotification struct {
	ClusterID string              `json:"clusterId"`
	CommandID string              `json:"commandId"`
	Status    types.CommandStatus `json:"status"`
}

type commandWaiterKey struct {
	clusterID string
	commandID string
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
		slog.Warn("agentgateway: command/session listener reconnecting", "error", err)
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
	for _, channel := range []string{db.AgentSessionsChannel, db.AgentCommandsChannel} {
		if _, err := conn.Exec(ctx, "LISTEN "+pgx.Identifier{channel}.Sanitize()); err != nil {
			return err
		}
	}
	readyOnce.Do(func() { close(ready) })
	g.listenerEvent(ctx, "connected")
	for {
		notification, err := conn.Conn().WaitForNotification(ctx)
		if err != nil {
			return err
		}
		switch notification.Channel {
		case db.AgentSessionsChannel:
			g.handleSessionNotification(ctx, notification.Payload)
		case db.AgentCommandsChannel:
			g.handleCommandNotification(notification.Payload)
		}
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
		g.evictSessionFrom(local, "fenced", fencingStart(local, current))
	}
}

func (g *Gateway) handleCommandNotification(payload string) {
	var n commandNotification
	if err := json.Unmarshal([]byte(payload), &n); err != nil || n.ClusterID == "" || n.CommandID == "" {
		g.listenerEvent(context.Background(), "invalid")
		return
	}
	g.commandEvent(context.Background(), "wakeup", string(n.Status))
	switch n.Status {
	case types.CommandStatusPending:
		if local := g.localSession(n.ClusterID); local != nil {
			select {
			case local.dispatch <- struct{}{}:
			default:
			}
		}
	case types.CommandStatusAcked, types.CommandStatusNacked:
		g.signalAckWaiters(n.ClusterID, n.CommandID)
	}
}

func (g *Gateway) registerAckWaiter(clusterID, commandID string) (<-chan struct{}, func()) {
	wake := make(chan struct{}, 1)
	key := commandWaiterKey{clusterID: clusterID, commandID: commandID}
	g.ackMu.Lock()
	if g.ackWaiters == nil {
		g.ackWaiters = map[commandWaiterKey]map[chan struct{}]struct{}{}
	}
	listeners := g.ackWaiters[key]
	if listeners == nil {
		listeners = map[chan struct{}]struct{}{}
		g.ackWaiters[key] = listeners
	}
	listeners[wake] = struct{}{}
	g.ackMu.Unlock()
	return wake, func() {
		g.ackMu.Lock()
		delete(listeners, wake)
		if len(listeners) == 0 {
			delete(g.ackWaiters, key)
		}
		g.ackMu.Unlock()
	}
}

func (g *Gateway) signalAckWaiters(clusterID, commandID string) {
	key := commandWaiterKey{clusterID: clusterID, commandID: commandID}
	g.ackMu.Lock()
	defer g.ackMu.Unlock()
	for wake := range g.ackWaiters[key] {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

func (g *Gateway) signalPresence(clusterID string) {
	g.ackMu.Lock()
	defer g.ackMu.Unlock()
	for key, listeners := range g.ackWaiters {
		if key.clusterID != clusterID {
			continue
		}
		for wake := range listeners {
			select {
			case wake <- struct{}{}:
			default:
			}
		}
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

func (g *Gateway) nextCommandPollDelay() time.Duration {
	base := g.cfg.CommandPollInterval
	if base < g.cfg.CommandRetryAfter {
		base = g.cfg.CommandRetryAfter
	}
	delay := base
	if g.cfg.CommandPollJitter > 0 {
		delay += time.Duration(rand.Float64() * float64(g.cfg.CommandPollJitter))
	}
	return delay
}
