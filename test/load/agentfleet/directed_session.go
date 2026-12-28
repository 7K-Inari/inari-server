package agentfleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
)

type DirectedSessionObservation struct {
	ClusterID     string    `json:"clusterId"`
	SessionID     string    `json:"sessionId"`
	OwnerInstance string    `json:"ownerInstance"`
	ExpiresAt     time.Time `json:"expiresAt"`
	Live          bool      `json:"live"`
	ObservedAt    time.Time `json:"observedAt"`
}

func (o DirectedSessionObservation) GenerationSHA256() string {
	digest := sha256.Sum256([]byte(o.SessionID))
	return hex.EncodeToString(digest[:])
}

func countLiveAgentSessions(ctx context.Context, database *db.DB) (int64, error) {
	if database == nil {
		return 0, errors.New("agentfleet: session database is required")
	}
	var count int64
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM agent_sessions WHERE expires_at > now()`).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func observeDirectedSession(ctx context.Context, database *db.DB, clusterID string) (DirectedSessionObservation, error) {
	if database == nil || clusterID == "" {
		return DirectedSessionObservation{}, errors.New("agentfleet: session database and cluster are required")
	}
	rows, err := database.Pool.Query(ctx, `SELECT session_id, owner_instance, expires_at, expires_at > now() FROM agent_sessions WHERE cluster_id = $1`, clusterID)
	if err != nil {
		return DirectedSessionObservation{}, err
	}
	defer rows.Close()
	var observations []DirectedSessionObservation
	for rows.Next() {
		observation := DirectedSessionObservation{ClusterID: clusterID, ObservedAt: time.Now().UTC()}
		if err := rows.Scan(&observation.SessionID, &observation.OwnerInstance, &observation.ExpiresAt, &observation.Live); err != nil {
			return DirectedSessionObservation{}, err
		}
		observations = append(observations, observation)
	}
	if err := rows.Err(); err != nil {
		return DirectedSessionObservation{}, err
	}
	if len(observations) != 1 {
		return DirectedSessionObservation{}, fmt.Errorf("agentfleet: expected one current session for %s, got %d", clusterID, len(observations))
	}
	observation := observations[0]
	if !observation.Live {
		return DirectedSessionObservation{}, errors.New("agentfleet: current session is expired")
	}
	return observation, nil
}

func waitDirectedOwner(ctx context.Context, database *db.DB, clusterID, expectedOwner string, timeout time.Duration) (DirectedSessionObservation, error) {
	if expectedOwner == "" {
		return DirectedSessionObservation{}, errors.New("agentfleet: expected owner identity is required")
	}
	deadline := time.Now().Add(timeout)
	for {
		observation, err := observeDirectedSession(ctx, database, clusterID)
		if err == nil && observation.OwnerInstance == expectedOwner {
			return observation, nil
		}
		if time.Now().After(deadline) {
			if err != nil {
				return DirectedSessionObservation{}, fmt.Errorf("agentfleet: owner observation failed: %w", err)
			}
			return DirectedSessionObservation{}, fmt.Errorf("agentfleet: session owner is not the selected pod")
		}
		select {
		case <-ctx.Done():
			return DirectedSessionObservation{}, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func readDirectedSummary(ctx context.Context, controlAddress, tokenPath string) (summary AgentSummary, retErr error) {
	if controlAddress != "127.0.0.1:18401" && controlAddress != "127.0.0.1:18402" {
		return AgentSummary{}, errors.New("agentfleet: non-allowlisted summary listener")
	}
	rawToken, err := os.ReadFile(tokenPath)
	if err != nil {
		return AgentSummary{}, err
	}
	token := strings.TrimSpace(string(rawToken))
	if token == "" {
		return AgentSummary{}, errors.New("agentfleet: summary control token is empty")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+controlAddress+"/summary", nil)
	if err != nil {
		return AgentSummary{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	listener, err := net.Listen("tcp", controlAddress)
	if err == nil {
		_ = listener.Close()
		return AgentSummary{}, errors.New("agentfleet: summary endpoint is not a real agent listener")
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return AgentSummary{}, err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			retErr = errors.Join(retErr, closeErr)
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return AgentSummary{}, fmt.Errorf("agentfleet: summary returned HTTP %d", resp.StatusCode)
	}
	var body struct {
		Agents []AgentSummary `json:"agents"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return AgentSummary{}, err
	}
	if len(body.Agents) != 1 {
		return AgentSummary{}, fmt.Errorf("agentfleet: summary contains %d agents, want 1", len(body.Agents))
	}
	return body.Agents[0], nil
}

func waitDirectedSummary(ctx context.Context, controlAddress, tokenPath string, timeout time.Duration) (AgentSummary, error) {
	deadline := time.Now().Add(timeout)
	for {
		summary, err := readDirectedSummary(ctx, controlAddress, tokenPath)
		if err == nil && summary.Connections > 0 {
			return summary, nil
		}
		if time.Now().After(deadline) {
			return AgentSummary{}, errors.New("agentfleet: real agent summary did not become ready")
		}
		select {
		case <-ctx.Done():
			return AgentSummary{}, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func directedMessageCount(summary AgentSummary) int {
	total := 0
	for _, count := range summary.Messages {
		total += int(count)
	}
	return total
}
