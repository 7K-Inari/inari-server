package agentgateway

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

var ErrAmbiguousCommandID = errors.New("agentgateway: ambiguous agent command ID")

var ackCommandPrefixes = []string{
	"register-argocd-app:",
	"register-argocd-appset:",
	"register-argocd-app-manifest:",
}

// Queue is the durable per-agent command queue backing at-least-once
// delivery. Command IDs are idempotency keys; terminal state requires an
// explicit ack/nack or a dedicated response event.
type Queue struct {
	db         *db.DB
	retryAfter time.Duration
	now        func() time.Time
}

func NewQueue(d *db.DB, retryAfter time.Duration) *Queue {
	if retryAfter <= 0 {
		retryAfter = 30 * time.Second
	}
	return &Queue{db: d, retryAfter: retryAfter, now: time.Now}
}

// Enqueue inserts a command. Payload is protojson of the google.protobuf.Any
// wrapping the concrete command message.
func (q *Queue) Enqueue(ctx context.Context, cmd *types.AgentCommand) error {
	const sql = `INSERT INTO agent_commands (id, cluster_id, type, payload)
	             VALUES ($1,$2,$3,$4)
	             ON CONFLICT (id) DO NOTHING
	             RETURNING created_at, updated_at`
	err := q.db.Pool.QueryRow(ctx, sql, cmd.ID, cmd.ClusterID, cmd.Type, cmd.Payload).
		Scan(&cmd.CreatedAt, &cmd.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // idempotent re-enqueue
	}
	return err
}

// Due returns commands to (re)deliver: never sent, or delivered but unacked
// past the retry window.
func (q *Queue) Due(ctx context.Context, clusterID string, limit int) ([]types.AgentCommand, error) {
	if limit <= 0 {
		limit = 50
	}
	const sql = `SELECT id, cluster_id, type, payload, status, attempts, result_message, created_at, updated_at
	             FROM agent_commands
	             WHERE cluster_id = $1 AND (
	               status = 'pending' OR
	               (status = 'delivered' AND updated_at < $2)
	             )
	             ORDER BY created_at LIMIT $3`
	rows, err := q.db.Pool.Query(ctx, sql, clusterID, q.now().Add(-q.retryAfter), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.AgentCommand
	for rows.Next() {
		var c types.AgentCommand
		if err := rows.Scan(&c.ID, &c.ClusterID, &c.Type, &c.Payload, &c.Status,
			&c.Attempts, &c.ResultMessage, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// MarkDeliveredBatch records all successful sends from one dispatch pass in a
// single statement. The status guard prevents a racing terminal ACK from
// being reverted to delivered.
func (q *Queue) MarkDeliveredBatch(ctx context.Context, clusterID string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	const sql = `UPDATE agent_commands
	             SET status = 'delivered', attempts = attempts + 1, updated_at = now()
	             WHERE cluster_id = $1 AND id = ANY($2) AND status IN ('pending', 'delivered')`
	_, err := q.db.Pool.Exec(ctx, sql, clusterID, ids)
	return err
}

// MarkDelivered is retained for callers outside the session hot path.
func (q *Queue) MarkDelivered(ctx context.Context, clusterID, id string) error {
	return q.MarkDeliveredBatch(ctx, clusterID, []string{id})
}

// CompletePendingByType retires every pending/delivered command of one type
// for a cluster and returns the transitioned IDs for process-local cleanup.
func (q *Queue) CompletePendingByType(ctx context.Context, clusterID, cmdType, message string) ([]string, error) {
	const sql = `UPDATE agent_commands SET status = 'acked', result_message = $3, updated_at = now()
	             WHERE cluster_id = $1 AND type = $2 AND status IN ('pending', 'delivered')
	             RETURNING id`
	rows, err := q.db.Pool.Query(ctx, sql, clusterID, cmdType, message)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func scanCommand(row pgx.Row) (*types.AgentCommand, error) {
	var c types.AgentCommand
	if err := row.Scan(&c.ID, &c.ClusterID, &c.Type, &c.Payload, &c.Status,
		&c.Attempts, &c.ResultMessage, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	return &c, nil
}

const commandColumns = `id, cluster_id, type, payload, status, attempts, result_message, created_at, updated_at`

// Get returns one command by its globally unique journal ID.
func (q *Queue) Get(ctx context.Context, id string) (*types.AgentCommand, error) {
	return scanCommand(q.db.Pool.QueryRow(ctx, `SELECT `+commandColumns+` FROM agent_commands WHERE id = $1`, id))
}

// GetForCluster returns a command only when it belongs to the authenticated
// stream's cluster.
func (q *Queue) GetForCluster(ctx context.Context, clusterID, id string) (*types.AgentCommand, error) {
	return scanCommand(q.db.Pool.QueryRow(ctx, `SELECT `+commandColumns+`
		FROM agent_commands WHERE cluster_id = $1 AND id = $2`, clusterID, id))
}

// ResolveForAck resolves the agent's bare payload command ID and every known
// namespaced journal form in one cluster-scoped query. Multiple matches are
// rejected instead of depending on lookup order.
func (q *Queue) ResolveForAck(ctx context.Context, clusterID, bareID string) (*types.AgentCommand, error) {
	ids := make([]string, 0, 1+len(ackCommandPrefixes))
	ids = append(ids, bareID)
	for _, prefix := range ackCommandPrefixes {
		ids = append(ids, prefix+bareID)
	}
	rows, err := q.db.Pool.Query(ctx, `SELECT `+commandColumns+`
		FROM agent_commands WHERE cluster_id = $1 AND id = ANY($2) ORDER BY id`, clusterID, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var matches []*types.AgentCommand
	for rows.Next() {
		cmd, err := scanCommand(rows)
		if err != nil {
			return nil, err
		}
		matches = append(matches, cmd)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	switch len(matches) {
	case 0:
		return nil, pgx.ErrNoRows
	case 1:
		return matches[0], nil
	default:
		return nil, fmt.Errorf("%w: %q matches %d journal rows", ErrAmbiguousCommandID, bareID, len(matches))
	}
}

// Complete records one pending/delivered -> terminal transition for a command
// owned by clusterID. applied=false means a duplicate/unknown/cross-cluster ACK
// or a transition already completed by another server pod.
func (q *Queue) Complete(ctx context.Context, clusterID, id string, status types.CommandStatus, message string) (applied bool, err error) {
	if status != types.CommandStatusAcked && status != types.CommandStatusNacked {
		return false, fmt.Errorf("agentgateway: invalid terminal status %q", status)
	}
	const sql = `UPDATE agent_commands SET status = $3, result_message = $4, updated_at = now()
	             WHERE cluster_id = $1 AND id = $2 AND status IN ('pending', 'delivered')`
	result, err := q.db.Pool.Exec(ctx, sql, clusterID, id, status, message)
	if err != nil {
		return false, err
	}
	return result.RowsAffected() == 1, nil
}
