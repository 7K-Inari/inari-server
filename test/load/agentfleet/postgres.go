package agentfleet

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
)

// QueryFamily maps normalized SQL to stable low-cardinality hot-path families;
// raw SQL and parameter values never enter committed evidence.
func QueryFamily(query string) string {
	normalized := strings.ToLower(strings.Join(strings.Fields(query), " "))
	switch {
	case strings.HasPrefix(normalized, "select") && strings.Contains(normalized, "from agent_commands") &&
		strings.Contains(normalized, "cluster_id") && strings.Contains(normalized, "status") && strings.Contains(normalized, "order by created_at"):
		return "command_poll"
	case strings.Contains(normalized, "from agent_commands"):
		return "command_ack_wait"
	case strings.Contains(normalized, "insert into capabilities") || strings.Contains(normalized, "update capabilities"):
		return "capability_upsert"
	case strings.Contains(normalized, "delete from capabilities") || strings.Contains(normalized, "deleted_at"):
		return "capability_finalize"
	case strings.Contains(normalized, "cluster_addons"):
		return "status_addon"
	case strings.Contains(normalized, "resource_instances") && strings.Contains(normalized, "observed_revision"):
		return "status_app"
	case strings.Contains(normalized, "resource_instances") && strings.HasPrefix(normalized, "update"):
		return "status_generic"
	case strings.Contains(normalized, "resource_instances") && strings.HasPrefix(normalized, "insert"):
		return "fixture_setup"
	case strings.Contains(normalized, "update clusters") && strings.Contains(normalized, "last_seen_at"):
		return "heartbeat"
	case strings.Contains(normalized, "outbox"):
		return "outbox_relay"
	default:
		return "other"
	}
}

// StatementStats contains aggregates only; SQL text is discarded after family
// classification and is never included in sanitized evidence.
type StatementStats struct {
	Calls         int64   `json:"calls"`
	TotalExecMS   float64 `json:"totalExecMs"`
	Rows          int64   `json:"rows"`
	BlocksRead    int64   `json:"blocksRead"`
	BlocksWritten int64   `json:"blocksWritten"`
}

type PostgresSnapshot struct {
	At                time.Time                 `json:"at"`
	WALLSN            string                    `json:"walLsn"`
	Statements        map[string]StatementStats `json:"statements"`
	MaxConnections    int                       `json:"maxConnections"`
	ActiveConnections int                       `json:"activeConnections"`
	LockWaits         int                       `json:"lockWaits"`
}

type PostgresDelta struct {
	Seconds      float64                   `json:"seconds"`
	WALBytes     float64                   `json:"walBytes"`
	Statements   map[string]StatementStats `json:"statements"`
	PoolPressure float64                   `json:"poolPressure"`
	LockWaits    int                       `json:"lockWaits"`
}

func CollectPostgresSnapshot(ctx context.Context, database *db.DB) (PostgresSnapshot, error) {
	snapshot := PostgresSnapshot{At: time.Now().UTC(), Statements: map[string]StatementStats{}}
	if err := database.Pool.QueryRow(ctx, `SELECT pg_current_wal_lsn()`).Scan(&snapshot.WALLSN); err != nil {
		return PostgresSnapshot{}, err
	}
	if err := database.Pool.QueryRow(ctx, `SELECT current_setting('max_connections')::int,
		(SELECT count(*) FROM pg_stat_activity WHERE backend_type = 'client backend'),
		(SELECT count(*) FROM pg_stat_activity WHERE backend_type = 'client backend' AND wait_event_type = 'Lock')`).Scan(&snapshot.MaxConnections, &snapshot.ActiveConnections, &snapshot.LockWaits); err != nil {
		return PostgresSnapshot{}, err
	}
	rows, err := database.Pool.Query(ctx, `SELECT query, calls, total_exec_time, rows, shared_blks_read, shared_blks_written FROM pg_stat_statements`)
	if err != nil {
		return PostgresSnapshot{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var query string
		var stats StatementStats
		if err := rows.Scan(&query, &stats.Calls, &stats.TotalExecMS, &stats.Rows, &stats.BlocksRead, &stats.BlocksWritten); err != nil {
			return PostgresSnapshot{}, err
		}
		family := QueryFamily(query)
		current := snapshot.Statements[family]
		current.Calls += stats.Calls
		current.TotalExecMS += stats.TotalExecMS
		current.Rows += stats.Rows
		current.BlocksRead += stats.BlocksRead
		current.BlocksWritten += stats.BlocksWritten
		snapshot.Statements[family] = current
	}
	return snapshot, rows.Err()
}

func DiffPostgres(ctx context.Context, database *db.DB, before, after PostgresSnapshot) (PostgresDelta, error) {
	delta := PostgresDelta{Seconds: after.At.Sub(before.At).Seconds(), Statements: map[string]StatementStats{}}
	if delta.Seconds <= 0 {
		return PostgresDelta{}, fmt.Errorf("agentfleet: invalid PostgreSQL snapshot order")
	}
	if err := database.Pool.QueryRow(ctx, `SELECT pg_wal_lsn_diff($1, $2)`, after.WALLSN, before.WALLSN).Scan(&delta.WALBytes); err != nil {
		return PostgresDelta{}, err
	}
	if after.MaxConnections > 0 {
		delta.PoolPressure = float64(after.ActiveConnections) / float64(after.MaxConnections)
	}
	delta.LockWaits = after.LockWaits
	for family, end := range after.Statements {
		start := before.Statements[family]
		delta.Statements[family] = StatementStats{
			Calls: end.Calls - start.Calls, TotalExecMS: end.TotalExecMS - start.TotalExecMS,
			Rows: end.Rows - start.Rows, BlocksRead: end.BlocksRead - start.BlocksRead,
			BlocksWritten: end.BlocksWritten - start.BlocksWritten,
		}
	}
	return delta, nil
}
