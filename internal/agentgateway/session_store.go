package agentgateway

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/db"
)

type agentSession struct {
	ClusterID     string
	SessionID     string
	OwnerInstance string
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

type sessionStore interface {
	Acquire(ctx context.Context, clusterID, ownerInstance string, ttl time.Duration) (*agentSession, error)
	Current(ctx context.Context, clusterID string) (*agentSession, error)
	CurrentBatch(ctx context.Context, clusterIDs []string) (map[string]agentSession, error)
	CountLive(ctx context.Context) (int64, error)
	HasLive(ctx context.Context, clusterID string) (bool, error)
	RenewOwned(ctx context.Context, ownerInstance string, sessionIDs []string, ttl time.Duration) ([]agentSession, error)
	Release(ctx context.Context, clusterID, sessionID, ownerInstance string) error
	ReleaseOwnedBatch(ctx context.Context, ownerInstance string, sessionIDs []string) error
}

type sessionLookup struct {
	current *agentSession
}

type postgresSessionStore struct {
	db *db.DB
	// lastLookups carries the authoritative Current result to the existing
	// eviction seam without another notification-path SQL query.
	lookupMu    sync.RWMutex
	lastLookups map[string]sessionLookup
}

func newPostgresSessionStore(d *db.DB) *postgresSessionStore {
	return &postgresSessionStore{db: d}
}

func scanAgentSession(row pgx.Row) (*agentSession, error) {
	var s agentSession
	if err := row.Scan(&s.ClusterID, &s.SessionID, &s.OwnerInstance, &s.CreatedAt, &s.ExpiresAt); err != nil {
		return nil, err
	}
	return &s, nil
}

func (s *postgresSessionStore) Acquire(ctx context.Context, clusterID, ownerInstance string, ttl time.Duration) (*agentSession, error) {
	const q = `INSERT INTO agent_sessions
		(cluster_id, session_id, owner_instance, created_at, renewed_at, expires_at)
		VALUES ($1, $2, $3, now(), now(), now() + $4::interval)
		ON CONFLICT (cluster_id) DO UPDATE SET
			session_id = EXCLUDED.session_id,
			owner_instance = EXCLUDED.owner_instance,
			created_at = now(),
			renewed_at = now(),
			expires_at = now() + $4::interval
		RETURNING cluster_id, session_id, owner_instance, created_at, expires_at`
	return scanAgentSession(s.db.Pool.QueryRow(ctx, q, clusterID, uuid.NewString(), ownerInstance, ttl.String()))
}

func (s *postgresSessionStore) Current(ctx context.Context, clusterID string) (*agentSession, error) {
	const q = `SELECT cluster_id, session_id, owner_instance, created_at, expires_at
		FROM agent_sessions WHERE cluster_id = $1`
	current, err := scanAgentSession(s.db.Pool.QueryRow(ctx, q, clusterID))
	if err == nil || errors.Is(err, pgx.ErrNoRows) {
		s.lookupMu.Lock()
		if s.lastLookups == nil {
			s.lastLookups = map[string]sessionLookup{}
		}
		s.lastLookups[clusterID] = sessionLookup{current: current}
		s.lookupMu.Unlock()
	}
	return current, err
}

func (s *postgresSessionStore) fencingStartFor(local *sessionHandle) (time.Time, bool) {
	if local == nil {
		return time.Time{}, false
	}
	s.lookupMu.RLock()
	lookup, ok := s.lastLookups[local.clusterID]
	s.lookupMu.RUnlock()
	if !ok {
		return time.Time{}, false
	}
	return fencingStart(local, lookup.current), true
}

func (s *postgresSessionStore) CurrentBatch(ctx context.Context, clusterIDs []string) (map[string]agentSession, error) {
	if len(clusterIDs) == 0 {
		return map[string]agentSession{}, nil
	}
	rows, err := s.db.Pool.Query(ctx, `SELECT cluster_id, session_id, owner_instance, created_at, expires_at
		FROM agent_sessions WHERE cluster_id = ANY($1)`, clusterIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	current := make(map[string]agentSession, len(clusterIDs))
	for rows.Next() {
		session, err := scanAgentSession(rows)
		if err != nil {
			return nil, err
		}
		current[session.ClusterID] = *session
	}
	return current, rows.Err()
}

func (s *postgresSessionStore) CountLive(ctx context.Context) (int64, error) {
	var count int64
	err := s.db.Pool.QueryRow(ctx, `SELECT count(*) FROM agent_sessions WHERE expires_at > now()`).Scan(&count)
	return count, err
}

func (s *postgresSessionStore) HasLive(ctx context.Context, clusterID string) (bool, error) {
	var live bool
	err := s.db.Pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM agent_sessions WHERE cluster_id = $1 AND expires_at > now()
	)`, clusterID).Scan(&live)
	return live, err
}

func (s *postgresSessionStore) RenewOwned(ctx context.Context, ownerInstance string, sessionIDs []string, ttl time.Duration) ([]agentSession, error) {
	if len(sessionIDs) == 0 {
		return nil, nil
	}
	const q = `UPDATE agent_sessions
		SET renewed_at = now(), expires_at = now() + $3::interval
		WHERE owner_instance = $1
		  AND session_id = ANY($2::uuid[])
		  AND expires_at > now()
		RETURNING cluster_id, session_id, owner_instance, created_at, expires_at`
	rows, err := s.db.Pool.Query(ctx, q, ownerInstance, sessionIDs, ttl.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var renewed []agentSession
	for rows.Next() {
		s, err := scanAgentSession(rows)
		if err != nil {
			return nil, err
		}
		renewed = append(renewed, *s)
	}
	return renewed, rows.Err()
}

func (s *postgresSessionStore) Release(ctx context.Context, clusterID, sessionID, ownerInstance string) error {
	_, err := s.db.Pool.Exec(ctx, `DELETE FROM agent_sessions
		WHERE cluster_id = $1 AND session_id = $2 AND owner_instance = $3`,
		clusterID, sessionID, ownerInstance)
	return err
}

func (s *postgresSessionStore) ReleaseOwnedBatch(ctx context.Context, ownerInstance string, sessionIDs []string) error {
	if len(sessionIDs) == 0 {
		return nil
	}
	_, err := s.db.Pool.Exec(ctx, `DELETE FROM agent_sessions
		WHERE owner_instance = $1 AND session_id = ANY($2::uuid[])`, ownerInstance, sessionIDs)
	return err
}
