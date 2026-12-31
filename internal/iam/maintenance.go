package iam

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/7K-Inari/inari-server/internal/db"
)

// PostgreSQL advisory locks are shared by every process connected to the
// desired-state database. The exclusive session lock automatically disappears
// if its holder dies; leader_leases supplies renewable ownership metadata for
// the rebuilder's existing Renew/Validate contract.
const (
	globalMaintenanceAdvisoryKey int64 = 0x696e6172695f6961
	globalMaintenanceLeaseName         = "iam-global-maintenance"
)

type PostgresGlobalMaintenanceFence struct {
	database *db.DB
	ttl      time.Duration
}

func NewPostgresGlobalMaintenanceFence(database *db.DB, ttl ...time.Duration) (*PostgresGlobalMaintenanceFence, error) {
	if database == nil || database.Pool == nil {
		return nil, errors.New("iam global maintenance database is required")
	}
	if len(ttl) > 1 {
		return nil, errors.New("iam global maintenance accepts at most one lease TTL")
	}
	leaseTTL := 15 * time.Second
	if len(ttl) == 1 {
		leaseTTL = ttl[0]
	}
	if leaseTTL < 5*time.Second || leaseTTL > 5*time.Minute {
		return nil, errors.New("iam global maintenance lease TTL must be between 5s and 5m")
	}
	return &PostgresGlobalMaintenanceFence{database: database, ttl: leaseTTL}, nil
}

func (f *PostgresGlobalMaintenanceFence) AcquireGlobalMaintenance(ctx context.Context) (GlobalMaintenanceLease, error) {
	if f == nil || f.database == nil || f.database.Pool == nil {
		return nil, ErrGlobalMaintenanceRequired
	}
	conn, err := f.database.Pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("iam global maintenance acquire connection: %w", err)
	}
	lease := &postgresGlobalMaintenanceLease{conn: conn, holder: uuid.NewString(), ttl: f.ttl}
	fail := func(err error) (GlobalMaintenanceLease, error) {
		conn.Release()
		return nil, err
	}
	// This waits for every current shared apply/projection writer and prevents
	// new shared writers until the exclusive session lock is released.
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, globalMaintenanceAdvisoryKey); err != nil {
		return fail(fmt.Errorf("iam global maintenance exclusive lock: %w", err))
	}
	if _, err := conn.Exec(ctx, `INSERT INTO leader_leases(name,holder,acquired_at,expires_at)
		VALUES ($1,$2,now(),now()+make_interval(secs => $3))
		ON CONFLICT (name) DO UPDATE SET holder=EXCLUDED.holder,acquired_at=now(),expires_at=EXCLUDED.expires_at`,
		globalMaintenanceLeaseName, lease.holder, f.ttl.Seconds()); err != nil {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_, _ = conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1)`, globalMaintenanceAdvisoryKey)
		cancel()
		return fail(fmt.Errorf("iam global maintenance lease ownership: %w", err))
	}
	return lease, nil
}

type postgresGlobalMaintenanceLease struct {
	mu       sync.Mutex
	conn     *pgxpool.Conn
	holder   string
	ttl      time.Duration
	released bool
}

func (l *postgresGlobalMaintenanceLease) RenewGlobalMaintenance(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released || l.conn == nil {
		return ErrGlobalMaintenanceRequired
	}
	tag, err := l.conn.Exec(ctx, `UPDATE leader_leases SET expires_at=now()+make_interval(secs => $3)
		WHERE name=$1 AND holder=$2`, globalMaintenanceLeaseName, l.holder, l.ttl.Seconds())
	if err != nil {
		return fmt.Errorf("iam global maintenance renew: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrGlobalMaintenanceRequired
	}
	return nil
}

func (l *postgresGlobalMaintenanceLease) ValidateGlobalMaintenance(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released || l.conn == nil {
		return ErrGlobalMaintenanceRequired
	}
	var owned bool
	if err := l.conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM leader_leases WHERE name=$1 AND holder=$2)`,
		globalMaintenanceLeaseName, l.holder).Scan(&owned); err != nil {
		return fmt.Errorf("iam global maintenance validate: %w", err)
	}
	if !owned {
		return ErrGlobalMaintenanceRequired
	}
	return nil
}

func (l *postgresGlobalMaintenanceLease) ReleaseGlobalMaintenance(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return nil
	}
	l.released = true
	if l.conn == nil {
		return nil
	}
	conn := l.conn
	l.conn = nil
	defer conn.Release()
	_, deleteErr := conn.Exec(ctx, `DELETE FROM leader_leases WHERE name=$1 AND holder=$2`, globalMaintenanceLeaseName, l.holder)
	var unlocked bool
	unlockErr := conn.QueryRow(ctx, `SELECT pg_advisory_unlock($1)`, globalMaintenanceAdvisoryKey).Scan(&unlocked)
	if unlockErr == nil && !unlocked {
		unlockErr = ErrGlobalMaintenanceRequired
	}
	return errors.Join(deleteErr, unlockErr)
}

// lockGlobalMaintenanceShared makes one desired-state apply transaction a
// shared writer. The lock is released by PostgreSQL at commit/rollback.
func lockGlobalMaintenanceShared(ctx context.Context, q db.Querier) error {
	if q == nil {
		return ErrGlobalMaintenanceRequired
	}
	_, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, globalMaintenanceAdvisoryKey)
	if err != nil {
		return fmt.Errorf("iam shared maintenance lock: %w", err)
	}
	return nil
}

func acquireGlobalMaintenanceSharedSession(ctx context.Context, database *db.DB) (func(), error) {
	if database == nil || database.Pool == nil {
		return nil, ErrGlobalMaintenanceRequired
	}
	conn, err := database.Pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("iam shared maintenance connection: %w", err)
	}
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock_shared($1)`, globalMaintenanceAdvisoryKey); err != nil {
		conn.Release()
		return nil, fmt.Errorf("iam shared maintenance lock: %w", err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			defer conn.Release()
			unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_, _ = conn.Exec(unlockCtx, `SELECT pg_advisory_unlock_shared($1)`, globalMaintenanceAdvisoryKey)
		})
	}, nil
}

type globalMaintenanceWriterContextKey struct{}

func withGlobalMaintenanceWriter(ctx context.Context) context.Context {
	return context.WithValue(ctx, globalMaintenanceWriterContextKey{}, true)
}

func isGlobalMaintenanceWriter(ctx context.Context) bool {
	owned, _ := ctx.Value(globalMaintenanceWriterContextKey{}).(bool)
	return owned
}

var _ GlobalMaintenanceFence = (*PostgresGlobalMaintenanceFence)(nil)
var _ GlobalMaintenanceLease = (*postgresGlobalMaintenanceLease)(nil)
