// Package db provides the pgx pool, goose migrations, and the transactor
// that lets module stores run atomically with their outbox writes.
package db

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Querier is satisfied by *pgxpool.Pool and pgx.Tx so stores accept either.
type Querier interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type DB struct {
	Pool *pgxpool.Pool
}

func Connect(ctx context.Context, url string) (*DB, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("db: connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("db: ping: %w", err)
	}
	return &DB{Pool: pool}, nil
}

func (d *DB) Close() { d.Pool.Close() }

func (d *DB) Ping(ctx context.Context) error { return d.Pool.Ping(ctx) }

// DefaultLockWaitTimeout bounds how long Migrate waits for the cross-replica
// migration lock before failing fast (ADR 0019).
const DefaultLockWaitTimeout = 60 * time.Second

// lockProbePeriod is how often the goose session locker retries
// pg_try_advisory_lock; the wait bound is rounded up to whole probes.
const lockProbePeriod = 5 * time.Second

// MigrateOption customizes Migrate behavior.
type MigrateOption func(*migrateConfig)

type migrateConfig struct {
	lockWaitTimeout time.Duration
}

// WithLockWaitTimeout bounds how long Migrate waits to acquire the
// cross-replica migration advisory lock before failing. Mainly for tests;
// production uses DefaultLockWaitTimeout.
func WithLockWaitTimeout(d time.Duration) MigrateOption {
	return func(c *migrateConfig) { c.lockWaitTimeout = d }
}

// ErrUnsafeMigrationState identifies an existing database that is not an empty
// v1 baseline. Migrate never rewrites this state automatically.
var ErrUnsafeMigrationState = errors.New("db: unsafe migration state")

func unsafeMigrationStateError(reason string) error {
	return fmt.Errorf("%w: %s; recreate the environment manually before starting this server (no data was changed)", ErrUnsafeMigrationState, reason)
}

// validateMigrationState runs after the migration advisory lock is acquired
// and before goose can create its version table or apply DDL. Only an empty
// database or a database already at the applied v1 baseline is accepted.
func validateMigrationState(ctx context.Context, conn *sql.Conn) error {
	var hasGooseTable bool
	if err := conn.QueryRowContext(ctx, "SELECT to_regclass('public.goose_db_version') IS NOT NULL").Scan(&hasGooseTable); err != nil {
		return fmt.Errorf("db: inspect migration state: %w", err)
	}
	var hasUserTables bool
	if err := conn.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM pg_catalog.pg_tables
		WHERE schemaname = 'public' AND tablename <> 'goose_db_version')`).Scan(&hasUserTables); err != nil {
		return fmt.Errorf("db: inspect migration state: %w", err)
	}
	if !hasGooseTable {
		if hasUserTables {
			return unsafeMigrationStateError("an existing unversioned schema was detected")
		}
		return nil
	}

	var maxVersion, appliedV1 int64
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(max(version_id), 0),
		COALESCE(count(*) FILTER (WHERE version_id = 1 AND is_applied), 0)
		FROM goose_db_version`).Scan(&maxVersion, &appliedV1); err != nil {
		return unsafeMigrationStateError("the existing goose state is unrecognized")
	}
	if maxVersion == 0 && appliedV1 == 0 && !hasUserTables {
		return nil
	}
	if maxVersion != 1 || appliedV1 != 1 {
		return unsafeMigrationStateError(fmt.Sprintf("goose version %d is not the applied v1 baseline", maxVersion))
	}
	return nil
}

// loggingSessionLocker wraps the goose session locker with structured logging,
// a fail-fast lock error, and read-only validation of the locked database.
type loggingSessionLocker struct {
	inner   lock.SessionLocker
	maxWait time.Duration
}

func (l loggingSessionLocker) SessionLock(ctx context.Context, conn *sql.Conn) error {
	slog.Info("db: acquiring migration lock", "lock_id", lock.DefaultLockID, "max_wait", l.maxWait)
	start := time.Now()
	if err := l.inner.SessionLock(ctx, conn); err != nil {
		return fmt.Errorf("migration lock not acquired within %s: %w", l.maxWait, err)
	}
	if err := validateMigrationState(ctx, conn); err != nil {
		if unlockErr := l.inner.SessionUnlock(context.WithoutCancel(ctx), conn); unlockErr != nil {
			return errors.Join(err, fmt.Errorf("db: release migration lock after validation failure: %w", unlockErr))
		}
		return err
	}
	slog.Info("db: migration lock acquired", "lock_id", lock.DefaultLockID, "waited", time.Since(start).Round(time.Millisecond))
	return nil
}

func (l loggingSessionLocker) SessionUnlock(ctx context.Context, conn *sql.Conn) error {
	return l.inner.SessionUnlock(ctx, conn)
}

// Migrate applies all pending goose migrations, serialized across replicas by
// a PostgreSQL session-level advisory lock (ADR 0019): concurrent first boots
// wait for the lock holder to finish instead of racing DDL. A replica that
// cannot acquire the lock within the bounded wait fails fast.
func (d *DB) Migrate(ctx context.Context, opts ...MigrateOption) error {
	cfg := migrateConfig{lockWaitTimeout: DefaultLockWaitTimeout}
	for _, opt := range opts {
		opt(&cfg)
	}
	threshold := max(1, uint64((cfg.lockWaitTimeout+lockProbePeriod-1)/lockProbePeriod))
	locker, err := lock.NewPostgresSessionLocker(
		lock.WithLockTimeout(uint64(lockProbePeriod/time.Second), threshold),
	)
	if err != nil {
		return fmt.Errorf("db: migration locker: %w", err)
	}
	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("db: migrations fs: %w", err)
	}
	sqlDB := stdlib.OpenDBFromPool(d.Pool)
	defer func() { _ = sqlDB.Close() }()
	provider, err := goose.NewProvider(
		goose.DialectPostgres,
		sqlDB,
		sub,
		goose.WithSlog(slog.Default()),
	)
	if err != nil {
		return fmt.Errorf("db: goose provider: %w", err)
	}

	// Provider.Up checks pending migrations before invoking goose's session
	// locker. Hold the lock explicitly so validation always precedes every
	// provider call, including version-table creation and pending detection.
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return fmt.Errorf("db: migration connection: %w", err)
	}
	sessionLocker := loggingSessionLocker{inner: locker, maxWait: time.Duration(threshold) * lockProbePeriod}
	if err := sessionLocker.SessionLock(ctx, conn); err != nil {
		_ = conn.Close()
		return err
	}
	defer func() {
		_ = sessionLocker.SessionUnlock(context.WithoutCancel(ctx), conn)
		_ = conn.Close()
	}()
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("db: migrate: %w", err)
	}
	return nil
}

// WithTx runs fn inside a transaction; commits on nil error, rolls back otherwise.
func (d *DB) WithTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := d.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("db: begin tx: %w", err)
	}
	if err := fn(tx); err != nil {
		if rbErr := tx.Rollback(ctx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			return fmt.Errorf("db: tx: %w (rollback: %v)", err, rbErr)
		}
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("db: commit: %w", err)
	}
	return nil
}
