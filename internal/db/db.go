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
	"strings"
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
	Pool      *pgxpool.Pool
	component Component
}

// ConnectWithPoolConfig creates and verifies a pool with an explicit component budget.
// Every failure after pool construction closes the pool before returning.
func ConnectWithPoolConfig(ctx context.Context, url string, cfg PoolConfig) (*DB, error) {
	parsed, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("db: connect: %w", err)
	}
	if err := cfg.ApplyTo(parsed); err != nil {
		return nil, fmt.Errorf("db: connect: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, parsed)
	if err != nil {
		return nil, fmt.Errorf("db: connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("db: ping: %w", err)
	}
	return &DB{Pool: pool, component: cfg.Component}, nil
}

// Connect preserves the library/test entrypoint with the explicit tool budget.
func Connect(ctx context.Context, url string) (*DB, error) {
	return ConnectWithPoolConfig(ctx, url, DefaultPoolConfig(ComponentTool))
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

// schemaSignature identifies the public-schema objects owned by the v1
// baseline. Unlike a goose version row or an arbitrary table check, an exact
// object signature rejects stamped, partial, and otherwise unrecognized
// schemas. The fresh/idempotent migration tests keep this manifest in sync
// with 0001_v1_schema.sql.
type schemaSignature struct {
	tables                      string
	outboxColumns               string
	notificationEndpointColumns string
	auditRetentionIndexes       string
	otherRelations              string
	sequences                   string
	enums                       string
	functions                   string
	triggers                    string
}

var recognizedV1SchemaSignature = schemaSignature{
	tables: strings.Join([]string{
		"adoption_activity_buckets",
		"adoption_activity_facts",
		"adoption_coverage_gaps",
		"adoption_event_receipts",
		"adoption_feature_daily",
		"adoption_feature_rolling",
		"adoption_ingest_cursors",
		"adoption_org_daily",
		"adoption_refresh_state",
		"adoption_repair_windows",
		"adoption_rolling_aggregates",
		"adoption_window_bucket_presence",
		"adoption_window_members",
		"adoption_window_state",
		"agent_channels",
		"agent_command_credentials",
		"agent_commands",
		"agent_sessions",
		"approval_config",
		"approval_requests",
		"audit_archive",
		"audit_events",
		"audit_ingestions",
		"capabilities",
		"catalog_item_versions",
		"catalog_items",
		"catalog_org_visibility",
		"catalog_pins",
		"catalog_visibility",
		"cloud_accounts",
		"cluster_access_grants",
		"cluster_addons",
		"cluster_sets",
		"cluster_tunnel_heartbeats",
		"clusters",
		"deployment_plans",
		"drift_events",
		"exemptions",
		"extensions",
		"feature_flags",
		"iam_policies",
		"iam_policy_sets",
		"iam_policy_versions",
		"iam_projection_status",
		"iam_resource_policies",
		"iam_resource_policy_version_clusters",
		"iam_resource_policy_versions",
		"iam_role_binding_version_teams",
		"iam_role_binding_version_users",
		"iam_role_binding_versions",
		"iam_role_bindings",
		"iam_role_version_policy_refs",
		"iam_role_versions",
		"iam_roles",
		"identity_clients",
		"idp_brokers",
		"keycloak_lifecycle_intents",
		"leader_leases",
		"memberships",
		"notification_deliveries",
		"notification_endpoints",
		"observability_companions",
		"observability_verification_results",
		"organization_members",
		"organizations",
		"outbox",
		"outbox_deliveries",
		"platform_resources",
		"policies",
		"policy_assignments",
		"policy_packs",
		"registration_tokens",
		"resource_instances",
		"resource_target_grants",
		"resource_targets",
		"rice_proposals",
		"rice_reach_snapshots",
		"rice_revisions",
		"roles",
		"rollout_targets",
		"rollouts",
		"scaffold_run_steps",
		"scaffold_runs",
		"secret_stores",
		"team_memberships",
		"teams",
		"tenant_deletions",
		"tenant_git_configs",
		"tenant_git_repos",
		"tenant_zone_steps",
		"tenant_zones",
		"trusted_source_states",
		"user_extension_sessions",
		"user_git_connections",
		"users",
		"verification_environment_policies",
		"verification_policies",
		"verification_promotion_policies",
		"verification_report_receipts",
		"verification_run_attempts",
		"verification_runs",
		"verification_suite_grants",
		"verification_suite_releases",
	}, ","),
	outboxColumns:               "id,org_id,event_type,payload,occurred_at",
	notificationEndpointColumns: "id,org_id,name,kind,url,secret_enc,secret_dek_enc,events,enabled,created_at",
	auditRetentionIndexes: "audit_archive_retention_idx:CREATE INDEX audit_archive_retention_idx ON public.audit_archive USING btree (archived_at, id);" +
		"audit_events_retention_idx:CREATE INDEX audit_events_retention_idx ON public.audit_events USING btree (created_at, id)",
	sequences: "outbox_id_seq",
	enums: "approval_policy:auto,peer,platform-admin," +
		"capability_kind:crd,olm-csv,crossplane-xrd,crossplane-provider,kro-rgd,helm-release,cluster-addon,cluster-metadata," +
		"catalog_source:discovered,curated,platform,template," +
		"cluster_state:pending_approval,pending_registration,active,degraded,revoked,cordoned,decommissioned," +
		"command_status:pending,delivered,acked,nacked," +
		"instance_state:pending,deploying,running,upgrading,degraded,failed,deleting," +
		"management_mode:adopt,observe-only,ignore",
	functions: "notify_agent_command_change(),notify_agent_session_change(),notify_outbox_insert(),protect_finalized_rice_proposal(),protect_iam_default_document(),reject_active_iam_organization_deletion(),reject_audit_mutation(),reject_iam_version_mutation(),reject_rice_mutation()",
	triggers: "agent_commands.agent_commands_notify,agent_sessions.agent_sessions_notify,audit_events.audit_events_no_update," +
		"iam_policies.iam_policies_protect_default,iam_policy_versions.iam_policy_versions_immutable," +
		"iam_resource_policies.iam_resource_policies_protect_default,iam_resource_policy_version_clusters.iam_resource_policy_version_clusters_immutable," +
		"iam_resource_policy_versions.iam_resource_policy_versions_immutable,iam_role_binding_version_teams.iam_role_binding_version_teams_immutable," +
		"iam_role_binding_version_users.iam_role_binding_version_users_immutable,iam_role_binding_versions.iam_role_binding_versions_immutable," +
		"iam_role_bindings.iam_role_bindings_protect_default,iam_role_version_policy_refs.iam_role_version_policy_refs_immutable," +
		"iam_role_versions.iam_role_versions_immutable,iam_roles.iam_roles_protect_default," +
		"organizations.organizations_reject_active_iam_deletion,outbox.outbox_notify," +
		"rice_proposals.rice_proposals_finalized_immutable,rice_reach_snapshots.rice_reach_snapshots_immutable,rice_revisions.rice_revisions_immutable",
}

func readSchemaSignature(ctx context.Context, conn *sql.Conn) (schemaSignature, error) {
	var signature schemaSignature
	err := conn.QueryRowContext(ctx, `SELECT
		COALESCE((SELECT string_agg(tablename, ',' ORDER BY tablename)
			FROM pg_catalog.pg_tables
			WHERE schemaname='public' AND tablename <> 'goose_db_version'), ''),
		COALESCE((SELECT string_agg(column_name, ',' ORDER BY ordinal_position)
			FROM information_schema.columns
			WHERE table_schema='public' AND table_name='outbox'), ''),
		COALESCE((SELECT string_agg(column_name, ',' ORDER BY ordinal_position)
			FROM information_schema.columns
			WHERE table_schema='public' AND table_name='notification_endpoints'), ''),
		COALESCE((SELECT string_agg(indexname || ':' || indexdef, ';' ORDER BY indexname) FROM pg_catalog.pg_indexes
			WHERE schemaname='public' AND ((tablename='audit_events' AND indexname='audit_events_retention_idx')
				OR (tablename='audit_archive' AND indexname='audit_archive_retention_idx'))), ''),
		COALESCE((SELECT string_agg(c.relname || ':' || c.relkind::text, ',' ORDER BY c.relname, c.relkind)
			FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
			WHERE n.nspname='public' AND c.relkind IN ('v','m','f')), ''),
		COALESCE((SELECT string_agg(sequencename, ',' ORDER BY sequencename)
			FROM pg_catalog.pg_sequences
			WHERE schemaname='public' AND sequencename <> 'goose_db_version_id_seq'), ''),
		COALESCE((SELECT string_agg(signature, ',' ORDER BY signature) FROM (
			SELECT t.typname || ':' || string_agg(e.enumlabel, ',' ORDER BY e.enumsortorder) AS signature
			FROM pg_catalog.pg_type t
			JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace
			JOIN pg_catalog.pg_enum e ON e.enumtypid=t.oid
			WHERE n.nspname='public'
			GROUP BY t.typname
		) enum_signatures), ''),
		COALESCE((SELECT string_agg(p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')', ','
			ORDER BY p.proname, pg_get_function_identity_arguments(p.oid))
			FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
			WHERE n.nspname='public'), ''),
		COALESCE((SELECT string_agg(c.relname || '.' || t.tgname, ',' ORDER BY c.relname, t.tgname)
			FROM pg_catalog.pg_trigger t
			JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
			JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
			WHERE n.nspname='public' AND NOT t.tgisinternal AND c.relname <> 'goose_db_version'), '')`).
		Scan(&signature.tables, &signature.outboxColumns, &signature.notificationEndpointColumns, &signature.auditRetentionIndexes,
			&signature.otherRelations, &signature.sequences, &signature.enums, &signature.functions, &signature.triggers)
	return signature, err
}

// validateMigrationState runs after the migration advisory lock is acquired
// and before goose can create its version table or apply DDL. Only an empty
// database or a database already at the applied v1 baseline is accepted.
func validateMigrationState(ctx context.Context, conn *sql.Conn) error {
	var hasGooseTable bool
	if err := conn.QueryRowContext(ctx, "SELECT to_regclass('public.goose_db_version') IS NOT NULL").Scan(&hasGooseTable); err != nil {
		return fmt.Errorf("db: inspect migration state: %w", err)
	}
	signature, err := readSchemaSignature(ctx, conn)
	if err != nil {
		return fmt.Errorf("db: inspect schema signature: %w", err)
	}
	if !hasGooseTable {
		var hasOrphanGooseSequence bool
		if err := conn.QueryRowContext(ctx, "SELECT to_regclass('public.goose_db_version_id_seq') IS NOT NULL").Scan(&hasOrphanGooseSequence); err != nil {
			return fmt.Errorf("db: inspect migration state: %w", err)
		}
		if hasOrphanGooseSequence || signature != (schemaSignature{}) {
			return unsafeMigrationStateError("an existing unversioned schema was detected")
		}
		return nil
	}

	var maxVersion, appliedV1, rowCount, zeroVersionRows int64
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(max(version_id), 0),
		COALESCE(count(*) FILTER (WHERE version_id = 1 AND is_applied), 0),
		count(*), COALESCE(count(*) FILTER (WHERE version_id = 0 AND is_applied), 0)
		FROM goose_db_version`).Scan(&maxVersion, &appliedV1, &rowCount, &zeroVersionRows); err != nil {
		return unsafeMigrationStateError("the existing goose state is unrecognized")
	}
	emptyGooseState := rowCount == 0 ||
		(rowCount == 1 && maxVersion == 0 && appliedV1 == 0 && zeroVersionRows == 1)
	if emptyGooseState && signature == (schemaSignature{}) {
		return nil
	}
	if maxVersion != 1 || appliedV1 != 1 {
		return unsafeMigrationStateError(fmt.Sprintf("goose version %d is not the applied v1 baseline", maxVersion))
	}
	if signature != recognizedV1SchemaSignature {
		return unsafeMigrationStateError("the existing schema does not match the recognized v1 baseline")
	}
	return nil
}

// ensureGooseZeroVersion supplies the bookkeeping row Goose requires when a
// previous boot left an empty version table. It runs only after validation has
// accepted the locked database as an otherwise empty schema; unrecognized and
// populated goose states are never stamped or rewritten here.
func ensureGooseZeroVersion(ctx context.Context, conn *sql.Conn) error {
	var hasGooseTable bool
	if err := conn.QueryRowContext(ctx, "SELECT to_regclass('public.goose_db_version') IS NOT NULL").Scan(&hasGooseTable); err != nil {
		return fmt.Errorf("db: inspect goose bookkeeping: %w", err)
	}
	if !hasGooseTable {
		return nil
	}
	var rowCount int
	if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM goose_db_version").Scan(&rowCount); err != nil {
		return fmt.Errorf("db: inspect goose bookkeeping: %w", err)
	}
	if rowCount != 0 {
		return nil
	}
	if _, err := conn.ExecContext(ctx, "INSERT INTO goose_db_version (version_id, is_applied) VALUES (0, true)"); err != nil {
		return fmt.Errorf("db: initialize empty goose bookkeeping: %w", err)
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
	if err := ensureGooseZeroVersion(ctx, conn); err != nil {
		return err
	}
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
