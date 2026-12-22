//go:build integration

package db

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3/lock"

	"github.com/7K-Inari/inari-server/internal/testutil"
)

// startPostgres returns the shared Postgres container's DSN builder for any
// database name inside it.
func startPostgres(t *testing.T) func(dbName string) string {
	t.Helper()
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	return pg.DSN
}

// createDatabase creates a fresh empty database inside the container reached
// by adminURL.
func createDatabase(t *testing.T, adminURL, name string) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, fmt.Sprintf("CREATE DATABASE %s", pgx.Identifier{name}.Sanitize())); err != nil {
		t.Fatal(err)
	}
}

// latestMigrationVersion is the highest version number embedded in
// internal/db/migrations.
func latestMigrationVersion(t *testing.T) int64 {
	t.Helper()
	var max int64
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		var v int64
		if _, err := fmt.Sscanf(e.Name(), "%04d_", &v); err == nil && v > max {
			max = v
		}
	}
	if max == 0 {
		t.Fatal("no migrations found")
	}
	return max
}

// TestMigrateFreshBaseline proves that the v1 baseline is complete on an empty
// database and that a second boot is an idempotent no-op.
func TestMigrateFreshBaseline(t *testing.T) {
	dsn := startPostgres(t)
	name := fmt.Sprintf("fresh_v1_%d", time.Now().UnixNano())
	createDatabase(t, dsn("inari"), name)
	ctx := context.Background()
	database, err := Connect(ctx, dsn(name))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(ctx); err != nil {
		t.Fatalf("fresh migrate: %v", err)
	}

	var version int64
	if err := database.Pool.QueryRow(ctx, "SELECT max(version_id) FROM goose_db_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 1 {
		t.Fatalf("fresh schema version = %d, want single v1 baseline", version)
	}
	for _, table := range []string{"outbox_deliveries", "agent_sessions"} {
		var present bool
		if err := database.Pool.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", "public."+table).Scan(&present); err != nil {
			t.Fatal(err)
		}
		if !present {
			t.Errorf("required v1 table public.%s is absent", table)
		}
	}
	var outboxColumns string
	if err := database.Pool.QueryRow(ctx, `SELECT string_agg(column_name,',' ORDER BY ordinal_position)
		FROM information_schema.columns WHERE table_schema='public' AND table_name='outbox'`).Scan(&outboxColumns); err != nil {
		t.Fatal(err)
	}
	if want := "id,org_id,event_type,payload,occurred_at"; outboxColumns != want {
		t.Errorf("outbox columns = %q, want %q", outboxColumns, want)
	}
	var notificationColumns string
	if err := database.Pool.QueryRow(ctx, `SELECT string_agg(column_name,',' ORDER BY ordinal_position)
		FROM information_schema.columns WHERE table_schema='public' AND table_name='notification_endpoints'`).Scan(&notificationColumns); err != nil {
		t.Fatal(err)
	}
	if want := "id,org_id,name,kind,url,secret_enc,secret_dek_enc,events,enabled,created_at"; notificationColumns != want {
		t.Errorf("notification endpoint columns = %q, want encrypted columns %q", notificationColumns, want)
	}
	var bridgeIndex bool
	if err := database.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_indexes
		WHERE schemaname='public' AND tablename='outbox' AND indexname='outbox_unpublished_idx')`).Scan(&bridgeIndex); err != nil {
		t.Fatal(err)
	}
	if bridgeIndex {
		t.Error("temporary outbox_unpublished_idx survived the W3 baseline")
	}

	if err := database.Migrate(ctx); err != nil {
		t.Fatalf("idempotent second migrate: %v", err)
	}
	var applied int
	if err := database.Pool.QueryRow(ctx, "SELECT count(*) FROM goose_db_version WHERE version_id = 1 AND is_applied").Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if applied != 1 {
		t.Fatalf("applied v1 rows = %d after second boot, want 1", applied)
	}
}

func TestMigrateRejectsPlaintextNotificationSecretBaseline(t *testing.T) {
	dsn := startPostgres(t)
	name := fmt.Sprintf("plaintext_notification_%d", time.Now().UnixNano())
	createDatabase(t, dsn("inari"), name)
	ctx := context.Background()
	database, err := Connect(ctx, dsn(name))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `ALTER TABLE notification_endpoints
		DROP COLUMN secret_enc, DROP COLUMN secret_dek_enc,
		ADD COLUMN secret TEXT NOT NULL DEFAULT ''`); err != nil {
		t.Fatal(err)
	}
	canary := "legacy-plaintext-canary"
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id)
		VALUES('org:1','acme','Acme','kc-1')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO notification_endpoints(id,org_id,name,kind,url,secret)
		VALUES('nep:1','org:1','alerts','webhook','https://example.io',$1)`, canary); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(ctx); !errors.Is(err, ErrUnsafeMigrationState) {
		t.Fatalf("plaintext baseline migrate error = %v, want unsafe-schema rejection", err)
	}
	var stored string
	if err := database.Pool.QueryRow(ctx, `SELECT secret FROM notification_endpoints WHERE id='nep:1'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != canary {
		t.Fatalf("legacy secret changed during rejected migration: got %q", stored)
	}
}

func TestMigrateRejectsAuditRetentionIndexDrift(t *testing.T) {
	dsn := startPostgres(t)
	for _, tc := range []struct {
		name  string
		drift string
	}{
		{name: "wrong_column", drift: `DROP INDEX audit_events_retention_idx;
			CREATE INDEX audit_events_retention_idx ON audit_events (org_id,id)`},
		{name: "wrong_order", drift: `DROP INDEX audit_events_retention_idx;
			CREATE INDEX audit_events_retention_idx ON audit_events (id,created_at)`},
		{name: "wrong_predicate", drift: `DROP INDEX audit_archive_retention_idx;
			CREATE INDEX audit_archive_retention_idx ON audit_archive (archived_at,id) WHERE org_id='org:1'`},
		{name: "missing", drift: `DROP INDEX audit_events_retention_idx, audit_archive_retention_idx`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := fmt.Sprintf("audit_retention_%s_%d", tc.name, time.Now().UnixNano())
			createDatabase(t, dsn("inari"), name)
			ctx := context.Background()
			database, err := Connect(ctx, dsn(name))
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			if err := database.Migrate(ctx); err != nil {
				t.Fatal(err)
			}
			sentinel := "00000000-0000-0000-0000-00000000a909"
			if _, err := database.Pool.Exec(ctx, `INSERT INTO audit_events
				(id,org_id,actor,action,object_type,object_id) VALUES ($1::uuid,'org:1','system','sentinel','test',$1::text)`, sentinel); err != nil {
				t.Fatal(err)
			}
			if _, err := database.Pool.Exec(ctx, tc.drift); err != nil {
				t.Fatal(err)
			}
			if err := database.Migrate(ctx); !errors.Is(err, ErrUnsafeMigrationState) {
				t.Fatalf("audit-retention index drift migrate error = %v, want unsafe-schema rejection", err)
			}
			var action string
			if err := database.Pool.QueryRow(ctx, `SELECT action FROM audit_events WHERE id=$1`, sentinel).Scan(&action); err != nil {
				t.Fatal(err)
			}
			if action != "sentinel" {
				t.Fatalf("sentinel changed during rejected migration: %q", action)
			}
		})
	}
}

// TestMigrateRejectsLegacyDatabase proves that an existing legacy,
// unversioned, or newer database is rejected before goose mutates it.
func TestMigrateRejectsLegacyDatabase(t *testing.T) {
	dsn := startPostgres(t)
	for _, tc := range []struct {
		name         string
		gooseVersion int64
		skipSentinel bool
	}{
		{name: "unversioned"},
		{name: "legacy_goose", gooseVersion: 46},
		{name: "newer_goose", gooseVersion: 999},
		{name: "stamped_v1_without_schema", gooseVersion: 1, skipSentinel: true},
		{name: "stamped_v1_with_unrecognized_schema", gooseVersion: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := fmt.Sprintf("reject_%s_%d", tc.name, time.Now().UnixNano())
			createDatabase(t, dsn("inari"), name)
			ctx := context.Background()
			database, err := Connect(ctx, dsn(name))
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			if tc.gooseVersion > 0 {
				_, err = database.Pool.Exec(ctx, `CREATE TABLE goose_db_version (
					id serial PRIMARY KEY, version_id bigint NOT NULL, is_applied boolean NOT NULL,
					tstamp timestamp NOT NULL DEFAULT now())`)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = database.Pool.Exec(ctx, "INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)", tc.gooseVersion); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.skipSentinel {
				if _, err = database.Pool.Exec(ctx, "CREATE TABLE legacy_sentinel (id int PRIMARY KEY, note text NOT NULL)"); err != nil {
					t.Fatal(err)
				}
				if _, err = database.Pool.Exec(ctx, "INSERT INTO legacy_sentinel VALUES (1, 'preserve me')"); err != nil {
					t.Fatal(err)
				}
			}

			err = database.Migrate(ctx)
			if !errors.Is(err, ErrUnsafeMigrationState) || !strings.Contains(err.Error(), "recreate the environment") {
				t.Fatalf("legacy migrate error = %v, want recreate-the-environment rejection", err)
			}
			if !tc.skipSentinel {
				var note string
				if queryErr := database.Pool.QueryRow(ctx, "SELECT note FROM legacy_sentinel WHERE id = 1").Scan(&note); queryErr != nil {
					t.Fatalf("sentinel was changed or removed: %v", queryErr)
				}
				if note != "preserve me" {
					t.Fatalf("sentinel note = %q, want unchanged data", note)
				}
			}
			var deliveredTable bool
			if queryErr := database.Pool.QueryRow(ctx, "SELECT to_regclass('public.outbox_deliveries') IS NOT NULL").Scan(&deliveredTable); queryErr != nil {
				t.Fatal(queryErr)
			}
			if deliveredTable {
				t.Fatal("rejected database acquired v1 schema objects")
			}
			if tc.gooseVersion > 0 {
				var gooseRows int
				if queryErr := database.Pool.QueryRow(ctx, "SELECT count(*) FROM goose_db_version").Scan(&gooseRows); queryErr != nil {
					t.Fatal(queryErr)
				}
				if gooseRows != 1 {
					t.Fatalf("rejected goose history changed: rows = %d, want original single row", gooseRows)
				}
				var persistedVersion int64
				if queryErr := database.Pool.QueryRow(ctx, "SELECT max(version_id) FROM goose_db_version").Scan(&persistedVersion); queryErr != nil {
					t.Fatal(queryErr)
				}
				if persistedVersion != tc.gooseVersion {
					t.Fatalf("rejected goose version = %d, want unchanged %d", persistedVersion, tc.gooseVersion)
				}
			}
			if tc.skipSentinel {
				var userTables int
				if queryErr := database.Pool.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_tables
					WHERE schemaname='public' AND tablename <> 'goose_db_version'`).Scan(&userTables); queryErr != nil {
					t.Fatal(queryErr)
				}
				if userTables != 0 {
					t.Fatalf("stamped empty database acquired %d v1/user tables", userTables)
				}
			}
			if tc.gooseVersion == 0 {
				var gooseTable bool
				if queryErr := database.Pool.QueryRow(ctx, "SELECT to_regclass('public.goose_db_version') IS NOT NULL").Scan(&gooseTable); queryErr != nil {
					t.Fatal(queryErr)
				}
				if gooseTable {
					t.Fatal("rejected unversioned database acquired goose state")
				}
			}

			// Validation failures happen after the session advisory lock is
			// acquired. A separate pool must still reach validation rather than
			// timing out on a lock leaked by the rejected boot.
			retry, err := Connect(ctx, dsn(name))
			if err != nil {
				t.Fatal(err)
			}
			defer retry.Close()
			err = retry.Migrate(ctx, WithLockWaitTimeout(6*time.Second))
			if !errors.Is(err, ErrUnsafeMigrationState) {
				t.Fatalf("second rejected migrate = %v, want unsafe-state rejection rather than lock timeout", err)
			}
		})
	}
}

// TestMigrateEmptyGooseTableRecovers allows a previous boot that created only
// goose bookkeeping to recover, without weakening applied-v1 validation.
func TestMigrateEmptyGooseTableRecovers(t *testing.T) {
	dsn := startPostgres(t)
	for _, withZeroRow := range []bool{false, true} {
		t.Run(fmt.Sprintf("zero_row_%t", withZeroRow), func(t *testing.T) {
			name := fmt.Sprintf("empty_goose_%t_%d", withZeroRow, time.Now().UnixNano())
			createDatabase(t, dsn("inari"), name)
			ctx := context.Background()
			database, err := Connect(ctx, dsn(name))
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			if _, err = database.Pool.Exec(ctx, `CREATE TABLE goose_db_version (
				id serial PRIMARY KEY, version_id bigint NOT NULL, is_applied boolean NOT NULL,
				tstamp timestamp NOT NULL DEFAULT now())`); err != nil {
				t.Fatal(err)
			}
			if withZeroRow {
				if _, err = database.Pool.Exec(ctx, "INSERT INTO goose_db_version (version_id,is_applied) VALUES (0,true)"); err != nil {
					t.Fatal(err)
				}
			}
			if err = database.Migrate(ctx); err != nil {
				t.Fatalf("migrate from empty goose bookkeeping: %v", err)
			}
			if err = database.Migrate(ctx); err != nil {
				t.Fatalf("second migrate after empty-goose recovery: %v", err)
			}
			var present bool
			if err = database.Pool.QueryRow(ctx, "SELECT to_regclass('public.outbox_deliveries') IS NOT NULL").Scan(&present); err != nil {
				t.Fatal(err)
			}
			if !present {
				t.Fatal("empty-goose recovery did not create the v1 baseline")
			}
		})
	}
}

// TestMigrateV1SignatureDrift proves that both live-schema drift and deliberate
// manifest drift fail closed without rewriting the existing database.
func TestMigrateV1SignatureDrift(t *testing.T) {
	dsn := startPostgres(t)
	for _, mode := range []string{"extra_schema_object", "missing_schema_object", "manifest", "bridge_columns"} {
		t.Run(mode, func(t *testing.T) {
			name := fmt.Sprintf("signature_drift_%s_%d", mode, time.Now().UnixNano())
			createDatabase(t, dsn("inari"), name)
			ctx := context.Background()
			database, err := Connect(ctx, dsn(name))
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			if err = database.Migrate(ctx); err != nil {
				t.Fatalf("fresh migrate: %v", err)
			}

			var originalSignature schemaSignature
			switch mode {
			case "extra_schema_object":
				if _, err = database.Pool.Exec(ctx, "CREATE TABLE qa_drift_sentinel (id int PRIMARY KEY, note text NOT NULL)"); err != nil {
					t.Fatal(err)
				}
				if _, err = database.Pool.Exec(ctx, "INSERT INTO qa_drift_sentinel VALUES (1,'preserve drift')"); err != nil {
					t.Fatal(err)
				}
			case "missing_schema_object":
				if _, err = database.Pool.Exec(ctx, "DROP TABLE agent_sessions"); err != nil {
					t.Fatal(err)
				}
			case "bridge_columns":
				if _, err = database.Pool.Exec(ctx, `ALTER TABLE outbox
					ADD COLUMN published_at TIMESTAMPTZ,
					ADD COLUMN attempts INT NOT NULL DEFAULT 0,
					ADD COLUMN last_error TEXT NOT NULL DEFAULT ''`); err != nil {
					t.Fatal(err)
				}
			case "manifest":
				originalSignature = recognizedV1SchemaSignature
				recognizedV1SchemaSignature.tables += ",qa_manifest_drift"
				defer func() { recognizedV1SchemaSignature = originalSignature }()
			}

			err = database.Migrate(ctx)
			if !errors.Is(err, ErrUnsafeMigrationState) || !strings.Contains(err.Error(), "recreate the environment") {
				t.Fatalf("%s migration error = %v, want unsafe-state recreation guidance", mode, err)
			}
			// Rejection must release the advisory lock even when the live schema
			// had been valid before drifting.
			independent, err := Connect(ctx, dsn(name))
			if err != nil {
				t.Fatal(err)
			}
			defer independent.Close()
			err = independent.Migrate(ctx, WithLockWaitTimeout(6*time.Second))
			if !errors.Is(err, ErrUnsafeMigrationState) {
				t.Fatalf("%s independent migration error = %v, want unsafe state rather than lock timeout", mode, err)
			}

			switch mode {
			case "extra_schema_object":
				var note string
				if err = database.Pool.QueryRow(ctx, "SELECT note FROM qa_drift_sentinel WHERE id=1").Scan(&note); err != nil {
					t.Fatalf("drift sentinel was changed or removed: %v", err)
				}
				if note != "preserve drift" {
					t.Fatalf("drift sentinel = %q, want unchanged data", note)
				}
			case "missing_schema_object":
				var present bool
				if err = database.Pool.QueryRow(ctx, "SELECT to_regclass('public.agent_sessions') IS NOT NULL").Scan(&present); err != nil {
					t.Fatal(err)
				}
				if present {
					t.Fatal("rejected migration recreated a missing v1 object")
				}
			case "bridge_columns":
				var bridgeColumns int
				if err = database.Pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
					WHERE table_schema='public' AND table_name='outbox'
					  AND column_name IN ('published_at','attempts','last_error')`).Scan(&bridgeColumns); err != nil {
					t.Fatal(err)
				}
				if bridgeColumns != 3 {
					t.Fatalf("rejected bridge schema was mutated: columns = %d", bridgeColumns)
				}
			case "manifest":
				recognizedV1SchemaSignature = originalSignature
				if err = database.Migrate(ctx); err != nil {
					t.Fatalf("restoring the matching manifest did not recover idempotent boot: %v", err)
				}
			}
		})
	}
}

// TestMigrateRejectsOrphanGooseSequence ensures goose bookkeeping exclusions
// cannot make an unrecognized nonempty database look empty.
func TestMigrateRejectsOrphanGooseSequence(t *testing.T) {
	dsn := startPostgres(t)
	name := fmt.Sprintf("orphan_goose_sequence_%d", time.Now().UnixNano())
	createDatabase(t, dsn("inari"), name)
	ctx := context.Background()
	database, err := Connect(ctx, dsn(name))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err = database.Pool.Exec(ctx, "CREATE SEQUENCE public.goose_db_version_id_seq"); err != nil {
		t.Fatal(err)
	}

	err = database.Migrate(ctx)
	if !errors.Is(err, ErrUnsafeMigrationState) || !strings.Contains(err.Error(), "recreate the environment") {
		t.Fatalf("orphan goose sequence migration error = %v, want safe recreation guidance", err)
	}
	for _, relation := range []string{"goose_db_version", "outbox_deliveries"} {
		var present bool
		if err = database.Pool.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", "public."+relation).Scan(&present); err != nil {
			t.Fatal(err)
		}
		if present {
			t.Fatalf("rejected orphan-sequence database acquired %s", relation)
		}
	}
	var lastValue int64
	var isCalled bool
	if err = database.Pool.QueryRow(ctx, "SELECT last_value,is_called FROM public.goose_db_version_id_seq").Scan(&lastValue, &isCalled); err != nil {
		t.Fatal(err)
	}
	if lastValue != 1 || isCalled {
		t.Fatalf("orphan sequence changed: last_value=%d is_called=%t", lastValue, isCalled)
	}

	independent, err := Connect(ctx, dsn(name))
	if err != nil {
		t.Fatal(err)
	}
	defer independent.Close()
	err = independent.Migrate(ctx, WithLockWaitTimeout(6*time.Second))
	if !errors.Is(err, ErrUnsafeMigrationState) {
		t.Fatalf("independent orphan-sequence migration error = %v, want unsafe state rather than lock timeout", err)
	}
}

// TestMigrateConcurrentFreshBoot simulates two replicas first-booting against
// the same fresh database at the same time: both must serialize on the
// migration lock and converge on the latest schema version. Before the
// advisory-lock fix, one racer reliably failed with duplicate DDL errors.
func TestMigrateConcurrentFreshBoot(t *testing.T) {
	dsn := startPostgres(t)
	const attempts = 3
	for i := 0; i < attempts; i++ {
		name := fmt.Sprintf("race_%d", i)
		createDatabase(t, dsn("inari"), name)

		dbs := make([]*DB, 2)
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for r := 0; r < 2; r++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ctx := context.Background()
				database, err := Connect(ctx, dsn(name))
				if err != nil {
					errs[r] = err
					return
				}
				dbs[r] = database
				errs[r] = database.Migrate(ctx)
			}()
		}
		wg.Wait()
		for r := 0; r < 2; r++ {
			if errs[r] != nil {
				t.Fatalf("attempt %d replica %d: migrate: %v", i, r, errs[r])
			}
		}

		ctx := context.Background()
		var version int64
		if err := dbs[0].Pool.QueryRow(ctx, "SELECT max(version_id) FROM goose_db_version").Scan(&version); err != nil {
			t.Fatalf("attempt %d: read version: %v", i, err)
		}
		if want := latestMigrationVersion(t); version != want {
			t.Fatalf("attempt %d: version = %d, want %d", i, version, want)
		}
		for _, d := range dbs {
			d.Close()
		}
	}
}

// TestMigrateLockWaitTimeout pins the migration advisory lock from an outside
// session and asserts Migrate fails fast with a clear error instead of
// hanging; after the lock is released, Migrate succeeds.
func TestMigrateLockWaitTimeout(t *testing.T) {
	dsn := startPostgres(t)
	createDatabase(t, dsn("inari"), "lockwait")
	ctx := context.Background()

	holder, err := Connect(ctx, dsn("lockwait"))
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	conn, err := holder.Pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", lock.DefaultLockID); err != nil {
		t.Fatal(err)
	}

	waiter, err := Connect(ctx, dsn("lockwait"))
	if err != nil {
		t.Fatal(err)
	}
	defer waiter.Close()
	start := time.Now()
	err = waiter.Migrate(ctx, WithLockWaitTimeout(6*time.Second))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("migrate succeeded while the advisory lock was held")
	}
	if !strings.Contains(err.Error(), "migration lock") {
		t.Fatalf("error does not name the migration lock: %v", err)
	}
	if elapsed > 30*time.Second {
		t.Fatalf("migrate did not fail fast: waited %s", elapsed)
	}

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", lock.DefaultLockID); err != nil {
		t.Fatal(err)
	}
	conn.Release()
	if err := waiter.Migrate(ctx); err != nil {
		t.Fatalf("migrate after unlock: %v", err)
	}
}
