package scaletest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
)

type RunConfig struct {
	RunID        string
	Profile      string
	OutputDir    string
	DatabaseURL  string
	Confirmation string
}

func LoadRunConfig() (RunConfig, error) {
	config := RunConfig{RunID: os.Getenv("ADOPTION_SCALE_RUN_ID"), Profile: os.Getenv("ADOPTION_SCALE_PROFILE"),
		OutputDir: os.Getenv("ADOPTION_SCALE_OUTPUT_DIR"), DatabaseURL: os.Getenv("ADOPTION_SCALE_DATABASE_URL"),
		Confirmation: os.Getenv("ADOPTION_SCALE_DISPOSABLE_CONFIRM")}
	return config, ValidateRunConfig(config)
}

func ValidateRunConfig(config RunConfig) error {
	if !runIDPattern.MatchString(config.RunID) {
		return fmt.Errorf("scaletest: invalid run ID %q", config.RunID)
	}
	if config.Profile != "million-v1" && config.Profile != "smoke-v1" {
		return fmt.Errorf("scaletest: unsupported profile %q", config.Profile)
	}
	if config.Confirmation != "yes" {
		return fmt.Errorf("scaletest: explicit disposable confirmation is required")
	}
	if !filepath.IsAbs(config.OutputDir) {
		return fmt.Errorf("scaletest: output directory must be absolute")
	}
	name, err := DatabaseName(config.DatabaseURL)
	if err != nil {
		return fmt.Errorf("scaletest: invalid database URL: %w", err)
	}
	if !strings.HasPrefix(name, "inari_adoption_scale_") {
		return fmt.Errorf("scaletest: refusing non-disposable database %q", name)
	}
	return nil
}

func DatabaseName(databaseURL string) (string, error) {
	parsed, err := url.Parse(databaseURL)
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(parsed.Path, "/"), nil
}

func (c RunConfig) EvidencePath() string { return filepath.Join(c.OutputDir, "run.json") }

// OpenDatabase connects only to the guarded script-owned database. Fresh mode
// requires an empty cluster and runs the canonical migration; resume mode
// requires the existing adoption read model.
func OpenDatabase(ctx context.Context, resume bool) (*db.DB, RunConfig, error) {
	config, err := LoadRunConfig()
	if err != nil {
		return nil, config, err
	}
	database, err := db.Connect(ctx, config.DatabaseURL)
	if err != nil {
		return nil, config, err
	}
	closeWithError := func(err error) (*db.DB, RunConfig, error) {
		database.Close()
		return nil, config, err
	}
	var currentDatabase string
	if err := database.Pool.QueryRow(ctx, `SELECT current_database()`).Scan(&currentDatabase); err != nil {
		return closeWithError(err)
	}
	if !strings.HasPrefix(currentDatabase, "inari_adoption_scale_") {
		return closeWithError(fmt.Errorf("scaletest: database %q lacks the disposable prefix", currentDatabase))
	}
	if resume {
		var present bool
		if err := database.Pool.QueryRow(ctx, `SELECT to_regclass('public.adoption_activity_facts') IS NOT NULL`).Scan(&present); err != nil || !present {
			if err == nil {
				err = fmt.Errorf("adoption read model is absent")
			}
			return closeWithError(fmt.Errorf("scaletest: invalid resumed database: %w", err))
		}
		return database, config, nil
	}
	var userTables int
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_user_tables`).Scan(&userTables); err != nil {
		return closeWithError(err)
	}
	if userTables != 0 {
		return closeWithError(fmt.Errorf("scaletest: fresh database has %d user tables; refusing to mutate it", userTables))
	}
	if err := database.Migrate(ctx); err != nil {
		return closeWithError(err)
	}
	return database, config, nil
}

func ReadEvidence(path string) (Evidence, error) {
	encoded, err := os.ReadFile(path)
	if err != nil {
		return Evidence{}, err
	}
	if err := ValidateJSON(encoded); err != nil {
		return Evidence{}, err
	}
	var evidence Evidence
	if err := json.Unmarshal(encoded, &evidence); err != nil {
		return Evidence{}, err
	}
	return evidence, nil
}

func CaptureStorage(ctx context.Context, database *db.DB, id string) (StorageCheckpoint, error) {
	checkpoint := StorageCheckpoint{ID: id, TableBytes: map[string]int64{}, RowCounts: map[string]int64{}}
	if err := database.Pool.QueryRow(ctx, `SELECT pg_database_size(current_database()),COALESCE((SELECT wal_bytes FROM pg_stat_wal),0)`).
		Scan(&checkpoint.DatabaseBytes, &checkpoint.WALBytes); err != nil {
		return checkpoint, err
	}
	rows, err := database.Pool.Query(ctx, `SELECT c.relname,pg_total_relation_size(c.oid),COALESCE(s.n_live_tup,0)
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		LEFT JOIN pg_stat_user_tables s ON s.relid=c.oid
		WHERE n.nspname='public' AND c.relkind='r' AND (c.relname LIKE 'adoption_%' OR c.relname LIKE 'rice_%' OR c.relname IN ('audit_events','audit_archive','outbox'))`)
	if err != nil {
		return checkpoint, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var size, rowCount int64
		if err := rows.Scan(&name, &size, &rowCount); err != nil {
			return checkpoint, err
		}
		checkpoint.TableBytes[name] = size
		checkpoint.RowCounts[name] = rowCount
	}
	return checkpoint, rows.Err()
}

func ProcessPeakRSSBytes() int64 {
	encoded, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(encoded), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				value, _ := strconv.ParseInt(fields[1], 10, 64)
				return value * 1024
			}
		}
	}
	return 0
}

func NewEvidence(config RunConfig, commit string, clean bool, asOf time.Time) Evidence {
	profile := MillionProfile()
	if config.Profile == "smoke-v1" {
		profile = SmokeProfile()
	}
	manifestHash, _ := ManifestHash(profile, asOf)
	shapeHash, _ := ManifestHash(profile, time.Unix(0, 0).UTC())
	negativeControls := NegativeControlSchedule()
	for i := range negativeControls {
		negativeControls[i].Count /= profile.Divisor
	}
	startedAt := time.Now().UTC()
	return Evidence{SchemaVersion: "adoption-scale-evidence/v1",
		Run:         Run{ID: config.RunID, Profile: config.Profile, AcceptanceEligible: config.Profile == "million-v1", Status: "INCOMPLETE", StartedAt: startedAt},
		Source:      Source{Repository: "inari-server", CommitSHA: commit, CleanTree: clean, GoVersion: runtime.Version(), BaselineRelease: "4.4.0"},
		Environment: Environment{OS: runtime.GOOS, Architecture: runtime.GOARCH, CPUs: runtime.NumCPU(), GOMAXPROCS: runtime.GOMAXPROCS(0), GOMEMLIMITBytes: debug.SetMemoryLimit(-1)},
		Dataset: Dataset{Profile: config.Profile, ShapeHash: shapeHash, ManifestHash: manifestHash, Seed: "4d335731", AsOf: asOf,
			AuditFirstFacts: int64(profile.Total), NarrowFacts: int64(profile.Narrow), CuratedReads: CuratedReadProfileSchedule(config.Profile), LoginCurrent: 40000 / profile.Divisor,
			LoginPrevious: 10000 / profile.Divisor, NegativeControls: negativeControls, DuplicateAttempts: int64(profile.Duplicates + OutboxReplayCount(profile, asOf)),
			LateFacts: int64(30000 / profile.Divisor), ArrivingFacts: int64(20000 / profile.Divisor), UnknownAttribution: int64(profile.Unknown),
			Organizations: 100, Actors: 10000, Clusters: 200, Counts: map[string]int64{}},
		Phases: NewPhaseCatalog(startedAt), Checks: []Check{}, Latency: []Latency{}, Limitations: []string{
			"offline synthetic dataset/environment only; no production capacity or linear-scaling claim",
			"HTTP timing excludes network/TLS/Keycloak/OpenFGA/UI; integrated and live evidence NOT_RUN",
			"DORA has no reviewed result source; live/production/HA/DR/RTO/backup/restore evidence NOT_RUN",
		}, Artifacts: []Artifact{}}
}

var runIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,63}$`)
