package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/config"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/metrics"
	"github.com/7K-Inari/inari-server/internal/planlimits"
	"github.com/7K-Inari/inari-server/internal/tenancy"
)

type maintenanceRequest struct {
	operation             string
	replay                audit.ReplayRequest
	replayAll             bool
	prune                 audit.RetentionPolicy
	confirmBackup         bool
	confirmWritersStopped bool
	adoption              adoption.BackfillRequest
}

// runMaintenance handles an operator subcommand and never starts the serving runtime.
func runMaintenance(ctx context.Context, args []string, stdout io.Writer) (bool, error) {
	var cfg *config.Config
	load := func() (*config.Config, error) {
		if cfg != nil {
			return cfg, nil
		}
		loaded, err := loadMaintenanceConfig()
		if err != nil {
			return nil, err
		}
		cfg = loaded
		return cfg, nil
	}
	request, handled, err := parseMaintenance(args, load)
	if !handled || err != nil {
		return handled, err
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg, err = load()
	if err != nil {
		return true, err
	}
	database, err := db.ConnectWithPoolConfig(ctx, cfg.DatabaseURL, cfg.DatabasePool)
	if err != nil {
		return true, err
	}
	defer database.Close()
	if err := database.Migrate(ctx); err != nil {
		return true, err
	}

	switch request.operation {
	case "outbox-replay", "outbox-prune":
		worker, err := newMaintenanceWorker(ctx, database, cfg)
		if err != nil {
			return true, err
		}
		if request.operation == "outbox-prune" {
			result, err := worker.Prune(ctx, request.prune)
			if err != nil {
				return true, err
			}
			return true, json.NewEncoder(stdout).Encode(result)
		}
		var result audit.ReplayResult
		if request.replayAll {
			result, err = worker.ReplayAll(ctx, request.replay.Handlers, request.replay.Limit)
		} else {
			result, err = worker.Replay(ctx, request.replay)
		}
		if err != nil {
			return true, err
		}
		return true, json.NewEncoder(stdout).Encode(result)
	case "adoption-backfill", "adoption-verify":
		store := adoption.NewStore(database)
		result, err := store.Backfill(ctx, request.adoption)
		if err != nil {
			return true, err
		}
		if result.Complete && !request.adoption.Verify {
			service := adoption.NewService(store, adoptionMaintenanceLimits(cfg))
			states, err := service.FeatureStates(ctx)
			if err != nil {
				return true, err
			}
			if request.adoption.OrgID == "" {
				if err := store.PublishDailyRange(ctx, request.adoption.From, request.adoption.To, states); err != nil {
					return true, err
				}
			} else if err := store.PublishOrganizationDailyRange(ctx, request.adoption.From, request.adoption.To, request.adoption.OrgID, states); err != nil {
				return true, err
			}
		}
		return true, json.NewEncoder(stdout).Encode(result)
	case "authz-rebuild", "authz-verify":
		return true, runAuthorizationMaintenance(ctx, cfg, database, request, stdout)
	default:
		return true, fmt.Errorf("maintenance: unsupported operation %q", request.operation)
	}
}

func adoptionMaintenanceLimits(cfg *config.Config) planlimits.Evaluator {
	var provider planlimits.PlanLimitsProvider = planlimits.UnlimitedProvider{}
	if cfg.PlanLimitsProvider == "keycloak" {
		provider = planlimits.NewKeycloakProvider(tenancy.NewKeycloakAdmin(
			cfg.KeycloakBaseURL, cfg.KeycloakRealm, cfg.KeycloakClientID, cfg.KeycloakClientSecret))
	}
	provider = planlimits.NewCachedProvider(provider, cfg.PlanLimitsCacheTTL)
	return planlimits.NewEvaluator(provider, cfg.PlanLimitsUpgradeURL)
}

func newMaintenanceWorker(ctx context.Context, database *db.DB, cfg *config.Config) (*audit.Worker, error) {
	return audit.NewWorker(ctx, database, cfg.OutboxPollInterval,
		buildOutboxHandlers(outboxHandlerDeps{}),
		audit.WithWorkerBatch(cfg.OutboxWorkerBatch),
		audit.WithWorkerLease(cfg.OutboxClaimLease),
		audit.WithWorkerListener(false),
		audit.WithWorkerRetryBounds(cfg.OutboxRetryMin, cfg.OutboxRetryMax),
		audit.WithWorkerMetrics(metrics.OutboxMetrics{}))
}

func runAuthorizationMaintenance(ctx context.Context, cfg *config.Config, database *db.DB, request maintenanceRequest, stdout io.Writer) error {
	idp := tenancy.NewKeycloakAdmin(cfg.KeycloakBaseURL, cfg.KeycloakRealm, cfg.KeycloakClientID, cfg.KeycloakClientSecret)
	if cfg.DeploymentProfile == "production" {
		if err := idp.ValidateRealmSecurity(ctx, cfg.KeycloakAccessTokenLifespanSeconds); err != nil {
			return err
		}
	}
	var fgaStore *authz.OpenFGAStore
	var err error
	if request.operation == "authz-verify" {
		fgaStore, err = authz.OpenExistingOpenFGAStoreV2(ctx, cfg.OpenFGAAPIURL, cfg.OpenFGAStoreName)
	} else {
		if !request.confirmBackup || !request.confirmWritersStopped {
			return fmt.Errorf("authz rebuild requires --confirm-backup and --confirm-writers-stopped")
		}
		fgaStore, err = authz.NewOpenFGAStoreV2(ctx, cfg.OpenFGAAPIURL, cfg.OpenFGAStoreName)
	}
	if err != nil {
		return err
	}
	cacheConfig := cache.Config{Backend: "memory", MemoryMaxEntries: 100}
	if request.operation == "authz-rebuild" {
		cacheConfig = cache.Config{Backend: cfg.CacheBackend, RedisURL: cfg.RedisURL, MemoryMaxEntries: cfg.CacheMemoryMaxEntries}
	}
	cacheBackend, err := cache.New(cacheConfig)
	if err != nil {
		return err
	}
	defer func() { _ = cacheBackend.Close(context.Background()) }()
	fgaInvalidating := authz.NewInvalidatingStore(fgaStore, cacheBackend, cacheConfig.Backend)
	writer, err := iam.NewScopedProjectionWriter(fgaInvalidating, database)
	if err != nil {
		return err
	}
	reader, err := iam.NewProjectionOpenFGAReader(ctx, cfg.OpenFGAAPIURL, cfg.OpenFGAStoreName)
	if err != nil {
		return err
	}
	compiler, err := iam.NewCompiler(iam.DefaultCompilerLimits())
	if err != nil {
		return err
	}
	projector, err := iam.NewProjector(database, compiler, writer, reader, iam.ProjectionOptions{Owner: "iam-maintenance"})
	if err != nil {
		return err
	}
	rebuilder, err := iam.NewRebuilder(projector, iam.RebuildOptions{})
	if err != nil {
		return err
	}
	started := time.Now()
	var report iam.RebuildReport
	if request.operation == "authz-verify" {
		report, err = rebuilder.VerifyAll(ctx)
		metrics.ObserveAuthorizationRebuild(ctx, "verify", time.Since(started), err)
	} else {
		fence, fenceErr := iam.NewPostgresGlobalMaintenanceFence(database)
		if fenceErr != nil {
			return fenceErr
		}
		report, err = rebuilder.RebuildAll(ctx, fence)
		metrics.ObserveAuthorizationRebuild(ctx, "rebuild", time.Since(started), err)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(map[string]any{
		"report":       report,
		"modelVersion": fgaStore.AuthorizationModelVersion(),
	})
}

type configLoader func() (*config.Config, error)

func loadMaintenanceConfig() (*config.Config, error) {
	return config.LoadForComponent(db.ComponentMaintenance)
}

func parseMaintenance(args []string, load configLoader) (maintenanceRequest, bool, error) {
	var request maintenanceRequest
	if len(args) == 0 {
		return request, false, nil
	}
	if args[0] != "outbox" && args[0] != "authz" && args[0] != "adoption" {
		return request, false, nil
	}
	if len(args) < 2 {
		return request, true, fmt.Errorf("maintenance: %s requires an operation", args[0])
	}
	request.operation = args[0] + "-" + args[1]
	switch request.operation {
	case "outbox-replay":
		defaultLimit, maxLimit := 100, 1000
		if load != nil {
			cfg, err := load()
			if err != nil {
				return request, true, fmt.Errorf("maintenance: load replay configuration: %w", err)
			}
			defaultLimit, maxLimit = cfg.OutboxReplayBatch, cfg.OutboxReplayBatch
		}
		if err := parseReplay(&request, args[2:], defaultLimit, maxLimit); err != nil {
			return request, true, err
		}
	case "outbox-prune":
		if err := parsePrune(&request, args[2:]); err != nil {
			return request, true, err
		}
	case "adoption-backfill", "adoption-verify":
		if err := parseAdoptionMaintenance(&request, args[2:]); err != nil {
			return request, true, err
		}
	case "authz-rebuild", "authz-verify":
		fs := flag.NewFlagSet(request.operation, flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.BoolVar(&request.confirmBackup, "confirm-backup", false, "confirm a readable backup")
		fs.BoolVar(&request.confirmWritersStopped, "confirm-writers-stopped", false, "confirm all normal writers are stopped")
		if err := fs.Parse(args[2:]); err != nil || fs.NArg() != 0 {
			return request, true, fmt.Errorf("maintenance: invalid authz arguments")
		}
		if request.operation == "authz-rebuild" && (!request.confirmBackup || !request.confirmWritersStopped) {
			return request, true, fmt.Errorf("authz rebuild requires backup and stopped-writer confirmations")
		}
	default:
		return request, true, fmt.Errorf("maintenance: unknown operation %q", request.operation)
	}
	return request, true, nil
}

func parseAdoptionMaintenance(request *maintenanceRequest, args []string) error {
	fs := flag.NewFlagSet(request.operation, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var from, to string
	fs.StringVar(&from, "from", "", "inclusive RFC3339 event-time lower bound")
	fs.StringVar(&to, "to", "", "exclusive RFC3339 event-time upper bound")
	fs.IntVar(&request.adoption.Batch, "batch", 100, "maximum source rows per transaction")
	fs.IntVar(&request.adoption.MaxBatches, "max-batches", 4, "maximum batches in this bounded run")
	fs.StringVar(&request.adoption.OrgID, "org", "", "optional stable organization ID")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || from == "" || to == "" {
		return fmt.Errorf("maintenance: adoption requires --from and --to with no positional arguments")
	}
	var err error
	request.adoption.From, err = time.Parse(time.RFC3339, from)
	if err != nil {
		return fmt.Errorf("maintenance: invalid adoption --from: %w", err)
	}
	request.adoption.To, err = time.Parse(time.RFC3339, to)
	if err != nil {
		return fmt.Errorf("maintenance: invalid adoption --to: %w", err)
	}
	request.adoption.From = request.adoption.From.UTC()
	request.adoption.To = request.adoption.To.UTC()
	if request.adoption.Batch < 1 || request.adoption.Batch > 500 || request.adoption.MaxBatches < 1 {
		return fmt.Errorf("maintenance: adoption batch must be 1-500 and max-batches positive")
	}
	request.adoption.Verify = request.operation == "adoption-verify"
	return nil
}

func parseReplay(request *maintenanceRequest, args []string, defaultLimit, maxLimit int) error {
	fs := flag.NewFlagSet("outbox-replay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&request.replayAll, "all", false, "replay all retained events in bounded batches")
	fs.IntVar(&request.replay.Limit, "limit", defaultLimit, "maximum selected events per batch")
	fs.Func("event-id", "retained outbox event ID", func(value string) error {
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil || id <= 0 {
			return fmt.Errorf("invalid event ID")
		}
		request.replay.EventIDs = append(request.replay.EventIDs, id)
		return nil
	})
	fs.StringVar(&request.replay.OrgID, "org-id", "", "organization ID selector")
	fs.StringVar(&request.replay.EventType, "event-type", "", "event type selector")
	var after, before string
	fs.StringVar(&after, "after", "", "inclusive RFC3339 lower occurrence bound")
	fs.StringVar(&before, "before", "", "inclusive RFC3339 upper occurrence bound")
	fs.Func("handler", "comma-separated durable handler names; may be repeated", func(value string) error {
		for _, handler := range strings.Split(value, ",") {
			if handler = strings.TrimSpace(handler); handler != "" {
				request.replay.Handlers = append(request.replay.Handlers, handler)
			}
		}
		return nil
	})
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return fmt.Errorf("maintenance: invalid replay arguments")
	}
	var err error
	if after != "" {
		request.replay.After, err = time.Parse(time.RFC3339, after)
		if err != nil {
			return fmt.Errorf("maintenance: invalid --after: %w", err)
		}
	}
	if before != "" {
		request.replay.Before, err = time.Parse(time.RFC3339, before)
		if err != nil {
			return fmt.Errorf("maintenance: invalid --before: %w", err)
		}
	}
	if request.replay.Limit <= 0 || request.replay.Limit > maxLimit {
		return fmt.Errorf("maintenance: replay limit must be between 1 and %d", maxLimit)
	}
	if request.replayAll {
		if len(request.replay.EventIDs) != 0 || request.replay.OrgID != "" || request.replay.EventType != "" || after != "" || before != "" {
			return fmt.Errorf("maintenance: --all cannot be combined with event selectors")
		}
		return nil
	}
	if len(request.replay.EventIDs) == 0 && request.replay.OrgID == "" && request.replay.EventType == "" && after == "" && before == "" {
		return fmt.Errorf("maintenance: replay requires a bounded selector or explicit --all")
	}
	return nil
}

func parsePrune(request *maintenanceRequest, args []string) error {
	fs := flag.NewFlagSet("outbox-prune", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var olderThan string
	fs.StringVar(&olderThan, "older-than", "", "required age horizon before pruning")
	fs.IntVar(&request.prune.Batch, "batch", 100, "maximum outbox rows per transaction")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return fmt.Errorf("maintenance: invalid prune arguments")
	}
	age, err := time.ParseDuration(olderThan)
	if err != nil || age <= 0 {
		return fmt.Errorf("maintenance: --older-than requires a positive duration")
	}
	if request.prune.Batch <= 0 || request.prune.Batch > 500 {
		return fmt.Errorf("maintenance: prune batch must be between 1 and 500")
	}
	request.prune.Before = time.Now().Add(-age)
	return nil
}
