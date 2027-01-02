//go:build integration && adoption_scale

package rice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/adoption/scaletest"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/types"
)

type scaleRiceProposal struct {
	scope      string
	orgID      string
	population string
	proposal   Proposal
	created    string
}

type toggleScaleReachEvaluator struct {
	delegate ReachEvaluator
	err      error
}

func (e *toggleScaleReachEvaluator) EvaluateReach(ctx context.Context, ownerScope, orgID, population string, window adoption.Window) (ReachEvaluation, error) {
	if e.err != nil {
		return ReachEvaluation{}, e.err
	}
	return e.delegate.EvaluateReach(ctx, ownerScope, orgID, population, window)
}

func TestRiceReachSnapshotScaleLifecycle(t *testing.T) {
	ctx := context.Background()
	database, config, err := scaletest.OpenDatabase(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	evidence, err := scaletest.ReadEvidence(config.EvidencePath())
	if err != nil {
		t.Fatal(err)
	}
	if evidence.Run.ID != config.RunID || evidence.Run.Profile != config.Profile {
		t.Fatalf("stale/mixed evidence binding %s/%s, want %s/%s", evidence.Run.ID, evidence.Run.Profile, config.RunID, config.Profile)
	}
	if evidence.Dataset.CleanRICEAsOf.IsZero() {
		t.Fatal("clean RICE checkpoint is absent")
	}
	checkpoint := evidence.Dataset.CleanRICEAsOf
	adoptionStore := adoption.NewStore(database)
	adoptionService := adoption.NewService(adoptionStore, nil)
	evaluator := &toggleScaleReachEvaluator{delegate: AdoptionReachEvaluator{Service: adoptionService}}
	store := NewStore(database, audit.NewStore()).WithReachEvaluator(evaluator)
	profiles := []scaleRiceProposal{}
	for _, scope := range []string{"organization", "instance"} {
		for _, population := range []string{"active_users", "active_organizations", "active_clusters"} {
			orgID := ""
			if scope == "organization" {
				orgID = scaletest.RICEOrgID
			}
			profiles = append(profiles, scaleRiceProposal{scope: scope, orgID: orgID, population: population})
		}
	}
	currentPhase := "rice-create"
	save := func() {
		evidence.Run.FinishedAt = time.Now().UTC()
		if peak := scaletest.ProcessPeakRSSBytes(); peak > evidence.Resources.GoPeakRSSBytes {
			evidence.Resources.GoPeakRSSBytes = peak
		}
		if err := scaletest.WriteEvidence(config.EvidencePath(), evidence); err != nil {
			t.Errorf("write RICE evidence: %v", err)
		}
	}
	fail := func(err error) {
		evidence.Run.Status = "FAIL"
		evidence.Run.FailedPhase = currentPhase
		now := time.Now().UTC()
		scaletest.PutPhase(&evidence, scaletest.Phase{ID: currentPhase, Status: "FAIL", StartedAt: now, FinishedAt: now,
			Bounds: "failedRICEPhase=" + currentPhase, MetricsRecorded: true, ErrorCode: "phase_failed"})
		save()
		t.Fatal(err)
	}
	started := time.Now().UTC()
	for index := range profiles {
		item := &profiles[index]
		expected, err := independentRiceScaleReach(ctx, database, item.scope, item.orgID, item.population, checkpoint)
		if err != nil {
			fail(err)
		}
		proposal, err := store.Create(ctx, CreateInput{OwnerScope: item.scope, OrgID: item.orgID, Title: fmt.Sprintf("Scale %s %s", item.scope, item.population),
			Description: "offline scale fixture", Population: item.population, Window: adoption.Window24h, Actor: "scale-engineer"})
		if err != nil {
			fail(err)
		}
		if proposal.Head.Reach == nil || proposal.Head.Reach.Value != expected || !proposal.Head.Reach.AggregateAsOf.Equal(checkpoint) ||
			!proposal.Head.Reach.WindowStart.Equal(checkpoint.Add(-24*time.Hour)) || !proposal.Head.Reach.WindowEnd.Equal(checkpoint) ||
			proposal.Head.Reach.RuleVersion != adoption.RuleVersion {
			fail(fmt.Errorf("created Reach %+v, want value %d at %s", proposal.Head.Reach, expected, checkpoint))
		}
		wantQuery := "reach.org." + item.population + ".v1"
		if item.scope == "instance" {
			wantQuery = "reach.instance." + item.population + ".v1"
		}
		if proposal.Head.Reach.SourceQueryVersion != wantQuery {
			fail(fmt.Errorf("Reach query version = %q, want %q", proposal.Head.Reach.SourceQueryVersion, wantQuery))
		}
		item.proposal = proposal
		item.created = scaleRiceOneHistoryHash(t, store, *item)
	}
	scaletest.PutPhase(&evidence, scaletest.Phase{ID: "rice-create", Status: "PASS", StartedAt: started, FinishedAt: time.Now().UTC(),
		DurationMS: time.Since(started).Milliseconds(), Bounds: "scopes=2;populations=3;expectedRevision=1", MetricsRecorded: true, InputRows: 6, OutputRows: 6})
	save()

	currentPhase = "rice-stale-and-evaluator-failures"
	started = time.Now().UTC()
	if _, err := database.Pool.Exec(ctx, `UPDATE adoption_refresh_state SET last_success_at=$1 WHERE id=1`, time.Now().Add(-6*time.Minute)); err != nil {
		fail(err)
	}
	for _, item := range profiles {
		if _, err := store.RefreshReach(ctx, item.scope, item.orgID, item.proposal.ID, 1, item.population, adoption.Window24h, "scale-engineer"); !errors.Is(err, ErrReachUnavailable) {
			fail(fmt.Errorf("stale %s/%s refresh error = %v", item.scope, item.population, err))
		}
		if got := scaleRiceOneHistoryHash(t, store, item); got != item.created {
			fail(fmt.Errorf("stale refresh mutated %s/%s", item.scope, item.population))
		}
		assertAuditCount(t, store, item.proposal.ID, 1)
	}
	state, err := adoptionStore.RefreshState(ctx)
	if err != nil {
		fail(err)
	}
	if err := adoptionStore.PublishRefreshSuccess(ctx, checkpoint, state.FactGeneration); err != nil {
		fail(err)
	}
	evaluator.err = errors.New("scale injected Reach failure")
	for _, item := range []scaleRiceProposal{profiles[0], profiles[3]} {
		if _, err := store.RefreshReach(ctx, item.scope, item.orgID, item.proposal.ID, 1, item.population, adoption.Window24h, "scale-engineer"); err == nil {
			fail(fmt.Errorf("injected evaluator failure %s/%s succeeded", item.scope, item.population))
		}
		if got := scaleRiceOneHistoryHash(t, store, item); got != item.created {
			fail(fmt.Errorf("evaluator failure mutated %s/%s", item.scope, item.population))
		}
	}
	evaluator.err = nil
	scaletest.PutPhase(&evidence, scaletest.Phase{ID: currentPhase, Status: "PASS", StartedAt: started, FinishedAt: time.Now().UTC(), DurationMS: time.Since(started).Milliseconds(),
		Bounds: "staleRefreshes=6;evaluatorFailures=2;expectedRevision=1", MetricsRecorded: true, InputRows: 8, OutputRows: 0})
	save()

	currentPhase = "rice-finalize"
	started = time.Now().UTC()
	for index := range profiles {
		item := &profiles[index]
		proposal, err := store.UpdateScores(ctx, item.scope, item.orgID, item.proposal.ID, 1, 2, 80, 4, "scale-manager")
		if err != nil {
			fail(err)
		}
		proposal, err = store.Finalize(ctx, item.scope, item.orgID, item.proposal.ID, 2, "scale-manager")
		if err != nil {
			fail(err)
		}
		if proposal.Status != "finalized" || proposal.CurrentRevision != 3 {
			fail(fmt.Errorf("finalized proposal = %+v", proposal))
		}
		item.proposal = proposal
		assertAuditCount(t, store, item.proposal.ID, 3)
	}
	beforeHash := scaleRiceHistoryHash(t, store, profiles)
	evidence.Cleanup.RICEHashBefore = beforeHash
	scaletest.PutPhase(&evidence, scaletest.Phase{ID: currentPhase, Status: "PASS", StartedAt: started, FinishedAt: time.Now().UTC(), DurationMS: time.Since(started).Milliseconds(),
		Bounds: "scoreUpdates=6;finalizations=6;revisionsPerProposal=3", MetricsRecorded: true, InputRows: 12, OutputRows: 6})
	save()

	currentPhase = "rice-fixed-read-latency"
	started = time.Now().UTC()
	latencies, err := runRiceScaleHTTP(store, profiles, evidence.Dataset.Profile)
	evidence.Latency = append(evidence.Latency, latencies...)
	if err != nil {
		fail(err)
	}
	for _, latency := range latencies {
		if latency.Status != "PASS" {
			fail(fmt.Errorf("RICE latency %s p95/p99 %.3f/%.3fms", latency.Operation, latency.P95MS, latency.P99MS))
		}
	}
	var requests, measured int64
	for _, latency := range latencies {
		requests += int64(latency.Warmup + latency.Samples)
		measured += int64(latency.Samples)
	}
	scaletest.PutPhase(&evidence, scaletest.Phase{ID: currentPhase, Status: "PASS", StartedAt: started, FinishedAt: time.Now().UTC(), DurationMS: time.Since(started).Milliseconds(),
		Bounds: "operations=list|item|revisions;scopes=organization|instance;warmup=20;samples=200 (smoke=2/20)", MetricsRecorded: true, InputRows: requests, OutputRows: measured})
	save()

	currentPhase = "retention-and-rice-survival"
	retentionStarted := time.Now().UTC()
	lifecycleCount := 5000
	if evidence.Dataset.Profile == "smoke-v1" {
		lifecycleCount = 50
	}
	if err := seedScaleRetentionEnrichment(ctx, database, checkpoint, lifecycleCount); err != nil {
		fail(err)
	}
	batches := 0
	processed := 0
	for batches < 1000 {
		result, err := adoptionStore.PruneRetention(ctx, checkpoint, 500)
		if err != nil {
			fail(err)
		}
		batches++
		processed += result.Processed
		if result.Processed == 0 {
			break
		}
	}
	if batches == 1000 {
		fail(errors.New("retention exceeded bounded iteration cap"))
	}
	afterHash := scaleRiceHistoryHash(t, store, profiles)
	if afterHash != beforeHash {
		fail(errors.New("RICE Reach/revision history changed across retention"))
	}
	for _, item := range profiles {
		if _, err := store.UpdateDraft(ctx, item.scope, item.orgID, item.proposal.ID, 3, "forbidden", "", "scale-engineer"); !errors.Is(err, ErrFinalized) {
			fail(fmt.Errorf("finalized mutation error = %v", err))
		}
		if _, err := database.Pool.Exec(ctx, `DELETE FROM rice_reach_snapshots WHERE proposal_id=$1 AND revision=1`, item.proposal.ID); err == nil {
			fail(errors.New("direct Reach delete succeeded"))
		}
	}
	var expired, boundary int64
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM adoption_activity_facts WHERE fact_key LIKE 'retention:expired:%'),
		(SELECT count(*) FROM adoption_activity_facts WHERE fact_key LIKE 'retention:boundary:%')`).
		Scan(&expired, &boundary); err != nil {
		fail(err)
	}
	daily, err := verifyScaleDailyRetention(ctx, database, checkpoint)
	if err != nil {
		fail(err)
	}
	if expired != 0 || boundary != int64(lifecycleCount) || processed != lifecycleCount+403 {
		fail(fmt.Errorf("retention expired/boundary/processed = %d/%d/%d, want 0/%d/%d", expired, boundary, processed, lifecycleCount, lifecycleCount+403))
	}
	evidence.Cleanup.RetentionStatus = "PASS"
	evidence.Cleanup.RetentionDurationMS = time.Since(retentionStarted).Milliseconds()
	evidence.Cleanup.RetentionBatches = batches
	evidence.Cleanup.ExpiredRemaining = expired
	evidence.Cleanup.BoundaryRowsRetained = boundary
	evidence.Cleanup.DailyBoundaryRetained = daily.BoundaryRetained
	evidence.Cleanup.RICEHashAfter = afterHash
	evidence.Cleanup.ContainerStatus = "NOT_RUN"
	scaletest.PutPhase(&evidence, scaletest.Phase{ID: currentPhase, Status: "PASS", StartedAt: retentionStarted, FinishedAt: time.Now().UTC(), DurationMS: time.Since(retentionStarted).Milliseconds(),
		Bounds: "detail=35d;daily=current+previous-12-complete-months;batch=500;cap=1000", MetricsRecorded: true,
		Batches: batches, MaxBatches: 1000, InputRows: int64(2*lifecycleCount + 1400 + 4242), OutputRows: int64(processed)})
	checkpointStorage, err := scaletest.CaptureStorage(ctx, database, "after-retention")
	if err != nil {
		fail(err)
	}
	evidence.Resources.StorageCheckpoints = append(evidence.Resources.StorageCheckpoints, checkpointStorage)
	if checkpointStorage.DatabaseBytes > evidence.Resources.DatabaseMaxBytes {
		evidence.Resources.DatabaseMaxBytes = checkpointStorage.DatabaseBytes
	}
	var riceAudit int64
	if err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE object_type='rice_proposal'`).Scan(&riceAudit); err != nil {
		fail(err)
	}
	if riceAudit != 18 {
		fail(fmt.Errorf("RICE audit rows = %d, want 18", riceAudit))
	}
	evidence.Dataset.Counts["postVerificationRiceAuditRows"] = riceAudit
	save()
}

func independentRiceScaleReach(ctx context.Context, database *db.DB, scope, orgID, population string, asOf time.Time) (int64, error) {
	start := asOf.Add(-24 * time.Hour)
	query := ""
	args := []any{start, asOf}
	switch population {
	case "active_users":
		query = `SELECT count(DISTINCT actor_subject) FROM adoption_activity_facts WHERE kind='user_activity' AND occurred_at>=$1 AND occurred_at<$2`
	case "active_clusters":
		query = `SELECT count(DISTINCT cluster_id) FROM adoption_activity_facts WHERE kind='managed_operation' AND cluster_id IS NOT NULL AND cluster_id<>'' AND occurred_at>=$1 AND occurred_at<$2`
	case "active_organizations":
		if scope == "organization" {
			query = `SELECT CASE WHEN EXISTS(SELECT 1 FROM adoption_activity_facts WHERE kind IN ('user_activity','managed_operation') AND occurred_at>=$1 AND occurred_at<$2`
		} else {
			query = `SELECT count(*) FROM organizations o WHERE o.status='active' AND EXISTS(SELECT 1 FROM adoption_activity_facts f WHERE f.org_id=o.id AND f.kind IN ('user_activity','managed_operation') AND f.occurred_at>=$1 AND f.occurred_at<$2)`
		}
	}
	if scope == "organization" {
		if population == "active_organizations" {
			query += ` AND org_id=$3) THEN 1 ELSE 0 END`
		} else {
			query += ` AND org_id=$3`
		}
		args = append(args, orgID)
	}
	var value int64
	err := database.Pool.QueryRow(ctx, query, args...).Scan(&value)
	return value, err
}

func scaleRiceOneHistoryHash(t *testing.T, store *Store, item scaleRiceProposal) string {
	t.Helper()
	proposal, err := store.Get(context.Background(), item.scope, item.orgID, item.proposal.ID)
	if err != nil {
		t.Fatal(err)
	}
	revisions, _, err := store.RevisionsPage(context.Background(), item.scope, item.orgID, item.proposal.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(map[string]any{"proposal": proposal, "revisions": revisions})
	return fmt.Sprintf("%x", sha256.Sum256(encoded))
}

func scaleRiceHistoryHash(t *testing.T, store *Store, items []scaleRiceProposal) string {
	t.Helper()
	parts := map[string]string{}
	for _, item := range items {
		parts[item.proposal.ID.String()] = scaleRiceOneHistoryHash(t, store, item)
	}
	encoded, _ := json.Marshal(parts)
	return fmt.Sprintf("%x", sha256.Sum256(encoded))
}

type scaleRiceTenantResolver struct{}

func (scaleRiceTenantResolver) GetTenant(context.Context, string) (*types.Organization, error) {
	return &types.Organization{ID: scaletest.RICEOrgID, Slug: "scale-050", DisplayName: "Scale"}, nil
}

type scaleRiceSemantic struct{}

func (scaleRiceSemantic) Check(context.Context, authz.CheckRequest) (bool, error) { return true, nil }
func (scaleRiceSemantic) BatchCheck(context.Context, authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	return nil, nil
}

type scaleRicePlatform struct{}

func (scaleRicePlatform) Check(_ context.Context, _, relation, object string) (bool, error) {
	return relation == authz.RelationOrgCreator && object == authz.ObjectPlatform, nil
}
func (scaleRicePlatform) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}

type scaleRiceIdentityValidator struct{}

func (scaleRiceIdentityValidator) Validate(context.Context, string) (*authn.Identity, error) {
	return &authn.Identity{Subject: "scale-api", Organizations: []string{"scale-050"}, ActorClass: types.ActorClassHuman}, nil
}

func runRiceScaleHTTP(store *Store, profiles []scaleRiceProposal, profile string) ([]scaletest.Latency, error) {
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), scaleRiceIdentityValidator{}, nil)
	auth := adoption.Authorization{Tenants: scaleRiceTenantResolver{}, Semantic: scaleRiceSemantic{}, Platform: scaleRicePlatform{}}
	NewHandler(store, auth).RegisterRoutes(api)
	orgID := profiles[0].proposal.ID
	instanceID := profiles[3].proposal.ID
	checks := []struct{ operation, scope, path string }{
		{"rice-org-list", "organization", "/api/v1/tenants/scale-050/rice-proposals?limit=100"},
		{"rice-platform-list", "instance", "/api/v1/platform/rice-proposals?limit=100"},
		{"rice-org-item", "organization", "/api/v1/tenants/scale-050/rice-proposals/" + orgID.String()},
		{"rice-platform-item", "instance", "/api/v1/platform/rice-proposals/" + instanceID.String()},
		{"rice-org-revisions", "organization", "/api/v1/tenants/scale-050/rice-proposals/" + orgID.String() + "/revisions?limit=100"},
		{"rice-platform-revisions", "instance", "/api/v1/platform/rice-proposals/" + instanceID.String() + "/revisions?limit=100"},
	}
	warmup, samples := 20, 200
	if profile == "smoke-v1" {
		warmup, samples = 2, 20
	}
	latencies := []scaletest.Latency{}
	for _, check := range checks {
		values := []float64{}
		for index := 0; index < warmup+samples; index++ {
			req := httptest.NewRequest(http.MethodGet, check.path, nil)
			req.Header.Set("Authorization", "Bearer scale-token")
			response := httptest.NewRecorder()
			started := time.Now()
			router.ServeHTTP(response, req)
			if response.Code != http.StatusOK {
				return latencies, fmt.Errorf("%s returned %d: %s", check.operation, response.Code, response.Body.String())
			}
			var document any
			if err := json.NewDecoder(bytes.NewReader(response.Body.Bytes())).Decode(&document); err != nil {
				return latencies, err
			}
			if err := riceRejectPrivateJSON(document, "$"); err != nil {
				return latencies, err
			}
			if index >= warmup {
				values = append(values, float64(time.Since(started))/float64(time.Millisecond))
			}
		}
		latencies = append(latencies, scaletest.SummarizeLatency(check.operation, check.scope, "current", values, warmup, 250, 500))
	}
	return latencies, nil
}

func riceRejectPrivateJSON(value any, path string) error {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			normalized := strings.ToLower(strings.ReplaceAll(key, "_", ""))
			switch normalized {
			case "actorsubject", "actor", "userid", "email", "activitytimeline", "usertimeline", "auditpayload", "actorclass":
				return fmt.Errorf("private RICE response field %s/%s", path, key)
			}
			if err := riceRejectPrivateJSON(child, path+"/"+key); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range typed {
			if err := riceRejectPrivateJSON(child, path); err != nil {
				return err
			}
		}
	}
	return nil
}
