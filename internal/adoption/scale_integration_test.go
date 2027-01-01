//go:build integration && adoption_scale

package adoption

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/adoption/scaletest"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/planlimits"
)

// TestAdoptionMillionFactLifecycle is an explicit offline benchmark. It never
// runs in ordinary unit/integration suites; use scripts/adoption-scale.sh.
func TestAdoptionMillionFactLifecycle(t *testing.T) {
	ctx := context.Background()
	database, config, err := scaletest.OpenDatabase(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	profile := scaletest.MillionProfile()
	if config.Profile == "smoke-v1" {
		profile = scaletest.SmokeProfile()
	}
	wallStarted := time.Now().UTC()
	asOf := wallStarted.Add(-2 * time.Hour).Truncate(5 * time.Minute)
	if asOf.Hour() == 0 && asOf.Minute() == 0 {
		asOf = asOf.Add(5 * time.Minute)
	}
	evidence := scaletest.NewEvidence(config, os.Getenv("ADOPTION_SCALE_COMMIT"), os.Getenv("ADOPTION_SCALE_CLEAN") == "true", asOf)
	service := NewService(NewStore(database), planlimits.NewEvaluator(scalePlanProvider{}, ""))
	run := &scaleAdoptionRun{t: t, ctx: ctx, database: database, store: NewStore(database), service: service,
		profile: profile, asOf: asOf, evidence: evidence}
	t.Cleanup(func() {
		if t.Failed() {
			run.evidence.Run.Status = "FAIL"
			if run.evidence.Run.FailedPhase == "" {
				run.evidence.Run.FailedPhase = run.currentPhase
			}
		}
		run.saveEvidence()
		database.Close()
	})

	run.phase("seed-current-state", func() error { return seedScaleCurrentState(ctx, database, asOf) })
	run.phase("seed-initial-sources", func() error {
		count, err := seedScaleSources(ctx, database, profile, asOf, func(record scaletest.SourceRecord) bool { return record.Arrival == "initial" })
		if err != nil {
			return err
		}
		want := int64(profile.Total * 95 / 100)
		if count != want {
			return fmt.Errorf("initial source rows = %d, want %d", count, want)
		}
		run.evidence.Dataset.Counts["initialSourceRows"] = count
		return seedScaleArchiveDuplicates(ctx, database, profile.Duplicates)
	})
	run.phase("seed-narrow-and-negative-controls", func() error {
		if err := seedScaleNegativeAudit(ctx, database, profile, asOf); err != nil {
			return err
		}
		if err := seedScaleNarrow(ctx, database, profile, asOf); err != nil {
			return err
		}
		return runScaleNegativeControls(ctx, run.store, profile, asOf)
	})
	run.captureStorage("after-seed")
	run.phase("bounded-initial-backfill", func() error {
		result, err := runBoundedScaleBackfill(ctx, run.store, BackfillRequest{From: asOf.Add(-35 * 24 * time.Hour), To: asOf,
			Batch: 500, UseIncrementalCursor: true}, 2500)
		if err != nil {
			return err
		}
		want := profile.Total * 95 / 100
		if !result.Complete || result.Facts != want {
			return fmt.Errorf("initial backfill = %+v, want complete with %d facts", result, want)
		}
		run.evidence.Dataset.Counts["initialAuditFirstFacts"] = int64(result.Facts)
		return nil
	})
	run.phase("previous-and-current-publication", func() error { return run.publish(asOf) })
	run.captureStorage("after-initial-publication")
	run.phase("clean-correctness", run.cleanCorrectness)
	run.phase("fixed-read-latency", func() error {
		latencies, err := runScaleHTTPVerification(ctx, database, run.service, profile, asOf)
		run.evidence.Latency = append(run.evidence.Latency, latencies...)
		if err != nil {
			return err
		}
		for _, latency := range latencies {
			if latency.Status != "PASS" {
				return fmt.Errorf("latency budget failed for %s/%s: p95=%.3fms p99=%.3fms", latency.Operation, latency.Window, latency.P95MS, latency.P99MS)
			}
		}
		return nil
	})
	run.phase("freshness-stale-fault", run.staleFault)
	run.phase("late-and-duplicate-repair", run.lateRepair)
	run.phase("ten-incremental-passes", run.incrementalPasses)
	run.phase("unknown-attribution", run.unknownAttribution)
	run.phase("read-only-verification", run.readOnlyVerification)
	run.captureStorage("after-verification")
	run.phase("clean-rice-checkpoint", run.cleanRICECheckpoint)
	run.captureStorage("clean-rice-checkpoint")
}

type scaleAdoptionRun struct {
	t            *testing.T
	ctx          context.Context
	database     *db.DB
	store        *Store
	service      *Service
	profile      scaletest.Profile
	asOf         time.Time
	evidence     scaletest.Evidence
	currentPhase string
}

func (r *scaleAdoptionRun) phase(id string, fn func() error) {
	r.currentPhase = id
	started := time.Now().UTC()
	err := fn()
	elapsed := time.Since(started)
	if err == nil {
		var budget time.Duration
		switch id {
		case "seed-initial-sources":
			budget = 10 * time.Minute
		case "bounded-initial-backfill", "read-only-verification":
			budget = 30 * time.Minute
		case "previous-and-current-publication":
			budget = 10 * time.Minute
		}
		if budget > 0 && elapsed > budget {
			err = fmt.Errorf("phase budget exceeded: %s > %s", elapsed, budget)
		}
	}
	phase := scaletest.Phase{ID: id, Status: "PASS", StartedAt: started, FinishedAt: time.Now().UTC()}
	phase.DurationMS = elapsed.Milliseconds()
	if err != nil {
		phase.Status = "FAIL"
		phase.ErrorCode = "phase_failed"
		r.evidence.Run.Status = "FAIL"
		r.evidence.Run.FailedPhase = id
	}
	r.evidence.Phases = append(r.evidence.Phases, phase)
	r.saveEvidence()
	if err != nil {
		r.t.Fatalf("%s: %v", id, err)
	}
}

func (r *scaleAdoptionRun) saveEvidence() {
	r.evidence.Run.FinishedAt = time.Now().UTC()
	r.evidence.Resources.GoPeakRSSBytes = scaletest.ProcessPeakRSSBytes()
	if err := scaletest.WriteEvidence(r.configPath(), r.evidence); err != nil {
		r.t.Errorf("write scale evidence: %v", err)
	}
}

func (r *scaleAdoptionRun) configPath() string {
	return os.Getenv("ADOPTION_SCALE_OUTPUT_DIR") + "/run.json"
}

func (r *scaleAdoptionRun) check(id string, expected, actual any) error {
	phase := r.currentPhase
	if !reflect.DeepEqual(expected, actual) {
		r.evidence.Checks = append(r.evidence.Checks, scaletest.Check{ID: id, Status: "FAIL", Expected: fmt.Sprint(expected), Actual: fmt.Sprint(actual), Phase: phase})
		return fmt.Errorf("%s: got %v, want %v", id, actual, expected)
	}
	r.evidence.Checks = append(r.evidence.Checks, scaletest.Check{ID: id, Status: "PASS", Expected: fmt.Sprint(expected), Actual: fmt.Sprint(actual), Phase: phase})
	return nil
}

func (r *scaleAdoptionRun) captureStorage(id string) {
	checkpoint, err := scaletest.CaptureStorage(r.ctx, r.database, id)
	if err != nil {
		r.t.Errorf("capture %s storage: %v", id, err)
		return
	}
	r.evidence.Resources.StorageCheckpoints = append(r.evidence.Resources.StorageCheckpoints, checkpoint)
	if checkpoint.DatabaseBytes > r.evidence.Resources.DatabaseMaxBytes {
		r.evidence.Resources.DatabaseMaxBytes = checkpoint.DatabaseBytes
	}
}

func (r *scaleAdoptionRun) publish(asOf time.Time) error {
	previous := asOf.Add(-24 * time.Hour)
	previousStarted := time.Now()
	if err := r.store.Refresh(r.ctx, previous); err != nil {
		return err
	}
	previousLatency := scaletest.SummarizeLatency("initial-previous-refresh", "instance", "24h",
		[]float64{float64(time.Since(previousStarted)) / float64(time.Millisecond)}, 0, 300000, 300000)
	r.evidence.Latency = append(r.evidence.Latency, previousLatency)
	if previousLatency.Status != "PASS" {
		return fmt.Errorf("initial previous refresh exceeded five minutes: %.3fms", previousLatency.MaxMS)
	}
	states, err := r.service.FeatureStates(r.ctx)
	if err != nil {
		return err
	}
	if err := r.store.PublishFeatureStates(r.ctx, previous, states); err != nil {
		return err
	}
	currentStarted := time.Now()
	generation, err := r.store.RefreshWithGeneration(r.ctx, asOf)
	if err != nil {
		return err
	}
	currentLatency := scaletest.SummarizeLatency("initial-current-refresh", "instance", "24h",
		[]float64{float64(time.Since(currentStarted)) / float64(time.Millisecond)}, 0, 300000, 300000)
	r.evidence.Latency = append(r.evidence.Latency, currentLatency)
	if currentLatency.Status != "PASS" {
		return fmt.Errorf("initial current refresh exceeded five minutes: %.3fms", currentLatency.MaxMS)
	}
	if err := r.store.PublishFeatureStates(r.ctx, asOf, states); err != nil {
		return err
	}
	if err := r.store.PublishDaily(r.ctx, asOf, states); err != nil {
		return err
	}
	if err := r.store.PublishRefreshSuccess(r.ctx, asOf, generation); err != nil {
		return err
	}
	return r.setLogicalFreshness(asOf)
}

func (r *scaleAdoptionRun) setLogicalFreshness(asOf time.Time) error {
	_, err := r.database.Pool.Exec(r.ctx, `UPDATE adoption_refresh_state SET last_attempt_at=$1,last_success_at=$1,source_watermark=$1,
		last_error_code='',updated_at=now() WHERE id=1`, asOf)
	return err
}

func (r *scaleAdoptionRun) cleanCorrectness() error {
	r.service.now = func() time.Time { return r.asOf.Add(time.Minute) }
	instance, err := r.store.Snapshot(r.ctx, ScopeInstance, "", Window24h, r.asOf)
	if err != nil {
		return err
	}
	if r.profile.Name == "million-v1" {
		if err := r.check("16-instance-distinct-users", int64(10000), instance.ActiveUsers); err != nil {
			return err
		}
		if err := r.check("03-instance-active-organizations", int64(100), instance.ActiveOrganizations); err != nil {
			return err
		}
		if err := r.check("04-actively-managed-clusters", int64(200), instance.ActivelyManagedClusters); err != nil {
			return err
		}
	}
	if err := r.check("02-separate-login-count", int64(40000/r.profile.Divisor), instance.Logins); err != nil {
		return err
	}
	var summedUsers int64
	if err := r.database.Pool.QueryRow(r.ctx, `SELECT sum(active_users) FROM adoption_rolling_aggregates
		WHERE scope='organization' AND window_key='24h' AND as_of=$1 AND rule_version=$2`, r.asOf, RuleVersion).Scan(&summedUsers); err != nil {
		return err
	}
	if r.profile.Name == "million-v1" {
		if err := r.check("16-org-count-sum-is-not-instance", int64(13000), summedUsers); err != nil {
			return err
		}
		for org, want := range map[int]int64{96: 0, 97: 1, 98: 4, 99: 5} {
			snapshot, err := r.store.Snapshot(r.ctx, ScopeOrganization, scaletest.OrgID(org), Window24h, r.asOf)
			if err != nil {
				return err
			}
			if err := r.check(fmt.Sprintf("08-cohort-%d-users", org), want, snapshot.ActiveUsers); err != nil {
				return err
			}
			if err := r.check(fmt.Sprintf("08-cohort-%d-flag", org), want > 0 && want < 5, IsSmallCohort(snapshot.ActiveUsers)); err != nil {
				return err
			}
		}
	}
	current, err := r.store.CurrentClusters(r.ctx, ScopeInstance, "", Window24h, r.asOf.Add(time.Minute))
	if err != nil {
		return err
	}
	if err := r.check("04-current-cluster-states", []int64{200, 140, 160}, []int64{current.Registered, current.CurrentlyConnected, current.RecentlyActive}); err != nil {
		return err
	}
	if r.profile.Name == "million-v1" {
		for feature, want := range map[string][3]int64{
			FeatureDeployments: {100, 60, 50}, FeatureApprovals: {80, 40, 20}, FeatureFleetRollouts: {60, 30, 10},
		} {
			snapshot, err := r.store.FeatureSnapshot(r.ctx, ScopeInstance, "", feature, Window24h, r.asOf)
			if err != nil {
				return err
			}
			got := [3]int64{snapshot.EligibleOrganizations, snapshot.ConfiguredOrganizations, snapshot.UsingOrganizations}
			if err := r.check("05-feature-"+feature, want, got); err != nil {
				return err
			}
		}
	}
	view, err := r.service.Snapshot(r.ctx, ScopeInstance, "", Window24h)
	if err != nil {
		return err
	}
	if err := r.check("12-fresh-current-view", "fresh", view.Meta.RefreshStatus); err != nil {
		return err
	}
	if err := r.check("17-previous-window-trend", "ok", view.ActiveUsers.Trend.Status); err != nil {
		return err
	}
	for _, scope := range []string{ScopeOrganization, ScopeInstance} {
		orgID := ""
		if scope == ScopeOrganization {
			orgID = scaletest.RICEOrgID
		}
		dora, err := r.service.DORA(r.ctx, scope, orgID, r.asOf.Format("2006-01"))
		if err != nil {
			return err
		}
		if dora.Status != "unknown" || dora.Reason != "no_reviewed_result" || dora.ChangeLeadTimeHours != nil || dora.DeploymentsPerWeek != nil ||
			dora.FailedDeploymentRecoveryHours != nil || dora.ChangeFailRate != nil || dora.DeploymentReworkRate != nil {
			return fmt.Errorf("DORA must remain unknown/no_reviewed_result with five nulls: %+v", dora)
		}
	}
	return nil
}

func (r *scaleAdoptionRun) staleFault() error {
	r.service.now = func() time.Time { return r.asOf.Add(6 * time.Minute) }
	view, err := r.service.Snapshot(r.ctx, ScopeOrganization, scaletest.RICEOrgID, Window24h)
	if err != nil {
		return err
	}
	if view.Meta.RefreshStatus != "stale" || view.ActiveUsers.Status != "unknown" || view.ActiveUsers.Value == nil || view.ActiveUsers.Reason != "stale" {
		return fmt.Errorf("stale view lost status/last-good semantics: %+v", view)
	}
	if _, err := r.service.EvaluateReach(r.ctx, ScopeOrganization, scaletest.RICEOrgID, "active_users", Window24h); !errors.Is(err, ErrAggregateUnavailable) {
		return fmt.Errorf("stale Reach error = %v, want ErrAggregateUnavailable", err)
	}
	if err := r.store.PublishRefreshFailure(r.ctx, "scale_injected_failure"); err != nil {
		return err
	}
	state, err := r.store.RefreshState(r.ctx)
	if err != nil {
		return err
	}
	if state.LastSuccessAt == nil || !state.LastSuccessAt.Equal(r.asOf) || state.SourceWatermark == nil || !state.SourceWatermark.Equal(r.asOf) {
		return fmt.Errorf("failed refresh replaced last-good metadata: %+v", state)
	}
	r.service.now = func() time.Time { return r.asOf.Add(time.Minute) }
	return r.setLogicalFreshness(r.asOf)
}

func (r *scaleAdoptionRun) lateRepair() error {
	count, err := seedScaleSources(r.ctx, r.database, r.profile, r.asOf, func(record scaletest.SourceRecord) bool { return record.Arrival == "late" })
	if err != nil {
		return err
	}
	if count != int64(30000/r.profile.Divisor) {
		return fmt.Errorf("late source rows = %d", count)
	}
	result, err := r.store.Backfill(r.ctx, BackfillRequest{From: r.asOf.Add(-35 * 24 * time.Hour), To: r.asOf,
		Batch: 500, MaxBatches: 2500, UseIncrementalCursor: true, Reconcile: true})
	if err != nil {
		return err
	}
	if !result.Complete || result.Facts != 30000/r.profile.Divisor {
		return fmt.Errorf("late reconciliation = %+v, want %d new facts", result, 30000/r.profile.Divisor)
	}
	state, err := r.store.RefreshState(r.ctx)
	if err != nil || !state.RepairPending {
		return fmt.Errorf("late facts did not mark repair pending: %+v err=%v", state, err)
	}
	generation, err := r.store.RefreshWithGeneration(r.ctx, r.asOf)
	if err != nil {
		return err
	}
	states, err := r.service.FeatureStates(r.ctx)
	if err != nil {
		return err
	}
	if err := r.store.PublishFeatureStates(r.ctx, r.asOf, states); err != nil {
		return err
	}
	if err := r.store.PublishDaily(r.ctx, r.asOf, states); err != nil {
		return err
	}
	if err := r.store.PublishRefreshSuccess(r.ctx, r.asOf, generation); err != nil {
		return err
	}
	return r.setLogicalFreshness(r.asOf)
}

func (r *scaleAdoptionRun) incrementalPasses() error {
	samples := []float64{}
	for pass := 0; pass < 10; pass++ {
		started := time.Now()
		count, err := seedScaleSources(r.ctx, r.database, r.profile, r.asOf, func(record scaletest.SourceRecord) bool {
			return record.Arrival == "arriving" && record.ArrivalBucket == pass
		})
		if err != nil {
			return err
		}
		want := 2000 / r.profile.Divisor
		if count != int64(want) {
			return fmt.Errorf("arrival pass %d rows = %d, want %d", pass, count, want)
		}
		to := r.asOf.Add(time.Duration(pass+1) * 5 * time.Minute)
		result, err := r.store.Backfill(r.ctx, BackfillRequest{From: r.asOf.Add(-35 * 24 * time.Hour), To: to,
			Batch: 500, MaxBatches: 100, UseIncrementalCursor: true})
		if err != nil {
			return err
		}
		if !result.Complete || result.Facts != want {
			return fmt.Errorf("arrival pass %d backfill = %+v, want %d", pass, result, want)
		}
		generation, err := r.store.RefreshWithGeneration(r.ctx, to)
		if err != nil {
			return err
		}
		states, err := r.service.FeatureStates(r.ctx)
		if err != nil {
			return err
		}
		if err := r.store.PublishFeatureStates(r.ctx, to, states); err != nil {
			return err
		}
		if err := r.store.PublishDaily(r.ctx, to, states); err != nil {
			return err
		}
		if err := r.store.PublishRefreshSuccess(r.ctx, to, generation); err != nil {
			return err
		}
		if err := r.setLogicalFreshness(to); err != nil {
			return err
		}
		samples = append(samples, float64(time.Since(started))/float64(time.Millisecond))
	}
	latency := scaletest.SummarizeLatency("incremental-refresh", "instance", "5m", samples, 0, 60000, 120000)
	r.evidence.Latency = append(r.evidence.Latency, latency)
	if latency.Status != "PASS" {
		return fmt.Errorf("incremental latency p95/p99 = %.3f/%.3fms", latency.P95MS, latency.P99MS)
	}
	return nil
}

func (r *scaleAdoptionRun) unknownAttribution() error {
	asOf := r.asOf.Add(50 * time.Minute)
	if err := seedScaleUnknown(r.ctx, r.database, r.profile, asOf); err != nil {
		return err
	}
	result, err := r.store.Backfill(r.ctx, BackfillRequest{From: r.asOf.Add(-35 * 24 * time.Hour), To: asOf,
		Batch: 500, MaxBatches: 2500, UseIncrementalCursor: true, Reconcile: true})
	if err != nil {
		return err
	}
	if !result.Complete || result.Facts != 0 {
		return fmt.Errorf("unknown attribution produced canonical facts: %+v", result)
	}
	r.service.now = func() time.Time { return asOf.Add(time.Minute) }
	for _, check := range []struct{ scope, org string }{{ScopeOrganization, scaletest.OrgID(90)}, {ScopeInstance, ""}} {
		view, err := r.service.Snapshot(r.ctx, check.scope, check.org, Window24h)
		if err != nil {
			return err
		}
		if view.ActiveUsers.Status != "unknown" || view.ActiveUsers.Reason != "actor_class_unknown" {
			return fmt.Errorf("unknown attribution %s = %+v", check.scope, view.ActiveUsers)
		}
	}
	var gaps int
	if err := r.database.Pool.QueryRow(r.ctx, `SELECT count(*) FROM adoption_coverage_gaps WHERE reason='actor_class_unknown'`).Scan(&gaps); err != nil {
		return err
	}
	if err := r.check("07-unknown-attribution-gap-count", r.profile.Unknown, gaps); err != nil {
		return err
	}
	encoded, _ := json.Marshal(map[string]any{"reason": "actor_class_unknown", "gaps": gaps, "asOf": asOf})
	r.evidence.Dataset.UnknownEvidenceHash = fmt.Sprintf("%x", sha256.Sum256(encoded))
	return nil
}

func (r *scaleAdoptionRun) readOnlyVerification() error {
	before, err := scaleProjectionFingerprint(r.ctx, r.database)
	if err != nil {
		return err
	}
	asOf := r.asOf.Add(50 * time.Minute)
	result, err := r.store.Backfill(r.ctx, BackfillRequest{From: r.asOf.Add(-35 * 24 * time.Hour), To: asOf,
		Batch: 500, MaxBatches: 2500, Verify: true})
	if err != nil {
		return err
	}
	if !result.Complete || result.Mismatches != 0 {
		diagnostics, diagnosticErr := scaleVerificationDiagnostics(r.ctx, r.database)
		if diagnosticErr != nil {
			diagnostics = diagnosticErr.Error()
		}
		return fmt.Errorf("read-only verification complete=%t mismatches=%d batches=%d; %s", result.Complete, result.Mismatches, result.Batches, diagnostics)
	}
	after, err := scaleProjectionFingerprint(r.ctx, r.database)
	if err != nil {
		return err
	}
	return r.check("13-verify-is-read-only", before, after)
}

func scaleProjectionFingerprint(ctx context.Context, database *db.DB) (string, error) {
	var facts, buckets, cursors, generation int64
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM adoption_activity_facts),(SELECT count(*) FROM adoption_activity_buckets),
		(SELECT count(*) FROM adoption_ingest_cursors),(SELECT fact_generation FROM adoption_refresh_state WHERE id=1)`).
		Scan(&facts, &buckets, &cursors, &generation); err != nil {
		return "", err
	}
	return fmt.Sprintf("facts=%d buckets=%d cursors=%d generation=%d", facts, buckets, cursors, generation), nil
}

func scaleVerificationDiagnostics(ctx context.Context, database *db.DB) (string, error) {
	var rollingIncomplete, featureIncomplete int
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM adoption_rolling_aggregates WHERE NOT complete),
		(SELECT count(*) FROM adoption_feature_rolling WHERE NOT complete)`).Scan(&rollingIncomplete, &featureIncomplete); err != nil {
		return "", err
	}
	rows, err := database.Pool.Query(ctx, `SELECT scope,org_id,window_key,feature,as_of FROM adoption_feature_rolling WHERE NOT complete
		ORDER BY scope,org_id,window_key,feature,as_of LIMIT 10`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	samples := []string{}
	for rows.Next() {
		var scope, orgID, window, feature string
		var asOf time.Time
		if err := rows.Scan(&scope, &orgID, &window, &feature, &asOf); err != nil {
			return "", err
		}
		samples = append(samples, fmt.Sprintf("%s/%s/%s/%s@%s", scope, orgID, window, feature, asOf.Format(time.RFC3339)))
	}
	return fmt.Sprintf("incomplete rolling=%d feature=%d samples=%v", rollingIncomplete, featureIncomplete, samples), rows.Err()
}

func (r *scaleAdoptionRun) cleanRICECheckpoint() error {
	if err := resetScaleUnknown(r.ctx, r.database, r.profile.Unknown); err != nil {
		return err
	}
	runner := NewRunner(r.store, r.service, time.Minute, 500)
	runnerStarted := time.Now()
	if err := runner.RunOnce(r.ctx); err != nil {
		return err
	}
	runnerLatency := scaletest.SummarizeLatency("runner-full-pass", "instance", "5m",
		[]float64{float64(time.Since(runnerStarted)) / float64(time.Millisecond)}, 0, 300000, 300000)
	r.evidence.Latency = append(r.evidence.Latency, runnerLatency)
	if runnerLatency.Status != "PASS" {
		return fmt.Errorf("runner full pass exceeded five minutes: %.3fms", runnerLatency.MaxMS)
	}
	// Advance to the latest actual boundary after the runner finishes. Using a
	// pre-run truncated timestamp can cross the five-minute freshness boundary
	// before the six Reach evaluations complete.
	checkpoint := time.Now().UTC().Truncate(5 * time.Minute)
	if checkpoint.Before(r.asOf.Add(50*time.Minute)) || !checkpoint.Before(r.asOf.Add(6*time.Hour)) {
		return fmt.Errorf("C_RICE %s outside stability guard relative to A0 %s", checkpoint, r.asOf)
	}
	generation, err := r.store.RefreshWithGeneration(r.ctx, checkpoint)
	if err != nil {
		return err
	}
	states, err := r.service.FeatureStates(r.ctx)
	if err != nil {
		return err
	}
	if err := r.store.PublishFeatureStates(r.ctx, checkpoint, states); err != nil {
		return err
	}
	if err := r.store.PublishDaily(r.ctx, checkpoint, states); err != nil {
		return err
	}
	if err := r.store.PublishRefreshSuccess(r.ctx, checkpoint, generation); err != nil {
		return err
	}
	state, err := r.store.RefreshState(r.ctx)
	if err != nil {
		return err
	}
	if state.SourceWatermark == nil || !state.SourceWatermark.Equal(checkpoint) || state.CoverageStart == nil || state.CoverageStart.After(checkpoint.Add(-30*24*time.Hour)) ||
		state.RepairPending || state.LastErrorCode != "" {
		return fmt.Errorf("clean RICE checkpoint state = %+v", state)
	}
	var gaps, repairs int
	if err := r.database.Pool.QueryRow(r.ctx, `SELECT (SELECT count(*) FROM adoption_coverage_gaps),(SELECT count(*) FROM adoption_repair_windows)`).Scan(&gaps, &repairs); err != nil {
		return err
	}
	if gaps != 0 || repairs != 0 {
		return fmt.Errorf("clean RICE checkpoint gaps/repairs = %d/%d", gaps, repairs)
	}
	r.service.now = time.Now
	for _, scope := range []string{ScopeOrganization, ScopeInstance} {
		orgID := ""
		if scope == ScopeOrganization {
			orgID = scaletest.RICEOrgID
		}
		for _, population := range []string{"active_users", "active_organizations", "active_clusters"} {
			expected, err := independentScaleReach(r.ctx, r.database, scope, orgID, population, checkpoint)
			if err != nil {
				return err
			}
			evaluation, err := r.service.EvaluateReach(r.ctx, scope, orgID, population, Window24h)
			if err != nil {
				return err
			}
			if err := r.check(fmt.Sprintf("09-rice-%s-%s", scope, population), expected, evaluation.Value); err != nil {
				return err
			}
			r.evidence.Dataset.Counts[fmt.Sprintf("reach.%s.%s", scope, population)] = expected
		}
	}
	if r.profile.Name == "million-v1" {
		for _, check := range []struct {
			key  string
			want int64
		}{{"reach.instance.active_users", 10000}, {"reach.instance.active_organizations", 100}, {"reach.instance.active_clusters", 200}} {
			if err := r.check("09-clean-"+check.key, check.want, r.evidence.Dataset.Counts[check.key]); err != nil {
				return err
			}
		}
	}
	var auditFirst, narrow int64
	if err := r.database.Pool.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM adoption_activity_facts WHERE source IN ('audit_hot','audit_archive','outbox')),
		(SELECT count(*) FROM adoption_activity_facts WHERE source='server_activity')`).Scan(&auditFirst, &narrow); err != nil {
		return err
	}
	if err := r.check("15-exact-audit-first-count", int64(r.profile.Total), auditFirst); err != nil {
		return err
	}
	if err := r.check("15-separate-narrow-count", int64(r.profile.Narrow), narrow); err != nil {
		return err
	}
	r.evidence.Dataset.CleanRICEAsOf = checkpoint
	return nil
}

func independentScaleReach(ctx context.Context, database *db.DB, scope, orgID, population string, asOf time.Time) (int64, error) {
	start := asOf.Add(-24 * time.Hour)
	query := ""
	args := []any{start, asOf}
	switch population {
	case "active_users":
		query = `SELECT count(DISTINCT actor_subject) FROM adoption_activity_facts WHERE kind='user_activity' AND occurred_at>=$1 AND occurred_at<$2`
	case "active_clusters":
		query = `SELECT count(DISTINCT cluster_id) FROM adoption_activity_facts WHERE kind='managed_operation' AND cluster_id IS NOT NULL AND cluster_id<>'' AND occurred_at>=$1 AND occurred_at<$2`
	case "active_organizations":
		if scope == ScopeOrganization {
			query = `SELECT CASE WHEN EXISTS(SELECT 1 FROM adoption_activity_facts WHERE kind IN ('user_activity','managed_operation') AND occurred_at>=$1 AND occurred_at<$2`
		} else {
			query = `SELECT count(*) FROM organizations o WHERE o.status='active' AND EXISTS(SELECT 1 FROM adoption_activity_facts f WHERE f.org_id=o.id AND f.kind IN ('user_activity','managed_operation') AND f.occurred_at>=$1 AND f.occurred_at<$2)`
		}
	default:
		return 0, fmt.Errorf("unknown Reach population %q", population)
	}
	if scope == ScopeOrganization {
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

func runBoundedScaleBackfill(ctx context.Context, store *Store, request BackfillRequest, capBatches int) (BackfillResult, error) {
	combined := BackfillResult{}
	request.MaxBatches = 7
	for combined.Batches < capBatches {
		result, err := store.Backfill(ctx, request)
		if err != nil {
			return combined, err
		}
		combined.Batches += result.Batches
		combined.Facts += result.Facts
		combined.Mismatches += result.Mismatches
		combined.Complete = result.Complete
		if result.Complete {
			return combined, nil
		}
		if result.Batches == 0 {
			return combined, fmt.Errorf("bounded backfill made no progress")
		}
		request.MaxBatches = 100
		if remaining := capBatches - combined.Batches; request.MaxBatches > remaining {
			request.MaxBatches = remaining
		}
	}
	return combined, fmt.Errorf("bounded backfill exceeded %d batches", capBatches)
}
