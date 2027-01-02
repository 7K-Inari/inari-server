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
	wallStarted := time.Now().UTC()
	database, config, err := scaletest.OpenDatabase(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	profile := scaletest.MillionProfile()
	if config.Profile == "smoke-v1" {
		profile = scaletest.SmokeProfile()
	}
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

	preflightFinished := time.Now().UTC()
	scaletest.PutPhase(&run.evidence, scaletest.Phase{ID: "preflight-disposable-database", Status: "PASS", StartedAt: wallStarted,
		FinishedAt: preflightFinished, DurationMS: preflightFinished.Sub(wallStarted).Milliseconds(), Bounds: "emptyDatabase=true;schema=canonical-v1;databasePrefix=inari_adoption_scale_",
		MetricsRecorded: true, OutputRows: 1})
	run.phase("seed-current-state", func(phase *scaletest.Phase) error {
		if err := seedScaleCurrentState(ctx, database, asOf); err != nil {
			return err
		}
		return scaleCurrentStateCounts(ctx, database, phase)
	})
	run.phase("seed-initial-sources", func(phase *scaletest.Phase) error {
		count, err := seedScaleSources(ctx, database, profile, asOf, func(record scaletest.SourceRecord) bool { return record.Arrival == "initial" })
		if err != nil {
			return err
		}
		want := int64(profile.Total * 95 / 100)
		if count != want {
			return fmt.Errorf("initial source rows = %d, want %d", count, want)
		}
		run.evidence.Dataset.Counts["initialSourceRows"] = count
		duplicates, err := seedScaleArchiveDuplicates(ctx, database, profile.Duplicates)
		phase.InputRows = count
		phase.OutputRows = count + duplicates
		phase.DuplicateRows = 0
		run.evidence.Dataset.Counts["archiveDuplicateSourceRows"] = duplicates
		return err
	})
	run.phase("seed-narrow-and-negative-controls", func(phase *scaletest.Phase) error {
		if err := seedScaleNegativeAudit(ctx, database, profile, asOf); err != nil {
			return err
		}
		if err := seedScaleNarrow(ctx, database, profile, asOf); err != nil {
			return err
		}
		if err := runScaleNegativeControls(ctx, run.store, profile, asOf); err != nil {
			return err
		}
		phase.InputRows = int64(profile.Negative)
		phase.OutputRows = int64(profile.Narrow)
		phase.DuplicateRows = 0
		return nil
	})
	run.captureStorage("after-seed")
	run.phase("bounded-initial-backfill", func(phase *scaletest.Phase) error {
		from, to := asOf.Add(-35*24*time.Hour), asOf
		attempts, err := scaleSourceAttempts(ctx, database, from, to)
		if err != nil {
			return err
		}
		bounded, err := runBoundedScaleBackfill(ctx, run.store, BackfillRequest{From: from, To: to,
			Batch: 500, UseIncrementalCursor: true}, 2500)
		if err != nil {
			return err
		}
		result := bounded.Result
		want := profile.Total * 95 / 100
		if bounded.First.Complete || bounded.First.Batches != 7 || !result.Complete || result.Facts != want {
			return fmt.Errorf("initial backfill = %+v; first = %+v, want seven incomplete first batches and %d completed facts", result, bounded.First, want)
		}
		archiveDuplicates, err := scaleArchiveDuplicatePairs(ctx, database, from, to)
		if err != nil {
			return err
		}
		if archiveDuplicates != int64(profile.Duplicates) {
			return fmt.Errorf("archive duplicate attempts = %d, want %d", archiveDuplicates, profile.Duplicates)
		}
		phase.Batches = result.Batches
		phase.MaxBatches = 2500
		phase.OutputRows = int64(result.Facts)
		phase.DuplicateRows = archiveDuplicates
		run.recordAttempts(phase, attempts, false)
		run.evidence.Dataset.Counts["bounded-initial-backfill.audit_archive.duplicate"] = archiveDuplicates
		run.evidence.Dataset.Counts["initialAuditFirstFacts"] = int64(result.Facts)
		run.evidence.Dataset.Counts["initialBackfillInvocations"] = int64(bounded.Calls)
		return nil
	})
	run.phase("previous-and-current-publication", func(phase *scaletest.Phase) error {
		if err := run.publish(asOf); err != nil {
			return err
		}
		phase.OutputRows = 2
		return nil
	})
	run.captureStorage("after-initial-publication")
	run.phase("clean-correctness", run.cleanCorrectness)
	run.phase("fixed-read-latency", func(phase *scaletest.Phase) error {
		latencies, err := runScaleHTTPVerification(ctx, database, run.service, profile, asOf)
		run.evidence.Latency = append(run.evidence.Latency, latencies...)
		if err != nil {
			return err
		}
		for _, latency := range latencies {
			phase.InputRows += int64(latency.Warmup + latency.Samples)
			phase.OutputRows += int64(latency.Samples)
			if latency.Status != "PASS" {
				return fmt.Errorf("latency budget failed for %s/%s: p95=%.3fms p99=%.3fms", latency.Operation, latency.Window, latency.P95MS, latency.P99MS)
			}
		}
		return nil
	})
	run.phase("freshness-stale-fault", run.staleFault)
	run.phase("late-and-duplicate-repair", run.lateRepair)
	run.phase("bounded-outbox-duplicate-replay", run.duplicateReplay)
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

func (r *scaleAdoptionRun) phase(id string, fn func(*scaletest.Phase) error) {
	r.currentPhase = id
	started := time.Now().UTC()
	phase := scaletest.Phase{ID: id, Status: "PASS", StartedAt: started, Bounds: r.phaseBounds(id), MetricsRecorded: true}
	err := fn(&phase)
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
	phase.FinishedAt = time.Now().UTC()
	phase.DurationMS = elapsed.Milliseconds()
	if err != nil {
		phase.Status = "FAIL"
		phase.ErrorCode = "phase_failed"
		r.evidence.Run.Status = "FAIL"
		r.evidence.Run.FailedPhase = id
	}
	scaletest.PutPhase(&r.evidence, phase)
	r.saveEvidence()
	if err != nil {
		r.t.Fatalf("%s: %v", id, err)
	}
}

func (r *scaleAdoptionRun) phaseBounds(id string) string {
	switch id {
	case "seed-current-state":
		return "organizations=102;registeredClusters=200;excludedClusters=20"
	case "seed-initial-sources":
		return fmt.Sprintf("initialAuditFirst=%d;archiveDuplicates=%d", r.profile.Total*95/100, r.profile.Duplicates)
	case "seed-narrow-and-negative-controls":
		return fmt.Sprintf("narrowFacts=%d;loginReceipts=%d;negativeAttempts=%d", r.profile.Narrow, 50000/r.profile.Divisor, r.profile.Negative)
	case "bounded-initial-backfill":
		return fmt.Sprintf("from=%s;to=%s;batch=500;firstMax=7;resumeMax=100;cap=2500", r.asOf.Add(-35*24*time.Hour).Format(time.RFC3339), r.asOf.Format(time.RFC3339))
	case "previous-and-current-publication":
		return fmt.Sprintf("previous=%s;current=%s", r.asOf.Add(-24*time.Hour).Format(time.RFC3339), r.asOf.Format(time.RFC3339))
	case "clean-correctness", "fixed-read-latency":
		return "scopes=organization|instance;windows=24h|7d|30d;warmup=20;samples=200 (smoke=2/20)"
	case "freshness-stale-fault":
		return "lastSuccessAge=6m;restoreLastGood=true"
	case "late-and-duplicate-repair":
		return fmt.Sprintf("current=[%s,%s);previous=[%s,%s);batch=500", r.asOf.Add(-2*time.Hour).Format(time.RFC3339), r.asOf.Format(time.RFC3339), r.asOf.Add(-26*time.Hour).Format(time.RFC3339), r.asOf.Add(-24*time.Hour).Format(time.RFC3339))
	case "bounded-outbox-duplicate-replay":
		from, to, count := scaletest.OutboxReplayWindow(r.profile, r.asOf)
		return fmt.Sprintf("from=%s;to=%s;outboxRows=%d;batch=500;cap=500", from.Format(time.RFC3339), to.Format(time.RFC3339), count)
	case "ten-incremental-passes":
		return fmt.Sprintf("passes=10;factsPerPass=%d;batch=500;maxBatches=100", 2000/r.profile.Divisor)
	case "unknown-attribution":
		return fmt.Sprintf("unknownRows=%d;currentAndPreviousRanges=2h;batch=500", r.profile.Unknown)
	case "read-only-verification":
		return fmt.Sprintf("from=%s;to=%s;batch=500;maxBatches=2500;verify=true", r.asOf.Add(-35*24*time.Hour).Format(time.RFC3339), r.asOf.Add(50*time.Minute).Format(time.RFC3339))
	case "clean-rice-checkpoint":
		return "populations=active_users|active_organizations|active_clusters;scopes=organization|instance;window=24h"
	default:
		return "unspecified-scale-phase"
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

func (r *scaleAdoptionRun) recordAttempts(phase *scaletest.Phase, attempts map[string]scaleSourceAttempt, duplicates bool) {
	r.recordAttemptsForPrefix(phase, attempts, duplicates, r.currentPhase)
}

func (r *scaleAdoptionRun) recordAttemptsForPrefix(phase *scaletest.Phase, attempts map[string]scaleSourceAttempt, duplicates bool, prefix string) {
	for _, source := range []string{"audit_hot", "audit_archive", "outbox"} {
		attempt := attempts[source]
		phase.InputRows += attempt.InputRows
		r.evidence.Dataset.Counts[prefix+"."+source+".input"] += attempt.InputRows
		if duplicates {
			phase.DuplicateRows += attempt.DuplicateRows
			r.evidence.Dataset.Counts[prefix+"."+source+".duplicate"] += attempt.DuplicateRows
		}
	}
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

func (r *scaleAdoptionRun) cleanCorrectness(phase *scaletest.Phase) error {
	checkStart := len(r.evidence.Checks)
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
	phase.OutputRows = int64(len(r.evidence.Checks) - checkStart)
	return nil
}

func (r *scaleAdoptionRun) staleFault(phase *scaletest.Phase) error {
	r.service.now = func() time.Time { return r.asOf.Add(6 * time.Minute) }
	view, err := r.service.Snapshot(r.ctx, ScopeOrganization, scaletest.RICEOrgID, Window24h)
	if err != nil {
		return err
	}
	if view.Meta.RefreshStatus != "stale" || view.Meta.StaleReason != "stale" {
		return fmt.Errorf("stale view metadata = %+v", view.Meta)
	}
	if err := r.assertUnknownView(ScopeOrganization, scaletest.RICEOrgID, view, r.asOf, "stale"); err != nil {
		return err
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
	if err := r.setLogicalFreshness(r.asOf); err != nil {
		return err
	}
	phase.OutputRows = 1
	return nil
}

func (r *scaleAdoptionRun) assertUnknownView(scope, orgID string, view AdoptionView, asOf time.Time, reason string) error {
	baseline, err := r.store.Snapshot(r.ctx, scope, orgID, Window24h, asOf)
	if err != nil {
		return err
	}
	metrics := []struct {
		name     string
		baseline int64
		actual   CountMetric
	}{
		{"activeUsers", baseline.ActiveUsers, view.ActiveUsers},
		{"logins", baseline.Logins, view.Logins},
		{"activeOrganizations", baseline.ActiveOrganizations, view.ActiveOrganizations},
		{"activelyManagedClusters", baseline.ActivelyManagedClusters, view.Clusters.ActivelyManaged},
	}
	for _, item := range metrics {
		if item.actual.Status != "unknown" || item.actual.Reason != reason || item.actual.Value == nil || *item.actual.Value != item.baseline {
			return fmt.Errorf("%s unknown/last-good metric = %+v, want value %d and reason %s", item.name, item.actual, item.baseline, reason)
		}
		wantTrend := CountTrend{Status: "unknown", Reason: reason}
		if !reflect.DeepEqual(item.actual.Trend, wantTrend) {
			return fmt.Errorf("%s trend = %+v, want %+v", item.name, item.actual.Trend, wantTrend)
		}
	}
	for _, feature := range []string{FeatureDeployments, FeatureApprovals, FeatureFleetRollouts} {
		metric := findFeatureMetric(view.Features, feature)
		baselineFeature, err := r.store.FeatureSnapshot(r.ctx, scope, orgID, feature, Window24h, asOf)
		if err != nil {
			return err
		}
		if metric.Rate.Status != "unknown" || metric.Rate.Reason != reason || metric.Rate.Rate != nil || metric.Rate.Percentage != nil ||
			metric.Rate.Numerator != baselineFeature.UsingOrganizations || metric.Rate.Denominator != baselineFeature.EligibleOrganizations {
			return fmt.Errorf("feature %s unknown/rate semantics = %+v, want numerator/denominator %d/%d", feature, metric.Rate, baselineFeature.UsingOrganizations, baselineFeature.EligibleOrganizations)
		}
		wantTrend := RateTrend{Status: "unknown", Reason: reason}
		if !reflect.DeepEqual(metric.Rate.Trend, wantTrend) {
			return fmt.Errorf("feature %s trend = %+v, want %+v", feature, metric.Rate.Trend, wantTrend)
		}
	}
	return nil
}

func (r *scaleAdoptionRun) lateRepair(phase *scaletest.Phase) error {
	count, err := seedScaleSources(r.ctx, r.database, r.profile, r.asOf, func(record scaletest.SourceRecord) bool { return record.Arrival == "late" })
	if err != nil {
		return err
	}
	if count != int64(30000/r.profile.Divisor) {
		return fmt.Errorf("late source rows = %d", count)
	}
	ranges := []struct {
		name     string
		from, to time.Time
	}{
		{"current", r.asOf.Add(-2 * time.Hour), r.asOf},
		{"previous", r.asOf.Add(-26 * time.Hour), r.asOf.Add(-24 * time.Hour)},
	}
	for _, item := range ranges {
		attempts, err := scaleSourceAttempts(r.ctx, r.database, item.from, item.to)
		if err != nil {
			return err
		}
		result, err := r.store.Backfill(r.ctx, BackfillRequest{From: item.from, To: item.to,
			Batch: 500, MaxBatches: 2500, UseIncrementalCursor: true, Reconcile: true})
		if err != nil {
			return err
		}
		want := 15000 / r.profile.Divisor
		if !result.Complete || result.Facts != want {
			return fmt.Errorf("%s late reconciliation = %+v, want %d new facts", item.name, result, want)
		}
		phase.Batches += result.Batches
		phase.MaxBatches += 2500
		phase.OutputRows += int64(result.Facts)
		r.recordAttemptsForPrefix(phase, attempts, true, r.currentPhase+"."+item.name)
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

func (r *scaleAdoptionRun) duplicateReplay(phase *scaletest.Phase) error {
	from, to, replayRows := scaletest.OutboxReplayWindow(r.profile, r.asOf)
	attempts, err := scaleSourceAttempts(r.ctx, r.database, from, to)
	if err != nil {
		return err
	}
	wantOutbox := int64(replayRows)
	if attempts["outbox"].InputRows != wantOutbox || attempts["outbox"].DuplicateRows != wantOutbox {
		return fmt.Errorf("bounded outbox replay attempts = %+v, want %d existing facts", attempts["outbox"], wantOutbox)
	}
	result, err := r.store.Backfill(r.ctx, BackfillRequest{From: from, To: to, Batch: 500, MaxBatches: 500})
	if err != nil {
		return err
	}
	if !result.Complete || result.Facts != 0 {
		return fmt.Errorf("bounded outbox duplicate replay = %+v, want complete with zero new facts", result)
	}
	phase.Batches = result.Batches
	phase.MaxBatches = 500
	phase.OutputRows = int64(result.Facts)
	r.recordAttempts(phase, attempts, true)
	r.evidence.Dataset.Counts["explicitOutboxReplayRows"] = attempts["outbox"].DuplicateRows
	return r.check("15-explicit-outbox-replay", wantOutbox, attempts["outbox"].DuplicateRows)
}

func (r *scaleAdoptionRun) incrementalPasses(phase *scaletest.Phase) error {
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
		attempts, err := scaleSourceAttempts(r.ctx, r.database, r.asOf.Add(time.Duration(pass)*5*time.Minute), to)
		if err != nil {
			return err
		}
		result, err := r.store.Backfill(r.ctx, BackfillRequest{From: r.asOf.Add(-35 * 24 * time.Hour), To: to,
			Batch: 500, MaxBatches: 100, UseIncrementalCursor: true})
		if err != nil {
			return err
		}
		if !result.Complete || result.Facts != want {
			return fmt.Errorf("arrival pass %d backfill = %+v, want %d", pass, result, want)
		}
		phase.Batches += result.Batches
		phase.MaxBatches += 100
		phase.OutputRows += int64(result.Facts)
		r.recordAttemptsForPrefix(phase, attempts, true, fmt.Sprintf("%s.pass-%02d", r.currentPhase, pass))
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
		if r.profile.Name == "million-v1" {
			snapshot, err := r.store.Snapshot(r.ctx, ScopeInstance, "", Window24h, to)
			if err != nil {
				return err
			}
			if snapshot.ActiveUsers != 10000 || snapshot.ActiveOrganizations != 100 || snapshot.ActivelyManagedClusters != 200 {
				return fmt.Errorf("arrival pass %d aggregate = %+v, want 10000/100/200", pass, snapshot)
			}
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

func (r *scaleAdoptionRun) unknownAttribution(phase *scaletest.Phase) error {
	asOf := r.asOf.Add(50 * time.Minute)
	if err := seedScaleUnknown(r.ctx, r.database, r.profile, asOf); err != nil {
		return err
	}
	ranges := []struct {
		name     string
		from, to time.Time
	}{
		{"current", asOf.Add(-2 * time.Hour), asOf},
		{"previous", asOf.Add(-26 * time.Hour), asOf.Add(-24 * time.Hour)},
	}
	for _, item := range ranges {
		attempts, err := scaleSourceAttempts(r.ctx, r.database, item.from, item.to)
		if err != nil {
			return err
		}
		result, err := r.store.Backfill(r.ctx, BackfillRequest{From: item.from, To: item.to,
			Batch: 500, MaxBatches: 2500, UseIncrementalCursor: true, Reconcile: true})
		if err != nil {
			return err
		}
		if !result.Complete || result.Facts != 0 {
			return fmt.Errorf("%s unknown attribution produced canonical facts: %+v", item.name, result)
		}
		phase.Batches += result.Batches
		phase.MaxBatches += 2500
		r.recordAttemptsForPrefix(phase, attempts, true, r.currentPhase+"."+item.name)
	}
	r.service.now = func() time.Time { return asOf.Add(time.Minute) }
	responses := map[string]AdoptionView{}
	doraResponses := map[string]DORAView{}
	for _, check := range []struct{ scope, org string }{{ScopeOrganization, scaletest.OrgID(90)}, {ScopeInstance, ""}} {
		view, err := r.service.Snapshot(r.ctx, check.scope, check.org, Window24h)
		if err != nil {
			return err
		}
		if view.Meta.RefreshStatus != "stale" || view.Meta.StaleReason != "actor_class_unknown" {
			return fmt.Errorf("unknown attribution metadata %s = %+v", check.scope, view.Meta)
		}
		if err := r.assertUnknownView(check.scope, check.org, view, asOf, "actor_class_unknown"); err != nil {
			return err
		}
		dora, err := r.service.DORA(r.ctx, check.scope, check.org, asOf.Format("2006-01"))
		if err != nil {
			return err
		}
		if dora.Status != "unknown" || dora.Reason != "no_reviewed_result" || dora.ChangeLeadTimeHours != nil || dora.DeploymentsPerWeek != nil ||
			dora.FailedDeploymentRecoveryHours != nil || dora.ChangeFailRate != nil || dora.DeploymentReworkRate != nil {
			return fmt.Errorf("unknown-attribution DORA changed: %+v", dora)
		}
		responses[check.scope] = view
		doraResponses[check.scope] = dora
	}
	var gaps int
	if err := r.database.Pool.QueryRow(r.ctx, `SELECT count(*) FROM adoption_coverage_gaps WHERE reason='actor_class_unknown'`).Scan(&gaps); err != nil {
		return err
	}
	if err := r.check("07-unknown-attribution-gap-count", r.profile.Unknown, gaps); err != nil {
		return err
	}
	encoded, err := json.Marshal(map[string]any{"adoption": responses, "dora": doraResponses, "gaps": gaps, "asOf": asOf})
	if err != nil {
		return err
	}
	var document any
	if err := json.Unmarshal(encoded, &document); err != nil {
		return err
	}
	if err := scaleRejectPrivateJSON(document, "$"); err != nil {
		return err
	}
	r.evidence.Dataset.UnknownEvidenceHash = fmt.Sprintf("%x", sha256.Sum256(encoded))
	phase.OutputRows = 0
	return nil
}

func (r *scaleAdoptionRun) readOnlyVerification(phase *scaletest.Phase) error {
	before, err := scaleProjectionFingerprint(r.ctx, r.database)
	if err != nil {
		return err
	}
	asOf := r.asOf.Add(50 * time.Minute)
	from := r.asOf.Add(-35 * 24 * time.Hour)
	attempts, err := scaleSourceAttempts(r.ctx, r.database, from, asOf)
	if err != nil {
		return err
	}
	result, err := r.store.Backfill(r.ctx, BackfillRequest{From: from, To: asOf,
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
	phase.Batches = result.Batches
	phase.MaxBatches = 2500
	phase.OutputRows = 0
	phase.DuplicateRows = 0
	r.recordAttempts(phase, attempts, false)
	return r.check("13-verify-is-read-only", before, after)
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

func (r *scaleAdoptionRun) cleanRICECheckpoint(phase *scaletest.Phase) error {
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
	phase.OutputRows = 6
	phase.Bounds = fmt.Sprintf("%s;checkpoint=%s;coverageStart=%s;detailRetentionFloor=%v", phase.Bounds, checkpoint.Format(time.RFC3339), state.CoverageStart.Format(time.RFC3339), state.DetailRetentionFloor)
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

type scaleBoundedBackfillResult struct {
	Result BackfillResult
	First  BackfillResult
	Calls  int
}

func runBoundedScaleBackfill(ctx context.Context, store *Store, request BackfillRequest, capBatches int) (scaleBoundedBackfillResult, error) {
	bounded := scaleBoundedBackfillResult{}
	request.MaxBatches = 7
	for bounded.Result.Batches < capBatches {
		result, err := store.Backfill(ctx, request)
		if err != nil {
			return bounded, err
		}
		bounded.Calls++
		if bounded.Calls == 1 {
			bounded.First = result
		}
		bounded.Result.Batches += result.Batches
		bounded.Result.Facts += result.Facts
		bounded.Result.Mismatches += result.Mismatches
		bounded.Result.Complete = result.Complete
		if result.Complete {
			return bounded, nil
		}
		if result.Batches == 0 {
			return bounded, fmt.Errorf("bounded backfill made no progress")
		}
		request.MaxBatches = 100
		if remaining := capBatches - bounded.Result.Batches; request.MaxBatches > remaining {
			request.MaxBatches = remaining
		}
	}
	return bounded, fmt.Errorf("bounded backfill exceeded %d batches", capBatches)
}
