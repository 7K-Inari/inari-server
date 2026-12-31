package agentfleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

type recoveryVictimMarker struct {
	EventID        int64     `json:"eventId"`
	ClaimToken     string    `json:"claimToken"`
	Attempts       int       `json:"attempts"`
	LeaseExpiresAt time.Time `json:"leaseExpiresAt"`
}

type recoveryServerProcess struct {
	cmd     *exec.Cmd
	logs    *bytes.Buffer
	address string
	exited  bool
}

// executeEventRecovery runs the fixed process composition against an isolated
// migrated database and existing OpenFGA store. No step is selected by default
// without exact binaries, isolated metrics and an owned cleanup command.
func (p *ProcessEventRecoveryExecutor) executeEventRecovery(ctx context.Context, opts LiveOptions) (execution EventRecoveryExecution, retErr error) {
	execution.Report = EventRecoveryReport{Schema: EventRecoverySchema, RunID: opts.RunID, Status: "FAIL"}
	execution.Cleanup = CleanupEvidence{GeneratorsStopped: false, IdentitiesDeleted: true}
	if p == nil || p.Metrics == nil {
		return execution, errors.New("agentfleet: isolated recovery metric source is required")
	}
	if err := validateRecoveryBinary(p.TestBinary); err != nil {
		return execution, fmt.Errorf("agentfleet: recovery test binary: %w", err)
	}
	if err := validateRecoveryBinary(p.ServerBinary); err != nil {
		return execution, fmt.Errorf("agentfleet: ordinary server binary: %w", err)
	}
	if opts.EventRecoveryCleanupCommand == "" {
		return execution, errors.New("agentfleet: run-owned recovery cleanup command is required")
	}
	database, err := db.Connect(ctx, opts.DSN)
	if err != nil {
		return execution, err
	}
	databaseOpen := true
	defer func() {
		if databaseOpen {
			database.Close()
		}
	}()
	if err := database.Migrate(ctx); err != nil {
		return execution, err
	}
	storeName := opts.OpenFGA.StoreName
	if storeName == "" {
		return execution, errors.New("agentfleet: existing OpenFGA store name is required")
	}
	fga, err := authz.OpenExistingOpenFGAStoreV2(ctx, opts.OpenFGA.Endpoint, storeName)
	if err != nil {
		return execution, err
	}
	evidence := EvidenceStore{ArtifactRoot: opts.ArtifactRoot, RunID: opts.RunID, ExternalBase: opts.ExternalArtifactBase}
	execution.ExternalArtifacts = map[string]ArtifactReference{}
	rawInput := EventRecoveryInput{RunID: opts.RunID, OutboxFreshnessStatus: "NOT_RUN"}
	var capture *ChangeCapture
	var victim *recoveryServerProcess
	var survivor *recoveryServerProcess
	defer func() {
		if victim != nil && !victim.exited {
			_ = victim.cmd.Process.Kill()
			_ = victim.cmd.Wait()
			victim.exited = true
		}
		if survivor != nil && !survivor.exited {
			if err := stopOrdinaryRecoveryServer(survivor); err != nil {
				retErr = errors.Join(retErr, err)
			}
		}
		execution.Cleanup.GeneratorsStopped = (victim == nil || victim.exited) && (survivor == nil || survivor.exited)
		if capture != nil {
			if err := capture.Close(context.Background()); err != nil {
				retErr = errors.Join(retErr, err)
			}
		}
		if databaseOpen {
			database.Close()
			databaseOpen = false
		}
		if rawInput.TargetEventID != 0 {
			raw := struct {
				Input EventRecoveryInput `json:"input"`
				CDC   []RawChange        `json:"cdc"`
			}{Input: rawInput}
			if capture != nil {
				raw.CDC = capture.Raw
			}
			reference, err := evidence.WriteJSON("event-recovery/raw.json", raw)
			if err != nil {
				retErr = errors.Join(retErr, err)
			} else {
				execution.ExternalArtifacts["event-recovery/raw"] = reference
			}
		}
		runner := opts.Runner
		if runner == nil {
			runner = ExecRunner{}
		}
		if _, err := runner.Run(context.Background(), opts.EventRecoveryCleanupCommand); err != nil {
			retErr = errors.Join(retErr, errors.New("agentfleet: isolated recovery cleanup command failed"))
			return
		}
		execution.Cleanup.FixturesDeleted = true
		execution.Cleanup.TuplesDeleted = true
	}()

	orgID := "org:" + opts.RunID
	if err := seedRecoveryOrganization(ctx, database, orgID, opts.RunID); err != nil {
		return execution, err
	}
	if err := seedRecoveryCluster(ctx, database, orgID, "cluster:steady", "steady"); err != nil {
		return execution, err
	}

	// Steady phase: the ordinary server processes 120 real events at 2 events/s.
	// Setup/startup is excluded; only complete oldest-age samples are retained.
	steadyServer, err := startOrdinaryRecoveryServer(ctx, p.ServerBinary, opts, storeName)
	if err != nil {
		return execution, err
	}
	survivor = steadyServer
	steadyIDs := make([]int64, 0, 120)
	for i := 0; i < 120; i++ {
		id, err := appendProcessRecoveryEvent(ctx, database, orgID, fmt.Sprintf("steady-%03d", i))
		if err != nil {
			return execution, err
		}
		steadyIDs = append(steadyIDs, id)
		if i%2 == 1 {
			snapshot, err := audit.NewDeliveryStore(database).Snapshot(ctx, EventRecoveryHandler)
			if err != nil {
				return execution, err
			}
			rawInput.SteadyOldestLagSeconds = append(rawInput.SteadyOldestLagSeconds, snapshot.OldestUndeliveredAge.Seconds())
		}
		select {
		case <-ctx.Done():
			return execution, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	if err := waitRecoveryDeliveries(ctx, database, steadyIDs, EventRecoveryMaxDrainSeconds*time.Second); err != nil {
		return execution, err
	}
	if err := stopOrdinaryRecoveryServer(steadyServer); err != nil {
		return execution, err
	}
	survivor = nil

	if err := p.Metrics.StartEventRecoveryMetric(ctx); err != nil {
		return execution, err
	}
	capture, err = StartEventRecoveryCapture(ctx, database, eventRecoverySlotName(opts.RunID))
	if err != nil {
		return execution, err
	}
	for i := 0; i < EventRecoveryBacklogCount; i++ {
		if err := seedRecoveryCluster(ctx, database, orgID, fmt.Sprintf("cluster:backlog-%03d", i), fmt.Sprintf("backlog-%03d", i)); err != nil {
			return execution, err
		}
	}
	if err := seedRecoveryCluster(ctx, database, orgID, "cluster:target", "target"); err != nil {
		return execution, err
	}
	if err := assertProcessParentEffect(ctx, fga, "cluster:target", 0); err != nil {
		return execution, err
	}
	rawInput.TargetEventID, err = appendProcessRecoveryEvent(ctx, database, orgID, "target")
	if err != nil {
		return execution, err
	}

	markerPath := filepath.Join(opts.ArtifactRoot, "raw", opts.RunID, "victim-marker.json")
	if err := os.MkdirAll(filepath.Dir(markerPath), 0o700); err != nil {
		return execution, err
	}
	victim, err = startRecoveryVictim(ctx, p.TestBinary, opts, storeName, rawInput.TargetEventID, markerPath)
	if err != nil {
		return execution, err
	}
	marker, err := waitRecoveryVictimMarker(ctx, markerPath)
	if err != nil {
		return execution, err
	}
	if marker.Attempts != 1 || marker.ClaimToken == "" {
		return execution, errors.New("agentfleet: invalid victim claim marker")
	}
	if err := assertProcessDelivery(ctx, database, rawInput.TargetEventID, "claimed", 1); err != nil {
		return execution, err
	}
	if err := assertProcessParentEffect(ctx, fga, "cluster:target", 1); err != nil {
		return execution, err
	}
	if err := victim.cmd.Process.Kill(); err != nil {
		return execution, err
	}
	waitErr := victim.cmd.Wait()
	victim.exited = true
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		return execution, errors.New("agentfleet: victim did not terminate from SIGKILL")
	}
	status, ok := victim.cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		return execution, errors.New("agentfleet: victim process state is not SIGKILL")
	}
	rawInput.VictimLostAt = time.Now().UTC()
	if err := assertProcessParentEffect(ctx, fga, "cluster:target", 1); err != nil {
		return execution, err
	}
	if err := assertProcessDelivery(ctx, database, rawInput.TargetEventID, "claimed", 1); err != nil {
		return execution, err
	}
	if err := capture.ReadCommitted(ctx); err != nil {
		return execution, err
	}
	if err := database.Pool.QueryRow(ctx, "SELECT lease_expires_at FROM outbox_deliveries WHERE outbox_event_id=$1 AND handler_name=$2 AND status='claimed'", rawInput.TargetEventID, EventRecoveryHandler).Scan(&rawInput.FinalVictimLeaseExpiresAt); err != nil {
		return execution, err
	}
	for _, transition := range capture.Transitions {
		if transition.ClaimToken == marker.ClaimToken && (transition.Kind == "claim" || transition.Kind == "renew") && transition.LeaseExpiresAt.Equal(rawInput.FinalVictimLeaseExpiresAt) {
			rawInput.FinalVictimExpirySequence = transition.Sequence
		}
	}
	if rawInput.FinalVictimExpirySequence == 0 {
		return execution, errors.New("agentfleet: final persisted victim expiry is absent from CDC history")
	}
	for i := 0; i < EventRecoveryBacklogCount; i++ {
		id, err := appendProcessRecoveryEvent(ctx, database, orgID, fmt.Sprintf("backlog-%03d", i))
		if err != nil {
			return execution, err
		}
		rawInput.BacklogEventIDs = append(rawInput.BacklogEventIDs, id)
	}

	survivor, err = startOrdinaryRecoveryServer(ctx, p.ServerBinary, opts, storeName)
	if err != nil {
		return execution, err
	}
	allIDs := append([]int64{rawInput.TargetEventID}, rawInput.BacklogEventIDs...)
	if err := waitRecoveryDeliveries(ctx, database, allIDs, EventRecoveryMaxDrainSeconds*time.Second); err != nil {
		return execution, err
	}
	rawInput.DrainCompletedAt = time.Now().UTC()
	if err := capture.ReadCommitted(ctx); err != nil {
		return execution, err
	}
	rawInput.Transitions = capture.Transitions
	if rawInput.ClaimExpiredRunDelta, err = p.Metrics.ClaimExpiredDelta(ctx); err != nil {
		return execution, err
	}
	if collector, ok := p.Metrics.(interface {
		LastSuccessStaleness(context.Context) ([]ServiceMetricSample, error)
	}); ok {
		if samples, freshnessErr := collector.LastSuccessStaleness(ctx); freshnessErr == nil {
			rawInput.OutboxLastSuccessStaleness = samples
			rawInput.OutboxFreshnessStatus = "EXECUTED"
		}
	}
	for _, id := range allIDs {
		event, err := readProcessRecoveryEvent(ctx, database, fga, orgID, rawInput.TargetEventID, id)
		if err != nil {
			return execution, err
		}
		rawInput.Events = append(rawInput.Events, event)
	}
	execution.Report = EvaluateEventRecovery(rawInput)
	if execution.Report.Status != "PASS" {
		return execution, errors.New("agentfleet: event recovery evidence evaluation failed")
	}
	if err := stopOrdinaryRecoveryServer(survivor); err != nil {
		return execution, err
	}
	survivor = nil
	return execution, nil
}

func validateRecoveryBinary(path string) error {
	if path == "" || !filepath.IsAbs(path) {
		return errors.New("absolute binary path is required")
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return errors.New("binary must be a regular executable file")
	}
	return nil
}

func eventRecoverySlotName(runID string) string {
	normalized := strings.NewReplacer("-", "_", ":", "_").Replace(strings.ToLower(runID))
	if len(normalized) > 48 {
		normalized = normalized[:48]
	}
	return "w6_" + normalized
}

func seedRecoveryOrganization(ctx context.Context, database *db.DB, orgID, slug string) error {
	_, err := database.Pool.Exec(ctx, "INSERT INTO organizations (id,slug,display_name,keycloak_org_id,status) VALUES ($1,$2,$3,$4,'active')", orgID, slug, slug, "kc-"+slug)
	return err
}

func seedRecoveryCluster(ctx context.Context, database *db.DB, orgID, clusterID, name string) error {
	_, err := database.Pool.Exec(ctx, "INSERT INTO clusters (id,org_id,name,state) VALUES ($1,$2,$3,'active')", clusterID, orgID, name)
	return err
}

func appendProcessRecoveryEvent(ctx context.Context, database *db.DB, orgID, suffix string) (int64, error) {
	var id int64
	if err := database.WithTx(ctx, func(tx pgx.Tx) error {
		if err := audit.AppendOutbox(ctx, tx, orgID, types.EventClusterCreated, types.ClusterPayload{OrgID: orgID, ClusterID: "cluster:" + suffix}); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT id FROM outbox WHERE org_id=$1 AND event_type=$2 AND payload->>'clusterId'=$3 ORDER BY id DESC LIMIT 1`, orgID, types.EventClusterCreated, "cluster:"+suffix).Scan(&id)
	}); err != nil {
		return 0, err
	}
	return id, nil
}

func startRecoveryVictim(ctx context.Context, binary string, opts LiveOptions, storeName string, target int64, markerPath string) (*recoveryServerProcess, error) {
	cmd := exec.CommandContext(ctx, binary, "-test.run=^TestEventRecoveryVictimHelper$", "-test.v")
	cmd.Env = recoveryEnvironment(opts, map[string]string{
		EventRecoveryHelperModeEnv: EventRecoveryHelperMode,
		EventRecoveryTargetEnv:     strconv.FormatInt(target, 10),
		EventRecoveryMarkerEnv:     markerPath,
		"INARI_OPENFGA_STORE_NAME": storeName,
	})
	logs := &bytes.Buffer{}
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &recoveryServerProcess{cmd: cmd, logs: logs}, nil
}

func startOrdinaryRecoveryServer(ctx context.Context, binary string, opts LiveOptions, storeName string) (*recoveryServerProcess, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, binary)
	cmd.Env = recoveryEnvironment(opts, map[string]string{
		"INARI_HTTP_ADDR":          address,
		"INARI_OPENFGA_STORE_NAME": storeName,
	})
	logs := &bytes.Buffer{}
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	process := &recoveryServerProcess{cmd: cmd, logs: logs, address: address}
	client := &http.Client{Timeout: 5 * time.Second}
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/readyz", nil)
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return process, nil
			}
		}
		select {
		case <-ctx.Done():
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			process.exited = true
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func stopOrdinaryRecoveryServer(process *recoveryServerProcess) error {
	if process == nil || process.exited {
		return nil
	}
	if err := process.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- process.cmd.Wait() }()
	select {
	case err := <-done:
		process.exited = true
		return err
	case <-time.After(15 * time.Second):
		_ = process.cmd.Process.Kill()
		waitErr := <-done
		process.exited = true
		if waitErr != nil {
			return errors.Join(errors.New("agentfleet: ordinary server did not drain within 15s"), waitErr)
		}
		return errors.New("agentfleet: ordinary server did not drain within 15s")
	}
}

func recoveryEnvironment(opts LiveOptions, overrides map[string]string) []string {
	values := map[string]string{}
	for _, entry := range os.Environ() {
		key, value, found := strings.Cut(entry, "=")
		if found {
			values[key] = value
		}
	}
	values["INARI_DATABASE_URL"] = opts.DSN
	values["INARI_OPENFGA_API_URL"] = opts.OpenFGA.Endpoint
	for key, value := range overrides {
		values[key] = value
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		out = append(out, key+"="+values[key])
	}
	return out
}

func waitRecoveryVictimMarker(ctx context.Context, path string) (recoveryVictimMarker, error) {
	for {
		raw, err := os.ReadFile(path)
		if err == nil {
			var marker recoveryVictimMarker
			if err := json.Unmarshal(raw, &marker); err != nil {
				return marker, err
			}
			return marker, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return recoveryVictimMarker{}, err
		}
		select {
		case <-ctx.Done():
			return recoveryVictimMarker{}, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func waitRecoveryDeliveries(ctx context.Context, database *db.DB, ids []int64, bound time.Duration) error {
	deadline := time.Now().Add(bound)
	for {
		var delivered int
		if err := database.Pool.QueryRow(ctx, "SELECT count(*) FROM outbox_deliveries WHERE outbox_event_id=ANY($1::bigint[]) AND handler_name=$2 AND status='delivered'", ids, EventRecoveryHandler).Scan(&delivered); err != nil {
			return err
		}
		if delivered == len(ids) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("agentfleet: recovery deliveries did not reach DELIVERED within the fixed bound")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func assertProcessDelivery(ctx context.Context, database *db.DB, eventID int64, status string, attempts int) error {
	var gotStatus string
	var gotAttempts int
	var completed *time.Time
	if err := database.Pool.QueryRow(ctx, "SELECT status,attempts,completed_at FROM outbox_deliveries WHERE outbox_event_id=$1 AND handler_name=$2", eventID, EventRecoveryHandler).Scan(&gotStatus, &gotAttempts, &completed); err != nil {
		return err
	}
	if gotStatus != status || gotAttempts != attempts || (status == "claimed" && completed != nil) || (status == "delivered" && completed == nil) {
		return errors.New("agentfleet: recovery delivery state/outcome mismatch")
	}
	return nil
}

func assertProcessParentEffect(ctx context.Context, store *authz.OpenFGAStore, clusterID string, want int) error {
	tuples, err := store.ReadTuples(ctx, authz.ClusterObject(clusterID), authz.RelationParent)
	if err != nil {
		return err
	}
	if len(tuples) != want {
		return errors.New("agentfleet: visible parent effect count mismatch")
	}
	return nil
}

func readProcessRecoveryEvent(ctx context.Context, database *db.DB, store *authz.OpenFGAStore, orgID string, targetID, eventID int64) (RecoveryEventEvidence, error) {
	var event RecoveryEventEvidence
	event.EventID = eventID
	if err := database.Pool.QueryRow(ctx, "SELECT status,attempts FROM outbox_deliveries WHERE outbox_event_id=$1 AND handler_name=$2", eventID, EventRecoveryHandler).Scan(&event.Outcome, &event.Attempts); err != nil {
		return event, err
	}
	clusterID := fmt.Sprintf("cluster:backlog-%03d", eventID-targetID-1)
	if eventID == targetID {
		clusterID = "cluster:target"
	}
	tuples, err := store.ReadTuples(ctx, authz.ClusterObject(clusterID), authz.RelationParent)
	if err != nil {
		return event, err
	}
	event.VisibleEffects = len(tuples)
	return event, nil
}
