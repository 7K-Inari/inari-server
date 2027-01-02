//go:build integration && adoption_scale

package adoption

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/adoption/scaletest"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/planlimits"
	"github.com/7K-Inari/inari-server/internal/types"
)

type scalePlanProvider struct{}

func (scalePlanProvider) PlanLimits(_ context.Context, tenantID string) (planlimits.Limits, error) {
	org := scaleOrgIndex(tenantID)
	return planlimits.Limits{FeatureGates: map[string]bool{
		planlimits.GateApprovals:     org >= 0 && org < 80,
		planlimits.GateFleetRollouts: org >= 0 && org < 60,
	}}, nil
}

func scaleOrgIndex(value string) int {
	parts := strings.Split(value, "-")
	if len(parts) == 0 {
		return -1
	}
	index, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil {
		return -1
	}
	return index
}

func scaleCurrentStateCounts(ctx context.Context, database *db.DB, phase *scaletest.Phase) error {
	return database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM organizations)+(SELECT count(*) FROM tenant_git_repos)+(SELECT count(*) FROM approval_config)+
		(SELECT count(*) FROM cluster_sets)+(SELECT count(*) FROM clusters)+(SELECT count(*) FROM agent_sessions)`).Scan(&phase.OutputRows)
}

func seedScaleCurrentState(ctx context.Context, database *db.DB, asOf time.Time) error {
	statements := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations (id,slug,display_name,keycloak_org_id,status,created_at)
			SELECT 'org:scale-'||lpad(g::text,3,'0'),'scale-'||lpad(g::text,3,'0'),'Scale '||lpad(g::text,3,'0'),'kc-scale-'||lpad(g::text,3,'0'),'active',$1
			FROM generate_series(0,99) g`, []any{asOf.Add(-60 * 24 * time.Hour)}},
		{`INSERT INTO organizations (id,slug,display_name,keycloak_org_id,status,created_at) VALUES
			('org:scale-100','scale-100','Deleting','kc-scale-100','deleting',$1),
			('org:scale-101','scale-101','Deleted','kc-scale-101','deleted',$1)`, []any{asOf.Add(-60 * 24 * time.Hour)}},
		{`INSERT INTO tenant_git_repos (id,org_id,name,repo)
			SELECT 'scale-repo-'||lpad(g::text,3,'0'),'org:scale-'||lpad(g::text,3,'0'),'default','scale-'||lpad(g::text,3,'0')||'/default'
			FROM generate_series(0,59) g`, nil},
		{`INSERT INTO approval_config (org_id,config)
			SELECT 'org:scale-'||lpad(g::text,3,'0'),'{}' FROM generate_series(0,39) g`, nil},
		{`INSERT INTO cluster_sets (id,org_id,name)
			SELECT 'scale-set-'||lpad(g::text,3,'0'),'org:scale-'||lpad(g::text,3,'0'),'default' FROM generate_series(0,29) g`, nil},
		{`INSERT INTO clusters (id,org_id,name,state,connected_at,last_seen_at)
			SELECT 'scale-cluster-'||lpad(g::text,3,'0'),'org:scale-'||lpad((50+(g/4))::text,3,'0'),'cluster-'||lpad(g::text,3,'0'),
				CASE WHEN g<140 OR g>=180 THEN 'active' WHEN g<160 THEN 'revoked' ELSE 'cordoned' END::cluster_state,
				$1,CASE WHEN g<140 OR (g>=160 AND g<180) THEN $2::timestamptz ELSE $3::timestamptz END::timestamptz
			FROM generate_series(0,199) g`, []any{asOf.Add(-24 * time.Hour), asOf.Add(-30 * time.Minute), asOf.Add(-48 * time.Hour)}},
		{`INSERT INTO clusters (id,org_id,name,state,connected_at,last_seen_at)
			SELECT 'scale-pending-'||lpad(g::text,2,'0'),'org:scale-000','pending-'||lpad(g::text,2,'0'),'pending_registration',NULL,NULL
			FROM generate_series(0,9) g`, nil},
		{`INSERT INTO clusters (id,org_id,name,state,connected_at,last_seen_at)
			SELECT 'scale-decommissioned-'||lpad(g::text,2,'0'),'org:scale-000','decommissioned-'||lpad(g::text,2,'0'),'decommissioned',$1,$2
			FROM generate_series(0,9) g`, []any{asOf.Add(-24 * time.Hour), asOf.Add(-30 * time.Minute)}},
		{`INSERT INTO agent_sessions (cluster_id,session_id,owner_instance,expires_at)
			SELECT 'scale-cluster-'||lpad(g::text,3,'0'),gen_random_uuid(),'scale-runner',$1
			FROM generate_series(0,199) g WHERE g<120 OR (g>=140 AND g<160)`, []any{asOf.Add(time.Hour)}},
	}
	for _, statement := range statements {
		if _, err := database.Pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			return fmt.Errorf("seed scale current state: %w", err)
		}
	}
	return nil
}

type scaleSourceCopy struct {
	generator *scaletest.SourceGenerator
	mode      string
	match     func(scaletest.SourceRecord) bool
	record    scaletest.SourceRecord
}

func (s *scaleSourceCopy) Next() bool {
	for s.generator.Next() {
		record := s.generator.Record()
		if !s.match(record) {
			continue
		}
		if s.mode == "audit" && record.Kind == scaletest.KindDeployments {
			continue
		}
		if s.mode == "outbox" && record.Kind != scaletest.KindDeployments {
			continue
		}
		s.record = record
		return true
	}
	return false
}

func (s *scaleSourceCopy) Values() ([]any, error) {
	record := s.record
	orgID := scaletest.OrgID(record.Org)
	if s.mode == "outbox" {
		finished := record.OccurredAt.UTC()
		payload, err := json.Marshal(types.InstancePayload{OrgID: orgID, InstanceID: fmt.Sprintf("scale-instance-%07d", record.Index),
			ClusterID: scaletest.ClusterID(record.Cluster), Health: "healthy", ObservedRevision: strconv.Itoa(record.Index + 1),
			SyncOperationID: fmt.Sprintf("scale-operation-%07d", record.Index), SyncOperationPhase: "Succeeded", OperationFinishedAt: &finished})
		if err != nil {
			return nil, err
		}
		return []any{orgID, types.EventInstanceStatus, payload, record.OccurredAt}, nil
	}
	id := fmt.Sprintf("00000000-0000-0000-0000-%012d", record.Index)
	switch record.Kind {
	case scaletest.KindGeneral:
		return []any{id, orgID, scaletest.ActorSubject(record.Actor), types.ActorClassHuman, nil, "organization.updated", "organization", orgID, nil, record.OccurredAt}, nil
	case scaletest.KindApprovals:
		action := "approval.approved"
		if record.Index%2 == 1 {
			action = "approval.rejected"
		}
		return []any{id, orgID, scaletest.ActorSubject(record.Actor), types.ActorClassHuman, nil, action, "approval", fmt.Sprintf("scale-approval-%07d", record.Index), nil, record.OccurredAt}, nil
	case scaletest.KindFleetRollouts:
		return []any{id, orgID, "system:fleetmanager", types.ActorClassMachine, nil, "rollout.completed", "rollout", fmt.Sprintf("scale-rollout-%07d", record.Index), nil, record.OccurredAt}, nil
	default:
		return nil, fmt.Errorf("unsupported audit source kind %d", record.Kind)
	}
}

func (s *scaleSourceCopy) Err() error { return nil }

func seedScaleSources(ctx context.Context, database *db.DB, profile scaletest.Profile, asOf time.Time, match func(scaletest.SourceRecord) bool) (int64, error) {
	var total int64
	for _, mode := range []string{"audit", "outbox"} {
		source := &scaleSourceCopy{generator: scaletest.NewSourceGenerator(profile, asOf), mode: mode, match: match}
		columns := []string{"id", "org_id", "actor", "actor_class", "impersonator", "action", "object_type", "object_id", "payload", "created_at"}
		table := "audit_events"
		if mode == "outbox" {
			columns = []string{"org_id", "event_type", "payload", "occurred_at"}
			table = "outbox"
		}
		count, err := database.Pool.CopyFrom(ctx, pgx.Identifier{table}, columns, source)
		if err != nil {
			return total, fmt.Errorf("copy %s scale sources: %w", mode, err)
		}
		total += count
	}
	return total, nil
}

type scaleSourceAttempt struct {
	InputRows     int64
	DuplicateRows int64
}

func scaleSourceAttempts(ctx context.Context, database *db.DB, from, to time.Time) (map[string]scaleSourceAttempt, error) {
	attempts := map[string]scaleSourceAttempt{}
	for _, source := range []string{"audit_hot", "audit_archive", "outbox"} {
		table := "audit_events"
		timeColumn := "created_at"
		factKeys := "'audit:'||s.id||':user','audit:'||s.id||':managed'"
		if source == "audit_archive" {
			table = "audit_archive"
		}
		if source == "outbox" {
			table = "outbox"
			timeColumn = "occurred_at"
			factKeys = "'outbox:'||s.id||':managed'"
		}
		query := `SELECT count(DISTINCT s.` + timeColumn + `||':'||s.id),count(f.fact_key) FROM ` + table + ` s
			LEFT JOIN adoption_activity_facts f ON f.fact_key IN (` + factKeys + `)
			WHERE s.` + timeColumn + `>=$1 AND s.` + timeColumn + `<$2`
		var attempt scaleSourceAttempt
		if err := database.Pool.QueryRow(ctx, query, from, to).Scan(&attempt.InputRows, &attempt.DuplicateRows); err != nil {
			return nil, fmt.Errorf("count %s attempts: %w", source, err)
		}
		attempts[source] = attempt
	}
	return attempts, nil
}

func scaleArchiveDuplicatePairs(ctx context.Context, database *db.DB, from, to time.Time) (int64, error) {
	var count int64
	err := database.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_archive a JOIN audit_events h ON h.id=a.id
		WHERE a.created_at>=$1 AND a.created_at<$2`, from, to).Scan(&count)
	return count, err
}

func seedScaleArchiveDuplicates(ctx context.Context, database *db.DB, count int) (int64, error) {
	tag, err := database.Pool.Exec(ctx, `INSERT INTO audit_archive
		(id,org_id,actor,actor_class,impersonator,action,object_type,object_id,payload,created_at)
		SELECT id,org_id,actor,actor_class,impersonator,action,object_type,object_id,payload,created_at
		FROM audit_events WHERE id IN (SELECT id FROM audit_events ORDER BY id LIMIT $1)`, count)
	if err != nil {
		return 0, err
	}
	inserted := tag.RowsAffected()
	if inserted != int64(count) {
		return inserted, fmt.Errorf("archive duplicate rows = %d, want %d", inserted, count)
	}
	return inserted, nil
}

func seedScaleNegativeAudit(ctx context.Context, database *db.DB, profile scaletest.Profile, asOf time.Time) error {
	perCategory := 2000 / profile.Divisor
	for index, prefix := range []string{"10000000", "11000000"} {
		impersonator := any(nil)
		actorClass := types.ActorClassMachine
		action := "instance.status"
		actor := "agent:scale"
		if index == 0 {
			impersonator = "user:tenant-automation"
			actorClass = types.ActorClassHuman
			action = "organization.updated"
			actor = "excluded-impersonated"
		}
		if _, err := database.Pool.Exec(ctx, `INSERT INTO audit_events
			(id,org_id,actor,actor_class,impersonator,action,object_type,object_id,created_at)
			SELECT ($1||'-0000-0000-0000-'||lpad(g::text,12,'0'))::uuid,'org:scale-096',$2,$3,$4,$5,'resource_instance','excluded-'||g,$6
			FROM generate_series(0,$7-1) g`, prefix, actor, actorClass, impersonator, action, asOf.Add(-time.Hour), perCategory); err != nil {
			return err
		}
	}
	return nil
}

type scaleNarrowCopy struct {
	profile scaletest.Profile
	asOf    time.Time
	mode    string
	index   int
	total   int
}

func (s *scaleNarrowCopy) Next() bool { return s.index < s.total }
func (s *scaleNarrowCopy) Err() error { return nil }
func (s *scaleNarrowCopy) Values() ([]any, error) {
	index := s.index
	s.index++
	login := s.mode == "login-facts" || s.mode == "receipts"
	actor := 0
	occurred := time.Time{}
	factKey := ""
	sourceReference := ""
	if login {
		if s.profile.Divisor == 1 {
			if index < 40000 {
				actor = index / 5
			} else {
				actor = 8000 + (index-40000)/5
			}
		} else {
			actor = index % 10000
		}
		occurred = s.asOf.Add(-25 * time.Hour)
		if index < 40000/s.profile.Divisor {
			occurred = s.asOf.Add(-time.Hour)
		}
		factKey = fmt.Sprintf("login:scale:%07d", index)
		sourceReference = fmt.Sprintf("30000000-0000-0000-0000-%012d", index)
	} else {
		operation, current := scaleReadForIndex(s.profile, index)
		actor, occurred = scaleReadActorAndTime(s.profile, index, current, s.asOf)
		factKey = fmt.Sprintf("server_activity:scale:%07d", index)
		sourceReference = operation + ":scale-" + strconv.Itoa(index)
	}
	orgID := scaletest.OrgID(scaletest.HomeOrgForActor(actor))
	if s.mode == "receipts" {
		digest := sha256.Sum256([]byte(factKey))
		return []any{orgID, scaletest.ActorSubject(actor), sourceReference, "v1", hex.EncodeToString(digest[:]), factKey, occurred}, nil
	}
	kind := FactUserActivity
	if login {
		kind = FactLogin
	}
	return []any{factKey, orgID, scaletest.ActorSubject(actor), kind, occurred, "server_activity", sourceReference, "authenticated_resource_ownership", RuleVersion}, nil
}

func scaleReadForIndex(profile scaletest.Profile, index int) (string, bool) {
	if profile.Divisor == 1 {
		actor, ordinal := index/5, index%5
		switch ordinal {
		case 0:
			return "listCatalog", actor < 8000
		case 1:
			return "listTemplates", actor < 8000
		case 2:
			return "getTemplate", actor < 8000
		case 3:
			return "getSourceTemplate", actor < 8000
		default:
			if actor < 5000 {
				return "getCatalogItem", actor < 4000
			}
			return "getSourceCatalogItem", actor < 9000
		}
	}
	offset := 0
	for _, allocation := range scaletest.CuratedReadSchedule() {
		current := allocation.Current / profile.Divisor
		previous := allocation.Previous / profile.Divisor
		if index < offset+current {
			return allocation.Operation, true
		}
		if index < offset+current+previous {
			return allocation.Operation, false
		}
		offset += current + previous
	}
	return "", false
}

func scaleReadActorAndTime(profile scaletest.Profile, index int, current bool, asOf time.Time) (int, time.Time) {
	actor := index % 10000
	if profile.Divisor == 1 {
		actor = index / 5
	}
	occurred := asOf.Add(-25 * time.Hour)
	if current {
		occurred = asOf.Add(-time.Hour)
	}
	return actor, occurred
}

func seedScaleNarrow(ctx context.Context, database *db.DB, profile scaletest.Profile, asOf time.Time) error {
	for _, mode := range []string{"read-facts", "login-facts"} {
		total := 50000 / profile.Divisor
		source := &scaleNarrowCopy{profile: profile, asOf: asOf, mode: mode, total: total}
		count, err := database.Pool.CopyFrom(ctx, pgx.Identifier{"adoption_activity_facts"},
			[]string{"fact_key", "org_id", "actor_subject", "kind", "occurred_at", "source", "source_reference", "attribution_source", "rule_version"}, source)
		if err != nil {
			return err
		}
		if count != int64(total) {
			return fmt.Errorf("narrow %s rows = %d, want %d", mode, count, total)
		}
	}
	receipts := &scaleNarrowCopy{profile: profile, asOf: asOf, mode: "receipts", total: 50000 / profile.Divisor}
	if _, err := database.Pool.CopyFrom(ctx, pgx.Identifier{"adoption_event_receipts"},
		[]string{"org_id", "actor_subject", "event_id", "contract_version", "request_hash", "fact_key", "received_at"}, receipts); err != nil {
		return err
	}
	_, err := database.Pool.Exec(ctx, `INSERT INTO adoption_activity_buckets
		(bucket_key,bucket_start,org_id,kind,actor_subject,feature,cluster_id,fact_count,last_generation)
		SELECT md5('narrow-bucket:'||min(fact_key)),to_timestamp(floor(extract(epoch from occurred_at)/300)*300),org_id,kind,
			actor_subject,COALESCE(feature,''),'',count(*),0
		FROM adoption_activity_facts WHERE fact_key LIKE 'server_activity:scale:%' OR fact_key LIKE 'login:scale:%'
		GROUP BY to_timestamp(floor(extract(epoch from occurred_at)/300)*300),org_id,kind,actor_subject,COALESCE(feature,'')`)
	return err
}

func runScaleNegativeControls(ctx context.Context, store *Store, profile scaletest.Profile, asOf time.Time) error {
	recorder := NewActivityRecorder(store)
	recorder.now = func() time.Time { return asOf.Add(-time.Minute) }
	perCategory := 2000 / profile.Divisor
	operations := []string{"listCatalog", "getCatalogItem", "getSourceCatalogItem", "listTemplates", "getTemplate", "getSourceTemplate"}
	for index := 0; index < perCategory; index++ {
		subject := fmt.Sprintf("excluded-%04d", index%1000)
		if err := recorder.RecordMeaningfulRead(ctx, scaletest.OrgID(96), subject, types.ActorClassHuman, "getOverview"); err == nil {
			return fmt.Errorf("unapproved polling read %d was accepted", index)
		}
		if err := recorder.RecordMeaningfulRead(ctx, scaletest.OrgID(96), subject, types.ActorClassHuman, "tokenRefresh"); err == nil {
			return fmt.Errorf("token refresh %d was accepted as activity", index)
		}
		if err := recorder.RecordMeaningfulRead(ctx, scaletest.OrgID(96), subject, types.ActorClassMachine, operations[index%len(operations)]); err != nil {
			return err
		}
	}
	var facts, receipts int
	if err := store.database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM adoption_activity_facts WHERE actor_subject LIKE 'excluded-%'),
		(SELECT count(*) FROM adoption_event_receipts WHERE actor_subject LIKE 'excluded-%')`).Scan(&facts, &receipts); err != nil {
		return err
	}
	if facts != 0 || receipts != 0 {
		return fmt.Errorf("excluded controls produced facts/receipts %d/%d", facts, receipts)
	}
	return nil
}

func seedScaleUnknown(ctx context.Context, database *db.DB, profile scaletest.Profile, asOf time.Time) error {
	_, err := database.Pool.Exec(ctx, `INSERT INTO audit_events
		(id,org_id,actor,actor_class,action,object_type,object_id,created_at)
		SELECT ('20000000-0000-0000-0000-'||lpad(g::text,12,'0'))::uuid,'org:scale-'||lpad((90+(g%10))::text,3,'0'),
			'excluded-unknown','unknown','organization.updated','organization','unknown-'||g,
			CASE WHEN g<$1/2 THEN $2::timestamptz ELSE $3::timestamptz END::timestamptz
		FROM generate_series(0,$1-1) g`, profile.Unknown, asOf.Add(-time.Hour), asOf.Add(-25*time.Hour))
	return err
}

func resetScaleUnknown(ctx context.Context, database *db.DB, expected int) error {
	return database.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL audit.allow_delete='on'`); err != nil {
			return err
		}
		audit, err := tx.Exec(ctx, `DELETE FROM audit_events WHERE id::text LIKE '20000000-%'`)
		if err != nil {
			return err
		}
		gaps, err := tx.Exec(ctx, `DELETE FROM adoption_coverage_gaps WHERE gap_key LIKE 'audit:20000000-%'`)
		if err != nil {
			return err
		}
		if audit.RowsAffected() != int64(expected) || gaps.RowsAffected() != int64(expected) {
			return fmt.Errorf("unknown reset deleted audit/gaps %d/%d, want %d/%d", audit.RowsAffected(), gaps.RowsAffected(), expected, expected)
		}
		return nil
	})
}
