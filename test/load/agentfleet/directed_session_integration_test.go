//go:build integration

package agentfleet

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

func TestServiceEvidenceCompares100And200AgentCountsWithDatabase(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations (id, slug, display_name, keycloak_org_id) VALUES ('org:e2e', 'e2e-org', 'E2E', 'kc-e2e')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO clusters (id, org_id, name, state)
		SELECT 'cluster:load-' || g, 'org:e2e', 'load-' || g, 'active' FROM generate_series(1, 200) AS g`); err != nil {
		t.Fatal(err)
	}
	insertSessions := func(first, last int) {
		t.Helper()
		if _, err := database.Pool.Exec(ctx, `INSERT INTO agent_sessions
			(cluster_id, session_id, owner_instance, created_at, renewed_at, expires_at)
			SELECT 'cluster:load-' || g, gen_random_uuid(), 'pod-a', now(), now(), now() + interval '1 minute'
			FROM generate_series($1::int, $2::int) AS g`, first, last); err != nil {
			t.Fatal(err)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value := 1.0
		if r.URL.Query().Get("query") == `max(inari_agent_sessions_active{service_name="inari-server"})` {
			count, err := countLiveAgentSessions(r.Context(), database)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			value = float64(count)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"status":"success","data":{"result":[{"value":[1,"%v"]}]}}`, value)
	}))
	defer server.Close()
	collect := func(want int64) {
		t.Helper()
		orchestrator := &Orchestrator{
			opts: LiveOptions{Prometheus: &PrometheusClient{Endpoint: server.URL}}, database: database,
			evidence:  EvidenceStore{ArtifactRoot: t.TempDir(), RunID: "e2e-directed-load", ExternalBase: "s3://evidence/agentfleet"},
			artifacts: map[string]ArtifactReference{},
		}
		result := ScenarioResult{ID: "S2"}
		if err := orchestrator.collectPrometheusEvidence(ctx, "S2", &result); err != nil {
			t.Fatal(err)
		}
		comparison := result.ServiceMetricEvidence.GlobalComparison
		if comparison == nil || comparison.DatabaseCount != want || comparison.MetricMax != float64(want) || !comparison.Matches {
			t.Fatalf("global comparison = %+v, want %d matching DB/max samples", comparison, want)
		}
	}
	insertSessions(1, 100)
	collect(100)
	insertSessions(101, 200)
	collect(200)
	if _, err := database.Pool.Exec(ctx, `UPDATE agent_sessions SET expires_at = now() - interval '1 second'
		WHERE cluster_id IN (SELECT 'cluster:load-' || g FROM generate_series(1, 25) AS g)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE agent_sessions SET session_id = gen_random_uuid(), created_at = now()
		WHERE cluster_id IN (SELECT 'cluster:load-' || g FROM generate_series(26, 50) AS g)`); err != nil {
		t.Fatal(err)
	}
	collect(175)
}

func TestDirectedSessionObserverUsesDatabaseLiveness(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations (id, slug, display_name, keycloak_org_id) VALUES ('org:e2e', 'e2e-org', 'E2E', 'kc-e2e')`); err != nil {
		t.Fatal(err)
	}
	full, err := GenerateFleet(validCapturedShape(), "e2e-directed-load", "org:e2e")
	if err != nil {
		t.Fatal(err)
	}
	filtered, err := filterDirectedFixture(full, full.Clusters[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := SeedFixture(ctx, database, filtered); err != nil {
		t.Fatal(err)
	}
	clusterID := filtered.Clusters[0].ID
	if _, err := database.Pool.Exec(ctx, `INSERT INTO agent_sessions (cluster_id, session_id, owner_instance, created_at, renewed_at, expires_at) VALUES ($1, $2, $3, now(), now(), now() + interval '30 seconds')`, clusterID, "00000000-0000-0000-0000-000000000001", "owner-a"); err != nil {
		t.Fatal(err)
	}
	observation, err := waitDirectedOwner(ctx, database, clusterID, "owner-a", time.Second)
	if err != nil {
		t.Fatalf("valid owner observation rejected: %v", err)
	}
	if !observation.Live || observation.OwnerInstance != "owner-a" || observation.SessionID == "" || observation.GenerationSHA256() == "" {
		t.Fatalf("invalid observation %+v", observation)
	}
	if _, err := waitDirectedOwner(ctx, database, clusterID, "owner-b", 50*time.Millisecond); err == nil {
		t.Fatal("wrong selected owner passed")
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE agent_sessions SET expires_at = now() - interval '1 second' WHERE cluster_id = $1`, clusterID); err != nil {
		t.Fatal(err)
	}
	if _, err := observeDirectedSession(ctx, database, clusterID); err == nil {
		t.Fatal("expired session passed")
	}
}
