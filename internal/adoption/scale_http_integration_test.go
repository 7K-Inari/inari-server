//go:build integration && adoption_scale

package adoption

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/adoption/scaletest"
	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/types"
)

func newScaleHTTPRouter(service *Service, slug, orgID string) http.Handler {
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), scaleIdentityValidator{slug: slug}, nil)
	resolver := &authorizationTenantResolver{org: &types.Organization{ID: orgID, Slug: slug, DisplayName: "Scale"}}
	auth := Authorization{Tenants: resolver, Semantic: authorizationSemantic{allowed: true}, Platform: authorizationPlatform{allowed: true}}
	NewHandler(service, nil, auth).RegisterRoutes(api)
	return router
}

type scaleIdentityValidator struct{ slug string }

func (v scaleIdentityValidator) Validate(context.Context, string) (*authn.Identity, error) {
	return &authn.Identity{Subject: "scale-api", Organizations: []string{v.slug}, ActorClass: types.ActorClassHuman}, nil
}

type scaleHTTPRunner struct {
	t       *testing.T
	router  http.Handler
	warmup  int
	samples int
}

func (r scaleHTTPRunner) measure(operation, scope, window, path string, budget95, budget99 float64) (scaletest.Latency, error) {
	samples := make([]float64, 0, r.samples)
	for index := 0; index < r.warmup+r.samples; index++ {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer scale-token")
		response := httptest.NewRecorder()
		started := time.Now()
		r.router.ServeHTTP(response, req)
		elapsed := time.Since(started)
		if response.Code != http.StatusOK {
			return scaletest.Latency{}, fmt.Errorf("%s returned %d: %s", operation, response.Code, response.Body.String())
		}
		var document any
		decoder := json.NewDecoder(bytes.NewReader(response.Body.Bytes()))
		if err := decoder.Decode(&document); err != nil {
			return scaletest.Latency{}, err
		}
		if err := scaleRejectPrivateJSON(document, "$"); err != nil {
			return scaletest.Latency{}, err
		}
		if index >= r.warmup {
			samples = append(samples, float64(elapsed)/float64(time.Millisecond))
		}
	}
	return scaletest.SummarizeLatency(operation, scope, window, samples, r.warmup, budget95, budget99), nil
}

func scaleRejectPrivateJSON(value any, path string) error {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			normalized := strings.ToLower(strings.ReplaceAll(key, "_", ""))
			switch normalized {
			case "actorsubject", "userid", "email", "activitytimeline", "usertimeline", "auditpayload", "actorclass":
				return fmt.Errorf("private analytics response field %s/%s", path, key)
			}
			if err := scaleRejectPrivateJSON(child, path+"/"+key); err != nil {
				return err
			}
		}
	case []any:
		for index, child := range typed {
			if err := scaleRejectPrivateJSON(child, fmt.Sprintf("%s/%d", path, index)); err != nil {
				return err
			}
		}
	}
	return nil
}

func runScaleHTTPVerification(ctx context.Context, database *db.DB, service *Service, profile scaletest.Profile, asOf time.Time) ([]scaletest.Latency, error) {
	router := newScaleHTTPRouter(service, scaletest.OrgSlug(50), scaletest.RICEOrgID)
	runner := scaleHTTPRunner{router: router, warmup: 20, samples: 200}
	if profile.Name == "smoke-v1" {
		runner.warmup, runner.samples = 2, 20
	}
	before, err := scaleSourceScanCounters(ctx, database)
	if err != nil {
		return nil, err
	}
	latencies := []scaletest.Latency{}
	for _, window := range []string{"24h", "7d", "30d"} {
		checks := []struct {
			operation, scope, path string
			budget95, budget99     float64
		}{
			{operation: "organization-adoption", scope: "organization", path: "/api/v1/tenants/scale-050/adoption?window=" + window, budget95: 250, budget99: 500},
			{operation: "instance-adoption", scope: "instance", path: "/api/v1/platform/adoption?window=" + window, budget95: 250, budget99: 500},
			{operation: "admin-organizations-100", scope: "instance", path: "/api/v1/platform/adoption/organizations?window=" + window + "&limit=100", budget95: 500, budget99: 750},
		}
		for _, check := range checks {
			latency, err := runner.measure(check.operation, check.scope, window, check.path, check.budget95, check.budget99)
			if err != nil {
				return latencies, err
			}
			latencies = append(latencies, latency)
		}
	}
	month := asOf.Format("2006-01")
	for _, check := range []struct{ operation, scope, path string }{
		{operation: "organization-dora", scope: "organization", path: "/api/v1/tenants/scale-050/adoption/dora?month=" + month},
		{operation: "instance-dora", scope: "instance", path: "/api/v1/platform/adoption/dora?month=" + month},
	} {
		latency, err := runner.measure(check.operation, check.scope, "month", check.path, 250, 500)
		if err != nil {
			return latencies, err
		}
		latencies = append(latencies, latency)
	}
	after, err := scaleSourceScanCounters(ctx, database)
	if err != nil {
		return latencies, err
	}
	for table, count := range before {
		if after[table] != count {
			return latencies, fmt.Errorf("fixed API reads changed sequential scans on %s: before=%d after=%d", table, count, after[table])
		}
	}
	return latencies, nil
}

func scaleSourceScanCounters(ctx context.Context, database *db.DB) (map[string]int64, error) {
	counters := map[string]int64{}
	rows, err := database.Pool.Query(ctx, `SELECT relname,seq_scan FROM pg_stat_user_tables
		WHERE relname IN ('audit_events','audit_archive','outbox','adoption_activity_facts')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var count int64
		if err := rows.Scan(&name, &count); err != nil {
			return nil, err
		}
		counters[name] = count
	}
	return counters, rows.Err()
}
