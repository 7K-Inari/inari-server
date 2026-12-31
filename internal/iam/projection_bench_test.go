//go:build integration

package iam

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/cache"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/testutil"
)

func BenchmarkProjectionOpenFGA(b *testing.B) {
	fixture, projector, _ := newProjectionOpenFGABenchmark(b)
	ctx := context.Background()
	b.ResetTimer()
	for iteration := 0; iteration < b.N; iteration++ {
		report, err := projector.ReconcileOrganization(ctx, fixture.orgs[0])
		if err != nil || !report.Verified {
			b.Fatalf("projection = %+v, %v", report, err)
		}
		b.ReportMetric(float64(report.Desired), "desired_tuples")
		b.ReportMetric(float64(report.ReadPages), "read_pages")
	}
}

func BenchmarkRebuildOpenFGA(b *testing.B) {
	fixture, projector, _ := newProjectionOpenFGABenchmark(b)
	rebuilder, err := NewRebuilder(projector, RebuildOptions{})
	if err != nil {
		b.Fatal(err)
	}
	fence := newFakeGlobalMaintenanceFence()
	ctx := context.Background()
	b.ResetTimer()
	for iteration := 0; iteration < b.N; iteration++ {
		report, err := rebuilder.RebuildAll(ctx, fence)
		if err != nil || !report.Verified || report.Organizations != len(fixture.orgs) {
			b.Fatalf("rebuild = %+v, %v", report, err)
		}
		b.ReportMetric(float64(report.Desired), "desired_tuples")
		b.ReportMetric(float64(report.ReadPages), "read_pages")
	}
}

func newProjectionOpenFGABenchmark(b *testing.B) (*iamStoreFixture, *Projector, *authz.OpenFGAStore) {
	b.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	b.Cleanup(cancel)
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		b.Skipf("testcontainers unavailable: %v", err)
	}
	dsn, err := pg.CreateDatabase(ctx, fmt.Sprintf("it_bench_%d", time.Now().UnixNano()))
	if err != nil {
		b.Fatal(err)
	}
	database, err := db.Connect(ctx, dsn)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(database.Close)
	if err := database.Migrate(ctx); err != nil {
		b.Fatal(err)
	}
	fixture := newProjectionBenchmarkDatabaseFixture(b, database)
	resolver, err := NewSQLResourceResolver(database.Pool, DefaultResolverLimits())
	if err != nil {
		b.Fatal(err)
	}
	for _, orgID := range fixture.orgs {
		if _, err := fixture.store.SeedDefaultsAtomic(ctx, orgID, resolver); err != nil {
			b.Fatal(err)
		}
	}
	endpoint, err := testutil.SharedOpenFGA(ctx)
	if err != nil {
		b.Skipf("testcontainers unavailable: %v", err)
	}
	if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "http://" + endpoint
	}
	storeName := fmt.Sprintf("iam-projection-bench-%d", time.Now().UnixNano())
	fga, err := authz.NewOpenFGAStoreV2(ctx, endpoint, storeName)
	if err != nil {
		b.Fatal(err)
	}
	reader, err := NewProjectionOpenFGAReader(ctx, endpoint, storeName)
	if err != nil {
		b.Fatal(err)
	}
	writer, err := NewScopedProjectionWriter(authz.NewInvalidatingStore(fga, cache.NewMemory(10000), "memory"))
	if err != nil {
		b.Fatal(err)
	}
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		b.Fatal(err)
	}
	options := DefaultProjectionOptions()
	options.Owner = "projection-benchmark"
	projector, err := NewProjector(database, compiler, writer, reader, options)
	if err != nil {
		b.Fatal(err)
	}
	return fixture, projector, fga
}

func newProjectionBenchmarkDatabaseFixture(b *testing.B, database *db.DB) *iamStoreFixture {
	b.Helper()
	fixture := &iamStoreFixture{database: database, store: NewStore(database), orgs: []string{"org:org-a", "org:org-b"}, teamIDs: map[string]map[string]string{}}
	ctx := context.Background()
	for _, orgID := range fixture.orgs {
		token := orgID[4:]
		if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES ($1,$2,$3,$4)`, orgID, token, token, "kc-"+token); err != nil {
			b.Fatal(err)
		}
		var legacyRoleID string
		if err := database.Pool.QueryRow(ctx, `INSERT INTO roles(org_id,name,display_name) VALUES ($1,'legacy','Legacy') RETURNING id`, orgID).Scan(&legacyRoleID); err != nil {
			b.Fatal(err)
		}
		fixture.teamIDs[orgID] = map[string]string{}
		for _, team := range []string{"org-admins", "platform-team", "developers", "viewers"} {
			var id string
			if err := database.Pool.QueryRow(ctx, `INSERT INTO teams(org_id,name,role_id,keycloak_group_path) VALUES ($1,$2,$3,$4) RETURNING id`, orgID, team, legacyRoleID, "/"+token+"/"+team).Scan(&id); err != nil {
				b.Fatal(err)
			}
			fixture.teamIDs[orgID][team] = id
		}
		if _, err := database.Pool.Exec(ctx, `INSERT INTO clusters(id,org_id,name) VALUES ($1,$2,$1)`, "cluster-"+token, orgID); err != nil {
			b.Fatal(err)
		}
		if err := fixture.store.EnsureOrganization(ctx, database.Pool, orgID); err != nil {
			b.Fatal(err)
		}
	}
	for _, userID := range []string{"user-a", "user-b"} {
		if _, err := database.Pool.Exec(ctx, `INSERT INTO users(id) VALUES ($1)`, userID); err != nil {
			b.Fatal(err)
		}
		for _, orgID := range fixture.orgs {
			if _, err := database.Pool.Exec(ctx, `INSERT INTO organization_members(org_id,user_id) VALUES ($1,$2)`, orgID, userID); err != nil {
				b.Fatal(err)
			}
		}
	}
	return fixture
}
