//go:build integration

package fleetmanager_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/fleetmanager"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

type clusterSetHTTPTenantResolver struct{}

func (clusterSetHTTPTenantResolver) GetTenant(_ context.Context, slug string) (*types.Organization, error) {
	if slug != "acme" {
		return nil, tenancy.ErrOrgNotFound
	}
	return &types.Organization{ID: "org:1", Slug: "acme", Status: types.OrgStatusActive}, nil
}

type clusterSetHTTPAuthorizer struct{}

func (clusterSetHTTPAuthorizer) Check(_ context.Context, _, _ string, object string) (bool, error) {
	return object == authz.OrgObject("org:1"), nil
}

func (clusterSetHTTPAuthorizer) ListObjects(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}

type clusterSetHTTPValidator struct{}

func (clusterSetHTTPValidator) Validate(context.Context, string) (*authn.Identity, error) {
	return &authn.Identity{Subject: "user-1", Organizations: []string{"acme"}}, nil
}

func TestCreateClusterSetDuplicateNameHTTPConflict(t *testing.T) {
	svc, _, _, database := itSetup(t)
	router, api := httpserver.NewRouter(
		slog.New(slog.NewTextHandler(io.Discard, nil)), clusterSetHTTPValidator{}, database,
	)
	fleetmanager.NewHandler(svc, clusterSetHTTPTenantResolver{}, clusterSetHTTPAuthorizer{}).RegisterRoutes(api)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	create := func(name string) (int, string, error) {
		payload, err := json.Marshal(map[string]any{
			"name": name, "labelSelector": map[string]string{"env": "canary"},
		})
		if err != nil {
			return 0, "", err
		}
		req, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/tenants/acme/cluster-sets",
			strings.NewReader(string(payload)))
		if err != nil {
			return 0, "", err
		}
		req.Header.Set("Authorization", "Bearer good")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return 0, "", err
		}
		return resp.StatusCode, string(body), nil
	}

	status, body, err := create("")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusUnprocessableEntity {
		t.Errorf("empty name status = %d, want 422; body = %s", status, body)
	}

	status, body, err = create("canary")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Fatalf("first create status = %d, want 200; body = %s", status, body)
	}
	status, body, err = create("canary")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusConflict {
		t.Fatalf("duplicate create status = %d, want 409; body = %s", status, body)
	}
	if !strings.Contains(body, "cluster set name already exists in tenant") {
		t.Errorf("duplicate response does not contain public conflict detail: %s", body)
	}
	if strings.Contains(body, "SQLSTATE") || strings.Contains(body, "cluster_sets_org_id_name_key") {
		t.Errorf("duplicate response leaks database internals: %s", body)
	}

	type createResult struct {
		status int
		body   string
		err    error
	}
	const concurrentCreates = 8
	results := make(chan createResult, concurrentCreates)
	var wg sync.WaitGroup
	for range concurrentCreates {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, body, err := create("concurrent")
			results <- createResult{status: status, body: body, err: err}
		}()
	}
	wg.Wait()
	close(results)
	var successes, conflicts int
	for result := range results {
		if result.err != nil {
			t.Errorf("concurrent create: %v", result.err)
			continue
		}
		switch result.status {
		case http.StatusOK:
			successes++
		case http.StatusConflict:
			conflicts++
		default:
			t.Errorf("concurrent create status = %d; body = %s", result.status, result.body)
		}
		if strings.Contains(result.body, "SQLSTATE") || strings.Contains(result.body, "cluster_sets_org_id_name_key") {
			t.Errorf("concurrent response leaks database internals: %s", result.body)
		}
	}
	if successes != 1 || conflicts != concurrentCreates-1 {
		t.Errorf("concurrent creates: successes = %d, conflicts = %d; want 1 and %d", successes, conflicts, concurrentCreates-1)
	}

	for _, name := range []string{"canary", "concurrent"} {
		var count int
		if err := database.Pool.QueryRow(context.Background(),
			`SELECT count(*) FROM cluster_sets WHERE org_id = 'org:1' AND name = $1`, name).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Errorf("stored %q cluster sets = %d, want exactly one", name, count)
		}
	}
}

func TestCreateClusterSetDoesNotMapUnrelatedDatabaseErrors(t *testing.T) {
	_, _, _, database := itSetup(t)
	store := fleetmanager.NewStore()
	ctx := context.Background()
	original := &types.ClusterSet{ID: "clusterset:qa-store", OrgID: "org:1", Name: "original"}
	if err := store.CreateClusterSet(ctx, database.Pool, original); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name           string
		clusterSet     *types.ClusterSet
		wantCode       string
		wantConstraint string
	}{
		{
			name:           "same SQLSTATE but primary key constraint",
			clusterSet:     &types.ClusterSet{ID: original.ID, OrgID: "org:1", Name: "different"},
			wantCode:       "23505",
			wantConstraint: "cluster_sets_pkey",
		},
		{
			name:           "foreign key failure",
			clusterSet:     &types.ClusterSet{ID: "clusterset:qa-missing-org", OrgID: "org:missing", Name: "orphan"},
			wantCode:       "23503",
			wantConstraint: "cluster_sets_org_id_fkey",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := store.CreateClusterSet(ctx, database.Pool, tc.clusterSet)
			if err == nil {
				t.Fatal("expected database error")
			}
			if errors.Is(err, fleetmanager.ErrClusterSetNameTaken) {
				t.Fatalf("unrelated database error mapped to name conflict: %v", err)
			}
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) {
				t.Fatalf("error type = %T, want *pgconn.PgError", err)
			}
			if pgErr.Code != tc.wantCode || pgErr.ConstraintName != tc.wantConstraint {
				t.Errorf("database error = SQLSTATE %s constraint %q, want %s/%q", pgErr.Code, pgErr.ConstraintName, tc.wantCode, tc.wantConstraint)
			}
		})
	}
}
