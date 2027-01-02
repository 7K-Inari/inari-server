//go:build integration

package rice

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

	"github.com/7K-Inari/inari-server/internal/adoption"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
)

type metadataReachEvaluator struct{ asOf time.Time }

func (e metadataReachEvaluator) EvaluateReach(context.Context, string, string, string, adoption.Window) (ReachEvaluation, error) {
	return ReachEvaluation{Value: 1, WindowStart: e.asOf.Add(-24 * time.Hour), WindowEnd: e.asOf,
		SourceQueryVersion: "reach.org.active_users.v1", AggregateAsOf: e.asOf, RuleVersion: adoption.RuleVersion}, nil
}

type metadataMutationCounts struct {
	proposals     int64
	revisions     int64
	audit         int64
	proposalsHash string
	revisionsHash string
	auditHash     string
}

func metadataRowsHash(ctx context.Context, database *db.DB, table, order, where string) string {
	query := fmt.Sprintf(`SELECT COALESCE(md5(string_agg(md5(row_to_json(t)::text), '' ORDER BY %s)),md5('')) FROM %s t %s`, order, table, where)
	var hash string
	if err := database.Pool.QueryRow(ctx, query).Scan(&hash); err != nil {
		panic(err)
	}
	return hash
}

// metadataCounts includes deterministic full-row hashes, not only counts. The
// hashes cover title/description/currentRevision/updatedAt and all existing
// revision/audit fields, catching rewrites and delete/reinsert at equal counts.
func metadataCounts(ctx context.Context, database *db.DB) metadataMutationCounts {
	var counts metadataMutationCounts
	if err := database.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM rice_proposals),(SELECT count(*) FROM rice_revisions),
		(SELECT count(*) FROM audit_events WHERE object_type='rice_proposal')`).
		Scan(&counts.proposals, &counts.revisions, &counts.audit); err != nil {
		panic(err)
	}
	counts.proposalsHash = metadataRowsHash(ctx, database, "rice_proposals", "id", "")
	counts.revisionsHash = metadataRowsHash(ctx, database, "rice_revisions", "proposal_id,revision", "")
	counts.auditHash = metadataRowsHash(ctx, database, "audit_events", "id", "WHERE object_type='rice_proposal'")
	return counts
}

func newMetadataStore(t *testing.T) (*db.DB, *Store, time.Time) {
	t.Helper()
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	asOf := time.Date(2027, time.January, 15, 12, 0, 0, 0, time.UTC)
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations (id,slug,display_name,keycloak_org_id) VALUES ('org:a','a','A','kc-a')`); err != nil {
		t.Fatal(err)
	}
	store := NewStore(database, audit.NewStore()).WithReachEvaluator(metadataReachEvaluator{asOf: asOf})
	store.now = func() time.Time { return asOf.Add(time.Minute) }
	return database, store, asOf
}

func metadataCases() []struct {
	name        string
	title       string
	description string
	valid       bool
} {
	return []struct {
		name        string
		title       string
		description string
		valid       bool
	}{
		{name: "title one and description zero", title: "a", description: "", valid: true},
		{name: "empty title", title: "", description: "valid", valid: false},
		{name: "whitespace title", title: " \t\n", description: "valid", valid: false},
		{name: "title 160", title: strings.Repeat("a", 160), description: "valid", valid: true},
		{name: "title 161", title: strings.Repeat("a", 161), description: "valid", valid: false},
		{name: "title multibyte 160", title: strings.Repeat("界", 160), description: "valid", valid: true},
		{name: "title multibyte 161", title: strings.Repeat("界", 161), description: "valid", valid: false},
		{name: "description 4000", title: "valid", description: strings.Repeat("d", 4000), valid: true},
		{name: "description 4001", title: "valid", description: strings.Repeat("d", 4001), valid: false},
		{name: "description multibyte 4000", title: "valid", description: strings.Repeat("界", 4000), valid: true},
		{name: "description multibyte 4001", title: "valid", description: strings.Repeat("界", 4001), valid: false},
		{name: "title invalid UTF8", title: string([]byte{0xff}), description: "valid", valid: false},
		{name: "title NUL", title: "bad\x00title", description: "valid", valid: false},
		{name: "description NUL", title: "valid", description: "bad\x00description", valid: false},
	}
}

func metadataInvalidHTTPStatus(name string) int {
	switch name {
	case "empty title", "title 161", "title multibyte 161", "description 4001", "description multibyte 4001":
		return http.StatusUnprocessableEntity
	default:
		return http.StatusBadRequest
	}
}

func TestStoreMetadataBoundariesAndRejectionAtomicity(t *testing.T) {
	database, store, _ := newMetadataStore(t)
	ctx := context.Background()
	for _, test := range metadataCases() {
		t.Run(test.name, func(t *testing.T) {
			before := metadataCounts(ctx, database)
			proposal, err := store.Create(ctx, CreateInput{OwnerScope: "organization", OrgID: "org:a", Title: test.title,
				Description: test.description, Population: "active_users", Window: adoption.Window24h, Actor: "engineer"})
			after := metadataCounts(ctx, database)
			if test.valid {
				if err != nil {
					t.Fatalf("valid metadata rejected: %v", err)
				}
				if proposal.ID.String() == "" || after.proposals != before.proposals+1 || after.revisions != before.revisions+1 || after.audit != before.audit+1 {
					t.Fatalf("valid create mutation = before %+v after %+v", before, after)
				}
				return
			}
			if err == nil {
				t.Fatal("invalid metadata accepted")
			}
			if after != before {
				t.Fatalf("rejected create mutated state: before %+v after %+v", before, after)
			}
		})
	}
}

func TestRealHumaMetadataBoundariesAndRejectionAtomicity(t *testing.T) {
	database, store, _ := newMetadataStore(t)
	ctx := context.Background()
	router, api := httpserver.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), routeIdentityValidator{}, nil)
	(&Handler{store: store, auth: routeHTTPAuthorization{}}).RegisterRoutes(api)
	proposal, err := store.Create(ctx, CreateInput{OwnerScope: "organization", OrgID: "org:a", Title: "baseline",
		Description: "baseline", Population: "active_users", Window: adoption.Window24h, Actor: "engineer"})
	if err != nil {
		t.Fatal(err)
	}
	currentRevision := proposal.CurrentRevision
	for _, test := range metadataCases() {
		t.Run(test.name, func(t *testing.T) {
			if test.name == "title invalid UTF8" {
				// Direct store coverage above retains the invalid UTF-8 case. JSON
				// replaces it during decoding; NUL remains an explicit HTTP case.
				t.Skip("invalid UTF-8 is covered by the direct store table; JSON replaces it during decoding")
			}
			t.Run("create", func(t *testing.T) {
				before := metadataCounts(ctx, database)
				body, err := json.Marshal(map[string]any{"title": test.title, "description": test.description, "population": "active_users", "window": "24h"})
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/a/rice-proposals", bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer test-token")
				req.Header.Set("Content-Type", "application/json")
				response := httptest.NewRecorder()
				router.ServeHTTP(response, req)
				after := metadataCounts(ctx, database)
				if test.valid {
					if response.Code != http.StatusCreated {
						t.Fatalf("status = %d, want 201: %s", response.Code, response.Body.String())
					}
					if after.proposals != before.proposals+1 || after.revisions != before.revisions+1 || after.audit != before.audit+1 {
						t.Fatalf("valid create mutation = before %+v after %+v", before, after)
					}
					return
				}
				if response.Code != metadataInvalidHTTPStatus(test.name) {
					t.Fatalf("status = %d, want %d: %s", response.Code, metadataInvalidHTTPStatus(test.name), response.Body.String())
				}
				if after != before {
					t.Fatalf("rejected create mutated state: before %+v after %+v", before, after)
				}
			})
			t.Run("patch", func(t *testing.T) {
				before := metadataCounts(ctx, database)
				body, err := json.Marshal(map[string]any{"title": test.title, "description": test.description, "expectedRevision": currentRevision})
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodPatch, "/api/v1/tenants/a/rice-proposals/"+proposal.ID.String(), bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer test-token")
				req.Header.Set("Content-Type", "application/json")
				response := httptest.NewRecorder()
				router.ServeHTTP(response, req)
				after := metadataCounts(ctx, database)
				if test.valid {
					if response.Code != http.StatusOK {
						t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
					}
					currentRevision++
					if after.proposals != before.proposals || after.revisions != before.revisions+1 || after.audit != before.audit+1 {
						t.Fatalf("valid patch mutation = before %+v after %+v", before, after)
					}
					return
				}
				if response.Code != metadataInvalidHTTPStatus(test.name) {
					t.Fatalf("status = %d, want %d: %s", response.Code, metadataInvalidHTTPStatus(test.name), response.Body.String())
				}
				if after != before {
					t.Fatalf("rejected patch mutated state: before %+v after %+v", before, after)
				}
			})
		})
	}
}

func TestMetadataStateFingerprintDetectsSameCountRewrite(t *testing.T) {
	database, store, _ := newMetadataStore(t)
	ctx := context.Background()
	proposal, err := store.Create(ctx, CreateInput{OwnerScope: "organization", OrgID: "org:a", Title: "original",
		Description: "original", Population: "active_users", Window: adoption.Window24h, Actor: "engineer"})
	if err != nil {
		t.Fatal(err)
	}
	before := metadataCounts(ctx, database)
	if _, err := database.Pool.Exec(ctx, `UPDATE rice_proposals SET title='rewritten',updated_at=now() WHERE id=$1`, proposal.ID); err != nil {
		t.Fatal(err)
	}
	after := metadataCounts(ctx, database)
	if after.proposals != before.proposals || after.revisions != before.revisions || after.audit != before.audit {
		t.Fatalf("rewrite unexpectedly changed counts: before %+v after %+v", before, after)
	}
	if after.proposalsHash == before.proposalsHash {
		t.Fatal("same-count proposal content rewrite was not detected")
	}
	if after.revisionsHash != before.revisionsHash || after.auditHash != before.auditHash {
		t.Fatal("immutable revision/audit content changed unexpectedly")
	}
}
