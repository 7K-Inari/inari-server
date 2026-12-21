//go:build integration

package capabilities

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

func setupCapabilityBatchTest(t *testing.T) (*Service, *db.DB) {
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
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations (id, slug, display_name, keycloak_org_id)
		VALUES ('org:1', 'acme', 'Acme', 'kc-1');
		INSERT INTO clusters (id, org_id, name) VALUES ('cluster:1', 'org:1', 'one')`); err != nil {
		t.Fatal(err)
	}
	return NewService(database, NewStore(), audit.NewStore()), database
}

func capabilityBatchItem(name string, action types.CapabilityAction) types.CapabilityItem {
	return types.CapabilityItem{
		Kind: types.CapabilityKindCRD, Group: "example.com", Name: name, Version: "v1",
		Action: action, Schema: json.RawMessage(`{"type":"object"}`),
	}
}

func ingestCounts(t *testing.T, database *db.DB) (int, int) {
	t.Helper()
	var raw []byte
	if err := database.Pool.QueryRow(context.Background(), `SELECT payload FROM audit_events
		WHERE action = 'capabilities.ingested' ORDER BY created_at DESC LIMIT 1`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Upserted int `json:"upserted"`
		Deleted  int `json:"deleted"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	return payload.Upserted, payload.Deleted
}

func TestApplyItemsFoldsDuplicateKeysWithLastActionCounts(t *testing.T) {
	tests := []struct {
		name            string
		items           []types.CapabilityItem
		wantUpserted    int
		wantDeleted     int
		wantLive        []string
		wantFinalSchema string
		wantNilJSON     bool
	}{
		{
			name: "upsert then delete",
			items: []types.CapabilityItem{
				capabilityBatchItem("a", types.CapabilityActionUpsert),
				capabilityBatchItem("b", types.CapabilityActionUpsert),
				capabilityBatchItem("a", types.CapabilityActionDelete),
			},
			wantUpserted: 1, wantDeleted: 0, wantLive: []string{"b"},
		},
		{
			name: "delete then upsert resurrects",
			items: []types.CapabilityItem{
				capabilityBatchItem("a", types.CapabilityActionUpsert),
				capabilityBatchItem("a", types.CapabilityActionDelete),
				{Kind: types.CapabilityKindCRD, Group: "example.com", Name: "a", Version: "v1", Action: types.CapabilityActionUpsert},
			},
			wantUpserted: 1, wantDeleted: 0, wantLive: []string{"a"}, wantNilJSON: true,
		},
		{
			name: "duplicate upsert uses final payload once",
			items: []types.CapabilityItem{
				capabilityBatchItem("a", types.CapabilityActionUpsert),
				{Kind: types.CapabilityKindCRD, Group: "example.com", Name: "a", Version: "v1", Action: types.CapabilityActionUpsert, Schema: json.RawMessage(`{"final":true}`)},
			},
			wantUpserted: 1, wantDeleted: 0, wantLive: []string{"a"}, wantFinalSchema: `{"final":true}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, database := setupCapabilityBatchTest(t)
			if err := svc.Ingest(context.Background(), "org:1", "cluster:1", types.CapabilityIngest{Items: tt.items}); err != nil {
				t.Fatal(err)
			}
			upserted, deleted := ingestCounts(t, database)
			if upserted != tt.wantUpserted || deleted != tt.wantDeleted {
				t.Fatalf("counts = %d/%d, want %d/%d", upserted, deleted, tt.wantUpserted, tt.wantDeleted)
			}
			live, err := svc.List(context.Background(), "cluster:1")
			if err != nil {
				t.Fatal(err)
			}
			if len(live) != len(tt.wantLive) {
				t.Fatalf("live capabilities = %+v", live)
			}
			for i, name := range tt.wantLive {
				if live[i].Name != name {
					t.Fatalf("live[%d] = %s, want %s", i, live[i].Name, name)
				}
			}
			if tt.wantNilJSON && (len(live[0].Schema) != 0 || len(live[0].UIHints) != 0) {
				t.Fatalf("nil JSON hints were not preserved: schema=%s ui=%s", live[0].Schema, live[0].UIHints)
			}
			if tt.wantFinalSchema != "" {
				var gotSchema, wantSchema any
				if err := json.Unmarshal(live[0].Schema, &gotSchema); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal([]byte(tt.wantFinalSchema), &wantSchema); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(gotSchema, wantSchema) {
					t.Fatalf("final schema = %s, want %s", live[0].Schema, tt.wantFinalSchema)
				}
			}
		})
	}
}

func TestUpsertWrapperRetainsLegacyDeleteTaggedSemantics(t *testing.T) {
	svc, database := setupCapabilityBatchTest(t)
	item := capabilityBatchItem("legacy-upsert", types.CapabilityActionDelete)
	if err := svc.store.Upsert(context.Background(), database.Pool, "cluster:1", item); err != nil {
		t.Fatal(err)
	}
	live, err := svc.List(context.Background(), "cluster:1")
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 1 || live[0].Name != item.Name {
		t.Fatalf("legacy Upsert with delete-tagged input produced %+v, want one live row", live)
	}
}

func TestApplyItemsLargeMixedBatch(t *testing.T) {
	svc, database := setupCapabilityBatchTest(t)
	items := make([]types.CapabilityItem, 0, 150)
	for i := 0; i < 100; i++ {
		items = append(items, capabilityBatchItem(fmt.Sprintf("cap-%03d", i), types.CapabilityActionUpsert))
	}
	for i := 0; i < 50; i++ {
		item := capabilityBatchItem(fmt.Sprintf("cap-%03d", i), types.CapabilityActionUpsert)
		item.Schema = json.RawMessage(`{"final":true}`)
		items = append(items, item)
	}
	for i := 0; i < 25; i++ {
		items = append(items, capabilityBatchItem(fmt.Sprintf("cap-%03d", i), types.CapabilityActionDelete))
	}
	if err := svc.Ingest(context.Background(), "org:1", "cluster:1", types.CapabilityIngest{Items: items}); err != nil {
		t.Fatal(err)
	}
	upserted, deleted := ingestCounts(t, database)
	if upserted != 75 || deleted != 0 {
		t.Fatalf("large folded counts = %d/%d, want 75/0", upserted, deleted)
	}
	live, err := svc.List(context.Background(), "cluster:1")
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 75 {
		t.Fatalf("live rows = %d, want 75", len(live))
	}
}

func TestCapabilityReplayAndSoftDeleteResurrection(t *testing.T) {
	svc, database := setupCapabilityBatchTest(t)
	ctx := context.Background()
	item := capabilityBatchItem("resurrect", types.CapabilityActionUpsert)
	if err := svc.store.Upsert(ctx, database.Pool, "cluster:1", item); err != nil {
		t.Fatal(err)
	}
	before, err := svc.List(ctx, "cluster:1")
	if err != nil || len(before) != 1 {
		t.Fatalf("initial list = %+v, %v", before, err)
	}
	if err := svc.Ingest(ctx, "org:1", "cluster:1", types.CapabilityIngest{Items: []types.CapabilityItem{capabilityBatchItem("resurrect", types.CapabilityActionDelete)}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := svc.Ingest(ctx, "org:1", "cluster:1", types.CapabilityIngest{Items: []types.CapabilityItem{item}}); err != nil {
			t.Fatal(err)
		}
	}
	after, err := svc.List(ctx, "cluster:1")
	if err != nil || len(after) != 1 {
		t.Fatalf("resurrected list = %+v, %v", after, err)
	}
	if after[0].ID != before[0].ID || !after[0].FirstSeenAt.Equal(before[0].FirstSeenAt) || after[0].DeletedAt != nil {
		t.Fatalf("resurrection changed identity/lifecycle incorrectly: before=%+v after=%+v", before[0], after[0])
	}
	if after[0].LastSeenAt.Before(before[0].LastSeenAt) {
		t.Fatal("last_seen moved backwards on replay")
	}
}

type countingCapabilityQuerier struct {
	db.Querier
	execs   int
	queries int
}

func (q *countingCapabilityQuerier) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	q.execs++
	return q.Querier.Exec(ctx, sql, args...)
}

func (q *countingCapabilityQuerier) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	q.queries++
	return q.Querier.Query(ctx, sql, args...)
}

func BenchmarkApplyItemsProtocolChunk(b *testing.B) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		b.Skipf("testcontainers unavailable: %v", err)
	}
	dsn, err := pg.CreateDatabase(ctx, fmt.Sprintf("capability_benchmark_%d", time.Now().UnixNano()))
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
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations (id, slug, display_name, keycloak_org_id)
		VALUES ('org:1', 'acme', 'Acme', 'kc-1');
		INSERT INTO clusters (id, org_id, name) VALUES ('cluster:1', 'org:1', 'one')`); err != nil {
		b.Fatal(err)
	}
	svc := NewService(database, NewStore(), audit.NewStore())
	items := make([]types.CapabilityItem, 0, 128)
	for i := 0; i < 96; i++ {
		items = append(items, capabilityBatchItem(fmt.Sprintf("bench-%03d", i), types.CapabilityActionUpsert))
	}
	for i := 0; i < 32; i++ {
		items = append(items, capabilityBatchItem(fmt.Sprintf("bench-%03d", i), types.CapabilityActionDelete))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := svc.Ingest(ctx, "org:1", "cluster:1", types.CapabilityIngest{Items: items}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestSoftDeleteMissingUsesOneSetBasedStatement(t *testing.T) {
	for _, keep := range [][]types.CapabilityItem{nil, {capabilityBatchItem("a", types.CapabilityActionUpsert)}} {
		svc, database := setupCapabilityBatchTest(t)
		for _, name := range []string{"a", "b", "c"} {
			if err := svc.store.Upsert(context.Background(), database.Pool, "cluster:1", capabilityBatchItem(name, types.CapabilityActionUpsert)); err != nil {
				t.Fatal(err)
			}
		}
		counting := &countingCapabilityQuerier{Querier: database.Pool}
		wantDeleted := 3
		if len(keep) > 0 {
			wantDeleted = 2
		}
		deleted, err := svc.store.SoftDeleteMissing(context.Background(), counting, "cluster:1", keep)
		if err != nil {
			t.Fatal(err)
		}
		if deleted != wantDeleted || counting.execs != 1 || counting.queries != 0 {
			t.Fatalf("deleted/statements = %d/%d exec + %d query, want %d/1 exec + 0 query", deleted, counting.execs, counting.queries, wantDeleted)
		}
	}
}
