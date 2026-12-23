// Package capabilities persists agent-reported capability-update events as
// versioned Capability records. Ingest is idempotent: replays converge.
package capabilities

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

// Store is the PostgreSQL projection of discovered capabilities.
type Store struct{}

func NewStore() *Store { return &Store{} }

type capabilityKey struct {
	kind, group, name, version string
}

func keyForItem(item types.CapabilityItem) capabilityKey {
	return capabilityKey{kind: string(item.Kind), group: item.Group, name: item.Name, version: item.Version}
}

func sortedCapabilityKeys(items map[capabilityKey]types.CapabilityItem) []capabilityKey {
	keys := make([]capabilityKey, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		if a.group != b.group {
			return a.group < b.group
		}
		if a.name != b.name {
			return a.name < b.name
		}
		return a.version < b.version
	})
	return keys
}

func capabilityArrays(items map[capabilityKey]types.CapabilityItem, action types.CapabilityAction) ([]string, []string, []string, []string, []string) {
	kinds := make([]string, 0, len(items))
	groups := make([]string, 0, len(items))
	names := make([]string, 0, len(items))
	versions := make([]string, 0, len(items))
	modes := make([]string, 0, len(items))
	for _, key := range sortedCapabilityKeys(items) {
		item := items[key]
		if action != "" && item.Action != action {
			continue
		}
		mode := item.ManagementMode
		if mode == "" {
			mode = types.ManagementModeObserveOnly
		}
		kinds = append(kinds, key.kind)
		groups = append(groups, key.group)
		names = append(names, key.name)
		versions = append(versions, key.version)
		modes = append(modes, string(mode))
	}
	return kinds, groups, names, versions, modes
}

func jsonArray(items map[capabilityKey]types.CapabilityItem, action types.CapabilityAction, ui bool) [][]byte {
	out := make([][]byte, 0, len(items))
	for _, key := range sortedCapabilityKeys(items) {
		item := items[key]
		if action != "" && item.Action != action {
			continue
		}
		raw := item.Schema
		if ui {
			raw = item.UIHints
		}
		if len(raw) == 0 {
			out = append(out, nil)
		} else {
			out = append(out, []byte(raw))
		}
	}
	return out
}

// UpsertBatch applies each final upsert action in one set-based statement.
func (s *Store) UpsertBatch(ctx context.Context, q db.Querier, clusterID string, items []types.CapabilityItem) error {
	folded := foldCapabilityItems(items)
	kinds, groups, names, versions, modes := capabilityArrays(folded, types.CapabilityActionUpsert)
	if len(kinds) == 0 {
		return nil
	}
	const sql = `INSERT INTO capabilities
		(cluster_id, kind, name, "group", version, schema, ui_hints, management_mode)
		SELECT $1, u.kind::capability_kind, u.name, u."group", u.version,
		       j.schema, j.ui_hints, u.management_mode::management_mode
		FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[], $6::text[]) WITH ORDINALITY AS u(kind, name, "group", version, management_mode, ord)
		JOIN UNNEST($7::jsonb[], $8::jsonb[]) WITH ORDINALITY AS j(schema, ui_hints, ord)
		  ON j.ord = u.ord
		ON CONFLICT (cluster_id, kind, "group", name, version) DO UPDATE SET
			schema = EXCLUDED.schema,
			ui_hints = EXCLUDED.ui_hints,
			management_mode = EXCLUDED.management_mode,
			last_seen_at = now(),
			deleted_at = NULL`
	_, err := q.Exec(ctx, sql, clusterID, kinds, names, groups, versions, modes,
		jsonArray(folded, types.CapabilityActionUpsert, false), jsonArray(folded, types.CapabilityActionUpsert, true))
	return err
}

// Upsert preserves the single-row store seam used by catalog fixtures.
func (s *Store) Upsert(ctx context.Context, q db.Querier, clusterID string, item types.CapabilityItem) error {
	item.Action = types.CapabilityActionUpsert
	return s.UpsertBatch(ctx, q, clusterID, []types.CapabilityItem{item})
}

// SoftDeleteBatch applies final delete actions in one statement and returns
// the number of previously live rows actually deleted.
func (s *Store) SoftDeleteBatch(ctx context.Context, q db.Querier, clusterID string, items []types.CapabilityItem) (int, error) {
	folded := foldCapabilityItems(items)
	kinds, groups, names, versions, _ := capabilityArrays(folded, types.CapabilityActionDelete)
	if len(kinds) == 0 {
		return 0, nil
	}
	const sql = `UPDATE capabilities AS c SET deleted_at = now()
		FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[]) AS d(kind, "group", name, version)
		WHERE c.cluster_id = $1
		  AND c.kind = d.kind::capability_kind
		  AND c."group" = d."group" AND c.name = d.name AND c.version = d.version
		  AND c.deleted_at IS NULL`
	tag, err := q.Exec(ctx, sql, clusterID, kinds, groups, names, versions)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func (s *Store) SoftDelete(ctx context.Context, q db.Querier, clusterID string, item types.CapabilityItem) (bool, error) {
	item.Action = types.CapabilityActionDelete
	deleted, err := s.SoftDeleteBatch(ctx, q, clusterID, []types.CapabilityItem{item})
	return deleted > 0, err
}

// SoftDeleteMissing marks every live capability not in keep as deleted in one
// statement. Empty and nil keep sets explicitly mean an empty full snapshot.
func (s *Store) SoftDeleteMissing(ctx context.Context, q db.Querier, clusterID string, keep []types.CapabilityItem) (int, error) {
	folded := foldCapabilityItems(keep)
	kinds, groups, names, versions, _ := capabilityArrays(folded, "")
	var (
		tag pgconn.CommandTag
		err error
	)
	if len(kinds) == 0 {
		tag, err = q.Exec(ctx, `UPDATE capabilities SET deleted_at = now()
			WHERE cluster_id = $1 AND deleted_at IS NULL`, clusterID)
	} else {
		const sql = `UPDATE capabilities AS c SET deleted_at = now()
			WHERE c.cluster_id = $1 AND c.deleted_at IS NULL
			  AND NOT EXISTS (
				SELECT 1 FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[]) AS k(kind, "group", name, version)
				WHERE c.kind = k.kind::capability_kind
				  AND c."group" = k."group" AND c.name = k.name AND c.version = k.version
			  )`
		tag, err = q.Exec(ctx, sql, clusterID, kinds, groups, names, versions)
	}
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// List returns the live capabilities of a cluster.
func (s *Store) List(ctx context.Context, q db.Querier, clusterID string) ([]types.Capability, error) {
	const sql = `SELECT id, cluster_id, kind, name, "group", version, schema, ui_hints, management_mode,
	                    first_seen_at, last_seen_at, deleted_at
	             FROM capabilities WHERE cluster_id = $1 AND deleted_at IS NULL
	             ORDER BY kind, "group", name, version`
	return s.list(ctx, q, sql, clusterID)
}

// ListForOrg returns all live capabilities on the org's clusters in one query.
func (s *Store) ListForOrg(ctx context.Context, q db.Querier, orgID string) ([]types.Capability, error) {
	const sql = `SELECT c.id, c.cluster_id, c.kind, c.name, c."group", c.version, c.schema, c.ui_hints, c.management_mode,
	                    c.first_seen_at, c.last_seen_at, c.deleted_at
	             FROM capabilities c JOIN clusters cl ON cl.id=c.cluster_id AND cl.org_id=$1
	             WHERE c.deleted_at IS NULL
	             ORDER BY c.cluster_id, c.kind, "group", name, version`
	return s.list(ctx, q, sql, orgID)
}

func (s *Store) list(ctx context.Context, q db.Querier, sql string, args ...any) ([]types.Capability, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.Capability
	for rows.Next() {
		var c types.Capability
		if err := rows.Scan(&c.ID, &c.ClusterID, &c.Kind, &c.Name, &c.Group, &c.Version,
			&c.Schema, &c.UIHints, &c.ManagementMode, &c.FirstSeenAt, &c.LastSeenAt, &c.DeletedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Service ingests capability updates with audit + outbox in one TX.
type Service struct {
	db      *db.DB
	store   *Store
	audit   *audit.Store
	metrics Metrics
}

func NewService(d *db.DB, store *Store, auditStore *audit.Store) *Service {
	return &Service{db: d, store: store, audit: auditStore}
}

// Ingest persists one incremental capability-update for a cluster.
func (s *Service) Ingest(ctx context.Context, orgID, clusterID string, upd types.CapabilityIngest) error {
	var upserted, deleted int
	err := s.db.WithTx(ctx, func(tx pgx.Tx) error {
		var err error
		upserted, deleted, err = s.applyItems(ctx, tx, clusterID, upd.Items)
		if err != nil {
			return err
		}
		if upd.StateChecksum != "" {
			const sql = `UPDATE clusters SET capability_checksum = $2, last_seen_at = now() WHERE id = $1`
			if _, err := tx.Exec(ctx, sql, clusterID, upd.StateChecksum); err != nil {
				return err
			}
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: orgID, Actor: "agent:" + clusterID, Action: "capabilities.ingested",
			ObjectType: "cluster", ObjectID: clusterID,
			Payload: json.RawMessage(fmt.Sprintf(`{"upserted":%d,"deleted":%d,"fullSync":%t}`, upserted, deleted, false)),
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, orgID, types.EventCapabilitiesIngested, types.CapabilitiesIngestedPayload{
			OrgID: orgID, ClusterID: clusterID,
			Upserted: upserted, Deleted: deleted,
			FullSync: false, StateChecksum: upd.StateChecksum,
		})
	})
	if err != nil {
		return fmt.Errorf("capabilities: ingest: %w", err)
	}
	return nil
}

// IngestChunk applies one chunk; reconciliation/checksum/audit wait for the
// terminal chunk, preserving the existing framed full-sync contract.
func (s *Service) IngestChunk(ctx context.Context, orgID, clusterID string, items []types.CapabilityItem) (int, error) {
	var upserted int
	err := s.db.WithTx(ctx, func(tx pgx.Tx) error {
		var err error
		upserted, _, err = s.applyItems(ctx, tx, clusterID, items)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("capabilities: ingest chunk: %w", err)
	}
	return upserted, nil
}

// FinalizeSync reconciles the full-sync keep set and writes one aggregate
// audit/outbox pair in the same transaction.
func (s *Service) FinalizeSync(ctx context.Context, orgID, clusterID string, keep []types.CapabilityItem, stateChecksum string, upserted int) (int, error) {
	started := time.Now()
	statements := 0
	var deleted int
	var err error
	defer func() { s.recordMetric(ctx, "finalize_sync", len(keep), statements, started, err) }()
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		var err error
		statements++
		deleted, err = s.store.SoftDeleteMissing(ctx, tx, clusterID, keep)
		if err != nil {
			return err
		}
		if stateChecksum != "" {
			const sql = `UPDATE clusters SET capability_checksum = $2, last_seen_at = now() WHERE id = $1`
			if _, err := tx.Exec(ctx, sql, clusterID, stateChecksum); err != nil {
				return err
			}
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: orgID, Actor: "agent:" + clusterID, Action: "capabilities.ingested",
			ObjectType: "cluster", ObjectID: clusterID,
			Payload: json.RawMessage(fmt.Sprintf(`{"upserted":%d,"deleted":%d,"fullSync":%t}`, upserted, deleted, true)),
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, orgID, types.EventCapabilitiesIngested, types.CapabilitiesIngestedPayload{
			OrgID: orgID, ClusterID: clusterID,
			Upserted: upserted, Deleted: deleted,
			FullSync: true, StateChecksum: stateChecksum,
		})
	})
	if err != nil {
		return 0, fmt.Errorf("capabilities: finalize sync: %w", err)
	}
	return deleted, nil
}

func foldCapabilityItems(items []types.CapabilityItem) map[capabilityKey]types.CapabilityItem {
	folded := make(map[capabilityKey]types.CapabilityItem, len(items))
	for _, item := range items {
		if item.Action != types.CapabilityActionDelete {
			item.Action = types.CapabilityActionUpsert
		}
		folded[keyForItem(item)] = item
	}
	return folded
}

// applyItems folds duplicate keys before issuing at most one upsert and one
// delete statement. Final actions on different keys are disjoint, so their
// statement order cannot change the result.
func (s *Service) applyItems(ctx context.Context, tx pgx.Tx, clusterID string, items []types.CapabilityItem) (upserted, deleted int, err error) {
	started := time.Now()
	statements := 0
	defer func() { s.recordMetric(ctx, "apply_items", len(items), statements, started, err) }()
	folded := foldCapabilityItems(items)
	for _, key := range sortedCapabilityKeys(folded) {
		if folded[key].Action == types.CapabilityActionUpsert {
			upserted++
		}
	}
	if upserted > 0 {
		statements++
		if err = s.store.UpsertBatch(ctx, tx, clusterID, items); err != nil {
			return 0, 0, err
		}
	}
	deleted, err = s.store.SoftDeleteBatch(ctx, tx, clusterID, items)
	if deleted > 0 || hasCapabilityDelete(folded) {
		statements++
	}
	if err != nil {
		return 0, 0, err
	}
	return upserted, deleted, nil
}

func hasCapabilityDelete(items map[capabilityKey]types.CapabilityItem) bool {
	for _, item := range items {
		if item.Action == types.CapabilityActionDelete {
			return true
		}
	}
	return false
}

// List returns the live capabilities of a cluster.
func (s *Service) List(ctx context.Context, clusterID string) ([]types.Capability, error) {
	return s.store.List(ctx, s.db.Pool, clusterID)
}
