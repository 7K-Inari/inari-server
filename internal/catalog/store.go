package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

// ErrItemNotFound is returned when a catalog item does not exist.
var ErrItemNotFound = errors.New("catalog: item not found")

// ErrVersionNotFound is returned when a catalog item version does not exist.
var ErrVersionNotFound = errors.New("catalog: version not found")

// ErrOwnershipConflict rejects every attempted ownership transfer or promotion.
var ErrOwnershipConflict = errors.New("catalog: item ownership is immutable")

// Store is the PostgreSQL projection of curated/platform catalog items,
// versions, visibility rules, and tenant pins.
type Store struct{}

func NewStore() *Store { return &Store{} }

func (s *Store) UpsertItem(ctx context.Context, q db.Querier, it *types.CatalogItem) error {
	var ref any
	if it.CapabilityRef != nil {
		raw, err := json.Marshal(it.CapabilityRef)
		if err != nil {
			return err
		}
		ref = raw
	}
	policy := it.ApprovalPolicy
	if policy == "" {
		policy = types.ApprovalPolicyAuto
	}
	present := it.SnapshotPresent || it.SourceID == ""
	var orgID any
	if it.OrgID != "" {
		orgID = it.OrgID
	}
	const sql = `INSERT INTO catalog_items (id, org_id, source, source_id, trust_tier, unsigned, name, display_name, description, category, capability_ref, oci_ref, approval_policy, source_fingerprint, source_generation, snapshot_present)
	             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
	             ON CONFLICT (id) DO UPDATE SET
	               source = EXCLUDED.source,
	               source_id = EXCLUDED.source_id,
	               trust_tier = EXCLUDED.trust_tier,
	               unsigned = EXCLUDED.unsigned,
	               name = EXCLUDED.name,
	               display_name = EXCLUDED.display_name,
	               description = EXCLUDED.description,
	               category = EXCLUDED.category,
	               capability_ref = EXCLUDED.capability_ref,
	               oci_ref = EXCLUDED.oci_ref,
	               approval_policy = EXCLUDED.approval_policy,
	               source_fingerprint = EXCLUDED.source_fingerprint,
	               source_generation = EXCLUDED.source_generation,
	               snapshot_present = EXCLUDED.snapshot_present
	             WHERE catalog_items.org_id IS NOT DISTINCT FROM EXCLUDED.org_id`
	tag, err := q.Exec(ctx, sql, it.ID, orgID, it.Source, it.SourceID, it.TrustTier, it.Unsigned, it.Name, it.DisplayName, it.Description, it.Category, ref, it.OCIRef, policy, it.SourceFingerprint, it.SourceGeneration, present)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", ErrOwnershipConflict, it.ID)
	}
	return nil
}

func (s *Store) UpsertVersion(ctx context.Context, q db.Querier, v *types.CatalogItemVersion) error {
	channel := v.Channel
	if channel == "" {
		channel = "stable"
	}
	present := v.SnapshotPresent || v.ArtifactDigest == ""
	const sql = `INSERT INTO catalog_item_versions (item_id, version, package_version, channel, artifact_ref, artifact_digest, chart_ref, chart_digest, schema, ui_hints, payload, snapshot_present)
	             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
	             ON CONFLICT (item_id, version) DO UPDATE SET
	               package_version = EXCLUDED.package_version,
	               channel = EXCLUDED.channel,
	               artifact_ref = EXCLUDED.artifact_ref,
	               artifact_digest = EXCLUDED.artifact_digest,
	               chart_ref = EXCLUDED.chart_ref,
	               chart_digest = EXCLUDED.chart_digest,
	               schema = EXCLUDED.schema,
	               ui_hints = EXCLUDED.ui_hints,
	               payload = EXCLUDED.payload,
	               snapshot_present = EXCLUDED.snapshot_present`
	_, err := q.Exec(ctx, sql, v.ItemID, v.Version, v.PackageVersion, channel, v.ArtifactRef, v.ArtifactDigest, v.ChartRef, v.ChartDigest, nullJSON(v.Schema), nullJSON(v.UIHints), nullJSON(v.Payload), present)
	return err
}

func scanItem(row pgx.Row) (*types.CatalogItem, error) {
	var it types.CatalogItem
	var orgID *string
	var ref json.RawMessage
	err := row.Scan(&it.ID, &orgID, &it.Source, &it.SourceID, &it.TrustTier, &it.Unsigned, &it.Name, &it.DisplayName, &it.Description,
		&it.Category, &ref, &it.OCIRef, &it.ApprovalPolicy, &it.SourceFingerprint, &it.SourceGeneration, &it.SnapshotPresent, &it.CreatedAt)
	if err != nil {
		return nil, err
	}
	if orgID != nil {
		it.OrgID = *orgID
	}
	if len(ref) > 0 {
		var cr types.CapabilityRef
		if err := json.Unmarshal(ref, &cr); err == nil {
			it.CapabilityRef = &cr
		}
	}
	return &it, nil
}

const itemCols = `id, org_id, source, source_id, trust_tier, unsigned, name, display_name, description, category, capability_ref, oci_ref, approval_policy, source_fingerprint, source_generation, snapshot_present, created_at`

func (s *Store) GetItem(ctx context.Context, q db.Querier, itemID string) (*types.CatalogItem, error) {
	it, err := scanItem(q.QueryRow(ctx, `SELECT `+itemCols+` FROM catalog_items WHERE id = $1`, itemID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrItemNotFound
	}
	return it, err
}

func (s *Store) ListItems(ctx context.Context, q db.Querier) ([]types.CatalogItem, error) {
	return s.listItems(ctx, q, `SELECT `+itemCols+` FROM catalog_items WHERE snapshot_present = true ORDER BY name`)
}

// orderByClause maps the whitelisted sort values to ORDER BY clauses.
// Anything unknown falls back to name ascending — never interpolate client
// input into SQL.
func orderByClause(sort string) string {
	switch sort {
	case types.CatalogSortNameDesc:
		return ` ORDER BY name DESC`
	case types.CatalogSortNewest:
		return ` ORDER BY created_at DESC, name ASC`
	case types.CatalogSortOldest:
		return ` ORDER BY created_at ASC, name ASC`
	default:
		return ` ORDER BY name ASC`
	}
}

// ListItemsFiltered applies the browse facets (q/source/category) and sort
// in SQL (ADR-0009). Pagination happens in the service after discovered
// projections are merged, so no LIMIT/OFFSET here.
func (s *Store) ListItemsFiltered(ctx context.Context, q db.Querier, opts types.CatalogListOptions) ([]types.CatalogItem, error) {
	sql := `SELECT ` + itemCols + ` FROM catalog_items WHERE snapshot_present = true`
	args := []any{}
	if opts.Source != "" {
		args = append(args, opts.Source)
		sql += fmt.Sprintf(` AND source = $%d`, len(args))
	}
	if opts.SourceID != "" {
		args = append(args, opts.SourceID)
		sql += fmt.Sprintf(` AND source_id = $%d`, len(args))
	}
	if opts.TrustTier != "" {
		args = append(args, opts.TrustTier)
		sql += fmt.Sprintf(` AND trust_tier = $%d`, len(args))
	}
	if opts.Category != "" {
		args = append(args, opts.Category)
		sql += fmt.Sprintf(` AND category = $%d`, len(args))
	}
	if opts.Query != "" {
		esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(opts.Query)
		args = append(args, "%"+esc+"%")
		sql += fmt.Sprintf(` AND (name ILIKE $%d OR display_name ILIKE $%d OR description ILIKE $%d)`, len(args), len(args), len(args))
	}
	sql += orderByClause(opts.Sort)
	return s.listItems(ctx, q, sql, args...)
}

func (s *Store) listItems(ctx context.Context, q db.Querier, sql string, args ...any) ([]types.CatalogItem, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.CatalogItem
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *it)
	}
	return out, rows.Err()
}

func (s *Store) ListVersions(ctx context.Context, q db.Querier, itemID string) ([]types.CatalogItemVersion, error) {
	// Empty-version rows are legacy residue from a sync bug (fixed): they
	// can never be deployed, so hide them everywhere.
	const sql = `SELECT item_id, version, package_version, channel, artifact_ref, artifact_digest, chart_ref, chart_digest, schema, ui_hints, payload, snapshot_present
	             FROM catalog_item_versions WHERE item_id = $1 AND version <> '' AND snapshot_present = true ORDER BY version`
	rows, err := q.Query(ctx, sql, itemID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.CatalogItemVersion
	for rows.Next() {
		var v types.CatalogItemVersion
		if err := rows.Scan(&v.ItemID, &v.Version, &v.PackageVersion, &v.Channel, &v.ArtifactRef, &v.ArtifactDigest, &v.ChartRef, &v.ChartDigest, &v.Schema, &v.UIHints, &v.Payload, &v.SnapshotPresent); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ListVersionsForItems returns versions grouped by item ID in one query.
func (s *Store) ListVersionsForItems(ctx context.Context, q db.Querier, itemIDs []string) (map[string][]types.CatalogItemVersion, error) {
	const sql = `SELECT item_id, version, package_version, channel, artifact_ref, artifact_digest, chart_ref, chart_digest, schema, ui_hints, payload, snapshot_present
	             FROM catalog_item_versions WHERE item_id = ANY($1) AND version <> '' AND snapshot_present = true ORDER BY version`
	rows, err := q.Query(ctx, sql, itemIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]types.CatalogItemVersion{}
	for rows.Next() {
		var v types.CatalogItemVersion
		if err := rows.Scan(&v.ItemID, &v.Version, &v.PackageVersion, &v.Channel, &v.ArtifactRef, &v.ArtifactDigest, &v.ChartRef, &v.ChartDigest, &v.Schema, &v.UIHints, &v.Payload, &v.SnapshotPresent); err != nil {
			return nil, err
		}
		out[v.ItemID] = append(out[v.ItemID], v)
	}
	return out, rows.Err()
}

// PinsForOrg returns item_id → pinned version for a tenant in one query.
func (s *Store) PinsForOrg(ctx context.Context, q db.Querier, orgID string) (map[string]string, error) {
	rows, err := q.Query(ctx, `SELECT item_id, version FROM catalog_pins WHERE org_id = $1`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, v string
		if err := rows.Scan(&id, &v); err != nil {
			return nil, err
		}
		out[id] = v
	}
	return out, rows.Err()
}

// SetVisibility replaces all visibility rules for the affected items.
func (s *Store) SetVisibility(ctx context.Context, q db.Querier, rules []types.VisibilityRule) error {
	seen := map[string]bool{}
	for _, r := range rules {
		if seen[r.ItemID] {
			continue
		}
		seen[r.ItemID] = true
		if _, err := q.Exec(ctx, `DELETE FROM catalog_visibility WHERE item_id = $1`, r.ItemID); err != nil {
			return err
		}
	}
	for _, r := range rules {
		cluster := r.ClusterID
		if cluster == "" {
			cluster = "*"
		}
		const sql = `INSERT INTO catalog_visibility (item_id, org_id, cluster_id) VALUES ($1,$2,$3)
		             ON CONFLICT (item_id, org_id, cluster_id) DO NOTHING`
		if _, err := q.Exec(ctx, sql, r.ItemID, r.OrgID, cluster); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23503" && pgErr.ConstraintName == "catalog_visibility_item_id_fkey" {
				return ErrItemNotFound
			}
			return err
		}
	}
	return nil
}

// VisibilityMap returns item_id → rules for all items.
func (s *Store) VisibilityMap(ctx context.Context, q db.Querier) (map[string][]types.VisibilityRule, error) {
	rows, err := q.Query(ctx, `SELECT item_id, org_id, cluster_id FROM catalog_visibility`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]types.VisibilityRule{}
	for rows.Next() {
		var r types.VisibilityRule
		if err := rows.Scan(&r.ItemID, &r.OrgID, &r.ClusterID); err != nil {
			return nil, err
		}
		out[r.ItemID] = append(out[r.ItemID], r)
	}
	return out, rows.Err()
}

// OrgVisibilityMap returns item_id → visible for an org's overlay rows.
func (s *Store) OrgVisibilityMap(ctx context.Context, q db.Querier, orgID string) (map[string]bool, error) {
	rows, err := q.Query(ctx, `SELECT item_id, visible FROM catalog_org_visibility WHERE org_id = $1`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		var v bool
		if err := rows.Scan(&id, &v); err != nil {
			return nil, err
		}
		out[id] = v
	}
	return out, rows.Err()
}

// GetOrgVisibility returns one overlay row (visible, found).
func (s *Store) GetOrgVisibility(ctx context.Context, q db.Querier, orgID, itemID string) (bool, bool, error) {
	var v bool
	err := q.QueryRow(ctx, `SELECT visible FROM catalog_org_visibility WHERE org_id = $1 AND item_id = $2`, orgID, itemID).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return v, true, nil
}

// SetOrgVisibility upserts one org overlay row.
func (s *Store) SetOrgVisibility(ctx context.Context, q db.Querier, orgID, itemID string, visible bool) error {
	const sql = `INSERT INTO catalog_org_visibility (org_id, item_id, visible) VALUES ($1,$2,$3)
	             ON CONFLICT (org_id, item_id) DO UPDATE SET visible = EXCLUDED.visible, updated_at = now()`
	_, err := q.Exec(ctx, sql, orgID, itemID, visible)
	return err
}

func (s *Store) SetPin(ctx context.Context, q db.Querier, pin *types.VersionPin) error {
	const sql = `INSERT INTO catalog_pins (org_id, item_id, version) VALUES ($1,$2,$3)
	             ON CONFLICT (org_id, item_id) DO UPDATE SET version = EXCLUDED.version`
	_, err := q.Exec(ctx, sql, pin.OrgID, pin.ItemID, pin.Version)
	return err
}

func (s *Store) DeletePin(ctx context.Context, q db.Querier, orgID, itemID string) error {
	_, err := q.Exec(ctx, `DELETE FROM catalog_pins WHERE org_id = $1 AND item_id = $2`, orgID, itemID)
	return err
}

func (s *Store) GetPin(ctx context.Context, q db.Querier, orgID, itemID string) (string, error) {
	var v string
	err := q.QueryRow(ctx, `SELECT version FROM catalog_pins WHERE org_id = $1 AND item_id = $2`, orgID, itemID).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func nullJSON(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	return raw
}
