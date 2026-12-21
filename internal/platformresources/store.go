package platformresources

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

// ErrResourceNotFound is returned when a platform resource does not exist.
var ErrResourceNotFound = errors.New("platformresources: resource not found")

// Store is the PostgreSQL projection of tenant platform resources (M7).
type Store struct{}

func NewStore() *Store { return &Store{} }

const resourceCols = `id, org_id, kind, name, desired, status, detail, reported_at, created_at, updated_at`

func scanResource(row pgx.Row) (*types.PlatformResource, error) {
	var r types.PlatformResource
	err := row.Scan(&r.ID, &r.OrgID, &r.Kind, &r.Name, &r.Desired, &r.Status, &r.Detail,
		&r.ReportedAt, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) Get(ctx context.Context, q db.Querier, id string) (*types.PlatformResource, error) {
	r, err := scanResource(q.QueryRow(ctx, `SELECT `+resourceCols+` FROM platform_resources WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrResourceNotFound
	}
	return r, err
}

func (s *Store) List(ctx context.Context, q db.Querier, orgID string) ([]types.PlatformResource, error) {
	rows, err := q.Query(ctx, `SELECT `+resourceCols+` FROM platform_resources WHERE org_id = $1 ORDER BY kind, name`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []types.PlatformResource{}
	for rows.Next() {
		r, err := scanResource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// UpsertDesired inserts the desired state for (org_id, kind, name) or updates
// it when changed. The bool reports whether the row was inserted or its
// desired state actually changed (event-level idempotency).
func (s *Store) UpsertDesired(ctx context.Context, q db.Querier, r *types.PlatformResource) (*types.PlatformResource, bool, error) {
	const upsert = `INSERT INTO platform_resources (id, org_id, kind, name, desired)
	             VALUES ($1, $2, $3, $4, $5)
	             ON CONFLICT (org_id, kind, name) DO UPDATE
	               SET desired = EXCLUDED.desired, updated_at = now()
	               WHERE platform_resources.desired IS DISTINCT FROM EXCLUDED.desired
	             RETURNING ` + resourceCols
	got, err := scanResource(q.QueryRow(ctx, upsert, r.ID, r.OrgID, r.Kind, r.Name, r.Desired))
	if err == nil {
		return got, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, err
	}
	// No change: fetch the current row.
	got, err = scanResource(q.QueryRow(ctx,
		`SELECT `+resourceCols+` FROM platform_resources WHERE org_id = $1 AND kind = $2 AND name = $3`,
		r.OrgID, r.Kind, r.Name))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, ErrResourceNotFound
	}
	if err != nil {
		return nil, false, err
	}
	return got, false, nil
}

// MarkProvisioned sets a terminal ready status for server-provisioned
// resources (e.g. the per-cluster keycloak client, which the control plane
// creates directly via the Keycloak Admin API — no operator CR exists).
func (s *Store) MarkProvisioned(ctx context.Context, q db.Querier, kind types.PlatformResourceKind, name, detail string) error {
	const sql = `UPDATE platform_resources
	             SET status = 'ready', detail = $3, reported_at = now(), updated_at = now()
	             WHERE kind = $1 AND name = $2`
	_, err := q.Exec(ctx, sql, kind, name, detail)
	return err
}

// ApplyStatus records the agent-reported status for the (kind, name) row.
// Returns the updated resource and whether it matched an existing row.
// Name matching is case-insensitive: the rendered provider-keycloak
// TenantClient claim lowercases the client ID (RFC 1123 — uppercase ULIDs
// are invalid object names) while the row is keyed by the original client
// ID, so agent status for the claim must still fold back onto the row.
// (Legacy row names — slugs, tenant-<slug> — are already lowercase, so
// this changes nothing for them.)
func (s *Store) ApplyStatus(ctx context.Context, q db.Querier, kind types.PlatformResourceKind, name string,
	status types.PlatformResourceStatus, detail string, reportedAt *time.Time) (*types.PlatformResource, bool, bool, error) {
	r, err := scanResource(q.QueryRow(ctx, `SELECT `+resourceCols+` FROM platform_resources
		WHERE kind = $1 AND lower(name) = lower($2) FOR UPDATE`, kind, name))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, false, nil
	}
	if err != nil {
		return nil, false, false, err
	}
	if r.Status == status && r.Detail == detail {
		return r, true, false, nil
	}
	const sql = `UPDATE platform_resources
	             SET status = $2, detail = $3, reported_at = COALESCE($4, now()), updated_at = now()
	             WHERE id = $1 RETURNING ` + resourceCols
	r, err = scanResource(q.QueryRow(ctx, sql, r.ID, status, detail, reportedAt))
	return r, true, true, err
}
