// Legacy role storage supports built-in seeding, broker/membership
// compatibility, and immutable history. Resource-oriented IAM documents live
// in internal/iam; this package no longer exposes role-management service writes.
package tenancy

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

var (
	ErrRoleNotFound  = errors.New("role not found")
	ErrRoleNameTaken = errors.New("role name already exists in tenant")
	// ErrAdminGuardrail rejects any change that would leave no team bound
	// to a role containing tenant.admin (tenant lockout).
	ErrAdminGuardrail = errors.New("at least one team must retain the tenant.admin permission")
)

// roleNamePattern is the DNS-1123 label format role names must follow:
// they become ClusterRole suffixes (tenant-<slug>-<name>) and URL segments.
// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

const roleColumns = `id, org_id, name, display_name, description, builtin, permissions, created_at, updated_at`

func scanRole(row interface{ Scan(...any) error }) (*types.Role, error) {
	var r types.Role
	err := row.Scan(&r.ID, &r.OrgID, &r.Name, &r.DisplayName, &r.Description, &r.Builtin, &r.Permissions, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// SeedBuiltinRoles inserts the four built-in roles for an org (idempotent
// per name). Called inside the tenant-creation TX.
func (s *Store) SeedBuiltinRoles(ctx context.Context, q db.Querier, orgID string) error {
	const sql = `INSERT INTO roles (org_id, name, display_name, description, builtin, permissions)
	             VALUES ($1,$2,$3,$4,true,$5) ON CONFLICT (org_id, name) DO NOTHING`
	for _, b := range authz.BuiltinRoles() {
		perms, err := jsonBytes(b.Permissions)
		if err != nil {
			return err
		}
		if _, err := q.Exec(ctx, sql, orgID, b.Name, b.DisplayName, b.Description, perms); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ListRoles(ctx context.Context, q db.Querier, orgID string) ([]types.Role, error) {
	const sql = `SELECT ` + roleColumns + ` FROM roles WHERE org_id = $1 ORDER BY name`
	rows, err := q.Query(ctx, sql, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.Role
	for rows.Next() {
		r, err := scanRole(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (s *Store) GetRoleByName(ctx context.Context, q db.Querier, orgID, name string) (*types.Role, error) {
	const sql = `SELECT ` + roleColumns + ` FROM roles WHERE org_id = $1 AND name = $2`
	r, err := scanRole(q.QueryRow(ctx, sql, orgID, name))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrRoleNotFound
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (s *Store) GetRoleByID(ctx context.Context, q db.Querier, orgID, id string) (*types.Role, error) {
	const sql = `SELECT ` + roleColumns + ` FROM roles WHERE org_id = $1 AND id = $2`
	r, err := scanRole(q.QueryRow(ctx, sql, orgID, id))
	// Callers accept a role ID or name: a non-UUID input is simply "not an
	// ID", so the name fallback can run (SQLSTATE 22P02 invalid uuid).
	if errors.Is(err, pgx.ErrNoRows) || isSQLState(err, "22P02") {
		return nil, ErrRoleNotFound
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (s *Store) CreateRole(ctx context.Context, q db.Querier, r *types.Role) error {
	perms, err := jsonBytes(r.Permissions)
	if err != nil {
		return err
	}
	const sql = `INSERT INTO roles (org_id, name, display_name, description, builtin, permissions)
	             VALUES ($1,$2,$3,$4,false,$5) RETURNING id, created_at, updated_at`
	err = q.QueryRow(ctx, sql, r.OrgID, r.Name, r.DisplayName, r.Description, perms).
		Scan(&r.ID, &r.CreatedAt, &r.UpdatedAt)
	if db.IsUniqueViolation(err) {
		return ErrRoleNameTaken
	}
	return err
}

// UpdateRole rewrites the mutable fields of a role row and returns the
// previous permissions for the outbox payload (read FOR UPDATE in the same
// TX, so a concurrent role edit serializes).
func (s *Store) UpdateRole(ctx context.Context, q db.Querier, r *types.Role) ([]string, error) {
	perms, err := jsonBytes(r.Permissions)
	if err != nil {
		return nil, err
	}
	var old []string
	const getOld = `SELECT permissions FROM roles WHERE org_id = $1 AND id = $2 FOR UPDATE`
	if err := q.QueryRow(ctx, getOld, r.OrgID, r.ID).Scan(&old); err != nil {
		return nil, err
	}
	const upd = `UPDATE roles SET name = $3, display_name = $4, description = $5, permissions = $6, updated_at = now()
	             WHERE org_id = $1 AND id = $2`
	tag, err := q.Exec(ctx, upd, r.OrgID, r.ID, r.Name, r.DisplayName, r.Description, perms)
	if err != nil {
		if db.IsUniqueViolation(err) {
			return nil, ErrRoleNameTaken
		}
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrRoleNotFound
	}
	return old, nil
}

func (s *Store) DeleteRole(ctx context.Context, q db.Querier, orgID, id string) error {
	const sql = `DELETE FROM roles WHERE org_id = $1 AND id = $2`
	tag, err := q.Exec(ctx, sql, orgID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrRoleNotFound
	}
	return nil
}

// LockOrgForGuardrail serializes every guardrail-checked mutation of one
// tenant (role edit/delete, RBAC mappings, team delete) by row-locking the
// organizations row inside the mutation TX. Without it, two concurrent
// transactions that each strip tenant.admin from a different role both pass
// AdminGuardrailHolds under READ COMMITTED and lock the tenant out (QA
// finding: TOCTOU proven with interleaved TXs).
func (s *Store) LockOrgForGuardrail(ctx context.Context, q db.Querier, orgID string) error {
	const sql = `SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE`
	var one int
	return q.QueryRow(ctx, sql, orgID).Scan(&one)
}

// AdminGuardrailHolds reports whether at least one team in the org resolves
// to a role containing tenant.admin. Evaluated inside mutation TXs so a
// violating change rolls back.
func (s *Store) AdminGuardrailHolds(ctx context.Context, q db.Querier, orgID string) (bool, error) {
	const sql = `SELECT EXISTS(
		SELECT 1 FROM teams t JOIN roles r ON r.id=t.role_id
		WHERE t.org_id=$1 AND t.deleted_at IS NULL AND r.permissions @> '["tenant.admin"]'::jsonb
		  AND EXISTS (
		    SELECT 1 FROM team_memberships tm
		    JOIN organization_members om ON om.org_id=tm.org_id AND om.user_id=tm.user_id AND om.removed_at IS NULL
		    WHERE tm.org_id=t.org_id AND tm.team_id=t.id
		  ))`
	var ok bool
	return ok, q.QueryRow(ctx, sql, orgID).Scan(&ok)
}

// HasPermission reports whether the user holds any role (via membership)
// containing the permission slug. DB-backed; survives the tenant-freeze FGA
// tuple sweep (approvals fallback, issue #74).
func (s *Store) HasPermission(ctx context.Context, q db.Querier, orgID, userID, permission string) (bool, error) {
	const sql = `SELECT EXISTS(
		SELECT 1 FROM organization_members om
		JOIN team_memberships tm ON tm.org_id=om.org_id AND tm.user_id=om.user_id
		JOIN teams t ON t.org_id=tm.org_id AND t.id=tm.team_id AND t.deleted_at IS NULL
		JOIN roles r ON r.org_id=t.org_id AND r.id=t.role_id
		WHERE om.org_id=$1 AND om.user_id=$2 AND om.removed_at IS NULL AND r.permissions @> $3::jsonb)`
	needle, err := jsonBytes([]string{permission})
	if err != nil {
		return false, err
	}
	var ok bool
	return ok, q.QueryRow(ctx, sql, orgID, userID, needle).Scan(&ok)
}

// ListMemberRoleNames returns the distinct role names a user holds in an
// org via memberships (the /me/permissions roles projection).
func (s *Store) ListMemberRoleNames(ctx context.Context, q db.Querier, orgID, userID string) ([]string, error) {
	const sql = `SELECT DISTINCT r.name FROM organization_members om
		JOIN team_memberships tm ON tm.org_id=om.org_id AND tm.user_id=om.user_id
		JOIN teams t ON t.org_id=tm.org_id AND t.id=tm.team_id AND t.deleted_at IS NULL
		JOIN roles r ON r.org_id=t.org_id AND r.id=t.role_id
		WHERE om.org_id=$1 AND om.user_id=$2 AND om.removed_at IS NULL ORDER BY r.name`
	rows, err := q.Query(ctx, sql, orgID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

// PermissionCatalog exposes the static permission catalog (role editor UI).
func (s *Service) PermissionCatalog() []authz.Permission {
	return authz.PermissionCatalog()
}

func (s *Service) ListRoles(ctx context.Context, orgID string) ([]types.Role, error) {
	return s.store.ListRoles(ctx, s.db.Pool, orgID)
}

// ListMemberRoleNames returns the distinct role names a user holds in an
// org (MeHandler roles projection seam).
func (s *Service) ListMemberRoleNames(ctx context.Context, orgID, userID string) ([]string, error) {
	return s.store.ListMemberRoleNames(ctx, s.db.Pool, orgID, userID)
}

// GetRole resolves a role within a tenant by name or ID.
func (s *Service) GetRole(ctx context.Context, slug, nameOrID string) (*types.Role, error) {
	org, err := s.store.GetOrganizationBySlug(ctx, s.db.Pool, slug)
	if err != nil {
		return nil, err
	}
	r, err := s.store.GetRoleByName(ctx, s.db.Pool, org.ID, nameOrID)
	if errors.Is(err, ErrRoleNotFound) {
		return s.store.GetRoleByID(ctx, s.db.Pool, org.ID, nameOrID)
	}
	return r, err
}

// jsonBytes marshals a value for a jsonb column/parameter.
func jsonBytes(v any) ([]byte, error) { return json.Marshal(v) }
