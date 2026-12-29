package authzrebuild

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresSource reads the relational portion of the authorization projection.
type PostgresSource struct {
	pool *pgxpool.Pool
}

func NewPostgresSource(pool *pgxpool.Pool) *PostgresSource {
	return &PostgresSource{pool: pool}
}

// NewPostgresSourceFromDB adapts the standard database handle.
func NewPostgresSourceFromDB(database *db.DB) *PostgresSource {
	return NewPostgresSource(database.Pool)
}

func (s *PostgresSource) LoadPostgreSQL(ctx context.Context) (Snapshot, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Snapshot{}, fmt.Errorf("authzrebuild: begin postgres snapshot: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	snapshot, err := loadRelationalSnapshot(ctx, tx)
	if err != nil {
		return Snapshot{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Snapshot{}, fmt.Errorf("authzrebuild: finish postgres snapshot: %w", err)
	}
	return snapshot, nil
}

// ListRoleScope supplies all active organizations, including empty orgs.
func (s *PostgresSource) ListRoleScope(ctx context.Context) (authz.RoleScope, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return authz.RoleScope{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	organizations, err := loadOrganizations(ctx, tx)
	if err != nil {
		return authz.RoleScope{}, err
	}
	teams, err := loadTeams(ctx, tx)
	if err != nil {
		return authz.RoleScope{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return authz.RoleScope{}, err
	}
	scope := authz.RoleScope{Teams: teams}
	for _, organization := range organizations {
		if organization.Status == "active" {
			scope.Organizations = append(scope.Organizations, organization.ID)
		}
	}
	return scope, nil
}

// ListTeamGroups implements authz.TeamGroupLister.
func (s *PostgresSource) ListTeamGroups(ctx context.Context) ([]authz.TeamGroupRef, error) {
	scope, err := s.ListRoleScope(ctx)
	if err != nil {
		return nil, err
	}
	return scope.Teams, nil
}

func loadRelationalSnapshot(ctx context.Context, tx pgx.Tx) (Snapshot, error) {
	var snapshot Snapshot
	var err error
	if snapshot.Organizations, err = loadOrganizations(ctx, tx); err != nil {
		return Snapshot{}, err
	}
	if snapshot.Teams, err = loadTeams(ctx, tx); err != nil {
		return Snapshot{}, err
	}
	if snapshot.Parents, err = loadParents(ctx, tx); err != nil {
		return Snapshot{}, err
	}
	if snapshot.TargetGrants, err = loadTargetGrants(ctx, tx); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}

func loadOrganizations(ctx context.Context, tx pgx.Tx) ([]Organization, error) {
	rows, err := tx.Query(ctx, `SELECT id, status FROM organizations ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("authzrebuild: read organizations: %w", err)
	}
	defer rows.Close()
	var organizations []Organization
	for rows.Next() {
		var organization Organization
		if err := rows.Scan(&organization.ID, &organization.Status); err != nil {
			return nil, err
		}
		organizations = append(organizations, organization)
	}
	return organizations, rows.Err()
}

func loadTeams(ctx context.Context, tx pgx.Tx) ([]authz.TeamGroupRef, error) {
	rows, err := tx.Query(ctx, `SELECT t.id, t.org_id, t.role_id, t.keycloak_group_path, r.permissions
		FROM teams t
		JOIN roles r ON r.id=t.role_id AND r.org_id=t.org_id
		JOIN organizations o ON o.id=t.org_id AND o.status='active'
		WHERE t.deleted_at IS NULL
		ORDER BY t.org_id, t.id`)
	if err != nil {
		return nil, fmt.Errorf("authzrebuild: read teams and roles: %w", err)
	}
	defer rows.Close()
	var teams []authz.TeamGroupRef
	for rows.Next() {
		var team authz.TeamGroupRef
		var rawPermissions []byte
		if err := rows.Scan(&team.TeamID, &team.OrgID, &team.RoleID, &team.GroupPath, &rawPermissions); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(rawPermissions, &team.Permissions); err != nil {
			return nil, fmt.Errorf("authzrebuild: decode role permissions for team %q: %w", team.TeamID, err)
		}
		teams = append(teams, team)
	}
	return teams, rows.Err()
}

var parentQueries = []string{
	`SELECT 'cluster', c.id, c.org_id, '', c.state, '{}'::text[]
	 FROM clusters c JOIN organizations o ON o.id=c.org_id AND o.status='active' ORDER BY c.id`,
	`SELECT 'resource_instance', i.id, i.org_id, i.cluster_id, '', '{}'::text[]
	 FROM resource_instances i JOIN organizations o ON o.id=i.org_id AND o.status='active' ORDER BY i.id`,
	`SELECT 'catalog_item', ci.id, '', '', '',
	 COALESCE(array_remove(array_agg(DISTINCT v.payload->>'orgId'), NULL), '{}'::text[])
	 FROM catalog_items ci LEFT JOIN catalog_item_versions v ON v.item_id=ci.id
	 GROUP BY ci.id ORDER BY ci.id`,
	`SELECT 'cloud_account', a.id, a.org_id, '', '', '{}'::text[]
	 FROM cloud_accounts a JOIN organizations o ON o.id=a.org_id AND o.status='active' ORDER BY a.id`,
	`SELECT 'policy_pack', p.id, COALESCE(p.org_id, ''), '', '', '{}'::text[]
	 FROM policy_packs p LEFT JOIN organizations o ON o.id=p.org_id AND o.status='active' ORDER BY p.id`,
	`SELECT 'cluster_set', c.id, c.org_id, '', '', '{}'::text[]
	 FROM cluster_sets c JOIN organizations o ON o.id=c.org_id AND o.status='active' ORDER BY c.id`,
	`SELECT 'tenant_zone', z.id, COALESCE(z.org_id, ''), '', z.state, '{}'::text[]
	 FROM tenant_zones z LEFT JOIN organizations o ON o.id=z.org_id AND o.status='active' ORDER BY z.id`,
	`SELECT 'extension', e.id, COALESCE(e.org_id, ''), '', '', '{}'::text[]
	 FROM extensions e LEFT JOIN organizations o ON o.id=e.org_id AND o.status='active' ORDER BY e.id`,
	`SELECT 'rollout', r.id, r.org_id, '', '', '{}'::text[]
	 FROM rollouts r JOIN organizations o ON o.id=r.org_id AND o.status='active' ORDER BY r.id`,
	`SELECT 'drift_event', d.id, d.org_id, '', d.status, '{}'::text[]
	 FROM drift_events d JOIN organizations o ON o.id=d.org_id AND o.status='active' ORDER BY d.id`,
	`SELECT 'resource_target', t.id, t.org_id, '', '', '{}'::text[]
	 FROM resource_targets t JOIN organizations o ON o.id=t.org_id AND o.status='active' ORDER BY t.id`,
}

func loadParents(ctx context.Context, tx pgx.Tx) ([]ParentRef, error) {
	var parents []ParentRef
	for _, query := range parentQueries {
		rows, err := tx.Query(ctx, query)
		if err != nil {
			return nil, fmt.Errorf("authzrebuild: read parent projection: %w", err)
		}
		for rows.Next() {
			var parent ParentRef
			if err := rows.Scan(&parent.ObjectType, &parent.ObjectID, &parent.OrgID, &parent.ParentID, &parent.State, &parent.Owners); err != nil {
				rows.Close()
				return nil, err
			}
			parents = append(parents, parent)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return parents, nil
}

func loadTargetGrants(ctx context.Context, tx pgx.Tx) ([]TargetGrant, error) {
	rows, err := tx.Query(ctx, `SELECT g.org_id, g.target_id, g.team_id, g.relation
		FROM resource_target_grants g
		JOIN organizations o ON o.id=g.org_id AND o.status='active'
		JOIN resource_targets rt ON rt.id=g.target_id AND rt.org_id=g.org_id
		JOIN teams t ON t.id=g.team_id AND t.org_id=g.org_id
		ORDER BY g.target_id, g.team_id`)
	if err != nil {
		return nil, fmt.Errorf("authzrebuild: read resource target grants: %w", err)
	}
	defer rows.Close()
	var grants []TargetGrant
	for rows.Next() {
		var grant TargetGrant
		if err := rows.Scan(&grant.OrgID, &grant.TargetID, &grant.TeamID, &grant.Relation); err != nil {
			return nil, err
		}
		grants = append(grants, grant)
	}
	return grants, rows.Err()
}
