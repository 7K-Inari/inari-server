// Package tenancy implements the Tenancy & Identity module: tenant lifecycle
// backed by Keycloak Organizations, teams as groups tenant-<slug>/<team>,
// and DB projection with audit + outbox writes.
package tenancy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/planlimits"
	"github.com/7K-Inari/inari-server/internal/types"
)

// IdentityProvider abstracts the Keycloak Admin API.
type IdentityProvider interface {
	CreateOrganization(ctx context.Context, alias, displayName string) (kcOrgID string, err error)
	UpdateOrganization(ctx context.Context, kcOrgID, displayName string) error
	DeleteOrganization(ctx context.Context, kcOrgID string) error
	CreateGroup(ctx context.Context, path string) (groupID string, err error)
	DeleteGroup(ctx context.Context, path string) error
	// ListOrganizations returns the aliases of orgs the user is a member of.
	ListOrganizations(ctx context.Context, userID string) ([]string, error)
	AddOrganizationMember(ctx context.Context, kcOrgID, userID string) error
	RemoveOrganizationMember(ctx context.Context, kcOrgID, userID string) error
	// ListOrganizationMembers returns the full user profiles of every member
	// of the Keycloak Organization — including members with no team/role
	// assignment, who have no row in the memberships projection.
	ListOrganizationMembers(ctx context.Context, kcOrgID string) ([]*types.User, error)
	AddGroupMember(ctx context.Context, groupPath, userID string) error
	RemoveGroupMember(ctx context.Context, groupPath, userID string) error
	// ListGroupMembers returns the Keycloak user ids in the group at the path.
	ListGroupMembers(ctx context.Context, groupPath string) ([]string, error)
	GetUser(ctx context.Context, userID string) (*types.User, error)
	// GetUserByEmail resolves a realm user by exact email match (member
	// management accepts an email in place of a Keycloak UUID).
	GetUserByEmail(ctx context.Context, email string) (*types.User, error)
}

// OrganizationEnsurer recovers an exact-alias create conflict. Only the
// privileged actor-free lifecycle uses it; interactive creation stays strict.
type OrganizationEnsurer interface {
	EnsureOrganization(ctx context.Context, alias, displayName string) (kcOrgID string, err error)
}

// DefaultTeams are created with every tenant, each bound to a built-in
// role. org-admins is the anchor team for the tenant's first administrator
// — without it no one could ever reach the admin role (every admin-granting
// route is admin gated, and the deletion/RBAC routes require it), which the
// live e2e run proved makes tenants unmanageable.
var DefaultTeams = []struct {
	Name     string
	RoleName string
}{
	{OrgAdminsTeamName, authz.BuiltinRoleAdmin},
	{PlatformTeamName, authz.BuiltinRoleOperator},
	{DevelopersTeamName, authz.BuiltinRoleEditor},
	{ViewersTeamName, authz.BuiltinRoleViewer},
}

var (
	ErrSlugTaken           = errors.New("tenant slug already exists")
	ErrOrgNotFound         = errors.New("organization not found")
	ErrUserNotFound        = errors.New("user not found")
	ErrTeamNotFound        = errors.New("team not found")
	ErrGroupNotFound       = errors.New("keycloak group not found")
	ErrTeamDeletionPending = errors.New("team deletion reconciliation is pending")
	ErrTeamNameTaken       = errors.New("team name already exists in tenant")
	ErrDefaultTeam         = errors.New("default teams cannot be modified")
	// ErrMembersTeamInUse rejects deleting the "members" team while a
	// brokered IdP exists: its Hardcoded Group mapper targets the team's
	// Keycloak group, so deletion would break brokered logins (ADR-0004).
	ErrMembersTeamInUse = errors.New("members team is required by the brokered identity provider")
)

var errTeamGroupGenerationStale = errors.New("tenancy: keycloak group generation was deleted during creation")

// PlatformTeamName is the default team that receives the tenant creator.
const PlatformTeamName = "platform-team"

// OrgAdminsTeamName is the anchor team granting the admin role; it is also
// created with every tenant and receives the tenant creator so the first
// administrator exists without a circular admin-gated grant.
const OrgAdminsTeamName = "org-admins"

// DevelopersTeamName and ViewersTeamName are the remaining built-in anchor
// teams (editor and viewer bundles).
const (
	DevelopersTeamName = "developers"
	ViewersTeamName    = "viewers"
)

// builtinAnchorTeam maps a built-in role name onto its anchor team. Anchor
// teams are protected from rename/delete (ErrDefaultTeam); a custom role's
// anchor is a team named after the role (materialized lazily on first
// SetMemberRole).
var builtinAnchorTeam = map[string]string{
	authz.BuiltinRoleAdmin:    OrgAdminsTeamName,
	authz.BuiltinRoleOperator: PlatformTeamName,
	authz.BuiltinRoleEditor:   DevelopersTeamName,
	authz.BuiltinRoleViewer:   ViewersTeamName,
}

// AnchorTeamForRole returns the name of the team granting the role.
func AnchorTeamForRole(r *types.Role) string {
	if r.Builtin {
		if name, ok := builtinAnchorTeam[r.Name]; ok {
			return name
		}
	}
	return r.Name
}

// membersTeamName is the team materialized for a brokered IdP's Hardcoded
// Group mapper target (tenant-<slug>/members), granting org viewer.
const membersTeamName = "members"

// Store is the PostgreSQL projection of tenancy state.
type Store struct{}

func NewStore() *Store { return &Store{} }

func (s *Store) CreateOrganization(ctx context.Context, q db.Querier, org *types.Organization) error {
	const sql = `INSERT INTO organizations (id, slug, display_name, keycloak_org_id) VALUES ($1,$2,$3,$4) RETURNING status, created_at`
	err := q.QueryRow(ctx, sql, org.ID, org.Slug, org.DisplayName, org.KeycloakOrgID).Scan(&org.Status, &org.CreatedAt)
	if db.IsUniqueViolation(err) {
		return ErrSlugTaken
	}
	return err
}

func (s *Store) GetOrganizationBySlug(ctx context.Context, q db.Querier, slug string) (*types.Organization, error) {
	const sql = `SELECT id, slug, display_name, keycloak_org_id, status, created_at FROM organizations WHERE slug = $1`
	var org types.Organization
	err := q.QueryRow(ctx, sql, slug).Scan(&org.ID, &org.Slug, &org.DisplayName, &org.KeycloakOrgID, &org.Status, &org.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrOrgNotFound
	}
	if err != nil {
		return nil, err
	}
	return &org, nil
}

func (s *Store) GetOrganizationByID(ctx context.Context, q db.Querier, id string) (*types.Organization, error) {
	const sql = `SELECT id, slug, display_name, keycloak_org_id, status, created_at FROM organizations WHERE id = $1`
	var org types.Organization
	err := q.QueryRow(ctx, sql, id).Scan(&org.ID, &org.Slug, &org.DisplayName, &org.KeycloakOrgID, &org.Status, &org.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrOrgNotFound
	}
	if err != nil {
		return nil, err
	}
	return &org, nil
}

// SetOrgStatus flips the organization lifecycle status (ADR-0006).
func (s *Store) SetOrgStatus(ctx context.Context, q db.Querier, orgID, status string) error {
	const sql = `UPDATE organizations SET status = $2 WHERE id = $1`
	_, err := q.Exec(ctx, sql, orgID, status)
	return err
}

// DeleteOrganization removes the org row; FK-cascading children go with it.
// Tables without an organizations FK (secret_stores, scaffold_runs,
// tenant_zones, approval_config) must be deleted explicitly first — see the
// tenant deleter.
func (s *Store) DeleteOrganization(ctx context.Context, q db.Querier, orgID string) error {
	const sql = `DELETE FROM organizations WHERE id = $1`
	_, err := q.Exec(ctx, sql, orgID)
	return err
}

func (s *Store) ListOrganizations(ctx context.Context, q db.Querier) ([]types.Organization, error) {
	const sql = `SELECT id, slug, display_name, keycloak_org_id, status, created_at FROM organizations ORDER BY created_at`
	rows, err := q.Query(ctx, sql)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.Organization
	for rows.Next() {
		var o types.Organization
		if err := rows.Scan(&o.ID, &o.Slug, &o.DisplayName, &o.KeycloakOrgID, &o.Status, &o.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) CreateTeam(ctx context.Context, q db.Querier, team *types.Team) error {
	// A soft-retired row is reactivated with its stable ID so immutable IAM
	// history remains attached. An active name conflict changes nothing.
	const sql = `INSERT INTO teams (org_id, name, role_id, keycloak_group_path) VALUES ($1,$2,$3,$4)
		ON CONFLICT (org_id,name) DO UPDATE SET role_id=EXCLUDED.role_id,
		  keycloak_group_path=EXCLUDED.keycloak_group_path,deleted_at=NULL
		WHERE teams.deleted_at IS NOT NULL
		RETURNING id, created_at`
	err := q.QueryRow(ctx, sql, team.OrgID, team.Name, team.RoleID, team.KeycloakGroupPath).Scan(&team.ID, &team.CreatedAt)
	if db.IsUniqueViolation(err) || errors.Is(err, pgx.ErrNoRows) {
		return ErrTeamNameTaken
	}
	return err
}

// UpdateOrganizationDisplayName updates the org profile projection.
func (s *Store) UpdateOrganizationDisplayName(ctx context.Context, q db.Querier, orgID, displayName string) error {
	const sql = `UPDATE organizations SET display_name = $2 WHERE id = $1`
	_, err := q.Exec(ctx, sql, orgID, displayName)
	return err
}

// teamColumns is the team projection with the role name joined in (views
// and ClusterRole naming consume RoleName; FK writes use RoleID).
const teamColumns = `t.id, t.org_id, t.name, t.display_name, t.role_id, r.name, t.keycloak_group_path, t.created_at`

const teamJoin = ` FROM teams t JOIN roles r ON r.id = t.role_id`

// UpdateTeamDisplayName updates a team's mutable display name and returns
// the updated record (name and keycloak_group_path are immutable, ADR-0007).
func (s *Store) UpdateTeamDisplayName(ctx context.Context, q db.Querier, orgID, name, displayName string) (*types.Team, error) {
	const sql = `UPDATE teams SET display_name = $3 WHERE org_id = $1 AND name = $2 AND deleted_at IS NULL
	             RETURNING id, org_id, name, display_name, role_id, keycloak_group_path, created_at`
	var t types.Team
	err := q.QueryRow(ctx, sql, orgID, name, displayName).
		Scan(&t.ID, &t.OrgID, &t.Name, &t.DisplayName, &t.RoleID, &t.KeycloakGroupPath, &t.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrTeamNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// DeleteTeam soft-retires a team so immutable IAM versions retain their
// historical team reference. Current membership is removed explicitly.
func (s *Store) DeleteTeam(ctx context.Context, q db.Querier, orgID, name string) (*types.Team, error) {
	const sql = `UPDATE teams SET deleted_at=now() WHERE org_id=$1 AND name=$2 AND deleted_at IS NULL
	             RETURNING id, org_id, name, display_name, role_id, keycloak_group_path, created_at`
	var t types.Team
	err := q.QueryRow(ctx, sql, orgID, name).Scan(&t.ID, &t.OrgID, &t.Name, &t.DisplayName, &t.RoleID, &t.KeycloakGroupPath, &t.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrTeamNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) ListTeams(ctx context.Context, q db.Querier, orgID string) ([]types.Team, error) {
	const sql = `SELECT ` + teamColumns + teamJoin + ` WHERE t.org_id = $1 AND t.deleted_at IS NULL ORDER BY t.name`
	return s.scanTeams(ctx, q, sql, orgID)
}

// ListAllTeams returns every team across all orgs (the authz org-team
// reconciler enumerates team groups without an org scope).
func (s *Store) ListAllTeams(ctx context.Context, q db.Querier) ([]types.Team, error) {
	const sql = `SELECT ` + teamColumns + teamJoin + ` WHERE t.deleted_at IS NULL ORDER BY t.org_id, t.name`
	return s.scanTeams(ctx, q, sql)
}

// ListActiveTeams returns teams of active orgs only — the OrgTeamSync seam.
// Teams of a deleting tenant are excluded so the reconciler cannot
// resurrect tuples the teardown is retracting (ADR-0006).
func (s *Store) ListActiveTeams(ctx context.Context, q db.Querier) ([]types.Team, error) {
	const sql = `SELECT ` + teamColumns + teamJoin + ` JOIN organizations o ON o.id = t.org_id
	             WHERE o.status = 'active' AND t.deleted_at IS NULL ORDER BY t.org_id, t.name`
	return s.scanTeams(ctx, q, sql)
}

func (s *Store) scanTeams(ctx context.Context, q db.Querier, sql string, args ...any) ([]types.Team, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.Team
	for rows.Next() {
		var t types.Team
		if err := rows.Scan(&t.ID, &t.OrgID, &t.Name, &t.DisplayName, &t.RoleID, &t.RoleName, &t.KeycloakGroupPath, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) UpsertUser(ctx context.Context, q db.Querier, u *types.User) error {
	// Empty fields in the incoming profile (e.g. a Keycloak group-member
	// payload the IdP did not map an email onto) never erase values an
	// earlier writer stored.
	const sql = `INSERT INTO users (id, email, display_name) VALUES ($1,$2,$3)
	             ON CONFLICT (id) DO UPDATE SET
	               email = COALESCE(NULLIF(EXCLUDED.email, ''), users.email),
	               display_name = COALESCE(NULLIF(EXCLUDED.display_name, ''), users.display_name)`
	_, err := q.Exec(ctx, sql, u.ID, u.Email, u.DisplayName)
	return err
}

// AddMembership inserts a membership row, reporting whether a row was
// actually inserted (false on conflict). Callers use the flag to emit
// outbox events exactly once even under concurrent adds.
// membershipEventPayload is the pure membership contract shared with the
// existing V1 tuple writer. Legacy RoleID remains only in the old shared type.
type membershipEventPayload struct {
	OrgID  string `json:"orgId"`
	TeamID string `json:"teamId"`
	UserID string `json:"userId"`
}

// UpsertOrganizationMember activates an organization member and reports whether
// the active row was inserted or reactivated. Rejoining never changes IAM
// RoleBinding lifecycle state.
func (s *Store) UpsertOrganizationMember(ctx context.Context, q db.Querier, orgID, userID string) (bool, error) {
	tag, err := q.Exec(ctx, `INSERT INTO organization_members(org_id,user_id) VALUES ($1,$2)
		ON CONFLICT (org_id,user_id) DO UPDATE SET removed_at=NULL,updated_at=now()
		WHERE organization_members.removed_at IS NOT NULL`, orgID, userID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// AddTeamMembership inserts one pure team membership and reports whether it
// changed. The composite foreign keys enforce canonical organization scope.
func (s *Store) AddTeamMembership(ctx context.Context, q db.Querier, orgID, teamID, userID string) (bool, error) {
	tag, err := q.Exec(ctx, `INSERT INTO team_memberships(org_id,team_id,user_id) VALUES ($1,$2,$3)
		ON CONFLICT (org_id,team_id,user_id) DO NOTHING`, orgID, teamID, userID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// RemoveTeamMembership deletes one current team membership.
func (s *Store) RemoveTeamMembership(ctx context.Context, q db.Querier, orgID, teamID, userID string) (bool, error) {
	tag, err := q.Exec(ctx, `DELETE FROM team_memberships WHERE org_id=$1 AND team_id=$2 AND user_id=$3`, orgID, teamID, userID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// DeleteTeamMemberships removes only current memberships for a retired team.
func (s *Store) DeleteTeamMemberships(ctx context.Context, q db.Querier, orgID, teamID string) error {
	_, err := q.Exec(ctx, `DELETE FROM team_memberships WHERE org_id=$1 AND team_id=$2`, orgID, teamID)
	return err
}

// RemoveOrganizationMember soft-removes the organization row so immutable
// direct-user RoleBinding versions retain their historical FK target.
func (s *Store) RemoveOrganizationMember(ctx context.Context, q db.Querier, orgID, userID string) (bool, error) {
	tag, err := q.Exec(ctx, `UPDATE organization_members SET removed_at=now(),updated_at=now()
		WHERE org_id=$1 AND user_id=$2 AND removed_at IS NULL`, orgID, userID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) AddMembership(ctx context.Context, q db.Querier, m *types.Membership) (bool, error) {
	const sql = `INSERT INTO memberships (user_id, org_id, team_id, role_id) VALUES ($1,$2,$3,$4)
	             ON CONFLICT (user_id, org_id, role_id) DO NOTHING`
	var teamID *string
	if m.TeamID != "" {
		teamID = &m.TeamID
	}
	tag, err := q.Exec(ctx, sql, m.UserID, m.OrgID, teamID, m.RoleID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// RemoveMembership deletes a user's team membership row, reporting whether
// a row was actually deleted (drives exactly-once outbox emission).
func (s *Store) RemoveMembership(ctx context.Context, q db.Querier, m *types.Membership) (bool, error) {
	const sql = `DELETE FROM memberships WHERE user_id = $1 AND org_id = $2 AND team_id = $3`
	tag, err := q.Exec(ctx, sql, m.UserID, m.OrgID, m.TeamID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// MembershipWithPath joins a membership row with its team's Keycloak group
// path (used to undo Keycloak group joins on removal).
type MembershipWithPath struct {
	TeamID    string
	GroupPath string
	RoleID    string
}

// ListTeamMembershipPaths lists current pure team memberships and their
// canonical Keycloak paths for guarded organization-member removal.
func (s *Store) ListTeamMembershipPaths(ctx context.Context, q db.Querier, orgID, userID string) ([]MembershipWithPath, error) {
	rows, err := q.Query(ctx, `SELECT tm.team_id,t.keycloak_group_path FROM team_memberships tm
		JOIN teams t ON t.org_id=tm.org_id AND t.id=tm.team_id AND t.deleted_at IS NULL
		WHERE tm.org_id=$1 AND tm.user_id=$2 ORDER BY tm.team_id`, orgID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MembershipWithPath
	for rows.Next() {
		var membership MembershipWithPath
		if err := rows.Scan(&membership.TeamID, &membership.GroupPath); err != nil {
			return nil, err
		}
		out = append(out, membership)
	}
	return out, rows.Err()
}

// ListMembershipsWithPaths returns all of a user's memberships in an org
// with the group's Keycloak path.
func (s *Store) ListMembershipsWithPaths(ctx context.Context, q db.Querier, orgID, userID string) ([]MembershipWithPath, error) {
	const sql = `SELECT m.team_id, COALESCE(t.keycloak_group_path,''), m.role_id
	             FROM memberships m LEFT JOIN teams t ON t.id = m.team_id
	             WHERE m.org_id = $1 AND m.user_id = $2`
	rows, err := q.Query(ctx, sql, orgID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MembershipWithPath
	for rows.Next() {
		var mp MembershipWithPath
		var teamID *string
		if err := rows.Scan(&teamID, &mp.GroupPath, &mp.RoleID); err != nil {
			return nil, err
		}
		if teamID != nil {
			mp.TeamID = *teamID
		}
		out = append(out, mp)
	}
	return out, rows.Err()
}

// RemoveMembershipsForUser deletes all of a user's membership rows in an
// org, returning the removed rows so exactly one outbox event is emitted
// per removed tuple.
func (s *Store) RemoveMembershipsForUser(ctx context.Context, q db.Querier, orgID, userID string) ([]types.Membership, error) {
	const sql = `DELETE FROM memberships WHERE org_id = $1 AND user_id = $2 RETURNING team_id, role_id`
	rows, err := q.Query(ctx, sql, orgID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.Membership
	for rows.Next() {
		var m types.Membership
		var teamID *string
		if err := rows.Scan(&teamID, &m.RoleID); err != nil {
			return nil, err
		}
		m.OrgID = orgID
		m.UserID = userID
		if teamID != nil {
			m.TeamID = *teamID
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// OrgMemberView is the org-wide console view of a user: profile, the roles
// they hold (custom roles have no total order, so this is a sorted set, not
// a "highest" role), and the teams they belong to.
type OrgMemberView struct {
	UserID      string   `json:"userId"`
	Email       string   `json:"email"`
	DisplayName string   `json:"displayName"`
	Roles       []string `json:"roles"`
	Teams       []string `json:"teams"`
}

// ListOrgMembers returns org members grouped per user with their role set.
// A non-empty query filters by case-insensitive email substring (access
// console user picker).
func (s *Store) ListOrgMembers(ctx context.Context, q db.Querier, orgID, query string) ([]OrgMemberView, error) {
	sql := `SELECT m.user_id, COALESCE(u.email,''), COALESCE(u.display_name,''), COALESCE(r.name,''), COALESCE(t.name,'')
	             FROM memberships m
	             LEFT JOIN users u ON u.id = m.user_id
	             LEFT JOIN roles r ON r.id = m.role_id
	             LEFT JOIN teams t ON t.id = m.team_id
	             WHERE m.org_id = $1`
	args := []any{orgID}
	if query != "" {
		sql += ` AND u.email ILIKE '%' || $2 || '%' ESCAPE '\'`
		args = append(args, escapeLike(query))
	}
	sql += ` ORDER BY m.user_id`
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byUser := map[string]*OrgMemberView{}
	var order []string
	for rows.Next() {
		var userID, email, displayName, roleName, teamName string
		if err := rows.Scan(&userID, &email, &displayName, &roleName, &teamName); err != nil {
			return nil, err
		}
		mv, ok := byUser[userID]
		if !ok {
			mv = &OrgMemberView{UserID: userID, Email: email, DisplayName: displayName}
			byUser[userID] = mv
			order = append(order, userID)
		}
		if email != "" {
			mv.Email = email
		}
		if displayName != "" {
			mv.DisplayName = displayName
		}
		if roleName != "" && !slices.Contains(mv.Roles, roleName) {
			mv.Roles = append(mv.Roles, roleName)
		}
		if teamName != "" {
			mv.Teams = append(mv.Teams, teamName)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]OrgMemberView, 0, len(order))
	for _, id := range order {
		mv := byUser[id]
		sort.Strings(mv.Roles)
		out = append(out, *mv)
	}
	return out, nil
}

// GetTeamByName resolves a team within an org.
func (s *Store) GetTeamByName(ctx context.Context, q db.Querier, orgID, name string) (*types.Team, error) {
	const sql = `SELECT ` + teamColumns + teamJoin + ` WHERE t.org_id = $1 AND t.name = $2 AND t.deleted_at IS NULL`
	var t types.Team
	err := q.QueryRow(ctx, sql, orgID, name).Scan(&t.ID, &t.OrgID, &t.Name, &t.DisplayName, &t.RoleID, &t.RoleName, &t.KeycloakGroupPath, &t.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrTeamNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// MemberView is a membership row joined with the user profile (console
// view); Role is the granted role's name.
type MemberView struct {
	UserID      string `json:"userId"`
	Email       string `json:"email"`
	DisplayName string `json:"displayName"`
	Role        string `json:"role"`
}

// ListMembers returns team members with their user profiles. A non-empty
// query filters by case-insensitive email substring (access console user
// picker).
func (s *Store) ListMembers(ctx context.Context, q db.Querier, orgID, teamID, query string) ([]MemberView, error) {
	sql := `SELECT m.user_id, COALESCE(u.email,''), COALESCE(u.display_name,''), COALESCE(r.name,'')
	             FROM memberships m LEFT JOIN users u ON u.id = m.user_id
	             LEFT JOIN roles r ON r.id = m.role_id
	             WHERE m.org_id = $1 AND m.team_id = $2`
	args := []any{orgID, teamID}
	if query != "" {
		sql += ` AND u.email ILIKE '%' || $3 || '%' ESCAPE '\'`
		args = append(args, escapeLike(query))
	}
	sql += ` ORDER BY m.user_id`
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MemberView
	for rows.Next() {
		var mv MemberView
		if err := rows.Scan(&mv.UserID, &mv.Email, &mv.DisplayName, &mv.Role); err != nil {
			return nil, err
		}
		out = append(out, mv)
	}
	return out, rows.Err()
}

// GroupPath builds the Keycloak group path tenant-<slug>/<team>.
func GroupPath(slug, team string) string {
	return fmt.Sprintf("tenant-%s/%s", slug, team)
}

// likeEscaper escapes ILIKE wildcards so a user-supplied search string is
// matched literally (paired with ESCAPE '\' in the query).
var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func escapeLike(s string) string { return likeEscaper.Replace(s) }

// PlatformResourceEnsurer upserts the tenant's base platform resources
// (platformresources.Service seam, M7.W2).
type PlatformResourceEnsurer interface {
	EnsureBaseResources(ctx context.Context, org *types.Organization) error
}

// Service orchestrates tenant creation across Keycloak and PostgreSQL,
// emitting audit + outbox events in the same DB transaction.
type Service struct {
	db      *db.DB
	idp     IdentityProvider
	clients ClientManager
	// tunnelClients manages the per-cluster kubectl-tunnel Keycloak clients
	// (plan §7.2); nil disables tunnel-client provisioning/kill switches.
	tunnelClients  TunnelClientManager
	brokers        IdentityProviderManager
	platform       PlatformResourceEnsurer
	gate           DeletionApprovalGate
	deleter        *Deleter
	store          *Store
	audit          *audit.Store
	orgCache       *OrgCache
	planLimits     planlimits.PlanLimitsProvider
	limitEvaluator planlimits.Evaluator
	metering       planlimits.MeteringEventEmitter
	iamDefaults    IAMDefaultsSeeder
}

func NewService(d *db.DB, idp IdentityProvider, store *Store, auditStore *audit.Store) *Service {
	return &Service{db: d, idp: idp, store: store, audit: auditStore}
}

func (s *Service) WithPlanLimitsProvider(provider planlimits.PlanLimitsProvider) *Service {
	if provider != nil {
		s.planLimits = provider
		s.limitEvaluator = planlimits.NewEvaluator(provider, "")
	}
	return s
}

// WithLimitEvaluator attaches the shared generic enforcement evaluator.
func (s *Service) WithLimitEvaluator(evaluator planlimits.Evaluator) *Service {
	if evaluator != nil {
		s.limitEvaluator = evaluator
	}
	return s
}

func (s *Service) evaluateLimits(ctx context.Context, orgID string) (planlimits.Evaluation, error) {
	if s.limitEvaluator != nil {
		return s.limitEvaluator.Evaluate(ctx, orgID)
	}
	return planlimits.NewEvaluator(s.planLimits, "").Evaluate(ctx, orgID)
}

func (s *Service) WithMeteringEventEmitter(emitter planlimits.MeteringEventEmitter) *Service {
	if emitter != nil {
		s.metering = emitter
	}
	return s
}

// WithPlatformResources wires the platform-resources module so new tenants
// get their base desired-state rows (keycloak-realm, dns-zone,
// tenant-namespace).
func (s *Service) WithPlatformResources(e PlatformResourceEnsurer) *Service {
	s.platform = e
	return s
}

// WithDeletionApprovalGate wires the approvals module so tenant deletion can
// open a platform-admin lifecycle approval (ADR-0006).
func (s *Service) WithDeletionApprovalGate(g DeletionApprovalGate) *Service {
	s.gate = g
	return s
}

// WithDeleter wires the teardown state machine for the retry endpoint.
func (s *Service) WithDeleter(d *Deleter) *Service {
	s.deleter = d
	return s
}

// WithOrgCache wires the slug→org cache (ADR-0010) consulted by GetTenant,
// the tenant-resolution funnel used by orgauth and specialized module flows.
// Mutations invalidate; all cache failures are fail-open.
func (s *Service) WithOrgCache(c *OrgCache) *Service {
	s.orgCache = c
	return s
}

// invalidateOrgCache evicts the cached org row after a mutation. Safe to
// call with a nil cache (tests and export-openapi wire no cache).
func (s *Service) invalidateOrgCache(ctx context.Context, slug string) {
	if s.orgCache != nil {
		s.orgCache.Invalidate(ctx, slug)
	}
}

// ProvisionTenant is the actor-free, replayable service-account lifecycle.
// The authenticated subject is used only for audit attribution; it never
// becomes a creator/member of the new tenant.
func (s *Service) ProvisionTenant(ctx context.Context, actor, slug, displayName string) (*types.Organization, []types.Team, error) {
	if org, teams, found, err := s.existingProvisionedTenant(ctx, actor, slug); found || err != nil {
		return org, teams, err
	}
	return s.createTenant(ctx, actor, "", slug, displayName, true)
}

// existingProvisionedTenant repairs post-commit resources without repeating
// the tenant/role/team bootstrap transaction or its outbox events.
func (s *Service) existingProvisionedTenant(ctx context.Context, actor, slug string) (*types.Organization, []types.Team, bool, error) {
	org, err := s.store.GetOrganizationBySlug(ctx, s.db.Pool, slug)
	if errors.Is(err, ErrOrgNotFound) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	if org.Status != types.OrgStatusActive {
		return nil, nil, true, fmt.Errorf("tenancy: organization %q is %s", slug, org.Status)
	}
	teams, err := s.store.ListTeams(ctx, s.db.Pool, org.ID)
	if err != nil {
		return nil, nil, true, err
	}
	for _, team := range teams {
		if _, err := s.idp.CreateGroup(ctx, team.KeycloakGroupPath); err != nil {
			return nil, nil, true, fmt.Errorf("tenancy: ensure group %s: %w", team.KeycloakGroupPath, err)
		}
	}
	if s.platform != nil {
		if err := s.platform.EnsureBaseResources(ctx, org); err != nil {
			return nil, nil, true, fmt.Errorf("tenancy: ensure base platform resources: %w", err)
		}
	}
	if s.clients != nil {
		if err := s.EnsureKubectlClient(ctx, actor, slug); err != nil {
			return nil, nil, true, fmt.Errorf("tenancy: ensure kubectl client: %w", err)
		}
	}
	return org, teams, true, nil
}

// CreateTenant preserves the interactive creator-membership behavior.
func (s *Service) CreateTenant(ctx context.Context, actor, slug, displayName string) (*types.Organization, []types.Team, error) {
	return s.createTenant(ctx, actor, actor, slug, displayName, false)
}

// createTenant creates the Keycloak org + default groups, the DB projection,
// and the outbox event that seeds OpenFGA base tuples.
func (s *Service) createTenant(ctx context.Context, actor, creatorUserID, slug, displayName string, ensure bool) (*types.Organization, []types.Team, error) {
	var kcOrgID string
	var err error
	if ensure {
		ensurer, ok := s.idp.(OrganizationEnsurer)
		if !ok {
			return nil, nil, fmt.Errorf("tenancy: identity provider does not support organization ensure")
		}
		kcOrgID, err = ensurer.EnsureOrganization(ctx, slug, displayName)
	} else {
		kcOrgID, err = s.idp.CreateOrganization(ctx, slug, displayName)
	}
	if err != nil {
		if !ensure && errors.Is(err, ErrOrganizationAlreadyExists) {
			return nil, nil, ErrSlugTaken
		}
		return nil, nil, fmt.Errorf("tenancy: create keycloak organization: %w", err)
	}
	org := &types.Organization{
		ID:            "org:" + kcOrgID,
		Slug:          slug,
		DisplayName:   displayName,
		KeycloakOrgID: kcOrgID,
	}
	var teams []types.Team
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.CreateOrganization(ctx, tx, org); err != nil {
			return err
		}
		if err := s.store.SeedBuiltinRoles(ctx, tx, org.ID); err != nil {
			return err
		}
		seeds := make([]types.TeamSeed, 0, len(DefaultTeams))
		for _, dt := range DefaultTeams {
			role, err := s.store.GetRoleByName(ctx, tx, org.ID, dt.RoleName)
			if err != nil {
				return err
			}
			team := types.Team{
				OrgID:             org.ID,
				Name:              dt.Name,
				RoleID:            role.ID,
				RoleName:          role.Name,
				KeycloakGroupPath: GroupPath(slug, dt.Name),
			}
			if err := s.store.CreateTeam(ctx, tx, &team); err != nil {
				return err
			}
			teams = append(teams, team)
			seeds = append(seeds, types.TeamSeed{TeamID: team.ID, Name: team.Name, Permissions: role.Permissions})
			if err := s.audit.Record(ctx, tx, &types.AuditEvent{
				OrgID: org.ID, Actor: actor, Action: "team.created", ObjectType: "team", ObjectID: team.ID,
			}); err != nil {
				return err
			}
		}
		// All stable team IDs exist before RoleBinding subject resolution.
		if err := s.seedIAMDefaults(ctx, tx, org.ID); err != nil {
			return fmt.Errorf("tenancy: seed IAM defaults: %w", err)
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: org.ID, Actor: actor, Action: "tenant.created", ObjectType: "organization", ObjectID: org.ID,
		}); err != nil {
			return err
		}
		return audit.AppendOutbox(ctx, tx, org.ID, types.EventTenantCreated, types.TenantCreatedPayload{
			OrgID: org.ID, Slug: slug, Teams: seeds,
		})
	})
	if err != nil {
		if ensure && errors.Is(err, ErrSlugTaken) {
			org, teams, found, ensureErr := s.existingProvisionedTenant(ctx, actor, slug)
			if found {
				return org, teams, ensureErr
			}
			if ensureErr != nil {
				return nil, nil, ensureErr
			}
		}
		// Interactive creation compensates its external write. The ensure path
		// retains partial state so a keyed retry can recover it safely.
		if !ensure {
			if rbErr := s.idp.DeleteOrganization(ctx, kcOrgID); rbErr != nil {
				return nil, nil, fmt.Errorf("tenancy: %w (rollback keycloak org: %v)", err, rbErr)
			}
		}
		return nil, nil, err
	}
	// Keycloak groups are created after the TX commits; failures are surfaced
	// but leave the org consistent (group creation is idempotent by path).
	for _, tm := range teams {
		if _, err := s.idp.CreateGroup(ctx, tm.KeycloakGroupPath); err != nil {
			return nil, nil, fmt.Errorf("tenancy: create group %s: %w", tm.KeycloakGroupPath, err)
		}
	}
	// Base platform resources after commit (idempotent upserts); failures
	// are surfaced but leave the org consistent, like group creation above.
	if s.platform != nil {
		if err := s.platform.EnsureBaseResources(ctx, org); err != nil {
			return nil, nil, fmt.Errorf("tenancy: ensure base platform resources: %w", err)
		}
	}
	// Kubelogin client after commit (idempotent ensure): kubectl access works
	// out of the box for every tenant (plan §5.4, §7.2).
	if s.clients != nil {
		if err := s.EnsureKubectlClient(ctx, actor, slug); err != nil {
			return nil, nil, fmt.Errorf("tenancy: ensure kubectl client: %w", err)
		}
	}
	// A human creator joins the organization and its two anchor teams. The
	// actor-free service path leaves creatorUserID empty and skips all of these
	// membership writes while retaining actor-based audit attribution above.
	if creatorUserID != "" {
		if err := s.idp.AddOrganizationMember(ctx, kcOrgID, creatorUserID); err != nil {
			return nil, nil, fmt.Errorf("tenancy: add creator to org: %w", err)
		}
		findTeam := func(name string) *types.Team {
			for i := range teams {
				if teams[i].Name == name {
					return &teams[i]
				}
			}
			return nil
		}
		joins := []struct {
			team *types.Team
		}{
			{findTeam(OrgAdminsTeamName)},
			{findTeam(PlatformTeamName)},
		}
		for _, j := range joins {
			if j.team == nil {
				return nil, nil, fmt.Errorf("tenancy: default anchor team not found")
			}
			if err := s.idp.AddGroupMember(ctx, j.team.KeycloakGroupPath, creatorUserID); err != nil {
				return nil, nil, fmt.Errorf("tenancy: add creator to %s: %w", j.team.Name, err)
			}
		}
		err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
			if err := s.store.UpsertUser(ctx, tx, &types.User{ID: creatorUserID}); err != nil {
				return err
			}
			if _, err := s.store.UpsertOrganizationMember(ctx, tx, org.ID, creatorUserID); err != nil {
				return err
			}
			for _, j := range joins {
				if _, err := s.store.AddTeamMembership(ctx, tx, org.ID, j.team.ID, creatorUserID); err != nil {
					return err
				}
				if err := s.audit.Record(ctx, tx, &types.AuditEvent{
					OrgID: org.ID, Actor: actor, Action: "membership.added", ObjectType: "user", ObjectID: creatorUserID,
				}); err != nil {
					return err
				}
				if err := audit.AppendOutbox(ctx, tx, org.ID, types.EventMembershipAdded, membershipEventPayload{
					OrgID: org.ID, TeamID: j.team.ID, UserID: creatorUserID,
				}); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}
	// Defensive: nothing should be cached for a brand-new slug, but a prior
	// delete/recreate race could have left an entry.
	s.invalidateOrgCache(ctx, slug)
	return org, teams, nil
}

// ListTenants returns orgs the caller may see (filtered by Authorizer at the route).
func (s *Service) ListTenants(ctx context.Context) ([]types.Organization, error) {
	return s.store.ListOrganizations(ctx, s.db.Pool)
}

func (s *Service) GetTenant(ctx context.Context, slug string) (*types.Organization, error) {
	if s.orgCache != nil {
		return s.orgCache.Lookup(ctx, slug, func(ctx context.Context) (*types.Organization, error) {
			return s.store.GetOrganizationBySlug(ctx, s.db.Pool, slug)
		})
	}
	return s.store.GetOrganizationBySlug(ctx, s.db.Pool, slug)
}

// GetTenantByID resolves an org by its stable ID (org:<id>) — used by
// modules whose records carry the org ID rather than the slug (scaffold
// runs, M8.W3).
func (s *Service) GetTenantByID(ctx context.Context, id string) (*types.Organization, error) {
	return s.store.GetOrganizationByID(ctx, s.db.Pool, id)
}

func (s *Service) ListTeams(ctx context.Context, orgID string) ([]types.Team, error) {
	return s.store.ListTeams(ctx, s.db.Pool, orgID)
}

// GetTeamByName resolves a team within an org addressed by slug (Feature B
// scaffold seam: gitops-repo runs pick an existing owning team by name).
func (s *Service) GetTeamByName(ctx context.Context, slug, name string) (*types.Team, error) {
	org, err := s.GetTenant(ctx, slug)
	if err != nil {
		return nil, err
	}
	return s.store.GetTeamByName(ctx, s.db.Pool, org.ID, name)
}

// ListAllTeams returns every team across all orgs (authz.OrgTeamSync seam).
func (s *Service) ListAllTeams(ctx context.Context) ([]types.Team, error) {
	return s.store.ListAllTeams(ctx, s.db.Pool)
}

// ListActiveTeams returns teams of active orgs only (authz.OrgTeamSync
// seam, ADR-0006).
func (s *Service) ListActiveTeams(ctx context.Context) ([]types.Team, error) {
	return s.store.ListActiveTeams(ctx, s.db.Pool)
}

// UpdateTenantProfile updates the org display name in Keycloak and in the
// DB projection, recording the change in the audit log.
func (s *Service) UpdateTenantProfile(ctx context.Context, actor, slug, displayName string) (*types.Organization, error) {
	org, err := s.store.GetOrganizationBySlug(ctx, s.db.Pool, slug)
	if err != nil {
		return nil, err
	}
	if org.DisplayName == displayName {
		return org, nil
	}
	if err := s.idp.UpdateOrganization(ctx, org.KeycloakOrgID, displayName); err != nil {
		return nil, fmt.Errorf("tenancy: update keycloak organization: %w", err)
	}
	previous := org.DisplayName
	payload, err := json.Marshal(map[string]any{
		"displayName": map[string]string{"from": previous, "to": displayName},
	})
	if err != nil {
		return nil, err
	}
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.UpdateOrganizationDisplayName(ctx, tx, org.ID, displayName); err != nil {
			return err
		}
		return s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: org.ID, Actor: actor, Action: "organization.updated", ObjectType: "organization", ObjectID: org.ID,
			Payload: payload,
		})
	})
	if err != nil {
		return nil, err
	}
	s.invalidateOrgCache(ctx, slug)
	org.DisplayName = displayName
	return org, nil
}

// CreateTeam creates a team (Keycloak group + DB row) granting the given
// org role (by ID, falling back to role name).
func (s *Service) CreateTeam(ctx context.Context, actor, slug, name, roleID string) (*types.Team, error) {
	org, err := s.store.GetOrganizationBySlug(ctx, s.db.Pool, slug)
	if err != nil {
		return nil, err
	}
	role, err := s.store.GetRoleByID(ctx, s.db.Pool, org.ID, roleID)
	if errors.Is(err, ErrRoleNotFound) {
		role, err = s.store.GetRoleByName(ctx, s.db.Pool, org.ID, roleID)
	}
	if err != nil {
		return nil, err
	}
	team := &types.Team{
		OrgID:             org.ID,
		Name:              name,
		RoleID:            role.ID,
		RoleName:          role.Name,
		KeycloakGroupPath: GroupPath(slug, name),
	}
	pending, err := s.store.HasPendingGroupIntent(ctx, s.db.Pool, team.KeycloakGroupPath)
	if err != nil {
		return nil, err
	}
	if pending {
		return nil, ErrTeamDeletionPending
	}
	// The Keycloak group is created first (idempotent by path); the DB tx
	// then records the projection + audit + outbox atomically. The active
	// tombstone check is repeated under the org lock. A completed intent for
	// the resolved UUID is a generation fence: retry externally instead of
	// committing a team whose group was deleted between the two phases.
	var groupID string
	for attempt := 0; attempt < 2; attempt++ {
		groupID, err = s.idp.CreateGroup(ctx, team.KeycloakGroupPath)
		if err != nil {
			return nil, fmt.Errorf("tenancy: create group %s: %w", team.KeycloakGroupPath, err)
		}
		if groupID == "" {
			return nil, errors.New("tenancy: create group returned an empty id")
		}
		err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
			if err := s.store.LockOrgForGuardrail(ctx, tx, org.ID); err != nil {
				return err
			}
			pending, err := s.store.HasPendingGroupIntent(ctx, tx, team.KeycloakGroupPath)
			if err != nil {
				return err
			}
			if pending {
				return ErrTeamDeletionPending
			}
			stale, err := s.store.HasCompletedGroupIntentForResource(ctx, tx, team.KeycloakGroupPath, groupID)
			if err != nil {
				return err
			}
			if stale {
				return errTeamGroupGenerationStale
			}
			if err := s.store.CreateTeam(ctx, tx, team); err != nil {
				return err
			}
			if err := s.audit.Record(ctx, tx, &types.AuditEvent{
				OrgID: org.ID, Actor: actor, Action: "team.created", ObjectType: "team", ObjectID: team.ID,
				Payload: []byte(fmt.Sprintf(`{"team":%q,"role":%q}`, team.Name, role.Name)),
			}); err != nil {
				return err
			}
			return audit.AppendOutbox(ctx, tx, org.ID, types.EventTeamCreated, types.TeamCreatedPayload{
				OrgID: org.ID, TeamID: team.ID, Name: team.Name,
				RoleID: role.ID, RoleName: role.Name, Permissions: role.Permissions,
			})
		})
		if errors.Is(err, errTeamGroupGenerationStale) {
			continue
		}
		break
	}
	if errors.Is(err, ErrTeamDeletionPending) {
		if deleter, ok := s.idp.(groupIDDeleter); ok {
			_ = deleter.DeleteGroupByID(ctx, groupID)
		}
	}
	if err != nil {
		return nil, err
	}
	return team, nil
}

// CreatePureTeam creates a team without exposing caller-selected role
// assignment. The built-in viewer association is private V1 storage
// compatibility only; no IAM document or RoleBinding is changed.
func (s *Service) CreatePureTeam(ctx context.Context, actor, slug, name string) (*types.Team, error) {
	return s.CreateTeam(ctx, actor, slug, name, authz.BuiltinRoleViewer)
}

// EnsureTeam returns the named team, creating it (Keycloak group + DB row
// + audit/outbox) bound to the named org role when missing — the scaffold
// binding-rbac seam (M8.W4, plan §6): component maintainer teams follow
// the same KC group → DB role → outbox → OpenFGA tuple model as every
// other team.
func (s *Service) EnsureTeam(ctx context.Context, actor, slug, name, roleName string) (*types.Team, error) {
	org, err := s.store.GetOrganizationBySlug(ctx, s.db.Pool, slug)
	if err != nil {
		return nil, err
	}
	role, err := s.store.GetRoleByName(ctx, s.db.Pool, org.ID, roleName)
	if err != nil {
		return nil, err
	}
	return s.ensureTeam(ctx, actor, org, name, role)
}

// ensureTeam returns the team with the given name, creating it (with audit
// + outbox) when missing. Used to lazily materialize role anchor teams such
// as org-admins.
func (s *Service) ensureTeam(ctx context.Context, actor string, org *types.Organization, name string, role *types.Role) (*types.Team, error) {
	team, err := s.store.GetTeamByName(ctx, s.db.Pool, org.ID, name)
	if err == nil {
		return team, nil
	}
	if !errors.Is(err, ErrTeamNotFound) {
		return nil, err
	}
	team, err = s.CreateTeam(ctx, actor, org.Slug, name, role.ID)
	if errors.Is(err, ErrTeamNameTaken) {
		// Lost a concurrent create race: the team now exists.
		return s.store.GetTeamByName(ctx, s.db.Pool, org.ID, name)
	}
	return team, err
}

// UpdateTeam changes a non-default team's mutable display name. The team
// name (URL identifier), Keycloak group path, and the OpenFGA tuples keyed
// by the stable team ID are immutable (ADR-0007), so no Keycloak call or
// outbox event is needed — only the DB projection and audit row change.
func (s *Service) UpdateTeam(ctx context.Context, actor, slug, name, displayName string) (*types.Team, error) {
	for _, anchor := range builtinAnchorTeam {
		if anchor == name {
			return nil, ErrDefaultTeam
		}
	}
	org, err := s.store.GetOrganizationBySlug(ctx, s.db.Pool, slug)
	if err != nil {
		return nil, err
	}
	existing, err := s.store.GetTeamByName(ctx, s.db.Pool, org.ID, name)
	if err != nil {
		return nil, err
	}
	if existing.DisplayName == displayName {
		return existing, nil
	}
	var updated *types.Team
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		var err error
		updated, err = s.store.UpdateTeamDisplayName(ctx, tx, org.ID, name, displayName)
		if err != nil {
			return err
		}
		return s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: org.ID, Actor: actor, Action: "team.updated", ObjectType: "team", ObjectID: updated.ID,
			Payload: []byte(fmt.Sprintf(`{"team":%q,"displayName":{"from":%q,"to":%q}}`, name, existing.DisplayName, displayName)),
		})
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

func resourceTargetGrantsForTeam(ctx context.Context, q db.Querier, teamID string) ([]types.ResourceTargetGrant, error) {
	rows, err := q.Query(ctx, `SELECT target_id, team_id, relation FROM resource_target_grants WHERE team_id=$1 ORDER BY target_id`, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []types.ResourceTargetGrant
	for rows.Next() {
		var grant types.ResourceTargetGrant
		if err := rows.Scan(&grant.TargetID, &grant.TeamID, &grant.Relation); err != nil {
			return nil, err
		}
		out = append(out, grant)
	}
	return out, rows.Err()
}

// deleteResourceTargetGrantsForTeam preserves the existing V1 retraction now
// that team retirement no longer hard-cascades legacy grants.
func deleteResourceTargetGrantsForTeam(ctx context.Context, q db.Querier, teamID string) error {
	_, err := q.Exec(ctx, `DELETE FROM resource_target_grants WHERE team_id=$1`, teamID)
	return err
}

// DeleteTeam removes a non-default team: membership rows, the DB row, and
// the Keycloak group. The outbox team.deleted event retracts the team's
// org permission tuples from OpenFGA. The admin guardrail is re-checked
// inside the TX: deleting the last team whose role carries tenant.admin is
// rejected (tenant lockout).
func (s *Service) DeleteTeam(ctx context.Context, actor, slug, name string) error {
	for _, anchor := range builtinAnchorTeam {
		if anchor == name {
			return ErrDefaultTeam
		}
	}
	org, err := s.store.GetOrganizationBySlug(ctx, s.db.Pool, slug)
	if err != nil {
		return err
	}
	// The members team backs the brokered IdP's Hardcoded Group mapper;
	// deleting it would break brokered logins for the whole tenant.
	if name == membersTeamName {
		brokers, err := s.store.ListIdPBrokers(ctx, s.db.Pool, org.ID)
		if err != nil {
			return err
		}
		if len(brokers) > 0 {
			return ErrMembersTeamInUse
		}
	}
	// Resolve the role the team grants before deletion (needed for the
	// outbox payload that retracts the OpenFGA tuples).
	existing, err := s.store.GetTeamByName(ctx, s.db.Pool, org.ID, name)
	if errors.Is(err, ErrTeamNotFound) {
		return ErrTeamNotFound
	}
	if err != nil {
		return err
	}
	role, err := s.store.GetRoleByID(ctx, s.db.Pool, org.ID, existing.RoleID)
	if err != nil {
		return err
	}
	lifecycle, err := s.iamLifecycle()
	if err != nil {
		return err
	}
	if err := lifecycle.ValidateTeamRetirement(ctx, s.db.Pool, org.ID, existing.ID); err != nil {
		return err
	}
	resolver, ok := s.idp.(groupIDResolver)
	if !ok {
		return errors.New("tenancy: identity provider cannot resolve group ids")
	}
	expectedGroupID, err := resolver.GroupID(ctx, existing.KeycloakGroupPath)
	if errors.Is(err, ErrGroupNotFound) {
		expectedGroupID = ""
	} else if err != nil {
		return fmt.Errorf("tenancy: resolve group for deletion %s: %w", existing.KeycloakGroupPath, err)
	} else if expectedGroupID == "" {
		return errors.New("tenancy: resolve group for deletion returned an empty id")
	}
	var deleted *types.Team
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.store.LockOrgForGuardrail(ctx, tx, org.ID); err != nil {
			return err
		}
		if err := lifecycle.ValidateTeamRetirement(ctx, tx, org.ID, existing.ID); err != nil {
			return err
		}
		targetGrants, err := resourceTargetGrantsForTeam(ctx, tx, existing.ID)
		if err != nil {
			return err
		}
		deleted, err = s.store.DeleteTeam(ctx, tx, org.ID, name)
		if err != nil {
			return err
		}
		if err := deleteResourceTargetGrantsForTeam(ctx, tx, existing.ID); err != nil {
			return err
		}
		if err := s.store.DeleteTeamMemberships(ctx, tx, org.ID, existing.ID); err != nil {
			return err
		}
		ok, err := s.store.AdminGuardrailHolds(ctx, tx, org.ID)
		if err != nil {
			return err
		}
		if !ok {
			return ErrAdminGuardrail
		}
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: org.ID, Actor: actor, Action: "team.deleted", ObjectType: "team", ObjectID: deleted.ID,
			Payload: []byte(fmt.Sprintf(`{"team":%q,"role":%q}`, deleted.Name, role.Name)),
		}); err != nil {
			return err
		}
		if err := audit.AppendOutbox(ctx, tx, org.ID, types.EventTeamDeleted, types.TeamCreatedPayload{
			OrgID: org.ID, TeamID: deleted.ID, Name: deleted.Name,
			RoleID: role.ID, RoleName: role.Name, Permissions: role.Permissions, TargetGrants: targetGrants,
		}); err != nil {
			return err
		}
		return s.store.CreateDeleteGroupIntent(ctx, tx, &KeycloakLifecycleIntent{
			OrgID: org.ID, SubjectID: deleted.ID, ResourcePath: deleted.KeycloakGroupPath, ExpectedResourceID: expectedGroupID,
		})
	})
	if err != nil {
		return err
	}
	// The committed tombstone remains retryable if this immediate side effect fails.
	_, err = s.ReconcileKeycloakIntent(ctx, "delete-team", 30*time.Second)
	return err
}

// HasPermission reports whether the user holds any role containing the
// permission slug in the org (approvals.PermissionResolver seam). DB-backed:
// survives the tenant-freeze FGA tuple sweep.
func (s *Service) HasPermission(ctx context.Context, orgID, userID, permission string) (bool, error) {
	return s.store.HasPermission(ctx, s.db.Pool, orgID, userID, permission)
}

func isSQLState(err error, state string) bool {
	if err == nil {
		return false
	}
	var pgErr interface{ SQLState() string }
	if errors.As(err, &pgErr) {
		return pgErr.SQLState() == state
	}
	return false
}
