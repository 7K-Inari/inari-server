package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

// effectiveAdministrators returns active users who retain both organization and
// IAM administration. It is implemented through Compilation.Explain rather than
// a second authorization evaluator.
func effectiveAdministrators(compilation Compilation, activeUsers []string, memberships map[string][]string) ([]string, error) {
	token, err := organizationToken(compilation.OrgID)
	if err != nil {
		return nil, err
	}
	resource := authz.ResourceRef{OrgID: authz.OrgID(compilation.OrgID), Kind: "organization", ID: token}
	users := append([]string(nil), activeUsers...)
	sort.Strings(users)
	admins := make([]string, 0)
	for _, userID := range users {
		allowed := true
		for _, action := range []authz.Action{"organization.admin", "iam.apply"} {
			explanation, err := compilation.Explain(AccessQuery{
				Subject: authz.Subject{OrgID: authz.OrgID(compilation.OrgID), UserID: userID},
				TeamIDs: memberships[userID], Action: action, Resource: resource,
			})
			if err != nil {
				return nil, err
			}
			if !explanation.Allowed {
				allowed = false
				break
			}
		}
		if allowed {
			admins = append(admins, userID)
		}
	}
	if len(admins) == 0 {
		return nil, nil
	}
	return admins, nil
}

var (
	ErrLastEffectiveAdmin   = errors.New("iam: at least one active organization member must retain organization.admin and iam.apply")
	ErrTeamActiveReferences = errors.New("iam: team has active role binding or cluster access grant references")
)

const (
	EventOrganizationMemberAdded   = "iam.organization_member.added"
	EventOrganizationMemberRemoved = "iam.organization_member.removed"
	EventRoleBindingDeactivated    = "iam.role_binding.deactivated"
	EventRoleBindingRestored       = "iam.role_binding.restored"
)

// TeamReferenceError identifies only active references that block retirement.
type TeamReferenceError struct {
	TeamID              string
	RoleBindings        []string
	ClusterAccessGrants []string
}

func (e *TeamReferenceError) Error() string {
	return fmt.Sprintf("%s: team %s has RoleBindings %v and confirmed ClusterAccessGrants %v", ErrTeamActiveReferences, e.TeamID, e.RoleBindings, e.ClusterAccessGrants)
}

func (e *TeamReferenceError) Unwrap() error { return ErrTeamActiveReferences }

// Lifecycle coordinates IAM desired-state guardrails. It is never a request
// authorization PEP and does not write OpenFGA relationships.
type Lifecycle struct {
	database *db.DB
	store    *Store
	audit    *audit.Store
	compiler *Compiler
}

func NewLifecycle(database *db.DB, auditStore *audit.Store) (*Lifecycle, error) {
	if database == nil {
		return nil, errors.New("iam lifecycle database is required")
	}
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		return nil, err
	}
	if auditStore == nil {
		auditStore = audit.NewStore()
	}
	return &Lifecycle{database: database, store: NewStore(database), audit: auditStore, compiler: compiler}, nil
}

type lifecycleChange struct {
	removeOrganizationUser string
	removeTeamID           string
	removeTeamUser         string
	deactivateDirectUser   string
}

// AssertTeamMemberRemoval rechecks effective administration as if one current
// team membership were removed. The caller holds the organization row lock when
// performing the transactional check before Keycloak mutation.
func (l *Lifecycle) AssertTeamMemberRemoval(ctx context.Context, q db.Querier, orgID, teamID, userID string) error {
	return l.assertEffectiveAdmin(ctx, q, orgID, lifecycleChange{removeTeamID: teamID, removeTeamUser: userID})
}

// AssertOrganizationMemberRemoval also simulates deactivation of every active
// RoleBinding containing that direct user.
func (l *Lifecycle) AssertOrganizationMemberRemoval(ctx context.Context, q db.Querier, orgID, userID string) error {
	return l.assertEffectiveAdmin(ctx, q, orgID, lifecycleChange{removeOrganizationUser: userID, deactivateDirectUser: userID})
}

// ValidateTeamRetirement rejects only active binding heads and confirmed grants,
// then rechecks effective administration without the retired team.
func (l *Lifecycle) ValidateTeamRetirement(ctx context.Context, q db.Querier, orgID, teamID string) error {
	references, err := l.activeTeamReferences(ctx, q, orgID, teamID)
	if err != nil {
		return err
	}
	if len(references.RoleBindings) > 0 || len(references.ClusterAccessGrants) > 0 {
		return references
	}
	return l.assertEffectiveAdmin(ctx, q, orgID, lifecycleChange{removeTeamID: teamID})
}

func (l *Lifecycle) activeTeamReferences(ctx context.Context, q db.Querier, orgID, teamID string) (*TeamReferenceError, error) {
	result := &TeamReferenceError{TeamID: teamID}
	bindingRows, err := q.Query(ctx, `SELECT h.id FROM iam_role_binding_version_teams v
		JOIN iam_role_bindings h ON h.org_id=v.org_id AND h.id=v.binding_id
		WHERE v.org_id=$1 AND v.team_id=$2 AND h.active_version=v.binding_version
		  AND h.active AND h.deleted_at IS NULL ORDER BY h.id`, orgID, teamID)
	if err != nil {
		return nil, err
	}
	for bindingRows.Next() {
		var id string
		if err := bindingRows.Scan(&id); err != nil {
			bindingRows.Close()
			return nil, err
		}
		result.RoleBindings = append(result.RoleBindings, id)
	}
	bindingRows.Close()
	if err := bindingRows.Err(); err != nil {
		return nil, err
	}
	grantRows, err := q.Query(ctx, `SELECT id FROM cluster_access_grants
		WHERE org_id=$1 AND team_id=$2 AND state='confirmed' ORDER BY id`, orgID, teamID)
	if err != nil {
		return nil, err
	}
	for grantRows.Next() {
		var id string
		if err := grantRows.Scan(&id); err != nil {
			grantRows.Close()
			return nil, err
		}
		result.ClusterAccessGrants = append(result.ClusterAccessGrants, id)
	}
	grantRows.Close()
	return result, grantRows.Err()
}

func (l *Lifecycle) assertEffectiveAdmin(ctx context.Context, q db.Querier, orgID string, change lifecycleChange) error {
	snapshot, err := l.loadSnapshot(ctx, q, orgID)
	if err != nil {
		return err
	}
	if change.deactivateDirectUser != "" {
		for index := range snapshot.RoleBindings {
			if bindingContainsUser(snapshot.RoleBindings[index].Binding, change.deactivateDirectUser) {
				snapshot.RoleBindings[index].Active = false
			}
		}
	}
	resolver, err := NewSQLResourceResolver(q, DefaultResolverLimits())
	if err != nil {
		return err
	}
	compilation, err := l.compiler.Compile(ctx, snapshot, resolver)
	if err != nil {
		return fmt.Errorf("iam lifecycle compile: %w", err)
	}
	users, memberships, err := activeMembershipState(ctx, q, orgID)
	if err != nil {
		return err
	}
	if change.removeOrganizationUser != "" {
		users = removeString(users, change.removeOrganizationUser)
	}
	for userID, teamIDs := range memberships {
		filtered := make([]string, 0, len(teamIDs))
		for _, currentTeamID := range teamIDs {
			if currentTeamID == change.removeTeamID && (change.removeTeamUser == "" || change.removeTeamUser == userID) {
				continue
			}
			filtered = append(filtered, currentTeamID)
		}
		memberships[userID] = filtered
	}
	admins, err := effectiveAdministrators(compilation, users, memberships)
	if err != nil {
		return err
	}
	if len(admins) == 0 {
		return ErrLastEffectiveAdmin
	}
	return nil
}

func (l *Lifecycle) loadSnapshot(ctx context.Context, q db.Querier, orgID string) (OrganizationSnapshot, error) {
	if l.database != nil && q == l.database.Pool {
		return l.store.LoadOrganizationSnapshot(ctx, orgID)
	}
	tx, ok := q.(pgx.Tx)
	if !ok {
		return OrganizationSnapshot{}, errors.New("iam lifecycle snapshot requires the organization-locked transaction or store pool")
	}
	return l.store.readOrganizationSnapshot(ctx, tx, orgID, nil)
}

func activeMembershipState(ctx context.Context, q db.Querier, orgID string) ([]string, map[string][]string, error) {
	rows, err := q.Query(ctx, `SELECT om.user_id,t.id FROM organization_members om
		LEFT JOIN team_memberships tm ON tm.org_id=om.org_id AND tm.user_id=om.user_id
		LEFT JOIN teams t ON t.org_id=tm.org_id AND t.id=tm.team_id AND t.deleted_at IS NULL
		WHERE om.org_id=$1 AND om.removed_at IS NULL
		ORDER BY om.user_id,tm.team_id`, orgID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	users := []string{}
	memberships := map[string][]string{}
	for rows.Next() {
		var userID string
		var teamID *string
		if err := rows.Scan(&userID, &teamID); err != nil {
			return nil, nil, err
		}
		if _, exists := memberships[userID]; !exists {
			users = append(users, userID)
			memberships[userID] = []string{}
		}
		// The LEFT JOIN to an active team turns a retired team's row into NULL.
		if teamID != nil {
			memberships[userID] = append(memberships[userID], *teamID)
		}
	}
	return users, memberships, rows.Err()
}

func removeString(values []string, remove string) []string {
	out := values[:0]
	for _, value := range values {
		if value != remove {
			out = append(out, value)
		}
	}
	return out
}

func bindingContainsUser(binding RoleBinding, userID string) bool {
	for _, subject := range binding.Subjects {
		if subject.Kind == SubjectUser && subject.Name == userID {
			return true
		}
	}
	return false
}

// DeactivateDirectUserBindingsAfterGuard deactivates active-head bindings in a
// caller-owned transaction after AssertOrganizationMemberRemoval has passed.
func (l *Lifecycle) DeactivateDirectUserBindingsAfterGuard(ctx context.Context, q db.Querier, orgID, userID, actor string) ([]string, ApplyResult, error) {
	if err := lockGlobalMaintenanceShared(ctx, q); err != nil {
		return nil, ApplyResult{}, err
	}
	rows, err := q.Query(ctx, `SELECT h.id,h.name FROM iam_role_bindings h
		JOIN iam_role_binding_versions v ON v.org_id=h.org_id AND v.binding_id=h.id AND v.version=h.active_version
		JOIN iam_role_binding_version_users u ON u.org_id=h.org_id AND u.binding_id=h.id AND u.binding_version=h.active_version
		WHERE h.org_id=$1 AND u.user_id=$2 AND h.active AND h.deleted_at IS NULL
		ORDER BY h.id`, orgID, userID)
	if err != nil {
		return nil, ApplyResult{}, err
	}
	type bindingIdentity struct{ id, name string }
	identities := []bindingIdentity{}
	for rows.Next() {
		var identity bindingIdentity
		if err := rows.Scan(&identity.id, &identity.name); err != nil {
			rows.Close()
			return nil, ApplyResult{}, err
		}
		identities = append(identities, identity)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, ApplyResult{}, err
	}
	if len(identities) == 0 {
		return nil, ApplyResult{}, nil
	}
	for _, identity := range identities {
		if _, err := q.Exec(ctx, `UPDATE iam_role_bindings SET active=false,deactivated_at=now(),updated_at=now()
			WHERE org_id=$1 AND id=$2 AND active`, orgID, identity.id); err != nil {
			return nil, ApplyResult{}, err
		}
	}
	result, err := bumpRevision(ctx, q, orgID, Bundle{}, resolvedDocument{})
	if err != nil {
		return nil, ApplyResult{}, err
	}
	names := make([]string, 0, len(identities))
	for _, identity := range identities {
		if err := l.recordBindingEvent(ctx, q, EventRoleBindingDeactivated, orgID, userID, identity.id, identity.name, actor, result.Revision); err != nil {
			return nil, ApplyResult{}, err
		}
		names = append(names, identity.name)
	}
	return names, result, nil
}

// RestoreDirectUserRoleBinding explicitly restores a deactivated binding. It
// never runs as a side effect of invitation or rejoining an organization.
func (l *Lifecycle) RestoreDirectUserRoleBinding(ctx context.Context, orgID, name, userID, actor string) (ApplyResult, error) {
	if strings.TrimSpace(actor) == "" || userID == "" || name == "" {
		return ApplyResult{}, &ValidationError{Field: "restore", Code: "required", Message: "binding name, active user, and actor are required"}
	}
	var result ApplyResult
	err := l.database.WithTx(ctx, func(tx pgx.Tx) error {
		if err := lockGlobalMaintenanceShared(ctx, tx); err != nil {
			return err
		}
		if err := lockActiveLifecycleOrganization(ctx, tx, orgID); err != nil {
			return err
		}
		current, err := lockPolicySet(ctx, tx, orgID)
		if err != nil {
			return err
		}
		result = ApplyResult{Revision: current}
		var binding StoredRoleBinding
		var document []byte
		err = tx.QueryRow(ctx, `SELECT h.id,v.document,h.active,h.active_version FROM iam_role_bindings h
			JOIN iam_role_binding_versions v ON v.org_id=h.org_id AND v.binding_id=h.id AND v.version=h.active_version
			WHERE h.org_id=$1 AND h.name=$2 AND h.deleted_at IS NULL FOR UPDATE`, orgID, name).
			Scan(&binding.ID, &document, &binding.Active, &binding.ActiveVersion)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := json.Unmarshal(document, &binding.Binding); err != nil {
			return err
		}
		if !bindingContainsUser(binding.Binding, userID) {
			return fmt.Errorf("%w: binding does not contain direct user %s", ErrInvalidReference, userID)
		}
		for _, subject := range binding.Binding.Subjects {
			active, err := activeBindingSubject(ctx, tx, orgID, subject)
			if err != nil {
				return err
			}
			if !active {
				return fmt.Errorf("%w: %s %s", ErrInactiveSubject, subject.Kind, subject.Name)
			}
		}
		if binding.Active {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE iam_role_bindings SET active=true,deactivated_at=NULL,updated_at=now()
			WHERE org_id=$1 AND id=$2 AND NOT active`, orgID, binding.ID); err != nil {
			return err
		}
		result, err = bumpRevision(ctx, tx, orgID, Bundle{}, resolvedDocument{})
		if err != nil {
			return err
		}
		return l.recordBindingEvent(ctx, tx, EventRoleBindingRestored, orgID, userID, binding.ID, name, actor, result.Revision)
	})
	return result, err
}

func lockActiveLifecycleOrganization(ctx context.Context, q db.Querier, orgID string) error {
	var status string
	err := q.QueryRow(ctx, `SELECT status FROM organizations WHERE id=$1 FOR UPDATE`, orgID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if status != "active" {
		return fmt.Errorf("%w: organization is %s", ErrConflict, status)
	}
	return nil
}

func activeBindingSubject(ctx context.Context, q db.Querier, orgID string, subject Subject) (bool, error) {
	var exists bool
	switch subject.Kind {
	case SubjectTeam:
		err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM teams WHERE org_id=$1 AND name=$2 AND deleted_at IS NULL)`, orgID, subject.Name).Scan(&exists)
		return exists, err
	case SubjectUser:
		err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization_members WHERE org_id=$1 AND user_id=$2 AND removed_at IS NULL)`, orgID, subject.Name).Scan(&exists)
		return exists, err
	default:
		return false, ErrInactiveSubject
	}
}

type bindingLifecyclePayload struct {
	OrgID          string `json:"orgId"`
	UserID         string `json:"userId"`
	BindingID      string `json:"bindingId"`
	BindingName    string `json:"bindingName"`
	Actor          string `json:"actor"`
	PolicyRevision int64  `json:"policyRevision"`
}

func (l *Lifecycle) recordBindingEvent(ctx context.Context, q db.Querier, eventType, orgID, userID, bindingID, bindingName, actor string, revision int64) error {
	payload := bindingLifecyclePayload{OrgID: orgID, UserID: userID, BindingID: bindingID, BindingName: bindingName, Actor: actor, PolicyRevision: revision}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	action := "iam.role_binding.deactivated"
	if eventType == EventRoleBindingRestored {
		action = "iam.role_binding.restored"
	}
	if err := l.audit.Record(ctx, q, &types.AuditEvent{
		OrgID: orgID, Actor: actor, Action: action, ObjectType: "iam_role_binding", ObjectID: bindingID, Payload: raw,
	}); err != nil {
		return err
	}
	return audit.AppendOutbox(ctx, q, orgID, eventType, payload)
}
