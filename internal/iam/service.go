package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

const (
	ActionIAMRead               authz.Action = "iam.read"
	ActionIAMSelfRead           authz.Action = "iam.self.read"
	ActionIAMApply              authz.Action = "iam.apply"
	ActionCatalogResourceApply  authz.Action = "catalog.resource_policies.apply"
	ActionTemplateResourceApply authz.Action = "templates.resource_policies.apply"
)

// Actor is derived from authenticated server context, never from IAM documents.
type Actor struct {
	UserID string `json:"userId"`
	Source string `json:"source,omitempty"`
}

// ActionChecker is the narrow semantic organization authorization seam.
type ActionChecker interface {
	Check(ctx context.Context, request authz.CheckRequest) (bool, error)
}

// PlatformCuratorChecker is deliberately separate from tenant Roles and break glass.
type PlatformCuratorChecker interface {
	IsPlatformCatalogCurator(ctx context.Context, userID string) (bool, error)
}

// PlatformCuratorFunc adapts a function for deferred composition and tests.
type PlatformCuratorFunc func(ctx context.Context, userID string) (bool, error)

func (f PlatformCuratorFunc) IsPlatformCatalogCurator(ctx context.Context, userID string) (bool, error) {
	return f(ctx, userID)
}

// ApplyOutcome reports desired-state acceptance, not projection convergence.
type ApplyOutcome struct {
	Revision        int64           `json:"revision"`
	PlanHash        string          `json:"planHash"`
	ProjectionState ProjectionState `json:"projectionState"`
}

// Service coordinates reviewed IAM desired-state changes.
type Service struct {
	database     *db.DB
	store        *Store
	compiler     *Compiler
	actions      ActionChecker
	curator      PlatformCuratorChecker
	audit        *audit.Store
	appendOutbox func(context.Context, db.Querier, string, string, any) error
}

// NewService constructs the IAM application service without starting workers.
func NewService(database *db.DB, actions ActionChecker, curator PlatformCuratorChecker) (*Service, error) {
	if database == nil {
		return nil, errors.New("iam service database is required")
	}
	if actions == nil {
		return nil, errors.New("iam service action checker is required")
	}
	compiler, err := NewCompiler(DefaultCompilerLimits())
	if err != nil {
		return nil, err
	}
	return &Service{
		database: database, store: NewStore(database), compiler: compiler,
		actions: actions, curator: curator, audit: audit.NewStore(), appendOutbox: audit.AppendOutbox,
	}, nil
}

// Plan validates and compiles one non-mutating organization-owned review.
func (s *Service) Plan(ctx context.Context, actor Actor, request PlanRequest) (Plan, error) {
	return s.planWithOwnership(ctx, actor, request, OwnershipOrganization, false)
}

func (s *Service) planWithOwnership(ctx context.Context, actor Actor, request PlanRequest, ownership ResourceOwnership, platform bool) (Plan, error) {
	if err := validateActor(actor); err != nil {
		return Plan{}, err
	}
	if _, err := canonicalPlanRequest(request, request.OrgID); err != nil {
		return Plan{}, err
	}
	tx, err := s.database.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Plan{}, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	plan, err := s.buildPlan(ctx, tx, actor, request, ownership, platform)
	if err != nil {
		return Plan{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Plan{}, err
	}
	return plan, nil
}

func (s *Service) buildPlan(ctx context.Context, tx pgx.Tx, actor Actor, request PlanRequest, ownership ResourceOwnership, platform bool) (Plan, error) {
	canonical, err := canonicalPlanRequest(request, request.OrgID)
	if err != nil {
		return Plan{}, err
	}
	beforeSnapshot, err := s.store.readOrganizationSnapshot(ctx, tx, request.OrgID, nil)
	if err != nil {
		return Plan{}, err
	}
	if canonical.ExpectedRevision != nil && *canonical.ExpectedRevision != beforeSnapshot.Revision {
		return Plan{}, fmt.Errorf("%w: expected %d, current %d", ErrStalePlan, *canonical.ExpectedRevision, beforeSnapshot.Revision)
	}
	if err := s.authorizePlan(ctx, tx, actor, canonical, beforeSnapshot, platform); err != nil {
		return Plan{}, err
	}
	resolver, err := NewSQLResourceResolver(tx, DefaultResolverLimits())
	if err != nil {
		return Plan{}, err
	}
	beforeCompilation, err := s.compiler.Compile(ctx, beforeSnapshot, resolver)
	if err != nil {
		return Plan{}, fmt.Errorf("iam plan compile current state: %w", err)
	}
	proposedSnapshot, err := previewSnapshot(canonical, beforeSnapshot, ownership)
	if err != nil {
		return Plan{}, err
	}
	if err := validatePlanSubjects(ctx, tx, canonical.Bundle.RoleBindings); err != nil {
		return Plan{}, err
	}
	afterCompilation, err := s.compiler.Compile(ctx, proposedSnapshot, resolver)
	if err != nil {
		return Plan{}, fmt.Errorf("iam plan compile proposed state: %w", err)
	}
	users, memberships, err := activeMembershipState(ctx, tx, request.OrgID)
	if err != nil {
		return Plan{}, err
	}
	administrators, err := effectiveAdministrators(afterCompilation, users, memberships)
	if err != nil {
		return Plan{}, err
	}
	guard := GuardrailResult{Allowed: len(administrators) > 0, RetainedAdministrators: administrators}
	return makePlan(canonical, beforeSnapshot, proposedSnapshot, beforeCompilation, afterCompilation, guard)
}

func (s *Service) authorizePlan(ctx context.Context, tx pgx.Tx, actor Actor, request PlanRequest, snapshot OrganizationSnapshot, platform bool) error {
	if platform {
		if s.curator == nil {
			return fmt.Errorf("%w: platform catalog curator is not configured", ErrPermissionDenied)
		}
		allowed, err := s.curator.IsPlatformCatalogCurator(ctx, actor.UserID)
		if err != nil {
			return fmt.Errorf("iam authorize platform catalog curator: %w", err)
		}
		if !allowed {
			return fmt.Errorf("%w: dedicated platform catalog curator", ErrPermissionDenied)
		}
		return nil
	}
	var activeMember bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization_members WHERE org_id=$1 AND user_id=$2 AND removed_at IS NULL)`, request.OrgID, actor.UserID).Scan(&activeMember); err != nil {
		return err
	}
	if !activeMember {
		return fmt.Errorf("%w: actor is not an active organization member", ErrPermissionDenied)
	}
	required := map[authz.Action]struct{}{ActionIAMRead: {}}
	if len(request.Bundle.Policies)+len(request.Bundle.Roles)+len(request.Bundle.RoleBindings) > 0 {
		required[ActionIAMApply] = struct{}{}
	}
	for _, ref := range request.Deletes {
		switch ref.Kind {
		case DocumentPolicy, DocumentRole, DocumentRoleBinding:
			required[ActionIAMApply] = struct{}{}
		case DocumentResourcePolicy:
			for _, stored := range snapshot.ResourcePolicies {
				if stored.Policy.Name == ref.Name && stored.DeletedAt == nil {
					if stored.Ownership != OwnershipOrganization {
						return fmt.Errorf("%w: platform ResourcePolicy requires dedicated curator", ErrPermissionDenied)
					}
					for _, statement := range stored.Policy.Statements {
						action, err := resourcePolicyApplyAction(statement)
						if err != nil {
							return err
						}
						required[action] = struct{}{}
					}
				}
			}
		}
	}
	for _, policy := range request.Bundle.ResourcePolicies {
		for _, stored := range snapshot.ResourcePolicies {
			if stored.Policy.Name == policy.Name && stored.DeletedAt == nil && stored.Ownership != OwnershipOrganization {
				return fmt.Errorf("%w: platform ResourcePolicy requires dedicated curator", ErrPermissionDenied)
			}
		}
		for _, statement := range policy.Statements {
			action, err := resourcePolicyApplyAction(statement)
			if err != nil {
				return err
			}
			required[action] = struct{}{}
		}
	}
	actions := make([]authz.Action, 0, len(required))
	for action := range required {
		actions = append(actions, action)
	}
	sort.Slice(actions, func(i, j int) bool { return actions[i] < actions[j] })
	for _, action := range actions {
		if err := s.checkAction(ctx, actor, request.OrgID, action); err != nil {
			return err
		}
	}
	return nil
}

func resourcePolicyApplyAction(statement ResourcePolicyStatement) (authz.Action, error) {
	switch statement.Action {
	case "catalog.items.publish":
		return ActionCatalogResourceApply, nil
	case "templates.templates.publish":
		return ActionTemplateResourceApply, nil
	default:
		return "", &ValidationError{Field: "resourcePolicies.action", Code: "unknown_action", Message: "unsupported publication action"}
	}
}

func validatePlanSubjects(ctx context.Context, q db.Querier, bindings []RoleBinding) error {
	for _, binding := range bindings {
		for _, subject := range binding.Subjects {
			active, err := activeBindingSubject(ctx, q, binding.OrgID, subject)
			if err != nil {
				return err
			}
			if !active {
				return fmt.Errorf("%w: %s %s", ErrInactiveSubject, subject.Kind, subject.Name)
			}
		}
	}
	return nil
}

// PlanPlatformResourcePolicy creates a non-mutating curator-only review.
func (s *Service) PlanPlatformResourcePolicy(ctx context.Context, actor Actor, policy ResourcePolicy, expectedRevision *int64) (Plan, error) {
	request := PlanRequest{
		OrgID: policy.OrgID, ExpectedRevision: expectedRevision,
		Bundle: Bundle{ResourcePolicies: []ResourcePolicy{policy}},
	}
	return s.planWithOwnership(ctx, actor, request, OwnershipPlatform, true)
}

// ApplyPlatformResourcePolicy applies a curator-reviewed platform-owned document.
func (s *Service) ApplyPlatformResourcePolicy(ctx context.Context, actor Actor, plan Plan, idempotencyKey string) (ApplyOutcome, error) {
	if len(plan.Bundle.Policies) != 0 || len(plan.Bundle.Roles) != 0 || len(plan.Bundle.RoleBindings) != 0 ||
		len(plan.Bundle.ResourcePolicies) != 1 || len(plan.Deletes) != 0 || len(plan.DocumentChanges) != 1 ||
		plan.DocumentChanges[0].Document.Kind != DocumentResourcePolicy || plan.DocumentChanges[0].Ownership != OwnershipPlatform {
		return ApplyOutcome{}, &ValidationError{Field: "plan", Code: "invalid_platform_plan", Message: "platform curator apply accepts exactly one platform-owned ResourcePolicy upsert"}
	}
	return s.applyWithOwnership(ctx, actor, plan, idempotencyKey, OwnershipPlatform, true)
}

// Apply revalidates and atomically applies one complete reviewed plan.
func (s *Service) Apply(ctx context.Context, actor Actor, plan Plan, idempotencyKey string) (ApplyOutcome, error) {
	return s.applyWithOwnership(ctx, actor, plan, idempotencyKey, OwnershipOrganization, false)
}

func (s *Service) applyWithOwnership(ctx context.Context, actor Actor, reviewed Plan, idempotencyKey string, ownership ResourceOwnership, platform bool) (ApplyOutcome, error) {
	var outcome ApplyOutcome
	if err := validateActor(actor); err != nil {
		return outcome, err
	}
	if !validIdempotencyKey(idempotencyKey) {
		return outcome, &ValidationError{Field: "idempotencyKey", Code: "invalid_idempotency_key", Message: "a bounded non-empty idempotency key is required"}
	}
	if !platform {
		for _, change := range reviewed.DocumentChanges {
			if change.Document.Kind == DocumentResourcePolicy && change.Ownership == OwnershipPlatform {
				return outcome, fmt.Errorf("%w: platform ResourcePolicy requires dedicated curator", ErrPermissionDenied)
			}
		}
	}
	err := s.database.WithTx(ctx, func(tx pgx.Tx) error {
		if err := lockActiveLifecycleOrganization(ctx, tx, reviewed.OrgID); err != nil {
			return err
		}
		current, err := lockPolicySet(ctx, tx, reviewed.OrgID)
		if err != nil {
			return err
		}
		committed, found, err := s.committedIdempotentOutcome(ctx, tx, actor, reviewed.OrgID, idempotencyKey)
		if err != nil {
			return err
		}
		if found {
			if committed.PlanHash != reviewed.PlanHash {
				return ErrIdempotencyConflict
			}
			outcome = applyOutcomeForPlan(reviewed, committed.Revision)
			return nil
		}
		if current != reviewed.ExpectedPolicySetRevision {
			return fmt.Errorf("%w: expected %d, current %d", ErrStalePlan, reviewed.ExpectedPolicySetRevision, current)
		}
		expectedRevision := reviewed.ExpectedPolicySetRevision
		expected, err := s.buildPlan(ctx, tx, actor, PlanRequest{
			OrgID: reviewed.OrgID, ExpectedRevision: &expectedRevision,
			Bundle: reviewed.Bundle, Deletes: reviewed.Deletes,
		}, ownership, platform)
		if err != nil {
			return err
		}
		if err := compareReviewedPlan(reviewed, expected); err != nil {
			return err
		}
		if !expected.Guardrail.Allowed {
			return ErrLastEffectiveAdmin
		}
		resolver, err := NewSQLResourceResolver(tx, DefaultResolverLimits())
		if err != nil {
			return err
		}
		result := ApplyResult{Revision: current}
		if bundleSize(expected.Bundle) > 0 {
			result, err = s.store.applyBundle(ctx, tx, expected.Bundle, ApplyOptions{
				ExpectedRevision: current, Actor: actor.UserID, Source: actor.Source, Resolver: resolver,
			}, OriginCustom, ownership)
			if err != nil {
				return err
			}
		}
		for _, ref := range expected.Deletes {
			if err := deletePlannedDocument(ctx, tx, reviewed.OrgID, ref, ownership); err != nil {
				return err
			}
		}
		if bundleSize(expected.Bundle) == 0 {
			result, err = bumpRevision(ctx, tx, reviewed.OrgID, Bundle{}, resolvedDocument{})
			if err != nil {
				return err
			}
		}
		if result.Revision != current+1 {
			return fmt.Errorf("%w: apply revision advanced from %d to %d", ErrConflict, current, result.Revision)
		}
		if _, err := tx.Exec(ctx, `UPDATE iam_projection_status SET desired_policy_revision=$2,
			desired_document_hash=$3,desired_selector_hash=$4,desired_publication_hash=$5,
			state='pending',last_error='',updated_at=now() WHERE org_id=$1`, reviewed.OrgID,
			result.Revision, expected.DocumentHash, expected.SelectorHash, expected.PublicationHash); err != nil {
			return err
		}
		outcome = applyOutcomeForPlan(expected, result.Revision)
		return s.recordAppliedEvents(ctx, tx, actor, expected, outcome, idempotencyKey)
	})
	return outcome, err
}

func compareReviewedPlan(reviewed, expected Plan) error {
	actualHash, err := hashPlanReview(reviewed)
	if err != nil {
		return err
	}
	if !validContentHash(reviewed.PlanHash) || actualHash != reviewed.PlanHash {
		return ErrPlanHash
	}
	switch {
	case reviewed.SelectorHash != expected.SelectorHash || reviewed.ResourceHash != expected.ResourceHash:
		return ErrResourceSelectionChanged
	case reviewed.SourceGenerationHash != expected.SourceGenerationHash:
		return ErrSourceGenerationChanged
	case reviewed.PublicationHash != expected.PublicationHash:
		return ErrPublicationChanged
	case reviewed.PlanHash != expected.PlanHash:
		return ErrStalePlan
	default:
		return nil
	}
}

func (s *Service) committedIdempotentOutcome(ctx context.Context, tx pgx.Tx, actor Actor, orgID, key string) (applyEventPayload, bool, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT payload FROM audit_events
		WHERE org_id=$1 AND actor=$2 AND action='iam.apply' AND payload->>'idempotencyKey'=$3
		ORDER BY id DESC LIMIT 1`, orgID, actor.UserID, key).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return applyEventPayload{}, false, nil
	}
	if err != nil {
		return applyEventPayload{}, false, err
	}
	var payload applyEventPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return applyEventPayload{}, false, err
	}
	return payload, true, nil
}

func deletePlannedDocument(ctx context.Context, tx pgx.Tx, orgID string, ref DocumentRef, ownership ResourceOwnership) error {
	var table string
	switch ref.Kind {
	case DocumentPolicy:
		table = "iam_policies"
	case DocumentRole:
		table = "iam_roles"
	case DocumentRoleBinding:
		table = "iam_role_bindings"
	case DocumentResourcePolicy:
		table = "iam_resource_policies"
	default:
		return validateDocumentRef(ref)
	}
	var id, origin string
	var deletedAt *time.Time
	if err := tx.QueryRow(ctx, `SELECT id,origin,deleted_at FROM `+table+` WHERE org_id=$1 AND name=$2 FOR UPDATE`, orgID, ref.Name).Scan(&id, &origin, &deletedAt); errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if origin == string(OriginDefault) {
		return ErrDefaultReadOnly
	}
	if deletedAt != nil {
		return ErrNotFound
	}
	switch ref.Kind {
	case DocumentPolicy:
		var referenced bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM iam_role_version_policy_refs r
			JOIN iam_roles h ON h.org_id=r.org_id AND h.id=r.role_id AND h.active_version=r.role_version AND h.deleted_at IS NULL
			WHERE r.org_id=$1 AND r.policy_id=$2)`, orgID, id).Scan(&referenced); err != nil {
			return err
		}
		if referenced {
			return fmt.Errorf("%w: Policy is referenced by an active Role version", ErrConflict)
		}
	case DocumentRole:
		var referenced bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM iam_role_binding_versions v
			JOIN iam_role_bindings h ON h.org_id=v.org_id AND h.id=v.binding_id AND h.active_version=v.version AND h.deleted_at IS NULL AND h.active
			WHERE v.org_id=$1 AND v.role_id=$2)`, orgID, id).Scan(&referenced); err != nil {
			return err
		}
		if referenced {
			return fmt.Errorf("%w: Role is referenced by an active RoleBinding", ErrConflict)
		}
	case DocumentResourcePolicy:
		var storedOwnership string
		if err := tx.QueryRow(ctx, `SELECT ownership FROM iam_resource_policies WHERE org_id=$1 AND id=$2`, orgID, id).Scan(&storedOwnership); err != nil {
			return err
		}
		if storedOwnership != string(ownership) {
			return fmt.Errorf("%w: ResourcePolicy ownership is server-controlled", ErrConflict)
		}
	}
	update := `UPDATE ` + table + ` SET deleted_at=now(),updated_at=now() WHERE org_id=$1 AND id=$2`
	if ref.Kind == DocumentRoleBinding {
		update = `UPDATE iam_role_bindings SET deleted_at=now(),active=false,deactivated_at=now(),updated_at=now() WHERE org_id=$1 AND id=$2`
	}
	_, err := tx.Exec(ctx, update, orgID, id)
	return err
}

func validateActor(actor Actor) error {
	if strings.TrimSpace(actor.UserID) == "" {
		return &ValidationError{Field: "actor", Code: "required", Message: "authenticated actor is required"}
	}
	if _, err := (authz.Subject{OrgID: "org:actor", UserID: actor.UserID}).OpenFGAUser(); err != nil {
		return &ValidationError{Field: "actor", Code: "invalid_actor", Message: "actor must be a canonical user ID"}
	}
	return nil
}

func (s *Service) checkAction(ctx context.Context, actor Actor, orgID string, action authz.Action) error {
	token, err := organizationToken(orgID)
	if err != nil {
		return err
	}
	allowed, err := s.actions.Check(ctx, authz.CheckRequest{
		OrgID: authz.OrgID(orgID), Subject: authz.Subject{OrgID: authz.OrgID(orgID), UserID: actor.UserID},
		Action: action, Resource: authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "organization", ID: token},
	})
	if err != nil {
		return fmt.Errorf("iam authorize %s: %w", action, err)
	}
	if !allowed {
		return fmt.Errorf("%w: %s", ErrPermissionDenied, action)
	}
	return nil
}

type applyEventPayload struct {
	OrgID                string              `json:"orgId"`
	Actor                string              `json:"actor"`
	Source               string              `json:"source,omitempty"`
	PlanHash             string              `json:"planHash"`
	IdempotencyKey       string              `json:"idempotencyKey,omitempty"`
	ExpectedRevision     int64               `json:"expectedRevision"`
	Revision             int64               `json:"revision"`
	DocumentHash         string              `json:"documentHash"`
	SelectorHash         string              `json:"selectorHash"`
	SourceGenerationHash string              `json:"sourceGenerationHash"`
	PublicationHash      string              `json:"publicationHash"`
	DocumentChanges      []DocumentChange    `json:"documentChanges"`
	DependencyImpact     []DependencyImpact  `json:"dependencyImpact,omitempty"`
	PublicationChanges   []PublicationChange `json:"publicationChanges,omitempty"`
	SourceGenerations    map[string]string   `json:"sourceGenerations,omitempty"`
}

func (s *Service) recordAppliedEvents(ctx context.Context, tx pgx.Tx, actor Actor, plan Plan, outcome ApplyOutcome, idempotencyKey string) error {
	payload := applyEventPayload{
		OrgID: plan.OrgID, Actor: actor.UserID, Source: actor.Source, PlanHash: plan.PlanHash,
		IdempotencyKey:   idempotencyKey,
		ExpectedRevision: plan.ExpectedPolicySetRevision, Revision: outcome.Revision,
		DocumentHash: plan.DocumentHash, SelectorHash: plan.SelectorHash,
		SourceGenerationHash: plan.SourceGenerationHash, PublicationHash: plan.PublicationHash,
		DocumentChanges: plan.DocumentChanges, DependencyImpact: plan.DependencyImpact,
		PublicationChanges: plan.PublicationChanges, SourceGenerations: plan.SourceGenerations,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if err := s.audit.Record(ctx, tx, &types.AuditEvent{
		OrgID: plan.OrgID, Actor: actor.UserID, Action: "iam.apply", ObjectType: "iam_policy_set", ObjectID: plan.OrgID, Payload: raw,
	}); err != nil {
		return err
	}
	for _, change := range plan.DocumentChanges {
		eventType, objectType := documentEvent(change)
		if err := s.audit.Record(ctx, tx, &types.AuditEvent{
			OrgID: plan.OrgID, Actor: actor.UserID, Action: eventType, ObjectType: objectType, ObjectID: change.Document.Name, Payload: raw,
		}); err != nil {
			return err
		}
		if err := s.appendOutbox(ctx, tx, plan.OrgID, eventType, payload); err != nil {
			return err
		}
	}
	if err := s.audit.Record(ctx, tx, &types.AuditEvent{
		OrgID: plan.OrgID, Actor: actor.UserID, Action: "iam.projection.requested", ObjectType: "iam_policy_set", ObjectID: plan.OrgID, Payload: raw,
	}); err != nil {
		return err
	}
	return s.appendOutbox(ctx, tx, plan.OrgID, "iam.projection.requested", payload)
}

func documentEvent(change DocumentChange) (string, string) {
	var prefix, objectType string
	switch change.Document.Kind {
	case DocumentPolicy:
		prefix, objectType = "iam.policy", "iam_policy"
	case DocumentRole:
		prefix, objectType = "iam.role", "iam_role"
	case DocumentRoleBinding:
		prefix, objectType = "iam.role_binding", "iam_role_binding"
	case DocumentResourcePolicy:
		prefix, objectType = "iam.resource_policy", "iam_resource_policy"
	}
	if change.Operation == "delete" {
		return prefix + ".deleted", objectType
	}
	return prefix + ".applied", objectType
}

func applyOutcomeForPlan(plan Plan, revision int64) ApplyOutcome {
	return ApplyOutcome{Revision: revision, PlanHash: plan.PlanHash, ProjectionState: ProjectionPending}
}

func validIdempotencyKey(key string) bool {
	return len(key) > 0 && len(key) <= 256 && strings.TrimSpace(key) == key && !strings.ContainsAny(key, "\x00\r\n")
}
