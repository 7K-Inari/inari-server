package iam

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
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
	ApprovalID      string          `json:"approvalId,omitempty"`
}

// PageOptions bounds stable name/version pagination.
type PageOptions struct {
	Limit int    `json:"limit,omitempty"`
	After string `json:"after,omitempty"`
}

type PolicyPage struct {
	Policies   []StoredPolicy `json:"policies"`
	NextCursor string         `json:"nextCursor,omitempty"`
}

type RolePage struct {
	Roles      []StoredRole `json:"roles"`
	NextCursor string       `json:"nextCursor,omitempty"`
}

type RoleBindingPage struct {
	RoleBindings []StoredRoleBinding `json:"roleBindings"`
	NextCursor   string              `json:"nextCursor,omitempty"`
}

type ResourcePolicyPage struct {
	ResourcePolicies []StoredResourcePolicy `json:"resourcePolicies"`
	NextCursor       string                 `json:"nextCursor,omitempty"`
}

type VersionPage struct {
	Versions   []VersionMetadata `json:"versions"`
	NextCursor string            `json:"nextCursor,omitempty"`
}

type PolicyDetail struct {
	Policy       StoredPolicy `json:"policy"`
	Versions     VersionPage  `json:"versions"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

type RoleDetail struct {
	Role         StoredRole   `json:"role"`
	Versions     VersionPage  `json:"versions"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

type RoleBindingDetail struct {
	Binding  StoredRoleBinding `json:"binding"`
	Versions VersionPage       `json:"versions"`
}

type ResourcePolicyDetail struct {
	Policy       StoredResourcePolicy  `json:"policy"`
	Versions     VersionPage           `json:"versions"`
	Publications []PublicationDecision `json:"publications,omitempty"`
}

type StoredPolicyVersion struct {
	Policy   Policy          `json:"policy"`
	Origin   Origin          `json:"origin"`
	Metadata VersionMetadata `json:"metadata"`
}

type StoredRoleVersion struct {
	Role     Role            `json:"role"`
	Origin   Origin          `json:"origin"`
	Metadata VersionMetadata `json:"metadata"`
}

type StoredRoleBindingVersion struct {
	Binding  RoleBinding     `json:"binding"`
	Origin   Origin          `json:"origin"`
	Metadata VersionMetadata `json:"metadata"`
}

type StoredResourcePolicyVersion struct {
	Policy    ResourcePolicy    `json:"policy"`
	Origin    Origin            `json:"origin"`
	Ownership ResourceOwnership `json:"ownership"`
	Metadata  VersionMetadata   `json:"metadata"`
}

// SimulationRequest explains one exact current or proposed decision.
type SimulationRequest struct {
	OrgID         string       `json:"orgId"`
	SubjectUserID string       `json:"subjectUserId,omitempty"`
	Action        authz.Action `json:"action"`
	ResourceIRN   string       `json:"resourceIrn"`
	ClusterID     string       `json:"clusterId,omitempty"`
	Proposed      *Plan        `json:"proposed,omitempty"`
}

// EffectiveRequest bounds one current-access page.
type EffectiveRequest struct {
	OrgID         string       `json:"orgId"`
	SubjectUserID string       `json:"subjectUserId,omitempty"`
	Action        authz.Action `json:"action,omitempty"`
	ResourceIRN   string       `json:"resourceIrn,omitempty"`
	ClusterID     string       `json:"clusterId,omitempty"`
	Limit         int          `json:"limit,omitempty"`
	After         string       `json:"after,omitempty"`
}

// EffectiveEntry is an exact decision or a labeled whole-type identity capability.
type EffectiveEntry struct {
	SubjectUserID       string       `json:"subjectUserId"`
	Action              authz.Action `json:"action"`
	ResourceIRN         string       `json:"resourceIrn"`
	ClusterID           string       `json:"clusterId,omitempty"`
	WholeType           bool         `json:"wholeType,omitempty"`
	PublicationRequired bool         `json:"publicationRequired,omitempty"`
	Explanation         Explanation  `json:"explanation"`
}

type EffectivePage struct {
	Entries    []EffectiveEntry `json:"entries"`
	NextCursor string           `json:"nextCursor,omitempty"`
}

// AuditRecorder accepts transactional audit writes.
type AuditRecorder interface {
	Record(ctx context.Context, q db.Querier, event *types.AuditEvent) error
}

// AuditRecorderFunc adapts an audit function for focused failure testing.
type AuditRecorderFunc func(ctx context.Context, q db.Querier, event *types.AuditEvent) error

func (f AuditRecorderFunc) Record(ctx context.Context, q db.Querier, event *types.AuditEvent) error {
	return f(ctx, q, event)
}

// Service coordinates reviewed IAM desired-state changes.
type Service struct {
	database     *db.DB
	store        *Store
	compiler     *Compiler
	actions      ActionChecker
	curator      PlatformCuratorChecker
	audit        AuditRecorder
	appendOutbox func(context.Context, db.Querier, string, string, any) error
	approvalGate ApplyApprovalGate
}

// NewService constructs the IAM application service without starting workers.
// WithApplyApprovalGate enables the optional per-organization four-eyes gate.
// A nil gate preserves the default disabled behavior.
func (s *Service) WithApplyApprovalGate(gate ApplyApprovalGate) *Service {
	s.approvalGate = gate
	return s
}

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

func (s *Service) Simulate(ctx context.Context, actor Actor, request SimulationRequest) (Explanation, error) {
	if request.Proposed != nil {
		for _, change := range request.Proposed.DocumentChanges {
			if change.Document.Kind == DocumentResourcePolicy && change.Ownership == OwnershipPlatform {
				return Explanation{}, fmt.Errorf("%w: proposed platform simulation requires the curator application path", ErrPermissionDenied)
			}
		}
	}
	target := request.SubjectUserID
	if target == "" {
		target = actor.UserID
	}
	irn, err := ParseIRN(request.ResourceIRN)
	if err != nil || irn.WholeType {
		return Explanation{}, &ValidationError{Field: "resourceIrn", Code: "invalid_resource", Message: "simulation requires one exact canonical IRN"}
	}
	if err := irn.ValidateForOrg(request.OrgID); err != nil {
		return Explanation{}, ErrResourceNotFound
	}
	resource, err := irn.ResourceRef(request.OrgID)
	if err != nil {
		return Explanation{}, err
	}
	if _, err := authz.CanonicalActionRegistry().IdentityRelation(string(request.Action), resource.Kind); err != nil {
		return Explanation{}, &ValidationError{Field: "action", Code: "unknown_action", Message: err.Error()}
	}
	tx, err := s.database.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Explanation{}, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	teamIDs, err := s.authorizeAccessRead(ctx, tx, actor, request.OrgID, target, request.Proposed != nil)
	if err != nil {
		return Explanation{}, err
	}
	resolver, err := NewSQLResourceResolver(tx, DefaultResolverLimits())
	if err != nil {
		return Explanation{}, err
	}
	snapshot, err := s.store.readOrganizationSnapshot(ctx, tx, request.OrgID, nil)
	if err != nil {
		return Explanation{}, err
	}
	compilation, err := s.compiler.Compile(ctx, snapshot, resolver)
	if err != nil {
		return Explanation{}, err
	}
	if request.Proposed != nil {
		if request.Proposed.OrgID != request.OrgID {
			return Explanation{}, &ValidationError{Field: "proposed.orgId", Code: "cross_organization", Message: "proposed plan organization does not match simulation"}
		}
		expectedRevision := request.Proposed.ExpectedPolicySetRevision
		expected, err := s.buildPlanMode(ctx, tx, actor, PlanRequest{
			OrgID: request.OrgID, ExpectedRevision: &expectedRevision,
			Bundle: request.Proposed.Bundle, Deletes: request.Proposed.Deletes,
		}, OwnershipOrganization, false, false)
		if err != nil {
			return Explanation{}, err
		}
		if err := compareReviewedPlan(*request.Proposed, expected); err != nil {
			return Explanation{}, err
		}
		proposedSnapshot, err := previewSnapshot(PlanRequest{OrgID: request.OrgID, Bundle: expected.Bundle, Deletes: expected.Deletes}, snapshot, OwnershipOrganization)
		if err != nil {
			return Explanation{}, err
		}
		compilation, err = s.compiler.Compile(ctx, proposedSnapshot, resolver)
		if err != nil {
			return Explanation{}, err
		}
	}
	statement := Statement{Sid: "Simulate", Effect: EffectAllow, Actions: []string{string(request.Action)}, Resources: []string{irn.String()}}
	if _, err := resolver.ResolveIdentitySelection(ctx, request.OrgID, statement); err != nil {
		if errors.Is(err, ErrResourceNotFound) {
			return Explanation{}, ErrResourceNotFound
		}
		return Explanation{}, err
	}
	if request.ClusterID != "" {
		if resource.Kind != "catalog_item" && resource.Kind != "template" {
			return Explanation{}, &ValidationError{Field: "clusterId", Code: "invalid_cluster", Message: "clusterId is only valid for publishable resources"}
		}
		if _, err := resolver.resolvePublicationClusters(ctx, request.OrgID, []string{request.ClusterID}); err != nil {
			return Explanation{}, err
		}
	}
	explanation, err := compilation.Explain(AccessQuery{
		Subject: authz.Subject{OrgID: authz.OrgID(request.OrgID), UserID: target}, TeamIDs: teamIDs,
		Action: request.Action, Resource: resource, ClusterID: request.ClusterID,
	})
	if err != nil {
		return Explanation{}, err
	}
	return explanation, tx.Commit(ctx)
}

func (s *Service) EffectiveAccess(ctx context.Context, actor Actor, request EffectiveRequest) (EffectivePage, error) {
	target := request.SubjectUserID
	if target == "" {
		target = actor.UserID
	}
	limit := request.Limit
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > 200 {
		return EffectivePage{}, &ValidationError{Field: "limit", Code: "invalid_limit", Message: "page limit must be between 1 and 200"}
	}
	tx, err := s.database.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return EffectivePage{}, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	teamIDs, err := s.authorizeAccessRead(ctx, tx, actor, request.OrgID, target, false)
	if err != nil {
		return EffectivePage{}, err
	}
	snapshot, err := s.store.readOrganizationSnapshot(ctx, tx, request.OrgID, nil)
	if err != nil {
		return EffectivePage{}, err
	}
	resolver, err := NewSQLResourceResolver(tx, DefaultResolverLimits())
	if err != nil {
		return EffectivePage{}, err
	}
	compilation, err := s.compiler.Compile(ctx, snapshot, resolver)
	if err != nil {
		return EffectivePage{}, err
	}
	entries, err := effectiveEntries(compilation, snapshot, target, teamIDs, request)
	if err != nil {
		return EffectivePage{}, err
	}
	page, err := paginateEffectiveEntries(entries, target, limit, request.After)
	if err != nil {
		return EffectivePage{}, err
	}
	return page, tx.Commit(ctx)
}

func (s *Service) authorizeAccessRead(ctx context.Context, q db.Querier, actor Actor, orgID, target string, proposed bool) ([]string, error) {
	if err := validateActor(actor); err != nil {
		return nil, err
	}
	if _, err := (authz.Subject{OrgID: authz.OrgID(orgID), UserID: target}).OpenFGAUser(); err != nil {
		return nil, &ValidationError{Field: "subjectUserId", Code: "invalid_subject", Message: "subject must be a canonical user ID"}
	}
	active, err := activeOrganizationMember(ctx, q, orgID, actor.UserID)
	if err != nil {
		return nil, err
	}
	if !active {
		return nil, fmt.Errorf("%w: actor is not an active organization member", ErrPermissionDenied)
	}
	allowed := false
	if !proposed && target == actor.UserID {
		allowed, err = s.actionAllowed(ctx, actor, orgID, ActionIAMSelfRead)
		if err != nil {
			return nil, err
		}
	}
	if !allowed {
		if err := s.checkAction(ctx, actor, orgID, ActionIAMRead); err != nil {
			return nil, err
		}
	}
	targetActive, err := activeOrganizationMember(ctx, q, orgID, target)
	if err != nil {
		return nil, err
	}
	if !targetActive {
		return nil, ErrNotFound
	}
	rows, err := q.Query(ctx, `SELECT t.id FROM team_memberships tm JOIN teams t ON t.org_id=tm.org_id AND t.id=tm.team_id
		WHERE tm.org_id=$1 AND tm.user_id=$2 AND t.deleted_at IS NULL ORDER BY t.id`, orgID, target)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	teamIDs := make([]string, 0)
	for rows.Next() {
		var teamID string
		if err := rows.Scan(&teamID); err != nil {
			return nil, err
		}
		teamIDs = append(teamIDs, teamID)
	}
	return teamIDs, rows.Err()
}

type effectiveCandidate struct {
	entry     EffectiveEntry
	query     *AccessQuery
	wholeType bool
}

func effectiveEntries(compilation Compilation, snapshot OrganizationSnapshot, target string, teamIDs []string, request EffectiveRequest) ([]EffectiveEntry, error) {
	principals := map[string]struct{}{authz.UserObject(target): {}}
	for _, teamID := range teamIDs {
		principals[authz.TeamMemberUserset(teamID)] = struct{}{}
	}
	statements := make(map[string]Statement)
	for _, stored := range snapshot.Policies {
		for _, statement := range stored.Policy.Statements {
			statements[stored.Policy.Name+"\x00"+statement.Sid] = statement
		}
	}
	candidates := make(map[string]*effectiveCandidate)
	for _, provenance := range compilation.Provenance {
		if _, matches := principals[provenance.Relationship.User]; !matches {
			continue
		}
		if request.Action != "" && provenance.Chain.Action != string(request.Action) {
			continue
		}
		statement := statements[provenance.Chain.Policy+"\x00"+provenance.Chain.Sid]
		resourceIRN := provenance.Chain.ResourceIRN
		wholeType := false
		for _, value := range statement.Resources {
			irn, err := ParseIRN(value)
			if err == nil && irn.WholeType && irn.ResourceType != "organization" {
				resourceIRN = irn.String()
				wholeType = true
			}
		}
		if request.ResourceIRN != "" && request.ResourceIRN != resourceIRN {
			continue
		}
		publishable := !wholeType && (strings.Contains(resourceIRN, ":catalog_item/") || strings.Contains(resourceIRN, ":template/"))
		publicationRequired := wholeType && (strings.Contains(resourceIRN, ":catalog_item/") || strings.Contains(resourceIRN, ":template/")) || publishable
		clusterIDs := []string{""}
		if publishable {
			for _, decision := range compilation.Publications {
				resource, err := decision.Resource.OpenFGAObject()
				if err != nil {
					return nil, err
				}
				irn, err := ParseIRN(resourceIRN)
				if err != nil {
					return nil, err
				}
				ref, err := irn.ResourceRef(compilation.OrgID)
				if err != nil {
					return nil, err
				}
				object, _ := ref.OpenFGAObject()
				if resource == object && decision.Parent.Kind == "cluster" {
					clusterIDs = append(clusterIDs, decision.Parent.ID)
				}
			}
			clusterIDs = compactSortedStringsSorted(clusterIDs)
		}
		for _, clusterID := range clusterIDs {
			if request.ClusterID != "" && request.ClusterID != clusterID {
				continue
			}
			key := provenance.Chain.Action + "\x00" + resourceIRN + "\x00" + clusterID
			candidate := candidates[key]
			if candidate == nil {
				entry := EffectiveEntry{
					SubjectUserID: target, Action: authz.Action(provenance.Chain.Action), ResourceIRN: resourceIRN,
					ClusterID: clusterID, WholeType: wholeType, PublicationRequired: publicationRequired,
					Explanation: Explanation{DocumentHash: compilation.DocumentHash, SelectorHash: compilation.SelectorHash, PublicationHash: compilation.PublicationHash},
				}
				candidate = &effectiveCandidate{entry: entry, wholeType: wholeType}
				if !wholeType {
					irn, err := ParseIRN(resourceIRN)
					if err != nil {
						return nil, err
					}
					resource, err := irn.ResourceRef(compilation.OrgID)
					if err != nil {
						return nil, err
					}
					query := AccessQuery{Subject: authz.Subject{OrgID: authz.OrgID(compilation.OrgID), UserID: target}, TeamIDs: teamIDs, Action: authz.Action(provenance.Chain.Action), Resource: resource, ClusterID: clusterID}
					candidate.query = &query
				}
				candidates[key] = candidate
			}
			if wholeType {
				if provenance.Chain.Effect == EffectDeny {
					candidate.entry.Explanation.IdentityDenies = append(candidate.entry.Explanation.IdentityDenies, provenance)
				} else {
					candidate.entry.Explanation.IdentityAllows = append(candidate.entry.Explanation.IdentityAllows, provenance)
				}
			}
		}
	}
	entries := make([]EffectiveEntry, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.wholeType {
			if len(candidate.entry.Explanation.IdentityDenies) > 0 || len(candidate.entry.Explanation.IdentityAllows) == 0 {
				continue
			}
			candidate.entry.Explanation.Allowed = true
			candidate.entry.Explanation.Reason = ExplanationAllow
		} else {
			explanation, err := compilation.Explain(*candidate.query)
			if err != nil {
				return nil, err
			}
			if !explanation.Allowed {
				continue
			}
			candidate.entry.Explanation = explanation
		}
		entries = append(entries, candidate.entry)
	}
	sort.Slice(entries, func(i, j int) bool { return effectiveEntryKey(entries[i]) < effectiveEntryKey(entries[j]) })
	return entries, nil
}

func compactSortedStringsSorted(values []string) []string {
	sort.Strings(values)
	return compactSortedStrings(values)
}

func effectiveEntryKey(entry EffectiveEntry) string {
	return string(entry.Action) + "\x00" + entry.ResourceIRN + "\x00" + entry.ClusterID
}

func paginateEffectiveEntries(entries []EffectiveEntry, target string, limit int, after string) (EffectivePage, error) {
	start := 0
	if after != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(after)
		if err != nil {
			return EffectivePage{}, &ValidationError{Field: "after", Code: "invalid_cursor", Message: "effective access cursor is invalid"}
		}
		start = sort.Search(len(entries), func(index int) bool { return effectiveEntryKey(entries[index]) > string(decoded) })
		if start == len(entries) || start == 0 && effectiveEntryKey(entries[0]) <= string(decoded) {
			return EffectivePage{}, &ValidationError{Field: "after", Code: "invalid_cursor", Message: "effective access cursor is invalid"}
		}
	}
	end := min(len(entries), start+limit)
	page := EffectivePage{Entries: append([]EffectiveEntry(nil), entries[start:end]...)}
	if end < len(entries) && len(page.Entries) > 0 {
		page.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(effectiveEntryKey(page.Entries[len(page.Entries)-1])))
	}
	for index := range page.Entries {
		page.Entries[index].SubjectUserID = target
	}
	return page, nil
}

func (s *Service) ListPolicies(ctx context.Context, actor Actor, orgID string, options PageOptions) (PolicyPage, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return PolicyPage{}, err
	}
	rows, next, err := listStoredDocuments(ctx, s.database.Pool, DocumentPolicy, orgID, options)
	if err != nil {
		return PolicyPage{}, err
	}
	page := PolicyPage{Policies: make([]StoredPolicy, 0, len(rows)), NextCursor: next}
	for _, row := range rows {
		var item StoredPolicy
		if err := row.scanInto(&item.ID, &item.Policy, &item.Origin, &item.DefaultDefinitionVersion, &item.ActiveVersion, nil, &item.ContentHash, &item.ResolutionHash, &item.CreatedAt, &item.UpdatedAt, &item.DeletedAt); err != nil {
			return PolicyPage{}, err
		}
		page.Policies = append(page.Policies, item)
	}
	return page, nil
}

func (s *Service) GetPolicy(ctx context.Context, actor Actor, orgID, name string) (PolicyDetail, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return PolicyDetail{}, err
	}
	stored, err := s.store.GetPolicy(ctx, orgID, name)
	if err != nil {
		return PolicyDetail{}, err
	}
	versions, err := listDocumentVersions(ctx, s.database.Pool, DocumentPolicy, orgID, name, PageOptions{Limit: 200})
	if err != nil {
		return PolicyDetail{}, err
	}
	compilation, err := s.compileCurrentOrganization(ctx, orgID)
	if err != nil {
		return PolicyDetail{}, err
	}
	return PolicyDetail{Policy: stored, Versions: versions, Dependencies: compilation.DependenciesForPolicy(name)}, nil
}

func (s *Service) ListPolicyVersions(ctx context.Context, actor Actor, orgID, name string, options PageOptions) (VersionPage, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return VersionPage{}, err
	}
	return listDocumentVersions(ctx, s.database.Pool, DocumentPolicy, orgID, name, options)
}
func (s *Service) GetPolicyVersion(ctx context.Context, actor Actor, orgID, name string, version int64) (StoredPolicyVersion, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return StoredPolicyVersion{}, err
	}
	row, err := getDocumentVersion(ctx, s.database.Pool, DocumentPolicy, orgID, name, version)
	if err != nil {
		return StoredPolicyVersion{}, err
	}
	var result StoredPolicyVersion
	result.Origin, result.Metadata = row.origin, row.metadata
	return result, json.Unmarshal(row.document, &result.Policy)
}

func (s *Service) ListRoles(ctx context.Context, actor Actor, orgID string, options PageOptions) (RolePage, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return RolePage{}, err
	}
	rows, next, err := listStoredDocuments(ctx, s.database.Pool, DocumentRole, orgID, options)
	if err != nil {
		return RolePage{}, err
	}
	page := RolePage{Roles: make([]StoredRole, 0, len(rows)), NextCursor: next}
	for _, row := range rows {
		var item StoredRole
		if err := row.scanInto(&item.ID, &item.Role, &item.Origin, &item.DefaultDefinitionVersion, &item.ActiveVersion, nil, &item.ContentHash, nil, &item.CreatedAt, &item.UpdatedAt, &item.DeletedAt); err != nil {
			return RolePage{}, err
		}
		page.Roles = append(page.Roles, item)
	}
	return page, nil
}
func (s *Service) GetRole(ctx context.Context, actor Actor, orgID, name string) (RoleDetail, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return RoleDetail{}, err
	}
	stored, err := s.store.GetRole(ctx, orgID, name)
	if err != nil {
		return RoleDetail{}, err
	}
	versions, err := listDocumentVersions(ctx, s.database.Pool, DocumentRole, orgID, name, PageOptions{Limit: 200})
	if err != nil {
		return RoleDetail{}, err
	}
	compilation, err := s.compileCurrentOrganization(ctx, orgID)
	if err != nil {
		return RoleDetail{}, err
	}
	dependencies := filterDependencies(compilation.Dependencies, func(dependency Dependency) bool { return dependency.Role == name })
	return RoleDetail{Role: stored, Versions: versions, Dependencies: dependencies}, nil
}
func (s *Service) ListRoleVersions(ctx context.Context, actor Actor, orgID, name string, options PageOptions) (VersionPage, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return VersionPage{}, err
	}
	return listDocumentVersions(ctx, s.database.Pool, DocumentRole, orgID, name, options)
}
func (s *Service) GetRoleVersion(ctx context.Context, actor Actor, orgID, name string, version int64) (StoredRoleVersion, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return StoredRoleVersion{}, err
	}
	row, err := getDocumentVersion(ctx, s.database.Pool, DocumentRole, orgID, name, version)
	if err != nil {
		return StoredRoleVersion{}, err
	}
	var result StoredRoleVersion
	result.Origin, result.Metadata = row.origin, row.metadata
	return result, json.Unmarshal(row.document, &result.Role)
}

func (s *Service) ListRoleBindings(ctx context.Context, actor Actor, orgID string, options PageOptions) (RoleBindingPage, error) {
	reader, err := s.bindingReadScope(ctx, actor, orgID)
	if err != nil {
		return RoleBindingPage{}, err
	}
	rows, next, err := listStoredRoleBindings(ctx, s.database.Pool, orgID, actor.UserID, reader, options)
	if err != nil {
		return RoleBindingPage{}, err
	}
	page := RoleBindingPage{RoleBindings: make([]StoredRoleBinding, 0, len(rows)), NextCursor: next}
	for _, row := range rows {
		var item StoredRoleBinding
		if err := row.scanInto(&item.ID, &item.Binding, &item.Origin, &item.DefaultDefinitionVersion, &item.ActiveVersion, &item.Active, &item.ContentHash, nil, &item.CreatedAt, &item.UpdatedAt, &item.DeletedAt); err != nil {
			return RoleBindingPage{}, err
		}
		page.RoleBindings = append(page.RoleBindings, item)
	}
	return page, nil
}
func (s *Service) GetRoleBinding(ctx context.Context, actor Actor, orgID, name string) (RoleBindingDetail, error) {
	reader, err := s.bindingReadScope(ctx, actor, orgID)
	if err != nil {
		return RoleBindingDetail{}, err
	}
	stored, err := s.store.GetRoleBinding(ctx, orgID, name)
	if err != nil {
		return RoleBindingDetail{}, err
	}
	if !reader {
		visible, err := bindingVisibleToUser(ctx, s.database.Pool, stored, actor.UserID)
		if err != nil {
			return RoleBindingDetail{}, err
		}
		if !visible || !stored.Active {
			return RoleBindingDetail{}, ErrNotFound
		}
	}
	if !reader {
		return RoleBindingDetail{Binding: stored, Versions: VersionPage{Versions: []VersionMetadata{}}}, nil
	}
	versions, err := listDocumentVersions(ctx, s.database.Pool, DocumentRoleBinding, orgID, name, PageOptions{Limit: 200})
	if err != nil {
		return RoleBindingDetail{}, err
	}
	return RoleBindingDetail{Binding: stored, Versions: versions}, nil
}
func (s *Service) ListRoleBindingVersions(ctx context.Context, actor Actor, orgID, name string, options PageOptions) (VersionPage, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return VersionPage{}, err
	}
	return listDocumentVersions(ctx, s.database.Pool, DocumentRoleBinding, orgID, name, options)
}
func (s *Service) GetRoleBindingVersion(ctx context.Context, actor Actor, orgID, name string, version int64) (StoredRoleBindingVersion, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return StoredRoleBindingVersion{}, err
	}
	row, err := getDocumentVersion(ctx, s.database.Pool, DocumentRoleBinding, orgID, name, version)
	if err != nil {
		return StoredRoleBindingVersion{}, err
	}
	var result StoredRoleBindingVersion
	result.Origin, result.Metadata = row.origin, row.metadata
	return result, json.Unmarshal(row.document, &result.Binding)
}

func (s *Service) ListResourcePolicies(ctx context.Context, actor Actor, orgID string, options PageOptions) (ResourcePolicyPage, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return ResourcePolicyPage{}, err
	}
	rows, next, err := listStoredDocuments(ctx, s.database.Pool, DocumentResourcePolicy, orgID, options)
	if err != nil {
		return ResourcePolicyPage{}, err
	}
	page := ResourcePolicyPage{ResourcePolicies: make([]StoredResourcePolicy, 0, len(rows)), NextCursor: next}
	for _, row := range rows {
		var item StoredResourcePolicy
		if err := row.scanInto(&item.ID, &item.Policy, &item.Origin, &item.DefaultDefinitionVersion, &item.ActiveVersion, nil, &item.ContentHash, &item.ResolutionHash, &item.CreatedAt, &item.UpdatedAt, &item.DeletedAt); err != nil {
			return ResourcePolicyPage{}, err
		}
		item.Ownership = ResourceOwnership(row.ownership)
		page.ResourcePolicies = append(page.ResourcePolicies, item)
	}
	return page, nil
}
func (s *Service) GetResourcePolicy(ctx context.Context, actor Actor, orgID, name string) (ResourcePolicyDetail, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return ResourcePolicyDetail{}, err
	}
	stored, err := s.store.GetResourcePolicy(ctx, orgID, name)
	if err != nil {
		return ResourcePolicyDetail{}, err
	}
	versions, err := listDocumentVersions(ctx, s.database.Pool, DocumentResourcePolicy, orgID, name, PageOptions{Limit: 200})
	if err != nil {
		return ResourcePolicyDetail{}, err
	}
	compilation, err := s.compileCurrentOrganization(ctx, orgID)
	if err != nil {
		return ResourcePolicyDetail{}, err
	}
	var publications []PublicationDecision
	for _, decision := range compilation.Publications {
		if publicationDecisionReferences(decision, name) {
			publications = append(publications, decision)
		}
	}
	return ResourcePolicyDetail{Policy: stored, Versions: versions, Publications: publications}, nil
}
func (s *Service) ListResourcePolicyVersions(ctx context.Context, actor Actor, orgID, name string, options PageOptions) (VersionPage, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return VersionPage{}, err
	}
	return listDocumentVersions(ctx, s.database.Pool, DocumentResourcePolicy, orgID, name, options)
}
func (s *Service) GetResourcePolicyVersion(ctx context.Context, actor Actor, orgID, name string, version int64) (StoredResourcePolicyVersion, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return StoredResourcePolicyVersion{}, err
	}
	row, err := getDocumentVersion(ctx, s.database.Pool, DocumentResourcePolicy, orgID, name, version)
	if err != nil {
		return StoredResourcePolicyVersion{}, err
	}
	var result StoredResourcePolicyVersion
	result.Origin, result.Ownership, result.Metadata = row.origin, row.ownership, row.metadata
	return result, json.Unmarshal(row.document, &result.Policy)
}

func (s *Service) ClonePolicy(ctx context.Context, actor Actor, orgID, source, name string, expectedRevision *int64) (Plan, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return Plan{}, err
	}
	stored, err := s.store.GetPolicy(ctx, orgID, source)
	if err != nil {
		return Plan{}, err
	}
	document := stored.Policy
	document.Name = name
	return s.Plan(ctx, actor, PlanRequest{OrgID: orgID, ExpectedRevision: expectedRevision, Bundle: Bundle{Policies: []Policy{document}}})
}
func (s *Service) CloneRole(ctx context.Context, actor Actor, orgID, source, name string, expectedRevision *int64) (Plan, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return Plan{}, err
	}
	stored, err := s.store.GetRole(ctx, orgID, source)
	if err != nil {
		return Plan{}, err
	}
	document := stored.Role
	document.Name = name
	return s.Plan(ctx, actor, PlanRequest{OrgID: orgID, ExpectedRevision: expectedRevision, Bundle: Bundle{Roles: []Role{document}}})
}
func (s *Service) DeleteDocument(ctx context.Context, actor Actor, orgID string, ref DocumentRef, expectedRevision int64, idempotencyKey string) (ApplyOutcome, error) {
	plan, err := s.Plan(ctx, actor, PlanRequest{OrgID: orgID, ExpectedRevision: &expectedRevision, Deletes: []DocumentRef{ref}})
	if err != nil {
		return ApplyOutcome{}, err
	}
	return s.Apply(ctx, actor, plan, idempotencyKey)
}
func (s *Service) Reconciliation(ctx context.Context, actor Actor, orgID string) (ProjectionStatus, error) {
	if err := s.authorizeReader(ctx, s.database.Pool, actor, orgID); err != nil {
		return ProjectionStatus{}, err
	}
	return s.store.GetProjectionStatus(ctx, orgID)
}

func (s *Service) authorizeReader(ctx context.Context, q db.Querier, actor Actor, orgID string) error {
	if err := validateActor(actor); err != nil {
		return err
	}
	active, err := activeOrganizationMember(ctx, q, orgID, actor.UserID)
	if err != nil {
		return err
	}
	if !active {
		return fmt.Errorf("%w: actor is not an active organization member", ErrPermissionDenied)
	}
	return s.checkAction(ctx, actor, orgID, ActionIAMRead)
}

func activeOrganizationMember(ctx context.Context, q db.Querier, orgID, userID string) (bool, error) {
	var active bool
	err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization_members WHERE org_id=$1 AND user_id=$2 AND removed_at IS NULL)`, orgID, userID).Scan(&active)
	return active, err
}

func (s *Service) bindingReadScope(ctx context.Context, actor Actor, orgID string) (bool, error) {
	if err := validateActor(actor); err != nil {
		return false, err
	}
	active, err := activeOrganizationMember(ctx, s.database.Pool, orgID, actor.UserID)
	if err != nil {
		return false, err
	}
	if !active {
		return false, fmt.Errorf("%w: actor is not an active organization member", ErrPermissionDenied)
	}
	reader, err := s.actionAllowed(ctx, actor, orgID, ActionIAMRead)
	if err != nil {
		return false, err
	}
	if reader {
		return true, nil
	}
	self, err := s.actionAllowed(ctx, actor, orgID, ActionIAMSelfRead)
	if err != nil {
		return false, err
	}
	if !self {
		return false, fmt.Errorf("%w: %s or %s", ErrPermissionDenied, ActionIAMRead, ActionIAMSelfRead)
	}
	return false, nil
}

func bindingVisibleToUser(ctx context.Context, q db.Querier, stored StoredRoleBinding, userID string) (bool, error) {
	for _, subject := range stored.Binding.Subjects {
		switch subject.Kind {
		case SubjectUser:
			if subject.Name == userID {
				return true, nil
			}
		case SubjectTeam:
			var visible bool
			if err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM teams t
				JOIN team_memberships tm ON tm.org_id=t.org_id AND tm.team_id=t.id
				WHERE t.org_id=$1 AND t.name=$2 AND t.deleted_at IS NULL AND tm.user_id=$3)`, stored.Binding.OrgID, subject.Name, userID).Scan(&visible); err != nil {
				return false, err
			}
			if visible {
				return true, nil
			}
		}
	}
	return false, nil
}

func (s *Service) compileCurrentOrganization(ctx context.Context, orgID string) (Compilation, error) {
	tx, err := s.database.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Compilation{}, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	snapshot, err := s.store.readOrganizationSnapshot(ctx, tx, orgID, nil)
	if err != nil {
		return Compilation{}, err
	}
	resolver, err := NewSQLResourceResolver(tx, DefaultResolverLimits())
	if err != nil {
		return Compilation{}, err
	}
	compilation, err := s.compiler.Compile(ctx, snapshot, resolver)
	if err != nil {
		return Compilation{}, err
	}
	return compilation, tx.Commit(ctx)
}

func publicationDecisionReferences(decision PublicationDecision, name string) bool {
	for _, layer := range []PublicationLayerDecision{decision.Organization, decision.Platform} {
		for _, provenance := range append(append([]PublicationProvenance(nil), layer.Allows...), layer.Denies...) {
			if provenance.ResourcePolicy == name {
				return true
			}
		}
	}
	return false
}

func normalizedPage(options PageOptions) (int, string, error) {
	limit := options.Limit
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > 200 {
		return 0, "", &ValidationError{Field: "limit", Code: "invalid_limit", Message: "page limit must be between 1 and 200"}
	}
	if options.After != "" && !validDocumentName(options.After) {
		return 0, "", &ValidationError{Field: "after", Code: "invalid_cursor", Message: "name cursor is invalid"}
	}
	return limit, options.After, nil
}

type documentReadSpec struct {
	headTable    string
	versionTable string
	idColumn     string
	selectHead   string
	metadata     string
}

func readSpec(kind DocumentKind) (documentReadSpec, error) {
	switch kind {
	case DocumentPolicy:
		return documentReadSpec{
			headTable: "iam_policies", versionTable: "iam_policy_versions", idColumn: "policy_id",
			selectHead: `SELECT h.id,v.document,h.origin,COALESCE(h.default_definition_version,0),h.active_version,true,v.content_hash,v.resolution_hash,'',h.created_at,h.updated_at,h.deleted_at FROM iam_policies h JOIN iam_policy_versions v ON v.org_id=h.org_id AND v.policy_id=h.id AND v.version=h.active_version WHERE h.org_id=$1 AND h.deleted_at IS NULL`,
			metadata:   `v.content_hash,v.resolution_hash,v.source_generations`,
		}, nil
	case DocumentRole:
		return documentReadSpec{
			headTable: "iam_roles", versionTable: "iam_role_versions", idColumn: "role_id",
			selectHead: `SELECT h.id,v.document,h.origin,COALESCE(h.default_definition_version,0),h.active_version,true,v.content_hash,'','',h.created_at,h.updated_at,h.deleted_at FROM iam_roles h JOIN iam_role_versions v ON v.org_id=h.org_id AND v.role_id=h.id AND v.version=h.active_version WHERE h.org_id=$1 AND h.deleted_at IS NULL`,
			metadata:   `v.content_hash,'','{}'::jsonb`,
		}, nil
	case DocumentRoleBinding:
		return documentReadSpec{
			headTable: "iam_role_bindings", versionTable: "iam_role_binding_versions", idColumn: "binding_id",
			selectHead: `SELECT h.id,v.document,h.origin,COALESCE(h.default_definition_version,0),h.active_version,h.active,v.content_hash,'','',h.created_at,h.updated_at,h.deleted_at FROM iam_role_bindings h JOIN iam_role_binding_versions v ON v.org_id=h.org_id AND v.binding_id=h.id AND v.version=h.active_version WHERE h.org_id=$1 AND h.deleted_at IS NULL`,
			metadata:   `v.content_hash,'','{}'::jsonb`,
		}, nil
	case DocumentResourcePolicy:
		return documentReadSpec{
			headTable: "iam_resource_policies", versionTable: "iam_resource_policy_versions", idColumn: "resource_policy_id",
			selectHead: `SELECT h.id,v.document,h.origin,COALESCE(h.default_definition_version,0),h.active_version,true,v.content_hash,v.resolution_hash,h.ownership,h.created_at,h.updated_at,h.deleted_at FROM iam_resource_policies h JOIN iam_resource_policy_versions v ON v.org_id=h.org_id AND v.resource_policy_id=h.id AND v.version=h.active_version WHERE h.org_id=$1 AND h.deleted_at IS NULL`,
			metadata:   `v.content_hash,v.resolution_hash,v.source_generations`,
		}, nil
	default:
		return documentReadSpec{}, validateDocumentRef(DocumentRef{Kind: kind, Name: "invalid"})
	}
}

type storedDocumentRow struct {
	id, document, origin, ownership, contentHash, resolutionHash string
	defaultVersion, activeVersion                                int64
	active                                                       bool
	createdAt, updatedAt                                         time.Time
	deletedAt                                                    *time.Time
}

func scanStoredDocument(row rowScanner) (storedDocumentRow, error) {
	var result storedDocumentRow
	err := row.Scan(&result.id, &result.document, &result.origin, &result.defaultVersion, &result.activeVersion, &result.active,
		&result.contentHash, &result.resolutionHash, &result.ownership, &result.createdAt, &result.updatedAt, &result.deletedAt)
	return result, err
}

func (r storedDocumentRow) scanInto(id *string, document any, origin *Origin, defaultVersion *int64, activeVersion *int64, active *bool, contentHash, resolutionHash *string, createdAt, updatedAt *time.Time, deletedAt **time.Time) error {
	*id, *origin, *defaultVersion, *activeVersion, *contentHash = r.id, Origin(r.origin), r.defaultVersion, r.activeVersion, r.contentHash
	*createdAt, *updatedAt, *deletedAt = r.createdAt, r.updatedAt, r.deletedAt
	if active != nil {
		*active = r.active
	}
	if resolutionHash != nil {
		*resolutionHash = r.resolutionHash
	}
	return json.Unmarshal([]byte(r.document), document)
}

func listStoredDocuments(ctx context.Context, q db.Querier, kind DocumentKind, orgID string, options PageOptions) ([]storedDocumentRow, string, error) {
	spec, err := readSpec(kind)
	if err != nil {
		return nil, "", err
	}
	limit, after, err := normalizedPage(options)
	if err != nil {
		return nil, "", err
	}
	rows, err := q.Query(ctx, spec.selectHead+` AND h.name>$2 ORDER BY h.name LIMIT $3`, orgID, after, limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	return collectDocumentRows(rows, limit)
}

func listStoredRoleBindings(ctx context.Context, q db.Querier, orgID, userID string, reader bool, options PageOptions) ([]storedDocumentRow, string, error) {
	if reader {
		return listStoredDocuments(ctx, q, DocumentRoleBinding, orgID, options)
	}
	spec, _ := readSpec(DocumentRoleBinding)
	limit, after, err := normalizedPage(options)
	if err != nil {
		return nil, "", err
	}
	filter := ` AND h.active AND h.name>$2 AND (
		EXISTS(SELECT 1 FROM iam_role_binding_version_users u WHERE u.org_id=h.org_id AND u.binding_id=h.id AND u.binding_version=h.active_version AND u.user_id=$3)
		OR EXISTS(SELECT 1 FROM iam_role_binding_version_teams v
			JOIN team_memberships tm ON tm.org_id=v.org_id AND tm.team_id=v.team_id AND tm.user_id=$3
			JOIN teams t ON t.org_id=v.org_id AND t.id=v.team_id AND t.deleted_at IS NULL
			WHERE v.org_id=h.org_id AND v.binding_id=h.id AND v.binding_version=h.active_version)
	) ORDER BY h.name LIMIT $4`
	rows, err := q.Query(ctx, spec.selectHead+filter, orgID, after, userID, limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	return collectDocumentRows(rows, limit)
}

func collectDocumentRows(rows pgx.Rows, limit int) ([]storedDocumentRow, string, error) {
	items := make([]storedDocumentRow, 0, limit+1)
	for rows.Next() {
		item, err := scanStoredDocument(rows)
		if err != nil {
			return nil, "", err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(items) > limit {
		items = items[:limit]
		last, err := documentNameFromRow(items[len(items)-1])
		if err != nil {
			return nil, "", err
		}
		next = last
	}
	return items, next, nil
}

func documentNameFromRow(row storedDocumentRow) (string, error) {
	var meta DocumentMeta
	if err := json.Unmarshal([]byte(row.document), &meta); err != nil {
		return "", err
	}
	return meta.Name, nil
}

type documentVersionRow struct {
	document  []byte
	origin    Origin
	ownership ResourceOwnership
	metadata  VersionMetadata
}

func listDocumentVersions(ctx context.Context, q db.Querier, kind DocumentKind, orgID, name string, options PageOptions) (VersionPage, error) {
	spec, err := readSpec(kind)
	if err != nil {
		return VersionPage{}, err
	}
	limit := options.Limit
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > 200 {
		return VersionPage{}, &ValidationError{Field: "limit", Code: "invalid_limit", Message: "page limit must be between 1 and 200"}
	}
	after := options.After
	var headID string
	if err := q.QueryRow(ctx, `SELECT id FROM `+spec.headTable+` WHERE org_id=$1 AND name=$2`, orgID, name).Scan(&headID); errors.Is(err, pgx.ErrNoRows) {
		return VersionPage{}, ErrNotFound
	} else if err != nil {
		return VersionPage{}, err
	}
	afterVersion := int64(1<<63 - 1)
	if after != "" {
		parsed, err := strconv.ParseInt(after, 10, 64)
		if err != nil || parsed <= 0 {
			return VersionPage{}, &ValidationError{Field: "after", Code: "invalid_cursor", Message: "version cursor must be a positive integer"}
		}
		afterVersion = parsed
	}
	query := `SELECT v.version,` + spec.metadata + `,v.actor,v.source,v.raw_format,v.created_at FROM ` + spec.versionTable + ` v
		WHERE v.org_id=$1 AND v.` + spec.idColumn + `=$2 AND v.version<$3 ORDER BY v.version DESC LIMIT $4`
	rows, err := q.Query(ctx, query, orgID, headID, afterVersion, limit+1)
	if err != nil {
		return VersionPage{}, err
	}
	defer rows.Close()
	versions := make([]VersionMetadata, 0, limit+1)
	for rows.Next() {
		metadata, err := scanVersionMetadata(rows)
		if err != nil {
			return VersionPage{}, err
		}
		versions = append(versions, metadata)
	}
	if err := rows.Err(); err != nil {
		return VersionPage{}, err
	}
	page := VersionPage{Versions: versions}
	if len(versions) > limit {
		page.Versions = versions[:limit]
		page.NextCursor = strconv.FormatInt(page.Versions[len(page.Versions)-1].Version, 10)
	}
	return page, nil
}

func getDocumentVersion(ctx context.Context, q db.Querier, kind DocumentKind, orgID, name string, version int64) (documentVersionRow, error) {
	if version <= 0 {
		return documentVersionRow{}, &ValidationError{Field: "version", Code: "invalid_version", Message: "version must be positive"}
	}
	spec, err := readSpec(kind)
	if err != nil {
		return documentVersionRow{}, err
	}
	var result documentVersionRow
	var headID, origin, ownership string
	if err := q.QueryRow(ctx, `SELECT id,origin FROM `+spec.headTable+` WHERE org_id=$1 AND name=$2`, orgID, name).Scan(&headID, &origin); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return documentVersionRow{}, ErrNotFound
		}
		return documentVersionRow{}, err
	}
	result.origin = Origin(origin)
	if kind == DocumentResourcePolicy {
		if err := q.QueryRow(ctx, `SELECT ownership FROM iam_resource_policies WHERE org_id=$1 AND id=$2`, orgID, headID).Scan(&ownership); err != nil {
			return documentVersionRow{}, err
		}
		result.ownership = ResourceOwnership(ownership)
	}
	query := `SELECT v.document,v.version,` + spec.metadata + `,v.actor,v.source,v.raw_format,v.created_at FROM ` + spec.versionTable + ` v
		WHERE v.org_id=$1 AND v.` + spec.idColumn + `=$2 AND v.version=$3`
	rows, err := q.Query(ctx, query, orgID, headID, version)
	if err != nil {
		return documentVersionRow{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return documentVersionRow{}, err
		}
		return documentVersionRow{}, ErrNotFound
	}
	var document []byte
	generations := &versionSourceGenerations{metadata: &result.metadata}
	if err := rows.Scan(&document, &result.metadata.Version, &result.metadata.ContentHash, &result.metadata.ResolutionHash, generations, &result.metadata.Actor, &result.metadata.Source, &result.metadata.RawFormat, &result.metadata.CreatedAt); err != nil {
		return documentVersionRow{}, err
	}
	result.document = document
	return result, nil
}

type versionSourceGenerations struct {
	raw      []byte
	metadata *VersionMetadata
}

func (s *versionSourceGenerations) Scan(value any) error {
	if value == nil {
		s.metadata.SourceGenerations = nil
		return nil
	}
	switch typed := value.(type) {
	case []byte:
		s.raw = append([]byte(nil), typed...)
	case string:
		s.raw = []byte(typed)
	default:
		return fmt.Errorf("iam source generations have type %T", value)
	}
	return json.Unmarshal(s.raw, &s.metadata.SourceGenerations)
}

func scanVersionMetadata(row rowScanner) (VersionMetadata, error) {
	var metadata VersionMetadata
	generations := &versionSourceGenerations{metadata: &metadata}
	err := row.Scan(&metadata.Version, &metadata.ContentHash, &metadata.ResolutionHash, generations, &metadata.Actor, &metadata.Source, &metadata.RawFormat, &metadata.CreatedAt)
	return metadata, err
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
	return s.buildPlanMode(ctx, tx, actor, request, ownership, platform, true)
}

func (s *Service) buildPlanMode(ctx context.Context, tx pgx.Tx, actor Actor, request PlanRequest, ownership ResourceOwnership, platform, authorize bool) (Plan, error) {
	return s.buildPlanModeWithExclusion(ctx, tx, actor, request, ownership, platform, authorize, "")
}

func (s *Service) buildPlanModeWithExclusion(ctx context.Context, tx pgx.Tx, actor Actor, request PlanRequest, ownership ResourceOwnership, platform, authorize bool, excludeApprovalPlanHash string) (Plan, error) {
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
	if authorize {
		if err := s.authorizePlan(ctx, tx, actor, canonical, beforeSnapshot, platform); err != nil {
			return Plan{}, err
		}
	}
	resolver, err := NewSQLResourceResolver(tx, DefaultResolverLimits())
	if err != nil {
		return Plan{}, err
	}
	resolver = resolver.ExcludeApprovalPlanHash(excludeApprovalPlanHash)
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
			if stored.Policy.Name == policy.Name && stored.DeletedAt == nil {
				if stored.Ownership != OwnershipOrganization {
					return fmt.Errorf("%w: platform ResourcePolicy requires dedicated curator", ErrPermissionDenied)
				}
				// Replacing a ResourcePolicy also removes every active statement
				// from its previous immutable head. Require authority over both
				// sides of that transition, including explicit-deny removal.
				for _, statement := range stored.Policy.Statements {
					action, err := resourcePolicyApplyAction(statement)
					if err != nil {
						return err
					}
					required[action] = struct{}{}
				}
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
		if err := lockGlobalMaintenanceShared(ctx, tx); err != nil {
			return err
		}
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
			outcome.ApprovalID = committed.ApprovalID
			return nil
		}
		if current != reviewed.ExpectedPolicySetRevision {
			return fmt.Errorf("%w: expected %d, current %d", ErrStalePlan, reviewed.ExpectedPolicySetRevision, current)
		}
		expectedRevision := reviewed.ExpectedPolicySetRevision
		expected, err := s.buildPlanModeWithExclusion(ctx, tx, actor, PlanRequest{
			OrgID: reviewed.OrgID, ExpectedRevision: &expectedRevision,
			Bundle: reviewed.Bundle, Deletes: reviewed.Deletes,
		}, ownership, platform, true, reviewed.PlanHash)
		if err != nil {
			return err
		}
		if err := compareReviewedPlan(reviewed, expected); err != nil {
			return err
		}
		if !expected.Guardrail.Allowed {
			return ErrLastEffectiveAdmin
		}
		approvalID := ""
		if expected.ApprovalRequired && s.approvalGate != nil {
			decision, err := s.approvalGate.GateIAMApply(ctx, tx, ApplyApprovalInput{
				OrgID: reviewed.OrgID, Actor: actor, Plan: expected, IdempotencyKey: idempotencyKey,
			})
			if err != nil {
				return err
			}
			if !decision.Approved {
				outcome = ApplyOutcome{
					Revision: current, PlanHash: expected.PlanHash,
					ProjectionState: ProjectionApprovalPending, ApprovalID: decision.ApprovalID,
				}
				return nil
			}
			approvalID = decision.ApprovalID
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
		deletes := append([]DocumentRef(nil), expected.Deletes...)
		sort.Slice(deletes, func(i, j int) bool {
			rank := func(kind DocumentKind) int {
				switch kind {
				case DocumentRoleBinding:
					return 0
				case DocumentRole:
					return 1
				case DocumentPolicy:
					return 2
				default:
					return 3
				}
			}
			if rank(deletes[i].Kind) != rank(deletes[j].Kind) {
				return rank(deletes[i].Kind) < rank(deletes[j].Kind)
			}
			return deletes[i].Name < deletes[j].Name
		})
		for _, ref := range deletes {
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
		if err := s.revalidateAppliedPlan(ctx, tx, expected, resolver); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE iam_projection_status SET desired_policy_revision=$2,
			desired_document_hash=$3,desired_selector_hash=$4,desired_publication_hash=$5,
			state='pending',last_error='',updated_at=now() WHERE org_id=$1`, reviewed.OrgID,
			result.Revision, expected.DocumentHash, expected.SelectorHash, expected.PublicationHash); err != nil {
			return err
		}
		outcome = applyOutcomeForPlan(expected, result.Revision)
		outcome.ApprovalID = approvalID
		return s.recordAppliedEvents(ctx, tx, actor, expected, outcome, idempotencyKey)
	})
	return outcome, err
}

func (s *Service) revalidateAppliedPlan(ctx context.Context, tx pgx.Tx, expected Plan, resolver *SQLResourceResolver) error {
	resolver = resolver.ExcludeApprovalPlanHash(expected.PlanHash)
	snapshot, err := s.store.readOrganizationSnapshot(ctx, tx, expected.OrgID, nil)
	if err != nil {
		return err
	}
	actual, err := s.compiler.Compile(ctx, snapshot, resolver)
	if err != nil {
		return fmt.Errorf("iam revalidate applied plan: %w", err)
	}
	sourceGenerationHash, err := hashSourceGenerations(actual.SourceGenerations)
	if err != nil {
		return err
	}
	switch {
	case sourceGenerationHash != expected.SourceGenerationHash && sameSourceGenerationKeys(expected.SourceGenerations, actual.SourceGenerations):
		return ErrSourceGenerationChanged
	case actual.SelectorHash != expected.SelectorHash || actual.ResourceHash != expected.ResourceHash:
		return ErrResourceSelectionChanged
	case sourceGenerationHash != expected.SourceGenerationHash:
		return ErrResourceSelectionChanged
	case actual.PublicationHash != expected.PublicationHash:
		return ErrPublicationChanged
	case actual.DocumentHash != expected.DocumentHash:
		return ErrStalePlan
	}
	users, memberships, err := activeMembershipState(ctx, tx, expected.OrgID)
	if err != nil {
		return err
	}
	administrators, err := effectiveAdministrators(actual, users, memberships)
	if err != nil {
		return err
	}
	if len(administrators) == 0 {
		return ErrLastEffectiveAdmin
	}
	return nil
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
	case reviewed.SourceGenerationHash != expected.SourceGenerationHash && sameSourceGenerationKeys(reviewed.SourceGenerations, expected.SourceGenerations):
		return ErrSourceGenerationChanged
	case reviewed.SelectorHash != expected.SelectorHash || reviewed.ResourceHash != expected.ResourceHash:
		return ErrResourceSelectionChanged
	case reviewed.SourceGenerationHash != expected.SourceGenerationHash:
		return ErrResourceSelectionChanged
	case reviewed.PublicationHash != expected.PublicationHash:
		return ErrPublicationChanged
	case reviewed.PlanHash != expected.PlanHash:
		return ErrStalePlan
	default:
		return nil
	}
}

func sameSourceGenerationKeys(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key := range left {
		if _, exists := right[key]; !exists {
			return false
		}
	}
	return true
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

func (s *Service) actionAllowed(ctx context.Context, actor Actor, orgID string, action authz.Action) (bool, error) {
	token, err := organizationToken(orgID)
	if err != nil {
		return false, err
	}
	allowed, err := s.actions.Check(ctx, authz.CheckRequest{
		OrgID: authz.OrgID(orgID), Subject: authz.Subject{OrgID: authz.OrgID(orgID), UserID: actor.UserID},
		Action: action, Resource: authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "organization", ID: token},
	})
	if err != nil {
		return false, fmt.Errorf("iam authorize %s: %w", action, err)
	}
	return allowed, nil
}

func (s *Service) checkAction(ctx context.Context, actor Actor, orgID string, action authz.Action) error {
	allowed, err := s.actionAllowed(ctx, actor, orgID, action)
	if err != nil {
		return err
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
	ApprovalID           string              `json:"approvalId,omitempty"`
}

func externalSourceGenerations(input map[string]string) map[string]string {
	if len(input) == 0 {
		return nil
	}
	output := make(map[string]string, len(input))
	for key, value := range input {
		output[strings.ReplaceAll(key, "\x00", "/")] = value
	}
	return output
}

func (s *Service) recordAppliedEvents(ctx context.Context, tx pgx.Tx, actor Actor, plan Plan, outcome ApplyOutcome, idempotencyKey string) error {
	payload := applyEventPayload{
		OrgID: plan.OrgID, Actor: actor.UserID, Source: actor.Source, PlanHash: plan.PlanHash,
		IdempotencyKey:   idempotencyKey,
		ExpectedRevision: plan.ExpectedPolicySetRevision, Revision: outcome.Revision,
		DocumentHash: plan.DocumentHash, SelectorHash: plan.SelectorHash,
		SourceGenerationHash: plan.SourceGenerationHash, PublicationHash: plan.PublicationHash,
		DocumentChanges: plan.DocumentChanges, DependencyImpact: plan.DependencyImpact,
		PublicationChanges: plan.PublicationChanges, SourceGenerations: externalSourceGenerations(plan.SourceGenerations),
		ApprovalID: outcome.ApprovalID,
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

// ApplicationEventTypes returns the stable transactional outbox contract for runtime composition.
func ApplicationEventTypes() []string {
	return []string{
		"iam.policy.applied", "iam.policy.deleted",
		"iam.role.applied", "iam.role.deleted",
		"iam.role_binding.applied", "iam.role_binding.deleted",
		"iam.resource_policy.applied", "iam.resource_policy.deleted",
		"iam.projection.requested",
	}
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
