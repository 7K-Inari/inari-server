// Package iam contains organization-owned resource-oriented IAM documents and
// their PostgreSQL desired-state storage. It is not a runtime authorization
// engine; OpenFGA remains the only decision engine.
package iam

import (
	"context"
	"encoding/json"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
)

// Effect is the decision contributed by a statement.
type Effect string

const (
	EffectAllow Effect = "Allow"
	EffectDeny  Effect = "Deny"
)

// DocumentMeta is the organization-owned identity common to every document.
type DocumentMeta struct {
	OrgID       string `json:"orgId" yaml:"orgId"`
	Name        string `json:"name" yaml:"name"`
	DisplayName string `json:"displayName,omitempty" yaml:"displayName,omitempty"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

// Policy is a reusable identity-oriented statement document.
type Policy struct {
	DocumentMeta
	Statements []Statement `json:"statements" yaml:"statements"`
}

// Statement selects one logical resource kind and compatible identity actions.
type Statement struct {
	Sid              string            `json:"sid" yaml:"sid"`
	Effect           Effect            `json:"effect" yaml:"effect"`
	Actions          []string          `json:"actions" yaml:"actions"`
	Resources        []string          `json:"resources,omitempty" yaml:"resources,omitempty"`
	ResourceSelector *ResourceSelector `json:"resourceSelector,omitempty" yaml:"resourceSelector,omitempty"`
}

// CapabilitySelector identifies a discovered capability without defining an
// OpenFGA type or action.
type CapabilitySelector struct {
	APIGroup string `json:"apiGroup" yaml:"apiGroup"`
	Kind     string `json:"kind" yaml:"kind"`
	Version  string `json:"version,omitempty" yaml:"version,omitempty"`
}

// ResourceSelector is a typed, registry-allowlisted live-inventory selection.
type ResourceSelector struct {
	ResourceType  string              `json:"resourceType" yaml:"resourceType"`
	Source        string              `json:"source,omitempty" yaml:"source,omitempty"`
	SourceID      string              `json:"sourceId,omitempty" yaml:"sourceId,omitempty"`
	CapabilityRef *CapabilitySelector `json:"capabilityRef,omitempty" yaml:"capabilityRef,omitempty"`
	ClusterID     string              `json:"clusterId,omitempty" yaml:"clusterId,omitempty"`
	Category      string              `json:"category,omitempty" yaml:"category,omitempty"`
	TrustTier     string              `json:"trustTier,omitempty" yaml:"trustTier,omitempty"`
}

// Role composes same-organization identity Policies. Roles cannot nest.
type Role struct {
	DocumentMeta
	PolicyRefs []string `json:"policyRefs" yaml:"policyRefs"`
}

// SubjectKind identifies an allowed RoleBinding principal kind.
type SubjectKind string

const (
	SubjectTeam SubjectKind = "Team"
	SubjectUser SubjectKind = "User"
)

// Subject references a same-organization team name or direct user ID.
type Subject struct {
	Kind SubjectKind `json:"kind" yaml:"kind"`
	Name string      `json:"name" yaml:"name"`
}

// RoleBinding assigns one Role to same-organization teams or direct users.
type RoleBinding struct {
	DocumentMeta
	RoleRef  string    `json:"roleRef" yaml:"roleRef"`
	Subjects []Subject `json:"subjects" yaml:"subjects"`
}

// ResourcePolicy controls resource-side publication. Ownership is deliberately
// absent: the server selects it through a separate Store operation.
type ResourcePolicy struct {
	DocumentMeta
	Statements []ResourcePolicyStatement `json:"statements" yaml:"statements"`
}

// ResourcePolicyStatement is one compiler-only publication statement.
type ResourcePolicyStatement struct {
	Sid              string            `json:"sid" yaml:"sid"`
	Effect           Effect            `json:"effect" yaml:"effect"`
	Action           string            `json:"action" yaml:"action"`
	Resources        []string          `json:"resources,omitempty" yaml:"resources,omitempty"`
	ResourceSelector *ResourceSelector `json:"resourceSelector,omitempty" yaml:"resourceSelector,omitempty"`
	ClusterIDs       []string          `json:"clusterIds,omitempty" yaml:"clusterIds,omitempty"`
}

// Origin distinguishes independent seeded defaults from custom documents.
type Origin string

const (
	OriginDefault Origin = "default"
	OriginCustom  Origin = "custom"
)

// ResourceOwnership is assigned by the server, never decoded from a document.
type ResourceOwnership string

const (
	OwnershipOrganization ResourceOwnership = "organization"
	OwnershipPlatform     ResourceOwnership = "platform"
)

// VersionMetadata describes immutable stored content.
type VersionMetadata struct {
	Version           int64             `json:"version"`
	ContentHash       string            `json:"contentHash"`
	ResolutionHash    string            `json:"resolutionHash,omitempty"`
	SourceGenerations map[string]string `json:"sourceGenerations,omitempty"`
	Actor             string            `json:"actor,omitempty"`
	Source            string            `json:"source,omitempty"`
	RawDocument       string            `json:"-"`
	RawFormat         string            `json:"rawFormat,omitempty"`
	CreatedAt         time.Time         `json:"createdAt"`
}

// StoredPolicy is an active Policy head and its active immutable version.
type StoredPolicy struct {
	ID                       string     `json:"id"`
	Policy                   Policy     `json:"policy"`
	Origin                   Origin     `json:"origin"`
	DefaultDefinitionVersion int64      `json:"defaultDefinitionVersion,omitempty"`
	ActiveVersion            int64      `json:"activeVersion"`
	ContentHash              string     `json:"contentHash"`
	ResolutionHash           string     `json:"resolutionHash,omitempty"`
	CreatedAt                time.Time  `json:"createdAt"`
	UpdatedAt                time.Time  `json:"updatedAt"`
	DeletedAt                *time.Time `json:"deletedAt,omitempty"`
}

// StoredRole is an active Role head and its active immutable version.
type StoredRole struct {
	ID                       string     `json:"id"`
	Role                     Role       `json:"role"`
	Origin                   Origin     `json:"origin"`
	DefaultDefinitionVersion int64      `json:"defaultDefinitionVersion,omitempty"`
	ActiveVersion            int64      `json:"activeVersion"`
	ContentHash              string     `json:"contentHash"`
	CreatedAt                time.Time  `json:"createdAt"`
	UpdatedAt                time.Time  `json:"updatedAt"`
	DeletedAt                *time.Time `json:"deletedAt,omitempty"`
}

// StoredRoleBinding is an active binding version plus mutable lifecycle state.
type StoredRoleBinding struct {
	ID                       string      `json:"id"`
	Binding                  RoleBinding `json:"binding"`
	Origin                   Origin      `json:"origin"`
	DefaultDefinitionVersion int64       `json:"defaultDefinitionVersion,omitempty"`
	ActiveVersion            int64       `json:"activeVersion"`
	Active                   bool        `json:"active"`
	ContentHash              string      `json:"contentHash"`
	CreatedAt                time.Time   `json:"createdAt"`
	UpdatedAt                time.Time   `json:"updatedAt"`
	DeletedAt                *time.Time  `json:"deletedAt,omitempty"`
}

// StoredResourcePolicy is an active publication document and ownership head.
type StoredResourcePolicy struct {
	ID                       string            `json:"id"`
	Policy                   ResourcePolicy    `json:"policy"`
	Ownership                ResourceOwnership `json:"ownership"`
	Origin                   Origin            `json:"origin"`
	DefaultDefinitionVersion int64             `json:"defaultDefinitionVersion,omitempty"`
	ActiveVersion            int64             `json:"activeVersion"`
	ContentHash              string            `json:"contentHash"`
	ResolutionHash           string            `json:"resolutionHash,omitempty"`
	CreatedAt                time.Time         `json:"createdAt"`
	UpdatedAt                time.Time         `json:"updatedAt"`
	DeletedAt                *time.Time        `json:"deletedAt,omitempty"`
}

// Bundle is one atomic organization-scoped desired-state change.
type Bundle struct {
	Policies         []Policy         `json:"policies,omitempty"`
	Roles            []Role           `json:"roles,omitempty"`
	RoleBindings     []RoleBinding    `json:"roleBindings,omitempty"`
	ResourcePolicies []ResourcePolicy `json:"resourcePolicies,omitempty"`
}

// OrganizationSnapshot is a consistent current-state compiler input.
type OrganizationSnapshot struct {
	OrgID            string                 `json:"orgId"`
	Revision         int64                  `json:"revision"`
	Policies         []StoredPolicy         `json:"policies"`
	Roles            []StoredRole           `json:"roles"`
	RoleBindings     []StoredRoleBinding    `json:"roleBindings"`
	ResourcePolicies []StoredResourcePolicy `json:"resourcePolicies"`
}

// ApplyOptions controls one atomic organization-scoped apply.
type ApplyOptions struct {
	ExpectedRevision int64
	Actor            string
	Source           string
	Resolver         ResourceResolver
}

// ApplyResult reports the new organization policy-set revision.
type ApplyResult struct {
	Revision int64 `json:"revision"`
}

// PolicySet is the per-organization optimistic-concurrency root.
type PolicySet struct {
	OrgID     string    `json:"orgId"`
	Revision  int64     `json:"revision"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// ProjectionState describes reconciliation health.
type ProjectionState string

const (
	ProjectionPending     ProjectionState = "pending"
	ProjectionReconciling ProjectionState = "reconciling"
	ProjectionConverged   ProjectionState = "converged"
	ProjectionFailed      ProjectionState = "failed"
)

// ProjectionLease is a token-fenced organization projection lock.
type ProjectionLease struct {
	OrgID     string    `json:"orgId"`
	Owner     string    `json:"owner"`
	Token     string    `json:"-"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// ProjectionStatus stores desired/applied revisions and lock fencing metadata.
type ProjectionStatus struct {
	OrgID                  string          `json:"orgId"`
	DesiredPolicyRevision  int64           `json:"desiredPolicyRevision"`
	AppliedPolicyRevision  int64           `json:"appliedPolicyRevision"`
	DesiredDocumentHash    string          `json:"desiredDocumentHash,omitempty"`
	AppliedDocumentHash    string          `json:"appliedDocumentHash,omitempty"`
	DesiredSelectorHash    string          `json:"desiredSelectorHash,omitempty"`
	AppliedSelectorHash    string          `json:"appliedSelectorHash,omitempty"`
	DesiredPublicationHash string          `json:"desiredPublicationHash,omitempty"`
	AppliedPublicationHash string          `json:"appliedPublicationHash,omitempty"`
	State                  ProjectionState `json:"state"`
	RetryCount             int64           `json:"retryCount"`
	LastAttemptAt          *time.Time      `json:"lastAttemptAt,omitempty"`
	LastSuccessAt          *time.Time      `json:"lastSuccessAt,omitempty"`
	LastError              string          `json:"lastError,omitempty"`
	LockOwner              string          `json:"-"`
	LockToken              string          `json:"-"`
	LockAcquiredAt         *time.Time      `json:"-"`
	LockExpiresAt          *time.Time      `json:"-"`
	CreatedAt              time.Time       `json:"createdAt"`
	UpdatedAt              time.Time       `json:"updatedAt"`
}

// ClusterAccessProfile selects reviewed native Kubernetes rules.
type ClusterAccessProfile string

const (
	ClusterAccessAdmin    ClusterAccessProfile = "admin"
	ClusterAccessOperator ClusterAccessProfile = "operator"
	ClusterAccessEditor   ClusterAccessProfile = "editor"
	ClusterAccessViewer   ClusterAccessProfile = "viewer"
)

// ClusterAccessGrantState is independent of control-plane IAM documents.
type ClusterAccessGrantState string

const (
	GrantProposed    ClusterAccessGrantState = "proposed"
	GrantConfirmed   ClusterAccessGrantState = "confirmed"
	GrantDeactivated ClusterAccessGrantState = "deactivated"
)

// ClusterAccessGrant is a separate exact org/cluster/team native access grant.
type ClusterAccessGrant struct {
	ID            string                  `json:"id"`
	OrgID         string                  `json:"orgId"`
	ClusterID     string                  `json:"clusterId"`
	TeamID        string                  `json:"teamId"`
	Profile       ClusterAccessProfile    `json:"profile"`
	State         ClusterAccessGrantState `json:"state"`
	Revision      int64                   `json:"revision"`
	ProposedBy    string                  `json:"proposedBy,omitempty"`
	ConfirmedBy   string                  `json:"confirmedBy,omitempty"`
	CreatedAt     time.Time               `json:"createdAt"`
	UpdatedAt     time.Time               `json:"updatedAt"`
	ConfirmedAt   *time.Time              `json:"confirmedAt,omitempty"`
	DeactivatedAt *time.Time              `json:"deactivatedAt,omitempty"`
}

// DefaultLibrary is a deterministic template, never a shared runtime record.
type DefaultLibrary struct {
	Policies              []Policy               `json:"policies"`
	Roles                 []Role                 `json:"roles"`
	RoleBindings          []RoleBinding          `json:"roleBindings"`
	ResourcePolicies      []ResourcePolicy       `json:"resourcePolicies"`
	ClusterGrantProposals []ClusterGrantProposal `json:"clusterGrantProposals"`
}

// ClusterGrantProposal is a reusable registration-time definition.
type ClusterGrantProposal struct {
	Team    string               `json:"team"`
	Profile ClusterAccessProfile `json:"profile"`
}

// ResolvedResource is a resolver-attested canonical resource descriptor.
type ResolvedResource struct {
	IRN              string `json:"irn"`
	ResourceType     string `json:"resourceType"`
	ResourceID       string `json:"resourceId"`
	Organization     string `json:"organization"`
	SourceGeneration string `json:"sourceGeneration,omitempty"`
}

// Resolution attests exact/whole-type/selector resolution without exposing raw
// OpenFGA relationships.
type Resolution struct {
	Resources         []ResolvedResource `json:"resources,omitempty"`
	SelectionHash     string             `json:"selectionHash"`
	SourceGenerations map[string]string  `json:"sourceGenerations,omitempty"`
}

// ResourceResolver validates and resolves live resources. W2 supplies this
// fail-closed seam and fakes; W3 owns the concrete domain adapters.
type ResourceResolver interface {
	ResolveIdentityStatement(ctx context.Context, orgID string, statement Statement) (Resolution, error)
	ResolvePublicationStatement(ctx context.Context, orgID string, statement ResourcePolicyStatement) (Resolution, error)
}

// canonicalResourceRef is kept private so callers cannot bypass IRN validation.
func canonicalResourceRef(orgID, kind, id string) (authz.ResourceRef, error) {
	irn, err := NewIRN(orgID, kind, id)
	if err != nil {
		return authz.ResourceRef{}, err
	}
	return irn.ResourceRef(orgID)
}

// canonicalJSON is shared by Store hashing code.
func canonicalJSON(v any) ([]byte, error) { return json.Marshal(v) }
