package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
)

var (
	// ErrResourceNotFound hides missing, inactive, and other-org exact resources.
	ErrResourceNotFound = errors.New("iam exact resource not found")
	// ErrResourceResolutionLimit identifies bounded resolver fan-out failures.
	ErrResourceResolutionLimit = errors.New("iam resource resolution limit exceeded")
)

// ResourceAttestation is the read-only domain evidence used by the pure compiler.
type ResourceAttestation struct {
	Resource      ResolvedResource    `json:"resource"`
	StoredID      string              `json:"storedId"`
	Ownership     ResourceOwnership   `json:"ownership"`
	Source        string              `json:"source,omitempty"`
	SourceID      string              `json:"sourceId,omitempty"`
	ClusterID     string              `json:"clusterId,omitempty"`
	Parent        *authz.ResourceRef  `json:"parent,omitempty"`
	CapabilityRef *CapabilitySelector `json:"capabilityRef,omitempty"`
	Category      string              `json:"category,omitempty"`
	TrustTier     string              `json:"trustTier,omitempty"`
}

// SubjectSnapshot contains active canonical principals for one organization.
type SubjectSnapshot struct {
	Users map[string]struct{} `json:"users"`
	Teams map[string]string   `json:"teams"`
}

// StatementResolution combines W2's public resolution with domain attestations.
type StatementResolution struct {
	Selection    statementSelection
	Attestations []ResourceAttestation
	Clusters     []ResourceAttestation
	Resolution   Resolution
}

// ResolverLimits bounds inventory reads and expansion work.
type ResolverLimits struct {
	MaxMatches    int
	MaxCandidates int
	MaxWork       int
}

const (
	maxResolverMatches    = 16384
	maxResolverCandidates = 32768
	maxResolverWork       = 131072
)

// DefaultResolverLimits returns conservative hard caps for one statement.
func DefaultResolverLimits() ResolverLimits {
	return ResolverLimits{MaxMatches: 4096, MaxCandidates: 8192, MaxWork: 16384}
}

// SQLResourceResolver resolves resources through read-only domain queries.
type SQLResourceResolver struct {
	querier                 db.Querier
	limits                  ResolverLimits
	excludeApprovalPlanHash string
}

// NewSQLResourceResolver constructs a bounded resolver.
func NewSQLResourceResolver(querier db.Querier, limits ResolverLimits) (*SQLResourceResolver, error) {
	if querier == nil {
		return nil, errors.New("iam resource querier is required")
	}
	if limits.MaxMatches <= 0 || limits.MaxMatches > maxResolverMatches ||
		limits.MaxCandidates <= 0 || limits.MaxCandidates > maxResolverCandidates ||
		limits.MaxWork <= 0 || limits.MaxWork > maxResolverWork {
		return nil, fmt.Errorf("iam resource resolver limits must be positive and within platform caps: %+v", limits)
	}
	return &SQLResourceResolver{querier: querier, limits: limits}, nil
}

// ExcludeApprovalPlanHash ignores only the approval request carrying this
// exact reviewed plan. Pending retries and approved resume must not invalidate
// themselves; unrelated approvals and all other resource drift remain visible.
func (r *SQLResourceResolver) ExcludeApprovalPlanHash(hash string) *SQLResourceResolver {
	clone := *r
	clone.excludeApprovalPlanHash = hash
	return &clone
}

// ResolveIdentityStatement implements the W2 ResourceResolver contract.
func (r *SQLResourceResolver) ResolveIdentityStatement(ctx context.Context, orgID string, statement Statement) (Resolution, error) {
	resolved, err := r.ResolveIdentitySelection(ctx, orgID, statement)
	return resolved.Resolution, err
}

// ResolvePublicationStatement implements the W2 ResourceResolver contract.
func (r *SQLResourceResolver) ResolvePublicationStatement(ctx context.Context, orgID string, statement ResourcePolicyStatement) (Resolution, error) {
	resolved, err := r.ResolvePublicationSelection(ctx, orgID, statement)
	return resolved.Resolution, err
}

// ResolveIdentitySelection resolves one identity statement with full attestations.
func (r *SQLResourceResolver) ResolveIdentitySelection(ctx context.Context, orgID string, statement Statement) (StatementResolution, error) {
	if err := ValidatePolicy(Policy{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "resolver"}, Statements: []Statement{statement}}); err != nil {
		return StatementResolution{}, err
	}
	selection, err := classifyStatementSelection(orgID, statement.Resources, statement.ResourceSelector)
	if err != nil {
		return StatementResolution{}, err
	}
	if selection.Mode == selectionWholeType {
		return finishStatementResolution(orgID, selection, nil)
	}
	if selection.ResourceType == "organization" {
		return r.resolveOrganizationSelection(ctx, orgID, selection)
	}
	if _, ok := structuralQueryForKind(selection.ResourceType); ok {
		return r.resolveStructuralOrganizationSelection(ctx, orgID, selection)
	}
	if selection.ResourceType == "cluster" || selection.ResourceType == "resource_instance" || selection.ResourceType == "resource_target" || selection.ResourceType == "addon" {
		return r.resolveInventorySelection(ctx, orgID, selection)
	}
	return r.resolveCatalogSelection(ctx, orgID, selection)
}

// ResolvePublicationSelection resolves one publication statement with full attestations.
func (r *SQLResourceResolver) ResolvePublicationSelection(ctx context.Context, orgID string, statement ResourcePolicyStatement) (StatementResolution, error) {
	if err := ValidateResourcePolicy(ResourcePolicy{DocumentMeta: DocumentMeta{OrgID: orgID, Name: "resolver"}, Statements: []ResourcePolicyStatement{statement}}); err != nil {
		return StatementResolution{}, err
	}
	selection, err := classifyStatementSelection(orgID, statement.Resources, statement.ResourceSelector)
	if err != nil {
		return StatementResolution{}, err
	}
	if selection.ResourceType != "catalog_item" && selection.ResourceType != "template" {
		return StatementResolution{}, fmt.Errorf("%w: publication kind %s is unsupported", ErrResourceResolution, selection.ResourceType)
	}
	clusters, err := r.resolvePublicationClusters(ctx, orgID, statement.ClusterIDs)
	if err != nil {
		return StatementResolution{}, err
	}
	resolved, err := r.resolveCatalogSelection(ctx, orgID, selection)
	if err != nil {
		return StatementResolution{}, err
	}
	resolved.Clusters = clusters
	return resolved, nil
}

func (r *SQLResourceResolver) resolveOrganizationSelection(ctx context.Context, orgID string, selection statementSelection) (StatementResolution, error) {
	if selection.Mode != selectionExact || len(selection.Resources) != 1 {
		return StatementResolution{}, fmt.Errorf("%w: organization selection must identify its exact organization", ErrResourceResolution)
	}
	var status string
	if err := r.querier.QueryRow(ctx, `SELECT status FROM organizations WHERE id=$1`, orgID).Scan(&status); err != nil || status != "active" {
		return StatementResolution{}, fmt.Errorf("%w: active organization", ErrResourceNotFound)
	}
	irn := selection.Resources[0]
	organization, _ := organizationToken(orgID)
	attestation := ResourceAttestation{
		Resource: ResolvedResource{IRN: irn.String(), ResourceType: "organization", ResourceID: organization, Organization: organization},
		StoredID: organization, Ownership: OwnershipOrganization,
	}
	return finishStatementResolution(orgID, selection, []ResourceAttestation{attestation})
}

func finishStatementResolution(orgID string, selection statementSelection, attestations []ResourceAttestation) (StatementResolution, error) {
	sort.Slice(attestations, func(i, j int) bool { return attestations[i].Resource.IRN < attestations[j].Resource.IRN })
	resolution, err := resolutionForSelection(orgID, selection, attestations)
	if err != nil {
		return StatementResolution{}, err
	}
	return StatementResolution{Selection: selection, Attestations: attestations, Resolution: resolution}, nil
}

func (r *SQLResourceResolver) resolveStructuralOrganizationSelection(ctx context.Context, orgID string, selection statementSelection) (StatementResolution, error) {
	if _, ok := structuralQueryForKind(selection.ResourceType); !ok {
		return StatementResolution{}, fmt.Errorf("%w: exact or typed resolution for %s is not supported", ErrResourceResolution, selection.ResourceType)
	}
	if selection.Mode == selectionExact {
		attestations := make([]ResourceAttestation, 0, len(selection.Resources))
		for _, irn := range selection.Resources {
			if irn.WholeType {
				continue
			}
			matches, err := r.queryStructuralOrganizationResources(ctx, orgID, selection.ResourceType, irn.ResourceID, 2)
			if err != nil {
				return StatementResolution{}, err
			}
			if len(matches) == 0 {
				return StatementResolution{}, fmt.Errorf("%w: %s", ErrResourceNotFound, irn.String())
			}
			if len(matches) != 1 {
				return StatementResolution{}, fmt.Errorf("%w: canonical resource ID collision for %s", ErrResourceResolution, irn.ResourceID)
			}
			attestations = append(attestations, matches...)
		}
		return finishStatementResolution(orgID, selection, attestations)
	}
	matches, err := r.queryStructuralOrganizationResources(ctx, orgID, selection.ResourceType, "", r.limits.MaxCandidates+1)
	if err != nil {
		return StatementResolution{}, err
	}
	if len(matches) > r.limits.MaxCandidates {
		return StatementResolution{}, fmt.Errorf("%w: candidates exceed %d", ErrResourceResolutionLimit, r.limits.MaxCandidates)
	}
	if len(matches) > r.limits.MaxMatches {
		return StatementResolution{}, fmt.Errorf("%w: matches exceed %d", ErrResourceResolutionLimit, r.limits.MaxMatches)
	}
	return finishStatementResolution(orgID, selection, matches)
}

func structuralStoredIDPrefix(kind string) string {
	switch kind {
	case "cloud_account":
		return "cloudaccount:"
	case "policy_pack":
		return "policypack:"
	case "cluster_set":
		return "clusterset:"
	case "tenant_zone":
		return "zone:"
	case "extension":
		return "extension:"
	case "rollout":
		return "rollout:"
	case "drift_event":
		return "drift:"
	case "notification_endpoint":
		return "nep:"
	case "secret_store":
		return "secretstore:"
	case "scaffold_run":
		return "run:"
	default:
		return ""
	}
}

type structuralQuerySpec struct {
	table     string
	orgColumn string
	idColumn  string
	condition string
}

func structuralQueryForKind(kind string) (structuralQuerySpec, bool) {
	specs := map[string]structuralQuerySpec{
		"approval_request":      {table: "approval_requests", orgColumn: "org_id", idColumn: "id"},
		"cloud_account":         {table: "cloud_accounts", orgColumn: "org_id", idColumn: "id"},
		"cluster_set":           {table: "cluster_sets", orgColumn: "org_id", idColumn: "id"},
		"drift_event":           {table: "drift_events", orgColumn: "org_id", idColumn: "id"},
		"extension":             {table: "extensions", orgColumn: "org_id", idColumn: "id"},
		"notification_endpoint": {table: "notification_endpoints", orgColumn: "org_id", idColumn: "id"},
		"policy_pack":           {table: "policy_packs", orgColumn: "org_id", idColumn: "id"},
		"rollout":               {table: "rollouts", orgColumn: "org_id", idColumn: "id"},
		"scaffold_run":          {table: "scaffold_runs", orgColumn: "org_id", idColumn: "id"},
		"secret_store":          {table: "secret_stores", orgColumn: "org_id", idColumn: "id"},
		"tenant_zone":           {table: "tenant_zones", orgColumn: "owner_org_id", idColumn: "id", condition: "state <> 'closed'"},
	}
	spec, ok := specs[kind]
	return spec, ok
}

// LoadStructuralParents loads each registry-owned structural hierarchy once per
// organization, independently of identity statement selections.
func (r *SQLResourceResolver) LoadStructuralParents(ctx context.Context, orgID string) ([]ResourceAttestation, error) {
	if _, err := organizationToken(orgID); err != nil {
		return nil, err
	}
	limit := min(r.limits.MaxCandidates, r.limits.MaxWork)
	out := make([]ResourceAttestation, 0)
	for _, resource := range authz.CanonicalActionRegistry().Resources() {
		// Audit APIs use organization-level read/export decisions. Per-event parent
		// tuples would make every audit append unboundedly grow FGA desired state.
		if resource.Kind == "audit_event" {
			continue
		}
		var structuralParent *authz.ParentSpec
		for _, parent := range resource.Parents {
			if parent.Purpose == authz.ParentEdgeStructural {
				copy := parent
				structuralParent = &copy
				break
			}
		}
		if structuralParent == nil {
			continue
		}
		remaining := limit - len(out) + 1
		var matches []ResourceAttestation
		var err error
		switch resource.Kind {
		case "cluster", "resource_instance", "resource_target", "addon":
			matches, err = r.queryInventory(ctx, orgID, statementSelection{Mode: selectionTyped, ResourceType: resource.Kind}, "", remaining)
		default:
			if structuralParent.Kind != "organization" {
				return nil, fmt.Errorf("%w: no structural query for %s parent %s", ErrResourceResolution, resource.Kind, structuralParent.Kind)
			}
			matches, err = r.queryStructuralOrganizationResources(ctx, orgID, resource.Kind, "", remaining)
		}
		if err != nil {
			return nil, fmt.Errorf("structural %s resolution: %w", resource.Kind, err)
		}
		out = append(out, matches...)
		if len(out) > limit {
			return nil, fmt.Errorf("%w: structural parents exceed %d", ErrResourceResolutionLimit, limit)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Resource.IRN < out[j].Resource.IRN })
	return out, nil
}

func (r *SQLResourceResolver) queryStructuralOrganizationResources(ctx context.Context, orgID, kind, exactID string, limit int) ([]ResourceAttestation, error) {
	if limit <= 0 || limit > r.limits.MaxWork {
		return nil, fmt.Errorf("%w: structural query work exceeds %d", ErrResourceResolutionLimit, r.limits.MaxWork)
	}
	spec, ok := structuralQueryForKind(kind)
	if !ok {
		return nil, fmt.Errorf("%w: no reviewed structural query for %s", ErrResourceResolution, kind)
	}
	where := []string{spec.orgColumn + "=$1"}
	args := []any{orgID}
	if spec.condition != "" {
		where = append(where, spec.condition)
	}
	if exactID != "" {
		where, args = addCanonicalIDFilter(where, args, spec.idColumn, structuralStoredIDPrefix(kind), exactID)
	}
	if kind == "approval_request" && r.excludeApprovalPlanHash != "" {
		where = append(where, fmt.Sprintf("COALESCE(spec->'plan'->>'planHash','') <> $%d", len(args)+1))
		args = append(args, r.excludeApprovalPlanHash)
	}
	args = append(args, limit)
	query := `SELECT ` + spec.idColumn + ` FROM ` + spec.table + ` WHERE ` + strings.Join(where, " AND ") + ` ORDER BY ` + spec.idColumn + ` LIMIT $` + fmt.Sprint(len(args))
	rows, err := r.querier.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResourceAttestation
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if exactID != "" && canonicalStoredResourceID(kind, id) != exactID {
			return nil, fmt.Errorf("%w: stored %s identity %q does not match requested canonical ID %q", ErrResourceResolution, kind, id, exactID)
		}
		attestation, err := inventoryAttestation(orgID, kind, inventoryResolutionRow{id: id})
		if err != nil {
			return nil, err
		}
		out = append(out, attestation)
	}
	return out, rows.Err()
}

type inventoryQuerySpec struct {
	selectFrom string
	orgColumn  string
	idColumn   string
	orderBy    string
	prefix     string
}

func inventoryQueryForKind(kind string) (inventoryQuerySpec, bool) {
	switch kind {
	case "cluster":
		return inventoryQuerySpec{
			selectFrom: `SELECT c.id,c.state,c.id,'',NULL,c.capability_checksum FROM clusters c`,
			orgColumn:  "c.org_id", idColumn: "c.id", orderBy: "c.id", prefix: "cluster:",
		}, true
	case "resource_instance":
		return inventoryQuerySpec{
			selectFrom: `SELECT i.id,i.state,i.cluster_id,i.catalog_item_id,ci.capability_ref,CAST(i.generation AS TEXT)
				FROM resource_instances i JOIN clusters c ON c.id=i.cluster_id AND c.org_id=i.org_id AND c.state IN ('active','degraded','cordoned')
				LEFT JOIN catalog_items ci ON ci.id=i.catalog_item_id`,
			orgColumn: "i.org_id", idColumn: "i.id", orderBy: "i.id",
		}, true
	case "resource_target":
		return inventoryQuerySpec{
			selectFrom: `SELECT rt.id,CAST(rt.enabled AS TEXT),rt.resource_id,'',NULL,CAST(rt.revision AS TEXT) FROM resource_targets rt`,
			orgColumn:  "rt.org_id", idColumn: "rt.id", orderBy: "rt.id", prefix: "resource_target:",
		}, true
	case "addon":
		return inventoryQuerySpec{
			selectFrom: `SELECT a.id,a.state,COALESCE(a.cluster_id,''),a.catalog_item,NULL,CAST(a.updated_at AS TEXT) FROM cluster_addons a`,
			orgColumn:  "a.org_id", idColumn: "a.id", orderBy: "a.id",
		}, true
	default:
		return inventoryQuerySpec{}, false
	}
}

func addCanonicalIDFilter(where []string, args []any, column, prefix, value string) ([]string, []any) {
	if prefix == "" {
		args = append(args, value)
		return append(where, fmt.Sprintf("%s = $%d", column, len(args))), args
	}
	args = append(args, value, prefix+value)
	where = append(where, fmt.Sprintf("(%s = $%d OR %s = $%d)", column, len(args)-1, column, len(args)))
	return where, args
}

func addCapabilityFilter(where []string, args []any, column string, capability *CapabilitySelector) ([]string, []any) {
	if capability == nil {
		return where, args
	}
	group := fmt.Sprintf("COALESCE(NULLIF(%s->>'apiGroup',''),%s->>'group')", column, column)
	kind := fmt.Sprintf("CASE WHEN COALESCE(%s->>'name','') <> '' THEN %s->>'name' WHEN COALESCE(%s->>'apiGroup','') <> '' THEN %s->>'kind' ELSE NULL END", column, column, column, column)
	args = append(args, capability.APIGroup, capability.Kind)
	where = append(where, fmt.Sprintf("%s = $%d AND %s = $%d", group, len(args)-1, kind, len(args)))
	if capability.Version != "" {
		args = append(args, capability.Version)
		where = append(where, fmt.Sprintf("%s->>'version' = $%d", column, len(args)))
	}
	return where, args
}

func inventoryClusterColumn(kind string) (string, bool) {
	switch kind {
	case "cluster":
		return "c.id", true
	case "resource_instance":
		return "i.cluster_id", true
	case "resource_target":
		return "rt.resource_id", true
	case "addon":
		return "a.cluster_id", true
	default:
		return "", false
	}
}

func inventorySourceColumn(kind string) (string, bool) {
	switch kind {
	case "resource_instance":
		return "i.catalog_item_id", true
	case "addon":
		return "a.catalog_item", true
	default:
		return "", false
	}
}

type inventoryResolutionRow struct {
	id            string
	lifecycle     string
	clusterID     string
	sourceID      string
	capabilityRef []byte
	generation    string
}

func (r *SQLResourceResolver) resolveInventorySelection(ctx context.Context, orgID string, selection statementSelection) (StatementResolution, error) {
	if selection.Mode == selectionExact {
		attestations := make([]ResourceAttestation, 0, len(selection.Resources))
		for _, irn := range selection.Resources {
			if irn.WholeType {
				continue
			}
			matches, err := r.queryInventory(ctx, orgID, selection, irn.ResourceID, 2)
			if err != nil {
				return StatementResolution{}, err
			}
			if len(matches) == 0 {
				return StatementResolution{}, fmt.Errorf("%w: %s", ErrResourceNotFound, irn.String())
			}
			if len(matches) != 1 {
				return StatementResolution{}, fmt.Errorf("%w: canonical resource ID collision for %s", ErrResourceResolution, irn.ResourceID)
			}
			attestations = append(attestations, matches[0])
		}
		return finishStatementResolution(orgID, selection, attestations)
	}
	matches, err := r.queryInventory(ctx, orgID, selection, "", r.limits.MaxCandidates+1)
	if err != nil {
		return StatementResolution{}, err
	}
	if len(matches) > r.limits.MaxCandidates {
		return StatementResolution{}, fmt.Errorf("%w: candidates exceed %d", ErrResourceResolutionLimit, r.limits.MaxCandidates)
	}
	if len(matches) > r.limits.MaxMatches {
		return StatementResolution{}, fmt.Errorf("%w: matches exceed %d", ErrResourceResolutionLimit, r.limits.MaxMatches)
	}
	return finishStatementResolution(orgID, selection, matches)
}

func (r *SQLResourceResolver) queryInventory(ctx context.Context, orgID string, selection statementSelection, exactID string, limit int) ([]ResourceAttestation, error) {
	spec, ok := inventoryQueryForKind(selection.ResourceType)
	if !ok {
		return nil, fmt.Errorf("%w: exact or typed resolution for %s is not supported", ErrResourceResolution, selection.ResourceType)
	}
	if limit <= 0 || limit > r.limits.MaxWork {
		return nil, fmt.Errorf("%w: inventory query work exceeds %d", ErrResourceResolutionLimit, r.limits.MaxWork)
	}
	args := []any{orgID}
	where := []string{spec.orgColumn + " = $1"}
	switch selection.ResourceType {
	case "cluster":
		where = append(where, "c.state IN ('active','degraded','cordoned')")
	case "resource_instance":
		where = append(where, "i.state <> 'deleting'")
	}
	if exactID != "" {
		where, args = addCanonicalIDFilter(where, args, spec.idColumn, spec.prefix, exactID)
	}
	if selector := selection.Selector; selector != nil {
		if selector.ClusterID != "" {
			column, _ := inventoryClusterColumn(selection.ResourceType)
			where, args = addCanonicalIDFilter(where, args, column, "cluster:", selector.ClusterID)
		}
		if selector.SourceID != "" {
			column, _ := inventorySourceColumn(selection.ResourceType)
			where, args = addCanonicalIDFilter(where, args, column, "", selector.SourceID)
		}
		where, args = addCapabilityFilter(where, args, "ci.capability_ref", selector.CapabilityRef)
	}
	args = append(args, limit)
	query := spec.selectFrom + " WHERE " + strings.Join(where, " AND ") + " ORDER BY " + spec.orderBy + " LIMIT " + fmt.Sprintf("$%d", len(args))
	rows, err := r.querier.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResourceAttestation
	for rows.Next() {
		var row inventoryResolutionRow
		if err := rows.Scan(&row.id, &row.lifecycle, &row.clusterID, &row.sourceID, &row.capabilityRef, &row.generation); err != nil {
			return nil, err
		}
		attestation, err := inventoryAttestation(orgID, selection.ResourceType, row)
		if err != nil {
			return nil, err
		}
		if !matchesInventorySelector(selection.Selector, attestation) {
			return nil, fmt.Errorf("%w: SQL inventory selector disagreed with canonical attestation for %s", ErrResourceResolution, row.id)
		}
		out = append(out, attestation)
		if len(out) > r.limits.MaxWork {
			return nil, fmt.Errorf("%w: inventory work exceeds %d", ErrResourceResolutionLimit, r.limits.MaxWork)
		}
	}
	return out, rows.Err()
}

func inventoryAttestation(orgID, kind string, row inventoryResolutionRow) (ResourceAttestation, error) {
	organization, _ := organizationToken(orgID)
	canonicalID := canonicalStoredResourceID(kind, row.id)
	irn, err := NewIRN(orgID, kind, canonicalID)
	if err != nil {
		return ResourceAttestation{}, fmt.Errorf("%w: invalid stored %s identity", ErrResourceResolution, kind)
	}
	generation := row.generation
	if generation == "" {
		generation = row.lifecycle
	}
	clusterID := strings.TrimPrefix(row.clusterID, "cluster:")
	if kind == "cluster" {
		clusterID = canonicalID
	}
	attestation := ResourceAttestation{
		Resource: ResolvedResource{IRN: irn.String(), ResourceType: kind, ResourceID: canonicalID, Organization: organization, SourceGeneration: generation},
		StoredID: row.id, Ownership: OwnershipOrganization, Source: "inventory", SourceID: row.sourceID, ClusterID: clusterID,
	}
	if len(row.capabilityRef) > 0 && string(row.capabilityRef) != "null" {
		capability, err := parseStoredCapabilityRef(row.capabilityRef)
		if err != nil {
			return ResourceAttestation{}, err
		}
		attestation.CapabilityRef = capability
	}
	parent := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "organization", ID: organization}
	if kind == "resource_instance" {
		parent = authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "cluster", ID: clusterID}
	}
	attestation.Parent = &parent
	return attestation, nil
}

func matchesInventorySelector(selector *ResourceSelector, attestation ResourceAttestation) bool {
	if selector == nil {
		return true
	}
	if selector.ClusterID != "" && selector.ClusterID != attestation.ClusterID {
		return false
	}
	if selector.SourceID != "" && selector.SourceID != attestation.SourceID {
		return false
	}
	if selector.CapabilityRef != nil {
		capability := attestation.CapabilityRef
		if capability == nil || capability.APIGroup != selector.CapabilityRef.APIGroup || capability.Kind != selector.CapabilityRef.Kind {
			return false
		}
		if selector.CapabilityRef.Version != "" && capability.Version != selector.CapabilityRef.Version {
			return false
		}
	}
	return true
}

func (r *SQLResourceResolver) resolveCatalogSelection(ctx context.Context, orgID string, selection statementSelection) (StatementResolution, error) {
	if selection.ResourceType != "catalog_item" && selection.ResourceType != "template" {
		return StatementResolution{}, fmt.Errorf("%w: exact or typed resolution for %s is not supported", ErrResourceResolution, selection.ResourceType)
	}
	if selection.Mode == selectionExact {
		attestations := make([]ResourceAttestation, 0, len(selection.Resources))
		for _, irn := range selection.Resources {
			if irn.WholeType {
				continue
			}
			matches, err := r.queryCatalog(ctx, orgID, selection, irn.ResourceID, 2)
			if err != nil {
				return StatementResolution{}, err
			}
			if len(matches) == 0 {
				return StatementResolution{}, fmt.Errorf("%w: %s", ErrResourceNotFound, irn.String())
			}
			if len(matches) != 1 {
				return StatementResolution{}, fmt.Errorf("%w: canonical resource ID collision for %s", ErrResourceResolution, irn.ResourceID)
			}
			attestations = append(attestations, matches[0])
		}
		return finishStatementResolution(orgID, selection, attestations)
	}
	matches, err := r.queryCatalog(ctx, orgID, selection, "", r.limits.MaxCandidates+1)
	if err != nil {
		return StatementResolution{}, err
	}
	if len(matches) > r.limits.MaxCandidates {
		return StatementResolution{}, fmt.Errorf("%w: candidates exceed %d", ErrResourceResolutionLimit, r.limits.MaxCandidates)
	}
	if len(matches) > r.limits.MaxMatches {
		return StatementResolution{}, fmt.Errorf("%w: matches exceed %d", ErrResourceResolutionLimit, r.limits.MaxMatches)
	}
	return finishStatementResolution(orgID, selection, matches)
}

type catalogResolutionRow struct {
	id               string
	orgID            *string
	source           string
	sourceID         string
	category         string
	trustTier        string
	capabilityRef    []byte
	sourceGeneration int64
}

func (r *SQLResourceResolver) queryCatalog(ctx context.Context, orgID string, selection statementSelection, exactID string, limit int) ([]ResourceAttestation, error) {
	stored, err := r.queryStoredCatalog(ctx, orgID, selection, exactID, limit)
	if err != nil || len(stored) >= limit || selection.ResourceType != "catalog_item" {
		return stored, err
	}
	if selection.Selector != nil {
		selector := selection.Selector
		if selector.Source != "" && selector.Source != "discovered" || selector.SourceID != "" || selector.Category != "" || selector.TrustTier != "" {
			return stored, nil
		}
	}
	if exactID != "" && !strings.HasPrefix(exactID, "discovered/") {
		return stored, nil
	}
	live, err := r.queryDiscoveredCatalog(ctx, orgID, selection.Selector, exactID, limit-len(stored))
	if err != nil {
		return nil, err
	}
	return append(stored, live...), nil
}

func (r *SQLResourceResolver) queryStoredCatalog(ctx context.Context, orgID string, selection statementSelection, exactID string, limit int) ([]ResourceAttestation, error) {
	if limit <= 0 || limit > r.limits.MaxWork {
		return nil, fmt.Errorf("%w: query work exceeds %d", ErrResourceResolutionLimit, r.limits.MaxWork)
	}
	args := []any{orgID}
	discoveredCluster := `CASE WHEN split_part(catalog_items.id, ':', 2) = 'cluster' THEN split_part(catalog_items.id, ':', 3) ELSE split_part(catalog_items.id, ':', 2) END`
	where := []string{
		"snapshot_present = TRUE",
		"(org_id IS NULL OR org_id = $1)",
		`(source <> 'discovered' OR EXISTS (SELECT 1 FROM clusters dc WHERE dc.org_id=$1 AND dc.state IN ('active','degraded','cordoned') AND (dc.id=` + discoveredCluster + ` OR dc.id='cluster:' || ` + discoveredCluster + `)))`,
	}
	if selection.ResourceType == "template" {
		where = append(where, "source = 'template'")
	} else {
		where = append(where, "source <> 'template'")
	}
	if exactID != "" {
		args = append(args, exactID)
		where = append(where, fmt.Sprintf("replace(id, ':', '/') = $%d", len(args)))
	}
	if selection.Selector != nil {
		selector := selection.Selector
		if selector.Source != "" {
			args = append(args, selector.Source)
			where = append(where, fmt.Sprintf("source = $%d", len(args)))
		}
		if selector.SourceID != "" {
			args = append(args, selector.SourceID)
			where = append(where, fmt.Sprintf("source_id = $%d", len(args)))
		}
		if selector.Category != "" {
			args = append(args, selector.Category)
			where = append(where, fmt.Sprintf("category = $%d", len(args)))
		}
		if selector.TrustTier != "" {
			args = append(args, selector.TrustTier)
			where = append(where, fmt.Sprintf("trust_tier = $%d", len(args)))
		}
		if selector.ClusterID != "" {
			args = append(args, selector.ClusterID)
			where = append(where, fmt.Sprintf("source = 'discovered' AND %s = $%d", discoveredCluster, len(args)))
		}
		where, args = addCapabilityFilter(where, args, "capability_ref", selector.CapabilityRef)
	}
	args = append(args, limit)
	query := `SELECT id,org_id,source,source_id,category,trust_tier,capability_ref,source_generation
		FROM catalog_items WHERE ` + strings.Join(where, " AND ") + ` ORDER BY id LIMIT ` + fmt.Sprintf("$%d", len(args))
	rows, err := r.querier.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResourceAttestation
	for rows.Next() {
		var row catalogResolutionRow
		if err := rows.Scan(&row.id, &row.orgID, &row.source, &row.sourceID, &row.category, &row.trustTier, &row.capabilityRef, &row.sourceGeneration); err != nil {
			return nil, err
		}
		attestation, include, err := catalogAttestation(orgID, selection.ResourceType, row)
		if err != nil {
			return nil, err
		}
		if !include {
			return nil, fmt.Errorf("%w: SQL catalog query returned an unattested resource %s", ErrResourceResolution, row.id)
		}
		if attestation.Source == "discovered" {
			attestation.Ownership = OwnershipOrganization
		}
		if !matchesCatalogSelector(selection.Selector, attestation) {
			return nil, fmt.Errorf("%w: SQL catalog selector disagreed with canonical attestation for %s", ErrResourceResolution, row.id)
		}
		out = append(out, attestation)
		if len(out) > r.limits.MaxWork {
			return nil, fmt.Errorf("%w: decoded work exceeds %d", ErrResourceResolutionLimit, r.limits.MaxWork)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func catalogAttestation(orgID, kind string, row catalogResolutionRow) (ResourceAttestation, bool, error) {
	ownership := OwnershipPlatform
	if row.orgID != nil {
		if *row.orgID != orgID {
			return ResourceAttestation{}, false, nil
		}
		ownership = OwnershipOrganization
	}
	canonicalID := canonicalStoredResourceID(kind, row.id)
	irn, err := NewIRN(orgID, kind, canonicalID)
	if err != nil {
		return ResourceAttestation{}, false, fmt.Errorf("%w: invalid stored catalog ID %q", ErrResourceResolution, row.id)
	}
	generation := strconv.FormatInt(row.sourceGeneration, 10)
	if row.sourceID != "" {
		generation = row.sourceID + "@" + generation
	}
	attestation := ResourceAttestation{
		Resource: ResolvedResource{
			IRN: irn.String(), ResourceType: kind, ResourceID: canonicalID,
			Organization: irn.Organization, SourceGeneration: generation,
		},
		StoredID: row.id, Ownership: ownership, Source: row.source, SourceID: row.sourceID,
		Category: row.category, TrustTier: row.trustTier,
	}
	if len(row.capabilityRef) > 0 && string(row.capabilityRef) != "null" {
		capability, err := parseStoredCapabilityRef(row.capabilityRef)
		if err != nil {
			return ResourceAttestation{}, false, err
		}
		attestation.CapabilityRef = capability
	}
	if row.source == "discovered" {
		clusterID, err := clusterFromDiscoveredID(row.id)
		if err != nil {
			return ResourceAttestation{}, false, err
		}
		attestation.ClusterID = clusterID
	}
	return attestation, true, nil
}

func parseStoredCapabilityRef(raw []byte) (*CapabilitySelector, error) {
	var value struct {
		APIGroup string `json:"apiGroup"`
		Group    string `json:"group"`
		Kind     string `json:"kind"`
		Name     string `json:"name"`
		Version  string `json:"version"`
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, fmt.Errorf("%w: malformed capability_ref", ErrResourceResolution)
	}
	group := value.APIGroup
	if group == "" {
		group = value.Group
	}
	kind := value.Name
	if kind == "" && value.APIGroup != "" {
		kind = value.Kind
	}
	if group == "" || kind == "" {
		return nil, fmt.Errorf("%w: capability_ref requires apiGroup/group and kind/name", ErrResourceResolution)
	}
	return &CapabilitySelector{APIGroup: group, Kind: kind, Version: value.Version}, nil
}

func clusterFromDiscoveredID(id string) (string, error) {
	if !strings.HasPrefix(id, "discovered:") {
		return "", fmt.Errorf("%w: discovered catalog ID has no cluster attestation", ErrResourceResolution)
	}
	remainder := strings.TrimPrefix(id, "discovered:")
	slash := strings.Index(remainder, "/")
	if slash < 0 {
		return "", fmt.Errorf("%w: malformed discovered catalog ID", ErrResourceResolution)
	}
	separator := strings.LastIndex(remainder[:slash], ":")
	if separator <= 0 {
		return "", fmt.Errorf("%w: malformed discovered catalog ID", ErrResourceResolution)
	}
	clusterID := remainder[:separator]
	if !validCanonicalID(strings.TrimPrefix(clusterID, "cluster:"), false) {
		return "", fmt.Errorf("%w: malformed discovered cluster ID", ErrResourceResolution)
	}
	return strings.TrimPrefix(clusterID, "cluster:"), nil
}

func (r *SQLResourceResolver) queryDiscoveredCatalog(ctx context.Context, orgID string, selector *ResourceSelector, exactID string, limit int) ([]ResourceAttestation, error) {
	if limit <= 0 || limit > r.limits.MaxWork {
		return nil, fmt.Errorf("%w: discovery query work exceeds %d", ErrResourceResolutionLimit, r.limits.MaxWork)
	}
	args := []any{orgID}
	where := []string{"cl.org_id = $1", "c.deleted_at IS NULL", "cl.state IN ('active','degraded','cordoned')", "c.kind <> 'cluster-metadata'"}
	if selector != nil && selector.ClusterID != "" {
		args = append(args, selector.ClusterID, "cluster:"+selector.ClusterID)
		where = append(where, fmt.Sprintf("(c.cluster_id = $%d OR c.cluster_id = $%d)", len(args)-1, len(args)))
	}
	if selector != nil && selector.CapabilityRef != nil {
		capability := selector.CapabilityRef
		args = append(args, capability.APIGroup, capability.Kind)
		where = append(where, fmt.Sprintf("c.\"group\" = $%d AND c.name = $%d", len(args)-1, len(args)))
		if capability.Version != "" {
			args = append(args, capability.Version)
			where = append(where, fmt.Sprintf("c.version = $%d", len(args)))
		}
	}
	if exactID != "" {
		displayName := `CASE WHEN c."group" <> '' AND strpos(c.name,'.')=0 THEN c.name || '.' || c."group" ELSE c.name END`
		canonicalID := `replace('discovered:' || c.cluster_id || ':' || c.kind || '/' || ` + displayName + `, ':', '/')`
		args = append(args, exactID)
		where = append(where, fmt.Sprintf("%s = $%d", canonicalID, len(args)))
	}
	args = append(args, limit)
	query := `SELECT c.cluster_id,c.kind,c.name,c."group",c.version,c.last_seen_at,cl.capability_checksum
		FROM capabilities c JOIN clusters cl ON cl.id=c.cluster_id
		WHERE ` + strings.Join(where, " AND ") + ` ORDER BY c.cluster_id,c.kind,c."group",c.name,c.version LIMIT ` + fmt.Sprintf("$%d", len(args))
	rows, err := r.querier.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResourceAttestation
	for rows.Next() {
		var clusterID, capabilityKind, name, group, version, checksum string
		var lastSeen time.Time
		if err := rows.Scan(&clusterID, &capabilityKind, &name, &group, &version, &lastSeen, &checksum); err != nil {
			return nil, err
		}
		displayName := name
		if group != "" && !strings.Contains(displayName, ".") {
			displayName += "." + group
		}
		storedID := "discovered:" + clusterID + ":" + capabilityKind + "/" + displayName
		canonicalID := canonicalStoredResourceID("catalog_item", storedID)
		if exactID != "" && canonicalID != exactID {
			return nil, fmt.Errorf("%w: SQL discovery query returned unrequested resource %s", ErrResourceResolution, storedID)
		}
		irn, err := NewIRN(orgID, "catalog_item", canonicalID)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid discovered capability identity", ErrResourceResolution)
		}
		canonicalClusterID := strings.TrimPrefix(clusterID, "cluster:")
		generation := lastSeen.UTC().Format(time.RFC3339Nano)
		if checksum != "" {
			generation = canonicalClusterID + "@" + checksum
		}
		attestation := ResourceAttestation{
			Resource: ResolvedResource{IRN: irn.String(), ResourceType: "catalog_item", ResourceID: canonicalID, Organization: irn.Organization, SourceGeneration: generation},
			StoredID: storedID, Ownership: OwnershipOrganization, Source: "discovered", ClusterID: canonicalClusterID,
			CapabilityRef: &CapabilitySelector{APIGroup: group, Kind: name, Version: version},
		}
		if !matchesCatalogSelector(selector, attestation) {
			return nil, fmt.Errorf("%w: SQL discovery selector disagreed with canonical attestation for %s", ErrResourceResolution, storedID)
		}
		out = append(out, attestation)
		if len(out) > r.limits.MaxWork {
			return nil, fmt.Errorf("%w: discovery work exceeds %d", ErrResourceResolutionLimit, r.limits.MaxWork)
		}
	}
	return out, rows.Err()
}

func matchesCatalogSelector(selector *ResourceSelector, attestation ResourceAttestation) bool {
	if selector == nil {
		return true
	}
	if selector.ClusterID != "" && selector.ClusterID != attestation.ClusterID {
		return false
	}
	if selector.CapabilityRef != nil {
		capability := attestation.CapabilityRef
		if capability == nil || capability.APIGroup != selector.CapabilityRef.APIGroup || capability.Kind != selector.CapabilityRef.Kind {
			return false
		}
		if selector.CapabilityRef.Version != "" && capability.Version != selector.CapabilityRef.Version {
			return false
		}
	}
	return true
}

func (r *SQLResourceResolver) resolvePublicationClusters(ctx context.Context, orgID string, clusterIDs []string) ([]ResourceAttestation, error) {
	clusters := make([]ResourceAttestation, 0, len(clusterIDs))
	for _, clusterID := range clusterIDs {
		irn, err := NewIRN(orgID, "cluster", clusterID)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid publication cluster identity", ErrResourceResolution)
		}
		selection := statementSelection{Mode: selectionExact, ResourceType: "cluster", Resources: []IRN{irn}}
		resolved, err := r.resolveInventorySelection(ctx, orgID, selection)
		if err != nil {
			return nil, fmt.Errorf("publication cluster %s: %w", clusterID, err)
		}
		clusters = append(clusters, resolved.Attestations[0])
	}
	return clusters, nil
}

// LoadSubjectSnapshot loads active same-org users and stable team IDs.
func (r *SQLResourceResolver) LoadSubjectSnapshot(ctx context.Context, orgID string) (SubjectSnapshot, error) {
	if _, err := organizationToken(orgID); err != nil {
		return SubjectSnapshot{}, err
	}
	subjects := SubjectSnapshot{Users: map[string]struct{}{}, Teams: map[string]string{}}
	limit := r.limits.MaxCandidates + 1
	userRows, err := r.querier.Query(ctx, `SELECT user_id FROM organization_members WHERE org_id=$1 AND removed_at IS NULL ORDER BY user_id LIMIT $2`, orgID, limit)
	if err != nil {
		return SubjectSnapshot{}, err
	}
	for userRows.Next() {
		var userID string
		if err := userRows.Scan(&userID); err != nil {
			userRows.Close()
			return SubjectSnapshot{}, err
		}
		if !validCanonicalID(userID, false) {
			userRows.Close()
			return SubjectSnapshot{}, fmt.Errorf("%w: malformed organization member ID", ErrResourceResolution)
		}
		subjects.Users[userID] = struct{}{}
	}
	userRows.Close()
	if err := userRows.Err(); err != nil {
		return SubjectSnapshot{}, err
	}
	teamRows, err := r.querier.Query(ctx, `SELECT name,id FROM teams WHERE org_id=$1 AND deleted_at IS NULL ORDER BY name,id LIMIT $2`, orgID, limit)
	if err != nil {
		return SubjectSnapshot{}, err
	}
	defer teamRows.Close()
	for teamRows.Next() {
		var name, id string
		if err := teamRows.Scan(&name, &id); err != nil {
			return SubjectSnapshot{}, err
		}
		if !validDocumentName(name) || !validCanonicalID(id, false) {
			return SubjectSnapshot{}, fmt.Errorf("%w: malformed active team attestation", ErrResourceResolution)
		}
		if _, duplicate := subjects.Teams[name]; duplicate {
			return SubjectSnapshot{}, fmt.Errorf("%w: duplicate active team name %s", ErrResourceResolution, name)
		}
		subjects.Teams[name] = id
	}
	if err := teamRows.Err(); err != nil {
		return SubjectSnapshot{}, err
	}
	work := len(subjects.Users) + len(subjects.Teams)
	if len(subjects.Users) > r.limits.MaxCandidates || len(subjects.Teams) > r.limits.MaxCandidates || work > r.limits.MaxWork {
		return SubjectSnapshot{}, fmt.Errorf("%w: active subjects exceed bounded directory", ErrResourceResolutionLimit)
	}
	return subjects, nil
}

var _ ResourceResolver = (*SQLResourceResolver)(nil)
