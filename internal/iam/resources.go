package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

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
	querier db.Querier
	limits  ResolverLimits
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
	if err := r.resolvePublicationClusters(ctx, orgID, statement.ClusterIDs); err != nil {
		return StatementResolution{}, err
	}
	return r.resolveCatalogSelection(ctx, orgID, selection)
}

func finishStatementResolution(orgID string, selection statementSelection, attestations []ResourceAttestation) (StatementResolution, error) {
	sort.Slice(attestations, func(i, j int) bool { return attestations[i].Resource.IRN < attestations[j].Resource.IRN })
	resolution, err := resolutionForSelection(orgID, selection, attestations)
	if err != nil {
		return StatementResolution{}, err
	}
	return StatementResolution{Selection: selection, Attestations: attestations, Resolution: resolution}, nil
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
	if limit > r.limits.MaxWork {
		return nil, fmt.Errorf("%w: query work exceeds %d", ErrResourceResolutionLimit, r.limits.MaxWork)
	}
	args := []any{orgID}
	where := []string{"snapshot_present = TRUE", "(org_id IS NULL OR org_id = $1)"}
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
		if include && matchesCatalogSelector(selection.Selector, attestation) {
			out = append(out, attestation)
			if len(out) > r.limits.MaxWork {
				return nil, fmt.Errorf("%w: decoded work exceeds %d", ErrResourceResolutionLimit, r.limits.MaxWork)
			}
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
	canonicalID := strings.ReplaceAll(row.id, ":", "/")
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

func (r *SQLResourceResolver) resolvePublicationClusters(ctx context.Context, orgID string, clusterIDs []string) error {
	for _, clusterID := range clusterIDs {
		var state string
		err := r.querier.QueryRow(ctx, `SELECT state FROM clusters WHERE org_id=$1 AND id=$2`, orgID, clusterID).Scan(&state)
		if err != nil {
			return fmt.Errorf("%w: publication cluster %s", ErrResourceNotFound, clusterID)
		}
		if !usableClusterState(state) {
			return fmt.Errorf("%w: publication cluster %s is %s", ErrResourceResolution, clusterID, state)
		}
	}
	return nil
}

func usableClusterState(state string) bool {
	return state == "active" || state == "degraded" || state == "cordoned"
}

// LoadSubjectSnapshot loads active same-org users and stable team IDs.
func (r *SQLResourceResolver) LoadSubjectSnapshot(ctx context.Context, orgID string) (SubjectSnapshot, error) {
	return SubjectSnapshot{}, errors.New("subject resolution is not implemented")
}

var _ ResourceResolver = (*SQLResourceResolver)(nil)
