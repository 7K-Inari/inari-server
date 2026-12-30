package capabilities

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

const (
	// MaxSemanticPageCandidates is the largest identity candidate page.
	MaxSemanticPageCandidates = 100
	// MaxSemanticOffset bounds deterministic candidate pagination work.
	MaxSemanticOffset = 10000
	maxSemanticRead   = MaxSemanticOffset + MaxSemanticPageCandidates + 1
)

// ErrSemanticCandidateNotFound hides missing, retracted, inactive, and cross-org capabilities.
var ErrSemanticCandidateNotFound = errors.New("capabilities: semantic candidate not found")

// SemanticCandidate is a live discovered catalog item and its attested projection address.
type SemanticCandidate struct {
	Item             types.CatalogItem
	Resource         authz.ResourceRef
	ClusterID        string
	SourceGeneration string
}

// ListSemanticCandidates returns one bounded, deterministic live candidate window.
func (s *Store) ListSemanticCandidates(ctx context.Context, q db.Querier, orgID, clusterID, query string, limit, offset int) ([]SemanticCandidate, error) {
	if q == nil {
		return nil, errors.New("capabilities: semantic querier is required")
	}
	if err := validateSemanticRead(orgID, clusterID, limit, offset); err != nil {
		return nil, err
	}
	query, args := semanticCandidateQuery(orgID, clusterID, "", query, limit, offset)
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SemanticCandidate, 0)
	seen := map[string]struct{}{}
	for rows.Next() {
		candidate, err := scanSemanticCandidate(rows, orgID)
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[candidate.Item.ID]; duplicate {
			return nil, fmt.Errorf("capabilities: ambiguous discovered logical ID %q", candidate.Item.ID)
		}
		seen[candidate.Item.ID] = struct{}{}
		out = append(out, *candidate)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// GetSemanticCandidate resolves one exact live candidate by its stored logical ID.
func (s *Store) GetSemanticCandidate(ctx context.Context, q db.Querier, orgID, clusterID, stableID string) (*SemanticCandidate, error) {
	if q == nil {
		return nil, errors.New("capabilities: semantic querier is required")
	}
	if stableID == "" || !strings.HasPrefix(stableID, "discovered:") {
		return nil, ErrSemanticCandidateNotFound
	}
	if err := validateSemanticRead(orgID, clusterID, 2, 0); err != nil {
		return nil, err
	}
	query, args := semanticCandidateQuery(orgID, clusterID, stableID, "", 2, 0)
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SemanticCandidate
	for rows.Next() {
		candidate, err := scanSemanticCandidate(rows, orgID)
		if err != nil {
			return nil, err
		}
		out = append(out, *candidate)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, ErrSemanticCandidateNotFound
	}
	if len(out) != 1 || out[0].Item.ID != stableID {
		return nil, fmt.Errorf("capabilities: ambiguous exact discovered logical ID %q", stableID)
	}
	return &out[0], nil
}

func validateSemanticRead(orgID, clusterID string, limit, offset int) error {
	if limit <= 0 || limit > maxSemanticRead || offset < 0 || offset > MaxSemanticOffset {
		return fmt.Errorf("capabilities: semantic read limit/offset outside bounds: %d/%d", limit, offset)
	}
	organization := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "organization", ID: strings.TrimPrefix(orgID, "org:")}
	if _, err := organization.OpenFGAObject(); err != nil {
		return fmt.Errorf("capabilities: invalid semantic organization: %w", err)
	}
	if clusterID != "" {
		clusterID = strings.TrimPrefix(clusterID, "cluster:")
		cluster := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "cluster", ID: clusterID}
		if _, err := cluster.OpenFGAObject(); err != nil {
			return fmt.Errorf("capabilities: invalid semantic cluster: %w", err)
		}
	}
	return nil
}

func semanticCandidateQuery(orgID, clusterID, exactID, queryFilter string, limit, offset int) (string, []any) {
	args := []any{orgID}
	where := []string{"cl.org_id = $1", "c.deleted_at IS NULL", "cl.state IN ('active','degraded','cordoned')", "c.kind <> 'cluster-metadata'"}
	if clusterID != "" {
		canonical := strings.TrimPrefix(clusterID, "cluster:")
		args = append(args, canonical, "cluster:"+canonical)
		where = append(where, fmt.Sprintf("(c.cluster_id = $%d OR c.cluster_id = $%d)", len(args)-1, len(args)))
	}
	query := `WITH live AS (
		SELECT c.id,c.cluster_id,c.kind,c.name,c."group",c.version,c.first_seen_at,c.last_seen_at,cl.org_id,cl.capability_checksum,
		       ROW_NUMBER() OVER (PARTITION BY c.cluster_id,c.kind,c."group",c.name ORDER BY c.version,c.id) AS version_rank
		FROM capabilities c JOIN clusters cl ON cl.id=c.cluster_id
		WHERE ` + strings.Join(where, " AND ") + `),
	candidates AS (SELECT id,cluster_id,kind,name,"group",version,first_seen_at,last_seen_at,org_id,capability_checksum FROM live WHERE version_rank=1)
	SELECT cluster_id,kind,name,"group",version,first_seen_at,last_seen_at,org_id,capability_checksum FROM candidates`
	displayName := `CASE WHEN "group" <> '' AND strpos(name,'.')=0 THEN name || '.' || "group" ELSE name END`
	var filters []string
	if queryFilter != "" {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(queryFilter)
		args = append(args, "%"+escaped+"%")
		filters = append(filters, fmt.Sprintf("(name ILIKE $%d OR %s ILIKE $%d)", len(args), displayName, len(args)))
	}
	if exactID != "" {
		args = append(args, exactID)
		filters = append(filters, fmt.Sprintf("'discovered:' || cluster_id || ':' || kind || '/' || %s = $%d", displayName, len(args)))
	}
	if len(filters) > 0 {
		query += ` WHERE ` + strings.Join(filters, " AND ")
	}
	query += ` ORDER BY cluster_id,kind,"group",name,version,id`
	args = append(args, limit, offset)
	query += fmt.Sprintf(" LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	return query, args
}

type semanticRow interface {
	Scan(dest ...any) error
}

func scanSemanticCandidate(row semanticRow, requestedOrg string) (*SemanticCandidate, error) {
	var (
		clusterID, capabilityKind, name, group, version, attestedOrg, checksum string
		firstSeen, lastSeen                                                    time.Time
	)
	if err := row.Scan(&clusterID, &capabilityKind, &name, &group, &version, &firstSeen, &lastSeen, &attestedOrg, &checksum); err != nil {
		return nil, err
	}
	if attestedOrg != requestedOrg {
		return nil, fmt.Errorf("capabilities: cross-organization discovery attestation %q for %q", attestedOrg, requestedOrg)
	}
	displayName := name
	if group != "" && !strings.Contains(displayName, ".") {
		displayName += "." + group
	}
	stableID := "discovered:" + clusterID + ":" + capabilityKind + "/" + displayName
	ref, err := iam.ProjectionResourceRef(requestedOrg, "catalog_item", stableID, iam.OwnershipOrganization)
	if err != nil {
		return nil, fmt.Errorf("capabilities: discovered projection attestation: %w", err)
	}
	canonicalClusterID := strings.TrimPrefix(clusterID, "cluster:")
	generation := lastSeen.UTC().Format(time.RFC3339Nano)
	if checksum != "" {
		generation = canonicalClusterID + "@" + checksum
	}
	kind := types.CapabilityKind(capabilityKind)
	item := types.CatalogItem{
		ID: stableID, Source: types.CatalogSourceDiscovered, Name: displayName, DisplayName: name,
		CapabilityRef:  &types.CapabilityRef{Kind: kind, Group: group, Name: name},
		ApprovalPolicy: types.ApprovalPolicyAuto, CreatedAt: firstSeen, SnapshotPresent: true,
	}
	return &SemanticCandidate{Item: item, Resource: ref, ClusterID: canonicalClusterID, SourceGeneration: generation}, nil
}
