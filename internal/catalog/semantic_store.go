package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/capabilities"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

const maxSemanticStoredRead = capabilities.MaxSemanticOffset + capabilities.MaxSemanticPageCandidates + 1

func (s *Store) getSemanticCandidate(ctx context.Context, q db.Querier, orgID, kind, stableID string) (*capabilities.SemanticCandidate, error) {
	if q == nil {
		return nil, errors.New("catalog: semantic querier is required")
	}
	if stableID == "" || !validSemanticKind(kind) {
		return nil, ErrItemNotFound
	}
	if err := validateSemanticOrganization(orgID); err != nil {
		return nil, err
	}
	query := `SELECT ` + itemCols + ` FROM catalog_items
		WHERE id=$2 AND snapshot_present=TRUE AND source<>'discovered' AND (org_id IS NULL OR org_id=$1) AND ` + semanticKindSQL(kind)
	candidate, err := scanSemanticStoredItem(q.QueryRow(ctx, query, orgID, stableID), orgID, kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrItemNotFound
	}
	if err != nil {
		return nil, err
	}
	return candidate, nil
}

func (s *Store) listSemanticCandidates(ctx context.Context, q db.Querier, orgID, kind string, opts types.CatalogListOptions, readLimit int) ([]capabilities.SemanticCandidate, error) {
	if q == nil {
		return nil, errors.New("catalog: semantic querier is required")
	}
	if !validSemanticKind(kind) || readLimit <= 0 || readLimit > maxSemanticStoredRead {
		return nil, fmt.Errorf("catalog: invalid semantic stored read kind/limit %s/%d", kind, readLimit)
	}
	if err := validateSemanticOrganization(orgID); err != nil {
		return nil, err
	}
	if opts.Source == string(types.CatalogSourceDiscovered) || (kind == "catalog_item" && opts.Source == string(types.CatalogSourceTemplate)) || (kind == "template" && opts.Source != "" && opts.Source != string(types.CatalogSourceTemplate)) {
		return []capabilities.SemanticCandidate{}, nil
	}
	args := []any{orgID}
	where := []string{"snapshot_present=TRUE", "source<>'discovered'", "(org_id IS NULL OR org_id=$1)", semanticKindSQL(kind)}
	if opts.Source != "" && kind != "template" {
		args = append(args, opts.Source)
		where = append(where, fmt.Sprintf("source=$%d", len(args)))
	}
	if opts.SourceID != "" {
		args = append(args, opts.SourceID)
		where = append(where, fmt.Sprintf("source_id=$%d", len(args)))
	}
	if opts.TrustTier != "" {
		args = append(args, opts.TrustTier)
		where = append(where, fmt.Sprintf("trust_tier=$%d", len(args)))
	}
	if opts.Category != "" {
		args = append(args, opts.Category)
		where = append(where, fmt.Sprintf("category=$%d", len(args)))
	}
	if opts.Query != "" {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(opts.Query)
		args = append(args, "%"+escaped+"%")
		where = append(where, fmt.Sprintf("(name ILIKE $%d OR display_name ILIKE $%d OR description ILIKE $%d)", len(args), len(args), len(args)))
	}
	args = append(args, readLimit)
	query := `SELECT ` + itemCols + ` FROM catalog_items WHERE ` + strings.Join(where, " AND ") + orderByClause(opts.Sort) + fmt.Sprintf(",id ASC LIMIT $%d", len(args))
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]capabilities.SemanticCandidate, 0)
	for rows.Next() {
		candidate, err := scanSemanticStoredItem(rows, orgID, kind)
		if err != nil {
			return nil, err
		}
		out = append(out, *candidate)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) semanticClusterRef(ctx context.Context, q db.Querier, orgID, clusterID string) (authz.ResourceRef, error) {
	if q == nil {
		return authz.ResourceRef{}, errors.New("catalog: semantic querier is required")
	}
	if err := validateSemanticOrganization(orgID); err != nil {
		return authz.ResourceRef{}, err
	}
	canonical := strings.TrimPrefix(clusterID, "cluster:")
	if canonical == "" {
		return authz.ResourceRef{}, ErrItemNotFound
	}
	rows, err := q.Query(ctx, `SELECT org_id,state FROM clusters WHERE id=$1 OR id=$2`, canonical, "cluster:"+canonical)
	if err != nil {
		return authz.ResourceRef{}, err
	}
	defer rows.Close()
	var attestations []string
	var state string
	for rows.Next() {
		var attestedOrg string
		if err := rows.Scan(&attestedOrg, &state); err != nil {
			return authz.ResourceRef{}, err
		}
		attestations = append(attestations, attestedOrg)
	}
	if err := rows.Err(); err != nil {
		return authz.ResourceRef{}, err
	}
	if len(attestations) == 0 || len(attestations) == 1 && (attestations[0] != orgID || !semanticUsableClusterState(state)) {
		return authz.ResourceRef{}, ErrItemNotFound
	}
	if len(attestations) != 1 {
		return authz.ResourceRef{}, fmt.Errorf("catalog: ambiguous cluster attestation %q", clusterID)
	}
	ref := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "cluster", ID: canonical}
	if _, err := ref.OpenFGAObject(); err != nil {
		return authz.ResourceRef{}, fmt.Errorf("catalog: invalid cluster attestation: %w", err)
	}
	return ref, nil
}

func validSemanticKind(kind string) bool { return kind == "catalog_item" || kind == "template" }

func semanticKindSQL(kind string) string {
	if kind == "template" {
		return "source='template'"
	}
	return "source<>'template'"
}

func validateSemanticOrganization(orgID string) error {
	ref := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "organization", ID: strings.TrimPrefix(orgID, "org:")}
	if _, err := ref.OpenFGAObject(); err != nil {
		return fmt.Errorf("catalog: invalid semantic organization: %w", err)
	}
	return nil
}

func semanticUsableClusterState(state string) bool {
	return state == "active" || state == "degraded" || state == "cordoned"
}

type semanticStoredRow interface {
	Scan(dest ...any) error
}

func scanSemanticStoredItem(row semanticStoredRow, orgID, kind string) (*capabilities.SemanticCandidate, error) {
	var item types.CatalogItem
	var storedOrg *string
	var capabilityRef json.RawMessage
	if err := row.Scan(&item.ID, &storedOrg, &item.Source, &item.SourceID, &item.TrustTier, &item.Unsigned, &item.Name, &item.DisplayName, &item.Description,
		&item.Category, &capabilityRef, &item.OCIRef, &item.ApprovalPolicy, &item.SourceFingerprint, &item.SourceGeneration, &item.SnapshotPresent, &item.CreatedAt); err != nil {
		return nil, err
	}
	ownership := iam.OwnershipPlatform
	if storedOrg != nil {
		if *storedOrg != orgID {
			return nil, fmt.Errorf("catalog: cross-organization stored attestation %q for %q", *storedOrg, orgID)
		}
		ownership = iam.OwnershipOrganization
		item.OrgID = *storedOrg
	}
	if len(capabilityRef) > 0 && string(capabilityRef) != "null" {
		var ref types.CapabilityRef
		if err := json.Unmarshal(capabilityRef, &ref); err != nil {
			return nil, fmt.Errorf("catalog: malformed stored capability attestation: %w", err)
		}
		item.CapabilityRef = &ref
	}
	resource, err := iam.ProjectionResourceRef(orgID, kind, item.ID, ownership)
	if err != nil {
		return nil, fmt.Errorf("catalog: stored projection attestation: %w", err)
	}
	generation := strconv.FormatInt(item.SourceGeneration, 10)
	if item.SourceID != "" {
		generation = item.SourceID + "@" + generation
	}
	return &capabilities.SemanticCandidate{Item: item, Resource: resource, SourceGeneration: generation}, nil
}
