package iam

import (
	"context"
	"fmt"
	"time"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/jackc/pgx/v5"
)

// ProjectionHashes are the complete desired-state hashes recorded by the
// existing Store projection-status contract.
type ProjectionHashes struct {
	Document    string
	Selector    string
	Publication string
}

func projectionHashes(compilation Compilation) ProjectionHashes {
	return ProjectionHashes{Document: compilation.DocumentHash, Selector: compilation.SelectorHash, Publication: compilation.PublicationHash}
}

func refreshProjectionDesired(ctx context.Context, store *Store, lease ProjectionLease, revision int64, hashes ProjectionHashes) error {
	tag, err := store.database.Pool.Exec(ctx, `UPDATE iam_projection_status SET
		desired_document_hash=$4,desired_selector_hash=$5,desired_publication_hash=$6,
		state='reconciling',last_error='',updated_at=now()
		WHERE org_id=$1 AND lock_owner=$2 AND lock_token::text=$3 AND lock_expires_at>now()
		  AND desired_policy_revision=$7`, lease.OrgID, lease.Owner, lease.Token,
		hashes.Document, hashes.Selector, hashes.Publication, revision)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return classifyProjectionDesiredFailure(ctx, store, lease)
	}
	return nil
}

func validateProjectionDesired(ctx context.Context, store *Store, lease ProjectionLease, revision int64, hashes ProjectionHashes) error {
	var valid bool
	if err := store.database.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM iam_projection_status
		WHERE org_id=$1 AND lock_owner=$2 AND lock_token::text=$3 AND lock_expires_at>now()
		  AND desired_policy_revision=$4 AND desired_document_hash=$5
		  AND desired_selector_hash=$6 AND desired_publication_hash=$7)`, lease.OrgID, lease.Owner, lease.Token,
		revision, hashes.Document, hashes.Selector, hashes.Publication).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return classifyProjectionDesiredFailure(ctx, store, lease)
	}
	return nil
}

func classifyProjectionDesiredFailure(ctx context.Context, store *Store, lease ProjectionLease) error {
	status, err := store.GetProjectionStatus(ctx, lease.OrgID)
	if err != nil {
		return err
	}
	if status.LockOwner != lease.Owner || status.LockToken != lease.Token || status.LockExpiresAt == nil || !status.LockExpiresAt.After(time.Now()) {
		return ErrProjectionLockLost
	}
	return ErrStaleRevision
}

type trackingCompilerResolver struct {
	inner        CompilerResolver
	attestations []ResourceAttestation
}

func (r *trackingCompilerResolver) ResolveIdentitySelection(ctx context.Context, orgID string, statement Statement) (StatementResolution, error) {
	resolved, err := r.inner.ResolveIdentitySelection(ctx, orgID, statement)
	if err == nil {
		r.attestations = append(r.attestations, resolved.Attestations...)
		r.attestations = append(r.attestations, resolved.Clusters...)
	}
	return resolved, err
}

func (r *trackingCompilerResolver) ResolvePublicationSelection(ctx context.Context, orgID string, statement ResourcePolicyStatement) (StatementResolution, error) {
	resolved, err := r.inner.ResolvePublicationSelection(ctx, orgID, statement)
	if err == nil {
		r.attestations = append(r.attestations, resolved.Attestations...)
		r.attestations = append(r.attestations, resolved.Clusters...)
	}
	return resolved, err
}

func (r *trackingCompilerResolver) LoadSubjectSnapshot(ctx context.Context, orgID string) (SubjectSnapshot, error) {
	return r.inner.LoadSubjectSnapshot(ctx, orgID)
}

func (r *trackingCompilerResolver) LoadStructuralParents(ctx context.Context, orgID string) ([]ResourceAttestation, error) {
	attestations, err := r.inner.LoadStructuralParents(ctx, orgID)
	if err == nil {
		r.attestations = append(r.attestations, attestations...)
	}
	return attestations, err
}

func loadProjectionCompilation(ctx context.Context, store *Store, compiler *Compiler, orgID string, resolverLimits ResolverLimits, maxScopeObjects int) (ProjectionCompilation, error) {
	tx, err := store.database.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return ProjectionCompilation{}, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM organizations WHERE id=$1`, orgID).Scan(&status); err != nil {
		return ProjectionCompilation{}, err
	}
	snapshot, err := store.readOrganizationSnapshot(ctx, tx, orgID, nil)
	if err != nil {
		return ProjectionCompilation{}, err
	}
	scope, err := loadProjectionScope(ctx, tx, orgID, maxScopeObjects)
	if err != nil {
		return ProjectionCompilation{}, err
	}
	var projected ProjectionCompilation
	switch status {
	case "active":
		resolver, err := NewSQLResourceResolver(tx, resolverLimits)
		if err != nil {
			return ProjectionCompilation{}, err
		}
		tracking := &trackingCompilerResolver{inner: resolver}
		compilation, err := compiler.Compile(ctx, snapshot, tracking)
		if err != nil {
			return ProjectionCompilation{}, err
		}
		projected, err = projectCompilation(compilation, tracking.attestations)
		if err != nil {
			return ProjectionCompilation{}, err
		}
		membership, err := loadProjectionMembership(ctx, tx, orgID, maxScopeObjects)
		if err != nil {
			return ProjectionCompilation{}, err
		}
		projected.Membership = membership
	case "deleting":
		compilation, err := emptyProjectionOrganization(snapshot)
		if err != nil {
			return ProjectionCompilation{}, err
		}
		projected, err = projectCompilation(compilation, nil)
		if err != nil {
			return ProjectionCompilation{}, err
		}
	default:
		return ProjectionCompilation{}, fmt.Errorf("%w: organization %s has non-projectable status %s", ErrInvalidCompilation, orgID, status)
	}
	projected.scope = scope
	fingerprint, err := projectionFingerprint(projected)
	if err != nil {
		return ProjectionCompilation{}, err
	}
	projected.fingerprint = fingerprint
	if err := tx.Commit(ctx); err != nil {
		return ProjectionCompilation{}, err
	}
	return projected, nil
}

func emptyProjectionOrganization(snapshot OrganizationSnapshot) (Compilation, error) {
	result := Compilation{OrgID: snapshot.OrgID, Revision: snapshot.Revision}
	var err error
	if result.DocumentHash, err = canonicalHash(struct{ Version, Kind, OrgID string }{"iam-empty-projection-v1", "document", snapshot.OrgID}); err != nil {
		return Compilation{}, err
	}
	if result.SelectorHash, err = canonicalHash(struct{ Version, Kind, OrgID string }{"iam-empty-projection-v1", "selector", snapshot.OrgID}); err != nil {
		return Compilation{}, err
	}
	if result.PublicationHash, err = canonicalHash(struct{ Version, Kind, OrgID string }{"iam-empty-projection-v1", "publication", snapshot.OrgID}); err != nil {
		return Compilation{}, err
	}
	return result, nil
}

func projectionFingerprint(projected ProjectionCompilation) (string, error) {
	return canonicalHash(struct {
		Version       string
		OrgID         string
		Revision      int64
		Hashes        ProjectionHashes
		Relationships []authz.Tuple
		Membership    []authz.Tuple
		Generations   map[string]string
	}{
		Version: "iam-projection-input-v1", OrgID: projected.OrgID, Revision: projected.Revision,
		Hashes: projectionHashes(projected.Compilation), Relationships: authz.CanonicalTuples(projected.Relationships),
		Membership: authz.CanonicalTuples(projected.Membership), Generations: projected.SourceGenerations,
	})
}

func loadProjectionMembership(ctx context.Context, tx pgx.Tx, orgID string, limit int) ([]authz.Tuple, error) {
	rows, err := tx.Query(ctx, `SELECT tm.user_id,tm.team_id FROM team_memberships tm
		JOIN teams t ON t.org_id=tm.org_id AND t.id=tm.team_id AND t.deleted_at IS NULL
		JOIN organization_members om ON om.org_id=tm.org_id AND om.user_id=tm.user_id AND om.removed_at IS NULL
		WHERE tm.org_id=$1 ORDER BY tm.team_id,tm.user_id LIMIT $2`, orgID, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var membership []authz.Tuple
	for rows.Next() {
		var userID, teamID string
		if err := rows.Scan(&userID, &teamID); err != nil {
			return nil, err
		}
		tuple, err := authz.MembershipTuple(userID, teamID)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid membership attestation: %v", ErrInvalidCompilation, err)
		}
		membership = append(membership, tuple)
		if len(membership) > limit {
			return nil, fmt.Errorf("%w: membership exceeds %d", ErrCompilerLimit, limit)
		}
	}
	return authz.CanonicalTuples(membership), rows.Err()
}

func listProjectionOrganizations(ctx context.Context, store *Store, after string, limit int) ([]string, error) {
	if limit <= 0 || limit > 1000 {
		return nil, fmt.Errorf("%w: organization page size must be between 1 and 1000", ErrCompilerLimit)
	}
	rows, err := store.database.Pool.Query(ctx, `SELECT id FROM organizations
		WHERE status='active' AND id>$1 ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var organizations []string
	for rows.Next() {
		var orgID string
		if err := rows.Scan(&orgID); err != nil {
			return nil, err
		}
		if _, err := organizationToken(orgID); err != nil {
			return nil, err
		}
		organizations = append(organizations, orgID)
	}
	return organizations, rows.Err()
}

func loadProjectionScope(ctx context.Context, tx pgx.Tx, orgID string, limit int) (projectionScope, error) {
	scope := projectionScope{Objects: map[string]struct{}{}, Teams: map[string]struct{}{}}
	organization, err := organizationToken(orgID)
	if err != nil {
		return projectionScope{}, err
	}
	scope.Objects["organization:"+organization] = struct{}{}
	teamRows, err := tx.Query(ctx, `SELECT id FROM teams WHERE org_id=$1 ORDER BY id LIMIT $2`, orgID, limit+1)
	if err != nil {
		return projectionScope{}, err
	}
	for teamRows.Next() {
		var id string
		if err := teamRows.Scan(&id); err != nil {
			teamRows.Close()
			return projectionScope{}, err
		}
		scope.Teams[id] = struct{}{}
		if len(scope.Teams) > limit {
			teamRows.Close()
			return projectionScope{}, fmt.Errorf("%w: team scope exceeds %d", ErrCompilerLimit, limit)
		}
	}
	teamRows.Close()
	if err := teamRows.Err(); err != nil {
		return projectionScope{}, err
	}
	registry := authz.CanonicalActionRegistry()
	for _, resource := range registry.Resources() {
		kind := resource.Kind
		if kind == "organization" || kind == "catalog_item" || kind == "template" {
			continue
		}
		query := ""
		if spec, ok := structuralQueryForKind(kind); ok {
			query = `SELECT ` + spec.idColumn + ` FROM ` + spec.table + ` WHERE ` + spec.orgColumn + `=$1 ORDER BY ` + spec.idColumn + ` LIMIT $2`
		} else {
			switch kind {
			case "cluster":
				query = `SELECT id FROM clusters WHERE org_id=$1 ORDER BY id LIMIT $2`
			case "resource_instance":
				query = `SELECT id FROM resource_instances WHERE org_id=$1 ORDER BY id LIMIT $2`
			case "resource_target":
				query = `SELECT id FROM resource_targets WHERE org_id=$1 ORDER BY id LIMIT $2`
			case "addon":
				query = `SELECT id FROM cluster_addons WHERE org_id=$1 ORDER BY id LIMIT $2`
			default:
				continue
			}
		}
		rows, err := tx.Query(ctx, query, orgID, limit+1)
		if err != nil {
			return projectionScope{}, fmt.Errorf("load %s projection scope: %w", kind, err)
		}
		for rows.Next() {
			var storedID string
			if err := rows.Scan(&storedID); err != nil {
				rows.Close()
				return projectionScope{}, err
			}
			ref := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: kind, ID: canonicalStoredResourceID(kind, storedID)}
			object, err := ref.OpenFGAObject()
			if err != nil {
				rows.Close()
				return projectionScope{}, fmt.Errorf("%w: invalid %s scope attestation: %v", ErrInvalidCompilation, kind, err)
			}
			scope.Objects[object] = struct{}{}
			if len(scope.Objects)+len(scope.Teams) > limit {
				rows.Close()
				return projectionScope{}, fmt.Errorf("%w: resource scope exceeds %d", ErrCompilerLimit, limit)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return projectionScope{}, err
		}
	}
	return scope, nil
}
