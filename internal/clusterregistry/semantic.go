package clusterregistry

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/7K-Inari/inari-server/internal/authn"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/httpserver"
	"github.com/7K-Inari/inari-server/internal/orgauth"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/types"
)

const semanticClusterPageSize = 100

// ClusterCursor identifies the last SQL cluster candidate before IAM filtering.
type ClusterCursor struct {
	CreatedAt time.Time
	ID        string
}

// ClusterPage is one bounded candidate-first authorized cluster page.
type ClusterPage struct {
	Clusters   []types.Cluster
	NextCursor *ClusterCursor
}

type semanticClusterAccess struct {
	svc        *Service
	tenants    TenantResolver
	authz      authz.SemanticAuthorizer
	getCluster func(ctx context.Context, id string) (*types.Cluster, error)
}

func semanticClusterResourceID(clusterID string) string {
	return strings.TrimPrefix(clusterID, "cluster:")
}

func semanticClusterRequest(orgID, subject, clusterID string, action authz.Action) (authz.CheckRequest, error) {
	resource := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "cluster", ID: semanticClusterResourceID(clusterID)}
	if _, err := resource.OpenFGAObject(); err != nil {
		return authz.CheckRequest{}, fmt.Errorf("clusterregistry: invalid cluster resource: %w", err)
	}
	request := authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: authz.Subject{OrgID: authz.OrgID(orgID), UserID: subject}, Action: action, Resource: resource}
	if _, err := request.Subject.OpenFGAUser(); err != nil {
		return authz.CheckRequest{}, fmt.Errorf("clusterregistry: invalid cluster subject: %w", err)
	}
	if _, err := authz.CanonicalActionRegistry().IdentityRelation(string(action), resource.Kind); err != nil {
		return authz.CheckRequest{}, fmt.Errorf("clusterregistry: invalid cluster action: %w", err)
	}
	return request, nil
}

func (a *semanticClusterAccess) Register(ctx context.Context, slug, clusterID string) (*types.Organization, *authn.Identity, error) {
	if a == nil || a.authz == nil {
		return nil, nil, errors.New("clusterregistry: semantic access is not configured")
	}
	org, id, err := orgauth.AuthorizeSemantic(ctx, a.tenants, a.authz, slug, "clusters.register")
	if err != nil {
		return nil, nil, err
	}
	if clusterID != "" {
		if err := a.requireOrgCluster(ctx, org.ID, clusterID); err != nil {
			return nil, nil, err
		}
	}
	return org, id, nil
}

func (a *semanticClusterAccess) authorizeExact(ctx context.Context, slug, clusterID string, action authz.Action) (*types.Organization, *authn.Identity, error) {
	id := httpserver.IdentityFromContext(ctx)
	if id == nil {
		return nil, nil, huma.Error401Unauthorized("unauthenticated")
	}
	if !id.MemberOf(slug) {
		return nil, nil, huma.Error403Forbidden("not a member of this organization")
	}
	if a == nil || a.tenants == nil || a.authz == nil {
		return nil, nil, errors.New("clusterregistry: semantic access is not configured")
	}
	org, err := a.tenants.GetTenant(ctx, slug)
	if errors.Is(err, tenancy.ErrOrgNotFound) {
		return nil, nil, huma.Error404NotFound("organization not found")
	}
	if err != nil {
		return nil, nil, err
	}
	if err := a.requireOrgCluster(ctx, org.ID, clusterID); err != nil {
		return nil, nil, err
	}
	request, err := semanticClusterRequest(org.ID, id.Subject, clusterID, action)
	if err != nil {
		return nil, nil, err
	}
	allowed, err := a.authz.Check(ctx, request)
	if err != nil {
		return nil, nil, err
	}
	if !allowed {
		return nil, nil, huma.Error403Forbidden("insufficient permissions")
	}
	return org, id, nil
}

func (a *semanticClusterAccess) requireOrgCluster(ctx context.Context, orgID, clusterID string) error {
	getCluster := a.getCluster
	if getCluster == nil {
		if a.svc == nil {
			return errors.New("clusterregistry: cluster source is not configured")
		}
		getCluster = a.svc.GetCluster
	}
	cluster, err := getCluster(ctx, clusterID)
	if errors.Is(err, ErrClusterNotFound) {
		return huma.Error404NotFound("cluster not found")
	}
	if err != nil {
		return err
	}
	if cluster == nil || cluster.OrgID != orgID {
		return huma.Error404NotFound("cluster not found")
	}
	return nil
}

func (a *semanticClusterAccess) Read(ctx context.Context, slug, clusterID string) (*types.Organization, *authn.Identity, error) {
	return a.authorizeExact(ctx, slug, clusterID, "clusters.clusters.read")
}

func (a *semanticClusterAccess) Cordon(ctx context.Context, slug, clusterID string) (*types.Organization, *authn.Identity, error) {
	return a.authorizeExact(ctx, slug, clusterID, "clusters.clusters.cordon")
}

func (a *semanticClusterAccess) Decommission(ctx context.Context, slug, clusterID string) (*types.Organization, *authn.Identity, error) {
	return a.authorizeExact(ctx, slug, clusterID, "clusters.clusters.decommission")
}

func (a *semanticClusterAccess) Review(ctx context.Context, slug, clusterID string) (*types.Organization, *authn.Identity, error) {
	return a.authorizeExact(ctx, slug, clusterID, "clusters.access_grants.review")
}

func (a *semanticClusterAccess) Confirm(ctx context.Context, slug, clusterID string) (*types.Organization, *authn.Identity, error) {
	return a.authorizeExact(ctx, slug, clusterID, "clusters.access_grants.confirm")
}

func (a *semanticClusterAccess) Manage(ctx context.Context, slug, clusterID string) (*types.Organization, *authn.Identity, error) {
	return a.authorizeExact(ctx, slug, clusterID, "clusters.access_grants.manage")
}

func (a *semanticClusterAccess) List(ctx context.Context, slug string) (*types.Organization, *authn.Identity, error) {
	id := httpserver.IdentityFromContext(ctx)
	if id == nil {
		return nil, nil, huma.Error401Unauthorized("unauthenticated")
	}
	if !id.MemberOf(slug) {
		return nil, nil, huma.Error403Forbidden("not a member of this organization")
	}
	if a == nil || a.tenants == nil {
		return nil, nil, errors.New("clusterregistry: semantic tenant resolver is not configured")
	}
	org, err := a.tenants.GetTenant(ctx, slug)
	if errors.Is(err, tenancy.ErrOrgNotFound) {
		return nil, nil, huma.Error404NotFound("organization not found")
	}
	if err != nil {
		return nil, nil, err
	}
	return org, id, nil
}

func (s *Service) ListClusterPage(ctx context.Context, orgID, subject string, after *ClusterCursor, limit int) (ClusterPage, error) {
	if s.semanticAuthz == nil {
		return ClusterPage{}, errors.New("clusterregistry: semantic authorization is not configured")
	}
	if limit == 0 {
		limit = semanticClusterPageSize
	}
	candidates, next, err := s.store.ListClusterCandidates(ctx, s.db.Pool, orgID, after, limit)
	if err != nil {
		return ClusterPage{}, err
	}
	page := ClusterPage{Clusters: []types.Cluster{}, NextCursor: next}
	if len(candidates) == 0 {
		return page, nil
	}
	refs := make([]authz.ResourceRef, 0, len(candidates))
	for _, cluster := range candidates {
		if cluster.OrgID != orgID {
			return ClusterPage{}, errors.New("clusterregistry: candidate organization mismatch")
		}
		refs = append(refs, authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "cluster", ID: semanticClusterResourceID(cluster.ID)})
	}
	decisions, err := s.semanticAuthz.BatchCheck(ctx, authz.BatchCheckRequest{
		OrgID: authz.OrgID(orgID), Subject: authz.Subject{OrgID: authz.OrgID(orgID), UserID: subject},
		Action: "clusters.clusters.read", ResourceKind: "cluster", Candidates: refs,
	})
	if err != nil {
		return ClusterPage{}, err
	}
	if len(decisions) != len(candidates) {
		return ClusterPage{}, errors.New("clusterregistry: incomplete semantic cluster decision page")
	}
	for index, decision := range decisions {
		if decision.Resource != refs[index] {
			return ClusterPage{}, errors.New("clusterregistry: semantic cluster decision ordering changed")
		}
		if decision.Allowed {
			page.Clusters = append(page.Clusters, candidates[index])
		}
	}
	return page, nil
}
