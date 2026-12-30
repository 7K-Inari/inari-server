package kubeproxy

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticTenantResolver resolves the canonical organization before kubectl authorization.
type SemanticTenantResolver interface {
	GetTenant(ctx context.Context, slug string) (*types.Organization, error)
}

// SemanticClusterResolver attests exact cluster ownership before kubectl authorization.
type SemanticClusterResolver interface {
	GetCluster(ctx context.Context, id string) (*types.Cluster, error)
}

// SemanticChecker performs fresh typed kubectl checks without raw OpenFGA objects.
type SemanticChecker struct {
	tenants  SemanticTenantResolver
	clusters SemanticClusterResolver
	authz    authz.SemanticAuthorizer
}

func NewSemanticChecker(tenants SemanticTenantResolver, clusters SemanticClusterResolver, az authz.SemanticAuthorizer) (*SemanticChecker, error) {
	if tenants == nil || clusters == nil || az == nil {
		return nil, errors.New("kubeproxy: semantic checker dependencies are required")
	}
	return &SemanticChecker{tenants: tenants, clusters: clusters, authz: az}, nil
}

func (c *SemanticChecker) Check(ctx context.Context, orgSlug, subject, clusterID string) (bool, error) {
	if c == nil || c.tenants == nil || c.clusters == nil || c.authz == nil {
		return false, errors.New("kubeproxy: semantic checker is not configured")
	}
	org, err := c.tenants.GetTenant(ctx, orgSlug)
	if err != nil {
		return false, err
	}
	if org == nil {
		return false, errors.New("kubeproxy: tenant resolver returned no organization")
	}
	cluster, err := c.clusters.GetCluster(ctx, clusterID)
	if err != nil {
		return false, err
	}
	if cluster == nil || cluster.OrgID != org.ID {
		return false, nil
	}
	resource := authz.ResourceRef{OrgID: authz.OrgID(org.ID), Kind: "cluster", ID: strings.TrimPrefix(clusterID, "cluster:")}
	if _, err := resource.OpenFGAObject(); err != nil {
		return false, fmt.Errorf("kubeproxy: invalid cluster resource: %w", err)
	}
	request := authz.CheckRequest{OrgID: authz.OrgID(org.ID), Subject: authz.Subject{OrgID: authz.OrgID(org.ID), UserID: subject}, Action: "clusters.kubectl", Resource: resource}
	if _, err := request.Subject.OpenFGAUser(); err != nil {
		return false, fmt.Errorf("kubeproxy: invalid kubectl subject: %w", err)
	}
	return c.authz.Check(ctx, request)
}

// NewSemanticProxyHandler selects the semantic authorization function while
// retaining all existing tunnel/protocol behavior.
func NewSemanticProxyHandler(cfg ProxyConfig, checker *SemanticChecker) (*ProxyHandler, error) {
	if checker == nil {
		return nil, errors.New("kubeproxy: semantic checker is required")
	}
	handler := NewProxyHandler(cfg)
	handler.authorize = checker.Check
	return handler, nil
}
