package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/resourcetargets"
	"github.com/7K-Inari/inari-server/internal/types"
)

// SemanticCatalog enforces identity and publication independently for deploy use.
type SemanticCatalog interface {
	EnsureUsable(ctx context.Context, subject authz.Subject, orgID, clusterID, itemID string) error
}

// NewSemanticService clones a configured service and selects only ModelV2 PEPs.
func NewSemanticService(svc *Service, authorizer authz.SemanticAuthorizer, catalog SemanticCatalog) (*Service, error) {
	if svc == nil || authorizer == nil || catalog == nil {
		return nil, errors.New("orchestrator: semantic service dependencies are required")
	}
	clone := *svc
	clone.orgPermissions = nil
	clone.semanticAuthz = authorizer
	clone.semanticCatalog = catalog
	return &clone, nil
}

func (s *Service) authorizeSemanticInstance(ctx context.Context, orgID, requester, instanceID string, action authz.Action) error {
	if s.semanticAuthz == nil {
		return errors.New("orchestrator: semantic authorizer is not configured")
	}
	instance, err := s.instances.Get(ctx, s.db.Pool, instanceID)
	if err != nil {
		return err
	}
	if instance.OrgID != orgID {
		return inventory.ErrInstanceNotFound
	}
	resource, err := iam.StructuralResourceRef(orgID, "resource_instance", instance.ID)
	if err != nil {
		return err
	}
	allowed, err := s.semanticAuthz.Check(ctx, authz.CheckRequest{
		OrgID: authz.OrgID(orgID), Subject: authz.Subject{OrgID: authz.OrgID(orgID), UserID: strings.TrimPrefix(requester, "user:")},
		Action: action, Resource: resource,
	})
	if err != nil {
		return fmt.Errorf("orchestrator: semantic instance %s check: %w", action, err)
	}
	if !allowed {
		return ErrDeploymentPermissionDenied
	}
	return nil
}

func (s *Service) authorizeResumeInstance(ctx context.Context, orgID, requester, instanceID string, action authz.Action) error {
	if s.semanticAuthz != nil {
		return s.authorizeSemanticInstance(ctx, orgID, requester, instanceID, action)
	}
	return s.authorizeResume(ctx, orgID, requester)
}

func (s *Service) authorizeApprovalResume(ctx context.Context, request *types.ApprovalRequest) error {
	if s.semanticAuthz != nil {
		if request.InstanceID == "" {
			// New deploys authorize the exact target during ActionProvision resolution below.
			return nil
		}
		return s.authorizeSemanticInstance(ctx, request.OrgID, request.Requester, request.InstanceID, "resource_instances.update")
	}
	return s.authorizeResume(ctx, request.OrgID, request.Requester)
}

func (s *Service) resolveDeploymentClusterForCreate(ctx context.Context, orgID, clusterID, subject string, create bool) (*types.Cluster, error) {
	action := resourcetargets.ActionUse
	if create && s.semanticAuthz != nil {
		action = resourcetargets.ActionProvision
	}
	return s.resolveDeploymentClusterAction(ctx, orgID, clusterID, subject, action)
}

func (s *Service) ensureCatalogUse(ctx context.Context, orgID, clusterID, itemID, requester string) error {
	if s.semanticAuthz == nil {
		return s.catalog.EnsureVisible(ctx, orgID, clusterID, itemID)
	}
	if s.semanticCatalog == nil {
		return errors.New("orchestrator: semantic catalog is not configured")
	}
	return s.semanticCatalog.EnsureUsable(ctx, authz.Subject{OrgID: authz.OrgID(orgID), UserID: strings.TrimPrefix(requester, "user:")}, orgID, clusterID, itemID)
}
