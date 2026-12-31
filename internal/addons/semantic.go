package addons

import (
	"context"
	"errors"
	"fmt"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/types"
)

const (
	semanticAddonDefaultLimit = 50
	semanticAddonMaxLimit     = 100
)

// SemanticCatalog enforces exact catalog use for adoption.
type SemanticCatalog interface {
	EnsureUsable(ctx context.Context, subject authz.Subject, orgID, clusterID, itemID string) error
}

// SemanticService applies typed checks to current addon and cluster rows.
type SemanticService struct {
	svc        *Service
	authorizer authz.SemanticAuthorizer
	catalog    SemanticCatalog
}

func NewSemanticService(svc *Service, authorizer authz.SemanticAuthorizer, catalog SemanticCatalog) (*SemanticService, error) {
	if svc == nil || svc.db == nil || svc.store == nil || authorizer == nil || catalog == nil {
		return nil, errors.New("addons: semantic service dependencies are required")
	}
	return &SemanticService{svc: svc, authorizer: authorizer, catalog: catalog}, nil
}

type SemanticListOptions struct {
	ClusterID string
	TeamIDs   []string
	Limit     int
	Cursor    string
}

type SemanticListPage struct {
	Addons     []AddonView
	NextCursor string
}

func (s *SemanticService) CheckAddon(ctx context.Context, subject authz.Subject, orgID, addonID string, action authz.Action) (*types.ClusterAddon, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, inventory.ErrAddonNotFound
	}
	addon, err := s.svc.Get(ctx, orgID, addonID)
	if err != nil {
		return nil, err
	}
	resource, err := iam.StructuralResourceRef(orgID, "addon", addon.ID)
	if err != nil {
		return nil, err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: action, Resource: resource})
	if err != nil {
		return nil, fmt.Errorf("addons: semantic addon check: %w", err)
	}
	if !allowed {
		return nil, inventory.ErrAddonNotFound
	}
	return addon, nil
}

func (s *SemanticService) CheckCluster(ctx context.Context, subject authz.Subject, orgID, clusterID string, action authz.Action) error {
	if subject.OrgID != authz.OrgID(orgID) {
		return inventory.ErrAddonNotFound
	}
	cluster, err := s.svc.clusters.GetCluster(ctx, clusterID)
	if err != nil || cluster.OrgID != orgID {
		return inventory.ErrAddonNotFound
	}
	resource, err := iam.StructuralResourceRef(orgID, "cluster", cluster.ID)
	if err != nil {
		return err
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: action, Resource: resource})
	if err != nil {
		return fmt.Errorf("addons: semantic cluster check: %w", err)
	}
	if !allowed {
		return inventory.ErrAddonNotFound
	}
	return nil
}

func (s *SemanticService) List(ctx context.Context, subject authz.Subject, orgID string, options SemanticListOptions) (*SemanticListPage, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, errors.New("addons: semantic subject organization mismatch")
	}
	if options.Limit == 0 {
		options.Limit = semanticAddonDefaultLimit
	}
	candidates, next, err := s.listSemanticCandidates(ctx, orgID, options.ClusterID, options.TeamIDs, options.Limit, options.Cursor)
	if err != nil {
		return nil, err
	}
	page := &SemanticListPage{Addons: []AddonView{}, NextCursor: next}
	if len(candidates) == 0 {
		return page, nil
	}
	clusterLabels := map[string]string{}
	if cluster, err := s.svc.clusters.GetCluster(ctx, options.ClusterID); err == nil {
		clusterLabels = cluster.Labels
	}
	repoCache := map[string]*types.TenantGitRepo{}
	filtered := make([]*types.ClusterAddon, 0, len(candidates))
	for _, addon := range candidates {
		if addon.IsFleet() && !matchSelector(addon.ClusterSelector, clusterLabels) {
			continue
		}
		if options.TeamIDs != nil && addon.RepoID != "" {
			repo, ok := repoCache[addon.RepoID]
			if !ok {
				repo, err = s.svc.store.GetGitRepo(ctx, s.svc.querier(), orgID, addon.RepoID)
				if errors.Is(err, inventory.ErrRepoNotFound) {
					continue
				}
				if err != nil {
					return nil, err
				}
				repoCache[addon.RepoID] = repo
			}
			visible := repo.Scope == types.GitRepoScopePlatform
			for _, team := range options.TeamIDs {
				visible = visible || team == repo.TeamID
			}
			if !visible {
				continue
			}
		}
		filtered = append(filtered, addon)
	}
	if len(filtered) == 0 {
		return page, nil
	}
	refs := make([]authz.ResourceRef, len(filtered))
	for i, addon := range filtered {
		refs[i], err = iam.StructuralResourceRef(orgID, "addon", addon.ID)
		if err != nil {
			return nil, err
		}
	}
	decisions, err := s.authorizer.BatchCheck(ctx, authz.BatchCheckRequest{
		OrgID: authz.OrgID(orgID), Subject: subject, Action: "addons.addons.read", ResourceKind: "addon", Candidates: refs,
	})
	if err != nil {
		return nil, err
	}
	if len(decisions) != len(filtered) {
		return nil, errors.New("addons: semantic BatchCheck returned an incomplete page")
	}
	allowed := make([]*types.ClusterAddon, 0, len(filtered))
	items := map[string]bool{}
	for i, decision := range decisions {
		if decision.Resource != refs[i] {
			return nil, errors.New("addons: semantic BatchCheck changed candidate ordering")
		}
		if decision.Allowed {
			allowed = append(allowed, filtered[i])
			items[filtered[i].CatalogItem] = true
		}
	}
	versions := map[string][]string{}
	for itemID := range items {
		rows, err := s.svc.catalog.ListVersions(ctx, itemID)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			versions[itemID] = append(versions[itemID], row.Version)
		}
	}
	for _, addon := range allowed {
		page.Addons = append(page.Addons, AddonView{ClusterAddon: *addon, AvailableVersions: versions[addon.CatalogItem]})
	}
	return page, nil
}
