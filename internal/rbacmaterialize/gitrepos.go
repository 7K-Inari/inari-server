package rbacmaterialize

import (
	"context"
	"errors"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/types"
)

// inventoryGitRepos adapts inventory.Store to the sole GitRepos registry seam:
// the default row targets the baseline write; team rows feed optional writes.
type inventoryGitRepos struct {
	db    *db.DB
	store *inventory.Store
}

// NewInventoryGitRepos wires the production GitRepos implementation.
func NewInventoryGitRepos(database *db.DB, store *inventory.Store) GitRepos {
	return &inventoryGitRepos{db: database, store: store}
}

func (a *inventoryGitRepos) GetDefaultGitRepo(ctx context.Context, orgID string) (*types.TenantGitRepo, error) {
	row, err := a.store.GetDefaultGitRepo(ctx, a.db.Pool, orgID)
	if errors.Is(err, inventory.ErrRepoNotFound) {
		return nil, nil
	}
	return row, err
}

func (a *inventoryGitRepos) ListTeamGitRepos(ctx context.Context, orgID string) ([]*types.TenantGitRepo, error) {
	all, err := a.store.ListGitRepos(ctx, a.db.Pool, orgID, nil)
	if err != nil {
		return nil, err
	}
	out := make([]*types.TenantGitRepo, 0, len(all))
	for _, r := range all {
		if r.Scope == types.GitRepoScopeTeam && r.TeamID != "" {
			out = append(out, r)
		}
	}
	return out, nil
}

type clusterBaselineRepoStore interface {
	ListClusterBaselineRepos(ctx context.Context, q db.Querier, orgID string) (map[string]*types.TenantGitRepo, error)
}

type clusterBaselineRepoStoreFunc func(ctx context.Context, q db.Querier, orgID string) (map[string]*types.TenantGitRepo, error)

func (f clusterBaselineRepoStoreFunc) ListClusterBaselineRepos(ctx context.Context, q db.Querier, orgID string) (map[string]*types.TenantGitRepo, error) {
	return f(ctx, q, orgID)
}

type inventoryClusterGitRepos struct {
	db    *db.DB
	store clusterBaselineRepoStore
}

// NewInventoryClusterGitRepos resolves each exact cluster's bound-or-default repository.
func NewInventoryClusterGitRepos(database *db.DB, store *inventory.Store) ClusterGitRepoResolver {
	return &inventoryClusterGitRepos{db: database, store: store}
}

func (a *inventoryClusterGitRepos) ResolveClusterGitRepo(ctx context.Context, orgID, clusterID string) (*types.TenantGitRepo, error) {
	repos, err := a.store.ListClusterBaselineRepos(ctx, a.db.Pool, orgID)
	if err != nil {
		return nil, err
	}
	return repos[clusterID], nil
}
