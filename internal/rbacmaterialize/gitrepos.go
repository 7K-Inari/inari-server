package rbacmaterialize

import (
	"context"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/types"
)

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
