package rbacmaterialize

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
	"github.com/7K-Inari/inari-server/internal/types"
)

type semanticClusterListerFunc func(ctx context.Context, orgID string) ([]types.Cluster, error)

func (f semanticClusterListerFunc) ListClusters(ctx context.Context, orgID string) ([]types.Cluster, error) {
	return f(ctx, orgID)
}

type semanticGrantReaderFunc func(ctx context.Context, orgID, clusterID string) ([]iam.ClusterAccessGrant, error)

func (f semanticGrantReaderFunc) ListClusterAccessGrants(ctx context.Context, orgID, clusterID string) ([]iam.ClusterAccessGrant, error) {
	return f(ctx, orgID, clusterID)
}

type semanticRepoResolverFunc func(ctx context.Context, orgID, clusterID string) (*types.TenantGitRepo, error)

func (f semanticRepoResolverFunc) ResolveClusterGitRepo(ctx context.Context, orgID, clusterID string) (*types.TenantGitRepo, error) {
	return f(ctx, orgID, clusterID)
}

func TestSemanticHandlerEventTypesExcludeLegacyRoles(t *testing.T) {
	handler, err := NewSemanticHandler(&fakeTenancy{}, semanticClusterListerFunc(func(context.Context, string) ([]types.Cluster, error) { return nil, nil }), semanticGrantReaderFunc(func(context.Context, string, string) ([]iam.ClusterAccessGrant, error) { return nil, nil }), gitprovider.NewFake(), nil)
	if err != nil {
		t.Fatal(err)
	}
	events := handler.EventTypes()
	for _, eventType := range events {
		if eventType == types.EventRoleCreated || eventType == types.EventRoleUpdated || eventType == types.EventRoleDeleted || eventType == types.EventRBACMappingsUpdated {
			t.Errorf("legacy role event %q remains in semantic subscriptions", eventType)
		}
	}
	found := false
	for _, eventType := range events {
		found = found || eventType == iam.EventClusterAccessGrantsChanged
	}
	if !found {
		t.Fatal("native grant change event is not subscribed")
	}
}

func TestSemanticHandlerCommitsExactClusterAndSkipsUnchangedReplay(t *testing.T) {
	git := &countingGit{Fake: gitprovider.NewFake()}
	tenancyService := &fakeTenancy{org: &types.Organization{ID: "org:1", Slug: "acme", Status: "active"}, teams: semanticNativeTeams()}
	clusters := semanticClusterListerFunc(func(context.Context, string) ([]types.Cluster, error) {
		return []types.Cluster{{ID: "cluster-1", OrgID: "org:1"}}, nil
	})
	grants := semanticGrantReaderFunc(func(_ context.Context, orgID, clusterID string) ([]iam.ClusterAccessGrant, error) {
		return []iam.ClusterAccessGrant{{ID: "grant-1", OrgID: orgID, ClusterID: clusterID, TeamID: "team-1", Profile: iam.ClusterAccessAdmin, State: iam.GrantConfirmed}}, nil
	})
	handler, err := NewSemanticHandler(tenancyService, clusters, grants, git, nil)
	if err != nil {
		t.Fatal(err)
	}
	handler.WithClusterGitRepos(semanticRepoResolverFunc(func(context.Context, string, string) (*types.TenantGitRepo, error) {
		return &types.TenantGitRepo{Repo: "cluster-repo", BaseBranch: "main", CommitPolicy: types.CommitPolicyDirect}, nil
	}))
	ev := event(t, iam.EventClusterAccessGrantsChanged, map[string]any{"orgId": "org:1", "clusterId": "cluster-1"})
	if err := handler.Handle(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	files := git.Files("cluster-repo", "main")
	bindings := files[ClusterRoleBindingsPath]
	if !strings.Contains(bindings, "tenant-acme-admins-admin") || !strings.Contains(bindings, "/tenant-acme/admins") {
		t.Errorf("exact confirmed binding missing:\n%s", bindings)
	}
	if _, exists := files[RootAppPath]; !exists {
		t.Error("root app was not seeded")
	}
	if git.commits != 1 {
		t.Errorf("initial commits = %d, want 1", git.commits)
	}
	if err := handler.Handle(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if git.commits != 1 {
		t.Errorf("unchanged replay commits = %d, want still 1", git.commits)
	}
}

func TestSemanticHandlerRejectsSharedRepositoryConflictBeforeWrites(t *testing.T) {
	git := &countingGit{Fake: gitprovider.NewFake()}
	tenancyService := &fakeTenancy{org: &types.Organization{ID: "org:1", Slug: "acme", Status: "active"}, teams: semanticNativeTeams()}
	clusters := semanticClusterListerFunc(func(context.Context, string) ([]types.Cluster, error) {
		return []types.Cluster{{ID: "cluster-1", OrgID: "org:1"}, {ID: "cluster-2", OrgID: "org:1"}}, nil
	})
	grants := semanticGrantReaderFunc(func(_ context.Context, orgID, clusterID string) ([]iam.ClusterAccessGrant, error) {
		profile := iam.ClusterAccessAdmin
		if clusterID == "cluster-2" {
			profile = iam.ClusterAccessViewer
		}
		return []iam.ClusterAccessGrant{{ID: "grant-" + clusterID, OrgID: orgID, ClusterID: clusterID, TeamID: "team-1", Profile: profile, State: iam.GrantConfirmed}}, nil
	})
	handler, err := NewSemanticHandler(tenancyService, clusters, grants, git, nil)
	if err != nil {
		t.Fatal(err)
	}
	handler.WithClusterGitRepos(semanticRepoResolverFunc(func(context.Context, string, string) (*types.TenantGitRepo, error) {
		return &types.TenantGitRepo{Repo: "shared-repo", BaseBranch: "main", CommitPolicy: types.CommitPolicyDirect}, nil
	}))
	ev := event(t, types.EventTeamCreated, map[string]any{"orgId": "org:1"})
	if err := handler.Handle(context.Background(), ev); err == nil || !strings.Contains(err.Error(), "conflicting desired state") {
		t.Fatalf("shared repository conflict error = %v", err)
	}
	if git.commits != 0 {
		t.Errorf("conflicting render committed %d times", git.commits)
	}
}

func TestSemanticHandlerDeduplicatesIdenticalSharedRepositoryState(t *testing.T) {
	git := &countingGit{Fake: gitprovider.NewFake()}
	tenancyService := &fakeTenancy{org: &types.Organization{ID: "org:1", Slug: "acme", Status: "active"}, teams: semanticNativeTeams()}
	clusters := semanticClusterListerFunc(func(context.Context, string) ([]types.Cluster, error) {
		return []types.Cluster{{ID: "cluster-1", OrgID: "org:1"}, {ID: "cluster-2", OrgID: "org:1"}}, nil
	})
	grants := semanticGrantReaderFunc(func(context.Context, string, string) ([]iam.ClusterAccessGrant, error) { return nil, nil })
	handler, err := NewSemanticHandler(tenancyService, clusters, grants, git, nil)
	if err != nil {
		t.Fatal(err)
	}
	handler.WithClusterGitRepos(semanticRepoResolverFunc(func(context.Context, string, string) (*types.TenantGitRepo, error) {
		return &types.TenantGitRepo{Repo: "shared-repo", BaseBranch: "main", CommitPolicy: types.CommitPolicyDirect}, nil
	}))
	if err := handler.Handle(context.Background(), event(t, types.EventTeamCreated, map[string]any{"orgId": "org:1"})); err != nil {
		t.Fatal(err)
	}
	if git.commits != 1 {
		t.Errorf("identical shared-state commits = %d, want one deduplicated commit", git.commits)
	}
}

func TestInventoryClusterGitReposPropagatesUnresolvedSelection(t *testing.T) {
	resolver := &inventoryClusterGitRepos{db: &db.DB{}, store: clusterBaselineRepoStoreFunc(func(context.Context, db.Querier, string) (map[string]*types.TenantGitRepo, error) {
		return nil, inventory.ErrRepoNotFound
	})}
	row, err := resolver.ResolveClusterGitRepo(context.Background(), "org:1", "cluster-1")
	if !errors.Is(err, inventory.ErrRepoNotFound) || row != nil {
		t.Fatalf("unresolved selection = row %#v, err %v; want ErrRepoNotFound and no fallback row", row, err)
	}

	resolver.store = clusterBaselineRepoStoreFunc(func(context.Context, db.Querier, string) (map[string]*types.TenantGitRepo, error) {
		return map[string]*types.TenantGitRepo{}, nil
	})
	row, err = resolver.ResolveClusterGitRepo(context.Background(), "org:1", "cluster-1")
	if err != nil || row != nil {
		t.Fatalf("ordinary absent row = %#v, %v; want nil,nil for convention fallback", row, err)
	}
}

func TestSemanticHandlerRepositoryResolutionFailureIsNotFallback(t *testing.T) {
	git := &countingGit{Fake: gitprovider.NewFake()}
	handler, err := NewSemanticHandler(
		&fakeTenancy{org: &types.Organization{ID: "org:1", Slug: "acme", Status: "active"}, teams: semanticNativeTeams()},
		semanticClusterListerFunc(func(context.Context, string) ([]types.Cluster, error) {
			return []types.Cluster{{ID: "cluster-1", OrgID: "org:1"}}, nil
		}),
		semanticGrantReaderFunc(func(context.Context, string, string) ([]iam.ClusterAccessGrant, error) { return nil, nil }),
		git,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	resolverErr := errors.New("inventory unavailable")
	handler.WithClusterGitRepos(semanticRepoResolverFunc(func(context.Context, string, string) (*types.TenantGitRepo, error) { return nil, resolverErr }))
	if err := handler.Handle(context.Background(), event(t, types.EventTeamCreated, map[string]any{"orgId": "org:1"})); !errors.Is(err, resolverErr) {
		t.Fatalf("repository resolution error = %v, want %v", err, resolverErr)
	}
	if git.commits != 0 {
		t.Errorf("resolver failure committed %d times", git.commits)
	}
}
