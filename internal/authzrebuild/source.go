package authzrebuild

import (
	"context"

	"github.com/7K-Inari/inari-server/internal/types"
)

// RelationalSource reads the PostgreSQL portion of a projection snapshot.
type RelationalSource interface {
	LoadPostgreSQL(ctx context.Context) (Snapshot, error)
}

// KeycloakReader is the narrow existing Admin API membership seam.
type KeycloakReader interface {
	ListGroupMemberUsers(ctx context.Context, groupPath string) ([]*types.User, error)
	ListGroupMembers(ctx context.Context, groupPath string) ([]string, error)
}

// CompositeSource loads relational state before fetching only the required
// Keycloak groups.
type CompositeSource struct {
	relational    RelationalSource
	keycloak      KeycloakReader
	platformGroup string
}

func NewSource(relational RelationalSource, keycloak KeycloakReader, platformGroup string) *CompositeSource {
	return &CompositeSource{relational: relational, keycloak: keycloak, platformGroup: platformGroup}
}

func (s *CompositeSource) LoadSnapshot(ctx context.Context) (Snapshot, error) {
	snapshot, err := s.relational.LoadPostgreSQL(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	return loadKeycloak(ctx, snapshot, s.keycloak, s.platformGroup)
}
