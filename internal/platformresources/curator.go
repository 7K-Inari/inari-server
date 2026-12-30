package platformresources

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/7K-Inari/inari-server/internal/iam"
)

// GroupMemberLister reads current realm-group membership.
type GroupMemberLister interface {
	ListGroupMembers(ctx context.Context, groupPath string) ([]string, error)
}

// PlatformCatalogCuratorConfig keeps curation separate from every administrative fallback.
type PlatformCatalogCuratorConfig struct {
	Group                 string
	PlatformAdminGroup    string
	PlatformOperatorGroup string
	BreakGlassGroup       string
}

// PlatformCatalogCuratorProvider evaluates fresh dedicated curator membership.
type PlatformCatalogCuratorProvider struct {
	members GroupMemberLister
	group   string
}

func NewPlatformCatalogCuratorProvider(members GroupMemberLister, cfg PlatformCatalogCuratorConfig) (*PlatformCatalogCuratorProvider, error) {
	if members == nil {
		return nil, errors.New("platformresources: curator group member provider is required")
	}
	groups := []string{cfg.Group, cfg.PlatformAdminGroup, cfg.PlatformOperatorGroup, cfg.BreakGlassGroup}
	for _, group := range groups {
		if err := validateCuratorGroup(group); err != nil {
			return nil, err
		}
	}
	for _, reserved := range []string{cfg.PlatformAdminGroup, cfg.PlatformOperatorGroup, cfg.BreakGlassGroup} {
		if cfg.Group == reserved {
			return nil, fmt.Errorf("platformresources: curator group %q aliases a reserved administrative group", cfg.Group)
		}
	}
	return &PlatformCatalogCuratorProvider{members: members, group: cfg.Group}, nil
}

func validateCuratorGroup(group string) error {
	// Keycloak resolves strings.Trim(path, "/"). Require that canonical form up
	// front so a reserved administrative group cannot recur as a slash alias.
	if group == "" || strings.Trim(group, "/") != group || strings.Contains(group, "//") || strings.TrimSpace(group) != group || strings.ContainsAny(group, "\x00\r\n\t") {
		return errors.New("platformresources: curator and reserved groups must be non-empty canonical Keycloak paths")
	}
	return nil
}

func (p *PlatformCatalogCuratorProvider) IsPlatformCatalogCurator(ctx context.Context, userID string) (bool, error) {
	if p == nil || p.members == nil || p.group == "" {
		return false, errors.New("platformresources: curator provider is not configured")
	}
	if userID == "" {
		return false, nil
	}
	members, err := p.members.ListGroupMembers(ctx, p.group)
	if err != nil {
		return false, fmt.Errorf("platformresources: read fresh curator membership: %w", err)
	}
	for _, member := range members {
		if member == userID {
			return true, nil
		}
	}
	return false, nil
}

var _ iam.PlatformCuratorChecker = (*PlatformCatalogCuratorProvider)(nil)
