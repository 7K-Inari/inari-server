package tenancy

import (
	"context"
	"errors"
	"strings"

	"github.com/7K-Inari/inari-server/internal/iam"
)

// CuratorGroupMemberLister reads the dedicated platform curator group's current
// membership. It is intentionally unrelated to tenant Roles and break glass.
type CuratorGroupMemberLister interface {
	ListGroupMembers(ctx context.Context, groupPath string) ([]string, error)
}

type platformCuratorProvider struct {
	members CuratorGroupMemberLister
	group   string
}

func NewPlatformCuratorProvider(members CuratorGroupMemberLister, group string) (iam.PlatformCuratorChecker, error) {
	if members == nil {
		return nil, errors.New("tenancy: platform curator group reader is required")
	}
	group = strings.TrimSpace(group)
	if group == "" {
		return nil, errors.New("tenancy: platform curator group is required")
	}
	return &platformCuratorProvider{members: members, group: group}, nil
}

func (p *platformCuratorProvider) IsPlatformCatalogCurator(ctx context.Context, userID string) (bool, error) {
	if p == nil || p.members == nil || p.group == "" || strings.TrimSpace(userID) == "" {
		return false, errors.New("tenancy: platform curator check is not configured")
	}
	// Deliberately fresh on every platform-owned write. No tenant Role,
	// organization claim, platform-admin group, or superuser check is consulted.
	members, err := p.members.ListGroupMembers(ctx, p.group)
	if err != nil {
		return false, err
	}
	for _, member := range members {
		if member == userID {
			return true, nil
		}
	}
	return false, nil
}

var _ iam.PlatformCuratorChecker = (*platformCuratorProvider)(nil)
