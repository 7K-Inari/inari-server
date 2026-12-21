package authzrebuild

import (
	"context"
	"fmt"
)

// loadKeycloak fills only the membership facts that are present in the
// relational snapshot. Calls are intentionally bounded to one at a time, which
// also avoids holding a database transaction or connection during Admin API
// work. Dependency failures never become empty membership.
func loadKeycloak(ctx context.Context, snapshot Snapshot, reader KeycloakReader, platformGroup string) (Snapshot, error) {
	if platformGroup == "" {
		return Snapshot{}, fmt.Errorf("authzrebuild: platform admin group is required")
	}
	for _, team := range snapshot.Teams {
		if team.GroupPath == "" {
			return Snapshot{}, fmt.Errorf("authzrebuild: team %q has no Keycloak group path", team.TeamID)
		}
		users, err := reader.ListGroupMemberUsers(ctx, team.GroupPath)
		if err != nil {
			return Snapshot{}, fmt.Errorf("authzrebuild: list team group %q: %w", team.GroupPath, err)
		}
		for _, user := range users {
			if user == nil {
				return Snapshot{}, fmt.Errorf("authzrebuild: nil user in team group %q", team.GroupPath)
			}
			snapshot.Memberships = append(snapshot.Memberships, TeamMembership{TeamID: team.TeamID, UserID: user.ID})
		}
	}
	admins, err := reader.ListGroupMembers(ctx, platformGroup)
	if err != nil {
		return Snapshot{}, fmt.Errorf("authzrebuild: list platform admin group: %w", err)
	}
	snapshot.PlatformAdmins = append(snapshot.PlatformAdmins, admins...)
	return snapshot, nil
}
