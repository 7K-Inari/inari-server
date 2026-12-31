package rbacmaterialize

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
	"github.com/7K-Inari/inari-server/internal/types"
)

// RenderClusterAccessRBAC renders native Kubernetes RBAC for one exact cluster.
// IAM Role composition and catalog/template projection keys are deliberately absent.
func RenderClusterAccessRBAC(slug, clusterID string, teams []types.Team, grants []iam.ClusterAccessGrant) ([]gitprovider.File, error) {
	if slug == "" || clusterID == "" {
		return nil, errors.New("rbacmaterialize: tenant slug and exact cluster are required")
	}
	teamByID := make(map[string]types.Team, len(teams))
	expectedOrg := ""
	for _, team := range teams {
		if team.ID == "" {
			return nil, errors.New("rbacmaterialize: active team has no stable ID")
		}
		if _, duplicate := teamByID[team.ID]; duplicate {
			return nil, fmt.Errorf("rbacmaterialize: duplicate active team %s", team.ID)
		}
		if expectedOrg == "" {
			expectedOrg = team.OrgID
		}
		if team.OrgID != expectedOrg {
			return nil, errors.New("rbacmaterialize: active teams cross organization boundaries")
		}
		teamByID[team.ID] = team
	}
	confirmed := make([]iam.ClusterAccessGrant, 0, len(grants))
	seenTeams := map[string]struct{}{}
	for _, grant := range grants {
		if grant.OrgID == "" || grant.ClusterID == "" {
			return nil, errors.New("rbacmaterialize: grant organization and cluster are required")
		}
		if expectedOrg != "" && grant.OrgID != expectedOrg {
			return nil, fmt.Errorf("rbacmaterialize: grant %s crosses organization boundaries", grant.ID)
		}
		if grant.ClusterID != clusterID {
			return nil, fmt.Errorf("rbacmaterialize: grant %s targets cluster %s instead of %s", grant.ID, grant.ClusterID, clusterID)
		}
		if _, ok := k8sFragments[string(grant.Profile)]; !ok {
			return nil, fmt.Errorf("rbacmaterialize: grant %s has unknown native profile %q", grant.ID, grant.Profile)
		}
		if grant.State != iam.GrantConfirmed {
			continue
		}
		team, ok := teamByID[grant.TeamID]
		if !ok || team.OrgID != grant.OrgID {
			return nil, fmt.Errorf("rbacmaterialize: confirmed grant %s has no active same-org team", grant.ID)
		}
		if _, duplicate := seenTeams[grant.TeamID]; duplicate {
			return nil, fmt.Errorf("rbacmaterialize: multiple confirmed grants for team %s", grant.TeamID)
		}
		seenTeams[grant.TeamID] = struct{}{}
		confirmed = append(confirmed, grant)
	}

	profiles := []string{string(iam.ClusterAccessAdmin), string(iam.ClusterAccessOperator), string(iam.ClusterAccessEditor), string(iam.ClusterAccessViewer)}
	sort.Strings(profiles)
	var clusterRoles strings.Builder
	for index, profile := range profiles {
		if index > 0 {
			clusterRoles.WriteString("---\n")
		}
		fmt.Fprintf(&clusterRoles, `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: %s
  labels:
    app.kubernetes.io/managed-by: inari
    inari.io/tenant: %s
rules:%s
`, ClusterRoleName(slug, profile), slug, k8sFragments[profile])
	}

	sortedTeams := append([]types.Team(nil), teams...)
	sort.Slice(sortedTeams, func(i, j int) bool { return sortedTeams[i].Name < sortedTeams[j].Name })
	profileByTeam := make(map[string]iam.ClusterAccessProfile, len(confirmed))
	for _, grant := range confirmed {
		profileByTeam[grant.TeamID] = grant.Profile
	}
	var bindings strings.Builder
	first := true
	for _, team := range sortedTeams {
		profile, ok := profileByTeam[team.ID]
		if !ok {
			continue
		}
		if !first {
			bindings.WriteString("---\n")
		}
		first = false
		fmt.Fprintf(&bindings, `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: %s
  labels:
    app.kubernetes.io/managed-by: inari
    inari.io/tenant: %s
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: %s
subjects:
  - kind: Group
    name: %s
    apiGroup: rbac.authorization.k8s.io
`, BindingName(slug, team.Name, string(profile)), slug, ClusterRoleName(slug, string(profile)), GroupSubjectName(team.KeycloakGroupPath))
	}
	return []gitprovider.File{{Path: ClusterRolesPath, Content: []byte(clusterRoles.String())}, {Path: ClusterRoleBindingsPath, Content: []byte(bindings.String())}}, nil
}
