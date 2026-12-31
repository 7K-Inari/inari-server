// Package rbacmaterialize renders confirmed native ClusterAccessGrants into
// per-cluster Kubernetes RBAC desired state. Control-plane IAM Roles and
// RoleBindings are never translated into Kubernetes authorization objects.
package rbacmaterialize

import (
	"fmt"
	"strings"

	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
)

// State repo paths (must stay under baseline/ — see package doc).
const (
	ClusterRolesPath        = "baseline/rbac/clusterroles.yaml"
	ClusterRoleBindingsPath = "baseline/rbac/clusterrolebindings.yaml"
	RootAppPath             = "baseline/argocd/root-app.yaml"
)

// k8sFragments are the rule fragments a role's permission bundle unions
// into (authz.EffectiveK8sTier picks the highest tier). The texts are
// byte-pinned: the built-in roles must render the exact rules the retired
// anchor roles rendered (ADR-0013). Tenant-plane-only permission sets
// contribute no rules (empty ClusterRole).
var k8sFragments = map[string]string{
	// admin: full tenant administration — cluster-admin equivalent (the
	// tenant cluster is dedicated to the tenant).
	"admin": `
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
  - nonResourceURLs: ["*"]
    verbs: ["*"]`,
	// operator: edit workload resources + operate the tenant's GitOps and
	// infrastructure CRs (ArgoCD apps, Crossplane claims, kro instances).
	"operator": `
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
  - apiGroups: ["argoproj.io"]
    resources: ["applications", "applicationsets", "appprojects"]
    verbs: ["*"]
  - apiGroups: ["apiextensions.crossplane.io", "pkg.crossplane.io", "kro.run"]
    resources: ["*"]
    verbs: ["*"]`,
	// editor: deploy and edit resources.
	"editor": `
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]`,
	// viewer: read-only.
	"viewer": `
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["get", "list", "watch"]`,
}

// ClusterRoleName returns the ClusterRole an org role renders
// (tenant-<slug>-<role.Name>).
func ClusterRoleName(slug, roleName string) string {
	return "tenant-" + slug + "-" + roleName
}

// BindingName returns the ClusterRoleBinding for a team mapping. The name
// is role-qualified (tenant-<slug>-<team>-<role>) because roleRef is
// immutable: a mapping change must produce a NEW binding object (the
// ArgoCD root app prunes the stale one) instead of an in-place update the
// API server rejects.
func BindingName(slug, team, roleName string) string {
	return "tenant-" + slug + "-" + team + "-" + roleName
}

// GroupSubjectName maps a stored Keycloak group path
// (tenant-<slug>/<team>) onto the Group subject name used in bindings.
// Keycloak's group-membership protocol mapper emits full group paths with
// a leading slash in token claims, and the subject must match the claim
// exactly. Keep this the single place that knows the format.
func GroupSubjectName(groupPath string) string {
	if strings.HasPrefix(groupPath, "/") {
		return groupPath
	}
	return "/" + groupPath
}

// RenderRootApp renders the tenant-local ArgoCD root application syncing
// baseline/ from the state repo. It is the minimal slice of
// tenantzonefactory.RenderBaseline needed to make a repo created outside
// the zone flow self-sufficient; keep the shape in sync with TZF's.
func RenderRootApp(repoURL string) gitprovider.File {
	return gitprovider.File{Path: RootAppPath, Content: []byte(fmt.Sprintf(`apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: inari-root
  namespace: argocd
spec:
  project: default
  source:
    repoURL: %s
    targetRevision: HEAD
    path: baseline
  destination:
    server: https://kubernetes.default.svc
    namespace: inari-system
  syncPolicy:
    automated:
      prune: true
      selfHeal: true
`, repoURL))}
}
