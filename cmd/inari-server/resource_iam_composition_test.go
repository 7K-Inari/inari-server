package main

import (
	"os"
	"strings"
	"testing"
)

func TestResourceIAMRuntimeComposition(t *testing.T) {
	files := []string{"main.go", "authorization.go", "maintenance.go", "outbox_handlers.go"}
	var source string
	for _, name := range files {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		source += "\n" + string(raw)
	}
	for _, want := range []string{
		"authz.NewOpenFGAStoreV2(",
		"authz.NewOrganizationStoreResolver(fgaStore)",
		"authz.NewSemanticAuthorizer(",
		"tenancy.NewPlatformCuratorProvider(idp, cfg.PlatformCatalogCuratorGroup)",
		"iam.NewService(database, semanticAuthorizer, curator)",
		"iam.NewScopedProjectionWriter(fgaInvalidating, database)",
		"iam.NewProjectionOpenFGAReader(",
		"iam.NewProjector(",
		"iam.NewRebuilder(",
		"iam.NewReprojectionHandler(",
		"iam.NewPostgresGlobalMaintenanceFence(",
		"rbacmaterialize.NewSemanticHandler(",
		"extensionhost.NewSemanticProxy(",
		"resourceTargetsBase := resourcetargets.NewService(",
		"resourceTargetsSvc, err := resourcetargets.NewSemanticService(resourceTargetsBase, semanticAuthorizer)",
		"orchestratorBase := orchestrator.NewService(",
		"orchestratorBase.WithResourceTargets(resourceTargetsSvc)",
		"orchestratorSvc, err := orchestrator.NewSemanticService(orchestratorBase, semanticAuthorizer, semanticCatalog)",
		"iamApprovalResume: iam.NewApprovalResumeHandler(iamSvc, approvalsSvc),",
		"deploymentplan.NewExecutor(orchestratorSvc, scaffoldSvc)",
		"verificationSvc.WithPromoter(orchestratorSvc)",
		"iamSvc.WithApplyApprovalGate(semanticApprovals)",
		"approvals.NewSemanticService(approvalsSvc, semanticAuthorizer)",
		"iam-approval-resume",
		"Approvals:         semanticApprovals,",
		"Semantic:         semanticAuthorizer",
		"IAM:              iamSvc",
		"ClusterAccess:    clusterAccessSvc",
		"tenancy.NewSemanticDeleter(",
	} {
		if !strings.Contains(source, want) {
			t.Errorf("resource IAM runtime composition missing %q", want)
		}
	}
	for _, forbidden := range []string{
		"authz.NewOpenFGAStore(ctx",
		"authz.OpenExistingOpenFGAStore(ctx",
		"authz.NewCachedAuthorizer(",
		"authz.NewFreshCheckAuthorizer(",
		"authz.NewOrgRoleSync(",
		"authz.NewOrgTeamSync(",
		"authz.NewTupleWriter(",
		"authzrebuild.NewRebuilder(",
		"resourcetargets.NewAuthzSync(",
		"rbacmaterialize.NewHandler(",
		"tenancy.NewDeleter(",
		"extensionhost.NewProxy(",
		"WithOrgPermissions(",
		"HasPermission(",
		"authorizeLifecycleApprover(",
		"SetRBACMappings(",
		"WithResourceTargets(resourceTargetsBase)",
		"orchestrator: orchestratorBase",
		"deploymentplan.NewExecutor(orchestratorBase",
		"verificationSvc.WithPromoter(orchestratorBase)",
		"Orchestrator:      orchestratorBase",
	} {
		if strings.Contains(source, forbidden) {
			t.Errorf("legacy runtime composition remains %q", forbidden)
		}
	}
}
