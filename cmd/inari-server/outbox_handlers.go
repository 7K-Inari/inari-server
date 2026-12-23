package main

import (
	"log/slog"

	"github.com/7K-Inari/inari-server/internal/addons"
	"github.com/7K-Inari/inari-server/internal/approvals"
	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/clusterdex"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/featureflags"
	"github.com/7K-Inari/inari-server/internal/fleetmanager"
	"github.com/7K-Inari/inari-server/internal/gitwebhook"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/notifications"
	"github.com/7K-Inari/inari-server/internal/orchestrator"
	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
	"github.com/7K-Inari/inari-server/internal/policyservice"
	"github.com/7K-Inari/inari-server/internal/rbacmaterialize"
	"github.com/7K-Inari/inari-server/internal/resourcetargets"
	"github.com/7K-Inari/inari-server/internal/scaffold"
	"github.com/7K-Inari/inari-server/internal/tenancy"
	"github.com/7K-Inari/inari-server/internal/tenantzonefactory"
)

// outboxHandlerDeps is the composition-only dependency set for the 13 durable handlers.
type outboxHandlerDeps struct {
	fga               authz.Store
	resourceTargets   *resourcetargets.AuthzSync
	notifications     *notifications.Service
	orchestrator      *orchestrator.Service
	approvals         *approvals.Service
	policy            *policyservice.Service
	tzf               *tenantzonefactory.Service
	tenants           *tenancy.Service
	tenantDeleter     *tenancy.Deleter
	fleet             *fleetmanager.Service
	scaffold          *scaffold.Service
	addons            *addons.Service
	clusterDex        *clusterdex.Service
	flags             *featureflags.Resolver
	git               gitprovider.Resolver
	database          *db.DB
	gitStateRepoOrg   string
	rbacTeamRepoWrite bool
	log               *slog.Logger
}

// buildOutboxHandlers is the single registration set used by delivery and maintenance.
func buildOutboxHandlers(d outboxHandlerDeps) []audit.NamedHandler {
	return []audit.NamedHandler{
		audit.Named("authz-tuple-writer", authz.NewTupleWriter(d.fga)),
		audit.Named("resource-target-authz", d.resourceTargets),
		audit.Named("notifications", d.notifications),
		audit.Named("orchestrator-resume", orchestrator.NewResumeHandler(d.orchestrator, d.approvals, d.log)),
		audit.Named("policy-distribute", policyservice.NewDistributeHandler(d.policy, d.log)),
		audit.Named("tzf-resume", tenantzonefactory.NewResumeHandler(d.tzf, d.approvals, d.log)),
		audit.Named("tenant-deletion-resume", tenancy.NewDeletionResumeHandler(d.tenants, d.tenantDeleter, d.approvals, d.log)),
		audit.Named("fleet-resume", fleetmanager.NewResumeHandler(d.fleet, d.approvals, d.log)),
		audit.Named("scaffold-resume", scaffold.NewResumeHandler(d.scaffold, d.approvals, d.log)),
		audit.Named("addons-fleet-reconcile", addons.NewFleetReconciler(d.addons, d.log)),
		audit.Named("clusterdex-reconcile", clusterdex.NewReconciler(d.clusterDex, d.flags, d.log)),
		audit.Named("git-webhook-finalizer", gitwebhook.NewMergeFinalizer(d.orchestrator, d.addons, d.log)),
		audit.Named("rbac-materialize", func() *rbacmaterialize.Handler {
			h := rbacmaterialize.NewHandler(d.tenants, gitprovider.PerRepo{R: d.git}, d.log).
				WithStateRepoOrg(d.gitStateRepoOrg).
				WithGitRepos(rbacmaterialize.NewInventoryGitRepos(d.database, inventory.NewStore()))
			if d.rbacTeamRepoWrite {
				h = h.WithTeamRepoWrites()
			}
			return h
		}()),
	}
}
