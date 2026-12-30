//go:build integration

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/inventory"
	"github.com/7K-Inari/inari-server/internal/resourcetargets"
	"github.com/7K-Inari/inari-server/internal/testutil"
	"github.com/7K-Inari/inari-server/internal/testutil/testdb"
	"github.com/7K-Inari/inari-server/internal/types"
)

type semanticOrchestratorAuthorizer struct {
	allowedID string
	checks    []authz.CheckRequest
}

func (a *semanticOrchestratorAuthorizer) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	a.checks = append(a.checks, request)
	return request.Resource.ID == a.allowedID, nil
}
func (a *semanticOrchestratorAuthorizer) BatchCheck(context.Context, authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	return nil, errors.New("unexpected BatchCheck")
}

type semanticOrchestratorCatalog struct{ subject authz.Subject }

func (c *semanticOrchestratorCatalog) EnsureUsable(_ context.Context, subject authz.Subject, _, _, _ string) error {
	c.subject = subject
	return nil
}

type recordingTargetResolver struct {
	action resourcetargets.Action
}

func (r *recordingTargetResolver) ResolveResource(_ context.Context, orgID, _, _ string, action resourcetargets.Action, ref resourcetargets.TargetResourceRef, _ json.RawMessage) (*resourcetargets.ResolvedTarget, error) {
	r.action = action
	return &resourcetargets.ResolvedTarget{Cluster: &types.Cluster{ID: ref.ID, OrgID: orgID, State: types.ClusterStateActive}}, nil
}

func TestSemanticOrchestratorExactInstanceAndProvisionChecks(t *testing.T) {
	ctx := context.Background()
	pg, err := testutil.SharedPostgres(ctx)
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}
	database, err := testdb.NewDatabase(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `INSERT INTO organizations(id,slug,display_name,keycloak_org_id) VALUES('org:acme','acme','Acme','kc-acme');
		INSERT INTO clusters(id,org_id,name,state) VALUES('cluster-a','org:acme','a','active');
		INSERT INTO resource_instances(id,org_id,cluster_id,catalog_item_id,version,spec) VALUES
		('instance-a','org:acme','cluster-a','core/widget','v1','{}'),('instance-b','org:acme','cluster-a','core/widget','v1','{}')`); err != nil {
		t.Fatal(err)
	}
	authorizer := &semanticOrchestratorAuthorizer{allowedID: "instance-a"}
	catalog := &semanticOrchestratorCatalog{}
	targets := &recordingTargetResolver{}
	svc, err := NewSemanticService(NewService(database, inventory.NewStore(), nil, nil, nil, nil, nil, nil).WithResourceTargets(targets), authorizer, catalog)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.authorizeSemanticInstance(ctx, "org:acme", "user:requester", "instance-a", "resource_instances.update"); err != nil {
		t.Fatalf("exact update check: %v", err)
	}
	if err := svc.authorizeSemanticInstance(ctx, "org:acme", "user:requester", "instance-b", "resource_instances.delete"); !errors.Is(err, ErrDeploymentPermissionDenied) {
		t.Fatalf("denied delete = %v, want permission denied", err)
	}
	if len(authorizer.checks) != 2 {
		t.Fatalf("checks = %d, want 2", len(authorizer.checks))
	}
	for _, request := range authorizer.checks {
		if request.Resource.Kind != "resource_instance" || request.Resource.OrgID != "org:acme" || request.Subject.UserID != "requester" || request.Subject.OrgID != "org:acme" {
			t.Fatalf("invalid exact instance request: %+v", request)
		}
	}
	if authorizer.checks[0].Action != "resource_instances.update" || authorizer.checks[1].Action != "resource_instances.delete" {
		t.Fatalf("operation actions = %q, %q", authorizer.checks[0].Action, authorizer.checks[1].Action)
	}
	if _, err := svc.resolveDeploymentClusterForCreate(ctx, "org:acme", "cluster-a", "user:requester", true); err != nil {
		t.Fatal(err)
	}
	if targets.action != resourcetargets.ActionProvision {
		t.Fatalf("new deploy target action = %q, want provision", targets.action)
	}
	if err := svc.ensureCatalogUse(ctx, "org:acme", "cluster-a", "core/widget", "user:requester"); err != nil {
		t.Fatal(err)
	}
	if catalog.subject != (authz.Subject{OrgID: "org:acme", UserID: "requester"}) {
		t.Fatalf("catalog subject = %+v", catalog.subject)
	}
	before := len(authorizer.checks)
	if err := svc.authorizeApprovalResume(ctx, &types.ApprovalRequest{OrgID: "org:acme", Requester: "user:requester"}); err != nil {
		t.Fatal(err)
	}
	if len(authorizer.checks) != before {
		t.Fatal("new deploy resume used a blanket precheck instead of exact target resolution")
	}
	if err := svc.authorizeApprovalResume(ctx, &types.ApprovalRequest{OrgID: "org:acme", Requester: "user:requester", InstanceID: "instance-a"}); err != nil {
		t.Fatal(err)
	}
	if len(authorizer.checks) != before+1 || authorizer.checks[len(authorizer.checks)-1].Action != "resource_instances.update" {
		t.Fatalf("upgrade resume checks = %+v", authorizer.checks[before:])
	}
}
