package deploymentplan

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/resourcetargets"
	"github.com/7K-Inari/inari-server/internal/types"
)

type semanticPlanAuthorizer struct{}

func (semanticPlanAuthorizer) Check(context.Context, authz.CheckRequest) (bool, error) {
	return false, errors.New("unexpected direct plan check")
}
func (semanticPlanAuthorizer) BatchCheck(context.Context, authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	return nil, errors.New("unexpected direct plan BatchCheck")
}

type semanticPlanCatalog struct {
	useErr          error
	uses            []string
	templateActions []authz.Action
}

func (c *semanticPlanCatalog) EnsureUsable(_ context.Context, _ authz.Subject, _, _, itemID string) error {
	c.uses = append(c.uses, itemID)
	return c.useErr
}
func (c *semanticPlanCatalog) ListVisible(context.Context, authz.Subject, string, types.CatalogListOptions) (*catalog.SemanticListPage, error) {
	return &catalog.SemanticListPage{Items: []catalog.ItemView{}}, nil
}
func (c *semanticPlanCatalog) GetTemplateItem(_ context.Context, _ authz.Subject, _, _ string, action authz.Action) (*catalog.ItemView, error) {
	c.templateActions = append(c.templateActions, action)
	if c.useErr != nil {
		return nil, c.useErr
	}
	return &catalog.ItemView{}, nil
}

type semanticPlanTargets struct {
	*fakeTargets
	listActions []resourcetargets.Action
}

func (t *semanticPlanTargets) List(ctx context.Context, orgID, subject string, filter resourcetargets.ListFilter) ([]resourcetargets.Target, error) {
	t.listActions = append(t.listActions, filter.Action)
	if filter.Capability == resourcetargets.CapabilityDeploymentCluster && filter.Action == resourcetargets.ActionProvision {
		filter.Action = resourcetargets.ActionUse
	}
	return t.fakeTargets.List(ctx, orgID, subject, filter)
}
func (t *semanticPlanTargets) ListPage(ctx context.Context, orgID, subject string, filter resourcetargets.ListFilter) (resourcetargets.TargetPage, error) {
	targets, err := t.List(ctx, orgID, subject, filter)
	return resourcetargets.TargetPage{Targets: targets}, err
}

func TestSemanticDeploymentPlanUsesExactProvisionBeforePersistence(t *testing.T) {
	base, _, targets, executor, store := serviceFixture(t)
	wrapped := &semanticPlanTargets{fakeTargets: targets}
	base.targets = wrapped
	catalog := &semanticPlanCatalog{}
	svc, err := NewSemanticService(base, semanticPlanAuthorizer{}, catalog)
	if err != nil {
		t.Fatal(err)
	}
	preflight, err := svc.Preflight(context.Background(), deployRequest(), "org:acme", "acme", "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(targets.resolveCalls) == 0 || targets.resolveCalls[0] != "rt-app:provision" {
		t.Fatalf("application resolve calls = %v, want exact provision", targets.resolveCalls)
	}
	foundList := false
	for _, action := range wrapped.listActions {
		foundList = foundList || action == resourcetargets.ActionProvision
	}
	if !foundList || len(catalog.uses) == 0 {
		t.Fatalf("semantic list actions = %v, catalog uses = %v", wrapped.listActions, catalog.uses)
	}
	request := deployRequest()
	request.Source = &preflight.Plan.Source
	request.Deployment = preflight.Plan.Deployment
	request.Observability = preflight.Plan.Observability
	request.PlanFingerprint = preflight.Plan.PlanFingerprint
	catalog.useErr = errors.New("catalog use revoked")
	if _, err := svc.Submit(context.Background(), request, "org:acme", "acme", "user-1"); err == nil {
		t.Fatal("submit succeeded after semantic catalog use revocation")
	}
	if executor.calls != 0 || len(store.plans) != 0 {
		t.Fatalf("denied submit produced plans=%d executions=%d", len(store.plans), executor.calls)
	}
}

func TestSemanticDeploymentPlanTemplateUsesExactRunCreate(t *testing.T) {
	base, legacyCatalog, targets, _, _ := serviceFixture(t)
	wrapped := &semanticPlanTargets{fakeTargets: targets}
	base.targets = wrapped
	legacyCatalog.item.Source = types.CatalogSourceTemplate
	legacyCatalog.version.ChartRef = ""
	legacyCatalog.version.ChartDigest = ""
	legacyCatalog.version.Payload = json.RawMessage(`{"manifest":{"kind":"gitops-repo"}}`)
	semanticCatalog := &semanticPlanCatalog{}
	svc, err := NewSemanticService(base, semanticPlanAuthorizer{}, semanticCatalog)
	if err != nil {
		t.Fatal(err)
	}
	request := deployRequest()
	request.Source = &Source{Kind: SourceTemplate, ItemID: legacyCatalog.item.ID, Version: "1.4.0"}
	if _, err := svc.Preflight(context.Background(), request, "org:acme", "acme", "user-1"); err != nil {
		t.Fatal(err)
	}
	if len(semanticCatalog.templateActions) == 0 || semanticCatalog.templateActions[len(semanticCatalog.templateActions)-1] != "templates.runs.create" {
		t.Fatalf("template actions = %v, want exact runs.create", semanticCatalog.templateActions)
	}
}
