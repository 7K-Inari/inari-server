package resourcetargets

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/db"
)

type targetSemanticRecorder struct {
	allow     bool
	err       error
	checks    []authz.CheckRequest
	batches   []authz.BatchCheckRequest
	decisions map[authz.Action]map[string]bool
}

func (a *targetSemanticRecorder) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	a.checks = append(a.checks, request)
	if a.err != nil {
		return false, a.err
	}
	return a.allow, nil
}

func (a *targetSemanticRecorder) BatchCheck(_ context.Context, request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	a.batches = append(a.batches, request)
	if a.err != nil {
		return nil, a.err
	}
	out := make([]authz.BatchCheckDecision, 0, len(request.Candidates))
	for _, candidate := range request.Candidates {
		allowed := a.decisions[request.Action][candidate.ID]
		out = append(out, authz.BatchCheckDecision{Resource: candidate, Allowed: allowed})
	}
	return out, nil
}

func TestSemanticTargetActionMapping(t *testing.T) {
	for action, want := range map[Action]authz.Action{
		ActionView: "resource_targets.read", ActionUse: "resource_targets.use", ActionProvision: "resource_instances.create",
	} {
		got, err := semanticTargetAction(action)
		if err != nil || got != want {
			t.Errorf("semanticTargetAction(%q) = %q, %v; want %q", action, got, err, want)
		}
	}
	if _, err := semanticTargetAction(Action("manage")); err == nil {
		t.Fatal("unknown target action accepted")
	}
}

func TestSemanticTargetCreateRequiresFreshOrganizationManage(t *testing.T) {
	az := &targetSemanticRecorder{allow: true}
	svc := &Service{semanticAuthz: az}
	if err := svc.authorizeCreate(context.Background(), "org:acme", "user:alice"); err != nil {
		t.Fatal(err)
	}
	want := authz.CheckRequest{OrgID: "org:acme", Subject: authz.Subject{OrgID: "org:acme", UserID: "alice"}, Action: "resource_targets.manage", Resource: authz.ResourceRef{OrgID: "org:acme", Kind: "organization", ID: "acme"}}
	if len(az.checks) != 1 || az.checks[0] != want {
		t.Errorf("checks = %#v, want organization manage %#v", az.checks, want)
	}
}

func TestSemanticTargetManageAndProvisionUseExactTarget(t *testing.T) {
	az := &targetSemanticRecorder{allow: true}
	svc := &Service{semanticAuthz: az}
	if err := svc.authorizeManage(context.Background(), "org:acme", "alice", "target-1"); err != nil {
		t.Fatal(err)
	}
	if err := svc.authorize(context.Background(), nil, "org:acme", "alice", "target-1", ActionProvision, false); err != nil {
		t.Fatal(err)
	}
	if len(az.checks) != 2 {
		t.Fatalf("checks = %#v", az.checks)
	}
	manage := az.checks[0]
	provision := az.checks[1]
	if manage.Action != "resource_targets.manage" || manage.Resource.Kind != "resource_target" || manage.Resource.ID != "target-1" {
		t.Errorf("manage request = %#v", manage)
	}
	if provision.Action != "resource_instances.create" || provision.Resource.Kind != "resource_target" || provision.Resource.ID != "target-1" {
		t.Errorf("provision request = %#v", provision)
	}
	for _, request := range []authz.CheckRequest{manage, provision} {
		if request.OrgID != "org:acme" || request.Subject.OrgID != "org:acme" || request.Resource.OrgID != "org:acme" {
			t.Errorf("cross-org request = %#v", request)
		}
	}
}

func TestSemanticTargetListAccessUsesBoundedBatches(t *testing.T) {
	az := &targetSemanticRecorder{decisions: map[authz.Action]map[string]bool{
		"resource_targets.read":     {"a": true, "b": true},
		"resource_targets.use":      {"a": true},
		"resource_instances.create": {"b": true},
	}}
	svc := &Service{semanticAuthz: az}
	targets := []*Target{{ID: "a", OrgID: "org:acme"}, {ID: "b", OrgID: "org:acme"}}
	got, err := svc.listAccessSemantic(context.Background(), "org:acme", "alice", targets)
	if err != nil {
		t.Fatal(err)
	}
	want := map[Action]map[string]bool{
		ActionView: {"a": true, "b": true}, ActionUse: {"a": true}, ActionProvision: {"b": true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("access = %#v, want %#v", got, want)
	}
	if len(az.batches) != 3 || len(az.checks) != 0 {
		t.Fatalf("batches=%d checks=%d", len(az.batches), len(az.checks))
	}
	for _, request := range az.batches {
		if request.ResourceKind != "resource_target" || len(request.Candidates) != 2 || request.OrgID != "org:acme" || request.Subject.OrgID != "org:acme" {
			t.Errorf("batch = %#v", request)
		}
	}
}

func TestSemanticTargetListAccessRejectsOverPageAndBackendFailure(t *testing.T) {
	backendErr := errors.New("batch failed")
	svc := &Service{semanticAuthz: &targetSemanticRecorder{err: backendErr}}
	if _, err := svc.listAccessSemantic(context.Background(), "org:acme", "alice", []*Target{{ID: "a", OrgID: "org:acme"}}); !errors.Is(err, backendErr) {
		t.Errorf("error = %v, want backend error", err)
	}
	svc = &Service{semanticAuthz: &targetSemanticRecorder{}}
	targets := make([]*Target, 101)
	for index := range targets {
		targets[index] = &Target{ID: "target", OrgID: "org:acme"}
	}
	if _, err := svc.listAccessSemantic(context.Background(), "org:acme", "alice", targets); err == nil {
		t.Fatal("101 candidates accepted for one semantic page")
	}
}

func TestNewSemanticServiceRequiresDependenciesAndClones(t *testing.T) {
	legacy := NewService(&db.DB{}, NewStore(), nil, nil, nil, Sources{})
	az := &targetSemanticRecorder{allow: true}
	semantic, err := NewSemanticService(legacy, az)
	if err != nil {
		t.Fatal(err)
	}
	if semantic == legacy || semantic.semanticAuthz != az || legacy.semanticAuthz != nil {
		t.Fatal("semantic service did not clone/select semantic authorization")
	}
	if _, err := NewSemanticService(nil, az); err == nil {
		t.Fatal("nil service accepted")
	}
	if _, err := NewSemanticService(legacy, nil); err == nil {
		t.Fatal("nil semantic authorizer accepted")
	}
}

func TestTargetCursorRoundTripAndValidation(t *testing.T) {
	cursor := &TargetCursor{Name: "alpha", ID: "target-1"}
	encoded, err := encodeTargetCursor(cursor)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeTargetCursor(encoded)
	if err != nil || !reflect.DeepEqual(decoded, cursor) {
		t.Fatalf("cursor = %#v, %v", decoded, err)
	}
	for _, value := range []string{"not-base64!", "YWxwaGE="} {
		if _, err := decodeTargetCursor(value); err == nil {
			t.Errorf("invalid cursor %q accepted", value)
		}
	}
}
