package authzmatrix

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func validMatrixInput() MatrixInput {
	desired := []authz.Tuple{
		{User: "user:alice", Relation: "member", Object: "team:admins"},
		{User: "user:bob", Relation: "member", Object: "team:operators"},
		{User: "organization:acme", Relation: "parent", Object: "resource_target:rt1"},
	}
	for _, permission := range authz.PermissionCatalog() {
		relation, _ := authz.PermissionRelation(permission.Slug)
		desired = append(desired, authz.Tuple{User: "team:admins#member", Relation: relation, Object: "organization:acme"})
	}
	for _, relation := range []string{authz.RelationViewGrant, authz.RelationUseGrant, authz.RelationProvisionGrant} {
		desired = append(desired, authz.Tuple{User: "team:operators#member", Relation: relation, Object: "resource_target:rt1"})
	}
	trusted := map[string]int{"team.deleted|check|member": 1}
	for _, permission := range authz.PermissionCatalog() {
		relation, _ := authz.PermissionRelation(permission.Slug)
		trusted["organization.deleted|check|"+relation] = 1
	}
	return MatrixInput{
		Model:   authz.ModelV1(),
		Desired: desired,
		Organizations: []Organization{
			{Object: "organization:acme", Class: "organization.active"},
			{Object: "organization:empty", Class: "organization.empty"},
			{Object: "organization:deleted", Class: "organization.deleted"},
		},
		Teams: []Team{
			{Object: "team:admins", Class: "team.current"},
			{Object: "team:deleted", Class: "team.deleted"},
		},
		ParentObjects:           []ParentObject{{Object: "resource_target:rt1", Class: "parent.resource_target.current", StructuralSubjects: []string{"organization:acme"}}},
		Personas:                []string{"alice", "bob", "outsider"},
		ActualSuperusers:        []string{"user:root"},
		ApprovedBreakGlass:      []string{"root"},
		RequiredClasses:         []string{"organization.active", "organization.empty", "organization.deleted", "team.current", "team.deleted", "platform", "parent.resource_target.current", "list.resource_target"},
		PositiveControlLinks:    map[string]string{"organization.empty": "organization.active"},
		TrustedPositiveControls: trusted,
	}
}

func TestBuildMatrixCanonicalRowsAndCounts(t *testing.T) {
	input := validMatrixInput()
	matrix, err := Build(input)
	if err != nil {
		t.Fatal(err)
	}
	wantTotal := 9*len(authz.PermissionCatalog()) + 54
	if len(matrix.Rows) != wantTotal {
		t.Fatalf("generated rows = %d, want %d", len(matrix.Rows), wantTotal)
	}
	if matrix.ExpectedCounts["organization.active"] != 3*len(authz.PermissionCatalog()) || matrix.ExpectedCounts["platform"] != 4 || matrix.ExpectedCounts["parent.resource_target.current"] != 32 || matrix.ExpectedCounts["list.resource_target"] != 12 {
		t.Fatalf("class counts = %+v", matrix.ExpectedCounts)
	}
	if matrix.ActualSuperuserCount != 1 || matrix.ApprovedBreakGlassCount != 1 || len(matrix.SuperuserDependencyPaths) != 1 {
		t.Fatalf("superuser evidence = %+v", matrix)
	}
	keys := map[string]string{}
	for _, row := range matrix.Rows {
		if row.Key == "" || row.Executed || row.Error != "" {
			t.Fatalf("invalid raw row before execution: %+v", row)
		}
		identity := row.Operation + "|" + row.User + "|" + row.Relation + "|" + row.Object + "|" + row.ObjectType
		if previous, found := keys[row.Key]; found && previous != identity {
			t.Fatalf("row key collision: %s", row.Key)
		}
		keys[row.Key] = identity
	}
	second, err := Build(input)
	if err != nil || !reflect.DeepEqual(matrix.Rows, second.Rows) {
		t.Fatalf("matrix generation is not deterministic: %v", err)
	}
}

func TestBuildMatrixRejectsIncompleteCoverageAndUndeclaredActualSuperuser(t *testing.T) {
	input := validMatrixInput()
	input.PositiveControlLinks = nil
	if _, err := Build(input); err == nil || !strings.Contains(err.Error(), "positive") {
		t.Fatalf("missing positive control error = %v", err)
	}
	input = validMatrixInput()
	input.TrustedPositiveControls["team.deleted|check|member"] = 0
	if _, err := Build(input); err == nil || !strings.Contains(err.Error(), "positive") {
		t.Fatalf("missing deleted-team positive control error = %v", err)
	}
	input = validMatrixInput()
	input.ActualSuperusers = append(input.ActualSuperusers, "user:actual-only")
	if _, err := Build(input); err == nil || !strings.Contains(err.Error(), "undeclared") {
		t.Fatalf("undeclared actual-only superuser error = %v", err)
	}
	input = validMatrixInput()
	input.Organizations = append(input.Organizations, input.Organizations[0])
	if _, err := Build(input); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate object error = %v", err)
	}
}

type matrixStore struct {
	evaluator *Evaluator
	invert    func(user, relation, object string) bool
	errorOn   func(user, relation, object string) bool
	listDrop  bool
}

func (s *matrixStore) Check(_ context.Context, user, relation, object string) (bool, error) {
	if s.errorOn != nil && s.errorOn(user, relation, object) {
		return false, errors.New("injected check error")
	}
	allowed, err := s.evaluator.Check(user, relation, object)
	if err != nil {
		return false, err
	}
	if s.invert != nil && s.invert(user, relation, object) {
		allowed = !allowed
	}
	return allowed, nil
}

func (s *matrixStore) ListObjects(ctx context.Context, user, relation, objectType string) ([]string, error) {
	if objectType != authz.TypeResourceTarget {
		return nil, errors.New("unexpected ListObjects type")
	}
	var objects []string
	for _, object := range []string{"resource_target:rt1", "resource_target:deleted"} {
		allowed, err := s.evaluator.Check(user, relation, object)
		if err != nil {
			return nil, err
		}
		if allowed && (!s.listDrop || relation != authz.RelationViewer) {
			objects = append(objects, object)
		}
	}
	slices.Sort(objects)
	return objects, nil
}

func TestExecuteMatrixAllRowsPass(t *testing.T) {
	input := validMatrixInput()
	matrix, err := Build(input)
	if err != nil {
		t.Fatal(err)
	}
	evaluator, err := NewEvaluator(input.Model, input.Desired, input.ApprovedBreakGlass)
	if err != nil {
		t.Fatal(err)
	}
	report, err := Execute(context.Background(), &matrixStore{evaluator: evaluator}, matrix)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != "PASS" || report.GeneratedRows != report.ExpectedRows || report.ExecutedRows != report.GeneratedRows || report.SucceededRows != report.GeneratedRows {
		t.Fatalf("matrix report = %+v", report)
	}
	if report.UnexpectedAllows != 0 || report.UnexpectedDenies != 0 || report.RowErrors != 0 || report.ListObjectDifferences != 0 {
		t.Fatalf("matrix mismatches = %+v", report)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"alice", "organization:acme", "resource_target:rt1", "user:root"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("public report leaked %q", forbidden)
		}
	}
}

func TestExecuteMatrixNegativeControls(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*matrixStore)
		assert func(*testing.T, PermissionMatrixReport)
	}{
		{"false allow", func(store *matrixStore) {
			store.invert = func(user, relation, object string) bool {
				return user == "user:outsider" && relation == "tenant_read" && object == "organization:acme"
			}
		}, func(t *testing.T, report PermissionMatrixReport) {
			if report.UnexpectedAllows != 1 {
				t.Fatalf("report = %+v", report)
			}
		}},
		{"false deny", func(store *matrixStore) {
			store.invert = func(user, relation, object string) bool {
				return user == "user:alice" && relation == "tenant_read" && object == "organization:acme"
			}
		}, func(t *testing.T, report PermissionMatrixReport) {
			if report.UnexpectedDenies != 1 {
				t.Fatalf("report = %+v", report)
			}
		}},
		{"list difference", func(store *matrixStore) { store.listDrop = true }, func(t *testing.T, report PermissionMatrixReport) {
			if report.ListObjectDifferences == 0 {
				t.Fatalf("report = %+v", report)
			}
		}},
		{"row error executes remaining", func(store *matrixStore) {
			store.errorOn = func(user, relation, object string) bool {
				return user == "user:alice" && relation == "tenant_read" && object == "organization:acme"
			}
		}, func(t *testing.T, report PermissionMatrixReport) {
			if report.RowErrors == 0 || report.ExecutedRows != report.GeneratedRows || report.SucceededRows == report.GeneratedRows {
				t.Fatalf("report = %+v", report)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := validMatrixInput()
			matrix, err := Build(input)
			if err != nil {
				t.Fatal(err)
			}
			evaluator, err := NewEvaluator(input.Model, input.Desired, input.ApprovedBreakGlass)
			if err != nil {
				t.Fatal(err)
			}
			store := &matrixStore{evaluator: evaluator}
			tc.mutate(store)
			report, err := Execute(context.Background(), store, matrix)
			if err != nil {
				t.Fatal(err)
			}
			if report.Status != "FAIL" {
				t.Fatalf("negative control passed: %+v", report)
			}
			tc.assert(t, report)
		})
	}
}
