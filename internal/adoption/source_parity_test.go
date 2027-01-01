package adoption

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/types"
)

func TestSourceRegistryParity(t *testing.T) {
	for action := range userWriteActions {
		classification := ClassifyAuditEvent(types.AuditEvent{Actor: "subject-a", ActorClass: types.ActorClassHuman, Action: action})
		if !classification.UserActivity {
			t.Errorf("registered user write %q is not classified as user activity", action)
		}
	}
	for action, expected := range map[string]AuditClassification{
		"cluster.registered":            {ManagedOperation: true, ClusterID: "cluster-a"},
		"platform-resource.provisioned": {ManagedOperation: true},
		"rollout.completed":             {ManagedOperation: true, Feature: FeatureFleetRollouts},
	} {
		classification := ClassifyAuditEvent(types.AuditEvent{Actor: "system:source", Action: action, ObjectType: "cluster", ObjectID: "cluster-a"})
		if classification.ManagedOperation != expected.ManagedOperation || classification.ClusterID != expected.ClusterID || classification.Feature != expected.Feature {
			t.Errorf("managed action %q classification = %+v, want %+v", action, classification, expected)
		}
	}
	if len(meaningfulReadOperations) != 6 {
		t.Errorf("meaningful read registry size = %d, want exactly 6", len(meaningfulReadOperations))
	}
}

var ignoredAuditActions = map[string]bool{
	"addon.app_status": true, "approval.expired": true, "capabilities.ingested": true,
	"catalog.item_upserted": true, "clusterdex.rendered": true, "deploy.admission_denied": true,
	"deploy.pr_merged": true, "deploy.target_denied": true, "drift.detected": true,
	"drift.resolved": true, "extension.action_invoked": true, "iam.projection.requested": true,
	"identity.client.kubectl_ensured": true, "identity.client.tunnel_disabled": true,
	"identity.client.tunnel_ensured": true, "identity.client.tunnel_revoked": true,
	"instance.app_status": true, "instance.delivery_failed": true, "instance.status": true,
	"platform-resource.status": true, "platform.admin.granted": true, "platform.admin.revoked": true,
	"platform_resource.ensure_desired": true, "platform_resource.reconcile": true,
	"rollout.stage_advanced": true, "scaffold.git.fallback": true, "tenant.deleted": true,
}

var classifiedDynamicAuditExpressions = map[string]bool{
	`"approval." + state`: true, `"rice." + revision.ChangeKind`: true, `"rollout." + to`: true,
	"action": true, "ev.Action": true, "event": true, "event.Action": true, "eventType": true,
	"types.EventApprovalConfigUpdated": true, "types.EventSecretStoreCreated": true,
	"types.EventSecretStoreDeleted": true, "types.EventSecretStoreUpdated": true,
}

func TestAuditCallSiteInventoryIsClassified(t *testing.T) {
	literals, dynamic := auditActionInventory(t)
	managed := map[string]bool{"cluster.registered": true, "platform-resource.provisioned": true, "rollout.completed": true}
	var unknown []string
	for action := range literals {
		_, positive := userWriteActions[action]
		if !positive && !managed[action] && !ignoredAuditActions[action] {
			unknown = append(unknown, action)
		}
	}
	for expression := range dynamic {
		if !classifiedDynamicAuditExpressions[expression] {
			unknown = append(unknown, "dynamic:"+expression)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		t.Fatalf("unclassified audit call-site actions:\n%s", strings.Join(unknown, "\n"))
	}
}

func auditActionInventory(t *testing.T) (map[string]bool, map[string]bool) {
	t.Helper()
	_, filename, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(filename), "..", ".."))
	fset := token.NewFileSet()
	literals, dynamic := map[string]bool{}, map[string]bool{}
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(node ast.Node) bool {
			composite, ok := node.(*ast.CompositeLit)
			if !ok {
				return true
			}
			var typeName bytes.Buffer
			if composite.Type != nil && format.Node(&typeName, fset, composite.Type) == nil && !strings.Contains(typeName.String(), "AuditEvent") {
				return true
			}
			for _, element := range composite.Elts {
				field, ok := element.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, ok := field.Key.(*ast.Ident)
				if !ok || key.Name != "Action" {
					continue
				}
				if literal, ok := field.Value.(*ast.BasicLit); ok && literal.Kind == token.STRING {
					value, _ := strconv.Unquote(literal.Value)
					literals[value] = true
				} else {
					var expression bytes.Buffer
					_ = format.Node(&expression, fset, field.Value)
					dynamic[expression.String()] = true
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return literals, dynamic
}
