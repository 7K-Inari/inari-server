package rbacmaterialize

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/7K-Inari/inari-server/internal/orchestrator/gitprovider"
	"github.com/7K-Inari/inari-server/internal/types"
)

type fakeTenancy struct {
	org   *types.Organization
	teams []types.Team
	err   error
}

func (f *fakeTenancy) GetTenantByID(context.Context, string) (*types.Organization, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.org, nil
}

func (f *fakeTenancy) ListTeams(context.Context, string) ([]types.Team, error) {
	return f.teams, nil
}

func event(t *testing.T, evType string, payload any) *types.OutboxEvent {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return &types.OutboxEvent{EventType: evType, Payload: raw}
}

type countingGit struct {
	*gitprovider.Fake
	commits int
}

func (g *countingGit) CommitFiles(ctx context.Context, repo, branch string, files []gitprovider.File, message string) (*gitprovider.Result, error) {
	g.commits++
	return g.Fake.CommitFiles(ctx, repo, branch, files, message)
}

func fileByPath(t *testing.T, files []gitprovider.File, path string) string {
	t.Helper()
	for _, f := range files {
		if f.Path == path {
			return string(f.Content)
		}
	}
	t.Fatalf("file %q not rendered (have %v)", path, files)
	return ""
}

func yamlDocs(t *testing.T, content string) []map[string]any {
	t.Helper()
	var docs []map[string]any
	dec := yaml.NewDecoder(strings.NewReader(content))
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			break
		}
		docs = append(docs, doc)
	}
	return docs
}

func TestGroupSubjectName(t *testing.T) {
	if got := GroupSubjectName("tenant-acme/admins"); got != "/tenant-acme/admins" {
		t.Errorf("GroupSubjectName = %q", got)
	}
	if got := GroupSubjectName("/tenant-acme/admins"); got != "/tenant-acme/admins" {
		t.Errorf("GroupSubjectName idempotent = %q", got)
	}
}
