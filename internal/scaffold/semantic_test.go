package scaffold

import (
	"context"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestSemanticRunRefRequiresCanonicalRunID(t *testing.T) {
	ref, err := semanticRunRef("org:a", "run:01HY8C5K0M3V0F4E6J7N8P9Q2R")
	if err != nil {
		t.Fatal(err)
	}
	if ref.OrgID != "org:a" || ref.Kind != "scaffold_run" || ref.ID != "01HY8C5K0M3V0F4E6J7N8P9Q2R" {
		t.Fatalf("run ref = %+v", ref)
	}
	for _, runID := range []string{"", "01HY8C5K0M3V0F4E6J7N8P9Q2R", "run:", "run:run:abc", "run:bad id", "run:bad\nid"} {
		t.Run(runID, func(t *testing.T) {
			if _, err := semanticRunRef("org:a", runID); err == nil {
				t.Fatalf("malformed run ID %q was accepted", runID)
			}
		})
	}
}

type scaffoldSemanticAuthorizer struct {
	check   func(authz.CheckRequest) (bool, error)
	batch   func(authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error)
	checks  []authz.CheckRequest
	batches []authz.BatchCheckRequest
}

func (a *scaffoldSemanticAuthorizer) Check(_ context.Context, request authz.CheckRequest) (bool, error) {
	a.checks = append(a.checks, request)
	if a.check == nil {
		return false, nil
	}
	return a.check(request)
}

func (a *scaffoldSemanticAuthorizer) BatchCheck(_ context.Context, request authz.BatchCheckRequest) ([]authz.BatchCheckDecision, error) {
	a.batches = append(a.batches, request)
	if a.batch == nil {
		return nil, nil
	}
	return a.batch(request)
}

type scaffoldPublicationChecker struct {
	published func(parent, resource authz.ResourceRef) (bool, error)
}

func (c *scaffoldPublicationChecker) Published(_ context.Context, parent, resource authz.ResourceRef) (bool, error) {
	if c.published == nil {
		return false, nil
	}
	return c.published(parent, resource)
}
