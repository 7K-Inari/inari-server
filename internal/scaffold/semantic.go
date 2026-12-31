package scaffold

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/iam"
	"github.com/7K-Inari/inari-server/internal/types"
)

func semanticRunRef(orgID, runID string) (authz.ResourceRef, error) {
	if !strings.HasPrefix(runID, "run:") {
		return authz.ResourceRef{}, fmt.Errorf("scaffold: semantic run ID requires canonical run: prefix")
	}
	trimmed := strings.TrimPrefix(runID, "run:")
	if trimmed == "" || strings.HasPrefix(trimmed, "run:") {
		return authz.ResourceRef{}, fmt.Errorf("scaffold: semantic run ID is empty or double prefixed")
	}
	irn, err := iam.NewIRN(orgID, "scaffold_run", trimmed)
	if err != nil {
		return authz.ResourceRef{}, fmt.Errorf("scaffold: invalid semantic run identity: %w", err)
	}
	ref, err := irn.ResourceRef(orgID)
	if err != nil {
		return authz.ResourceRef{}, fmt.Errorf("scaffold: invalid semantic run resource: %w", err)
	}
	return ref, nil
}

// SemanticTemplatePage is one bounded, authorized template candidate page.
type SemanticTemplatePage struct {
	Templates  []TemplateSummary `json:"templates"`
	NextOffset *int              `json:"nextOffset,omitempty"`
	Narrowed   bool              `json:"narrowed,omitempty"`
}

type semanticTemplateCatalog interface {
	CheckOrganization(ctx context.Context, subject authz.Subject, orgID string, action authz.Action) error
	ListTemplates(ctx context.Context, subject authz.Subject, orgID string, opts types.CatalogListOptions) (*catalog.SemanticListPage, error)
	GetTemplateItem(ctx context.Context, subject authz.Subject, orgID, itemID string, action authz.Action) (*catalog.ItemView, error)
}

// SemanticService applies semantic template and structural run authorization.
type SemanticService struct {
	svc        *Service
	catalog    semanticTemplateCatalog
	authorizer authz.SemanticAuthorizer
}

func NewSemanticService(svc *Service, semanticCatalog semanticTemplateCatalog, authorizer authz.SemanticAuthorizer) (*SemanticService, error) {
	if svc == nil || svc.db == nil || svc.store == nil || svc.catalog == nil {
		return nil, errors.New("scaffold: semantic service dependencies are required")
	}
	if semanticCatalog == nil {
		return nil, errors.New("scaffold: semantic template catalog is required")
	}
	if authorizer == nil {
		return nil, errors.New("scaffold: semantic authorizer is required")
	}
	return &SemanticService{svc: svc, catalog: semanticCatalog, authorizer: authorizer}, nil
}

func (s *SemanticService) ListTemplates(ctx context.Context, subject authz.Subject, orgID string, opts types.CatalogListOptions) (*SemanticTemplatePage, error) {
	candidates, err := s.catalog.ListTemplates(ctx, subject, orgID, opts)
	if err != nil {
		return nil, err
	}
	out := &SemanticTemplatePage{Templates: make([]TemplateSummary, 0, len(candidates.Items)), NextOffset: candidates.NextOffset, Narrowed: candidates.Narrowed}
	for i := range candidates.Items {
		summary, err := s.svc.summary(ctx, orgID, &candidates.Items[i])
		if err != nil {
			s.svc.log.Warn("scaffold: skipping template without resolvable version", "item", candidates.Items[i].ID, "error", err)
			continue
		}
		out.Templates = append(out.Templates, *summary)
	}
	return out, nil
}

func (s *SemanticService) GetTemplate(ctx context.Context, subject authz.Subject, orgID, name string) (*TemplateDetail, error) {
	if err := s.catalog.CheckOrganization(ctx, subject, orgID, "organization.read"); err != nil {
		return nil, err
	}
	item, err := s.catalog.GetTemplateItem(ctx, subject, orgID, name, "templates.templates.read")
	if err != nil {
		return nil, semanticTemplateError(err)
	}
	summary, err := s.svc.summary(ctx, orgID, item)
	if err != nil {
		return nil, err
	}
	version, err := s.svc.catalog.GetVersion(ctx, item.ID, summary.Version)
	if err != nil {
		return nil, fmt.Errorf("scaffold: template version %s: %w", summary.Version, err)
	}
	return &TemplateDetail{TemplateSummary: *summary, Schema: version.Schema, UISchema: version.UIHints}, nil
}

func (s *SemanticService) CreateRun(ctx context.Context, subject authz.Subject, orgID, name, version, displayName string, values json.RawMessage) (*types.ScaffoldRun, []types.ScaffoldRunStep, bool, error) {
	return s.CreateRunExact(ctx, subject, orgID, name, version, displayName, values, "")
}

func (s *SemanticService) CreateRunExact(ctx context.Context, subject authz.Subject, orgID, name, version, displayName string, values json.RawMessage, expectedDigest string) (*types.ScaffoldRun, []types.ScaffoldRunStep, bool, error) {
	item, err := s.catalog.GetTemplateItem(ctx, subject, orgID, name, "templates.runs.create")
	if err != nil {
		return nil, nil, false, semanticTemplateError(err)
	}
	return s.svc.createRunExactItem(ctx, subject.UserID, orgID, item, version, displayName, values, expectedDigest)
}

func semanticTemplateError(err error) error {
	if errors.Is(err, catalog.ErrItemNotFound) {
		return ErrTemplateNotFound
	}
	return err
}

func (s *SemanticService) GetRun(ctx context.Context, subject authz.Subject, orgID, runID string) (*types.ScaffoldRun, []types.ScaffoldRunStep, error) {
	if err := s.catalog.CheckOrganization(ctx, subject, orgID, "organization.read"); err != nil {
		return nil, nil, err
	}
	run, err := s.authorizeRun(ctx, subject, orgID, runID, "templates.runs.read")
	if err != nil {
		return nil, nil, err
	}
	steps, err := s.svc.store.ListSteps(ctx, s.svc.db.Pool, run.ID)
	if err != nil {
		return nil, nil, err
	}
	return run, steps, nil
}

func (s *SemanticService) CancelRun(ctx context.Context, subject authz.Subject, orgID, runID string) error {
	if _, err := s.authorizeRun(ctx, subject, orgID, runID, "templates.runs.cancel"); err != nil {
		return err
	}
	return s.svc.CancelRun(ctx, subject.UserID, orgID, runID)
}

func (s *SemanticService) RetryRun(ctx context.Context, subject authz.Subject, orgID, runID string) (*types.ScaffoldRun, []types.ScaffoldRunStep, error) {
	if _, err := s.authorizeRun(ctx, subject, orgID, runID, "templates.runs.retry"); err != nil {
		return nil, nil, err
	}
	return s.svc.RetryRun(ctx, subject.UserID, orgID, runID)
}

func (s *SemanticService) authorizeRun(ctx context.Context, subject authz.Subject, orgID, runID string, action authz.Action) (*types.ScaffoldRun, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, ErrRunNotFound
	}
	run, err := s.svc.store.GetRun(ctx, s.svc.db.Pool, orgID, runID)
	if err != nil {
		return nil, err
	}
	ref, err := semanticRunRef(orgID, run.ID)
	if err != nil {
		return nil, ErrRunNotFound
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: action, Resource: ref})
	if err != nil {
		return nil, fmt.Errorf("scaffold: semantic run check: %w", err)
	}
	if !allowed {
		return nil, ErrRunNotFound
	}
	return run, nil
}
