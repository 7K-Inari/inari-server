package deploymentplan

import (
	"context"
	"errors"
	"fmt"
	"strings"

	trustedsource "github.com/7K-Inari/inari-api/contract/trustedsource/v1"
	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/catalog"
	"github.com/7K-Inari/inari-server/internal/resourcetargets"
	"github.com/7K-Inari/inari-server/internal/types"
)

const maxSemanticPlanWork = 1000

// SemanticCatalog is the reviewed catalog/template consumer contract used by plans.
type SemanticCatalog interface {
	EnsureUsable(ctx context.Context, subject authz.Subject, orgID, clusterID, itemID string) error
	ListVisible(ctx context.Context, subject authz.Subject, orgID string, options types.CatalogListOptions) (*catalog.SemanticListPage, error)
	GetTemplateItem(ctx context.Context, subject authz.Subject, orgID, itemID string, action authz.Action) (*catalog.ItemView, error)
}

type semanticSubjectContextKey struct{}

func withSemanticSubject(ctx context.Context, orgID, requester string) context.Context {
	return context.WithValue(ctx, semanticSubjectContextKey{}, authz.Subject{OrgID: authz.OrgID(orgID), UserID: strings.TrimPrefix(requester, "user:")})
}

func semanticSubjectFrom(ctx context.Context, orgID string) (authz.Subject, error) {
	subject, ok := ctx.Value(semanticSubjectContextKey{}).(authz.Subject)
	if !ok || subject.OrgID != authz.OrgID(orgID) {
		return authz.Subject{}, errors.New("deploymentplan: semantic request subject is missing or cross-org")
	}
	if _, err := subject.OpenFGAUser(); err != nil {
		return authz.Subject{}, err
	}
	return subject, nil
}

type semanticCatalogAdapter struct {
	legacy   Catalog
	semantic SemanticCatalog
}

func (a *semanticCatalogAdapter) GetItemByID(ctx context.Context, itemID string) (*types.CatalogItem, error) {
	return a.legacy.GetItemByID(ctx, itemID)
}
func (a *semanticCatalogAdapter) EffectiveVersion(ctx context.Context, orgID, itemID, channel string) (string, error) {
	return a.legacy.EffectiveVersion(ctx, orgID, itemID, channel)
}
func (a *semanticCatalogAdapter) VersionPin(ctx context.Context, orgID, itemID string) (string, error) {
	return a.legacy.VersionPin(ctx, orgID, itemID)
}
func (a *semanticCatalogAdapter) GetVersion(ctx context.Context, itemID, version string) (*types.CatalogItemVersion, error) {
	return a.legacy.GetVersion(ctx, itemID, version)
}
func (a *semanticCatalogAdapter) ListVersions(ctx context.Context, itemID string) ([]types.CatalogItemVersion, error) {
	return a.legacy.ListVersions(ctx, itemID)
}
func (a *semanticCatalogAdapter) AdmitVersion(ctx context.Context, itemID, version string, environment trustedsource.Environment) (*catalog.AdmittedVersion, error) {
	return a.legacy.AdmitVersion(ctx, itemID, version, environment)
}

func (a *semanticCatalogAdapter) ListVisible(ctx context.Context, orgID string, options types.CatalogListOptions) ([]catalog.ItemView, int, error) {
	subject, err := semanticSubjectFrom(ctx, orgID)
	if err != nil {
		return nil, 0, err
	}
	if options.Limit == 0 {
		options.Limit = 100
	}
	items := []catalog.ItemView{}
	work := 0
	for {
		work += options.Limit
		if work > maxSemanticPlanWork {
			return nil, 0, errors.New("deploymentplan: semantic catalog candidate work exceeds 1000")
		}
		page, err := a.semantic.ListVisible(ctx, subject, orgID, options)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, page.Items...)
		if page.NextOffset == nil {
			return items, len(items), nil
		}
		if *page.NextOffset <= options.Offset {
			return nil, 0, errors.New("deploymentplan: semantic catalog cursor did not advance")
		}
		options.Offset = *page.NextOffset
	}
}

func (a *semanticCatalogAdapter) EnsureVisible(ctx context.Context, orgID, clusterID, itemID string) error {
	subject, err := semanticSubjectFrom(ctx, orgID)
	if err != nil {
		return err
	}
	item, err := a.legacy.GetItemByID(ctx, itemID)
	if err != nil {
		return err
	}
	if item.Source == types.CatalogSourceTemplate {
		_, err = a.semantic.GetTemplateItem(ctx, subject, orgID, itemID, "templates.runs.create")
		return err
	}
	return a.semantic.EnsureUsable(ctx, subject, orgID, clusterID, itemID)
}

type semanticTargetPager interface {
	ListPage(ctx context.Context, orgID, subject string, filter resourcetargets.ListFilter) (resourcetargets.TargetPage, error)
}

type semanticTargetsAdapter struct {
	Targets
	pager semanticTargetPager
}

func (a *semanticTargetsAdapter) List(ctx context.Context, orgID, subject string, filter resourcetargets.ListFilter) ([]resourcetargets.Target, error) {
	filter.Limit = 100
	filter.Cursor = nil
	targets := []resourcetargets.Target{}
	work := 0
	var previous string
	for {
		work += filter.Limit
		if work > maxSemanticPlanWork {
			return nil, errors.New("deploymentplan: semantic target candidate work exceeds 1000")
		}
		page, err := a.pager.ListPage(ctx, orgID, subject, filter)
		if err != nil {
			return nil, err
		}
		targets = append(targets, page.Targets...)
		if page.NextCursor == nil {
			return targets, nil
		}
		current := page.NextCursor.Name + "\x00" + page.NextCursor.ID
		if current == previous {
			return nil, errors.New("deploymentplan: semantic target cursor did not advance")
		}
		previous = current
		filter.Cursor = page.NextCursor
	}
}

// NewSemanticService clones a configured plan service with semantic dependencies.
func NewSemanticService(svc *Service, authorizer authz.SemanticAuthorizer, semanticCatalog SemanticCatalog) (*Service, error) {
	if svc == nil || authorizer == nil || semanticCatalog == nil || svc.catalog == nil || svc.targets == nil {
		return nil, errors.New("deploymentplan: semantic service dependencies are required")
	}
	pager, ok := svc.targets.(semanticTargetPager)
	if !ok {
		return nil, fmt.Errorf("deploymentplan: semantic target ListPage contract is required")
	}
	clone := *svc
	clone.semanticAuthz = authorizer
	clone.catalog = &semanticCatalogAdapter{legacy: svc.catalog, semantic: semanticCatalog}
	clone.targets = &semanticTargetsAdapter{Targets: svc.targets, pager: pager}
	return &clone, nil
}

func (s *Service) bindSemanticSubject(ctx context.Context, orgID, requester string) context.Context {
	if s.semanticAuthz == nil {
		return ctx
	}
	return withSemanticSubject(ctx, orgID, requester)
}

func (s *Service) applicationTargetAction() resourcetargets.Action {
	if s.semanticAuthz != nil {
		return resourcetargets.ActionProvision
	}
	return resourcetargets.ActionUse
}
