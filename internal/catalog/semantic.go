package catalog

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/capabilities"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/types"
)

// ErrSemanticPermissionDenied is returned for organization-level semantic denials.
var ErrSemanticPermissionDenied = errors.New("catalog: semantic permission denied")

// SemanticDiscoveries supplies live discovered candidates from current PostgreSQL state.
type SemanticDiscoveries interface {
	ListSemanticCandidates(ctx context.Context, q db.Querier, orgID, clusterID, query string, limit, offset int) ([]capabilities.SemanticCandidate, error)
	GetSemanticCandidate(ctx context.Context, q db.Querier, orgID, clusterID, stableID string) (*capabilities.SemanticCandidate, error)
}

// SemanticListPage is one resumable authorized subset of a bounded candidate page.
type SemanticListPage struct {
	Items      []ItemView `json:"items"`
	NextOffset *int       `json:"nextOffset,omitempty"`
	Narrowed   bool       `json:"narrowed,omitempty"`
}

// SemanticService applies publication and identity authorization to catalog consumers.
type SemanticService struct {
	svc         *Service
	discoveries SemanticDiscoveries
	authorizer  authz.SemanticAuthorizer
	publication PublicationParentChecker
}

func NewSemanticService(svc *Service, discoveries SemanticDiscoveries, authorizer authz.SemanticAuthorizer, publication PublicationParentChecker) (*SemanticService, error) {
	if svc == nil || svc.db == nil || svc.store == nil {
		return nil, errors.New("catalog: semantic legacy service and store are required")
	}
	if discoveries == nil {
		return nil, errors.New("catalog: semantic discoveries are required")
	}
	if authorizer == nil {
		return nil, errors.New("catalog: semantic authorizer is required")
	}
	if publication == nil {
		return nil, errors.New("catalog: semantic publication checker is required")
	}
	return &SemanticService{svc: svc, discoveries: discoveries, authorizer: authorizer, publication: publication}, nil
}

func (s *SemanticService) CheckOrganization(ctx context.Context, subject authz.Subject, orgID string, action authz.Action) error {
	if subject.OrgID != authz.OrgID(orgID) {
		return ErrSemanticPermissionDenied
	}
	ref := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "organization", ID: strings.TrimPrefix(orgID, "org:")}
	if _, err := ref.OpenFGAObject(); err != nil {
		return fmt.Errorf("catalog: invalid organization authorization: %w", err)
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: action, Resource: ref})
	if err != nil {
		return fmt.Errorf("catalog: semantic organization check: %w", err)
	}
	if !allowed {
		return ErrSemanticPermissionDenied
	}
	return nil
}

func (s *SemanticService) ListVisible(ctx context.Context, subject authz.Subject, orgID string, opts types.CatalogListOptions) (*SemanticListPage, error) {
	return s.listKind(ctx, subject, orgID, "catalog_item", opts)
}

func (s *SemanticService) ListTemplates(ctx context.Context, subject authz.Subject, orgID string, opts types.CatalogListOptions) (*SemanticListPage, error) {
	return s.listKind(ctx, subject, orgID, "template", opts)
}

func (s *SemanticService) listKind(ctx context.Context, subject authz.Subject, orgID, kind string, opts types.CatalogListOptions) (*SemanticListPage, error) {
	if err := s.CheckOrganization(ctx, subject, orgID, "organization.read"); err != nil {
		return nil, err
	}
	if opts.Limit <= 0 || opts.Limit > capabilities.MaxSemanticPageCandidates || opts.Offset < 0 || opts.Offset > capabilities.MaxSemanticOffset {
		return nil, fmt.Errorf("catalog: semantic page limit/offset outside bounds: %d/%d", opts.Limit, opts.Offset)
	}
	if kind == "template" {
		if opts.Source != "" && opts.Source != string(types.CatalogSourceTemplate) {
			return &SemanticListPage{Items: []ItemView{}, Narrowed: true}, nil
		}
		opts.Source = string(types.CatalogSourceTemplate)
	}
	var cluster *authz.ResourceRef
	if opts.ClusterID != "" {
		ref, err := s.svc.store.semanticClusterRef(ctx, s.svc.db.Pool, orgID, opts.ClusterID)
		if errors.Is(err, ErrItemNotFound) {
			return &SemanticListPage{Items: []ItemView{}, Narrowed: true}, nil
		}
		if err != nil {
			return nil, err
		}
		cluster = &ref
	}
	readLimit := opts.Offset + opts.Limit + 1
	stored, err := s.svc.store.listSemanticCandidates(ctx, s.svc.db.Pool, orgID, kind, opts, readLimit)
	if err != nil {
		return nil, err
	}
	candidates := append(make([]capabilities.SemanticCandidate, 0, len(stored)+readLimit), stored...)
	if kind == "catalog_item" && cluster != nil && semanticLiveDiscoverySelected(opts) {
		live, err := s.discoveries.ListSemanticCandidates(ctx, s.svc.db.Pool, orgID, cluster.ID, opts.Query, readLimit, 0)
		if err != nil {
			return nil, err
		}
		for _, candidate := range live {
			if matchesFacet(candidate.Item, opts) {
				candidates = append(candidates, candidate)
			}
		}
	}
	sortSemanticCandidates(candidates, opts.Sort)
	if opts.Offset >= len(candidates) {
		return &SemanticListPage{Items: []ItemView{}}, nil
	}
	end := min(opts.Offset+opts.Limit, len(candidates))
	pageCandidates := candidates[opts.Offset:end]
	page := &SemanticListPage{}
	if len(candidates) > end && end <= capabilities.MaxSemanticOffset {
		next := end
		page.NextOffset = &next
	}
	published, err := s.filterPublished(ctx, orgID, cluster, pageCandidates)
	if err != nil {
		return nil, err
	}
	allowed, narrowed, err := s.filterIdentity(ctx, subject, orgID, kind, published, len(pageCandidates))
	if err != nil {
		return nil, err
	}
	page.Narrowed = narrowed
	page.Items, err = s.viewsForCandidates(ctx, orgID, allowed)
	if err != nil {
		return nil, err
	}
	return page, nil
}

func semanticLiveDiscoverySelected(opts types.CatalogListOptions) bool {
	return (opts.Source == "" || opts.Source == string(types.CatalogSourceDiscovered)) && opts.SourceID == "" && opts.TrustTier == "" && opts.Category == ""
}

func sortSemanticCandidates(candidates []capabilities.SemanticCandidate, sortBy string) {
	items := make([]types.CatalogItem, len(candidates))
	for i := range candidates {
		items[i] = candidates[i].Item
	}
	sortCatalogItems(items, sortBy)
	rank := make(map[string]int, len(items))
	for i := range items {
		rank[items[i].ID] = i
	}
	sort.SliceStable(candidates, func(i, j int) bool { return rank[candidates[i].Item.ID] < rank[candidates[j].Item.ID] })
}

func (s *SemanticService) filterPublished(ctx context.Context, orgID string, cluster *authz.ResourceRef, candidates []capabilities.SemanticCandidate) ([]capabilities.SemanticCandidate, error) {
	organization := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "organization", ID: strings.TrimPrefix(orgID, "org:")}
	published := make([]capabilities.SemanticCandidate, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.Resource.OrgID != authz.OrgID(orgID) || !validSemanticKind(candidate.Resource.Kind) {
			return nil, errors.New("catalog: candidate projection attestation does not match request")
		}
		allowed, err := s.publication.Published(ctx, organization, candidate.Resource)
		if err != nil {
			return nil, err
		}
		if !allowed && cluster != nil {
			if candidate.Item.Source == types.CatalogSourceDiscovered && candidate.ClusterID != cluster.ID {
				return nil, errors.New("catalog: discovered candidate cluster does not match attested request")
			}
			allowed, err = s.publication.Published(ctx, *cluster, candidate.Resource)
			if err != nil {
				return nil, err
			}
		}
		if allowed {
			published = append(published, candidate)
		}
	}
	return published, nil
}

func (s *SemanticService) filterIdentity(ctx context.Context, subject authz.Subject, orgID, kind string, candidates []capabilities.SemanticCandidate, originalCount int) ([]capabilities.SemanticCandidate, bool, error) {
	if len(candidates) == 0 {
		return []capabilities.SemanticCandidate{}, originalCount != 0, nil
	}
	if len(candidates) > capabilities.MaxSemanticPageCandidates {
		return nil, false, fmt.Errorf("catalog: identity candidate page exceeds %d", capabilities.MaxSemanticPageCandidates)
	}
	refs := make([]authz.ResourceRef, len(candidates))
	for i := range candidates {
		if candidates[i].Resource.Kind != kind {
			return nil, false, errors.New("catalog: candidate logical kind changed during authorization")
		}
		refs[i] = candidates[i].Resource
	}
	decisions, err := s.authorizer.BatchCheck(ctx, authz.BatchCheckRequest{
		OrgID: authz.OrgID(orgID), Subject: subject, Action: semanticReadAction(kind), ResourceKind: kind, Candidates: refs,
	})
	if err != nil {
		return nil, false, fmt.Errorf("catalog: semantic candidate BatchCheck: %w", err)
	}
	if len(decisions) != len(candidates) {
		return nil, false, errors.New("catalog: semantic BatchCheck returned an incomplete page")
	}
	indices := make(map[authz.ResourceRef]int, len(candidates))
	for i := range refs {
		indices[refs[i]] = i
	}
	allowed := make([]capabilities.SemanticCandidate, 0, len(candidates))
	seen := make(map[int]struct{}, len(candidates))
	for _, decision := range decisions {
		index, ok := indices[decision.Resource]
		if !ok {
			return nil, false, errors.New("catalog: semantic BatchCheck returned an unexpected candidate")
		}
		if _, duplicate := seen[index]; duplicate {
			return nil, false, errors.New("catalog: semantic BatchCheck returned a duplicate candidate")
		}
		seen[index] = struct{}{}
		if decision.Allowed {
			allowed = append(allowed, candidates[index])
		}
	}
	if len(seen) != len(candidates) {
		return nil, false, errors.New("catalog: semantic BatchCheck omitted a candidate")
	}
	sort.SliceStable(allowed, func(i, j int) bool { return indices[allowed[i].Resource] < indices[allowed[j].Resource] })
	return allowed, len(allowed) != originalCount, nil
}

func semanticReadAction(kind string) authz.Action {
	if kind == "template" {
		return "templates.templates.read"
	}
	return "catalog.items.read"
}

func (s *SemanticService) GetItem(ctx context.Context, subject authz.Subject, orgID, clusterID, itemID string) (*ItemView, error) {
	if err := s.CheckOrganization(ctx, subject, orgID, "organization.read"); err != nil {
		return nil, err
	}
	candidate, err := s.authorizeExactCandidate(ctx, subject, orgID, clusterID, itemID, "catalog_item", "catalog.items.read")
	if err != nil {
		return nil, err
	}
	views, err := s.viewsForCandidates(ctx, orgID, []capabilities.SemanticCandidate{*candidate})
	if err != nil {
		return nil, err
	}
	return &views[0], nil
}

func (s *SemanticService) GetTemplateItem(ctx context.Context, subject authz.Subject, orgID, itemID string, action authz.Action) (*ItemView, error) {
	candidate, err := s.authorizeExactCandidate(ctx, subject, orgID, "", itemID, "template", action)
	if err != nil {
		return nil, err
	}
	views, err := s.viewsForCandidates(ctx, orgID, []capabilities.SemanticCandidate{*candidate})
	if err != nil {
		return nil, err
	}
	return &views[0], nil
}

func (s *SemanticService) authorizeExactCandidate(ctx context.Context, subject authz.Subject, orgID, clusterID, itemID, kind string, action authz.Action) (*capabilities.SemanticCandidate, error) {
	if subject.OrgID != authz.OrgID(orgID) {
		return nil, ErrItemNotFound
	}
	var cluster *authz.ResourceRef
	if clusterID != "" {
		ref, err := s.svc.store.semanticClusterRef(ctx, s.svc.db.Pool, orgID, clusterID)
		if errors.Is(err, ErrItemNotFound) {
			return nil, ErrItemNotFound
		}
		if err != nil {
			return nil, err
		}
		cluster = &ref
	}
	var candidate *capabilities.SemanticCandidate
	var err error
	if kind == "catalog_item" && strings.HasPrefix(itemID, "discovered:") {
		if cluster == nil {
			return nil, ErrItemNotFound
		}
		candidate, err = s.discoveries.GetSemanticCandidate(ctx, s.svc.db.Pool, orgID, cluster.ID, itemID)
		if errors.Is(err, capabilities.ErrSemanticCandidateNotFound) {
			return nil, ErrItemNotFound
		}
	} else {
		candidate, err = s.svc.store.getSemanticCandidate(ctx, s.svc.db.Pool, orgID, kind, itemID)
	}
	if err != nil {
		return nil, err
	}
	if candidate == nil || candidate.Resource.Kind != kind || candidate.Resource.OrgID != authz.OrgID(orgID) {
		return nil, ErrItemNotFound
	}
	published, err := s.filterPublished(ctx, orgID, cluster, []capabilities.SemanticCandidate{*candidate})
	if err != nil {
		return nil, err
	}
	if len(published) != 1 {
		return nil, ErrItemNotFound
	}
	allowed, err := s.authorizer.Check(ctx, authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: subject, Action: action, Resource: candidate.Resource})
	if err != nil {
		return nil, fmt.Errorf("catalog: semantic resource check: %w", err)
	}
	if !allowed {
		return nil, ErrItemNotFound
	}
	return candidate, nil
}

func (s *SemanticService) EnsureUsable(ctx context.Context, subject authz.Subject, orgID, clusterID, itemID string) error {
	_, err := s.authorizeExactCandidate(ctx, subject, orgID, clusterID, itemID, "catalog_item", "catalog.items.use")
	return err
}

func (s *SemanticService) SetPin(ctx context.Context, subject authz.Subject, orgID, itemID, version string) error {
	if _, err := s.authorizeExactCandidate(ctx, subject, orgID, "", itemID, "catalog_item", "catalog.items.pin"); err != nil {
		return err
	}
	return s.svc.SetPin(ctx, "user:"+subject.UserID, orgID, itemID, version)
}

func (s *SemanticService) DeletePin(ctx context.Context, subject authz.Subject, orgID, itemID string) error {
	if _, err := s.authorizeExactCandidate(ctx, subject, orgID, "", itemID, "catalog_item", "catalog.items.pin"); err != nil {
		return err
	}
	return s.svc.DeletePin(ctx, "user:"+subject.UserID, orgID, itemID)
}

func (s *SemanticService) EffectiveVersion(ctx context.Context, orgID, itemID, channel string) (string, error) {
	return s.svc.EffectiveVersion(ctx, orgID, itemID, channel)
}

func (s *SemanticService) GetVersion(ctx context.Context, itemID, version string) (*types.CatalogItemVersion, error) {
	return s.svc.GetVersion(ctx, itemID, version)
}

func (s *SemanticService) SyncKind(ctx context.Context, subject authz.Subject, orgID, kind string) (int, error) {
	action, err := semanticSourceAction(kind)
	if err != nil {
		return 0, err
	}
	if err := s.CheckOrganization(ctx, subject, orgID, action); err != nil {
		return 0, err
	}
	return s.svc.SyncKind(ctx, kind)
}

func (s *SemanticService) ListTrustedSourceStates(ctx context.Context, subject authz.Subject, orgID, kind string) ([]types.TrustedSourceStatus, error) {
	action, err := semanticSourceAction(kind)
	if err != nil {
		return nil, err
	}
	if err := s.CheckOrganization(ctx, subject, orgID, action); err != nil {
		return nil, err
	}
	return s.svc.ListTrustedSourceStates(ctx, kind)
}

func semanticSourceAction(kind string) (authz.Action, error) {
	switch kind {
	case "catalog":
		return "catalog.sources.manage", nil
	case "template":
		return "templates.sources.manage", nil
	default:
		return "", fmt.Errorf("catalog: unknown semantic source kind %q", kind)
	}
}

func (s *SemanticService) viewsForCandidates(ctx context.Context, orgID string, candidates []capabilities.SemanticCandidate) ([]ItemView, error) {
	ids := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.Item.Source != types.CatalogSourceDiscovered {
			ids = append(ids, candidate.Item.ID)
		}
	}
	versions, err := s.svc.store.ListVersionsForItems(ctx, s.svc.db.Pool, ids)
	if err != nil {
		return nil, err
	}
	pins, err := s.svc.store.PinsForOrg(ctx, s.svc.db.Pool, orgID)
	if err != nil {
		return nil, err
	}
	states, err := s.svc.sourceStateMap(ctx)
	if err != nil {
		return nil, err
	}
	views := make([]ItemView, 0, len(candidates))
	for _, candidate := range candidates {
		view := ItemView{CatalogItem: candidate.Item, SourceState: states[candidate.Item.SourceID]}
		if candidate.Item.Source != types.CatalogSourceDiscovered {
			view.Versions = versions[candidate.Item.ID]
			view.PinnedVersion = pins[candidate.Item.ID]
		}
		views = append(views, view)
	}
	return views, nil
}
