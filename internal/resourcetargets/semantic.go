package resourcetargets

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/7K-Inari/inari-server/internal/authz"
	"github.com/7K-Inari/inari-server/internal/orgauth"
)

const semanticTargetPageSize = 100

// TargetCursor identifies the last SQL candidate before authorization filtering.
type TargetCursor struct {
	Name string
	ID   string
}

// TargetPage is one bounded candidate-first authorized target page.
type TargetPage struct {
	Targets    []Target
	NextCursor *TargetCursor
}

func encodeTargetCursor(cursor *TargetCursor) (string, error) {
	if cursor == nil {
		return "", nil
	}
	if cursor.Name == "" || cursor.ID == "" || strings.Contains(cursor.Name, "\n") || strings.Contains(cursor.ID, "\n") {
		return "", errors.New("resourcetargets: invalid target cursor")
	}
	return base64.RawURLEncoding.EncodeToString([]byte(cursor.Name + "\n" + cursor.ID)), nil
}

func decodeTargetCursor(value string) (*TargetCursor, error) {
	if value == "" {
		return nil, nil
	}
	if len(value) > 2048 {
		return nil, errors.New("resourcetargets: target cursor is too long")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("resourcetargets: invalid target cursor: %w", err)
	}
	parts := strings.Split(string(decoded), "\n")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, errors.New("resourcetargets: invalid target cursor")
	}
	return &TargetCursor{Name: parts[0], ID: parts[1]}, nil
}

// NewSemanticService clones a configured service and selects only typed ModelV2 authorization.
func NewSemanticService(svc *Service, az authz.SemanticAuthorizer) (*Service, error) {
	if svc == nil || svc.db == nil || svc.store == nil {
		return nil, errors.New("resourcetargets: semantic service dependencies are required")
	}
	if az == nil {
		return nil, errors.New("resourcetargets: semantic authorizer is required")
	}
	clone := *svc
	clone.authz = nil
	clone.semanticAuthz = az
	return &clone, nil
}

// ListPage evaluates one bounded candidate page through the semantic access path.
func (s *Service) ListPage(ctx context.Context, orgID, subject string, filter ListFilter) (TargetPage, error) {
	if s.semanticAuthz == nil {
		return TargetPage{}, errors.New("resourcetargets: semantic target page requires semantic authorization")
	}
	if filter.Action == "" {
		filter.Action = ActionView
	}
	if _, err := semanticTargetAction(filter.Action); err != nil {
		return TargetPage{}, err
	}
	if filter.Limit == 0 {
		filter.Limit = semanticTargetPageSize
	}
	candidates, next, err := s.store.ListCandidates(ctx, s.db.Pool, orgID, filter.Capability, filter.ResourceRef, filter.Cursor, filter.Limit)
	if err != nil {
		return TargetPage{}, err
	}
	page := TargetPage{Targets: []Target{}, NextCursor: next}
	if len(candidates) == 0 {
		return page, nil
	}
	providerCandidates := make([]*Target, 0, len(candidates))
	providers := make(map[string]Provider, len(candidates))
	for _, target := range candidates {
		provider, err := s.provider(target.Capability())
		if err != nil {
			return TargetPage{}, err
		}
		if !actionSupported(provider, filter.Action) || (!target.Enabled && filter.Action != ActionView) {
			continue
		}
		providerCandidates = append(providerCandidates, target)
		providers[target.ID] = provider
	}
	access, err := s.listAccessSemantic(ctx, orgID, subject, providerCandidates)
	if err != nil {
		return TargetPage{}, err
	}
	authorized := make([]*Target, 0, len(providerCandidates))
	for _, target := range providerCandidates {
		if !target.Enabled || !access[filter.Action][target.ID] {
			continue
		}
		authorized = append(authorized, target)
	}
	if len(authorized) == 0 {
		return page, nil
	}
	snapshots, err := s.loadSnapshots(ctx, orgID, authorized)
	if err != nil {
		return TargetPage{}, err
	}
	for _, target := range authorized {
		provider := providers[target.ID]
		descriptor := *target
		descriptor.Binding, descriptor.Readiness, err = provider.Resolve(target, snapshots[target.ID])
		if err != nil {
			return TargetPage{}, err
		}
		for _, action := range provider.Describe().Actions {
			if access[action][target.ID] {
				descriptor.EffectiveActions = append(descriptor.EffectiveActions, action)
			}
		}
		if !descriptor.Readiness.State.Selectable() && (filter.Action != ActionView || !filter.IncludeUnavailable) {
			continue
		}
		page.Targets = append(page.Targets, descriptor)
	}
	return page, nil
}

func semanticTargetAction(action Action) (authz.Action, error) {
	switch action {
	case ActionView:
		return "resource_targets.read", nil
	case ActionUse:
		return "resource_targets.use", nil
	case ActionProvision:
		return "resource_instances.create", nil
	default:
		return "", invalid("action", "must be view, use, or provision")
	}
}

func semanticTargetRequest(orgID, subject, targetID string, action authz.Action) (authz.CheckRequest, error) {
	resource := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "resource_target", ID: targetID}
	if _, err := resource.OpenFGAObject(); err != nil {
		return authz.CheckRequest{}, fmt.Errorf("resourcetargets: invalid target resource: %w", err)
	}
	request := authz.CheckRequest{OrgID: authz.OrgID(orgID), Subject: authz.Subject{OrgID: authz.OrgID(orgID), UserID: strings.TrimPrefix(subject, "user:")}, Action: action, Resource: resource}
	if _, err := request.Subject.OpenFGAUser(); err != nil {
		return authz.CheckRequest{}, fmt.Errorf("resourcetargets: invalid target subject: %w", err)
	}
	if _, err := authz.CanonicalActionRegistry().IdentityRelation(string(action), resource.Kind); err != nil {
		return authz.CheckRequest{}, fmt.Errorf("resourcetargets: invalid target action: %w", err)
	}
	return request, nil
}

func (s *Service) authorizeCreate(ctx context.Context, orgID, subject string) error {
	if s.semanticAuthz == nil {
		return nil
	}
	request, err := orgauth.OrganizationCheckRequest(orgID, strings.TrimPrefix(subject, "user:"), "resource_targets.manage")
	if err != nil {
		return err
	}
	allowed, err := s.semanticAuthz.Check(ctx, request)
	if err != nil {
		return &AuthorizationError{Err: err}
	}
	if !allowed {
		return ErrTargetDenied
	}
	return nil
}

func (s *Service) authorizeManage(ctx context.Context, orgID, subject, targetID string) error {
	if s.semanticAuthz == nil {
		return nil
	}
	request, err := semanticTargetRequest(orgID, subject, targetID, "resource_targets.manage")
	if err != nil {
		return err
	}
	allowed, err := s.semanticAuthz.Check(ctx, request)
	if err != nil {
		return &AuthorizationError{Err: err}
	}
	if !allowed {
		return ErrTargetDenied
	}
	return nil
}

func (s *Service) listAccessSemantic(ctx context.Context, orgID, subject string, targets []*Target) (map[Action]map[string]bool, error) {
	out := map[Action]map[string]bool{ActionView: {}, ActionUse: {}, ActionProvision: {}}
	if len(targets) == 0 {
		return out, nil
	}
	if len(targets) > semanticTargetPageSize {
		return nil, fmt.Errorf("resourcetargets: semantic candidate page exceeds %d", semanticTargetPageSize)
	}
	if s.semanticAuthz == nil {
		return nil, errors.New("resourcetargets: semantic authorizer is not configured")
	}
	candidates := make([]authz.ResourceRef, 0, len(targets))
	for _, target := range targets {
		if target == nil || target.OrgID != orgID {
			return nil, errors.New("resourcetargets: candidate organization mismatch")
		}
		candidates = append(candidates, authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: "resource_target", ID: target.ID})
	}
	for _, action := range []Action{ActionView, ActionUse, ActionProvision} {
		canonical, err := semanticTargetAction(action)
		if err != nil {
			return nil, err
		}
		decisions, err := s.semanticAuthz.BatchCheck(ctx, authz.BatchCheckRequest{
			OrgID: authz.OrgID(orgID), Subject: authz.Subject{OrgID: authz.OrgID(orgID), UserID: strings.TrimPrefix(subject, "user:")},
			Action: canonical, ResourceKind: "resource_target", Candidates: candidates,
		})
		if err != nil {
			return nil, &AuthorizationError{Err: err}
		}
		if len(decisions) != len(candidates) {
			return nil, &AuthorizationError{Err: errors.New("semantic BatchCheck returned an incomplete candidate page")}
		}
		for index, decision := range decisions {
			if decision.Resource != candidates[index] {
				return nil, &AuthorizationError{Err: errors.New("semantic BatchCheck changed candidate ordering")}
			}
			if decision.Allowed {
				out[action][decision.Resource.ID] = true
			}
		}
	}
	return out, nil
}
