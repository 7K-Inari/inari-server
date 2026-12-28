package authz

import (
	"context"
	"fmt"
	"reflect"
)

// OrgID is the canonical organization identifier required by semantic authorization.
type OrgID string

// Action is one exact action ID from the CanonicalActionRegistry.
type Action string

// CheckRequest is one semantic identity decision over an exact canonical resource.
type CheckRequest struct {
	OrgID    OrgID
	Subject  Subject
	Action   Action
	Resource ResourceRef
}

// SemanticAuthorizer is the typed V2-only authorization contract. It deliberately
// does not expose raw OpenFGA objects or ListObjects.
type SemanticAuthorizer interface {
	Check(ctx context.Context, request CheckRequest) (bool, error)
	BatchCheck(ctx context.Context, request BatchCheckRequest) ([]BatchCheckDecision, error)
}

// DirectSemanticAuthorizer evaluates semantic requests directly against OpenFGA.
type DirectSemanticAuthorizer struct {
	resolver *OrganizationStoreResolver
	batch    *BoundedBatchChecker
}

func NewDirectSemanticAuthorizer(resolver *OrganizationStoreResolver) (*DirectSemanticAuthorizer, error) {
	if resolver == nil {
		return nil, fmt.Errorf("authz: semantic organization store resolver is required")
	}
	batch, err := NewBoundedBatchChecker(resolver)
	if err != nil {
		return nil, err
	}
	return &DirectSemanticAuthorizer{resolver: resolver, batch: batch}, nil
}

type semanticCheckTuple struct {
	user     string
	relation string
	object   string
}

func canonicalSemanticCheckTuple(request CheckRequest) (semanticCheckTuple, error) {
	if err := validateOrganizationID(string(request.OrgID)); err != nil {
		return semanticCheckTuple{}, err
	}
	if request.Subject.OrgID != request.OrgID {
		return semanticCheckTuple{}, fmt.Errorf("authz: Check subject organization %q does not match request %q", request.Subject.OrgID, request.OrgID)
	}
	if request.Resource.OrgID != request.OrgID {
		return semanticCheckTuple{}, fmt.Errorf("authz: Check resource organization %q does not match request %q", request.Resource.OrgID, request.OrgID)
	}
	user, err := request.Subject.OpenFGAUser()
	if err != nil {
		return semanticCheckTuple{}, err
	}
	relation, err := CanonicalActionRegistry().IdentityRelation(string(request.Action), request.Resource.Kind)
	if err != nil {
		return semanticCheckTuple{}, fmt.Errorf("authz: invalid Check action: %w", err)
	}
	object, err := request.Resource.OpenFGAObject()
	if err != nil {
		return semanticCheckTuple{}, fmt.Errorf("authz: invalid Check resource: %w", err)
	}
	return semanticCheckTuple{user: user, relation: relation, object: object}, nil
}

func (a *DirectSemanticAuthorizer) Check(ctx context.Context, request CheckRequest) (bool, error) {
	tuple, err := canonicalSemanticCheckTuple(request)
	if err != nil {
		return false, err
	}
	if a == nil || a.resolver == nil {
		return false, fmt.Errorf("authz: semantic organization store resolver is not configured")
	}
	store, err := a.resolver.StoreForOrganization(request.OrgID)
	if err != nil {
		return false, fmt.Errorf("authz: resolve semantic store: %w", err)
	}
	if err := requireModelV2(store); err != nil {
		return false, err
	}
	allowed, err := store.Check(ctx, tuple.user, tuple.relation, tuple.object)
	if err != nil {
		return false, err
	}
	return allowed, nil
}

func (a *DirectSemanticAuthorizer) BatchCheck(ctx context.Context, request BatchCheckRequest) ([]BatchCheckDecision, error) {
	if a == nil || a.batch == nil {
		return nil, fmt.Errorf("authz: semantic BatchCheck is not configured")
	}
	return a.batch.BatchCheck(ctx, request)
}

// requireModelV2 proves the selected underlying store's release at the operation
// boundary. Missing metadata is not an implicit V2 opt-in.
func requireModelV2(store any) error {
	if store == nil {
		return fmt.Errorf("authz: semantic store release metadata is unavailable")
	}
	value := reflect.ValueOf(store)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if value.IsNil() {
			return fmt.Errorf("authz: semantic store release metadata is unavailable")
		}
	}
	release, ok := store.(interface{ AuthorizationModelVersion() string })
	if !ok {
		return fmt.Errorf("authz: semantic store does not expose authorization release metadata")
	}
	version := release.AuthorizationModelVersion()
	if version != ModelV2Version {
		return fmt.Errorf("authz: semantic store release %q is not pinned ModelV2 %q", version, ModelV2Version)
	}
	return nil
}

var _ SemanticAuthorizer = (*DirectSemanticAuthorizer)(nil)
