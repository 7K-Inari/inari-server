package authz

import (
	"context"
	"fmt"

	openfga "github.com/openfga/go-sdk"
	"github.com/openfga/go-sdk/client"
)

const (
	// MaxBatchCheckCandidates is the largest accepted candidate page.
	MaxBatchCheckCandidates = 100
	// BatchCheckChunkSize is the largest server-side BatchCheck request.
	BatchCheckChunkSize = 50
)

// BatchCheckRequest is one identity decision over a bounded candidate page.
// Candidates must already be canonical, same-organization, and publication-filtered.
type BatchCheckRequest struct {
	OrgID        OrgID
	Subject      Subject
	Action       Action
	ResourceKind string
	Candidates   []ResourceRef
}

// BatchCheckDecision preserves the input candidate and its identity decision.
type BatchCheckDecision struct {
	Resource ResourceRef
	Allowed  bool
}

// BoundedBatchChecker executes uncached, bounded server-side BatchCheck calls.
type BoundedBatchChecker struct {
	resolver *OrganizationStoreResolver
}

// NewBoundedBatchChecker constructs a BatchCheck foundation for later W2 wiring.
func NewBoundedBatchChecker(resolver *OrganizationStoreResolver) (*BoundedBatchChecker, error) {
	if resolver == nil {
		return nil, fmt.Errorf("authz: BatchCheck organization store resolver is required")
	}
	return &BoundedBatchChecker{resolver: resolver}, nil
}

// BatchCheck validates and checks one candidate page. Any transport, response,
// correlation, or per-item error rejects the entire page rather than returning
// a partial authorized subset.
func (b *BoundedBatchChecker) BatchCheck(ctx context.Context, request BatchCheckRequest) ([]BatchCheckDecision, error) {
	user, relation, objects, err := validateBatchCheckRequest(request)
	if err != nil {
		return nil, err
	}
	if len(objects) == 0 {
		return []BatchCheckDecision{}, nil
	}
	if b == nil || b.resolver == nil {
		return nil, fmt.Errorf("authz: BatchCheck organization store resolver is not configured")
	}
	store, err := b.resolver.StoreForOrganization(request.OrgID)
	if err != nil {
		return nil, fmt.Errorf("authz: resolve BatchCheck store: %w", err)
	}
	if err := requireModelV2(store); err != nil {
		return nil, err
	}
	if store.client == nil {
		return nil, fmt.Errorf("authz: BatchCheck OpenFGA client is not configured")
	}
	if store.modelID == "" {
		return nil, fmt.Errorf("authz: BatchCheck authorization model is not selected")
	}

	decisions := make([]BatchCheckDecision, len(objects))
	seenCorrelations := make(map[string]struct{}, len(objects))
	for start := 0; start < len(objects); start += BatchCheckChunkSize {
		end := min(start+BatchCheckChunkSize, len(objects))
		items := make([]client.ClientBatchCheckItem, 0, end-start)
		indices := make(map[string]int, end-start)
		for index := start; index < end; index++ {
			correlation := fmt.Sprintf("c-%06d", index)
			indices[correlation] = index
			items = append(items, client.ClientBatchCheckItem{
				User: user, Relation: relation, Object: objects[index], CorrelationId: correlation,
			})
		}
		response, err := store.client.BatchCheck(ctx).
			Body(client.ClientBatchCheckRequest{Checks: items}).
			Options(client.BatchCheckOptions{
				AuthorizationModelId: openfga.PtrString(store.modelID),
				MaxBatchSize:         openfga.PtrInt32(BatchCheckChunkSize),
				MaxParallelRequests:  openfga.PtrInt32(1),
			}).Execute()
		if err != nil {
			return nil, fmt.Errorf("authz: BatchCheck candidates %d-%d: %w", start, end-1, err)
		}
		if response == nil {
			return nil, fmt.Errorf("authz: BatchCheck candidates %d-%d returned no response", start, end-1)
		}
		results := response.GetResult()
		for correlation, result := range results {
			index, expected := indices[correlation]
			if !expected {
				return nil, fmt.Errorf("authz: BatchCheck returned unexpected correlation %q", correlation)
			}
			if _, duplicate := seenCorrelations[correlation]; duplicate {
				return nil, fmt.Errorf("authz: BatchCheck returned duplicate correlation %q", correlation)
			}
			seenCorrelations[correlation] = struct{}{}
			if result.Error != nil {
				message := "unspecified OpenFGA item error"
				if result.Error.Message != nil && *result.Error.Message != "" {
					message = *result.Error.Message
				}
				return nil, fmt.Errorf("authz: BatchCheck candidate %d: %s", index, message)
			}
			if result.Allowed == nil {
				return nil, fmt.Errorf("authz: BatchCheck correlation %q has neither allowed nor error", correlation)
			}
			decisions[index] = BatchCheckDecision{Resource: request.Candidates[index], Allowed: *result.Allowed}
		}
		for _, item := range items {
			if _, ok := results[item.CorrelationId]; !ok {
				return nil, fmt.Errorf("authz: BatchCheck response is missing correlation %q", item.CorrelationId)
			}
		}
	}
	return decisions, nil
}

func validateBatchCheckRequest(request BatchCheckRequest) (string, string, []string, error) {
	if err := validateOrganizationID(string(request.OrgID)); err != nil {
		return "", "", nil, err
	}
	user, err := request.Subject.OpenFGAUser()
	if err != nil {
		return "", "", nil, err
	}
	if request.Subject.OrgID != request.OrgID {
		return "", "", nil, fmt.Errorf("authz: BatchCheck subject organization %q does not match request %q", request.Subject.OrgID, request.OrgID)
	}
	relation, err := CanonicalActionRegistry().IdentityRelation(string(request.Action), request.ResourceKind)
	if err != nil {
		return "", "", nil, fmt.Errorf("authz: invalid BatchCheck action: %w", err)
	}
	if len(request.Candidates) > MaxBatchCheckCandidates {
		return "", "", nil, fmt.Errorf("authz: BatchCheck candidate count %d exceeds %d", len(request.Candidates), MaxBatchCheckCandidates)
	}
	objects := make([]string, len(request.Candidates))
	seenObjects := make(map[string]struct{}, len(request.Candidates))
	for index, candidate := range request.Candidates {
		if candidate.OrgID != request.OrgID {
			return "", "", nil, fmt.Errorf("authz: BatchCheck candidate %d organization %q does not match request %q", index, candidate.OrgID, request.OrgID)
		}
		if candidate.Kind != request.ResourceKind {
			return "", "", nil, fmt.Errorf("authz: BatchCheck candidate %d kind %q does not match request %q", index, candidate.Kind, request.ResourceKind)
		}
		object, err := candidate.OpenFGAObject()
		if err != nil {
			return "", "", nil, fmt.Errorf("authz: invalid BatchCheck candidate %d: %w", index, err)
		}
		if _, duplicate := seenObjects[object]; duplicate {
			return "", "", nil, fmt.Errorf("authz: duplicate BatchCheck candidate %q", object)
		}
		seenObjects[object] = struct{}{}
		objects[index] = object
	}
	return user, relation, objects, nil
}
