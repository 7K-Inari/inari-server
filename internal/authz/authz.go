// Package authz defines the Authorizer interface (fine PEP) plus the pinned
// OpenFGA implementation and the separate platform/org-creator exception.
// Resource IAM relationships are owned exclusively by internal/iam's ModelV2
// projector. The gateway does coarse PEP (internal/authn); module routes call
// Check/ListObjects via Authorizer.
package authz

import (
	"context"
	"fmt"
	"strings"

	openfga "github.com/openfga/go-sdk"
	"github.com/openfga/go-sdk/client"
)

// Relation names in the OpenFGA model. The retired org hierarchy relations
// (admin/platform_engineer/developer) are gone (ADR-0013 clean swap):
// organization relations are one-per-permission-slug, defined in
// permissions.go. RelationViewer survives only as the read-only relation
// name on child types (never on organization).
const (
	RelationMember         = "member"
	RelationParent         = "parent"
	RelationOperator       = "operator"
	RelationDeployer       = "deployer"
	RelationEditor         = "editor"
	RelationInvoke         = "invoke"
	RelationViewer         = "viewer"
	RelationSuperuser      = "superuser"
	RelationOrgCreator     = "org_creator"
	RelationManage         = "manage"
	RelationViewGrant      = "view_grant"
	RelationUseGrant       = "use_grant"
	RelationProvisionGrant = "provision_grant"
	RelationUse            = "use"
	RelationProvision      = "provision"
)

// Object types.
const (
	TypeOrganization     = "organization"
	TypeTeam             = "team"
	TypeCluster          = "cluster"
	TypeCatalogItem      = "catalog_item"
	TypeResourceInstance = "resource_instance"
	TypeCloudAccount     = "cloud_account"
	TypePolicyPack       = "policy_pack"
	TypeClusterSet       = "cluster_set"
	TypeTenantZone       = "tenant_zone"
	TypeExtension        = "extension"
	TypeRollout          = "rollout"
	TypeDriftEvent       = "drift_event"
	TypePlatform         = "platform"
	TypeResourceTarget   = "resource_target"
)

// Tuple is one relationship fact.
type Tuple struct {
	User     string
	Relation string
	Object   string
}

// Store is the seam over the OpenFGA client (mockable in tests).
type Store interface {
	Check(ctx context.Context, user, relation, object string) (bool, error)
	ListObjects(ctx context.Context, user, relation, objectType string) ([]string, error)
	// ReadTuples returns all tuples matching the object+relation filter
	// (any user). Used by reconcilers that diff desired vs actual state.
	ReadTuples(ctx context.Context, object, relation string) ([]Tuple, error)
	WriteTuples(ctx context.Context, tuples []Tuple) error
	DeleteTuples(ctx context.Context, tuples []Tuple) error
}

// TupleSnapshotStore is implemented by stores that also support an unfiltered
// paginated read for complete rebuilds. It is separate from Store so existing
// incremental consumers and test fakes keep their narrow contract.
type TupleSnapshotStore interface {
	Store
	ReadAllTuples(ctx context.Context) ([]Tuple, error)
}

// Authorizer is the module-facing fine-PEP interface.
type Authorizer interface {
	Check(ctx context.Context, user, relation, object string) (bool, error)
	ListObjects(ctx context.Context, user, relation, objectType string) ([]string, error)
}

type fgaAuthorizer struct{ store Store }

// NewAuthorizer wraps a Store as an Authorizer.
func NewAuthorizer(s Store) Authorizer { return &fgaAuthorizer{store: s} }

func (a *fgaAuthorizer) Check(ctx context.Context, user, relation, object string) (bool, error) {
	return a.store.Check(ctx, user, relation, object)
}

func (a *fgaAuthorizer) ListObjects(ctx context.Context, user, relation, objectType string) ([]string, error) {
	return a.store.ListObjects(ctx, user, relation, objectType)
}

// OpenFGAStore implements Store against a running OpenFGA server.
type OpenFGAStore struct {
	client       *client.OpenFgaClient
	storeName    string
	modelID      string
	modelVersion string
}

// NewOpenFGAStoreV2 connects to OpenFGA, ensures the named shared store exists,
// and selects or creates only the exact pinned V2 authorization model.
func NewOpenFGAStoreV2(ctx context.Context, apiURL, storeName string) (*OpenFGAStore, error) {
	return newOpenFGAStore(ctx, apiURL, storeName, true, releaseModelV2)
}

// OpenExistingOpenFGAStoreV2 selects an existing shared store and exact pinned V2
// model without creating either.
func OpenExistingOpenFGAStoreV2(ctx context.Context, apiURL, storeName string) (*OpenFGAStore, error) {
	return newOpenFGAStore(ctx, apiURL, storeName, false, releaseModelV2)
}

func newOpenFGAStore(ctx context.Context, apiURL, storeName string, bootstrap bool, release authorizationModelRelease) (*OpenFGAStore, error) {
	c, err := client.NewSdkClient(&client.ClientConfiguration{ApiUrl: apiURL})
	if err != nil {
		return nil, fmt.Errorf("authz: sdk client: %w", err)
	}
	s := &OpenFGAStore{client: c, storeName: storeName, modelVersion: release.version}
	if err := release.validate(); err != nil {
		return nil, err
	}
	if err := s.selectStore(ctx, storeName, bootstrap); err != nil {
		return nil, err
	}
	if err := s.selectModel(ctx, bootstrap); err != nil {
		return nil, err
	}
	return s, nil
}

// AuthorizationModelID returns the exact model selected during selection or bootstrap.
func (s *OpenFGAStore) AuthorizationModelID() string { return s.modelID }

// AuthorizationModelVersion returns the content-pinned release version.
func (s *OpenFGAStore) AuthorizationModelVersion() string { return s.modelVersion }

func (s *OpenFGAStore) selectStore(ctx context.Context, name string, create bool) error {
	resp, err := s.client.ListStores(ctx).Execute()
	if err != nil {
		return fmt.Errorf("authz: list stores: %w", err)
	}
	for _, st := range resp.Stores {
		if st.Name == name {
			return s.client.SetStoreId(st.Id)
		}
	}
	if !create {
		return fmt.Errorf("authz: store %q not found", name)
	}
	created, err := s.client.CreateStore(ctx).Body(client.ClientCreateStoreRequest{Name: name}).Execute()
	if err != nil {
		return fmt.Errorf("authz: create store: %w", err)
	}
	return s.client.SetStoreId(created.Id)
}

func (s *OpenFGAStore) Check(ctx context.Context, user, relation, object string) (bool, error) {
	resp, err := s.client.Check(ctx).Body(client.ClientCheckRequest{
		User: user, Relation: relation, Object: object,
	}).Execute()
	if err != nil {
		return false, fmt.Errorf("authz: check: %w", err)
	}
	allowed := false
	if resp.Allowed != nil {
		allowed = *resp.Allowed
	}
	return allowed, nil
}

func (s *OpenFGAStore) ListObjects(ctx context.Context, user, relation, objectType string) ([]string, error) {
	resp, err := s.client.ListObjects(ctx).Body(client.ClientListObjectsRequest{
		User: user, Relation: relation, Type: objectType,
	}).Execute()
	if err != nil {
		return nil, fmt.Errorf("authz: list objects: %w", err)
	}
	return resp.Objects, nil
}

func (s *OpenFGAStore) ReadTuples(ctx context.Context, object, relation string) ([]Tuple, error) {
	var out []Tuple
	var token *string
	for {
		opts := client.ClientReadOptions{PageSize: openfga.PtrInt32(100)}
		if token != nil {
			opts.ContinuationToken = token
		}
		resp, err := s.client.Read(ctx).Body(client.ClientReadRequest{
			Object: &object, Relation: &relation,
		}).Options(opts).Execute()
		if err != nil {
			return nil, fmt.Errorf("authz: read tuples: %w", err)
		}
		for _, t := range resp.Tuples {
			out = append(out, Tuple{User: t.Key.User, Relation: t.Key.Relation, Object: t.Key.Object})
		}
		if resp.ContinuationToken == "" {
			return out, nil
		}
		token = &resp.ContinuationToken
	}
}

// ReadAllTuples returns every tuple in the selected store using an unfiltered
// paginated read. It is used only by full rebuild/verify operations.
func (s *OpenFGAStore) ReadAllTuples(ctx context.Context) ([]Tuple, error) {
	var out []Tuple
	var token *string
	for {
		opts := client.ClientReadOptions{PageSize: openfga.PtrInt32(100)}
		if token != nil {
			opts.ContinuationToken = token
		}
		resp, err := s.client.Read(ctx).Body(client.ClientReadRequest{}).Options(opts).Execute()
		if err != nil {
			return nil, fmt.Errorf("authz: read all tuples: %w", err)
		}
		for _, t := range resp.Tuples {
			out = append(out, Tuple{User: t.Key.User, Relation: t.Key.Relation, Object: t.Key.Object})
		}
		if resp.ContinuationToken == "" {
			return out, nil
		}
		token = &resp.ContinuationToken
	}
}

func (s *OpenFGAStore) WriteTuples(ctx context.Context, tuples []Tuple) error {
	keys := make([]client.ClientTupleKey, 0, len(tuples))
	for _, t := range tuples {
		keys = append(keys, openfga.TupleKey{User: t.User, Relation: t.Relation, Object: t.Object})
	}
	_, err := s.client.Write(ctx).Body(client.ClientWriteRequest{Writes: keys}).Execute()
	if err == nil {
		return nil
	}
	// Projection must be idempotent across retries and competing desired-state
	// writes. OpenFGA fails the whole batch when any tuple already exists, so
	// fall back to per-tuple writes and treat "already exists" as success.
	if !isTupleExistsErr(err) {
		return fmt.Errorf("authz: write tuples: %w", err)
	}
	for i, k := range keys {
		_, err := s.client.Write(ctx).Body(client.ClientWriteRequest{Writes: []client.ClientTupleKey{k}}).Execute()
		if err != nil && !isTupleExistsErr(err) {
			return fmt.Errorf("authz: write tuple %d (%s#%s@%s): %w", i, tuples[i].Object, tuples[i].Relation, tuples[i].User, err)
		}
	}
	return nil
}

func (s *OpenFGAStore) DeleteTuples(ctx context.Context, tuples []Tuple) error {
	keys := make([]client.ClientTupleKeyWithoutCondition, 0, len(tuples))
	for _, t := range tuples {
		keys = append(keys, openfga.TupleKeyWithoutCondition{User: t.User, Relation: t.Relation, Object: t.Object})
	}
	_, err := s.client.Write(ctx).Body(client.ClientWriteRequest{Deletes: keys}).Execute()
	if err == nil {
		return nil
	}
	// Idempotent deletes: a missing tuple is the desired end state.
	if !isTupleMissingErr(err) {
		return fmt.Errorf("authz: delete tuples: %w", err)
	}
	for i, k := range keys {
		_, err := s.client.Write(ctx).Body(client.ClientWriteRequest{Deletes: []client.ClientTupleKeyWithoutCondition{k}}).Execute()
		if err != nil && !isTupleMissingErr(err) {
			return fmt.Errorf("authz: delete tuple %d (%s#%s@%s): %w", i, tuples[i].Object, tuples[i].Relation, tuples[i].User, err)
		}
	}
	return nil
}

// isTupleExistsErr reports whether err is OpenFGA's "tuple already exists"
// validation failure (write_failed_due_to_invalid_input).
func isTupleExistsErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "already exists")
}

// isTupleMissingErr reports whether err is OpenFGA's "tuple does not exist"
// validation failure on delete.
func isTupleMissingErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "does not exist")
}

// Helpers to build fully-qualified FGA object/user strings. OpenFGA object
// IDs may not contain ':' or '#', while several Inari entities persist their
// IDs with a "<type>:" marker prefix (plan §5.2, e.g. "cluster:<uuid>").
// The mapping must produce valid, collision-free object IDs and stay
// consistent for both tuple writes and checks.
//
// stripTypePrefix removes one of the known stored type prefixes so the
// helper never emits a double-prefixed (invalid) object like
// "cluster:cluster:<uuid>". Unknown/unprefixed IDs pass through unchanged.
func stripTypePrefix(id string, prefixes ...string) string {
	for _, p := range prefixes {
		if rest, ok := strings.CutPrefix(id, p+":"); ok {
			return rest
		}
	}
	return id
}

func OrgObject(orgID string) string {
	return TypeOrganization + ":" + strings.TrimPrefix(orgID, "org:")
}
func TeamObject(teamID string) string { return TypeTeam + ":" + teamID }
func ClusterObject(clusterID string) string {
	return TypeCluster + ":" + stripTypePrefix(clusterID, "cluster")
}
func UserObject(subject string) string { return "user:" + subject }
func CatalogItemObject(itemID string) string {
	// Catalog item IDs are composite ("platform:keycloak",
	// "discovered:<cluster>:<kind>/<name>") and must keep every segment to
	// stay unique, so ':' is rewritten instead of stripped.
	return TypeCatalogItem + ":" + strings.ReplaceAll(itemID, ":", "/")
}
func ResourceInstanceObject(instanceID string) string {
	return TypeResourceInstance + ":" + instanceID
}
func CloudAccountObject(id string) string {
	return TypeCloudAccount + ":" + stripTypePrefix(id, "cloudaccount")
}
func PolicyPackObject(id string) string {
	return TypePolicyPack + ":" + stripTypePrefix(id, "policypack")
}
func ClusterSetObject(id string) string {
	return TypeClusterSet + ":" + stripTypePrefix(id, "clusterset")
}
func TenantZoneObject(id string) string {
	return TypeTenantZone + ":" + stripTypePrefix(id, "zone")
}
func ExtensionObject(id string) string {
	return TypeExtension + ":" + stripTypePrefix(id, "extension")
}
func RolloutObject(id string) string {
	return TypeRollout + ":" + stripTypePrefix(id, "rollout")
}
func DriftEventObject(id string) string {
	return TypeDriftEvent + ":" + stripTypePrefix(id, "drift")
}
func ResourceTargetObject(id string) string {
	return TypeResourceTarget + ":" + stripTypePrefix(id, "resource_target")
}

// ObjectPlatform is the single global platform object used for platform-wide permission
// checks (M1). Tuples are written as e.g. "platform:inari org_creator user:<id>".
const ObjectPlatform = TypePlatform + ":inari"

func TeamMemberUserset(teamID string) string {
	return TeamObject(teamID) + "#" + RelationMember
}
