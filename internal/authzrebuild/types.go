// Package authzrebuild rebuilds the complete OpenFGA projection from current
// PostgreSQL and Keycloak state.
package authzrebuild

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/7K-Inari/inari-server/internal/authz"
)

// Organization is one organization lifecycle record.
type Organization struct {
	ID     string
	Status string
}

// TeamMembership is one Keycloak-derived team membership.
type TeamMembership struct {
	TeamID string
	UserID string
}

// ParentRef identifies one current parent-edge candidate. OrgID is the owning
// organization; ParentID is only needed for resource instances (their cluster).
// Owners carries persisted catalog ownership candidates.
type ParentRef struct {
	ObjectType string
	ObjectID   string
	OrgID      string
	ParentID   string
	State      string
	Owners     []string
}

// TargetGrant is one current resource-target grant with tenant scope.
type TargetGrant struct {
	OrgID    string
	TargetID string
	TeamID   string
	Relation string
}

// Snapshot is the complete current-state input to the pure projection.
type Snapshot struct {
	Organizations  []Organization
	Teams          []authz.TeamGroupRef
	Memberships    []TeamMembership
	PlatformAdmins []string
	Parents        []ParentRef
	TargetGrants   []TargetGrant
}

// Projection is the deterministic desired authorization state.
type Projection struct {
	ActiveOrganizations []string
	Teams               []authz.TeamGroupRef
	Tuples              []authz.Tuple
}

// Fingerprint returns a stable content fingerprint for change detection.
func (p Projection) Fingerprint() string {
	canonical := Projection{
		ActiveOrganizations: append([]string(nil), p.ActiveOrganizations...),
		Teams:               append([]authz.TeamGroupRef(nil), p.Teams...),
		Tuples:              authz.CanonicalTuples(p.Tuples),
	}
	encoded, _ := json.Marshal(canonical)
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}

// Report summarizes a rebuild or verification operation.
type Report struct {
	ActiveOrganizations int
	Teams               int
	Desired             int
	Added               int
	Deleted             int
	PreservedUnmanaged  int
	Verified            bool
}

// Source loads one complete current-state snapshot.
type Source interface {
	LoadSnapshot(ctx context.Context) (Snapshot, error)
}

// SourceFunc adapts a function to Source.
type SourceFunc func(context.Context) (Snapshot, error)

func (f SourceFunc) LoadSnapshot(ctx context.Context) (Snapshot, error) { return f(ctx) }
