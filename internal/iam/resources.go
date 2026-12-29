package iam

import "github.com/7K-Inari/inari-server/internal/authz"

// ResourceAttestation is the read-only domain evidence used by the pure compiler.
type ResourceAttestation struct {
	Resource      ResolvedResource    `json:"resource"`
	StoredID      string              `json:"storedId"`
	Ownership     ResourceOwnership   `json:"ownership"`
	Source        string              `json:"source,omitempty"`
	SourceID      string              `json:"sourceId,omitempty"`
	ClusterID     string              `json:"clusterId,omitempty"`
	Parent        *authz.ResourceRef  `json:"parent,omitempty"`
	CapabilityRef *CapabilitySelector `json:"capabilityRef,omitempty"`
	Category      string              `json:"category,omitempty"`
	TrustTier     string              `json:"trustTier,omitempty"`
}

// SubjectSnapshot contains active canonical principals for one organization.
type SubjectSnapshot struct {
	Users map[string]struct{} `json:"users"`
	Teams map[string]string   `json:"teams"`
}
