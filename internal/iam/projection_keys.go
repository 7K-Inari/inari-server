package iam

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash"
	"strings"

	"github.com/7K-Inari/inari-server/internal/authz"
)

const (
	projectionObjectVersion = "iam-projection-object-v1"
	projectionObjectPrefix  = "iam1_"
	projectionMaxStableID   = 4096
)

// ProjectionResourceRef returns the organization-fenced OpenFGA address for a
// publishable resource. Ownership must be established by a trusted domain read;
// callers must never infer it from a resource ID, source string, or event payload.
// Deferred catalog/template Check, BatchCheck, cache-candidate, and list adapters
// must use this same addressing contract.
func ProjectionResourceRef(orgID, kind, stableID string, ownership ResourceOwnership) (authz.ResourceRef, error) {
	if _, err := organizationToken(orgID); err != nil {
		return authz.ResourceRef{}, err
	}
	if kind != "catalog_item" && kind != "template" {
		return authz.ResourceRef{}, fmt.Errorf("%w: projection object key requires catalog_item or template, got %s", ErrInvalidCompilation, kind)
	}
	if ownership != OwnershipOrganization && ownership != OwnershipPlatform {
		return authz.ResourceRef{}, fmt.Errorf("%w: unattested projection ownership %q", ErrInvalidCompilation, ownership)
	}
	if stableID == "" || len(stableID) > projectionMaxStableID {
		return authz.ResourceRef{}, fmt.Errorf("%w: projection stable ID length must be between 1 and %d", ErrInvalidCompilation, projectionMaxStableID)
	}
	scope, err := projectionOrgScope(orgID)
	if err != nil {
		return authz.ResourceRef{}, err
	}
	resourceDigest := projectionDigest(projectionObjectVersion, orgID, kind, string(ownership), stableID)
	ref := authz.ResourceRef{OrgID: authz.OrgID(orgID), Kind: kind, ID: scope + resourceDigest}
	if _, err := ref.OpenFGAObject(); err != nil {
		return authz.ResourceRef{}, fmt.Errorf("%w: invalid projected object: %v", ErrInvalidCompilation, err)
	}
	return ref, nil
}

func projectionOrgScope(orgID string) (string, error) {
	if _, err := organizationToken(orgID); err != nil {
		return "", err
	}
	return projectionObjectPrefix + projectionDigest(projectionObjectVersion, "organization", orgID) + "_", nil
}

func projectionObjectBelongsToOrg(object, orgID string) bool {
	scope, err := projectionOrgScope(orgID)
	if err != nil {
		return false
	}
	_, id, found := strings.Cut(object, ":")
	return found && strings.HasPrefix(id, scope) && len(id) == len(scope)+43
}

func projectionDigest(fields ...string) string {
	h := sha256.New()
	for _, field := range fields {
		writeProjectionHashField(h, field)
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func writeProjectionHashField(h hash.Hash, value string) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	_, _ = h.Write(size[:])
	_, _ = h.Write([]byte(value))
}

func projectionRefObject(ref authz.ResourceRef) (string, error) {
	object, err := ref.OpenFGAObject()
	if err != nil {
		return "", fmt.Errorf("%w: invalid projection resource: %v", ErrInvalidCompilation, err)
	}
	return object, nil
}
