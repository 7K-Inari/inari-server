package agentfleet

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

const maxPermissionMatrixInputBytes = 16 << 20

// PermissionMatrixProvenance contains verified protected inputs for one run.
type PermissionMatrixProvenance struct {
	Fixture       AuthorizationFixture
	FixtureSHA256 string
	Binding       AuthorizationBinding
	PreDeletion   PreDeletionEvidence
}

func LoadPermissionMatrixProvenance(fixturePath, bindingPath, preDeletionPath, trustedPreRegisteredManifest, trustedRecoveredManifest string) (PermissionMatrixProvenance, error) {
	fixture, fixtureDigest, err := LoadAuthorizationFixture(fixturePath)
	if err != nil {
		return PermissionMatrixProvenance{}, err
	}
	binding, err := LoadAuthorizationBinding(bindingPath)
	if err != nil {
		return PermissionMatrixProvenance{}, err
	}
	evidence, err := LoadPreDeletionEvidence(preDeletionPath, fixture.PreDeletionEvidence)
	if err != nil {
		return PermissionMatrixProvenance{}, err
	}
	if err := ValidatePermissionMatrixProvenance(fixture, fixtureDigest, binding, evidence, trustedPreRegisteredManifest, trustedRecoveredManifest); err != nil {
		return PermissionMatrixProvenance{}, err
	}
	return PermissionMatrixProvenance{Fixture: fixture, FixtureSHA256: fixtureDigest, Binding: binding, PreDeletion: evidence}, nil
}

func LoadAuthorizationFixture(path string) (AuthorizationFixture, string, error) {
	raw, err := readBoundedPermissionMatrixJSON(path)
	if err != nil {
		return AuthorizationFixture{}, "", err
	}
	var fixture AuthorizationFixture
	if err := decodeStrictPermissionMatrixJSON(raw, &fixture); err != nil {
		return AuthorizationFixture{}, "", err
	}
	digest := sha256.Sum256(raw)
	return fixture, hex.EncodeToString(digest[:]), nil
}

func LoadAuthorizationBinding(path string) (AuthorizationBinding, error) {
	raw, err := readBoundedPermissionMatrixJSON(path)
	if err != nil {
		return AuthorizationBinding{}, err
	}
	var binding AuthorizationBinding
	if err := decodeStrictPermissionMatrixJSON(raw, &binding); err != nil {
		return AuthorizationBinding{}, err
	}
	return binding, nil
}

func LoadPreDeletionEvidence(path string, reference ArtifactReference) (PreDeletionEvidence, error) {
	if err := validateArtifactReference(reference); err != nil {
		return PreDeletionEvidence{}, err
	}
	raw, err := readBoundedPermissionMatrixJSON(path)
	if err != nil {
		return PreDeletionEvidence{}, err
	}
	digest := sha256.Sum256(raw)
	if int64(len(raw)) != reference.Bytes || hex.EncodeToString(digest[:]) != reference.SHA256 {
		return PreDeletionEvidence{}, errors.New("permission matrix provenance: pre-deletion evidence digest/byte count mismatch")
	}
	var evidence PreDeletionEvidence
	if err := decodeStrictPermissionMatrixJSON(raw, &evidence); err != nil {
		return PreDeletionEvidence{}, err
	}
	return evidence, nil
}

func readBoundedPermissionMatrixJSON(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maxPermissionMatrixInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > maxPermissionMatrixInputBytes {
		return nil, fmt.Errorf("permission matrix provenance: input is empty or exceeds %d bytes", maxPermissionMatrixInputBytes)
	}
	return raw, nil
}

func decodeStrictPermissionMatrixJSON(raw []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return fmt.Errorf("permission matrix provenance: strict decode: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("permission matrix provenance: trailing JSON is not allowed")
	}
	return nil
}
