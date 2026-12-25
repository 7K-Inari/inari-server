package agentfleet

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeProvenanceJSON(t *testing.T, name string, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeVerifiedPreDeletion(t *testing.T, evidence PreDeletionEvidence) (string, ArtifactReference) {
	t.Helper()
	raw, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pre-deletion.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	return path, ArtifactReference{URI: "s3://evidence/pre.json", SHA256: hex.EncodeToString(digest[:]), Bytes: int64(len(raw))}
}

func TestLoadPermissionMatrixProvenance(t *testing.T) {
	fixture, _, binding, evidence, pre, recovered := validProvenanceInputs()
	prePath, reference := writeVerifiedPreDeletion(t, evidence)
	fixture.PreDeletionEvidence = reference
	fixturePath := writeProvenanceJSON(t, "fixture.json", fixture)
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	binding.FixtureSHA256 = hex.EncodeToString(digest[:])
	bindingPath := writeProvenanceJSON(t, "binding.json", binding)
	loaded, err := LoadPermissionMatrixProvenance(fixturePath, bindingPath, prePath, pre, recovered)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.FixtureSHA256 != binding.FixtureSHA256 || loaded.Binding.RecoveredRunID != binding.RecoveredRunID || len(loaded.PreDeletion.PositiveControls) == 0 {
		t.Fatalf("loaded provenance = %+v", loaded)
	}
}

func TestLoadPermissionMatrixProvenanceRejectsTamperingAndUnknownFields(t *testing.T) {
	fixture, _, binding, evidence, pre, recovered := validProvenanceInputs()
	_, reference := writeVerifiedPreDeletion(t, evidence)
	fixture.PreDeletionEvidence = reference
	fixturePath := writeProvenanceJSON(t, "fixture.json", fixture)
	raw, _ := os.ReadFile(fixturePath)
	digest := sha256.Sum256(raw)
	binding.FixtureSHA256 = hex.EncodeToString(digest[:])
	bindingPath := writeProvenanceJSON(t, "binding.json", binding)

	tamperedEvidence := evidence
	tamperedEvidence.Objects = tamperedEvidence.Objects[:1]
	tamperedPath := writeProvenanceJSON(t, "tampered.json", tamperedEvidence)
	if _, err := LoadPermissionMatrixProvenance(fixturePath, bindingPath, tamperedPath, pre, recovered); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("tampered evidence error = %v", err)
	}
	unknownPath := writeProvenanceJSON(t, "unknown.json", map[string]any{"schema": AuthorizationBindingSchema, "unknown": true})
	if _, err := LoadAuthorizationBinding(unknownPath); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("unknown binding field error = %v", err)
	}
	trailingPath := writeProvenanceJSON(t, "trailing.json", binding)
	file, err := os.OpenFile(trailingPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = file.WriteString("\n{}")
	_ = file.Close()
	if _, err := LoadAuthorizationBinding(trailingPath); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("trailing JSON error = %v", err)
	}
}
