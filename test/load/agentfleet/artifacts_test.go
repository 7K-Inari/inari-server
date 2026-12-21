package agentfleet

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvidenceStoreWritesDigestBoundExternalReferences(t *testing.T) {
	root := t.TempDir()
	store := EvidenceStore{ArtifactRoot: root, RunID: "e2e-run-load", ExternalBase: "s3://evidence/agentfleet"}
	reference, err := store.WriteJSON("S1/postgres-delta.json", map[string]any{"calls": 3})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "raw", "e2e-run-load", "S1", "postgres-delta.json"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if reference.SHA256 != hex.EncodeToString(digest[:]) || reference.Bytes != int64(len(raw)) || !strings.HasSuffix(reference.URI, "/e2e-run-load/S1/postgres-delta.json") {
		t.Fatalf("invalid reference %+v", reference)
	}
	if _, err := store.WriteJSON("../escape.json", map[string]any{}); err == nil {
		t.Fatal("path traversal passed")
	}
	store.RunID = "e2e-../../../../escape-load"
	if _, err := store.WriteJSON("state.json", map[string]any{}); err == nil {
		t.Fatal("run-ID path traversal passed")
	}
	store.RunID = "e2e-run-load"
	store.ExternalBase = "https://evidence.example/agentfleet?token=secret"
	if _, err := store.WriteJSON("state.json", map[string]any{}); err == nil {
		t.Fatal("credential-bearing external URI passed")
	}
}

func TestWriteRunManifestRejectsIncompleteExternalArtifactReference(t *testing.T) {
	manifest := RunManifest{
		SchemaVersion: "v1", RunID: "e2e-run-load", Mode: "pre-cleanup-baseline",
		ExternalArtifacts: map[string]ArtifactReference{
			"S1/postgres-delta": {URI: "s3://evidence/e2e-run-load/S1/postgres-delta.json"},
		},
	}
	if err := WriteRunManifest(filepath.Join(t.TempDir(), "manifest.json"), manifest, nil); err == nil {
		t.Fatal("external artifact without content digest passed")
	}
}
