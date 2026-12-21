package agentfleet

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

func TestLiveManifestsParseAndKeepSimulatorUnprivileged(t *testing.T) {
	files, err := filepath.Glob("manifests/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("manifest files missing: %v", err)
	}
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		decoder := yaml.NewDecoder(strings.NewReader(string(raw)))
		for {
			var document map[string]any
			err := decoder.Decode(&document)
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
		}
	}
	simulator, err := os.ReadFile("manifests/simulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(simulator)
	for _, required := range []string{"automountServiceAccountToken: false", "readOnlyRootFilesystem: true", "agentfleet-identities-${SHARD_INDEX}", "--scenario=${SCENARIO}"} {
		if !strings.Contains(text, required) {
			t.Errorf("simulator manifest lacks %q", required)
		}
	}
}
