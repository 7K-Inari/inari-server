package authz_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemainingSemanticConsumerInventoryBoundsOrgWideCreate(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	expected := map[string]int{
		"internal/gitrepos/semantic_http.go":      1,
		"internal/policyservice/semantic_http.go": 2,
	}
	found := map[string]int{}
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "semantic") || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(raw)
		if strings.Contains(text, ".ListObjects(") {
			t.Errorf("%s contains forbidden semantic ListObjects", path)
		}
		if strings.Contains(text, "orgauth.Authorize(") {
			t.Errorf("%s contains legacy orgauth.Authorize", path)
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		count := strings.Count(text, "ORG_WIDE_RESOURCE_INSTANCE_CREATE")
		if count > 0 {
			found[filepath.ToSlash(relative)] = count
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != len(expected) {
		t.Fatalf("org-wide create files = %v, want exactly %v", found, expected)
	}
	total := 0
	for file, count := range expected {
		if found[file] != count {
			t.Errorf("org-wide create markers in %s = %d, want %d", file, found[file], count)
		}
		total += found[file]
	}
	if total != 3 {
		t.Fatalf("org-wide resource instance create operations = %d, want exactly 3", total)
	}
}
