package main

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestExportAuthzModelDeterministic(t *testing.T) {
	for _, args := range [][]string{nil, {"v2"}} {
		var first, second bytes.Buffer
		if err := run(&first, args...); err != nil {
			t.Fatal(err)
		}
		if err := run(&second, args...); err != nil {
			t.Fatal(err)
		}
		if first.Len() == 0 || !bytes.Equal(first.Bytes(), second.Bytes()) {
			t.Fatal("export is empty or non-deterministic")
		}
		var document authz.ModelExport
		if err := json.Unmarshal(first.Bytes(), &document); err != nil {
			t.Fatal(err)
		}
		if document.Version != authz.ModelV2Version || len(document.SHA256) != 64 || len(document.Model.TypeDefinitions) == 0 {
			t.Fatalf("invalid export document: %+v", document)
		}
	}
}

func TestExportAuthzModelMatchesGolden(t *testing.T) {
	golden, err := os.ReadFile("../../internal/authz/testdata/model-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := run(&got, "v2"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), golden) {
		t.Fatal("authorization model v2 export drift; regenerate the reviewed golden")
	}
}

func TestExportAuthzModelRejectsUnsupportedRelease(t *testing.T) {
	for _, release := range []string{"v1", "v3"} {
		var out bytes.Buffer
		if err := run(&out, release); err == nil {
			t.Fatalf("unsupported model release %q unexpectedly succeeded", release)
		}
		if out.Len() != 0 {
			t.Fatalf("unsupported release %q wrote output", release)
		}
	}
}
