package main

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestExportAuthzModelDeterministic(t *testing.T) {
	for _, release := range []string{"v1", "v2"} {
		t.Run(release, func(t *testing.T) {
			var first, second bytes.Buffer
			if err := run(&first, release); err != nil {
				t.Fatal(err)
			}
			if err := run(&second, release); err != nil {
				t.Fatal(err)
			}
			if first.Len() == 0 || !bytes.Equal(first.Bytes(), second.Bytes()) {
				t.Fatal("export is empty or non-deterministic")
			}
			var document authz.ModelExport
			if err := json.Unmarshal(first.Bytes(), &document); err != nil {
				t.Fatal(err)
			}
			wantVersion := authz.ModelV1Version
			if release == "v2" {
				wantVersion = authz.ModelV2Version
			}
			if document.Version != wantVersion || len(document.SHA256) != 64 || len(document.Model.TypeDefinitions) == 0 {
				t.Fatalf("invalid export document: %+v", document)
			}
		})
	}
}

func TestExportAuthzModelMatchesGolden(t *testing.T) {
	for _, test := range []struct {
		release string
		path    string
	}{
		{release: "v1", path: "../../internal/authz/testdata/model-v1.json"},
		{release: "v2", path: "../../internal/authz/testdata/model-v2.json"},
	} {
		t.Run(test.release, func(t *testing.T) {
			golden, err := os.ReadFile(test.path)
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := run(&got, test.release); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Bytes(), golden) {
				t.Fatalf("authorization model %s export drift; regenerate the reviewed golden", test.release)
			}
		})
	}
}

func TestExportAuthzModelRejectsUnknownRelease(t *testing.T) {
	var out bytes.Buffer
	if err := run(&out, "v3"); err == nil {
		t.Fatal("unknown model release unexpectedly succeeded")
	}
	if out.Len() != 0 {
		t.Fatal("unknown release wrote output")
	}
}
