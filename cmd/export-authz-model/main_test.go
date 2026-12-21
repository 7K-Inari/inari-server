package main

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func TestExportAuthzModelDeterministic(t *testing.T) {
	var first, second bytes.Buffer
	if err := run(&first); err != nil {
		t.Fatal(err)
	}
	if err := run(&second); err != nil {
		t.Fatal(err)
	}
	if first.Len() == 0 || !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatal("export is empty or non-deterministic")
	}
	var document authz.ModelExport
	if err := json.Unmarshal(first.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if document.Version != authz.ModelV1Version || len(document.SHA256) != 64 || len(document.Model.TypeDefinitions) == 0 {
		t.Fatalf("invalid export document: %+v", document)
	}
}

func TestExportAuthzModelMatchesGolden(t *testing.T) {
	golden, err := os.ReadFile("../../internal/authz/testdata/model-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := run(&got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), golden) {
		t.Fatal("authorization model export drift; regenerate internal/authz/testdata/model-v1.json with the reviewed release pin")
	}
}
