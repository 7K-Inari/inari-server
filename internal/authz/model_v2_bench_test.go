package authz

import "testing"

// BenchmarkModelV2Generation measures only static registry-to-model/export work;
// no inventory, documents, or OpenFGA calls are inputs.
func BenchmarkModelV2Generation(b *testing.B) {
	model, err := ModelV2()
	if err != nil {
		b.Fatal(err)
	}
	encoded, err := MarshalModelV2Export()
	if err != nil {
		b.Fatal(err)
	}
	relations := 0
	for _, definition := range model.TypeDefinitions {
		if definition.Relations != nil {
			relations += len(*definition.Relations)
		}
	}
	b.Logf("model dataset: schema=%s bytes=%d types=%d relations=%d sha256=%s", model.SchemaVersion, len(encoded), len(model.TypeDefinitions), relations, ModelV2Version)

	b.Run("generate", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if _, err := ModelV2(); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("export", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if _, err := MarshalModelV2Export(); err != nil {
				b.Fatal(err)
			}
		}
	})
}
