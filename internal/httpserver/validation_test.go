package httpserver

import "testing"

func TestInvalidText(t *testing.T) {
	for _, value := range []string{"", "plain", "Café 東京", "line\nfeed"} {
		if InvalidText(value) {
			t.Errorf("InvalidText(%q) = true", value)
		}
	}
	for _, value := range []string{"nul\x00", string([]byte{0xff})} {
		if !InvalidText(value) {
			t.Errorf("InvalidText(%q) = false", value)
		}
	}
}

func TestInvalidJSON(t *testing.T) {
	for _, raw := range []string{`null`, `false`, `"Café"`, `{"nested":["ok",1]}`} {
		if InvalidJSON([]byte(raw)) {
			t.Errorf("InvalidJSON(%s) = true", raw)
		}
	}
	withNUL := "\\u0000"
	for _, raw := range []string{`"` + withNUL + `"`, `{"nested":["` + withNUL + `"]}`} {
		if !InvalidJSON([]byte(raw)) {
			t.Errorf("InvalidJSON(%s) = false", raw)
		}
	}
	if InvalidJSON([]byte(`{"unterminated":`)) {
		t.Error("syntactically invalid JSON must remain on Huma's decode path")
	}
}
