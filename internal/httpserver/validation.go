package httpserver

import (
	"encoding/json"
	"strings"
	"unicode/utf8"
)

// InvalidText reports strings that cannot be represented safely in PostgreSQL
// text/JSON values. Other Unicode control characters remain valid input unless
// the owning module has a narrower contract.
func InvalidText(value string) bool {
	return !utf8.ValidString(value) || strings.ContainsRune(value, '\x00')
}

// InvalidJSON reports NUL-containing strings or object keys anywhere in a raw
// JSON value. A syntactically invalid document is left to Huma's normal 400
// decoding path.
func InvalidJSON(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return false
	}
	return invalidJSONValue(value)
}

func invalidJSONValue(value any) bool {
	switch value := value.(type) {
	case string:
		return InvalidText(value)
	case []any:
		for _, item := range value {
			if invalidJSONValue(item) {
				return true
			}
		}
	case map[string]any:
		for key, item := range value {
			if InvalidText(key) || invalidJSONValue(item) {
				return true
			}
		}
	}
	return false
}
