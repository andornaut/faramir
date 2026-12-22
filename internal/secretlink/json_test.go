package secretlink

import "testing"

// One document and nothing after it, as json.Unmarshal held it to.
func TestDecodeJSONRefusesTrailingData(t *testing.T) {
	for _, body := range []string{
		`{"a": 1} {"b": 2}`, `{"a": 1}}`, `[1]]`, `{"a": 1} x`, `1 2`, ``,
	} {
		if tree, err := DecodeJSON([]byte(body)); err == nil {
			t.Errorf("DecodeJSON(%q) = %v, want an error", body, tree)
		}
	}
	if _, err := DecodeJSON([]byte("{\"a\": 1}\n \t")); err != nil {
		t.Errorf("trailing whitespace was refused: %v", err)
	}
}
