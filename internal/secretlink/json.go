package secretlink

// How a JSON document is decoded and a number in it spelled. The keeper reads
// sops' JSON output by the same two rules, so a managed value and a linked one
// are injected and redacted as the same text.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
)

// DecodeJSON decodes exactly one document, with its numbers kept as written:
// float64 holds an integer exactly only up to 2^53.
func DecodeJSON(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var tree any
	if err := decoder.Decode(&tree); err != nil {
		return nil, err
	}
	// Token rather than More, which is false before a stray "}" or "]".
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the JSON document")
	}
	return tree, nil
}

// NumberText spells a JSON number: an integer literal as written, anything
// else as the float it decodes to.
func NumberText(n json.Number) string {
	text := n.String()
	if digits := strings.TrimPrefix(text, "-"); digits != "" &&
		strings.Trim(digits, "0123456789") == "" {
		return text
	}
	f, err := n.Float64()
	if err != nil {
		return text
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}
